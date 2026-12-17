//! Work that runs inside the mounted daemon, a few milliseconds at a time under the filesystem lock:
//! the online scrub, the online rebuild driver and hot-spare handling.
use super::*;
use std::time::Instant;

/// A running (or just finished) online scrub: verifies every checksum reachable from the on-disk tree while the
/// volume stays in use. Blocks that fail are recovered from redundancy (and rewritten) by the normal read path.
pub struct ScrubJob {
    ino: u64, slot: usize, lbn: u64, fresh: bool,
    started: Instant, pub inodes: u64, pub blocks: u64, pub bad: u64, pub skipped: u64, healed0: u64,
    pub stop: bool,
}

impl ScrubJob {
    fn new(healed0: u64) -> ScrubJob {
        ScrubJob { ino: 1, slot: 0, lbn: 0, fresh: true, started: Instant::now(), inodes: 0, blocks: 0, bad: 0, skipped: 0, healed0, stop: false }
    }
}

impl Bitmap {
    /// First set bit at or after `from` (word-wise, so free stretches of a huge inode bitmap cost almost nothing).
    fn next_set(&self, from: u64) -> Option<u64> {
        if from >= self.nbits { return None; }
        let mut w = (from / 64) as usize;
        let mut word = self.w[w] & (!0u64 << (from % 64));
        loop {
            if word != 0 { let b = w as u64 * 64 + word.trailing_zeros() as u64; return if b < self.nbits { Some(b) } else { None }; }
            w += 1;
            if w >= self.w.len() { return None; }
            word = self.w[w];
        }
    }
}

impl Core {
    // ------------------------------------------------------------------ online scrub
    pub fn scrub_start(&mut self) -> Result<(), String> {
        if self.scrub.is_some() { return Err("a scrub is already running".into()); }
        // Commit first: what is only in memory has no final checksums on disk yet and would be skipped.
        if !self.readonly { let _ = self.commit(); }
        self.scrub = Some(ScrubJob::new(self.dev.recovered.get()));
        slog!("sfs: online scrub started");
        Ok(())
    }
    pub fn scrub_stop(&mut self) -> bool {
        match self.scrub.as_mut() { Some(j) => { j.stop = true; true } None => false }
    }
    pub fn scrub_running(&self) -> bool { self.scrub.is_some() }

    fn scrub_summary(&self, j: &ScrubJob, done: bool) -> String {
        let repaired = self.dev.recovered.get() - j.healed0;
        format!("{} {} inode(s), {} block(s) verified in {} s; {} unrecoverable error(s); {} block(s) {}; {} busy item(s) skipped (changed during the scan: scrub again to cover them)",
            if done { "finished:" } else { "running:" }, j.inodes, j.blocks, j.started.elapsed().as_secs(), j.bad, repaired,
            if self.dev.vol.heal_enabled.get() { "repaired from redundancy" } else { "recoverable from redundancy (read-only mount: not rewritten)" }, j.skipped)
    }

    /// Progress line of the running scrub, or the summary of the last one.
    pub fn scrub_report(&self) -> String {
        if let Some(j) = &self.scrub {
            return format!("scrub {} at inode {} of {} ({}%)", self.scrub_summary(j, false), j.ino, self.sb.inodes, j.ino * 100 / self.sb.inodes.max(1));
        }
        match &self.scrub_last { Some(s) => format!("scrub {s}"), None => "scrub: none has run on this mount".to_string() }
    }
    pub fn scrub_clean(&self) -> Option<bool> { self.scrub_ok }

    fn scrub_data(&mut self, p: Ptr, job: &mut ScrubJob) {
        match self.read_verified(p) { Ok(_) => job.blocks += 1, Err(_) => job.bad += 1 }
    }

    /// Verify the subtree under `p`, spending at most about `left` block reads. Returns where to resume
    /// (a logical block number inside this subtree) or None when the subtree is finished.
    fn scan_node(&mut self, p: Ptr, level: u32, base: u64, from: u64, left: &mut u64, job: &mut ScrubJob) -> Option<u64> {
        if p.addr == 0 { return None; }
        let span = if level == 0 { 1 } else { FANOUT.pow(level) };
        if from >= base + span { return None; }
        if level == 0 { self.scrub_data(p, job); *left = left.saturating_sub(1); return None; }
        // A node changed since the last commit has a stale checksum in its parent until the commit: skip it
        // (the next scrub covers it).
        if self.dirty_meta.contains(&p.addr) { job.skipped += 1; return None; }
        let b = match self.meta.get(&p.addr) {
            Some(b) => b.clone(),
            None => match self.read_verified(p) { // deliberately not cached: a scrub must not flood the metadata cache
                Ok(b) => { job.blocks += 1; *left = left.saturating_sub(1); b }
                Err(_) => { job.bad += 1; return None; }
            },
        };
        let cspan = if level == 1 { 1 } else { FANOUT.pow(level - 1) };
        let k0 = if from > base { ((from - base) / cspan) as usize } else { 0 };
        if level == 1 {
            let (mut ptrs, mut k) = (vec![], k0);
            while k < FANOUT as usize && (ptrs.len() as u64) < (*left).max(1) {
                let c = rdp(&b, k * PTR_SIZE);
                if c.addr != 0 { ptrs.push(c); }
                k += 1;
            }
            // raw reads in order, hashes on all cores, only the failures take the slow (healing) path
            let (ds, tot) = (self.sb.data_start, self.sb.total);
            let mut raw: Vec<Vec<u8>> = Vec::with_capacity(ptrs.len());
            for c in &ptrs {
                if c.addr < ds || c.addr >= tot - 1 { raw.push(vec![]); continue; }
                raw.push(self.dev.read_ok(c.addr, &|_| true).unwrap_or_default());
            }
            let sums: Vec<Sum> = ptrs.iter().map(|c| c.sum).collect();
            let good = par_matches(&raw, &sums);
            for (n, c) in ptrs.iter().enumerate() {
                if good[n] { job.blocks += 1; } else { self.scrub_data(*c, job); }
            }
            *left = left.saturating_sub(ptrs.len() as u64);
            return if k < FANOUT as usize { Some(base + k as u64) } else { None };
        }
        for k in k0..FANOUT as usize {
            let c = rdp(&b, k * PTR_SIZE);
            let cbase = base + k as u64 * cspan;
            if let Some(r) = self.scan_node(c, level - 1, cbase, from.max(cbase), left, job) { return Some(r); }
            if *left == 0 { return if k + 1 < FANOUT as usize { Some(base + (k + 1) as u64 * cspan) } else { None }; }
        }
        None
    }

    /// The inode as it is right now (the cached copy is the newest), or None when there is nothing to scan:
    /// not an inode, changed since the last commit, or unreadable (counted).
    fn scrub_inode(&mut self, ino: u64, job: &mut ScrubJob) -> Option<Inode> {
        if self.dirty_inodes.contains(&ino) { job.skipped += 1; return None; }
        if let Some(i) = self.inodes.get(&ino) { return if i.mode == 0 { None } else { Some(i.clone()) }; }
        let blk = self.sb.it_start + (ino - 1) / INODES_PER_BLOCK;
        let off = ((ino - 1) % INODES_PER_BLOCK) as usize * INODE_SIZE;
        let seed = self.sb.seed;
        match self.dev.read_ok(blk, &|x| Inode::decode(&x[off..off + INODE_SIZE], seed).is_some()) {
            Ok(b) => { job.blocks += 1; Inode::decode(&b[off..off + INODE_SIZE], seed).filter(|i| i.mode != 0) }
            Err(_) => { job.bad += 1; slog!("sfs: scrub: inode {ino} failed verification"); None }
        }
    }

    pub fn scrub_step(&mut self, budget: u64) {
        let Some(mut job) = self.scrub.take() else { return };
        let mut left = budget;
        while left > 0 && !job.stop && job.ino <= self.sb.inodes {
            let ino = job.ino;
            if job.fresh {
                match self.ib.next_set(ino - 1) {
                    Some(b) if b + 1 <= self.sb.inodes => { job.ino = b + 1; if b + 1 != ino { job.slot = 0; job.lbn = 0; } }
                    _ => { job.ino = self.sb.inodes + 1; break; }
                }
            }
            let ino = job.ino;
            let Some(i) = self.scrub_inode(ino, &mut job) else { job.ino += 1; job.slot = 0; job.lbn = 0; job.fresh = true; continue };
            job.fresh = false;
            while job.slot < NSLOT && left > 0 {
                let (level, base) = slot_info(job.slot);
                let from = if job.lbn > base { job.lbn } else { base };
                match self.scan_node(i.ptrs[job.slot], level, base, from, &mut left, &mut job) {
                    Some(r) => { job.lbn = r; break; }
                    None => { job.slot += 1; job.lbn = 0; }
                }
            }
            if job.slot >= NSLOT { job.inodes += 1; job.ino += 1; job.slot = 0; job.lbn = 0; job.fresh = true; }
        }
        if job.stop || job.ino > self.sb.inodes {
            let s = format!("{}{}", if job.stop { "stopped before the end; " } else { "" }, self.scrub_summary(&job, true));
            slog!("sfs: online scrub {s}");
            self.scrub_ok = Some(job.bad == 0 && !job.stop);
            self.scrub_last = Some(s);
        } else { self.scrub = Some(job); }
    }

    // ------------------------------------------------------------------ hot spares and online rebuild
    pub fn spare_add(&mut self, dev: &str) { if !self.spares.iter().any(|s| s == dev) { self.spares.push(dev.to_string()); } }
    pub fn spare_remove(&mut self, dev: &str) -> bool { let n = self.spares.len(); self.spares.retain(|s| s != dev); n != self.spares.len() }

    /// Start rebuilding the first lost member onto `dev`, or onto itself when `dev` is None.
    pub fn rebuild_start(&mut self, member: Option<usize>, dev: Option<&str>) -> Result<usize, String> {
        if self.readonly { return Err("the volume is mounted read-only".into()); }
        let m = match member {
            Some(m) => m,
            None => *self.dev.vol.lost_members().first().ok_or("no lost member: nothing to rebuild")?,
        };
        self.dev.vol.rb_begin(m, dev).map_err(|e| e.to_string())?;
        Ok(m)
    }

    pub fn rebuild_report(&self) -> String {
        match self.dev.vol.rb_info() {
            Some((m, done, total, path, secs)) => format!("rebuild: member {m} onto {path}: {}% ({done}/{total} units, {secs} s)", done * 100 / total.max(1)),
            None => match &self.rb_last { Some(s) => format!("rebuild: {s}"), None => "rebuild: none running".to_string() },
        }
    }

    /// One slice of background work; returns true while there is more to do soon (the caller then sleeps only briefly).
    pub fn bg_work(&mut self) -> bool {
        if self.readonly { return self.scrub.is_some(); }
        // hot spare: a member was lost and a spare is configured
        if !self.dev.vol.rb_active() && !self.spares.is_empty() && self.spare_retry.map_or(true, |t| t.elapsed() > Duration::from_secs(30)) {
            let lost = self.dev.vol.lost_members();
            if let Some(&m) = lost.first() {
                let spare = self.spares[0].clone();
                match self.dev.vol.rb_begin(m, Some(&spare)) {
                    Ok(()) => { slog!("sfs: hot spare {spare} takes over lost member {m}"); self.spares.remove(0); self.rb_last = None; }
                    Err(e) => { slog!("sfs: hot spare {spare} cannot replace member {m}: {e}"); self.spare_retry = Some(Instant::now()); }
                }
            }
        }
        if self.dev.vol.rb_active() {
            match self.dev.vol.rb_step(16) {
                Ok(crate::volume::RbStep::Running) => return true,
                Ok(crate::volume::RbStep::Done) => { self.rb_last = Some("last rebuild completed".to_string()); return false; }
                Err(e) => { self.rb_last = Some(format!("last rebuild FAILED: {e}")); return false; }
            }
        }
        if self.scrub.is_some() { self.scrub_step(256); return self.scrub.is_some(); }
        false
    }
}
