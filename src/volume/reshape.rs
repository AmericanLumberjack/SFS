//! Changing the shape of a volume: growing onto larger members, adding a mirror, and adding disks to RAID 0/5/6.
//! All of it is offline (the volume must be unmounted and cleanly closed).

use super::*;
use crate::engine::{cksum_with, seal, sealed};

const RS_MAGIC: u64 = u64::from_le_bytes(*b"SFS_RSB1");
const RS_STEP_BLOCKS: u64 = 4096; // about 16 MiB of data per step

fn parity_disks(l: Level) -> usize { match l { Level::Raid5 => 1, Level::Raid6 => 2, _ => 0 } }

/// Geometry of an in-flight reshape (derived, never stored).
struct Plan { old_n: usize, n2: usize, p: usize, c: u64, d: u64, lo: u64, row_data: u64, rows_final: u64, batch_rows: u64, bk_at: u64, bk_len: u64 }

impl Volume {
    fn plan(&self) -> io::Result<Plan> {
        let (old_n, n2, p, c, d) = (self.label.rs_old_n as usize, self.n, parity_disks(self.level), self.chunk, self.data_blocks);
        let lo = build_tree(self.level, None, old_n, c, d).logical;
        let row_data = c * (n2 - p) as u64;
        let rows_final = lo.div_ceil(row_data);
        let batch_rows = (RS_STEP_BLOCKS.min(d / 16) / row_data).max(1); // small members: small steps, so the recovery area stays small
        let bk_len = batch_rows * row_data + 1;
        if d < bk_len + rows_final * c + c { return Err(other("the members are too small to be reshaped safely (the crash-recovery area would overlap the data)")); }
        Ok(Plan { old_n, n2, p, c, d, lo, row_data, rows_final, batch_rows, bk_at: d - bk_len, bk_len })
    }

    fn require_quiet(&self) -> io::Result<()> {
        if self.nfailed() > 0 { return Err(other("the volume is degraded: rebuild it first")); }
        if self.rb_active() { return Err(other("a rebuild is in progress")); }
        if self.dirty_at_open { return Err(other("the volume was not cleanly unmounted: mount and unmount it once so it is recovered first")); }
        Ok(())
    }

    // ------------------------------------------------------------------------------------------ grow
    /// Use the extra room of members that are now larger (replace the disks one by one with bigger ones and rebuild, or
    /// enlarge the devices/images, then call this). No data moves. Returns (old, new) logical blocks, None if nothing to gain.
    pub fn grow(&mut self) -> io::Result<Option<(u64, u64)>> {
        self.require_quiet()?;
        let mut minb = u64::MAX;
        for m in 0..self.n {
            let nb = Self::dev_blocks(self.files[m].as_ref().ok_or_else(|| other("a member is missing"))?)?;
            self.nblocks[m] = nb;
            minb = minb.min(nb);
        }
        let mut nd = minb.saturating_sub(2);
        if self.level.striped() || self.inner.map_or(false, |(il, _)| il.striped()) { nd = nd / self.chunk * self.chunk; }
        if nd <= self.data_blocks { return Ok(None); }
        let old = self.logical;
        self.data_blocks = nd;
        self.label.data_blocks = nd;
        self.top = build_tree(self.level, self.inner, self.n, self.chunk, nd);
        self.logical = self.top.logical;
        if self.wib_enabled() { *self.wib.borrow_mut() = Some(Wib::new(self.logical, None)); } // clean, so no region is dirty; regions are now larger
        self.write_labels()?;
        Ok(Some((old, self.logical)))
    }

    // ------------------------------------------------------------------------------------------ add a mirror
    /// RAID 1: copy the volume onto a new device and make it another mirror.
    pub fn add_mirror(&mut self, path: &str) -> io::Result<()> {
        if self.inner.is_some() || self.level != Level::Raid1 { return Err(other("only a plain RAID 1 volume gains a mirror this way (RAID 0/5/6: `sfs reshape`)")); }
        self.require_quiet()?;
        if self.n >= MAX_MEMBERS { return Err(other(&format!("at most {MAX_MEMBERS} devices per volume"))); }
        let f = OpenOptions::new().read(true).write(true).open(path)?;
        let md = f.metadata()?;
        for ff in self.files.iter().flatten() { let o = ff.metadata()?; if (o.dev(), o.ino()) == (md.dev(), md.ino()) { return Err(other(&format!("{path} is already a member of this volume"))); } }
        lock_exclusive(&f, path)?; // (after the member check: our own members are locked already)
        let nb = Self::dev_blocks(&f)?;
        if nb < self.data_blocks + 2 { return Err(other(&format!("{path}: device is too small ({} blocks needed)", self.data_blocks + 2))); }
        let mut k = 0;
        while k < self.data_blocks {
            let n = 256.min(self.data_blocks - k);
            let data = self.top.read_range(self, k, n)?;
            f.write_all_at(&data, (1 + k) * BSU)?;
            k += n;
        }
        f.sync_all()?;
        self.files.push(Some(f));
        self.paths.push(path.to_string());
        self.nblocks.push(nb);
        self.state.push(Cell::new(St::Ok));
        self.n += 1;
        self.label.n = self.n as u8;
        self.top = build_tree(self.level, None, self.n, self.chunk, self.data_blocks);
        self.seq.set(self.seq.get() + 1);
        self.write_labels() // the new member's label is written last: a crash before then leaves the old volume untouched
    }

    // ------------------------------------------------------------------------------------------ reshape
    /// Add disks to a RAID 0/5/6 volume: attaches them and records the plan in every label. Then call `reshape_run`.
    pub fn reshape_begin(&mut self, new_paths: &[String]) -> io::Result<()> {
        if self.inner.is_some() || !matches!(self.level, Level::Raid0 | Level::Raid5 | Level::Raid6) {
            return Err(other("only plain RAID 0, 5 and 6 volumes can be reshaped (RAID 1: `sfs add`; nested volumes: not supported)"));
        }
        if new_paths.is_empty() { return Err(other("give the device(s) to add")); }
        self.require_quiet()?;
        if self.label.flags & FLAG_RESHAPE != 0 { return Err(other("a reshape is already in progress")); }
        let k = new_paths.len();
        if self.n + k > MAX_MEMBERS { return Err(other(&format!("at most {MAX_MEMBERS} devices per volume"))); }
        let mut seen: Vec<(u64, u64)> = vec![];
        for ff in self.files.iter().flatten() { let o = ff.metadata()?; seen.push((o.dev(), o.ino())); }
        let mut add: Vec<(File, u64, String)> = vec![];
        for p in new_paths {
            let f = OpenOptions::new().read(true).write(true).open(p).map_err(|e| io::Error::new(e.kind(), format!("{p}: {e}")))?;
            let md = f.metadata()?;
            if seen.contains(&(md.dev(), md.ino())) { return Err(other(&format!("{p} is already a member of this volume (or given twice)"))); }
            lock_exclusive(&f, p)?;
            seen.push((md.dev(), md.ino()));
            let nb = Self::dev_blocks(&f)?;
            if nb < self.data_blocks + 2 { return Err(other(&format!("{p}: device is too small ({} blocks needed)", self.data_blocks + 2))); }
            add.push((f, nb, p.clone()));
        }
        let had_wib = self.wib_enabled();
        if had_wib { self.wib_set(false)?; }
        let old_n = self.n;
        for (f, nb, p) in add {
            self.files.push(Some(f)); self.paths.push(p); self.nblocks.push(nb); self.state.push(Cell::new(St::Ok));
        }
        self.n = old_n + k;
        self.label.n = self.n as u8;
        self.label.rs_old_n = old_n as u8;
        self.label.rs_rows = 0;
        self.label.flags |= FLAG_RESHAPE | if had_wib { FLAG_RS_WIB } else { 0 };
        self.top = build_tree(self.level, None, self.n, self.chunk, self.data_blocks);
        self.logical = self.top.logical;
        let plan = self.plan().map_err(|e| e)?; // refuses members that are too small before anything is written
        let _ = plan;
        self.seq.set(self.seq.get() + 1);
        // the new members' labels first: a crash half-way leaves either the old volume (given only its old members) or a resumable reshape
        for m in (old_n..self.n).chain(0..old_n) { self.put_label(m)?; }
        self.sync()
    }

    fn fault(&self, step: u64, at: &str) {
        if let Ok(v) = std::env::var("SFS_RESHAPE_FAULT") {
            if v == format!("{step}:{at}") { let _ = self.sync(); unsafe { libc::_exit(99) } }
        }
    }

    /// (rows done, rows in total) of a reshape in progress
    pub fn reshape_progress(&self) -> Option<(u64, u64)> {
        if self.label.flags & FLAG_RESHAPE == 0 { return None; }
        self.plan().ok().map(|p| (self.label.rs_rows, p.rows_final))
    }

    fn rs_read_backup(&self, pl: &Plan, rows: u64) -> Option<(u64, Vec<u8>)> {
        let h = self.dread(pl.old_n, pl.bk_at, 1).ok()?;
        if !sealed(&h) || rd(&h, 0) != RS_MAGIC || h[64..80] != self.label.uuid || rd(&h, 8) != rows { return None; }
        let nrows = rd(&h, 16);
        let nblk = nrows * pl.row_data;
        if nrows == 0 || nblk + 1 > pl.bk_len { return None; }
        let data = self.dread(pl.old_n, pl.bk_at + 1, nblk as usize).ok()?;
        if cksum_with(HashAlg::Sha3, &data)[..] != h[24..56] { return None; }
        Some((nrows, data))
    }

    fn rs_write_backup(&self, pl: &Plan, rows: u64, nrows: u64, data: &[u8]) -> io::Result<()> {
        let mut h = vec![0u8; BS];
        wr(&mut h, 0, RS_MAGIC); wr(&mut h, 8, rows); wr(&mut h, 16, nrows);
        h[24..56].copy_from_slice(&cksum_with(HashAlg::Sha3, data));
        h[64..80].copy_from_slice(&self.label.uuid);
        seal(&mut h);
        let mut buf = h;
        buf.extend_from_slice(data);
        self.dwrite(pl.old_n, pl.bk_at, &buf)?;
        self.files[pl.old_n].as_ref().unwrap().sync_all()
    }

    /// Convert the data to the wider geometry, in steps that can be interrupted at any moment and resumed with
    /// `open_ex(.., true)` + `reshape_run`. `progress(done, total)` is called after every step.
    pub fn reshape_run(&mut self, progress: &mut dyn FnMut(u64, u64)) -> io::Result<()> {
        if self.label.flags & FLAG_RESHAPE == 0 { return Err(other("no reshape in progress")); }
        let pl = self.plan()?;
        let old = build_tree(self.level, None, pl.old_n, pl.c, pl.d);
        let mut rows = self.label.rs_rows;
        // finish a step that was cut short, from its backup if it had one
        if rows < pl.rows_final {
            if let Some((nrows, data)) = self.rs_read_backup(&pl, rows) {
                self.top.write_range(self, rows * pl.row_data, &data)?;
                self.sync()?;
                rows += nrows;
                self.label.rs_rows = rows;
                self.seq.set(self.seq.get() + 1);
                self.write_labels()?;
            }
        }
        let mut step = 0u64;
        while rows < pl.rows_final {
            let nrows = pl.batch_rows.min(pl.rows_final - rows);
            let (a, len) = (rows * pl.row_data, nrows * pl.row_data);
            let avail = pl.lo.saturating_sub(a).min(len);
            let mut buf = if avail > 0 { old.read_range(self, a, avail)? } else { vec![] };
            buf.resize(len as usize * BS, 0);
            // Writing rows [rows, rows+nrows) overwrites the same physical rows of the OLD layout. If the old data this step
            // still depends on lives there, a crash in the middle of the write would lose it: keep a copy first.
            let first_old_row = rows * (pl.n2 - pl.p) as u64 / (pl.old_n - pl.p) as u64;
            if first_old_row <= rows + nrows {
                self.rs_write_backup(&pl, rows, nrows, &buf)?;
                self.fault(step, "backup");
            }
            if std::env::var("SFS_RESHAPE_FAULT").as_deref() == Ok(&format!("{step}:torn")) {
                // power loss in the middle of the write: every member's first row of this step is garbage
                let junk = vec![0xEEu8; pl.c as usize * BS];
                for m in 0..pl.n2 { let _ = self.dwrite(m, rows * pl.c, &junk); }
                self.fault(step, "torn");
            }
            self.top.write_range(self, a, &buf)?;
            self.sync()?;
            self.fault(step, "written");
            rows += nrows;
            self.label.rs_rows = rows;
            self.seq.set(self.seq.get() + 1);
            self.write_labels()?;
            self.fault(step, "label");
            step += 1;
            progress(rows, pl.rows_final);
        }
        let had_wib = self.label.flags & FLAG_RS_WIB != 0;
        self.label.flags &= !(FLAG_RESHAPE | FLAG_RS_WIB);
        self.label.rs_old_n = 0;
        self.label.rs_rows = 0;
        self.seq.set(self.seq.get() + 1);
        self.write_labels()?;
        if had_wib { self.wib_set(true)?; }
        Ok(())
    }
}
