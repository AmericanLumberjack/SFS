//! Snapshots: a frozen, read-only, copy-on-write copy of the whole tree, kept under `/.snapshots/NAME`.
//!
//! Creation clones every inode and directory (new inode numbers, same attributes) and the *index* blocks of every file,
//! but not the data: the data blocks are shared through the reference table, so a snapshot costs metadata only and a
//! block is freed when the last file or snapshot using it lets go. Overwriting a shared block always allocates a new one
//! (the engine is copy-on-write throughout), so the snapshot keeps the old contents. Every inode inside a snapshot carries
//! `F_SNAP` and refuses any change (EROFS); reading, `cp` and `copy_file_range` out of it work, and copying a file out
//! shares blocks again, which makes restoring a file cheap.
//!
//! A snapshot that is being built (or deleted) has `F_SNAPBAD` on its root. Mounting finishes the deletion of any such
//! snapshot, so a crash in the middle of either operation never leaves a half-snapshot behind.
use super::*;

pub const SNAP_DIR: &[u8] = b".snapshots";
pub const F_SNAP: u32 = 4; // inode flag: part of a snapshot (read-only)
pub const F_SNAPBAD: u32 = 8; // on a snapshot's root: being created or deleted

pub struct SnapInfo { pub name: String, pub created: u64, pub incomplete: bool }

/// Where a fresh clone is linked into the snapshot.
enum Link<'a> { Dir(u64, &'a [u8], u8), Xattr(u64) }

impl Core {
    /// EROFS for anything that lives in a snapshot (or is the snapshot directory itself).
    pub(super) fn rw_ino(&mut self, ino: u64) -> R<()> {
        self.rw()?;
        if self.inode(ino)?.flags & F_SNAP != 0 { return Err(EROFS); }
        Ok(())
    }

    fn snap_dir(&mut self, create: bool) -> R<Option<u64>> {
        if let Some((i, _)) = self.dir_get(ROOT_INO, SNAP_DIR)? { return Ok(Some(i)); }
        if !create { return Ok(None); }
        let ino = self.alloc_inode()?;
        let t = now();
        let mut d = Dir::default();
        d.insert(b"..".to_vec(), (ROOT_INO, T_DIR));
        let i = Inode { mode: 0o040755, nlink: 2, size: d.len, atime: t, mtime: t, ctime: t, crtime: t, flags: F_SNAP, ..Default::default() };
        self.dirs.insert(ino, d);
        self.dirty_dirs.insert(ino);
        self.put_inode(ino, i);
        self.dir_insert(ROOT_INO, SNAP_DIR, (ino, T_DIR))?;
        let mut r = self.inode(ROOT_INO)?;
        r.nlink += 1;
        self.put_inode(ROOT_INO, r);
        Ok(Some(ino))
    }

    /// True for an in-use inode that belongs to a snapshot. Deletion and recovery only ever destroy such inodes: after an
    /// interrupted deletion a directory entry inside the snapshot may name an inode number that is free, or reused by a
    /// live file, and that file must not be touched.
    fn is_snap_inode(&mut self, ino: u64) -> bool {
        ino != 0 && ino <= self.sb.inodes && self.ib.test(ino - 1) && self.inode(ino).map_or(false, |i| i.flags & F_SNAP != 0)
    }

    /// A clone is made reachable from the snapshot (directory entry, or its owner's xattr pointer) BEFORE anything is
    /// copied into it. Every commit in the middle of a snapshot then shows a consistent, partly filled snapshot that the
    /// recovery deletes exactly: nothing it allocated is unreachable, nothing it shares is unaccounted for.
    fn snap_link(&mut self, di: u64, link: &Link) -> R<()> {
        match *link {
            Link::Dir(dd, name, kind) => self.dir_insert(dd, name, (di, kind)),
            Link::Xattr(owner) => { let mut o = self.inode(owner)?; o.xattr_ino = di; self.put_inode(owner, o); Ok(()) }
        }
    }

    /// Copy the block tree of `s` into the (linked, still empty) inode `di`: index blocks are copied, data blocks shared.
    /// Works one leaf index block (up to FANOUT data blocks) at a time and commits whenever the transaction gets big, so
    /// that snapshotting a huge file never needs one transaction larger than the journal.
    fn snap_clone_data(&mut self, s: &Inode, di: u64) -> R<()> {
        for slot in 0..NSLOT {
            let p = s.ptrs[slot];
            if p.addr == 0 { continue; }
            let (level, base) = slot_info(slot);
            if level == 0 {
                let mut d = self.inode(di)?;
                self.share_blk(p.addr);
                d.ptrs[slot] = p;
                d.blocks += 1;
                self.put_inode(di, d);
            } else {
                self.snap_copy_node(di, slot, p, level, base)?;
            }
        }
        Ok(())
    }

    /// Walk the source subtree `p` (depth `level`, first logical block `base`) and copy each of its leaf index blocks
    /// into the clone `di`, at the same position.
    fn snap_copy_node(&mut self, di: u64, slot: usize, p: Ptr, level: u32, base: u64) -> R<()> {
        self.ensure_meta(p)?;
        let b = self.meta[&p.addr].clone(); // the source does not change during a snapshot; a commit may empty the cache
        if level > 1 {
            let cspan = FANOUT.pow(level - 1);
            for k in 0..FANOUT as usize {
                let c = rdp(&b, k * PTR_SIZE);
                if c.addr != 0 { self.snap_copy_node(di, slot, c, level - 1, base + k as u64 * cspan)?; }
            }
            return Ok(());
        }
        if self.bb.free <= RESERVE_BLOCKS + NLEVELS as u64 + 1 { return Err(ENOSPC); } // never eat into the metadata reserve
        let a = self.alloc_block(true)?;
        self.meta.insert(a, b.clone());
        self.dirty_meta.insert(a);
        let leaf = Ptr { addr: a, sum: [0; 32] }; // checksum: at commit (finalize_node), like any changed index block
        let mut d = self.inode(di)?; // fresh copy: a commit updates the checksums held in the inode
        let (slevel, _) = slot_info(slot);
        if slevel == 1 {
            d.ptrs[slot] = leaf;
            d.blocks += 1;
        } else {
            let (_, _, idx) = locate(base)?;
            let (mut node, mut blocks) = (d.ptrs[slot], d.blocks);
            if let Err(e) = self.set_in(&mut node, slevel - 1, &idx[..(slevel - 1) as usize], leaf, &mut blocks) {
                self.free_meta(a);
                return Err(e);
            }
            d.ptrs[slot] = node;
            d.blocks = blocks + 1;
        }
        for k in 0..FANOUT as usize {
            let c = rdp(&b, k * PTR_SIZE);
            if c.addr != 0 { self.share_blk(c.addr); d.blocks += 1; }
        }
        self.put_inode(di, d);
        self.txn_checkpoint()
    }

    /// Clone a file-like inode (regular file, symlink, device node, fifo, socket, xattr store): data shared.
    fn snap_clone_file(&mut self, si: u64, link: Link) -> R<u64> {
        let s = self.inode(si)?;
        let di = self.alloc_inode()?;
        let mut d = s.clone();
        d.ptrs = [Ptr::default(); NSLOT];
        d.blocks = 0;
        d.xattr_ino = 0;
        d.flags |= F_SNAP;
        self.put_inode(di, d);
        if let Err(e) = self.snap_link(di, &link) { self.put_inode(di, Inode::default()); self.ib.clear(di - 1); return Err(e); }
        if s.xattr_ino != 0 { self.snap_clone_file(s.xattr_ino, Link::Xattr(di))?; }
        self.snap_clone_data(&s, di)?;
        Ok(di)
    }

    /// Clone a directory inode into directory `dd` as `name` (its entries are filled in by the caller).
    fn snap_clone_dir(&mut self, si: u64, dd: u64, name: &[u8]) -> R<u64> {
        let s = self.inode(si)?;
        let di = self.alloc_inode()?;
        let mut d = s.clone();
        d.ptrs = [Ptr::default(); NSLOT];
        d.blocks = 0;
        d.xattr_ino = 0;
        d.nlink = 2;
        d.flags |= F_SNAP;
        let mut nd = Dir::default();
        nd.insert(b"..".to_vec(), (dd, T_DIR));
        d.size = nd.len;
        self.dirs.insert(di, nd);
        self.dirty_dirs.insert(di);
        self.put_inode(di, d);
        if let Err(e) = self.snap_link(di, &Link::Dir(dd, name, T_DIR)) {
            self.dirs.remove(&di); self.dirty_dirs.remove(&di);
            self.put_inode(di, Inode::default()); self.ib.clear(di - 1);
            return Err(e);
        }
        if s.xattr_ino != 0 { self.snap_clone_file(s.xattr_ino, Link::Xattr(di))?; }
        Ok(di)
    }

    fn snap_fill(&mut self, src_root: u64, dst_root: u64) -> R<u64> {
        let mut map: HashMap<u64, u64> = HashMap::new(); // hard-linked files stay hard-linked inside the snapshot
        let mut stack = vec![(src_root, dst_root)];
        let mut count = 0u64;
        while let Some((sd, dd)) = stack.pop() {
            self.load_dir(sd)?;
            let ents: Vec<(Vec<u8>, (u64, u8))> = self.dirs[&sd].e.iter().filter(|(n, _)| n.as_slice() != b"..").map(|(n, v)| (n.clone(), *v)).collect();
            let mut nsub = 0u32;
            for (n, (si, k)) in ents {
                if sd == ROOT_INO && n == SNAP_DIR { continue; } // snapshots do not contain snapshots
                if k == T_DIR {
                    let c = self.snap_clone_dir(si, dd, &n)?;
                    stack.push((si, c));
                    nsub += 1;
                    count += 1;
                } else if let Some(&m) = map.get(&si) {
                    self.dir_insert(dd, &n, (m, k))?; // (dir_insert reloads a directory that a commit evicted from the cache)
                } else {
                    let multi = self.inode(si)?.nlink > 1;
                    let c = self.snap_clone_file(si, Link::Dir(dd, &n, k))?;
                    if multi { map.insert(si, c); }
                    count += 1;
                }
                self.txn_checkpoint()?;
            }
            let mut di = self.inode(dd)?;
            di.nlink = 2 + nsub;
            self.put_inode(dd, di);
        }
        Ok(count + 1)
    }

    /// Create snapshot `name` of the whole filesystem. Returns the number of inodes it holds.
    pub fn snapshot_create(&mut self, name: &[u8]) -> R<u64> {
        self.rw()?;
        chk_name(name)?;
        if name == b"." || name == b".." { return Err(EINVAL); }
        self.snap_recover()?; // never build on top of a half-deleted snapshot (its inode numbers may be reused)
        self.commit()?; // start from a clean, consistent state
        let sd = self.snap_dir(true)?.unwrap();
        if self.dir_get(sd, name)?.is_some() { return Err(EEXIST); }
        let s = self.inode(ROOT_INO)?;
        let dst = self.alloc_inode()?;
        let mut r = s.clone();
        r.ptrs = [Ptr::default(); NSLOT];
        r.blocks = 0;
        r.xattr_ino = 0;
        r.nlink = 2;
        r.flags |= F_SNAP | F_SNAPBAD;
        r.crtime = now();
        let mut nd = Dir::default();
        nd.insert(b"..".to_vec(), (sd, T_DIR)); // (1.0.0 made the snapshot root its own parent)
        r.size = nd.len;
        self.dirs.insert(dst, nd);
        self.dirty_dirs.insert(dst);
        self.put_inode(dst, r);
        self.dir_insert(sd, name, (dst, T_DIR))?;
        let mut sdi = self.inode(sd)?;
        sdi.nlink += 1;
        self.put_inode(sd, sdi);
        self.commit()?; // the marker is on disk before the bulk of the work starts
        let res = match s.xattr_ino { 0 => Ok(0), x => self.snap_clone_file(x, Link::Xattr(dst)) }.and_then(|_| self.snap_fill(ROOT_INO, dst));
        match res {
            Ok(n) => {
                self.commit()?; // everything copied is on disk ...
                let mut r = self.inode(dst)?;
                r.flags &= !F_SNAPBAD;
                self.put_inode(dst, r);
                self.commit()?; // ... before the snapshot is marked complete, in a transaction of its own
                Ok(n)
            }
            Err(e) => { let _ = self.snap_delete_inner(sd, name); Err(e) }
        }
    }

    fn snap_destroy_tree(&mut self, root: u64) -> R<()> {
        let mut seen: HashSet<u64> = HashSet::new();
        let mut stack = vec![root];
        let mut dirs_done = vec![];
        while let Some(d) = stack.pop() {
            if !self.is_snap_inode(d) { continue; }
            if self.load_dir(d).is_ok() {
                let ents: Vec<(u64, u8)> = self.dirs[&d].e.iter().filter(|(nm, _)| nm.as_slice() != b"..").map(|(_, v)| *v).collect();
                for (ci, k) in ents {
                    if !seen.insert(ci) || !self.is_snap_inode(ci) { continue; }
                    if k == T_DIR { stack.push(ci); continue; }
                    self.txn_checkpoint()?;
                    // every link of a snapshot's file is inside the snapshot: the inode goes away with the first one met
                    if let Ok(mut i) = self.inode(ci) { i.nlink = 0; self.put_inode(ci, i); self.destroy_inode(ci); }
                }
            }
            dirs_done.push(d);
        }
        // directories last, deepest first; the root goes last of all, with no commit between it and its entry's removal
        for d in dirs_done.into_iter().rev() {
            self.txn_checkpoint()?;
            if let Ok(mut i) = self.inode(d) { i.nlink = 0; self.put_inode(d, i); self.destroy_inode(d); }
        }
        Ok(())
    }

    fn snap_delete_inner(&mut self, sd: u64, name: &[u8]) -> R<()> {
        let Some((root, _)) = self.dir_get(sd, name)? else { return Ok(()) };
        if self.is_snap_inode(root) {
            let mut r = self.inode(root)?;
            r.flags |= F_SNAPBAD;
            self.put_inode(root, r);
            self.commit()?; // from here on, a crash finishes the deletion at the next mount
            self.snap_destroy_tree(root)?;
        }
        self.dir_remove(sd, name)?;
        let mut sdi = self.inode(sd)?;
        sdi.nlink = sdi.nlink.saturating_sub(1);
        self.put_inode(sd, sdi);
        self.commit()
    }

    pub fn snapshot_delete(&mut self, name: &[u8]) -> R<()> {
        self.rw()?;
        let sd = self.snap_dir(false)?.ok_or(ENOENT)?;
        if self.dir_get(sd, name)?.is_none() { return Err(ENOENT); }
        let open: Vec<u64> = self.open.keys().copied().collect();
        for o in open { if self.open.get(&o).copied().unwrap_or(0) > 0 && self.inode(o).map_or(false, |i| i.flags & F_SNAP != 0) { return Err(libc::EBUSY); } }
        self.snap_delete_inner(sd, name)
    }

    pub fn snapshot_list(&mut self) -> R<Vec<SnapInfo>> {
        let Some(sd) = self.snap_dir(false)? else { return Ok(vec![]) };
        self.load_dir(sd)?;
        let ents: Vec<(Vec<u8>, u64)> = self.dirs[&sd].e.iter().filter(|(n, _)| n.as_slice() != b"..").map(|(n, v)| (n.clone(), v.0)).collect();
        let mut out = vec![];
        for (n, ino) in ents {
            let i = self.inode(ino)?;
            out.push(SnapInfo { name: String::from_utf8_lossy(&n).to_string(), created: i.crtime, incomplete: i.flags & F_SNAPBAD != 0 });
        }
        Ok(out)
    }

    /// Text for `sfs snapshot list`.
    pub fn snapshot_report(&mut self) -> R<String> {
        let mut v = self.snapshot_list()?;
        v.sort_by_key(|x| x.created);
        if v.is_empty() { return Ok("no snapshots\n".into()); }
        let mut o = String::new();
        for s in v { o += &format!("{}  {}{}\n", fmt_utc(s.created / 1_000_000_000), s.name, if s.incomplete { "  (incomplete: being cleaned up)" } else { "" }); }
        Ok(o)
    }

    /// At mount: finish what a crash interrupted (a snapshot half-built or half-deleted).
    pub(super) fn snap_recover(&mut self) -> R<()> {
        let Some(sd) = self.snap_dir(false)? else { return Ok(()) };
        self.load_dir(sd)?;
        let ents: Vec<(Vec<u8>, u64)> = self.dirs[&sd].e.iter().filter(|(n, _)| n.as_slice() != b"..").map(|(n, v)| (n.clone(), v.0)).collect();
        let mut changed = false;
        for (n, ino) in ents {
            let bad = !self.is_snap_inode(ino) || self.inode(ino).map_or(true, |i| i.flags & F_SNAPBAD != 0);
            if bad { slog!("sfs: finishing the interrupted snapshot {}", String::from_utf8_lossy(&n)); self.snap_delete_inner(sd, &n)?; changed = true; }
        }
        if changed { self.commit()?; }
        Ok(())
    }
}

/// "YYYY-MM-DD HH:MM:SS UTC" without a time library.
pub fn fmt_utc(t: u64) -> String {
    let (days, rem) = ((t / 86400) as i64, t % 86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", rem / 3600, rem % 3600 / 60, rem % 60)
}
