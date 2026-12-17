//! Volume layer: presents one or more devices as a single array of 4 KiB logical blocks.
//!
//! Levels: single device, RAID 0 (stripe), RAID 1 (mirror), RAID 5 (striped, distributed parity).
//!
//! Every member carries a label (first block and last block) with the volume UUID, level,
//! member index, geometry, a sequence number and a "dirty" flag. Members can be given in any
//! order; the label decides their role. Members whose sequence number lags are *stale* and are
//! treated as failed until rebuilt.
//!
//! Redundancy is checksum-aware: [`Dev::read_ok`] verifies a block against its Merkle checksum
//! and, if that fails, tries other mirror copies / reconstructs from RAID 5 parity, then
//! writes the good data back over the bad copy (self-healing, like ZFS).
//!
//! Physical layout of a member: `[label][ data_blocks … ][ free … ][label copy at last block]`.

use crate::array::{Kid, Node};
use crate::crypt::{self, Crypt};
use crate::engine::{rd, seal_with, sealed_with, wr, HashAlg, BS};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::time::Duration;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};

const BSU: u64 = BS as u64;
const LABEL_MAGIC: u64 = u64::from_le_bytes(*b"SFS_LBL1");
pub const FLAG_DIRTY: u64 = 1;
pub const FLAG_WIB: u64 = 2; // the volume has a write-intent bitmap (label version 5)
pub const FLAG_RESHAPE: u64 = 4; // a RAID 0/5/6 reshape (adding disks) is in progress (label version 6)
pub const FLAG_RS_WIB: u64 = 8; // ... and the volume had a write-intent bitmap that is switched back on afterwards
const WIB_OFF: usize = 512;
const WIB_BYTES: usize = 3072;
const WIB_BITS: u64 = WIB_BYTES as u64 * 8;
const WIPE_BLOCKS: u64 = 256; // 1 MiB at each end is zeroed when formatting a used device
const MAX_MEMBERS: usize = 32;
pub const MAX_NAME: usize = 32;
const BLKDISCARD: libc::c_ulong = 0x1277; // _IO(0x12, 119)

fn other(m: &str) -> io::Error { io::Error::new(io::ErrorKind::Other, m.to_string()) }

/// Every writer of a volume (a read-write mount, scrub, rebuild, label changes, offline trim, snapshot, grow, reshape,
/// mkfs) holds an exclusive advisory lock on each member for as long as it has it open. A second writer is refused instead
/// of silently corrupting the volume (two read-write mounts, `fsck.sfs` or `scrub --repair` under a live mount). Read-only
/// users (`-o ro` mounts, `sfs status`, showing the label) take no lock.
pub(crate) fn lock_exclusive(f: &File, p: &str) -> io::Result<()> {
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 { return Ok(()); }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Err(io::Error::new(io::ErrorKind::ResourceBusy,
            format!("{p}: the volume is in use (mounted read-write, or another sfs command is working on it)")));
    }
    Ok(()) // a file system without flock support: carry on as before
}

/// Is anything holding the volume lock on `p`? (mkfs checks this before it resizes or discards anything.)
pub fn check_unused(p: &str) -> io::Result<()> {
    let Ok(f) = OpenOptions::new().read(true).open(p) else { return Ok(()) }; // missing: will be created
    lock_exclusive(&f, p) // released again when `f` is closed
}

/// Tell the device (or, for an image file, the host file system) that `[off, off+len)` bytes hold nothing worth
/// keeping: BLKDISCARD on a block device (SSD TRIM / NVMe deallocate), hole punching on a regular file.
pub fn discard_range(f: &File, off: u64, len: u64) -> io::Result<()> {
    if len == 0 { return Ok(()); }
    let fd = f.as_raw_fd();
    let rc = if f.metadata()?.file_type().is_block_device() {
        let range = [off, len];
        unsafe { libc::ioctl(fd, BLKDISCARD, range.as_ptr()) }
    } else {
        unsafe { libc::fallocate(fd, libc::FALLOC_FL_KEEP_SIZE | libc::FALLOC_FL_PUNCH_HOLE, off as libc::off_t, len as libc::off_t) }
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Does the kernel say this block device can discard? (sysfs `queue/discard_max_bytes` > 0). Unknown => assume yes.
pub fn blockdev_can_discard(f: &File) -> bool {
    let Ok(md) = f.metadata() else { return true };
    let rdev = md.rdev();
    let (maj, min) = (libc::major(rdev), libc::minor(rdev));
    for rel in ["queue/discard_max_bytes", "../queue/discard_max_bytes"] { // second form: partitions
        if let Ok(t) = std::fs::read_to_string(format!("/sys/dev/block/{maj}:{min}/{rel}")) {
            return t.trim().parse::<u64>().map_or(true, |v| v > 0);
        }
    }
    true
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level { Single, Raid0, Raid1, Raid5, Raid6 }
impl Level {
    fn code(self) -> u64 { match self { Level::Single => 0, Level::Raid0 => 1, Level::Raid1 => 2, Level::Raid5 => 3, Level::Raid6 => 4 } }
    fn from_code(c: u64) -> Option<Level> {
        Some(match c { 0 => Level::Single, 1 => Level::Raid0, 2 => Level::Raid1, 3 => Level::Raid5, 4 => Level::Raid6, _ => return None })
    }
    pub fn name(self) -> &'static str { match self { Level::Single => "single", Level::Raid0 => "raid0", Level::Raid1 => "raid1", Level::Raid5 => "raid5", Level::Raid6 => "raid6" } }
    /// the digit used in names such as "raid50"
    fn digit(self) -> char { match self { Level::Single => '-', Level::Raid0 => '0', Level::Raid1 => '1', Level::Raid5 => '5', Level::Raid6 => '6' } }
    pub fn parse(s: &str) -> Option<Level> {
        Some(match s.to_ascii_lowercase().trim_start_matches("raid") { "0" => Level::Raid0, "1" => Level::Raid1, "5" => Level::Raid5, "6" => Level::Raid6, "single" | "" => Level::Single, _ => return None })
    }
    pub fn min_members(self) -> usize { match self { Level::Single => 1, Level::Raid0 | Level::Raid1 => 2, Level::Raid5 => 3, Level::Raid6 => 4 } }
    /// how many members (or inner groups) may be lost
    pub fn tolerance(self, n: usize) -> usize { match self { Level::Single | Level::Raid0 => 0, Level::Raid1 => n - 1, Level::Raid5 => 1, Level::Raid6 => 2 } }
    pub fn striped(self) -> bool { matches!(self, Level::Raid0 | Level::Raid5 | Level::Raid6) }
}
/// Parse a `--raid` argument: a single level ("0", "1", "5", "6") or a nested code of two digits, **inner then outer**
/// as in the usual names: "10" = RAID 1 groups striped (stripe of mirrors), "50" = RAID 5 groups striped,
/// "51" = RAID 5 groups mirrored, "60", "61", "15", "16", ... Returns (outer level, inner level if nested).
pub fn parse_raid(s: &str) -> Option<(Level, Option<Level>)> {
    let t = s.to_ascii_lowercase(); let t = t.trim_start_matches("raid");
    if t.len() == 2 && t.chars().all(|c| c.is_ascii_digit()) {
        let (i, o) = (Level::parse(&t[0..1])?, Level::parse(&t[1..2])?);
        if !matches!(i, Level::Raid1 | Level::Raid5 | Level::Raid6) { return None; }
        return Some((o, Some(i)));
    }
    Level::parse(t).map(|l| (l, None))
}

#[derive(Clone, Debug)]
pub struct Label {
    pub uuid: [u8; 16], pub level: Level, pub n: u8, pub index: u8,
    pub chunk: u64, pub data_blocks: u64, pub seq: u64, pub flags: u64,
    pub hash: HashAlg, // checksum algorithm of the filesystem on this volume
    pub inner: Level, pub gsize: u8, // nested volumes: level and size of each inner group (gsize 0 = flat volume)
    pub name: String, // user-chosen volume name ("" = none): lets every command refer to the volume by name
    pub bm: Vec<u8>, // write-intent bitmap (version 5 labels only; empty otherwise)
    pub rs_old_n: u8, pub rs_rows: u64, // reshape in progress (version 6): member count before it started, and rows already converted
}
impl Label {
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        wr(&mut b, 0, LABEL_MAGIC);
        // version 2 = SHA3-256 volumes (readable by 0.4.x); 3 adds the hash field; 4 adds nested groups (older builds refuse it)
        let wib = self.flags & FLAG_WIB != 0;
        let rs = self.flags & FLAG_RESHAPE != 0;
        wr(&mut b, 8, if rs { 6 } else if wib { 5 } else if self.gsize > 0 { 4 } else if self.hash == HashAlg::Sha3 { 2 } else { 3 });
        wr(&mut b, 128, self.hash.code());
        if rs { wr(&mut b, 152, self.rs_old_n as u64); wr(&mut b, 160, self.rs_rows); }
        if self.gsize > 0 || wib || rs { wr(&mut b, 136, self.inner.code()); wr(&mut b, 144, self.gsize as u64); }
        if wib && self.bm.len() == WIB_BYTES { b[WIB_OFF..WIB_OFF + WIB_BYTES].copy_from_slice(&self.bm); }
        b[16..32].copy_from_slice(&self.uuid);
        wr(&mut b, 32, self.level.code()); wr(&mut b, 40, self.n as u64); wr(&mut b, 48, self.index as u64);
        wr(&mut b, 56, self.chunk); wr(&mut b, 64, self.data_blocks); wr(&mut b, 72, self.seq); wr(&mut b, 80, self.flags);
        wr(&mut b, 88, self.name.len() as u64); b[96..96 + self.name.len()].copy_from_slice(self.name.as_bytes());
        seal_with(HashAlg::Sha3, &mut b); // labels are always SHA3-256 so they can be read before the algorithm is known
        b
    }
    fn decode(b: &[u8]) -> Option<Label> {
        if rd(b, 0) != LABEL_MAGIC || !matches!(rd(b, 8), 2 | 3 | 4 | 5 | 6) || !sealed_with(HashAlg::Sha3, b) { return None; }
        let ver = rd(b, 8);
        let hash = if ver >= 3 { HashAlg::from_code(rd(b, 128))? } else { HashAlg::Sha3 };
        let (inner, gsize) = if ver >= 4 { (Level::from_code(rd(b, 136))?, rd(b, 144)) } else { (Level::Single, 0) };
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&b[16..32]);
        let nl = rd(b, 88) as usize;
        if nl > MAX_NAME { return None; }
        let name = String::from_utf8(b[96..96 + nl].to_vec()).ok()?;
        let n = rd(b, 40);
        if n == 0 || n as usize > MAX_MEMBERS || rd(b, 48) >= n { return None; }
        if gsize > 0 && (gsize > n || n % gsize != 0) { return None; }
        Some(Label { uuid, level: Level::from_code(rd(b, 32))?, n: n as u8, index: rd(b, 48) as u8,
            chunk: rd(b, 56).max(1), data_blocks: rd(b, 64), seq: rd(b, 72), flags: rd(b, 80), hash, inner, gsize: gsize as u8, name,
            bm: if ver >= 5 { b[WIB_OFF..WIB_OFF + WIB_BYTES].to_vec() } else { vec![] },
            rs_old_n: if ver >= 6 { rd(b, 152) as u8 } else { 0 }, rs_rows: if ver >= 6 { rd(b, 160) } else { 0 } })
    }
    /// "raid5", or for nested volumes "raid50" (inner level digit first, outer second)
    pub fn kind(&self) -> String {
        if self.gsize == 0 { self.level.name().to_string() } else { format!("raid{}{}", self.inner.digit(), self.level.digit()) }
    }
    pub fn inner_opt(&self) -> Option<(Level, usize)> { if self.gsize > 0 { Some((self.inner, self.gsize as usize)) } else { None } }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St { Ok, Missing, Stale, Failed }

pub struct Volume {
    files: Vec<Option<File>>,
    pub paths: Vec<String>,
    nblocks: Vec<u64>,
    state: Vec<Cell<St>>,
    pub label: Label,
    pub n: usize,
    pub level: Level, // outer level
    pub inner: Option<(Level, usize)>, // nested: (level, disks) of each inner group
    pub chunk: u64,
    pub data_blocks: u64,
    pub logical: u64,
    top: Node,
    failed: Cell<u64>,
    epoch: Cell<u64>, // counts member failures (writers use it to see that a failure happened under them)
    seq: Cell<u64>,
    dirty: Cell<bool>,
    pub healed: Cell<u64>,
    pub heal_enabled: Cell<bool>,
    pub dirty_at_open: bool,
    all_blockdev: bool, // every member is a real block device: scans may read them in parallel
    discard_off: Cell<bool>, // set when a device refused a discard: stop trying
    rb: RefCell<Option<Rb>>, // online rebuild in progress (see rb_begin)
    wib: RefCell<Option<Wib>>, // write-intent bitmap (parity volumes created with one)
}

/// Write-intent bitmap. One bit per region of the volume's logical address space, set (and made durable in every
/// member's label) BEFORE the first write into the region, cleared after a commit has made everything durable. After an
/// unclean shutdown only the marked regions are parity-resynchronised instead of the whole array.
pub struct Wib { bits: Vec<u8>, age: Vec<u32>, epoch: u32, gran: u64, last_mark: std::time::Instant }
impl Wib {
    fn new(logical: u64, bits: Option<&[u8]>) -> Wib {
        let gran = ((logical + WIB_BITS - 1) / WIB_BITS).max(256).div_ceil(256) * 256;
        Wib { bits: bits.map_or(vec![0; WIB_BYTES], |b| b.to_vec()), age: vec![0; WIB_BITS as usize], epoch: 1, gran, last_mark: std::time::Instant::now() }
    }
    fn get(&self, b: u64) -> bool { self.bits[(b / 8) as usize] >> (b % 8) & 1 == 1 }
    fn set(&mut self, b: u64) { self.bits[(b / 8) as usize] |= 1 << (b % 8); }
    fn clear(&mut self, b: u64) { self.bits[(b / 8) as usize] &= !(1 << (b % 8)); }
    fn count(&self) -> u64 { self.bits.iter().map(|x| x.count_ones() as u64).sum() }
}

/// An online rebuild of one member. The member stays "failed" (so it is neither read nor written by the array code)
/// until every granule of it has been reconstructed. Writes that reach the member's siblings while the rebuild runs
/// mark the matching granules dirty again, and the sweep repeats until none is left; the final check happens under
/// the filesystem lock, so nothing can slip in between "no dirty granule" and "member online".
pub struct Rb { m: usize, j: usize, gran: u64, kid_blocks: u64, peers: u64, dirty: Vec<u64>, left: u64, total: u64,
    cursor: u64, pub path: String, pub started: std::time::Instant, pub passes: u64 }
impl Rb {
    fn mark(&mut self, k: u64, nb: u64) {
        if nb == 0 { return; }
        for g in k / self.gran..=((k + nb - 1) / self.gran).min(self.total.saturating_sub(1)) {
            let (w, b) = ((g / 64) as usize, g % 64);
            if self.dirty[w] >> b & 1 == 0 { self.dirty[w] |= 1 << b; self.left += 1; }
        }
    }
    fn next(&mut self) -> Option<u64> {
        if self.left == 0 { return None; }
        let nw = self.dirty.len() as u64;
        let mut w = self.cursor / 64 % nw.max(1);
        for _ in 0..=nw {
            let word = self.dirty[w as usize];
            if word != 0 { let g = w * 64 + word.trailing_zeros() as u64; self.cursor = g; return Some(g); }
            w = (w + 1) % nw;
            if w == 0 { self.passes += 1; }
        }
        None
    }
}
pub enum RbStep { Running, Done }

fn build_tree(level: Level, inner: Option<(Level, usize)>, n: usize, chunk: u64, data_blocks: u64) -> Node {
    match inner {
        None => Node::new(level, chunk, (0..n).map(Kid::Disk).collect(), data_blocks),
        Some((il, gs)) => {
            let kids: Vec<Kid> = (0..n / gs).map(|g| Kid::Grp(Node::new(il, chunk, (g * gs..(g + 1) * gs).map(Kid::Disk).collect(), data_blocks))).collect();
            let gl = match &kids[0] { Kid::Grp(g) => g.logical, _ => unreachable!() };
            Node::new(level, chunk, kids, gl)
        }
    }
}

impl Volume {
    fn with_blockdev_flag(mut self) -> Volume {
        self.all_blockdev = self.files.iter().all(|f| f.as_ref().map_or(false, |f| f.metadata().map_or(false, |m| m.file_type().is_block_device())));
        self
    }
    fn dev_blocks(f: &File) -> io::Result<u64> { let mut r = f; Ok(r.seek(SeekFrom::End(0))? / BSU) }

    // ---------------------------------------------------------------- create / open
    /// Format the members as one volume (labels only; the caller lays the filesystem on top).
    /// `inner`: Some((level, disks per group)) makes a nested volume: the devices are cut into groups of that size
    /// (in the order given), each group is built with the inner level, and `level` combines the groups.
    pub fn create(paths: &[String], level: Level, inner: Option<(Level, usize)>, chunk: u64, wipe: bool, name: &str, hash: HashAlg) -> io::Result<Volume> {
        if !name.is_empty() && !valid_name(name) { return Err(other("invalid volume name")); }
        let n = paths.len();
        if n > MAX_MEMBERS { return Err(other(&format!("at most {MAX_MEMBERS} devices per volume"))); }
        match inner {
            None => if n < level.min_members() || (level == Level::Single && n != 1) {
                return Err(other(&format!("{} needs {} device(s){}", level.name(), level.min_members(),
                    if level == Level::Single { " exactly" } else { " or more" })));
            },
            Some((il, gs)) => {
                if !matches!(il, Level::Raid1 | Level::Raid5 | Level::Raid6) { return Err(other("inner groups must be raid1, raid5 or raid6")); }
                if !matches!(level, Level::Raid0 | Level::Raid1 | Level::Raid5 | Level::Raid6) { return Err(other("the outer level must be raid0, raid1, raid5 or raid6")); }
                if gs < il.min_members() { return Err(other(&format!("{} groups need at least {} devices each", il.name(), il.min_members()))); }
                if n % gs != 0 { return Err(other(&format!("{n} devices cannot be split into groups of {gs}"))); }
                if n / gs < level.min_members() { return Err(other(&format!("{} over groups needs at least {} groups ({} devices of {gs} per group)", level.name(), level.min_members(), level.min_members() * gs))); }
            }
        }
        let mut files = vec![];
        let mut nblocks = vec![];
        for p in paths {
            let f = OpenOptions::new().read(true).write(true).open(p)?;
            lock_exclusive(&f, p)?;
            nblocks.push(Self::dev_blocks(&f)?);
            files.push(Some(f));
        }
        let minb = *nblocks.iter().min().unwrap();
        if minb < 4096 { return Err(other("every device must be at least 16 MiB")); }
        let mut data_blocks = minb - 2;
        if level.striped() || inner.map_or(false, |(il, _)| il.striped()) { data_blocks = data_blocks / chunk * chunk; }
        if data_blocks == 0 { return Err(other("chunk size larger than the device")); }
        let mut uuid = [0u8; 16];
        crypt::random(&mut uuid);
        let label = Label { uuid, level, n: n as u8, index: 0, chunk, data_blocks, seq: 1, flags: 0, hash,
            inner: inner.map_or(Level::Single, |x| x.0), gsize: inner.map_or(0, |x| x.1 as u8), name: name.to_string(), bm: vec![], rs_old_n: 0, rs_rows: 0 };
        crate::engine::set_hash(hash);
        if wipe {
            let z = vec![0u8; (WIPE_BLOCKS * BSU) as usize];
            for (f, nb) in files.iter().zip(&nblocks) {
                let f = f.as_ref().unwrap();
                f.write_all_at(&z, 0)?;
                f.write_all_at(&z, (nb - WIPE_BLOCKS) * BSU)?;
            }
        }
        let top = build_tree(level, inner, n, chunk, data_blocks);
        let v = Volume {
            state: (0..n).map(|_| Cell::new(St::Ok)).collect(), files, paths: paths.to_vec(), nblocks, label,
            n, level, inner, chunk, data_blocks, logical: top.logical, top,
            failed: Cell::new(0), epoch: Cell::new(0), seq: Cell::new(1), dirty: Cell::new(false), healed: Cell::new(0),
            heal_enabled: Cell::new(true), dirty_at_open: false, all_blockdev: false, discard_off: Cell::new(false), rb: RefCell::new(None), wib: RefCell::new(None),
        };
        for m in 0..n { v.put_label(m)?; }
        v.sync()?;
        Ok(v.with_blockdev_flag())
    }

    fn read_label(f: &File) -> Option<Label> {
        let mut b = vec![0u8; BS];
        if f.read_exact_at(&mut b, 0).ok().and_then(|_| Label::decode(&b)).is_some() { return Label::decode(&b); }
        let nb = Self::dev_blocks(f).ok()?;
        if nb < 2 { return None; }
        f.read_exact_at(&mut b, (nb - 1) * BSU).ok()?;
        Label::decode(&b)
    }

    /// Both copies of a member's label (front and end), those that are valid.
    fn read_labels_both(f: &File) -> Vec<Label> {
        let mut out = vec![];
        let mut b = vec![0u8; BS];
        if f.read_exact_at(&mut b, 0).is_ok() { if let Some(l) = Label::decode(&b) { out.push(l); } }
        if let Ok(nb) = Self::dev_blocks(f) { if nb >= 2 && f.read_exact_at(&mut b, (nb - 1) * BSU).is_ok() { if let Some(l) = Label::decode(&b) { out.push(l); } } }
        out
    }

    /// Assemble a volume from member devices (any order). Missing/stale members are tolerated
    /// only if `allow_degraded` and the redundancy is enough.
    pub fn open(paths: &[String], allow_degraded: bool, readonly: bool) -> io::Result<Volume> { Self::open_ex(paths, allow_degraded, readonly, false) }

    /// `reshaping`: open a volume whose RAID 0/5/6 reshape was interrupted (and ONLY such a volume), to resume it.
    pub fn open_ex(paths: &[String], allow_degraded: bool, readonly: bool, reshaping: bool) -> io::Result<Volume> {
        let mut found: Vec<(String, File, Label)> = vec![];
        for p in paths {
            let f = OpenOptions::new().read(true).write(!readonly).open(p)
                .map_err(|e| io::Error::new(e.kind(), format!("{p}: {e}")))?;
            if !readonly { lock_exclusive(&f, p)?; }
            let l = match Self::read_label(&f) {
                Some(l) => l,
                None => {
                    let mut b = vec![0u8; BS];
                    let old = f.read_exact_at(&mut b, 0).is_ok() && rd(&b, 0) == LABEL_MAGIC && rd(&b, 8) == 1;
                    return Err(other(&if old {
                        format!("{p}: this volume was created by SFS 0.3.x (format 3, xxh3 checksums). This release uses format 4 (256-bit cryptographic checksums) and cannot open it: \
mount it with the old release, copy the data off, then re-create the volume")
                    } else { format!("{p}: not an SFS volume member (no valid label)") }));
                }
            };
            found.push((p.clone(), f, l));
        }
        if found.is_empty() { return Err(other("no devices given")); }
        if found.iter().any(|x| x.2.uuid != found[0].2.uuid) { return Err(other("the given devices belong to different SFS volumes")); }
        let maxseq = found.iter().map(|x| x.2.seq).max().unwrap();
        // the newest label wins; if a grow was interrupted half-way, members disagree about the size: the smaller one is valid on all
        let t = found.iter().filter(|x| x.2.seq == maxseq).map(|x| x.2.clone()).min_by_key(|l| l.data_blocks).unwrap();
        let n = t.n as usize;
        for (p, _, l) in &found {
            // current members agree on the volume's layout (the size may differ after an interrupted grow); anything else,
            // or a member index beyond the volume, is damage or forgery (it used to index out of bounds and panic)
            if l.index >= t.n || (l.seq == maxseq && (l.n, l.level, l.chunk, l.inner, l.gsize, l.hash) != (t.n, t.level, t.chunk, t.inner, t.gsize, t.hash)) {
                return Err(other(&format!("{p}: label disagrees with the other members about the volume's layout")));
            }
        }
        if t.flags & FLAG_RESHAPE != 0 && !reshaping {
            return Err(other(&format!("a reshape of this volume (adding disks to {}) was interrupted at row {}: finish it with `sfs reshape --resume NAME` (all {} member devices must be present)", t.kind(), t.rs_rows, n)));
        }
        if reshaping && t.flags & FLAG_RESHAPE == 0 { return Err(other("this volume is not in the middle of a reshape")); }
        let mut files: Vec<Option<File>> = (0..n).map(|_| None).collect();
        let mut pathv = vec!["<missing>".to_string(); n];
        let mut nblocks = vec![0u64; n];
        let mut state: Vec<Cell<St>> = (0..n).map(|_| Cell::new(St::Missing)).collect();
        let mut dirty_open = false;
        for (p, f, l) in found {
            let i = l.index as usize;
            if files[i].is_some() { return Err(other(&format!("{p}: duplicate member index {i}"))); }
            nblocks[i] = Self::dev_blocks(&f)?;
            if nblocks[i] < t.data_blocks + 2 { return Err(other(&format!("{p}: device is smaller than the volume expects"))); }
            if l.seq < maxseq && !reshaping { state[i] = Cell::new(St::Stale); } else { state[i] = Cell::new(St::Ok); dirty_open |= l.flags & FLAG_DIRTY != 0; }
            files[i] = Some(f);
            pathv[i] = p;
        }
        let mut mask = 0u64;
        for i in 0..n { if state[i].get() != St::Ok { mask |= 1 << i; } }
        let inner = t.inner_opt();
        let top = build_tree(t.level, inner, n, t.chunk, t.data_blocks);
        let v = Volume {
            files, paths: pathv, nblocks, state, label: t.clone(), n, level: t.level, inner, chunk: t.chunk, data_blocks: t.data_blocks,
            logical: top.logical, top, failed: Cell::new(mask), epoch: Cell::new(0), seq: Cell::new(maxseq),
            dirty: Cell::new(false), healed: Cell::new(0), heal_enabled: Cell::new(true), dirty_at_open: dirty_open, all_blockdev: false, discard_off: Cell::new(false), rb: RefCell::new(None), wib: RefCell::new(None),
        };
        v.settle_groups();
        crate::engine::set_hash(t.hash);
        if t.flags & FLAG_WIB != 0 && v.top.has_parity() {
            // union of every current member's bitmap (both label copies): a superset is always safe
            let mut bm = vec![0u8; WIB_BYTES];
            for i in 0..n { if state_ok_at(&v, i) { if let Some(f) = v.files[i].as_ref() { for l in Self::read_labels_both(f) { for (x, y) in bm.iter_mut().zip(l.bm.iter()) { *x |= *y; } } } } }
            *v.wib.borrow_mut() = Some(Wib::new(v.logical, Some(&bm)));
        }
        let nfail = v.nfailed();
        if !v.top.alive(&v) {
            return Err(other(&format!("{} of {} members are missing or stale; {} cannot be assembled from what is left",
                nfail, n, t.kind())));
        }
        if nfail > 0 && !allow_degraded {
            let names: Vec<String> = (0..n).filter(|i| v.failed.get() >> i & 1 == 1).map(|i| i.to_string()).collect();
            return Err(other(&format!("volume is DEGRADED (member(s) {} missing/stale); mount with --degraded, or run `sfs rebuild`", names.join(","))));
        }
        if nfail > 0 { slog!("sfs: WARNING: volume is running DEGRADED ({} of {} members unavailable)", nfail, n); }
        Ok(v.with_blockdev_flag())
    }

    // ---------------------------------------------------------------- labels / state
    fn put_label(&self, m: usize) -> io::Result<()> {
        let f = self.files[m].as_ref().ok_or_else(|| other("no such member"))?;
        let (wf, bm) = match self.wib.borrow().as_ref() { Some(w) => (FLAG_WIB, w.bits.clone()), None => (0, vec![]) };
        let l = Label { index: m as u8, seq: self.seq.get(), flags: (if self.dirty.get() { FLAG_DIRTY } else { 0 }) | wf | (self.label.flags & (FLAG_RESHAPE | FLAG_RS_WIB)), bm, ..self.label.clone() };
        let b = l.encode();
        f.write_all_at(&b, 0)?;
        f.write_all_at(&b, (self.nblocks[m] - 1) * BSU)
    }
    fn write_labels(&self) -> io::Result<()> {
        for m in 0..self.n { if !self.is_failed(m) { self.put_label(m)?; } }
        self.sync()
    }
    /// Rename (or clear, with "") the volume. Rewrites the label on every online member.
    pub fn set_name(&mut self, name: &str) -> io::Result<()> {
        if !name.is_empty() && !valid_name(name) { return Err(other("invalid volume name")); }
        self.label.name = name.to_string();
        self.write_labels()
    }
    /// Called when mounting with members missing: advance the generation on the survivors so a
    /// member that reappears later is recognised as stale instead of being trusted.
    pub fn note_degraded_mount(&self) -> io::Result<()> {
        if self.nfailed() > 0 { self.seq.set(self.seq.get() + 1); self.write_labels()?; }
        Ok(())
    }
    pub fn set_dirty(&self, d: bool) -> io::Result<()> {
        self.dirty.set(d);
        if !d { if let Some(w) = self.wib.borrow_mut().as_mut() { w.bits.iter_mut().for_each(|x| *x = 0); } } // clean unmount: nothing is in flight
        self.write_labels()
    }

    fn is_failed(&self, m: usize) -> bool { self.failed.get() >> m & 1 == 1 || self.files[m].is_none() }
    pub fn failed_count(&self) -> usize { self.nfailed() }
    pub fn all_blockdev(&self) -> bool { self.all_blockdev }
    /// Does any part of the volume use parity (RAID 5/6)?
    pub fn has_parity(&self) -> bool { self.top.has_parity() }
    pub fn is_nested(&self) -> bool { self.inner.is_some() }
    fn nfailed(&self) -> usize { self.failed.get().count_ones() as usize }

    /// An inner group that has lost more members than it can tolerate is dead: its surviving disks stop receiving
    /// writes (the outer level carries on without the group), so they are out of date from now on. Mark them stale.
    fn settle_groups(&self) {
        for (j, kid) in self.top.kids.iter().enumerate() {
            if let Kid::Grp(g) = kid {
                if g.alive(self) { continue; }
                let mut ds = vec![];
                g.disks(&mut ds);
                for d in ds {
                    if self.failed.get() >> d & 1 == 0 && self.files[d].is_some() {
                        self.failed.set(self.failed.get() | 1 << d);
                        self.state[d].set(St::Stale);
                        self.epoch.set(self.epoch.get() + 1);
                        slog!("sfs: group {j} lost too many members: member {d} ({}) is now out of date until the group is rebuilt", self.paths[d]);
                    }
                }
            }
        }
    }
    fn fail(&self, m: usize, why: &str) {
        if self.failed.get() >> m & 1 == 1 { return; }
        self.failed.set(self.failed.get() | 1 << m);
        self.state[m].set(St::Failed);
        self.epoch.set(self.epoch.get() + 1);
        slog!("sfs: member {m} ({}) FAILED: {why}; volume is now DEGRADED", self.paths[m]);
        self.settle_groups();
        self.seq.set(self.seq.get() + 1);
        for i in 0..self.n { if !self.is_failed(i) { let _ = self.put_label(i); } } // best effort
    }

    // ---------------------------------------------------------------- disk primitives (used by the redundancy tree)
    pub(crate) fn disk_failed(&self, d: usize) -> bool { self.is_failed(d) }
    pub(crate) fn epoch(&self) -> u64 { self.epoch.get() }
    pub(crate) fn bump_healed(&self) { self.healed.set(self.healed.get() + 1); }
    pub(crate) fn raw_file(&self, d: usize) -> Option<&File> { self.files[d].as_ref() }
    pub(crate) fn fail_disk(&self, d: usize, why: &str) { self.fail(d, why) }
    /// Read `nb` blocks at block `k` of disk `d` (the disk's data area starts after its label block).
    pub(crate) fn dread(&self, d: usize, k: u64, nb: usize) -> io::Result<Vec<u8>> {
        if self.is_failed(d) { return Err(other("member unavailable")); }
        let mut b = vec![0u8; nb * BS];
        match self.files[d].as_ref().unwrap().read_exact_at(&mut b, (1 + k) * BSU) {
            Ok(()) => Ok(b),
            Err(e) => { self.fail(d, &e.to_string()); Err(e) }
        }
    }
    pub(crate) fn dwrite(&self, d: usize, k: u64, buf: &[u8]) -> io::Result<()> {
        if let Ok(mut g) = self.rb.try_borrow_mut() {
            if let Some(r) = g.as_mut() { if r.peers >> d & 1 == 1 { r.mark(k, (buf.len() / BS) as u64); } }
        }
        if self.is_failed(d) { return Err(other("member unavailable")); }
        match self.files[d].as_ref().unwrap().write_all_at(buf, (1 + k) * BSU) {
            Ok(()) => Ok(()),
            Err(e) => { self.fail(d, &e.to_string()); Err(e) }
        }
    }
    pub(crate) fn ddiscard(&self, d: usize, k: u64, nb: u64) -> io::Result<()> {
        if self.is_failed(d) { return Ok(()); }
        discard_range(self.files[d].as_ref().unwrap(), (1 + k) * BSU, nb * BSU)
    }

    // ---------------------------------------------------------------- discard (TRIM)
    /// Can this volume pass discards down to its devices at all?
    /// Parity arrays (RAID 5/6, also as inner groups or the outer level) never do: after a discard a device may
    /// return different data each time it is read, and parity computed over such blocks would be wrong (Linux md
    /// refuses for the same reason). Other levels are safe because SFS never reads a block it has not written.
    pub fn discard_capable(&self) -> bool {
        if self.top.has_parity() || self.discard_off.get() { return false; }
        self.files.iter().flatten().all(|f| {
            !f.metadata().map_or(false, |m| m.file_type().is_block_device()) || blockdev_can_discard(f)
        })
    }
    /// Discard `n` logical blocks starting at `a`. The caller guarantees that nothing in the range is in use.
    pub fn discard(&self, a: u64, n: u64) -> io::Result<()> {
        if n == 0 || !self.discard_capable() { return Ok(()); }
        self.check(a, n)?;
        let r = self.top.discard(self, a, n);
        if let Err(e) = &r {
            slog!("sfs: discard failed ({e}); discarding is switched off for this mount");
            self.discard_off.set(true);
        }
        r
    }

    // ---------------------------------------------------------------- block API
    fn check(&self, a: u64, nblk: u64) -> io::Result<()> {
        if a + nblk > self.logical { Err(io::Error::new(io::ErrorKind::InvalidInput, "block out of range")) } else { Ok(()) }
    }
    pub fn read(&self, a: u64) -> io::Result<Vec<u8>> { self.top.read(self, a) }
    /// Number of independent ways to obtain block `a` (used for checksum-driven recovery).
    pub fn candidates(&self, a: u64) -> usize { self.top.candidates(self, a) }
    pub fn read_candidate(&self, a: u64, i: usize) -> io::Result<Vec<u8>> { self.top.read_candidate(self, a, i) }
    /// Overwrite one bad copy with known-good (raw, i.e. still-encrypted) content.
    pub fn heal(&self, a: u64, i: usize, good: &[u8]) { self.top.heal(self, a, i, good) }
    pub fn write(&self, a: u64, buf: &[u8]) -> io::Result<()> { self.wib_mark(a, (buf.len() / BS) as u64)?; self.top.write(self, a, buf) }
    pub fn read_range(&self, a: u64, nblk: u64) -> io::Result<Vec<u8>> { self.top.read_range(self, a, nblk) }
    /// Write consecutive blocks; parity arrays handle full stripes without reading.
    pub fn write_range(&self, a: u64, buf: &[u8]) -> io::Result<()> { self.wib_mark(a, (buf.len() / BS) as u64)?; self.top.write_range(self, a, buf) }

    pub fn sync(&self) -> io::Result<()> {
        let mut any = false;
        for m in 0..self.n {
            if self.is_failed(m) { continue; }
            match self.files[m].as_ref().unwrap().sync_all() { Ok(()) => any = true, Err(e) => self.fail(m, &e.to_string()) }
        }
        if any { Ok(()) } else { Err(other("sync failed on every member")) }
    }

    // ---------------------------------------------------------------- redundancy maintenance
    /// Recompute all parity from the data (the optional full initialisation, and recovery after an unclean shutdown).
    /// Returns the number of stripe units that had to be corrected.
    pub fn resync_parity(&self) -> io::Result<u64> {
        let fixed = self.top.verify(self, true, &|_| true)?; // every position of every stripe
        self.sync()?;
        Ok(fixed)
    }
    /// Count (and with `repair`, fix) inconsistencies between redundant copies. `used(block)` says whether the
    /// filesystem references a logical block: mirrors are only compared there, because unreferenced space (e.g.
    /// leftovers from whatever was on the disks before) is never read and legitimately differs. Parity is
    /// judged only at positions that hold referenced blocks.
    pub fn verify_redundancy(&self, repair: bool, used: &dyn Fn(u64) -> bool) -> io::Result<u64> {
        let bad = self.top.verify(self, repair, used)?;
        if repair { self.sync()?; }
        Ok(bad)
    }

    /// Replace failed/stale/missing members with `new_paths` (assigned in member order) and reconstruct their contents.
    /// A disk is rebuilt from the redundancy of its own group (or of the whole volume when flat). If a whole inner group
    /// has died, it is rebuilt from the outer level, which needs a device for every member of the group that has no
    /// usable disk; out-of-date but present members of a dead group are resynchronised in place.
    pub fn rebuild_into(&mut self, new_paths: &[String]) -> io::Result<Vec<usize>> {
        if !self.top.redundant() { return Err(other("this level has no redundancy to rebuild from")); }
        let failed: Vec<usize> = (0..self.n).filter(|&i| self.is_failed(i)).collect();
        if failed.is_empty() { return Err(other("no failed member: nothing to rebuild")); }
        // groups that are dead (lost more than they tolerate): rebuilt from the outer level as a whole
        let mut group_of: Vec<Option<usize>> = vec![None; self.n];
        let mut dead_groups: Vec<usize> = vec![];
        for (j, kid) in self.top.kids.iter().enumerate() {
            if let Kid::Grp(g) = kid {
                let mut ds = vec![]; g.disks(&mut ds);
                for &d in &ds { group_of[d] = Some(j); }
                if !g.alive(self) { dead_groups.push(j); }
            }
        }
        let in_place: Vec<usize> = failed.iter().copied().filter(|&m| self.files[m].is_some() && self.state[m].get() == St::Stale
            && group_of[m].map_or(false, |g| dead_groups.contains(&g))).collect();
        let needy: Vec<usize> = failed.iter().copied().filter(|m| !in_place.contains(m)).collect();
        if new_paths.is_empty() && needy.len() > 0 { return Err(other("give the replacement device(s) to rebuild onto")); }
        if new_paths.len() > needy.len() { return Err(other(&format!("{} replacement device(s) given but only {} member(s) need replacing", new_paths.len(), needy.len()))); }
        let assign: Vec<(usize, &String)> = needy.iter().copied().zip(new_paths.iter()).collect();
        // can every assigned disk (and every dead group) actually be rebuilt?
        for &(m, _) in &assign {
            let (node, _) = self.top.parent_of(m).unwrap();
            let contentless = node.kids.iter().filter(|k| !k.alive(self)).count();
            if contentless <= node.level.tolerance(node.kids.len()) { continue; }
            let g = group_of[m].filter(|g| dead_groups.contains(g));
            let Some(g) = g else { return Err(other("too many members of the volume are lost to rebuild")) };
            let Kid::Grp(gn) = &self.top.kids[g] else { unreachable!() };
            let mut ds = vec![]; gn.disks(&mut ds);
            let unserved = ds.iter().filter(|&&d| self.is_failed(d) && !in_place.contains(&d) && !assign.iter().any(|a| a.0 == d)).count();
            if unserved > 0 { return Err(other(&format!("group {g} has lost more members than it can reconstruct itself; it is rebuilt from the other groups, which needs a replacement device for each of its {} lost member(s) ({} more needed)", ds.iter().filter(|&&d| self.is_failed(d) && !in_place.contains(&d)).count(), unserved))); }
        }
        // open and attach the new devices (still counted as failed until their data is in place)
        let mut seen: Vec<(u64, u64)> = vec![];
        for (i, ff) in self.files.iter().enumerate() {
            if let Some(ff) = ff { if !self.is_failed(i) { let o = ff.metadata()?; seen.push((o.dev(), o.ino())); } }
        }
        let mut attached: Vec<(usize, File, u64, String)> = vec![];
        for &(m, p) in &assign {
            let f = OpenOptions::new().read(true).write(true).open(p)?;
            let md = f.metadata()?;
            if seen.contains(&(md.dev(), md.ino())) { return Err(other(&format!("{p}: that device is already an active member (or given twice)"))); }
            if !self.holds(&md) { lock_exclusive(&f, p)?; } // (an out-of-date member of ours is locked already)
            seen.push((md.dev(), md.ino()));
            let nb = Self::dev_blocks(&f)?;
            if nb < self.data_blocks + 2 { return Err(other(&format!("{p}: replacement device is too small"))); }
            attached.push((m, f, nb, p.clone()));
        }
        for (m, f, nb, p) in attached {
            slog!("sfs: member {m} will be rebuilt onto {p}");
            self.files[m] = Some(f);
            self.paths[m] = p;
            self.nblocks[m] = nb;
        }
        let mut rebuilt: Vec<usize> = vec![];
        // phase A: disks whose own group (or the flat volume) can reconstruct them
        for &(m, _) in &assign {
            let (node, j) = self.top.parent_of(m).unwrap();
            let contentless = node.kids.iter().filter(|k| !k.alive(self)).count();
            if contentless > node.level.tolerance(node.kids.len()) { continue; }
            let step = if node.level == Level::Raid1 { 256 } else { node.chunk };
            let mut k = 0;
            while k < node.kid_blocks {
                let n = step.min(node.kid_blocks - k);
                let data = node.kid_range(self, j, k, n)?;
                self.files[m].as_ref().unwrap().write_all_at(&data, (1 + k) * BSU)?;
                k += n;
            }
            self.files[m].as_ref().unwrap().sync_all()?;
            self.failed.set(self.failed.get() & !(1 << m));
            self.state[m].set(St::Ok);
            rebuilt.push(m);
        }
        // phase B: dead groups, rebuilt from the outer level
        for &g in &dead_groups {
            let Kid::Grp(gn) = &self.top.kids[g] else { unreachable!() };
            let mut ds = vec![]; gn.disks(&mut ds);
            if ds.iter().any(|&d| self.files[d].is_none()) { continue; }
            if ds.iter().any(|&d| self.is_failed(d) && !in_place.contains(&d) && !rebuilt.contains(&d) && !assign.iter().any(|a| a.0 == d)) { continue; }
            for &d in &ds { self.failed.set(self.failed.get() & !(1 << d)); self.state[d].set(St::Ok); } // empty, but writable again
            let unit = if self.top.level == Level::Raid1 { 256 } else { self.top.chunk };
            let row = if gn.has_parity() { gn.chunk * (ds.len() as u64 - 1) } else { 256 }; // blocks per full stripe of the group
            let batch = ((row + unit - 1) / unit).max(1) * unit;
            let mut k = 0;
            while k < gn.logical {
                let nb = batch.min(gn.logical - k);
                let mut buf = Vec::with_capacity(nb as usize * BS);
                let mut off = 0;
                while off < nb { let n = unit.min(nb - off); buf.extend_from_slice(&self.top.kid_range(self, g, k + off, n)?); off += n; }
                gn.write_range(self, k, &buf)?;
                k += nb;
            }
            for &d in &ds { self.files[d].as_ref().unwrap().sync_all()?; }
            for &d in &ds { if !rebuilt.contains(&d) { rebuilt.push(d); } }
        }
        if rebuilt.is_empty() { return Err(other("nothing could be rebuilt")); }
        self.seq.set(self.seq.get() + 1);
        self.dirty.set(false);
        self.write_labels()?;
        rebuilt.sort();
        Ok(rebuilt)
    }



    // ---------------------------------------------------------------- write-intent bitmap
    pub fn wib_enabled(&self) -> bool { self.wib.borrow().is_some() }
    /// (dirty regions, total regions, blocks per region)
    pub fn wib_info(&self) -> Option<(u64, u64, u64)> { self.wib.borrow().as_ref().map(|w| (w.count(), WIB_BITS, w.gran)) }
    /// Turn the bitmap on or off (offline, on a parity volume).
    pub fn wib_set(&mut self, on: bool) -> io::Result<()> {
        if on && !self.top.has_parity() { return Err(other("a write-intent bitmap only makes sense for RAID 5/6 volumes")); }
        *self.wib.borrow_mut() = if on { Some(Wib::new(self.logical, None)) } else { None };
        self.write_labels()
    }
    fn wib_mark(&self, a: u64, nb: u64) -> io::Result<()> {
        if nb == 0 { return Ok(()); }
        let new = {
            let mut g = self.wib.borrow_mut();
            let Some(w) = g.as_mut() else { return Ok(()) };
            let (b0, b1) = (a / w.gran, ((a + nb - 1) / w.gran).min(WIB_BITS - 1));
            let mut new = false;
            for b in b0..=b1 { if !w.get(b) { w.set(b); new = true; } w.age[b as usize] = w.epoch; }
            w.last_mark = std::time::Instant::now();
            new
        };
        if new { self.write_labels()?; } // durable on every member before the data goes out
        Ok(())
    }
    /// Called right after a commit made every earlier write durable: forget the regions not written during the last
    /// interval (busy regions stay marked, so they are not re-marked, and re-synced to disk, again and again).
    pub fn wib_checkpoint(&self) {
        let cleared = {
            let mut g = self.wib.borrow_mut();
            let Some(w) = g.as_mut() else { return };
            let mut any = false;
            for b in 0..WIB_BITS { if w.get(b) && w.age[b as usize] < w.epoch { w.clear(b); any = true; } }
            w.epoch += 1;
            any
        };
        if cleared { let _ = self.write_labels(); }
    }
    /// Nothing has been written for a while and nothing is waiting to be committed: flush and clear everything.
    pub fn wib_idle(&self) {
        let busy = { let g = self.wib.borrow(); match g.as_ref() { Some(w) => w.count() == 0 || w.last_mark.elapsed() < Duration::from_secs(3), None => true } };
        if busy { return; }
        if self.sync().is_ok() {
            if let Some(w) = self.wib.borrow_mut().as_mut() { w.bits.iter_mut().for_each(|x| *x = 0); }
            let _ = self.write_labels();
        }
    }
    /// After an unclean shutdown: re-synchronise only the stripes in marked regions. Returns (regions, stripes fixed).
    pub fn wib_resync(&self) -> io::Result<(u64, u64)> {
        let (bits, gran, n) = { let g = self.wib.borrow(); let w = g.as_ref().ok_or_else(|| other("no write-intent bitmap"))?; (w.bits.clone(), w.gran, w.count()) };
        let used = |b: u64| { let i = b / gran; i < WIB_BITS && bits[(i / 8) as usize] >> (i % 8) & 1 == 1 };
        let fixed = self.top.verify(self, true, &used)?;
        self.sync()?;
        if let Some(w) = self.wib.borrow_mut().as_mut() { w.bits.iter_mut().for_each(|x| *x = 0); }
        self.write_labels()?;
        Ok((n, fixed))
    }

    // ---------------------------------------------------------------- online rebuild / member management
    pub fn member_state(&self, m: usize) -> &'static str {
        if self.rb.borrow().as_ref().map_or(false, |r| r.m == m) { return "REBUILDING"; }
        match self.state[m].get() { St::Ok => "online", St::Missing => "MISSING", St::Stale => "STALE", St::Failed => "FAILED" }
    }
    /// Members that are out of the array and have no rebuild running for them (what a hot spare could replace).
    pub fn lost_members(&self) -> Vec<usize> {
        let busy = self.rb.borrow().as_ref().map(|r| r.m);
        (0..self.n).filter(|&m| self.is_failed(m) && Some(m) != busy).collect()
    }
    pub fn rb_active(&self) -> bool { self.rb.borrow().is_some() }
    pub fn rb_info(&self) -> Option<(usize, u64, u64, String, u64)> {
        self.rb.borrow().as_ref().map(|r| (r.m, r.total - r.left.min(r.total), r.total, r.path.clone(), r.started.elapsed().as_secs()))
    }
    /// Administrator action (like `mdadm --fail`): take a healthy member out of service, e.g. before replacing it.
    /// Refused when the rest of the volume could not carry on without it.
    pub fn fail_member(&self, m: usize) -> io::Result<()> {
        if m >= self.n { return Err(other("no such member")); }
        if self.is_failed(m) { return Err(other("that member is already out of service")); }
        let (old_f, old_s) = (self.failed.get(), self.state[m].get());
        self.failed.set(old_f | 1 << m);
        if !self.top.alive(self) {
            self.failed.set(old_f);
            return Err(other("refused: the volume could not continue without that member"));
        }
        self.failed.set(old_f);
        let _ = old_s;
        self.fail(m, "removed from service by the administrator");
        Ok(())
    }
    /// Start rebuilding failed member `m` while the volume stays mounted. `new_path` is the replacement device
    /// (None: the member's own, out-of-date device is overwritten in place). Dead nested groups are not handled
    /// here (they need an offline `sfs rebuild`).
    pub fn rb_begin(&mut self, m: usize, new_path: Option<&str>) -> io::Result<()> {
        if self.rb.borrow().is_some() { return Err(other("a rebuild is already running")); }
        if m >= self.n || !self.is_failed(m) { return Err(other("that member is not failed")); }
        if !self.top.redundant() { return Err(other("this level has no redundancy to rebuild from")); }
        let (node, j) = self.top.parent_of(m).ok_or_else(|| other("member not found in the array"))?;
        let contentless = node.kids.iter().filter(|k| !k.alive(self)).count();
        if contentless > node.level.tolerance(node.kids.len()) || !matches!(node.level, Level::Raid1 | Level::Raid5 | Level::Raid6) {
            return Err(other("the member's group has lost too many members to rebuild it while mounted (use the offline `sfs rebuild`)"));
        }
        let gran = if node.level == Level::Raid1 { 256 } else { node.chunk };
        let (kid_blocks, mut peers) = (node.kid_blocks, 0u64);
        for k in &node.kids { if let Kid::Disk(d) = k { if *d != m { peers |= 1 << d; } } }
        let path = match new_path {
            Some(p) => {
                let f = OpenOptions::new().read(true).write(true).open(p)?;
                let md = f.metadata()?;
                for (i, ff) in self.files.iter().enumerate() {
                    if let Some(ff) = ff { if !self.is_failed(i) { let o = ff.metadata()?; if (o.dev(), o.ino()) == (md.dev(), md.ino()) { return Err(other(&format!("{p}: that device is already an active member"))); } } }
                }
                if !self.holds(&md) { lock_exclusive(&f, p)?; } // held for as long as the daemon uses it (ours: locked already)
                let nb = Self::dev_blocks(&f)?;
                if nb < self.data_blocks + 2 { return Err(other(&format!("{p}: replacement device is too small"))); }
                self.files[m] = Some(f);
                self.paths[m] = p.to_string();
                self.nblocks[m] = nb;
                p.to_string()
            }
            None => {
                if self.files[m].is_none() { return Err(other("that member has no device: give a replacement")); }
                self.paths[m].clone()
            }
        };
        let total = (kid_blocks + gran - 1) / gran;
        let mut dirty = vec![!0u64; ((total + 63) / 64) as usize];
        if total % 64 != 0 { let last = dirty.len() - 1; dirty[last] = (1u64 << (total % 64)) - 1; }
        slog!("sfs: rebuilding member {m} onto {path} while mounted");
        *self.rb.borrow_mut() = Some(Rb { m, j, gran, kid_blocks, peers, dirty, left: total, total, cursor: 0, path, started: std::time::Instant::now(), passes: 1 });
        Ok(())
    }
    /// Give up the running rebuild (the member stays failed).
    pub fn rb_abort(&self, why: &str) {
        if let Some(r) = self.rb.borrow_mut().take() { slog!("sfs: rebuild of member {} stopped: {why}", r.m); }
    }
    /// Reconstruct up to `max` granules. The caller holds the filesystem lock, so no write can interleave with a step
    /// or with the completion check.
    pub fn rb_step(&self, max: u64) -> io::Result<RbStep> {
        let (m, j) = match self.rb.borrow().as_ref() { Some(r) => (r.m, r.j), None => return Ok(RbStep::Done) };
        let (node, _) = self.top.parent_of(m).ok_or_else(|| other("member vanished"))?;
        for _ in 0..max {
            let g = { let mut b = self.rb.borrow_mut(); let r = b.as_mut().unwrap();
                match r.next() { Some(g) => { r.dirty[(g / 64) as usize] &= !(1 << (g % 64)); r.left -= 1; Some((g, r.gran, r.kid_blocks)) } None => None } };
            let Some((g, gran, kid_blocks)) = g else { break };
            let k = g * gran;
            let n = gran.min(kid_blocks - k);
            let data = node.kid_range(self, j, k, n).map_err(|e| { self.rb_abort(&format!("cannot reconstruct: {e}")); e })?;
            if let Err(e) = self.files[m].as_ref().unwrap().write_all_at(&data, (1 + k) * BSU) {
                self.rb_abort(&format!("write to the replacement failed: {e}"));
                return Err(e);
            }
        }
        if self.rb.borrow().as_ref().map_or(0, |r| r.left) > 0 { return Ok(RbStep::Running); }
        // nothing dirty: bring the member online
        self.files[m].as_ref().unwrap().sync_all()?;
        let r = self.rb.borrow_mut().take().unwrap();
        self.failed.set(self.failed.get() & !(1 << m));
        self.state[m].set(St::Ok);
        self.epoch.set(self.epoch.get() + 1);
        self.seq.set(self.seq.get() + 1);
        self.write_labels()?;
        slog!("sfs: member {m} ({}) rebuilt and back online after {} s ({} pass(es))", r.path, r.started.elapsed().as_secs(), r.passes);
        Ok(RbStep::Done)
    }

    pub fn status(&self) -> String {
        let mut s = format!("label: {}  uuid: {}\n", if self.label.name.is_empty() { "(none)" } else { &self.label.name }, uuid_str(&self.label.uuid));
        s += &format!("checksum: {}\n", self.label.hash.name());
        s += &format!("volume: {}  members: {}  chunk: {} KiB  size: {} MiB  generation: {}  state: {}\n",
            self.label.kind(), self.n, self.chunk * BSU / 1024, self.logical * BSU / (1 << 20), self.seq.get(),
            if self.dirty_at_open { "UNCLEAN (not cleanly unmounted)" } else { "clean" });
        if let Some((il, gs)) = self.inner {
            s += &format!("layout: {} over {} groups, each a {} of {} devices\n", self.level.name(), self.n / gs, il.name(), gs);
        }
        if self.top.has_parity() {
            match self.wib_info() {
                Some((d, tot, g)) => s += &format!("write-intent bitmap: on ({d} of {tot} regions dirty, {} MiB each)\n", g * BSU >> 20),
                None => s += "write-intent bitmap: off (an unclean shutdown costs a full parity resync)\n",
            }
        }
        for m in 0..self.n {
            let st = match self.member_state(m) { "STALE" => "STALE (out of date; needs rebuild)".to_string(), "REBUILDING" => {
                let (_, done, total, _, _) = self.rb_info().unwrap(); format!("REBUILDING ({}%)", done * 100 / total.max(1)) } s => s.to_string() };
            let grp = self.inner.map_or(String::new(), |(_, gs)| format!(" group {}", m / gs));
            s += &format!("  [{m}] {:<28} {st}{grp}\n", self.paths[m]);
        }
        if let Some((_, gs)) = self.inner {
            for (j, kid) in self.top.kids.iter().enumerate() {
                if let Kid::Grp(g) = kid {
                    let lost = (j * gs..(j + 1) * gs).filter(|&d| self.is_failed(d)).count();
                    if !g.alive(self) { s += &format!("  group {j}: DEAD (rebuild from the other groups)\n"); }
                    else if lost > 0 { s += &format!("  group {j}: degraded ({lost} member(s) lost)\n"); }
                }
            }
        }
        s
    }
}

// ------------------------------------------------------------------------------------- Dev
/// What the filesystem engine talks to: a volume plus optional transparent encryption.
pub struct Dev { pub vol: Volume, pub crypt: Option<Crypt>, pub recovered: Cell<u64>, pub overlay: RefCell<HashMap<u64, Vec<u8>>> }
impl Dev {
    pub fn new(vol: Volume, crypt: Option<Crypt>) -> Dev { Dev { vol, crypt, recovered: Cell::new(0), overlay: RefCell::new(HashMap::new()) } }
    pub fn write_raw(&self, a: u64, b: &[u8]) -> io::Result<()> { self.vol.write(a, b) }

    pub fn read(&self, a: u64) -> io::Result<Vec<u8>> {
        if let Some(b) = self.overlay.borrow().get(&a) { return Ok(b.clone()); }
        let mut b = self.vol.read(a)?;
        if let Some(c) = &self.crypt { c.decrypt(a, &mut b); }
        Ok(b)
    }
    /// Read a block and verify it; on failure try the redundant copies and heal the bad one(s).
    /// Returns `ErrorKind::InvalidData` when no copy verifies.
    pub fn read_ok(&self, a: u64, verify: &dyn Fn(&[u8]) -> bool) -> io::Result<Vec<u8>> {
        if let Some(b) = self.overlay.borrow().get(&a) {
            return if verify(b) { Ok(b.clone()) } else { Err(io::Error::new(io::ErrorKind::InvalidData, "checksum mismatch")) };
        }
        let mut bad: Vec<usize> = vec![];
        let (mut corrupt, mut io_err) = (false, None);
        for i in 0..self.vol.candidates(a) {
            match self.vol.read_candidate(a, i) {
                Ok(raw) => {
                    let mut b = raw.clone();
                    if let Some(c) = &self.crypt { c.decrypt(a, &mut b); }
                    if verify(&b) {
                        if !bad.is_empty() {
                            self.recovered.set(self.recovered.get() + 1);
                            if self.vol.heal_enabled.get() {
                                for &j in &bad { self.vol.heal(a, j, &raw); }
                                slog!("sfs: block {a} failed verification on {} copy/copies and was repaired from redundancy", bad.len());
                            }
                        }
                        return Ok(b);
                    }
                    corrupt = true;
                    bad.push(i);
                }
                Err(e) => { io_err = Some(e); bad.push(i); }
            }
        }
        if corrupt { Err(io::Error::new(io::ErrorKind::InvalidData, "checksum mismatch")) }
        else { Err(io_err.unwrap_or_else(|| other("read failed"))) }
    }
    pub fn write(&self, a: u64, b: &[u8]) -> io::Result<()> {
        match &self.crypt {
            None => self.vol.write(a, b),
            Some(c) => { let mut v = b.to_vec(); c.encrypt(a, &mut v); self.vol.write(a, &v) }
        }
    }
    pub fn read_range(&self, a: u64, nblk: u64) -> io::Result<Vec<u8>> {
        let mut v = self.vol.read_range(a, nblk)?;
        if let Some(c) = &self.crypt { for i in 0..nblk as usize { c.decrypt(a + i as u64, &mut v[i * BS..][..BS]); } }
        if !self.overlay.borrow().is_empty() {
            for i in 0..nblk as usize { if let Some(b) = self.overlay.borrow().get(&(a + i as u64)) { v[i * BS..][..BS].copy_from_slice(b); } }
        }
        Ok(v)
    }
    pub fn write_range(&self, a: u64, buf: &[u8]) -> io::Result<()> {
        match &self.crypt {
            None => self.vol.write_range(a, buf),
            Some(c) => {
                let mut v = buf.to_vec();
                for i in 0..v.len() / BS { c.encrypt(a + i as u64, &mut v[i * BS..][..BS]); }
                self.vol.write_range(a, &v)
            }
        }
    }
    pub fn sync(&self) -> io::Result<()> { self.vol.sync() }
}

// ------------------------------------------------------------------------------------- names
/// Volume names: 1-32 characters from A-Z a-z 0-9 . _ - (so they are safe in paths, fstab and shells).
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
mod reshape;
pub fn uuid_str(u: &[u8; 16]) -> String {
    let h: String = u.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub struct Found { pub path: String, pub label: Label }
/// Read the volume label of every block device on the system (plus any files listed in $SFS_SCAN_EXTRA, colon-separated).
pub fn scan() -> Vec<Found> {
    let mut cands: Vec<String> = vec![];
    if let Ok(d) = std::fs::read_dir("/sys/class/block") {
        for e in d.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("ram") || n.starts_with("zram") || n.contains('!') { continue; }
            cands.push(format!("/dev/{n}"));
        }
    }
    if let Ok(x) = std::env::var("SFS_SCAN_EXTRA") { cands.extend(x.split(':').filter(|p| !p.is_empty()).map(|p| p.to_string())); }
    cands.sort(); cands.dedup();
    let mut out = vec![];
    for p in cands {
        let Ok(f) = File::open(&p) else { continue };
        let Ok(md) = f.metadata() else { continue };
        if !(md.file_type().is_block_device() || md.is_file()) { continue; }
        if let Some(label) = Volume::read_label(&f) { out.push(Found { path: p, label }); }
    }
    out
}

/// Group scan results into volumes: (uuid, members sorted by index).
pub fn volumes(found: Vec<Found>) -> Vec<([u8; 16], Vec<Found>)> {
    let mut v: Vec<([u8; 16], Vec<Found>)> = vec![];
    for f in found {
        match v.iter_mut().find(|(u, _)| *u == f.label.uuid) { Some((_, m)) => m.push(f), None => v.push((f.label.uuid, vec![f])) }
    }
    for (_, m) in v.iter_mut() { m.sort_by_key(|f| f.label.index); }
    v
}

/// Expand volume references in a command line into device paths. `LABEL=name` and `UUID=...` always refer to a
/// volume; a bare word does too, unless a file or device of that name exists. Everything else is passed through.
pub fn resolve(args: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = vec![];
    let mut all: Option<Vec<([u8; 16], Vec<Found>)>> = None;
    for a in args {
        let by_uuid = a.strip_prefix("UUID=").map(|u| u.to_ascii_lowercase());
        let by_name = if let Some(n) = a.strip_prefix("LABEL=") { Some(n.to_string()) }
            else if by_uuid.is_none() && !a.contains('/') && !std::path::Path::new(a).exists() && valid_name(a) { Some(a.clone()) } else { None };
        if by_uuid.is_none() && by_name.is_none() { if !out.contains(a) { out.push(a.clone()); } continue; }
        let vols = all.get_or_insert_with(|| volumes(scan()));
        let hits: Vec<&([u8; 16], Vec<Found>)> = vols.iter().filter(|(u, m)| match (&by_name, &by_uuid) {
            (Some(n), _) => m[0].label.name == *n,
            (_, Some(x)) => uuid_str(u).starts_with(x.as_str()) && !x.is_empty(),
            _ => false }).collect();
        let what = by_name.as_ref().map(|n| format!("labelled '{n}'")).unwrap_or_else(|| format!("with uuid {}", by_uuid.clone().unwrap()));
        match hits.len() {
            0 => return Err(format!("no SFS volume {what} found (are all its devices connected? the scan reads /dev/*, so run as root; `sfs list` shows what is visible)")),
            1 => for f in &hits[0].1 { if !out.contains(&f.path) { out.push(f.path.clone()); } },
            _ => {
                let mut m = format!("several SFS volumes {what}; refer to one by UUID=... instead:");
                for (u, mem) in hits { m += &format!("\n  UUID={}  {}", uuid_str(u), mem.iter().map(|f| f.path.as_str()).collect::<Vec<_>>().join(" ")); }
                return Err(m);
            }
        }
    }
    Ok(out)
}

/// UUID of the volume the first readable device belongs to (used to find the daemon's control socket).
pub fn uuid_of(paths: &[String]) -> Option<[u8; 16]> {
    for p in paths { if let Ok(f) = OpenOptions::new().read(true).open(p) { if let Some(l) = Volume::read_label(&f) { return Some(l.uuid); } } }
    None
}

impl Volume {
    /// Is this device/file one that the volume already has open (and so locked)?
    fn holds(&self, md: &std::fs::Metadata) -> bool {
        self.files.iter().flatten().any(|f| f.metadata().map_or(false, |o| (o.dev(), o.ino()) == (md.dev(), md.ino())))
    }
}

fn state_ok_at(v: &Volume, i: usize) -> bool { v.files[i].is_some() && !v.is_failed(i) }
