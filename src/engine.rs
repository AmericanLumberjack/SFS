//! SFS (Samson File System) engine: on-disk format, write-ahead metadata journal, allocator,
//! checksummed (Merkle) block tree, inodes, directories and scrubber.
//!
//! ON-DISK LAYOUT (4 KiB blocks)
//!   0                 superblock (checksummed)
//!   1 .. 1+J          journal (J = 1024 blocks)
//!   ..                inode bitmap | block bitmap | inode table | data area
//!   last block        backup superblock
//!
//! INTEGRITY MODEL (ZFS-like)
//!   Every block pointer = (address, 256-bit checksum of the pointed-to block: BLAKE3, SHA-256 or SHA3-256,
//!   chosen at mkfs time).
//!   Inode -> indirect blocks -> data blocks form a Merkle tree. Every read is
//!   verified against its parent's checksum. Inodes and bitmap blocks carry
//!   their own checksum. File data is copy-on-write (never overwritten in place).
//!
//! CRASH CONSISTENCY (XFS/ext4-like)
//!   Metadata blocks (inode table, bitmaps, indirect blocks) are changed only via
//!   a write-ahead journal: journal write + fsync, then checkpoint to home
//!   location + fsync. Data blocks are written (to fresh blocks) and fsynced
//!   *before* the metadata that references them is committed ("ordered mode").

use libc::{E2BIG, EEXIST, EFBIG, EINVAL, EIO, EISDIR, EMLINK, ENAMETOOLONG, ENODATA, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY, EOPNOTSUPP, EPERM, ERANGE, EROFS};
use crate::crypt::{self, Crypt, KdfParams, KeyHeader};
use crate::refmap::RefMap;
use crate::volume::{blockdev_can_discard, discard_range, Dev, Level, Volume};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{self, Seek, SeekFrom};
use std::os::unix::fs::FileTypeExt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use rayon::prelude::*;
use std::sync::atomic::{AtomicU8, Ordering as AtOrd};

pub const BS: usize = 4096;
const BSU: u64 = BS as u64;
const MAGIC: u64 = u64::from_le_bytes(*b"SFSv0001");
pub const FORMAT: u64 = 4; // 3 = xxh3-64 checksums (SFS 0.3.x); 4 = SHA3-256
const J_HDR: u64 = u64::from_le_bytes(*b"SFS_JHDR");
const J_CMT: u64 = u64::from_le_bytes(*b"SFS_JCMT");
const JOURNAL_BLOCKS: u64 = 1024;
const MAX_TXN: usize = 1000; // hdr(1) + targets(2) + 1000 + commit(1) <= 1024
const INODE_SIZE: usize = 1024;
const INODES_PER_BLOCK: u64 = (BS / INODE_SIZE) as u64;
pub const REFS_INO: u64 = 2; // hidden system inode holding the block-sharing (reflink) table
const F_XATTR: u32 = 1; // inode flag: this inode stores another inode's extended attributes
const F_REFS: u32 = 2;  // inode flag: the reflink refcount table
const XATTR_MAX_VALUE: usize = 65536;
const XATTR_MAX_TOTAL: u64 = 262144;
const NLEVELS: usize = 6;
const NSLOT: usize = 9 + NLEVELS; // 9 direct + indirect levels 1..6 (max file size ~4.5 PiB)
const FANOUT: u64 = (BS / PTR_SIZE) as u64; // 102 pointers per indirect block
const BM_WORDS: usize = (BS - TRAILER) / 8; // 508 words per bitmap block
const BM_BITS: u64 = BM_WORDS as u64 * 64;
const RESERVE_BLOCKS: u64 = 256; // kept back so metadata flushes can't hit ENOSPC
const COMMIT_DIRTY: usize = 200;
/// Long operations (copy_file_range, snapshots, ...) commit part-way once their transaction holds about this many metadata
/// blocks. A commit is only crash-atomic while it fits in one journal transaction (MAX_TXN blocks), so this leaves
/// generous room for the inode-table, bitmap, directory and refcount blocks that the commit itself adds.
pub(crate) const TXN_SOFT: usize = 400;
const COMMIT_INTERVAL: Duration = Duration::from_secs(5);
const MAX_BLOCKS: u64 = 9 + FANOUT + FANOUT * FANOUT + FANOUT * FANOUT * FANOUT
    + FANOUT * FANOUT * FANOUT * FANOUT + FANOUT * FANOUT * FANOUT * FANOUT * FANOUT
    + FANOUT * FANOUT * FANOUT * FANOUT * FANOUT * FANOUT;
pub const ROOT_INO: u64 = 1;

pub const T_DIR: u8 = 4;
pub const T_LNK: u8 = 10;
pub const T_FIFO: u8 = 1;
pub const T_CHR: u8 = 2;
pub const T_BLK: u8 = 6;
pub const T_SOCK: u8 = 12;

pub type R<T> = Result<T, i32>;

#[inline]
pub(crate) fn rd(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
#[inline]
pub(crate) fn wr(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()) }
#[inline]
fn rd32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
#[inline]
fn wr32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()) }
pub type Sum = [u8; 32];
/// The cryptographic hash behind every checksum of a volume (all produce 32 bytes, so the layout is identical).
/// Chosen at mkfs time (`--hash`), stored in the member labels. Default for new volumes: BLAKE3.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HashAlg { Sha3, Blake3, Sha256 }
impl HashAlg {
    pub const DEFAULT: HashAlg = HashAlg::Blake3;
    pub fn code(self) -> u64 { match self { HashAlg::Sha3 => 0, HashAlg::Blake3 => 1, HashAlg::Sha256 => 2 } }
    pub fn from_code(c: u64) -> Option<HashAlg> { Some(match c { 0 => HashAlg::Sha3, 1 => HashAlg::Blake3, 2 => HashAlg::Sha256, _ => return None }) }
    pub fn name(self) -> &'static str { match self { HashAlg::Sha3 => "sha3-256", HashAlg::Blake3 => "blake3", HashAlg::Sha256 => "sha256" } }
    pub fn parse(s: &str) -> Option<HashAlg> {
        Some(match s.to_ascii_lowercase().replace('_', "-").as_str() {
            "sha3" | "sha3-256" => HashAlg::Sha3, "blake3" | "b3" => HashAlg::Blake3, "sha256" | "sha-256" | "sha2" => HashAlg::Sha256, _ => return None })
    }
}
// The algorithm of the volume currently open. A process works on one volume at a time (labels are always SHA3-256).
static ALG: AtomicU8 = AtomicU8::new(0);
pub fn set_hash(a: HashAlg) { ALG.store(a.code() as u8, AtOrd::Relaxed); }
pub fn hash_alg() -> HashAlg { HashAlg::from_code(ALG.load(AtOrd::Relaxed) as u64).unwrap_or(HashAlg::Sha3) }
pub fn cksum_with(a: HashAlg, b: &[u8]) -> Sum {
    match a {
        HashAlg::Sha3 => Sha3_256::digest(b).into(),
        HashAlg::Blake3 => *blake3::hash(b).as_bytes(),
        HashAlg::Sha256 => Sha256::digest(b).into(),
    }
}
/// The checksum used everywhere (block pointers, superblock, bitmaps, journal, inodes) with the volume's algorithm.
#[inline]
pub fn cksum(b: &[u8]) -> Sum { cksum_with(hash_alg(), b) }
fn cksum_seeded(b: &[u8], seed: u64) -> Sum {
    match hash_alg() {
        HashAlg::Sha3 => { let mut h = Sha3_256::new(); h.update(seed.to_le_bytes()); h.update(b); h.finalize().into() }
        HashAlg::Blake3 => { let mut h = blake3::Hasher::new(); h.update(&seed.to_le_bytes()); h.update(b); *h.finalize().as_bytes() }
        HashAlg::Sha256 => { let mut h = Sha256::new(); h.update(seed.to_le_bytes()); h.update(b); h.finalize().into() }
    }
}
/// Metadata blocks end in a 32-byte hash of everything before it.
pub(crate) const TRAILER: usize = 32;
pub(crate) fn seal(b: &mut [u8]) { seal_with(hash_alg(), b) }
pub(crate) fn sealed(b: &[u8]) -> bool { sealed_with(hash_alg(), b) }
pub(crate) fn seal_with(a: HashAlg, b: &mut [u8]) { let s = cksum_with(a, &b[..BS - TRAILER]); b[BS - TRAILER..BS].copy_from_slice(&s); }
pub(crate) fn sealed_with(a: HashAlg, b: &[u8]) -> bool { b.len() >= BS && cksum_with(a, &b[..BS - TRAILER])[..] == b[BS - TRAILER..BS] }
/// Parallel hashing: batches of at least this many blocks are hashed on all cores (rayon pool, created on first use,
/// i.e. after the mount daemon has forked). Smaller batches are not worth the hand-off.
const PAR_MIN: usize = 8;
fn par_sums(chunks: &[&[u8]]) -> Vec<Sum> {
    let a = hash_alg();
    if chunks.len() < PAR_MIN { chunks.iter().map(|c| cksum_with(a, c)).collect() }
    else { chunks.par_iter().map(|c| cksum_with(a, c)).collect() }
}
/// Which of these blocks match their expected checksum.
fn par_matches(blocks: &[Vec<u8>], sums: &[Sum]) -> Vec<bool> {
    let a = hash_alg();
    if blocks.len() < PAR_MIN { blocks.iter().zip(sums).map(|(b, s)| cksum_with(a, b) == *s).collect() }
    else { blocks.par_iter().zip(sums.par_iter()).map(|(b, s)| cksum_with(a, b) == *s).collect() }
}
const PTR_SIZE: usize = 8 + 32;
fn rdp(b: &[u8], o: usize) -> Ptr { let mut sum = [0u8; 32]; sum.copy_from_slice(&b[o + 8..o + 40]); Ptr { addr: rd(b, o), sum } }
fn wrp(b: &mut [u8], o: usize, p: &Ptr) { wr(b, o, p.addr); b[o + 8..o + 40].copy_from_slice(&p.sum); }

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}
fn ioerr(e: io::Error) -> i32 {
    slog!("sfs: I/O error: {e}");
    e.raw_os_error().unwrap_or(EIO)
}
pub fn kind_of(mode: u32) -> u8 { ((mode & 0o170000) >> 12) as u8 }
pub fn is_dir(mode: u32) -> bool { mode & 0o170000 == 0o040000 }

// -------------------------------------------------------------- superblock

pub const FLAG_ENCRYPTED: u64 = 1;

#[derive(Clone, Debug, Default)]
pub struct Super {
    pub total: u64, pub inodes: u64, pub jstart: u64,
    pub ib_start: u64, pub ib_blocks: u64, pub bb_start: u64, pub bb_blocks: u64,
    pub it_start: u64, pub it_blocks: u64, pub data_start: u64,
    pub flags: u64,
    pub seed: u64, // random per-filesystem id mixed into inode checksums (0 on images from older builds)
    pub key: KeyHeader,
    pub cap: u64, // largest size (blocks) this filesystem can be grown to: the block bitmap is laid out for it. 0 = exactly `total`
}
impl Super {
    pub fn default_inodes(total: u64) -> u64 { ((total / 16).max(64) + 7) / 8 * 8 } // ~1 inode per 64 KiB (1 KiB inodes)
    /// Largest size the layout's bitmap blocks can describe.
    pub fn cap_blocks(&self) -> u64 { self.bb_blocks * BM_BITS }
    #[allow(dead_code)] // kept for tools and tests: the layout of a volume that cannot grow
    pub fn layout(total: u64) -> Super { Super::layout_ex(total, total, Super::default_inodes(total)) }
    /// Layout whose block bitmap has room for `cap` blocks (so the filesystem can later grow in place to that size).
    pub fn layout_ex(total: u64, cap: u64, inodes: u64) -> Super {
        let cap = cap.max(total);
        let ib_blocks = inodes.div_ceil(BM_BITS);
        let bb_blocks = cap.div_ceil(BM_BITS);
        let it_blocks = inodes / INODES_PER_BLOCK;
        let jstart = 1;
        let ib_start = jstart + JOURNAL_BLOCKS;
        let bb_start = ib_start + ib_blocks;
        let it_start = bb_start + bb_blocks;
        let data_start = it_start + it_blocks;
        Super { total, inodes, jstart, ib_start, ib_blocks, bb_start, bb_blocks, it_start, it_blocks, data_start,
                flags: 0, seed: 0, key: KeyHeader::default(), cap: if cap > total { cap } else { 0 } }
    }
    fn fields(&self) -> [u64; 10] {
        [self.total, self.inodes, self.jstart, self.ib_start, self.ib_blocks, self.bb_start,
         self.bb_blocks, self.it_start, self.it_blocks, self.data_start]
    }
    pub fn encrypted(&self) -> bool { self.flags & FLAG_ENCRYPTED != 0 }
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        wr(&mut b, 0, MAGIC); wr(&mut b, 8, FORMAT); wr(&mut b, 16, BSU);
        for (k, v) in self.fields().iter().enumerate() { wr(&mut b, 24 + k * 8, *v); }
        wr(&mut b, 104, self.flags);
        wr(&mut b, 112, self.seed);
        wr(&mut b, 120, self.cap);
        wr32(&mut b, 128, self.key.kdf.mem_kib); wr32(&mut b, 132, self.key.kdf.time); wr32(&mut b, 136, self.key.kdf.lanes);
        b[144..176].copy_from_slice(&self.key.salt);
        b[176..188].copy_from_slice(&self.key.nonce);
        b[192..272].copy_from_slice(&self.key.wrapped);
        seal(&mut b);
        b
    }
    fn decode(b: &[u8]) -> Option<Super> {
        if rd(b, 0) != MAGIC || rd(b, 8) != FORMAT || rd(b, 16) != BSU { return None; }
        if !sealed(b) { return None; }
        let g = |k: usize| rd(b, 24 + k * 8);
        let mut s = Super { total: g(0), inodes: g(1), jstart: g(2), ib_start: g(3), ib_blocks: g(4),
            bb_start: g(5), bb_blocks: g(6), it_start: g(7), it_blocks: g(8), data_start: g(9),
            flags: rd(b, 104), seed: rd(b, 112), key: KeyHeader::default(), cap: rd(b, 120) };
        if s.cap != 0 && s.cap < s.total { return None; }
        if s.cap == 0 && s.inodes != Super::default_inodes(s.total) { return None; }
        if s.inodes < 64 || s.inodes % 8 != 0 { return None; }
        if s.fields() != Super::layout_ex(s.total, s.cap, s.inodes).fields() { return None; }
        s.key.kdf = KdfParams { mem_kib: rd32(b, 128), time: rd32(b, 132), lanes: rd32(b, 136) };
        s.key.salt.copy_from_slice(&b[144..176]);
        s.key.nonce.copy_from_slice(&b[176..188]);
        s.key.wrapped.copy_from_slice(&b[192..272]);
        Some(s)
    }
}

// ------------------------------------------------------------------ bitmap

pub struct Bitmap {
    start: u64, nbits: u64,
    w: Vec<u64>, pub dirty: BTreeSet<u64>, hint: u64, pub free: u64,
}
impl Bitmap {
    pub fn new(start: u64, nbits: u64, nblocks: u64) -> Bitmap {
        let mut bm = Bitmap { start, nbits, w: vec![0; nblocks as usize * BM_WORDS],
            dirty: BTreeSet::new(), hint: 0, free: nbits };
        bm.fix_tail();
        bm.dirty.extend(0..nblocks);
        bm
    }
    /// Make `new_nbits` blocks addressable (the new blocks are free). Needs room in the bitmap blocks already laid out.
    fn grow(&mut self, new_nbits: u64) {
        let old = self.nbits;
        assert!(new_nbits <= self.w.len() as u64 * 64 && new_nbits >= old);
        for n in old..new_nbits { self.w[(n / 64) as usize] &= !(1 << (n % 64)); }
        self.nbits = new_nbits;
        self.free += new_nbits - old;
        if new_nbits > old { self.dirty.extend(old / BM_BITS..=(new_nbits - 1) / BM_BITS); }
    }
    fn fix_tail(&mut self) {
        for n in self.nbits..(self.w.len() as u64 * 64) { self.w[(n / 64) as usize] |= 1 << (n % 64); }
    }
    fn load(dev: &Dev, start: u64, nbits: u64, nblocks: u64, lenient: bool) -> io::Result<(Bitmap, Vec<u64>)> {
        let mut bm = Bitmap::new(start, nbits, nblocks);
        bm.dirty.clear();
        for x in bm.w.iter_mut() { *x = 0; }
        let mut bad = vec![];
        for b in 0..nblocks {
            let blk = match dev.read_ok(start + b, &|x| sealed(x)) {
                Ok(x) => x,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => vec![0u8; BS], // fails the check below
                Err(e) => return Err(e),
            };
            if !sealed(&blk) {
                bad.push(start + b);
                if !lenient {
                    return Err(io::Error::new(io::ErrorKind::InvalidData,
                        format!("bitmap block {} fails its checksum; run `sfs scrub --repair`", start + b)));
                }
                continue;
            }
            for k in 0..BM_WORDS { bm.w[b as usize * BM_WORDS + k] = rd(&blk, k * 8); }
        }
        bm.fix_tail();
        bm.free = bm.w.iter().map(|x| x.count_zeros() as u64).sum();
        Ok((bm, bad))
    }
    pub fn test(&self, n: u64) -> bool { self.w[(n / 64) as usize] >> (n % 64) & 1 == 1 }
    fn words(&self) -> &[u64] { &self.w }
    /// First run of clear bits (free blocks) within [from, to): returns (start, length).
    fn next_free_run(&self, from: u64, to: u64) -> Option<(u64, u64)> {
        let to = to.min(self.nbits);
        let mut n = from;
        while n < to {
            if n % 64 == 0 && self.w[(n / 64) as usize] == !0 { n += 64; continue; }
            if self.test(n) { n += 1; continue; }
            let start = n;
            while n < to && !self.test(n) {
                if n % 64 == 0 && n + 64 <= to && self.w[(n / 64) as usize] == 0 { n += 64 } else { n += 1 }
            }
            return Some((start, n - start));
        }
        None
    }
    /// Build a bitmap straight from a word array (used by scrub --repair); every block is marked dirty.
    fn from_words(start: u64, nbits: u64, nblocks: u64, src: &[u64]) -> Bitmap {
        let mut bm = Bitmap::new(start, nbits, nblocks);
        let n = bm.w.len().min(src.len());
        bm.w[..n].copy_from_slice(&src[..n]);
        bm.fix_tail();
        bm.free = bm.w.iter().map(|x| x.count_zeros() as u64).sum();
        bm
    }
    /// Keep only the blocks whose contents differ from `old` marked dirty.
    fn only_changed(&mut self, old: &Bitmap) {
        let nblocks = (self.w.len() / BM_WORDS) as u64;
        self.dirty = (0..nblocks).filter(|&b| {
            let r = b as usize * BM_WORDS..(b as usize + 1) * BM_WORDS;
            old.w.get(r.clone()) != Some(&self.w[r])
        }).collect();
    }
    /// Indices of set bits below `nbits`, skipping empty words quickly.
    fn iter_set(&self) -> impl Iterator<Item = u64> + '_ {
        let nbits = self.nbits;
        self.w.iter().enumerate().filter(|(_, w)| **w != 0).flat_map(move |(i, w)| {
            let base = i as u64 * 64;
            (0..64u64).filter(move |b| w >> b & 1 == 1).map(move |b| base + b)
        }).filter(move |n| *n < nbits)
    }
    pub fn set(&mut self, n: u64) {
        if !self.test(n) {
            self.w[(n / 64) as usize] |= 1 << (n % 64);
            self.free -= 1;
            self.dirty.insert(n / BM_BITS);
        }
    }
    pub fn clear(&mut self, n: u64) {
        if n < self.nbits && self.test(n) {
            self.w[(n / 64) as usize] &= !(1 << (n % 64));
            self.free += 1;
            self.dirty.insert(n / BM_BITS);
        }
    }
    fn alloc(&mut self) -> Option<u64> {
        let nw = self.w.len();
        let sw = (self.hint / 64) as usize % nw;
        for k in 0..nw {
            let i = (sw + k) % nw;
            if self.w[i] != !0 {
                let n = i as u64 * 64 + (!self.w[i]).trailing_zeros() as u64;
                self.set(n);
                self.hint = n;
                return Some(n);
            }
        }
        None
    }
    fn encode_block(&self, b: u64) -> Vec<u8> {
        let mut out = vec![0u8; BS];
        for k in 0..BM_WORDS { wr(&mut out, k * 8, self.w[b as usize * BM_WORDS + k]); }
        seal(&mut out);
        out
    }
}

// ------------------------------------------------------------------ inodes

#[derive(Clone, Copy, Default, Debug)]
pub struct Ptr { pub addr: u64, pub sum: Sum }

#[derive(Clone, Debug, Default)]
pub struct Inode {
    pub mode: u32, pub uid: u32, pub gid: u32, pub nlink: u32,
    pub size: u64, pub atime: u64, pub mtime: u64, pub ctime: u64,
    pub blocks: u64,
    pub crtime: u64,
    pub rdev: u32,      // device number for character/block special files
    pub flags: u32,     // F_XATTR / F_REFS
    pub xattr_ino: u64, // hidden inode holding this inode's extended attributes (0 = none)
    pub ptrs: [Ptr; NSLOT],
}
impl Inode {
    /// `seed` is the filesystem's random instance id: inodes left on the disk by an earlier filesystem
    /// (or any other data) can never validate, which is what lets mkfs skip zeroing the inode table.
    fn encode(&self, out: &mut [u8], seed: u64) {
        out.fill(0);
        wr32(out, 0, self.mode); wr32(out, 4, self.uid); wr32(out, 8, self.gid); wr32(out, 12, self.nlink);
        wr(out, 16, self.size); wr(out, 24, self.atime); wr(out, 32, self.mtime); wr(out, 40, self.ctime);
        wr(out, 48, self.blocks); wr(out, 56, self.crtime);
        wr32(out, 64, self.rdev); wr32(out, 68, self.flags); wr(out, 72, self.xattr_ino);
        for k in 0..NSLOT { wrp(out, 128 + k * PTR_SIZE, &self.ptrs[k]); }
        let s = cksum_seeded(&out[..INODE_SIZE - TRAILER], seed);
        out[INODE_SIZE - TRAILER..].copy_from_slice(&s);
    }
    fn decode(b: &[u8], seed: u64) -> Option<Inode> {
        if b.iter().all(|&x| x == 0) { return Some(Inode::default()); } // free slot
        if cksum_seeded(&b[..INODE_SIZE - TRAILER], seed)[..] != b[INODE_SIZE - TRAILER..INODE_SIZE] { return None; }
        let mut i = Inode { mode: rd32(b, 0), uid: rd32(b, 4), gid: rd32(b, 8), nlink: rd32(b, 12),
            size: rd(b, 16), atime: rd(b, 24), mtime: rd(b, 32), ctime: rd(b, 40), blocks: rd(b, 48),
            crtime: rd(b, 56), rdev: rd32(b, 64), flags: rd32(b, 68), xattr_ino: rd(b, 72),
            ptrs: [Ptr::default(); NSLOT] };
        for k in 0..NSLOT { i.ptrs[k] = rdp(b, 128 + k * PTR_SIZE); }
        Some(i)
    }
}

/// Slot k < 9 is a direct pointer; slot 8+L (L = 1..NLEVELS) is the root of an indirect tree of depth L.
fn slot_info(slot: usize) -> (u32, u64) {
    if slot < 9 { return (0, slot as u64); }
    let level = (slot - 8) as u32;
    let mut base = 9;
    for l in 1..level { base += FANOUT.pow(l); }
    (level, base)
}
fn locate(lbn: u64) -> R<(usize, u32, [usize; NLEVELS])> {
    if lbn < 9 { return Ok((lbn as usize, 0, [0; NLEVELS])); }
    let mut l = lbn - 9;
    for level in 1..=NLEVELS as u32 {
        let span = FANOUT.pow(level);
        if l < span {
            let mut idx = [0usize; NLEVELS];
            let mut r = l;
            for k in 0..level as usize {
                let div = FANOUT.pow(level - 1 - k as u32);
                idx[k] = (r / div) as usize;
                r %= div;
            }
            return Ok((8 + level as usize, level, idx));
        }
        l -= span;
    }
    Err(EFBIG)
}

// -------------------------------------------------------------- directories
// A directory is a regular "file" (so it is COW + checksummed like any file)
// holding records [ino u64][kind u8][name_len u8][name]. ".." is stored; "." is synthesized.

#[derive(Default)]
struct Dir { e: BTreeMap<Vec<u8>, (u64, u8)>, len: u64 }
impl Dir {
    fn rec(name: &[u8]) -> u64 { 10 + name.len() as u64 }
    fn insert(&mut self, name: Vec<u8>, v: (u64, u8)) {
        let l = Self::rec(&name);
        if self.e.insert(name, v).is_none() { self.len += l; }
    }
    fn remove(&mut self, name: &[u8]) -> Option<(u64, u8)> {
        let r = self.e.remove(name);
        if r.is_some() { self.len -= Self::rec(name); }
        r
    }
    fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(self.len as usize);
        for (n, (i, k)) in &self.e {
            o.extend_from_slice(&i.to_le_bytes()); o.push(*k); o.push(n.len() as u8); o.extend_from_slice(n);
        }
        o
    }
    fn decode(b: &[u8]) -> Option<Dir> {
        let mut d = Dir::default();
        let mut p = 0;
        while p < b.len() {
            if p + 10 > b.len() { return None; }
            let ino = rd(b, p); let k = b[p + 8]; let nl = b[p + 9] as usize;
            if p + 10 + nl > b.len() { return None; }
            d.insert(b[p + 10..p + 10 + nl].to_vec(), (ino, k));
            p += 10 + nl;
        }
        Some(d)
    }
}

fn chk_name(n: &[u8]) -> R<()> {
    if n.is_empty() { return Err(EINVAL); }
    if n.len() > 255 { return Err(ENAMETOOLONG); }
    Ok(())
}

// ------------------------------------------------- extended attributes and POSIX ACLs
// Each inode's xattrs live in a hidden inode (flag F_XATTR) holding records
// [name_len u16][value_len u32][name][value] — so they are COW, checksummed, healed and encrypted
// exactly like file data. POSIX ACLs are ordinary xattrs ("system.posix_acl_*").

#[derive(Default)]
struct XMap { e: BTreeMap<Vec<u8>, Vec<u8>>, len: u64 }
impl XMap {
    fn rec(n: &[u8], v: &[u8]) -> u64 { 6 + n.len() as u64 + v.len() as u64 }
    fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(self.len as usize);
        for (n, v) in &self.e {
            o.extend_from_slice(&(n.len() as u16).to_le_bytes());
            o.extend_from_slice(&(v.len() as u32).to_le_bytes());
            o.extend_from_slice(n); o.extend_from_slice(v);
        }
        o
    }
    fn decode(b: &[u8]) -> Option<XMap> {
        let mut m = XMap::default();
        let mut p = 0;
        while p < b.len() {
            if p + 6 > b.len() { return None; }
            let nl = u16::from_le_bytes([b[p], b[p + 1]]) as usize;
            let vl = u32::from_le_bytes([b[p + 2], b[p + 3], b[p + 4], b[p + 5]]) as usize;
            if p + 6 + nl + vl > b.len() { return None; }
            m.len += 6 + (nl + vl) as u64;
            m.e.insert(b[p + 6..p + 6 + nl].to_vec(), b[p + 6 + nl..p + 6 + nl + vl].to_vec());
            p += 6 + nl + vl;
        }
        Some(m)
    }
}

const ACL_ACCESS: &[u8] = b"system.posix_acl_access";
const ACL_DEFAULT: &[u8] = b"system.posix_acl_default";
const ACL_USER_OBJ: u16 = 1; const ACL_USER: u16 = 2; const ACL_GROUP_OBJ: u16 = 4;
const ACL_GROUP: u16 = 8; const ACL_MASK: u16 = 0x10; const ACL_OTHER: u16 = 0x20;

#[derive(Clone, Copy)]
struct Ace { tag: u16, perm: u16, id: u32 }

fn acl_parse(b: &[u8]) -> Option<Vec<Ace>> {
    if b.len() < 4 || (b.len() - 4) % 8 != 0 || u32::from_le_bytes(b[..4].try_into().unwrap()) != 2 { return None; }
    Some(b[4..].chunks(8).map(|c| Ace { tag: u16::from_le_bytes([c[0], c[1]]), perm: u16::from_le_bytes([c[2], c[3]]),
        id: u32::from_le_bytes([c[4], c[5], c[6], c[7]]) }).collect())
}
fn acl_encode(a: &[Ace]) -> Vec<u8> {
    let mut o = 2u32.to_le_bytes().to_vec();
    for e in a { o.extend_from_slice(&e.tag.to_le_bytes()); o.extend_from_slice(&e.perm.to_le_bytes()); o.extend_from_slice(&e.id.to_le_bytes()); }
    o
}
/// Port of the kernel's posix_acl_create_masq(): fold the requested mode into the inherited ACL.
/// Returns Some(true) when the result needs a real ACL (not expressible as plain mode bits).
fn acl_create_masq(acl: &mut [Ace], mode: &mut u32) -> Option<bool> {
    let mut m = *mode;
    let (mut not_equiv, mut gi, mut mi) = (false, None, None);
    for (k, e) in acl.iter_mut().enumerate() {
        let mut p = e.perm as u32;
        match e.tag {
            ACL_USER_OBJ => { p &= (m >> 6) | !7; m &= (p << 6) | !0o700; }
            ACL_USER | ACL_GROUP => not_equiv = true,
            ACL_GROUP_OBJ => gi = Some(k),
            ACL_OTHER => { p &= m | !7; m &= p | !7; }
            ACL_MASK => { mi = Some(k); not_equiv = true; }
            _ => return None,
        }
        e.perm = p as u16;
    }
    let k = mi.or(gi)?;
    let mut p = acl[k].perm as u32;
    p &= (m >> 3) | !7;
    m &= (p << 3) | !0o070;
    acl[k].perm = p as u16;
    *mode = (*mode & !0o777) | (m & 0o777);
    Some(not_equiv)
}
/// Keep an access ACL in sync with chmod(): user/other mirror the mode, the mask (or group) = group bits.
fn acl_chmod(acl: &mut [Ace], mode: u32) {
    let has_mask = acl.iter().any(|e| e.tag == ACL_MASK);
    for e in acl.iter_mut() {
        match e.tag {
            ACL_USER_OBJ => e.perm = ((mode >> 6) & 7) as u16,
            ACL_OTHER => e.perm = (mode & 7) as u16,
            ACL_MASK => e.perm = ((mode >> 3) & 7) as u16,
            ACL_GROUP_OBJ if !has_mask => e.perm = ((mode >> 3) & 7) as u16,
            _ => {}
        }
    }
}
/// posix_acl_valid(): exactly one USER_OBJ/GROUP_OBJ/OTHER, at most one MASK, and a MASK whenever
/// named user/group entries exist.
fn acl_valid(a: &[Ace]) -> bool {
    let count = |t: u16| a.iter().filter(|e| e.tag == t).count();
    let named = count(ACL_USER) + count(ACL_GROUP);
    count(ACL_USER_OBJ) == 1 && count(ACL_GROUP_OBJ) == 1 && count(ACL_OTHER) == 1 && count(ACL_MASK) <= 1
        && (named == 0 || count(ACL_MASK) == 1) && a.iter().all(|e| e.perm <= 7)
}
fn chk_xname(n: &[u8]) -> R<()> {
    if n.is_empty() { return Err(ERANGE); }
    if n.len() > 255 { return Err(ERANGE); }
    if [&b"user."[..], b"trusted.", b"security.", b"system."].iter().any(|p| n.starts_with(p)) { Ok(()) } else { Err(EOPNOTSUPP) }
}

// -------------------------------------------------------------------- core

mod online;
pub mod snap;
pub struct StatFs { pub blocks: u64, pub free: u64, pub avail: u64, pub files: u64, pub ffree: u64 }

pub struct Core {
    pub dev: Dev,
    pub sb: Super,
    ib: Bitmap,
    bb: Bitmap,
    inodes: HashMap<u64, Inode>,
    dirty_inodes: BTreeSet<u64>,
    meta: HashMap<u64, Vec<u8>>, // verified indirect blocks
    dirty_meta: BTreeSet<u64>,
    dirs: HashMap<u64, Dir>,
    dirty_dirs: BTreeSet<u64>,
    new_in_txn: HashSet<u64>,
    pending_free: Vec<u64>,
    open: HashMap<u64, u32>,
    seq: u64,
    last_commit: Instant,
    in_commit: bool,
    commits: u64,
    xattrs: HashMap<u64, XMap>,
    dirty_x: BTreeSet<u64>,
    // bounded freeing (huge truncate / delete is split into individually-consistent transactions)
    free_limited: bool, free_stopped: bool, freed_chunk: u64, free_low: u64,
    pend_bm: HashSet<u64>, free_blocks_cap: u64, free_bm_cap: usize,
    refs: RefMap, // data blocks shared by reflinks and snapshots: block -> number of extra references (as ranges)
    refs_dirty: bool,
    // TRIM/discard: freed blocks wait here (only after the freeing transaction is durable) and are discarded in
    // the background; every extent is re-checked against the live bitmap right before it is discarded.
    discard_enabled: bool,
    discard_q: BTreeMap<u64, u64>, // start block -> length
    discard_since: Option<Instant>,
    imm_freed: Vec<u64>,           // blocks allocated and freed again inside the open transaction
    pub discarded_blocks: u64,
    pub readonly: bool,
    pub bitmap_damaged: bool, // an allocation bitmap block failed its checksum when opened (lenient mode)
    pub errors: u64, // number of checksum failures seen
    bulk_ok: bool, // mkfs / grow / scrub --repair: rewriting many bitmap blocks in several journal steps is expected
    // work done by the mounted daemon in the background (see online.rs)
    pub scrub: Option<online::ScrubJob>, scrub_last: Option<String>, scrub_ok: Option<bool>,
    pub spares: Vec<String>, spare_retry: Option<Instant>, rb_last: Option<String>,
}

impl Core {
    fn build(dev: Dev, sb: Super, ib: Bitmap, bb: Bitmap, seq: u64) -> Core {
        Core { dev, sb, ib, bb, inodes: HashMap::new(), dirty_inodes: BTreeSet::new(), meta: HashMap::new(),
            dirty_meta: BTreeSet::new(), dirs: HashMap::new(), dirty_dirs: BTreeSet::new(),
            new_in_txn: HashSet::new(), pending_free: vec![], open: HashMap::new(), seq,
            last_commit: Instant::now(), in_commit: false, commits: 0, xattrs: HashMap::new(), dirty_x: BTreeSet::new(),
            free_limited: false, free_stopped: false, freed_chunk: 0, free_low: u64::MAX, pend_bm: HashSet::new(),
            free_blocks_cap: std::env::var("SFS_FREE_BLOCKS").ok().and_then(|v| v.parse().ok()).unwrap_or(1 << 22),
            free_bm_cap: std::env::var("SFS_FREE_BITMAPS").ok().and_then(|v| v.parse().ok()).unwrap_or(400),
            refs: RefMap::new(), refs_dirty: false,
            discard_enabled: false, discard_q: BTreeMap::new(), discard_since: None, imm_freed: vec![], discarded_blocks: 0,
            readonly: false, bitmap_damaged: false, errors: 0, bulk_ok: false,
            scrub: None, scrub_last: None, scrub_ok: None, spares: vec![], spare_retry: None, rb_last: None }
    }

    /// Open an existing filesystem (one or more member devices), replaying the journal if needed.
    pub fn open(paths: &[String], o: &OpenOpts) -> io::Result<Core> {
        let vol = Volume::open(paths, o.degraded, o.readonly)?;
        vol.heal_enabled.set(o.heal && !o.readonly);
        let total = vol.logical;
        if total < 16 { return Err(io::Error::new(io::ErrorKind::InvalidData, "volume too small")); }
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
        let sb = match Super::decode(&vol.read(0)?) {
            Some(s) => s,
            None => match Super::decode(&vol.read(total - 1)?) {
                Some(s) => { slog!("sfs: primary superblock damaged; using backup copy"); s }
                None => return Err(bad("no valid sfs superblock (primary and backup both bad)")),
            },
        };
        if sb.total > total { return Err(bad("filesystem is larger than the volume")); }
        let crypt = if sb.encrypted() {
            let secret = o.secret.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied,
                "this filesystem is encrypted: supply a passphrase (prompt / --passphrase-stdin) or --keyfile"))?;
            Some(Crypt::new(&crypt::unwrap_key(&sb.key, secret)?))
        } else { None };
        let dirty_at_open = vol.dirty_at_open;
        let parity = vol.has_parity();
        let degraded = vol.failed_count() > 0;
        let dev = Dev::new(vol, crypt);
        if o.mount && o.readonly && parity && dirty_at_open {
            slog!("sfs: read-only mount: RAID parity is not re-synchronised (it will be on the next read-write mount)");
        } else if o.mount && parity && dirty_at_open && !degraded && dev.vol.wib_enabled() {
            slog!("sfs: volume was not cleanly unmounted; re-synchronising the stripes marked in the write-intent bitmap ...");
            let (regions, fixed) = dev.vol.wib_resync()?;
            slog!("sfs: parity sync done ({regions} region(s) checked, {fixed} stripe(s) corrected)");
        } else if o.mount && parity && dirty_at_open && !degraded {
            slog!("sfs: volume was not cleanly unmounted; re-synchronising RAID parity ...");
            let fixed = dev.vol.resync_parity()?;
            slog!("sfs: parity sync done ({fixed} stripe(s) corrected)");
        } else if o.mount && dirty_at_open && degraded && parity {
            slog!("sfs: WARNING: unclean shutdown while degraded: parity may be stale; checksums will catch any bad reads");
        }
        let seq = match Self::replay(&dev, &sb, o.readonly)? {
            Some(s) => { slog!("sfs: journal replayed (txn {})", s - 1); s }
            None => 1,
        };
        let (ib, bad1) = Bitmap::load(&dev, sb.ib_start, sb.inodes, sb.ib_blocks, o.lenient)?;
        let (bb, bad2) = Bitmap::load(&dev, sb.bb_start, sb.total, sb.bb_blocks, o.lenient)?;
        if o.lenient { for b in bad1.iter().chain(bad2.iter()) { println!("bitmap block {b}: CHECKSUM MISMATCH"); } }
        if o.mount && !o.readonly { dev.vol.note_degraded_mount()?; dev.vol.set_dirty(true)?; }
        let mut c = Core::build(dev, sb, ib, bb, seq);
        c.readonly = o.readonly;
        if o.mount && !o.readonly {
            let capable = c.dev.vol.discard_capable();
            // default: automatic discard only for real block devices that support it (like btrfs's async discard)
            let want = o.discard.unwrap_or(c.dev.vol.all_blockdev() && capable);
            if want && !capable { slog!("sfs: discard requested but not available for this volume (RAID 5 never discards; or the device lacks TRIM)"); }
            c.discard_enabled = want && capable;
        }
        c.bitmap_damaged = !bad1.is_empty() || !bad2.is_empty();
        match c.load_refs() {
            Ok(()) => {}
            Err(_) if o.lenient => println!("reflink refcount table is unreadable (scrub --repair rebuilds it)"),
            Err(e) => return Err(io::Error::from_raw_os_error(e)),
        }
        if !c.readonly { c.snap_recover().map_err(io::Error::from_raw_os_error)?; }
        Ok(c)
    }

    fn replay(dev: &Dev, sb: &Super, readonly: bool) -> io::Result<Option<u64>> {
        let h = dev.read(sb.jstart)?;
        if rd(&h, 0) != J_HDR || !sealed(&h) { return Ok(None); }
        let seq = rd(&h, 8);
        let count = rd(&h, 16) as usize;
        if count == 0 || count > MAX_TXN { return Ok(None); }
        let nt = (count * 8).div_ceil(BS);
        let buf = dev.read_range(sb.jstart, (1 + nt + count + 1) as u64)?;
        let cm = (1 + nt + count) * BS;
        if rd(&buf, cm) != J_CMT || rd(&buf, cm + 8) != seq || buf[cm + 16..cm + 48] != cksum(&buf[..cm]) {
            return Ok(None); // incomplete transaction: discard
        }
        for k in 0..count {
            let a = rd(&buf, BS + k * 8);
            if a >= sb.total { return Ok(None); }
            let d = (1 + nt + k) * BS;
            if readonly { dev.overlay.borrow_mut().insert(a, buf[d..d + BS].to_vec()); } // never write to a read-only device
            else { dev.write(a, &buf[d..d + BS])?; }
        }
        if !readonly { dev.sync()?; }
        Ok(Some(seq + 1))
    }

    // ---- block I/O with verification
    fn read_verified(&mut self, p: Ptr) -> R<Vec<u8>> {
        if p.addr < self.sb.data_start || p.addr >= self.sb.total - 1 {
            self.errors += 1;
            slog!("sfs: pointer to out-of-range block {}", p.addr);
            return Err(EIO);
        }
        let sum = p.sum;
        match self.dev.read_ok(p.addr, &|b| cksum(b) == sum) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                self.errors += 1;
                slog!("sfs: CHECKSUM MISMATCH on block {} (bit rot or corruption detected{})", p.addr,
                    if self.dev.vol.candidates(p.addr) > 1 { "; no redundant copy matched" } else { "" });
                Err(EIO)
            }
            Err(e) => Err(ioerr(e)),
        }
    }
    /// Read and verify several blocks at once: raw reads in order, hashes in parallel. A block that fails (or any
    /// unusual condition) goes through `read_verified`, which tries the redundant copies and reports the damage.
    fn read_blocks_verified(&mut self, ptrs: &[Ptr]) -> R<Vec<Vec<u8>>> {
        let (ds, tot) = (self.sb.data_start, self.sb.total);
        let mut raw: Vec<Vec<u8>> = Vec::with_capacity(ptrs.len());
        let mut fast = vec![true; ptrs.len()];
        for (k, p) in ptrs.iter().enumerate() {
            if p.addr < ds || p.addr >= tot - 1 { fast[k] = false; raw.push(vec![]); continue; }
            match self.dev.read_ok(p.addr, &|_| true) { Ok(b) => raw.push(b), Err(_) => { fast[k] = false; raw.push(vec![]); } }
        }
        let sums: Vec<Sum> = ptrs.iter().map(|p| p.sum).collect();
        let good = par_matches(&raw, &sums);
        let mut out = Vec::with_capacity(ptrs.len());
        for (k, b) in raw.into_iter().enumerate() {
            if fast[k] && good[k] { out.push(b); } else { out.push(self.read_verified(ptrs[k])?); }
        }
        Ok(out)
    }
    fn ensure_meta(&mut self, p: Ptr) -> R<()> {
        if !self.meta.contains_key(&p.addr) {
            let b = self.read_verified(p)?;
            self.meta.insert(p.addr, b);
        }
        Ok(())
    }

    /// Indirect blocks change in place and are journalled, so their checksums (kept in the parent pointer) only have to be
    /// right when the transaction commits. Computing them here, once, bottom-up and for dirty nodes only, instead of on
    /// every pointer update is what keeps a cryptographic hash affordable.
    fn finalize_node(&mut self, node: &mut Ptr, level: u32) {
        if node.addr == 0 || !self.dirty_meta.contains(&node.addr) { return; }
        if level > 1 {
            let mut b = self.meta[&node.addr].clone();
            let mut changed = false;
            for k in 0..FANOUT as usize {
                let mut c = rdp(&b, k * PTR_SIZE);
                if c.addr != 0 && self.dirty_meta.contains(&c.addr) {
                    let old = c.sum;
                    self.finalize_node(&mut c, level - 1);
                    if c.sum != old { wrp(&mut b, k * PTR_SIZE, &c); changed = true; }
                }
            }
            if changed { self.meta.insert(node.addr, b); }
        }
        node.sum = cksum(&self.meta[&node.addr]);
    }

    // ---- allocation
    fn alloc_block(&mut self, privileged: bool) -> R<u64> {
        let reserve = if privileged { 0 } else { RESERVE_BLOCKS };
        if self.bb.free <= reserve { return Err(ENOSPC); }
        let n = self.bb.alloc().ok_or(ENOSPC)?;
        self.new_in_txn.insert(n);
        Ok(n)
    }
    /// Blocks allocated in this very transaction are unreferenced by any committed state
    /// and can be reused at once; others stay allocated until the freeing txn commits.
    fn free_blk(&mut self, a: u64) {
        if self.refs.dec(a) { // shared by a reflink or snapshot: just drop one reference
            self.refs_dirty = true;
            return;
        }
        if self.new_in_txn.remove(&a) {
            self.bb.clear(a);
            if self.discard_enabled { self.imm_freed.push(a); }
        } else { self.pending_free.push(a); self.pend_bm.insert(a / BM_BITS); }
    }
    fn share_blk(&mut self, a: u64) { self.refs.inc(a); self.refs_dirty = true; }
    fn chunk_begin(&mut self) { self.free_limited = !self.in_commit; self.free_stopped = false; self.freed_chunk = 0; self.free_low = u64::MAX; }
    fn chunk_end(&mut self) { self.free_limited = false; }
    /// True once this chunk has freed enough blocks (or touched enough bitmap blocks) that it must be committed.
    fn budget_hit(&mut self) -> bool {
        if self.free_limited && (self.freed_chunk >= self.free_blocks_cap || self.pend_bm.len() >= self.free_bm_cap) {
            self.free_stopped = true;
        }
        self.free_stopped
    }
    fn rw(&self) -> R<()> { if self.readonly { Err(EROFS) } else { Ok(()) } }
    fn free_meta(&mut self, a: u64) {
        self.meta.remove(&a);
        self.dirty_meta.remove(&a);
        self.free_blk(a);
    }

    // ---- inode cache
    fn load_inode(&mut self, ino: u64) -> R<()> {
        if self.inodes.contains_key(&ino) { return Ok(()); }
        if ino == 0 || ino > self.sb.inodes { return Err(ENOENT); }
        if !self.ib.test(ino - 1) { // free per the inode bitmap: the table slot may hold stale bytes, so don't read it
            self.inodes.insert(ino, Inode::default());
            return Ok(());
        }
        let blk = self.sb.it_start + (ino - 1) / INODES_PER_BLOCK;
        let off = ((ino - 1) % INODES_PER_BLOCK) as usize * INODE_SIZE;
        let seed = self.sb.seed;
        let b = match self.dev.read_ok(blk, &|x| Inode::decode(&x[off..off + INODE_SIZE], seed).is_some()) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                self.errors += 1;
                slog!("sfs: CHECKSUM MISMATCH in inode {ino}");
                return Err(EIO);
            }
            Err(e) => return Err(ioerr(e)),
        };
        match Inode::decode(&b[off..off + INODE_SIZE], seed) {
            Some(i) => { self.inodes.insert(ino, i); Ok(()) }
            None => Err(EIO),
        }
    }
    pub fn inode(&mut self, ino: u64) -> R<Inode> {
        self.load_inode(ino)?;
        let i = self.inodes[&ino].clone();
        if i.mode == 0 { Err(ENOENT) } else { Ok(i) }
    }
    fn put_inode(&mut self, ino: u64, i: Inode) {
        self.inodes.insert(ino, i);
        self.dirty_inodes.insert(ino);
    }
    fn dir_inode(&mut self, ino: u64) -> R<Inode> {
        let i = self.inode(ino)?;
        if is_dir(i.mode) { Ok(i) } else { Err(ENOTDIR) }
    }

    // ---- block pointer tree
    fn get_ptr(&mut self, i: &Inode, lbn: u64) -> R<Ptr> {
        let (slot, level, idx) = locate(lbn)?;
        let mut p = i.ptrs[slot];
        for k in 0..level as usize {
            if p.addr == 0 { return Ok(Ptr::default()); }
            self.ensure_meta(p)?;
            let b = &self.meta[&p.addr];
            p = rdp(b, idx[k] * PTR_SIZE);
        }
        Ok(p)
    }
    fn set_ptr(&mut self, i: &mut Inode, lbn: u64, p: Ptr) -> R<()> {
        let (slot, level, idx) = locate(lbn)?;
        if level == 0 { i.ptrs[slot] = p; return Ok(()); }
        let mut node = i.ptrs[slot];
        let mut blocks = i.blocks;
        self.set_in(&mut node, level, &idx[..level as usize], p, &mut blocks)?;
        i.ptrs[slot] = node;
        i.blocks = blocks;
        Ok(())
    }
    fn set_in(&mut self, node: &mut Ptr, level: u32, idx: &[usize], p: Ptr, blocks: &mut u64) -> R<()> {
        let fresh = node.addr == 0;
        if fresh {
            let a = self.alloc_block(true)?;
            self.meta.insert(a, vec![0u8; BS]);
            self.dirty_meta.insert(a);
            node.addr = a;
            node.sum = [0; 32];
            *blocks += 1;
        } else {
            self.ensure_meta(*node)?;
        }
        let i0 = idx[0];
        let res = if level == 1 {
            let b = self.meta.get_mut(&node.addr).unwrap();
            wrp(b, i0 * PTR_SIZE, &p);
            Ok(())
        } else {
            let b = &self.meta[&node.addr];
            let mut child = rdp(b, i0 * PTR_SIZE);
            let r = self.set_in(&mut child, level - 1, &idx[1..], p, blocks);
            if r.is_ok() {
                let b = self.meta.get_mut(&node.addr).unwrap();
                wrp(b, i0 * PTR_SIZE, &child);
            }
            r
        };
        if let Err(e) = res {
            if fresh { self.free_meta(node.addr); *node = Ptr::default(); *blocks -= 1; }
            return Err(e);
        }
        self.dirty_meta.insert(node.addr); // its checksum is computed once, at commit (finalize_node)
        Ok(())
    }
    /// Free every block at logical index >= `from` below `node`.
    fn free_tree(&mut self, node: &mut Ptr, level: u32, base: u64, from: u64, blocks: &mut u64) -> R<()> {
        if node.addr == 0 { return Ok(()); }
        let span = FANOUT.pow(level);
        if base + span <= from { return Ok(()); }
        if level == 0 {
            self.free_blk(node.addr);
            *blocks = blocks.saturating_sub(1);
            *node = Ptr::default();
            self.freed_chunk += 1;
            self.free_low = self.free_low.min(base);
            return Ok(());
        }
        let whole = from <= base;
        if let Err(e) = self.ensure_meta(*node) {
            if whole { // unreadable subtree: leak it (scrub --repair reclaims) rather than wedge delete/truncate
                slog!("sfs: leaking unreadable subtree at block {} (run scrub --repair)", node.addr);
                *node = Ptr::default();
                *blocks = blocks.saturating_sub(1);
                return Ok(());
            }
            return Err(e);
        }
        let mut b = self.meta[&node.addr].clone();
        let cspan = span / FANOUT;
        // Highest children first: whatever is left after an interruption is always a valid prefix of the file.
        for k in (0..FANOUT as usize).rev() {
            let cbase = base + k as u64 * cspan;
            if cbase + cspan <= from { break; } // this and all lower children are entirely retained
            let mut c = rdp(&b, k * PTR_SIZE);
            if c.addr == 0 { continue; }
            if self.budget_hit() { break; }
            self.free_tree(&mut c, level - 1, cbase, from, blocks)?;
            wrp(&mut b, k * PTR_SIZE, &c);
        }
        let empty = (0..FANOUT as usize).all(|k| rd(&b, k * PTR_SIZE) == 0);
        if whole && empty {
            self.free_meta(node.addr);
            *blocks = blocks.saturating_sub(1);
            *node = Ptr::default();
            self.freed_chunk += 1;
        } else {
            self.meta.insert(node.addr, b); // checksum: at commit (finalize_node)
            self.dirty_meta.insert(node.addr);
        }
        Ok(())
    }

    // ---- file data
    pub fn read(&mut self, ino: u64, off: u64, size: usize) -> R<Vec<u8>> {
        let i = self.inode(ino)?;
        if off >= i.size { return Ok(vec![]); }
        let end = i.size.min(off + size as u64);
        let mut out = Vec::with_capacity((end - off) as usize);
        let mut segs: Vec<(Ptr, usize, usize)> = vec![]; // (block, offset in block, length)
        let mut pos = off;
        while pos < end {
            let lbn = pos / BSU;
            let bo = (pos % BSU) as usize;
            let n = ((BSU - bo as u64).min(end - pos)) as usize;
            segs.push((self.get_ptr(&i, lbn)?, bo, n));
            pos += n as u64;
        }
        // long reads verify their blocks in parallel (64 blocks = 256 KiB at a time); short ones go block by block
        let mut k = 0;
        while k < segs.len() {
            let hi = (k + 64).min(segs.len());
            let group = &segs[k..hi];
            let ptrs: Vec<Ptr> = group.iter().filter(|g| g.0.addr != 0).map(|g| g.0).collect();
            let blocks = if ptrs.len() >= PAR_MIN { self.read_blocks_verified(&ptrs)? }
                else { let mut v = vec![]; for p in &ptrs { v.push(self.read_verified(*p)?); } v };
            let mut it = blocks.into_iter();
            for &(p, bo, n) in group {
                if p.addr == 0 { out.resize(out.len() + n, 0); } else { out.extend_from_slice(&it.next().unwrap()[bo..bo + n]); }
            }
            k = hi;
        }
        Ok(out)
    }

    fn write_block_at(&mut self, i: &mut Inode, lbn: u64, bo: usize, src: &[u8], privileged: bool, presum: Option<Sum>) -> R<()> {
        let old = self.get_ptr(i, lbn)?;
        let buf = if src.len() == BS { src.to_vec() } else {
            let mut b = if old.addr == 0 { vec![0u8; BS] } else { self.read_verified(old)? };
            b[bo..bo + src.len()].copy_from_slice(src);
            b
        };
        let sum = presum.unwrap_or_else(|| cksum(&buf));
        // Internal directory flushes skip unchanged blocks. User writes never do: rewriting identical
        // data must still produce a fresh copy, which is how a rotted block gets healed.
        if privileged && old.addr != 0 && old.sum == sum { return Ok(()); }
        let a = self.alloc_block(privileged)?;
        if let Err(e) = self.dev.write(a, &buf) { self.free_blk(a); return Err(ioerr(e)); }
        if old.addr == 0 { i.blocks += 1; }
        if let Err(e) = self.set_ptr(i, lbn, Ptr { addr: a, sum }) {
            self.free_blk(a);
            if old.addr == 0 { i.blocks -= 1; }
            return Err(e);
        }
        if old.addr != 0 { self.free_blk(old.addr); } // copy-on-write: old block released at commit
        Ok(())
    }

    pub fn write(&mut self, ino: u64, off: u64, data: &[u8], touch: bool, privileged: bool) -> R<usize> {
        if !privileged { self.rw_ino(ino)?; }
        if !privileged && self.bb.free <= RESERVE_BLOCKS + (data.len() / BS) as u64 + 2 && !self.pending_free.is_empty() {
            self.commit()?; // op boundary: safe place to release freed space
        }
        let mut i = self.inode(ino)?;
        if is_dir(i.mode) && !privileged { return Err(EISDIR); }
        let end = off.checked_add(data.len() as u64).ok_or(EFBIG)?;
        if end > MAX_BLOCKS * BSU { return Err(EFBIG); }
        // Whole blocks of a long write are hashed in parallel up front; partial blocks need a read-modify-write first.
        let first_full = if off % BSU == 0 { off } else { (off / BSU + 1) * BSU };
        let nfull = if end > first_full { ((end - first_full) / BSU) as usize } else { 0 };
        let presums: Vec<Sum> = if nfull >= PAR_MIN {
            let chunks: Vec<&[u8]> = (0..nfull).map(|k| &data[(first_full - off) as usize + k * BS..][..BS]).collect();
            par_sums(&chunks)
        } else { vec![] };
        let mut pos = off;
        let mut res = Ok(());
        while pos < end {
            let lbn = pos / BSU;
            let bo = (pos % BSU) as usize;
            let n = (BS - bo).min((end - pos) as usize);
            let src = &data[(pos - off) as usize..][..n];
            let pre = if n == BS && !presums.is_empty() && pos >= first_full { presums.get(((pos - first_full) / BSU) as usize).copied() } else { None };
            if let Err(e) = self.write_block_at(&mut i, lbn, bo, src, privileged, pre) { res = Err(e); break; }
            pos += n as u64;
        }
        if pos > i.size { i.size = pos; }
        if touch && pos > off { i.mtime = now(); i.ctime = i.mtime; }
        self.put_inode(ino, i); // always persist pointer changes, even on error
        match res {
            Ok(()) => Ok(data.len()),
            Err(e) => if pos > off { Ok((pos - off) as usize) } else { Err(e) },
        }
    }

    /// Internal writers (directory, xattr and refcount tables, symlink targets) must store everything:
    /// write() reports a short count when space runs out part-way, which here is an error, never a success.
    fn write_all(&mut self, ino: u64, off: u64, data: &[u8], privileged: bool) -> R<()> {
        let n = self.write(ino, off, data, false, privileged)?;
        if n < data.len() { Err(ENOSPC) } else { Ok(()) }
    }

    pub fn truncate(&mut self, ino: u64, new_size: u64) -> R<()> {
        let mut i = self.inode(ino)?;
        if new_size > MAX_BLOCKS * BSU { return Err(EFBIG); }
        if new_size >= i.size {
            i.size = new_size;
            i.mtime = now(); i.ctime = i.mtime;
            self.put_inode(ino, i);
            return Ok(());
        }
        let from = new_size.div_ceil(BSU);
        let mut res;
        loop { // each pass frees a bounded amount and commits, so every intermediate state is consistent
            res = Ok(());
            self.chunk_begin();
            for slot in (0..NSLOT).rev() {
                if i.ptrs[slot].addr == 0 { continue; }
                if self.budget_hit() { break; }
                let (level, base) = slot_info(slot);
                let mut p = i.ptrs[slot];
                let mut blocks = i.blocks;
                let r = self.free_tree(&mut p, level, base, from, &mut blocks);
                i.ptrs[slot] = p;
                i.blocks = blocks;
                if r.is_err() { res = r; break; }
            }
            let (stopped, low) = (self.free_stopped, self.free_low);
            self.chunk_end();
            if res.is_ok() && stopped {
                if low != u64::MAX { i.size = i.size.min(new_size.max(low * BSU)); } // blocks >= low are gone
                i.mtime = now(); i.ctime = i.mtime;
                self.put_inode(ino, i);
                self.commit()?;
                i = self.inode(ino)?;
                continue;
            }
            break;
        }
        if res.is_ok() {
            let tail = (new_size % BSU) as usize;
            if tail != 0 { // keep the invariant: bytes past EOF in the last block are zero
                let lbn = new_size / BSU;
                match self.get_ptr(&i, lbn) {
                    Ok(old) if old.addr != 0 => {
                        let zeros = vec![0u8; BS - tail];
                        res = self.write_block_at(&mut i, lbn, tail, &zeros, true, None);
                    }
                    Ok(_) => {}
                    Err(e) => res = Err(e),
                }
            }
        }
        if res.is_ok() { i.size = new_size; i.mtime = now(); i.ctime = i.mtime; }
        self.put_inode(ino, i);
        res
    }

    // ---- directories
    fn load_dir(&mut self, ino: u64) -> R<()> {
        if self.dirs.contains_key(&ino) { return Ok(()); }
        let i = self.dir_inode(ino)?;
        let bytes = self.read(ino, 0, i.size as usize)?;
        let d = Dir::decode(&bytes).ok_or_else(|| { slog!("sfs: malformed directory {ino}"); EIO })?;
        self.dirs.insert(ino, d);
        Ok(())
    }
    fn dir_get(&mut self, d: u64, name: &[u8]) -> R<Option<(u64, u8)>> {
        self.load_dir(d)?;
        Ok(self.dirs[&d].e.get(name).copied())
    }
    fn dir_insert(&mut self, d: u64, name: &[u8], v: (u64, u8)) -> R<()> {
        self.load_dir(d)?;
        let dir = self.dirs.get_mut(&d).unwrap();
        dir.insert(name.to_vec(), v);
        let len = dir.len;
        let mut i = self.inode(d)?;
        i.size = len;
        self.put_inode(d, i);
        self.dirty_dirs.insert(d);
        Ok(())
    }
    fn dir_remove(&mut self, d: u64, name: &[u8]) -> R<Option<(u64, u8)>> {
        self.load_dir(d)?;
        let dir = self.dirs.get_mut(&d).unwrap();
        let r = dir.remove(name);
        let len = dir.len;
        let mut i = self.inode(d)?;
        i.size = len;
        self.put_inode(d, i);
        self.dirty_dirs.insert(d);
        Ok(r)
    }
    fn dir_empty(&mut self, d: u64) -> R<bool> {
        self.load_dir(d)?;
        Ok(self.dirs[&d].e.keys().all(|k| k == b".."))
    }
    fn flush_dir(&mut self, d: u64) -> R<()> {
        let Some(dir) = self.dirs.get(&d) else { self.dirty_dirs.remove(&d); return Ok(()) };
        let bytes = dir.encode();
        self.write_all(d, 0, &bytes, true)?;
        if self.inode(d)?.size > bytes.len() as u64 { self.truncate(d, bytes.len() as u64)?; }
        self.dirty_dirs.remove(&d);
        Ok(())
    }

    pub fn lookup(&mut self, parent: u64, name: &[u8]) -> R<(u64, Inode)> {
        self.dir_inode(parent)?;
        let ino = if name == b"." { parent } else {
            self.dir_get(parent, name)?.ok_or(ENOENT)?.0
        };
        Ok((ino, self.inode(ino)?))
    }

    pub fn readdir(&mut self, ino: u64) -> R<Vec<(u64, u8, Vec<u8>)>> {
        self.load_dir(ino)?;
        let d = &self.dirs[&ino];
        let parent = d.e.get(&b".."[..]).map(|x| x.0).unwrap_or(ino);
        let mut v = vec![(ino, T_DIR, b".".to_vec()), (parent, T_DIR, b"..".to_vec())];
        for (n, (i, k)) in &d.e { if n != b".." { v.push((*i, *k, n.clone())); } }
        Ok(v)
    }

    fn alloc_inode(&mut self) -> R<u64> {
        Ok(self.ib.alloc().ok_or(ENOSPC)? + 1)
    }

    pub fn make_root(&mut self, uid: u32, gid: u32) -> R<()> {
        let ino = self.alloc_inode()?;
        assert_eq!(ino, ROOT_INO);
        let t = now();
        let mut d = Dir::default();
        d.insert(b"..".to_vec(), (ROOT_INO, T_DIR));
        let i = Inode { mode: 0o040755, uid, gid, nlink: 2, size: d.len, atime: t, mtime: t, ctime: t, crtime: t, ..Default::default() };
        self.dirs.insert(ROOT_INO, d);
        self.dirty_dirs.insert(ROOT_INO);
        self.put_inode(ROOT_INO, i);
        let r = self.alloc_inode()?;
        assert_eq!(r, REFS_INO);
        self.put_inode(REFS_INO, Inode { mode: 0o100600, nlink: 1, flags: F_REFS, atime: t, mtime: t, ctime: t, crtime: t, ..Default::default() });
        self.commit()
    }

    /// Create any kind of node. `mode` carries the file type; `umask` is applied here (unless a default ACL
    /// on the parent takes over, as POSIX requires). `rdev` is used for character/block devices.
    pub fn mknode(&mut self, parent: u64, name: &[u8], mode: u32, uid: u32, gid: u32, target: Option<&[u8]>,
                  rdev: u32, umask: u32) -> R<(u64, Inode)> {
        self.rw_ino(parent)?;
        chk_name(name)?;
        if name == b"." || name == b".." { return Err(EEXIST); }
        self.dir_inode(parent)?;
        if self.dir_get(parent, name)?.is_some() { return Err(EEXIST); }
        let (mode, acc_acl, def_acl) = self.acl_inherit(parent, mode, umask)?;
        let ino = self.alloc_inode()?;
        let t = now();
        let dir = is_dir(mode);
        let mut i = Inode { mode, uid, gid, nlink: if dir { 2 } else { 1 }, atime: t, mtime: t, ctime: t, crtime: t,
                            rdev, ..Default::default() };
        if dir {
            let mut d = Dir::default();
            d.insert(b"..".to_vec(), (parent, T_DIR));
            i.size = d.len;
            self.dirs.insert(ino, d);
            self.dirty_dirs.insert(ino);
        }
        self.put_inode(ino, i);
        let mut res: R<()> = Ok(());
        if let Some(t) = target { res = self.write_all(ino, 0, t, false); }
        if res.is_ok() { if let Some(a) = &acc_acl { res = self.xset(ino, ACL_ACCESS, a, 0); } }
        if res.is_ok() { if let Some(d) = &def_acl { res = self.xset(ino, ACL_DEFAULT, d, 0); } }
        if let Err(e) = res {
            let mut x = self.inode(ino)?; x.nlink = 0; self.put_inode(ino, x);
            self.destroy_inode(ino);
            return Err(e);
        }
        self.dir_insert(parent, name, (ino, kind_of(mode)))?;
        let mut p = self.inode(parent)?;
        if dir { p.nlink += 1; }
        p.mtime = t; p.ctime = t;
        self.put_inode(parent, p);
        Ok((ino, self.inode(ino)?))
    }

    // ---- extended attributes
    fn xmap_load(&mut self, owner: u64) -> R<()> {
        if self.xattrs.contains_key(&owner) { return Ok(()); }
        let i = self.inode(owner)?;
        let m = if i.xattr_ino == 0 { XMap::default() } else {
            let x = self.inode(i.xattr_ino)?;
            let b = self.read(i.xattr_ino, 0, x.size as usize)?;
            XMap::decode(&b).ok_or_else(|| { slog!("sfs: malformed xattr data for inode {owner}"); EIO })?
        };
        self.xattrs.insert(owner, m);
        Ok(())
    }
    fn xget_opt(&mut self, ino: u64, name: &[u8]) -> R<Option<Vec<u8>>> {
        self.xmap_load(ino)?;
        Ok(self.xattrs[&ino].e.get(name).cloned())
    }
    pub fn getxattr(&mut self, ino: u64, name: &[u8]) -> R<Vec<u8>> {
        chk_xname(name)?;
        self.xget_opt(ino, name)?.ok_or(ENODATA)
    }
    pub fn listxattr(&mut self, ino: u64) -> R<Vec<u8>> {
        self.xmap_load(ino)?;
        let mut out = vec![];
        for n in self.xattrs[&ino].e.keys() { out.extend_from_slice(n); out.push(0); }
        Ok(out)
    }
    pub fn setxattr(&mut self, ino: u64, name: &[u8], val: &[u8], flags: i32) -> R<()> {
        self.rw_ino(ino)?;
        chk_xname(name)?;
        if name == ACL_ACCESS || name == ACL_DEFAULT {
            let acl = acl_parse(val).filter(|a| acl_valid(a)).ok_or(EINVAL)?;
            if name == ACL_ACCESS {
                // The kernel only consults an ACL when the group bits are set (they hold the mask), and a
                // file system must keep mode and ACL consistent: fold the ACL into the mode bits ...
                let mut i = self.inode(ino)?;
                let has_mask = acl.iter().any(|e| e.tag == ACL_MASK);
                let mut m = i.mode & !0o777;
                for e in &acl {
                    let p = (e.perm & 7) as u32;
                    match e.tag {
                        ACL_USER_OBJ => m |= p << 6,
                        ACL_OTHER => m |= p,
                        ACL_MASK => m |= p << 3,
                        ACL_GROUP_OBJ if !has_mask => m |= p << 3,
                        _ => {}
                    }
                }
                i.mode = m;
                i.ctime = now();
                self.put_inode(ino, i);
                // ... and an ACL that is equivalent to plain mode bits is not stored at all.
                if acl.len() == 3 {
                    return match self.removexattr_inner(ino, ACL_ACCESS) { Err(ENODATA) => Ok(()), r => r };
                }
            }
        }
        self.xset(ino, name, val, flags)
    }
    fn xset(&mut self, ino: u64, name: &[u8], val: &[u8], flags: i32) -> R<()> {
        if val.len() > XATTR_MAX_VALUE { return Err(E2BIG); }
        let mut i = self.inode(ino)?;
        self.xmap_load(ino)?;
        let m = &self.xattrs[&ino];
        let old = m.e.get(name).map(|v| XMap::rec(name, v));
        if flags & 1 != 0 && old.is_some() { return Err(EEXIST); }  // XATTR_CREATE
        if flags & 2 != 0 && old.is_none() { return Err(ENODATA); } // XATTR_REPLACE
        if m.len - old.unwrap_or(0) + XMap::rec(name, val) > XATTR_MAX_TOTAL { return Err(ENOSPC); }
        if i.xattr_ino == 0 {
            let x = self.alloc_inode()?;
            let t = now();
            self.put_inode(x, Inode { mode: 0o100600, nlink: 1, flags: F_XATTR, atime: t, mtime: t, ctime: t, crtime: t, ..Default::default() });
            i.xattr_ino = x;
        }
        i.ctime = now();
        self.put_inode(ino, i);
        let m = self.xattrs.get_mut(&ino).unwrap();
        if let Some(o) = old { m.len -= o; }
        m.len += XMap::rec(name, val);
        m.e.insert(name.to_vec(), val.to_vec());
        self.dirty_x.insert(ino);
        Ok(())
    }
    pub fn removexattr(&mut self, ino: u64, name: &[u8]) -> R<()> {
        self.rw_ino(ino)?;
        chk_xname(name)?;
        self.removexattr_inner(ino, name)
    }
    fn removexattr_inner(&mut self, ino: u64, name: &[u8]) -> R<()> {
        self.xmap_load(ino)?;
        let m = self.xattrs.get_mut(&ino).unwrap();
        let Some(v) = m.e.remove(name) else { return Err(ENODATA) };
        m.len -= XMap::rec(name, &v);
        self.dirty_x.insert(ino);
        let mut i = self.inode(ino)?;
        i.ctime = now();
        self.put_inode(ino, i);
        Ok(())
    }
    fn flush_x(&mut self, owner: u64) -> R<()> {
        let Some(m) = self.xattrs.get(&owner) else { self.dirty_x.remove(&owner); return Ok(()) };
        let (empty, bytes) = (m.e.is_empty(), m.encode());
        let Ok(mut i) = self.inode(owner) else { self.xattrs.remove(&owner); self.dirty_x.remove(&owner); return Ok(()) };
        if empty {
            if i.xattr_ino != 0 { let x = i.xattr_ino; self.destroy_inode(x); i.xattr_ino = 0; self.put_inode(owner, i); }
        } else {
            let x = i.xattr_ino;
            self.write_all(x, 0, &bytes, true)?;
            if self.inode(x)?.size > bytes.len() as u64 { self.truncate(x, bytes.len() as u64)?; }
        }
        self.dirty_x.remove(&owner);
        Ok(())
    }

    /// Compute mode / ACLs for a new node from the parent's default ACL (POSIX 1003.1e).
    fn acl_inherit(&mut self, parent: u64, mode: u32, umask: u32) -> R<(u32, Option<Vec<u8>>, Option<Vec<u8>>)> {
        if mode & 0o170000 == 0o120000 { return Ok((mode, None, None)); } // symlinks: no umask, no ACL
        let Some(db) = self.xget_opt(parent, ACL_DEFAULT)? else {
            return Ok(((mode & !0o777) | ((mode & 0o777) & !umask), None, None));
        };
        let mut acl = acl_parse(&db).ok_or(EIO)?;
        let mut m = mode;
        let ne = acl_create_masq(&mut acl, &mut m).ok_or(EIO)?;
        Ok((m, if ne { Some(acl_encode(&acl)) } else { None }, if is_dir(mode) { Some(db) } else { None }))
    }

    fn destroy_inode(&mut self, ino: u64) {
        let Ok(i0) = self.inode(ino) else { return };
        if i0.xattr_ino != 0 { let x = i0.xattr_ino; self.destroy_inode(x); }
        self.xattrs.remove(&ino);
        self.dirty_x.remove(&ino);
        loop { // free in bounded chunks; a crash in between leaves a consistent (orphaned, shrinking) inode
            let Ok(mut i) = self.inode(ino) else { return };
            self.chunk_begin();
            for slot in (0..NSLOT).rev() {
                if i.ptrs[slot].addr == 0 { continue; }
                if self.budget_hit() { break; }
                let (level, base) = slot_info(slot);
                let mut p = i.ptrs[slot];
                let mut blocks = i.blocks;
                let _ = self.free_tree(&mut p, level, base, 0, &mut blocks);
                i.ptrs[slot] = p;
                i.blocks = blocks;
            }
            let (stopped, low) = (self.free_stopped, self.free_low);
            self.chunk_end();
            if !stopped { break; }
            if low != u64::MAX { i.size = i.size.min(low * BSU); }
            self.put_inode(ino, i);
            let _ = self.commit();
        }
        self.put_inode(ino, Inode::default());
        self.ib.clear(ino - 1);
        self.dirs.remove(&ino);
        self.dirty_dirs.remove(&ino);
    }
    fn maybe_destroy(&mut self, ino: u64) {
        if let Ok(i) = self.inode(ino) {
            if i.nlink == 0 && self.open.get(&ino).copied().unwrap_or(0) == 0 { self.destroy_inode(ino); }
        }
    }

    pub fn unlink(&mut self, parent: u64, name: &[u8]) -> R<()> {
        self.rw_ino(parent)?;
        chk_name(name)?;
        self.dir_inode(parent)?;
        let (ino, kind) = self.dir_get(parent, name)?.ok_or(ENOENT)?;
        if kind == T_DIR { return Err(EISDIR); }
        self.dir_remove(parent, name)?;
        let mut i = self.inode(ino)?;
        i.nlink = i.nlink.saturating_sub(1);
        i.ctime = now();
        self.put_inode(ino, i);
        let mut p = self.inode(parent)?;
        p.mtime = now(); p.ctime = p.mtime;
        self.put_inode(parent, p);
        self.maybe_destroy(ino);
        Ok(())
    }

    pub fn rmdir(&mut self, parent: u64, name: &[u8]) -> R<()> {
        self.rw_ino(parent)?;
        chk_name(name)?;
        self.dir_inode(parent)?;
        let (ino, kind) = self.dir_get(parent, name)?.ok_or(ENOENT)?;
        if kind != T_DIR { return Err(ENOTDIR); }
        if !self.dir_empty(ino)? { return Err(ENOTEMPTY); }
        self.dir_remove(parent, name)?;
        let mut p = self.inode(parent)?;
        p.nlink = p.nlink.saturating_sub(1);
        p.mtime = now(); p.ctime = p.mtime;
        self.put_inode(parent, p);
        let mut i = self.inode(ino)?;
        i.nlink = 0;
        self.put_inode(ino, i);
        self.destroy_inode(ino);
        Ok(())
    }

    pub fn link(&mut self, ino: u64, np: u64, nname: &[u8]) -> R<Inode> {
        self.rw_ino(ino)?;
        self.rw_ino(np)?;
        chk_name(nname)?;
        let mut i = self.inode(ino)?;
        if is_dir(i.mode) { return Err(EPERM); }
        self.dir_inode(np)?;
        if self.dir_get(np, nname)?.is_some() { return Err(EEXIST); }
        if i.nlink == u32::MAX { return Err(EMLINK); }
        self.dir_insert(np, nname, (ino, kind_of(i.mode)))?;
        i.nlink += 1;
        i.ctime = now();
        self.put_inode(ino, i.clone());
        Ok(i)
    }

    fn is_ancestor(&mut self, a: u64, mut cur: u64) -> R<bool> {
        for _ in 0..1u32 << 20 { // a damaged directory tree with a longer ".." cycle must not spin forever either
            if cur == a { return Ok(true); }
            if cur == ROOT_INO { return Ok(false); }
            let up = self.dir_get(cur, b"..")?.ok_or(EIO)?.0;
            // a directory that is its own parent (the root of a snapshot made by SFS 1.0.0) ends the walk: without this
            // check the loop never ended and the whole filesystem hung
            if up == cur { return Ok(false); }
            cur = up;
        }
        Err(EIO)
    }

    pub fn rename(&mut self, p: u64, name: &[u8], np: u64, nname: &[u8], noreplace: bool) -> R<()> {
        self.rw_ino(p)?;
        self.rw_ino(np)?;
        chk_name(name)?;
        chk_name(nname)?;
        if name == b"." || name == b".." || nname == b"." || nname == b".." { return Err(EINVAL); }
        self.dir_inode(p)?;
        self.dir_inode(np)?;
        let (sino, skind) = self.dir_get(p, name)?.ok_or(ENOENT)?;
        self.rw_ino(sino)?; // moving /.snapshots (or anything of a snapshot) is not allowed
        let sdir = skind == T_DIR;
        let mut destroy_later = None;
        let existing = self.dir_get(np, nname)?;
        if let Some((dino, dkind)) = existing {
            if dino == sino { return Ok(()); }
            if noreplace { return Err(EEXIST); }
            self.rw_ino(dino)?;
            if sdir {
                if dkind != T_DIR { return Err(ENOTDIR); }
                if !self.dir_empty(dino)? { return Err(ENOTEMPTY); }
            } else if dkind == T_DIR { return Err(EISDIR); }
        }
        if sdir && p != np && self.is_ancestor(sino, np)? { return Err(EINVAL); }
        if let Some((dino, dkind)) = existing {
            self.dir_remove(np, nname)?;
            let mut di = self.inode(dino)?;
            if dkind == T_DIR {
                di.nlink = 0;
                let mut n = self.inode(np)?; n.nlink = n.nlink.saturating_sub(1); self.put_inode(np, n);
            } else { di.nlink = di.nlink.saturating_sub(1); }
            di.ctime = now();
            self.put_inode(dino, di);
            destroy_later = Some(dino); // freeing a huge file may commit; never do that mid-rename
        }
        self.dir_remove(p, name)?;
        self.dir_insert(np, nname, (sino, skind))?;
        if sdir && p != np {
            self.dir_insert(sino, b"..", (np, T_DIR))?;
            let mut a = self.inode(p)?; a.nlink = a.nlink.saturating_sub(1); self.put_inode(p, a);
            let mut b = self.inode(np)?; b.nlink += 1; self.put_inode(np, b);
        }
        let t = now();
        for d in [p, np] { let mut x = self.inode(d)?; x.mtime = t; x.ctime = t; self.put_inode(d, x); }
        let mut s = self.inode(sino)?; s.ctime = t; self.put_inode(sino, s);
        if let Some(d) = destroy_later { self.maybe_destroy(d); }
        Ok(())
    }

    /// renameat2(RENAME_EXCHANGE): atomically swap two existing directory entries.
    pub fn exchange(&mut self, p: u64, name: &[u8], np: u64, nname: &[u8]) -> R<()> {
        self.rw_ino(p)?; // snapshots are read-only: nothing may be swapped into or out of one
        self.rw_ino(np)?;
        chk_name(name)?;
        chk_name(nname)?;
        if name == b"." || name == b".." || nname == b"." || nname == b".." { return Err(EINVAL); }
        self.dir_inode(p)?;
        self.dir_inode(np)?;
        let (a, ak) = self.dir_get(p, name)?.ok_or(ENOENT)?;
        let (b, bk) = self.dir_get(np, nname)?.ok_or(ENOENT)?;
        self.rw_ino(a)?; // e.g. /.snapshots itself
        self.rw_ino(b)?;
        if a == b { return Ok(()); }
        let (ad, bd) = (ak == T_DIR, bk == T_DIR);
        if p != np {
            if ad && self.is_ancestor(a, np)? { return Err(EINVAL); } // would put a directory inside itself
            if bd && self.is_ancestor(b, p)? { return Err(EINVAL); }
        }
        self.dir_insert(p, name, (b, bk))?;
        self.dir_insert(np, nname, (a, ak))?;
        let t = now();
        if p != np {
            if ad { self.dir_insert(a, b"..", (np, T_DIR))?; }
            if bd { self.dir_insert(b, b"..", (p, T_DIR))?; }
            let mut x = self.inode(p)?;
            x.nlink = (x.nlink as i64 + bd as i64 - ad as i64) as u32;
            self.put_inode(p, x);
            let mut y = self.inode(np)?;
            y.nlink = (y.nlink as i64 + ad as i64 - bd as i64) as u32;
            self.put_inode(np, y);
        }
        for d in [p, np, a, b] { let mut x = self.inode(d)?; x.ctime = t; if d == p || d == np { x.mtime = t; } self.put_inode(d, x); }
        Ok(())
    }

    // ---- reflinks: block-granular sharing of data between files (copy_file_range)
    fn load_refs(&mut self) -> R<()> {
        let i = match self.inode(REFS_INO) { Ok(i) => i, Err(ENOENT) => return Ok(()), Err(e) => return Err(e) };
        let b = self.read(REFS_INO, 0, i.size as usize)?;
        self.refs = match RefMap::decode(&b) { Some(r) => r, None => { slog!("sfs: refcount table is malformed"); return Err(EIO); } };
        Ok(())
    }
    fn flush_refs(&mut self) -> R<()> {
        if !self.refs_dirty { return Ok(()); }
        let bytes = self.refs.encode();
        self.write_all(REFS_INO, 0, &bytes, true)?;
        if self.inode(REFS_INO)?.size > bytes.len() as u64 { self.truncate(REFS_INO, bytes.len() as u64)?; }
        self.refs_dirty = false;
        Ok(())
    }

    fn copy_plain(&mut self, s: u64, so: u64, d: u64, dof: u64, n: u64) -> R<u64> {
        let mut done = 0;
        while done < n {
            let chunk = (n - done).min(1 << 20) as usize;
            let data = self.read(s, so + done, chunk)?;
            if data.is_empty() { break; }
            let w = match self.write(d, dof + done, &data, true, false) {
                Ok(w) => w,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            };
            done += w as u64;
            if w < data.len() { break; }
            // a long copy must not grow one transaction past what the journal can hold
            if self.txn_checkpoint().is_err() { break; } // the data written so far is reported; the next commit retries
        }
        Ok(done)
    }
    /// Rough number of metadata blocks the open transaction will write.
    pub(crate) fn txn_load(&self) -> usize {
        self.dirty_meta.len() + self.dirty_inodes.len() + self.dirty_dirs.len() + self.dirty_x.len()
            + self.ib.dirty.len() + self.bb.dirty.len() + self.pend_bm.len()
    }
    /// Between the steps of a long operation (where the in-memory state is consistent): commit if the transaction is
    /// getting big. Without this a single huge copy_file_range (or snapshot) overflowed the journal and was committed in
    /// several separate journal transactions, so a crash in between left the filesystem inconsistent (or unmountable).
    pub(crate) fn txn_checkpoint(&mut self) -> R<()> {
        if !self.in_commit && self.txn_load() >= TXN_SOFT { self.commit()?; }
        Ok(())
    }
    /// Make dst blocks [ld, ld+n) share src blocks [ls, ls+n) instead of copying them.
    fn share_blocks(&mut self, sino: u64, ls: u64, dino: u64, ld: u64, n: u64) -> R<u64> {
        let mut s = self.inode(sino)?;
        let mut d = self.inode(dino)?;
        let mut res = Ok(());
        let mut done = 0;
        for k in 0..n {
            // sharing needs no data blocks, but it can allocate index blocks: never eat into the metadata reserve
            if self.bb.free <= RESERVE_BLOCKS { res = Err(ENOSPC); break; }
            if !self.in_commit && self.txn_load() >= TXN_SOFT {
                // commit what is shared so far (a consistent state: pointers, refcounts and size agree), so that no
                // single transaction outgrows the journal
                let end = (ld + done) * BSU;
                if end > d.size { d.size = end; }
                d.mtime = now(); d.ctime = d.mtime;
                self.put_inode(dino, d);
                let r = self.commit();
                d = self.inode(dino)?;
                s = self.inode(sino)?;
                if let Err(e) = r { res = Err(e); break; }
            }
            let src_view = if sino == dino { d.clone() } else { s.clone() };
            let step = (|| -> R<()> {
                let sp = self.get_ptr(&src_view, ls + k)?;
                let old = self.get_ptr(&d, ld + k)?;
                if sp.addr == old.addr { return Ok(()); }
                if sp.addr == 0 { // source hole: punch the destination
                    self.set_ptr(&mut d, ld + k, Ptr::default())?;
                    d.blocks = d.blocks.saturating_sub(1);
                    self.free_blk(old.addr);
                    return Ok(());
                }
                self.set_ptr(&mut d, ld + k, sp)?;
                self.share_blk(sp.addr);
                if old.addr != 0 { self.free_blk(old.addr); } else { d.blocks += 1; }
                Ok(())
            })();
            if let Err(e) = step { res = Err(e); break; }
            done += 1;
        }
        let end = (ld + done) * BSU;
        if end > d.size { d.size = end; }
        if done > 0 { d.mtime = now(); d.ctime = d.mtime; }
        self.put_inode(dino, d);
        match res { Err(e) if done == 0 => Err(e), _ => Ok(done) } // report progress; the caller sees the shortfall
    }

    /// copy_file_range(): block-aligned stretches are shared (copy-on-write) rather than copied.
    pub fn copy_range(&mut self, sino: u64, soff: u64, dino: u64, doff: u64, len: u64) -> R<u64> {
        self.rw_ino(dino)?;
        let s = self.inode(sino)?;
        let d = self.inode(dino)?;
        if is_dir(s.mode) || is_dir(d.mode) { return Err(EISDIR); }
        if s.mode & 0o170000 != 0o100000 || d.mode & 0o170000 != 0o100000 { return Err(EINVAL); }
        if soff >= s.size { return Ok(0); }
        let len = len.min(s.size - soff);
        if len == 0 { return Ok(0); }
        if sino == dino && soff < doff + len && doff < soff + len { return Err(EINVAL); }
        if doff.checked_add(len).map_or(true, |e| e > MAX_BLOCKS * BSU) { return Err(EFBIG); }
        if soff % BSU != doff % BSU { return self.copy_plain(sino, soff, dino, doff, len); }
        let end = soff + len;
        let head = ((BSU - soff % BSU) % BSU).min(len);
        let mut done = 0;
        if head > 0 { done += self.copy_plain(sino, soff, dino, doff, head)?; if done < head { return Ok(done); } }
        let nblk = (len - head) / BSU;
        if nblk > 0 {
            let sh = self.share_blocks(sino, (soff + head) / BSU, dino, (doff + head) / BSU, nblk);
            match sh {
                Ok(k) => { done += k * BSU; if k < nblk { return Ok(done); } } // ran out of room: a short copy
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            }
        }
        let tail = end - (soff + done);
        if tail > 0 {
            match self.copy_plain(sino, soff + done, dino, doff + done, tail) {
                Ok(k) => done += k,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            }
        }
        Ok(done)
    }

    pub fn setattr(&mut self, ino: u64, mode: Option<u32>, uid: Option<u32>, gid: Option<u32>,
                   size: Option<u64>, atime: Option<u64>, mtime: Option<u64>) -> R<Inode> {
        self.rw_ino(ino)?;
        if let Some(sz) = size {
            if is_dir(self.inode(ino)?.mode) { return Err(EISDIR); }
            self.truncate(ino, sz)?;
        }
        if let Some(m) = mode { // chmod must keep an access ACL's user/mask/other entries in step
            if let Some(ab) = self.xget_opt(ino, ACL_ACCESS)? {
                if let Some(mut acl) = acl_parse(&ab) {
                    acl_chmod(&mut acl, m);
                    self.xset(ino, ACL_ACCESS, &acl_encode(&acl), 0)?;
                }
            }
        }
        let mut i = self.inode(ino)?;
        if let Some(m) = mode { i.mode = (i.mode & 0o170000) | (m & 0o7777); }
        if let Some(u) = uid { i.uid = u; }
        if let Some(g) = gid { i.gid = g; }
        if let Some(t) = atime { i.atime = t; }
        if let Some(t) = mtime { i.mtime = t; }
        i.ctime = now();
        self.put_inode(ino, i.clone());
        Ok(i)
    }

    pub fn readlink(&mut self, ino: u64) -> R<Vec<u8>> {
        let i = self.inode(ino)?;
        if i.mode & 0o170000 != 0o120000 { return Err(EINVAL); }
        self.read(ino, 0, i.size as usize)
    }

    pub fn opened(&mut self, ino: u64) { *self.open.entry(ino).or_insert(0) += 1; }
    pub fn released(&mut self, ino: u64) {
        if let Some(c) = self.open.get_mut(&ino) {
            *c -= 1;
            if *c == 0 { self.open.remove(&ino); }
        }
        self.maybe_destroy(ino);
    }

    pub fn statfs(&self) -> StatFs {
        let free = self.bb.free + self.pending_free.len() as u64;
        // the metadata reserve is never handed out to ordinary writes, so it is not "available"
        StatFs { blocks: self.sb.total - self.sb.data_start - 1, free, avail: free.saturating_sub(RESERVE_BLOCKS),
                 files: self.sb.inodes, ffree: self.ib.free }
    }

    /// Crash-test hook: SFS_FAULT=<point> SFS_FAULT_N=<n> aborts the process at <point>
    /// during the n-th commit. Used by crash_test.sh to prove journal recovery.
    fn fault(&self, point: &str) {
        if let Ok(p) = std::env::var("SFS_FAULT") {
            let n: u64 = std::env::var("SFS_FAULT_N").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
            if p == point && self.commits == n {
                slog!("sfs: FAULT INJECTION: aborting at '{point}' during commit #{n}");
                std::process::abort();
            }
        }
    }

    // ---- TRIM / discard
    fn queue_discard(&mut self, mut blocks: Vec<u64>) {
        blocks.retain(|b| *b >= self.sb.data_start);
        blocks.sort_unstable();
        blocks.dedup();
        let mut i = 0;
        while i < blocks.len() {
            let start = blocks[i];
            let mut len = 1;
            while i + (len as usize) < blocks.len() && blocks[i + len as usize] == start + len { len += 1; }
            i += len as usize;
            let (mut s0, mut l0) = (start, len);
            if let Some((&ps, &pl)) = self.discard_q.range(..=s0).next_back() { // merge with the extent before ...
                if ps + pl >= s0 { s0 = ps; l0 = (start + len).max(ps + pl) - ps; self.discard_q.remove(&ps); }
            }
            while let Some((&ns, &nl)) = self.discard_q.range(s0..).next() { // ... and any that follow
                if ns > s0 + l0 { break; }
                l0 = l0.max(ns + nl - s0);
                self.discard_q.remove(&ns);
            }
            self.discard_q.insert(s0, l0);
        }
        if !self.discard_q.is_empty() && self.discard_since.is_none() { self.discard_since = Some(Instant::now()); }
    }
    pub fn discard_possible(&self) -> bool { !self.readonly && self.dev.vol.discard_capable() }

    /// Discard up to `budget` queued blocks. Each extent is trimmed to the blocks that are still free *now*.
    pub fn discard_step(&mut self, budget: u64) -> u64 {
        if !self.discard_enabled || self.readonly { return 0; }
        if !self.dev.vol.discard_capable() { self.discard_q.clear(); self.discard_since = None; return 0; }
        let mut taken = 0;
        while taken < budget {
            let Some((&s, &l)) = self.discard_q.iter().next() else { break };
            self.discard_q.remove(&s);
            let take = l.min(budget - taken);
            if take < l { self.discard_q.insert(s + take, l - take); }
            taken += take;
            let (mut b, end) = (s, s + take);
            while b < end {
                let Some((fs, fl)) = self.bb.next_free_run(b, end) else { break };
                let fe = (fs + fl).min(end);
                if fs >= self.sb.data_start && self.dev.vol.discard(fs, fe - fs).is_ok() { self.discarded_blocks += fe - fs; }
                b = fe;
            }
        }
        if self.discard_q.is_empty() { self.discard_since = None; }
        taken
    }
    /// Called about once a second: lets freed blocks settle for 2 s (they are often reallocated at once), then
    /// discards them in bounded slices so the filesystem never stalls.
    pub fn discard_tick(&mut self) {
        if let Some(t) = self.discard_since { if t.elapsed() >= Duration::from_secs(2) { self.discard_step(1 << 16); } } // 256 MiB per tick
    }

    /// FITRIM / `sfs trim`: discard free space in [*cursor, end) (blocks), runs of at least `minlen` blocks, at most
    /// `budget` blocks per call so that callers can release the lock between slices. Returns blocks discarded.
    pub fn trim_chunk(&mut self, cursor: &mut u64, end: u64, minlen: u64, budget: u64) -> u64 {
        let end = end.min(self.sb.total - 1);
        // Only ever trim against a durable state: if anything is uncommitted, commit it first, and give up if that fails
        // (an in-memory bitmap that is ahead of the disk must never decide what gets discarded).
        if self.is_dirty() && self.commit().is_err() { *cursor = end; return 0; }
        let mut done = 0;
        while done < budget && *cursor < end {
            let Some((fs, fl)) = self.bb.next_free_run(*cursor, end) else { *cursor = end; break };
            let fe = (fs + fl).min(end);
            if fe - fs < minlen || fs < self.sb.data_start { *cursor = fe; continue; }
            let take = (fe - fs).min(budget - done);
            if self.dev.vol.discard(fs, take).is_err() { *cursor = end; break; }
            self.discarded_blocks += take;
            done += take;
            *cursor = fs + take;
        }
        done
    }
    pub fn data_start(&self) -> u64 { self.sb.data_start }
    pub fn total_blocks(&self) -> u64 { self.sb.total }

    /// Extend the filesystem to the size of the volume under it (or to the limit its bitmap was laid out for).
    /// Crash-safe ordering: new backup superblock, then the bitmap (new space free), then the primary superblock; a crash
    /// at any point leaves either the old or the new filesystem, at worst one leaked block that `scrub --repair` returns.
    pub fn grow_fs(&mut self) -> R<Option<(u64, u64)>> {
        let old = self.sb.total;
        let new = self.dev.vol.logical.min(self.sb.cap_blocks());
        if new <= old { return Ok(None); }
        if new - old < 8 { return Ok(None); }
        let mut nsb = self.sb.clone();
        nsb.total = new;
        nsb.cap = self.sb.cap_blocks(); // pin the limit: bitmap blocks stay exactly as laid out
        if nsb.cap < new || Super::layout_ex(new, nsb.cap, nsb.inodes).fields() != nsb.fields() { return Err(libc::EINVAL); }
        let enc = nsb.encode();
        self.dev.vol.write(new - 1, &enc).map_err(ioerr)?; // 1. backup superblock at the new end
        self.dev.vol.sync().map_err(ioerr)?;
        self.sb = nsb;
        self.bulk_ok = true; // a large grow rewrites many bitmap blocks: harmless if only some of them land
        self.bb.grow(new); // 2. new blocks become free (journalled with the rest)
        self.bb.set(new - 1);
        self.commit()?;
        self.dev.vol.write(0, &enc).map_err(ioerr)?; // 3. primary superblock: the switch-over
        self.dev.vol.sync().map_err(ioerr)?;
        self.bb.clear(old - 1); // 4. the old backup superblock block is ordinary space again
        self.commit()?;
        Ok(Some((old, new)))
    }

    // ---- journal + commit
    pub fn is_dirty(&self) -> bool {
        !self.readonly && !(self.dirty_meta.is_empty() && self.dirty_inodes.is_empty() && self.dirty_dirs.is_empty()
          && self.dirty_x.is_empty() && !self.refs_dirty && self.pending_free.is_empty() && self.ib.dirty.is_empty() && self.bb.dirty.is_empty())
    }
    /// Idle housekeeping for the write-intent bitmap (nothing written lately and nothing waiting to be committed).
    pub fn wib_tick(&mut self) { if !self.readonly && !self.is_dirty() { self.dev.vol.wib_idle(); } }
    pub fn since_commit(&self) -> Duration { self.last_commit.elapsed() }

    /// Called between operations: commits when the open transaction is large or old.
    pub fn tick(&mut self) {
        let load = self.dirty_meta.len() + self.dirty_inodes.len() + self.dirty_dirs.len() + self.dirty_x.len()
            + self.ib.dirty.len() + self.bb.dirty.len();
        if (load >= COMMIT_DIRTY || self.pending_free.len() > 4096
            || (self.is_dirty() && self.since_commit() >= COMMIT_INTERVAL)) && self.commit().is_err() {
            slog!("sfs: commit failed");
        }
    }

    pub fn commit(&mut self) -> R<()> {
        if self.in_commit || !self.is_dirty() { return Ok(()); }
        self.in_commit = true;
        let r = self.commit_inner();
        self.in_commit = false;
        if r.is_ok() { self.dev.vol.wib_checkpoint(); } // the commit synced every member: older write-intent marks can go
        r
    }

    fn commit_inner(&mut self) -> R<()> {
        self.commits += 1;
        // 1. materialize directory contents (may dirty more metadata)
        let dirs: Vec<u64> = self.dirty_dirs.iter().copied().collect();
        for d in dirs { self.flush_dir(d)?; }
        let xs: Vec<u64> = self.dirty_x.iter().copied().collect();
        for x in xs { self.flush_x(x)?; }
        self.flush_refs()?;
        // 1b. checksums of the indirect blocks changed by this transaction
        let inos: Vec<u64> = self.dirty_inodes.iter().copied().collect();
        for ino in inos {
            let Some(mut i) = self.inodes.get(&ino).cloned() else { continue };
            let mut changed = false;
            for slot in 9..NSLOT {
                let mut p = i.ptrs[slot];
                self.finalize_node(&mut p, (slot - 8) as u32);
                if p.sum != i.ptrs[slot].sum { i.ptrs[slot] = p; changed = true; }
            }
            if changed { self.inodes.insert(ino, i); }
        }
        // 2. blocks freed by this transaction become free in the bitmap (and reusable after commit)
        let freed = std::mem::take(&mut self.pending_free);
        for a in &freed { self.bb.clear(*a); }
        if let Err(e) = self.commit_blocks() {
            // The transaction is not (or only partly) on disk, so the committed state still references what it frees:
            // those blocks must not become allocatable (or discardable) until a later commit succeeds.
            for a in &freed { self.bb.set(*a); }
            let mut f = freed;
            f.append(&mut self.pending_free);
            self.pending_free = f;
            return Err(e);
        }
        self.after_commit(freed);
        Ok(())
    }

    /// Steps 3-5 of a commit: collect the changed metadata blocks, then journal and checkpoint them.
    fn commit_blocks(&mut self) -> R<()> {
        // 3. gather every metadata block that changed
        let mut blocks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        for a in &self.dirty_meta { blocks.insert(*a, self.meta[a].clone()); }
        let mut by_blk: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for ino in &self.dirty_inodes { by_blk.entry(self.sb.it_start + (ino - 1) / INODES_PER_BLOCK).or_default().push(*ino); }
        for (blk, inos) in by_blk {
            let seed = self.sb.seed;
            let first = (blk - self.sb.it_start) * INODES_PER_BLOCK; // inode number - 1 of slot 0
            let (ibm, dirty) = (&self.ib, &self.dirty_inodes);
            // a slot is acceptable if it verifies, or if nothing live is supposed to be stored there
            let all_ok = |x: &[u8]| (0..INODES_PER_BLOCK as usize).all(|k| {
                Inode::decode(&x[k * INODE_SIZE..(k + 1) * INODE_SIZE], seed).is_some()
                    || !ibm.test(first + k as u64) || dirty.contains(&(first + k as u64 + 1))
            });
            let mut b = match self.dev.read_ok(blk, &all_ok) {
                Ok(b) => b,
                Err(_) => self.dev.read(blk).map_err(ioerr)?, // damaged neighbours: keep them as-is, scrub will report
            };
            for ino in inos {
                let off = ((ino - 1) % INODES_PER_BLOCK) as usize * INODE_SIZE;
                self.inodes[&ino].encode(&mut b[off..off + INODE_SIZE], self.sb.seed);
            }
            blocks.insert(blk, b);
        }
        for b in &self.ib.dirty { blocks.insert(self.ib.start + b, self.ib.encode_block(*b)); }
        for b in &self.bb.dirty { blocks.insert(self.bb.start + b, self.bb.encode_block(*b)); }
        // 4. ORDERED MODE: all new data blocks reach the disk before metadata that points to them
        self.dev.sync().map_err(ioerr)?;
        self.fault("before_journal");
        // 5. write-ahead log, then checkpoint to home locations
        let list: Vec<(u64, Vec<u8>)> = blocks.into_iter().collect();
        if list.len() > MAX_TXN && !self.bulk_ok {
            // Only crash-atomic up to MAX_TXN blocks. Long operations commit part-way (txn_checkpoint) to stay far below
            // this; reaching it means some path is missing a checkpoint.
            slog!("sfs: WARNING: transaction of {} metadata blocks exceeds the journal ({MAX_TXN}); it is written in {} steps and is not crash-atomic",
                list.len(), list.len().div_ceil(MAX_TXN));
        }
        for chunk in list.chunks(MAX_TXN) {
            self.journal_write(chunk)?;
            self.fault("after_journal");
            for (k, (a, b)) in chunk.iter().enumerate() {
                self.dev.write(*a, b).map_err(ioerr)?;
                if k == chunk.len() / 2 { let _ = self.dev.sync(); self.fault("mid_checkpoint"); }
            }
            self.dev.sync().map_err(ioerr)?;
        }
        Ok(())
    }

    /// Step 6: the transaction is complete.
    fn after_commit(&mut self, freed: Vec<u64>) {
        self.dirty_meta.clear(); self.dirty_inodes.clear();
        self.ib.dirty.clear(); self.bb.dirty.clear();
        self.new_in_txn.clear();
        self.pend_bm.clear();
        self.last_commit = Instant::now();
        self.bulk_ok = false;
        // The transaction that freed these blocks is now on disk, so nothing committed refers to them any more.
        if self.discard_enabled {
            let mut all = freed;
            all.append(&mut self.imm_freed);
            self.queue_discard(all);
        } else { self.imm_freed.clear(); }
        if self.inodes.len() > 65536 { self.inodes.clear(); }
        if self.meta.len() > 16384 { self.meta.clear(); }
        if self.dirs.len() > 4096 { self.dirs.retain(|k, _| self.dirty_dirs.contains(k)); }
    }

    fn journal_write(&mut self, chunk: &[(u64, Vec<u8>)]) -> R<()> {
        let count = chunk.len();
        let nt = (count * 8).div_ceil(BS);
        let mut buf = vec![0u8; (1 + nt + count + 1) * BS];
        wr(&mut buf, 0, J_HDR); wr(&mut buf, 8, self.seq); wr(&mut buf, 16, count as u64);
        seal(&mut buf[..BS]);
        for (k, (a, b)) in chunk.iter().enumerate() {
            wr(&mut buf, BS + k * 8, *a);
            let d = (1 + nt + k) * BS;
            buf[d..d + BS].copy_from_slice(b);
        }
        let cm = (1 + nt + count) * BS;
        let s = cksum(&buf[..cm]);
        wr(&mut buf, cm, J_CMT); wr(&mut buf, cm + 8, self.seq); buf[cm + 16..cm + 48].copy_from_slice(&s);
        if std::env::var("SFS_FAULT").as_deref() == Ok("torn_journal") && self.commits == std::env::var("SFS_FAULT_N").ok().and_then(|v| v.parse().ok()).unwrap_or(1) {
            // simulate power loss before the commit record reached the disk
            self.dev.write_range(self.sb.jstart, &buf[..cm]).map_err(ioerr)?;
            let _ = self.dev.sync();
            self.fault("torn_journal");
        }
        self.dev.write_range(self.sb.jstart, &buf).map_err(ioerr)?;
        self.dev.sync().map_err(ioerr)?;
        self.seq += 1;
        Ok(())
    }

    /// Clean shutdown: commit and invalidate the journal.
    pub fn shutdown(&mut self) -> R<()> {
        if self.readonly { return Ok(()); }
        // Nobody can still hold a file open once the volume is going away, but the kernel delivers `release` lazily and
        // some may never arrive: finish deleting files that were unlinked while open so they don't linger as orphans.
        let pending: Vec<u64> = self.open.keys().copied().collect();
        self.open.clear();
        for ino in pending { self.maybe_destroy(ino); }
        self.commit()?;
        self.discard_step(1 << 18); // up to 1 GiB; the rest is caught up by the next mount or an fstrim
        self.dev.write(self.sb.jstart, &vec![0u8; BS]).map_err(ioerr)?;
        self.dev.sync().map_err(ioerr)?;
        self.dev.vol.set_dirty(false).map_err(ioerr)
    }
}

// ------------------------------------------------------------- open / mkfs / admin

#[derive(Default)]
pub struct OpenOpts { pub lenient: bool, pub secret: Option<Vec<u8>>, pub degraded: bool, pub mount: bool, pub heal: bool, pub readonly: bool, pub discard: Option<bool> }

pub struct MkfsOpts {
    pub paths: Vec<String>, pub size: Option<u64>, pub level: Level, pub inner: Option<(Level, usize)>, pub chunk_kib: u64,
    pub secret: Option<Vec<u8>>, pub kdf: KdfParams, pub uid: u32, pub gid: u32,
    pub label: String, // volume name ("" = none)
    pub hash: HashAlg, // checksum algorithm (default BLAKE3)
    pub init_parity: bool, // RAID 5 on used disks: scan the whole array and fix parity now (otherwise it is skipped)
    pub discard: Option<bool>, // TRIM the whole device first: None = block devices only, Some(true) = also image files
    pub wib: bool, // write-intent bitmap on RAID 5/6 volumes (default on)
    pub grow_limit: Option<u64>, // bytes: the largest size the filesystem can later be grown to (default: 4x, at most 8 TiB)
}

fn read_super(vol: &Volume) -> io::Result<Super> {
    Super::decode(&vol.read(0)?)
        .or_else(|| vol.read(vol.logical - 1).ok().and_then(|b| Super::decode(&b)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no valid sfs superblock"))
}

pub struct Probe { pub encrypted: bool, pub status: String, pub discard: bool }
/// Inspect a volume without needing its key.
/// Inspect a volume without needing its key. Read-only (and so lock-free): works on a mounted volume too.
pub fn probe(paths: &[String]) -> io::Result<Probe> {
    let vol = Volume::open(paths, true, true)?;
    let sb = read_super(&vol)?;
    Ok(Probe { encrypted: sb.encrypted(), status: vol.status(), discard: vol.discard_capable() })
}

/// Grow a filesystem to fill its (already enlarged) volume. Offline. Returns (old blocks, new blocks), or None when
/// the filesystem already fills the volume (or has reached the limit it was laid out for).
pub fn grow_fs(paths: &[String], secret: Option<Vec<u8>>) -> io::Result<Option<(u64, u64, u64)>> {
    let mut c = Core::open(paths, &OpenOpts { lenient: false, secret, degraded: false, mount: false, heal: false, readonly: false, discard: None })?;
    let r = c.grow_fs().map_err(|e| io::Error::from_raw_os_error(e));
    let limit = c.sb.cap_blocks();
    c.shutdown().map_err(io::Error::from_raw_os_error)?;
    r.map(|x| x.map(|(a, b)| (a, b, limit)))
}

pub fn errno_msg(e: i32) -> String {
    match e {
        libc::EEXIST => "a snapshot with that name already exists".into(),
        libc::ENOENT => "no such snapshot".into(),
        libc::EBUSY => "a file in a snapshot is open: close it first".into(),
        libc::ENOSPC => "not enough free space or inodes (a snapshot needs one inode per file and directory, and some index blocks)".into(),
        libc::EROFS => "the volume is mounted read-only".into(),
        _ => io::Error::from_raw_os_error(e).to_string(),
    }
}

/// Snapshot commands on an unmounted volume (`op` is "create", "delete" or "list").
pub fn snapshot_offline(paths: &[String], secret: Option<Vec<u8>>, op: &str, name: &str) -> Result<String, String> {
    let mut c = Core::open(paths, &OpenOpts { lenient: false, secret, degraded: false, mount: false, heal: false, readonly: false, discard: None }).map_err(|e| e.to_string())?;
    let r = match op {
        "create" => c.snapshot_create(name.as_bytes()).map(|k| format!("snapshot {name} created ({k} inodes)\n")),
        "delete" => c.snapshot_delete(name.as_bytes()).map(|_| format!("snapshot {name} deleted\n")),
        _ => c.snapshot_report(),
    };
    let sd = c.shutdown();
    let out = r.map_err(errno_msg)?;
    sd.map_err(|e| io::Error::from_raw_os_error(e).to_string())?;
    Ok(out)
}

/// Replace the passphrase / key file. Only the wrapped master key changes; no data is re-encrypted.
pub fn change_secret(paths: &[String], old: &[u8], new: &[u8], kdf: KdfParams) -> io::Result<()> {
    let vol = Volume::open(paths, true, false)?;
    let mut sb = read_super(&vol)?;
    if !sb.encrypted() { return Err(io::Error::new(io::ErrorKind::InvalidInput, "filesystem is not encrypted")); }
    let master = crypt::unwrap_key(&sb.key, old)?;
    sb.key = crypt::rewrap(&master, new, kdf)?;
    let enc = sb.encode();
    vol.write(0, &enc)?;
    vol.write(sb.total - 1, &enc)?;
    vol.sync()
}

pub fn rebuild(new_devs: &[String], members: &[String]) -> io::Result<String> {
    let mut vol = Volume::open(members, true, false)?;
    let ms = vol.rebuild_into(new_devs)?;
    let list: Vec<String> = ms.iter().map(|m| m.to_string()).collect();
    Ok(format!("member(s) {} rebuilt{}\n{}", list.join(", "), if new_devs.is_empty() { String::new() } else { format!(" onto {}", new_devs.join(", ")) }, vol.status()))
}

/// TRIM every device before formatting (what `mkfs.ext4` does by default): the SSD starts with all of its
/// space known to be free. Block devices by default; image files (hole punching) only when asked.
fn discard_devices(paths: &[String], mode: Option<bool>) {
    for p in paths {
        let Ok(f) = OpenOptions::new().read(true).write(true).open(p) else { continue };
        let Ok(md) = f.metadata() else { continue };
        let blk = md.file_type().is_block_device();
        if !mode.unwrap_or(blk) { continue; }
        if blk && !blockdev_can_discard(&f) { println!("sfs: {p}: device does not support discard; skipped"); continue; }
        let len = if blk { let mut r = &f; r.seek(SeekFrom::End(0)).unwrap_or(0) } else { md.len() };
        let mut off = 0;
        while off < len {
            let n = (1u64 << 30).min(len - off); // 1 GiB slices
            if let Err(e) = discard_range(&f, off, n) { println!("sfs: {p}: discard not possible ({e}); continuing without it"); return; }
            off += n;
        }
        println!("sfs: discarded {} MiB on {p}", len >> 20);
    }
}

/// `sfs trim` on an UNMOUNTED volume: discard every free block. (Mounted volumes use `fstrim`.)
pub fn trim_offline(paths: &[String], secret: Option<Vec<u8>>, minlen_bytes: u64) -> io::Result<u64> {
    let mut c = Core::open(paths, &OpenOpts { lenient: false, secret, degraded: false, mount: false, heal: false, readonly: false, discard: None })?;
    if !c.dev.vol.discard_capable() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "this volume cannot discard (RAID 5/6, or a device without TRIM support)"));
    }
    let (minlen, end) = (minlen_bytes.div_ceil(BSU), c.sb.total - 1);
    let mut cur = c.sb.data_start;
    let mut blocks = 0;
    while cur < end { blocks += c.trim_chunk(&mut cur, end, minlen, 1 << 16); }
    Ok(blocks * BSU)
}

pub fn mkfs(o: &MkfsOpts) -> io::Result<()> {
    for p in &o.paths { crate::volume::check_unused(p)?; } // before anything is resized, discarded or wiped
    let mut all_fresh = true;
    for p in &o.paths {
        let f = OpenOptions::new().read(true).write(true).create(true).open(p)?;
        let md = f.metadata()?;
        let blk = md.file_type().is_block_device();
        all_fresh &= !blk && md.len() == 0;
        if let Some(s) = o.size {
            if blk { return Err(io::Error::new(io::ErrorKind::InvalidInput, "--size only applies to image files; a block device uses its full size")); }
            f.set_len(s / BSU * BSU)?;
        }
    }
    let par = matches!(o.level, Level::Raid5 | Level::Raid6) || o.inner.map_or(false, |(l, _)| matches!(l, Level::Raid5 | Level::Raid6));
    if par {
        if o.discard == Some(true) { println!("sfs: RAID 5/6: not discarding (parity over trimmed blocks is unsafe on devices that do not return fixed data afterwards)"); }
    } else { discard_devices(&o.paths, o.discard); }
    let chunk = (o.chunk_kib * 1024 / BSU).max(1);
    let mut vol = Volume::create(&o.paths, o.level, o.inner, chunk, !all_fresh, &o.label, o.hash)?;
    if par && o.wib { vol.wib_set(true)?; }
    if par && !all_fresh {
        if o.init_parity {
            slog!("sfs: initialising RAID parity (reads the whole array) ...");
            let fixed = vol.resync_parity()?;
            slog!("sfs: parity initialised ({fixed} stripe(s) corrected)");
        } else {
            // Safe because SFS recomputes a stripe's parity from the actual data on every write (it never trusts old
            // parity unless running degraded), and every read is checksum-verified. Stripes nobody has written hold
            // nothing that needs protecting.
            println!("sfs: RAID parity not pre-initialised (use --init-parity to scan the whole array)");
        }
    }
    let total = vol.logical;
    if total < 4096 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "volume too small (need >= 16 MiB of usable space)"));
    }
    let cap = match o.grow_limit {
        Some(b) => (b / BSU).max(total),
        None => (total * 4).min(total.max(1 << 31)),
    };
    let mut sb = Super::layout_ex(total, cap, Super::default_inodes(total));
    let mut sd = [0u8; 8];
    crypt::random(&mut sd);
    sb.seed = u64::from_le_bytes(sd) | 1; // never 0: 0 means "older image"
    let crypt = match &o.secret {
        Some(secret) => {
            let (hdr, master) = crypt::new_header(secret, o.kdf)?;
            sb.flags |= FLAG_ENCRYPTED;
            sb.key = hdr;
            Some(Crypt::new(&master))
        }
        None => None,
    };
    let dev = Dev::new(vol, crypt);
    let zero = vec![0u8; BS];
    dev.write(sb.jstart, &zero)?; // empty journal
    let sbb = sb.encode();
    dev.write_raw(0, &sbb)?;
    dev.write_raw(total - 1, &sbb)?;
    let ib = Bitmap::new(sb.ib_start, sb.inodes, sb.ib_blocks);
    let mut bb = Bitmap::new(sb.bb_start, total, sb.bb_blocks);
    for n in 0..sb.data_start { bb.set(n); }
    bb.set(total - 1);
    let enc = sb.encrypted();
    let mut c = Core::build(dev, sb.clone(), ib, bb, 1);
    c.bulk_ok = true; // the first commit writes every bitmap block
    c.make_root(o.uid, o.gid).map_err(io::Error::from_raw_os_error)?;
    c.shutdown().map_err(io::Error::from_raw_os_error)?;
    println!("sfs: formatted {} as {} ({} device{}): {} MiB, {} blocks, {} inodes, journal {} blocks{}",
        o.paths.join(" "), o.level.name(), o.paths.len(), if o.paths.len() == 1 { "" } else { "s" },
        total * BSU / (1 << 20), total, sb.inodes, JOURNAL_BLOCKS, if enc { ", AES-256-XTS encrypted" } else { "" });
    Ok(())
}

// ------------------------------------------------------------------ scrub

#[derive(Default)]
struct Stats { checked: u64, bad: u64, dup: u64, bad_list: Vec<(u64, u64)> }

/// One bit per block ("this block is referenced by something"): 32 MiB of RAM per TiB, instead of 1 GiB.
struct Seen { w: Vec<u64> }
impl Seen {
    fn new(nblocks: u64) -> Seen { Seen { w: vec![0; nblocks.div_ceil(64) as usize] } }
    fn test(&self, b: u64) -> bool { self.w[(b / 64) as usize] >> (b % 64) & 1 == 1 }
    fn set(&mut self, b: u64) { self.w[(b / 64) as usize] |= 1 << (b % 64); }
    fn set_range(&mut self, lo: u64, hi: u64) {
        let mut b = lo;
        while b < hi {
            if b % 64 == 0 && b + 64 <= hi { self.w[(b / 64) as usize] = !0; b += 64; } else { self.set(b); b += 1; }
        }
    }
}

/// Bookkeeping before a block is read: false when there is nothing (more) to verify.
fn scrub_pre(c: &Core, ino: u64, p: Ptr, level: u32, seen: &mut Seen, extra: &mut RefMap, st: &mut Stats) -> bool {
    if p.addr == 0 { return false; }
    let sb = &c.sb;
    if p.addr < sb.data_start || p.addr >= sb.total - 1 {
        st.bad += 1;
        println!("inode {ino}: pointer to out-of-range block {}", p.addr);
        return false;
    }
    if seen.test(p.addr) {
        if level == 0 { extra.inc(p.addr); return false; } // a shared (reflinked) data block: already verified
        st.dup += 1;
        println!("inode {ino}: block {} is referenced more than once", p.addr);
        return false;
    }
    seen.set(p.addr);
    true
}

fn scrub_node(c: &Core, ino: u64, p: Ptr, level: u32, base: u64, seen: &mut Seen, extra: &mut RefMap, st: &mut Stats) {
    if scrub_pre(c, ino, p, level, seen, extra, st) { scrub_body(c, ino, p, level, base, seen, extra, st); }
}

fn scrub_body(c: &Core, ino: u64, p: Ptr, level: u32, base: u64, seen: &mut Seen, extra: &mut RefMap, st: &mut Stats) {
    let sum = p.sum;
    let b = match c.dev.read_ok(p.addr, &|b| cksum(b) == sum) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            st.bad += 1;
            st.bad_list.push((ino, base));
            println!("CHECKSUM MISMATCH: inode {ino}, logical block {base}, disk block {}{}", p.addr,
                if c.dev.vol.candidates(p.addr) > 1 { " (no redundant copy matched either)" } else { "" });
            return;
        }
        Err(e) => { st.bad += 1; println!("inode {ino}: cannot read block {}: {e}", p.addr); return; }
    };
    st.checked += 1;
    if level == 1 {
        // the children are data blocks: read them in order, hash them on all cores, and send only failures
        // through the slow path (which tries the redundant copies and reports the damage)
        let mut todo: Vec<(Ptr, u64)> = vec![];
        for k in 0..FANOUT as usize {
            let child = rdp(&b, k * PTR_SIZE);
            if scrub_pre(c, ino, child, 0, seen, extra, st) { todo.push((child, base + k as u64)); }
        }
        let mut raw: Vec<Vec<u8>> = Vec::with_capacity(todo.len());
        for (cp, _) in &todo { raw.push(c.dev.read_ok(cp.addr, &|_| true).unwrap_or_default()); }
        let sums: Vec<Sum> = todo.iter().map(|t| t.0.sum).collect();
        let good = par_matches(&raw, &sums);
        for (k, (cp, lbn)) in todo.iter().enumerate() {
            if good[k] { st.checked += 1; } else { scrub_body(c, ino, *cp, 0, *lbn, seen, extra, st); }
        }
    } else if level > 0 {
        let cspan = FANOUT.pow(level - 1);
        for k in 0..FANOUT as usize {
            let child = rdp(&b, k * PTR_SIZE);
            scrub_node(c, ino, child, level - 1, base + k as u64 * cspan, seen, extra, st);
        }
    }
}

/// Offline verification of the whole filesystem. Returns Ok(true) when fully consistent.
/// Blocks that fail their checksum are recovered from RAID redundancy where possible
/// (and rewritten with `repair`).
///
/// By default only inode-table blocks that contain an inode the inode bitmap marks as in use are read
/// (near-instant on a mostly empty volume). `deep` reads every inode-table block, which additionally finds
/// valid inodes that the bitmap wrongly shows as free. `repair` (which rebuilds the bitmaps from what the scan
/// found) and a damaged bitmap always imply `deep`, because a partial scan must never be the basis for a rebuild.
/// Memory: one bit per block, plus a table for blocks shared by reflinks.
pub fn scrub(paths: &[String], secret: Option<Vec<u8>>, repair: bool, deep: bool) -> io::Result<bool> {
    let mut c = Core::open(paths, &OpenOpts { lenient: true, secret, degraded: true, mount: false, heal: repair, readonly: false, discard: None })?;
    print!("{}", c.dev.vol.status());
    let sb = c.sb.clone();
    let deep = deep || repair || c.bitmap_damaged;
    let seed = sb.seed;
    let mut seen = Seen::new(sb.total);
    seen.set_range(0, sb.data_start);
    seen.set(sb.total - 1);
    seen.set_range(sb.total, sb.total.div_ceil(64) * 64); // padding bits in the last word
    let mut extra = RefMap::new();
    let mut st = Stats::default();
    let mut live: BTreeSet<u64> = BTreeSet::new();
    let mut orphans = vec![];
    let mut errors = 0u64;
    let mut xattr_refs: BTreeSet<u64> = BTreeSet::new();
    let mut deferred: Vec<(u64, Inode)> = vec![];
    let mut tblocks_read = 0u64;
    for tb in 0..sb.it_blocks {
        let first = tb * INODES_PER_BLOCK; // zero-based number of the block's first inode
        if !deep && !(0..INODES_PER_BLOCK).any(|k| c.ib.test(first + k)) { continue; }
        let blk = sb.it_start + tb;
        tblocks_read += 1;
        let ibm = &c.ib;
        // acceptable block: every slot verifies, or sits where the bitmap says no inode lives (stale bytes are fine there)
        let ok = |x: &[u8]| (0..INODES_PER_BLOCK as usize).all(|k|
            Inode::decode(&x[k * INODE_SIZE..(k + 1) * INODE_SIZE], seed).is_some() || !ibm.test(first + k as u64));
        let buf = match c.dev.read_ok(blk, &ok) {
            Ok(b) => b,
            Err(_) => match c.dev.read(blk) { // damaged: look slot by slot to name the culprit
                Ok(b) => b,
                Err(e) => { errors += 1; println!("inode table block {blk} is unreadable: {e}"); continue; }
            },
        };
        for k in 0..INODES_PER_BLOCK as usize {
            let ino = first + k as u64 + 1;
            if ino > sb.inodes { break; }
            let marked = c.ib.test(first + k as u64);
            let Some(i) = Inode::decode(&buf[k * INODE_SIZE..(k + 1) * INODE_SIZE], seed) else {
                if marked { errors += 1; println!("inode {ino}: CHECKSUM MISMATCH"); }
                continue; // unmarked: leftover bytes from before this filesystem existed
            };
            if i.mode == 0 { continue; }
            if i.nlink == 0 { orphans.push(ino); continue; }
            if i.flags & F_XATTR != 0 { deferred.push((ino, i)); continue; } // judged once we know who owns it
            live.insert(ino);
            if i.xattr_ino != 0 { xattr_refs.insert(i.xattr_ino); }
            for slot in 0..NSLOT {
                let (level, base) = slot_info(slot);
                scrub_node(&c, ino, i.ptrs[slot], level, base, &mut seen, &mut extra, &mut st);
            }
        }
    }
    for (ino, i) in deferred {
        if !xattr_refs.contains(&ino) { orphans.push(ino); continue; } // xattr storage whose owner is gone
        live.insert(ino);
        for slot in 0..NSLOT {
            let (level, base) = slot_info(slot);
            scrub_node(&c, ino, i.ptrs[slot], level, base, &mut seen, &mut extra, &mut st);
        }
    }
    for x in &xattr_refs {
        if !live.contains(x) { errors += 1; println!("an inode references missing xattr storage inode {x}"); }
    }
    // directory structure + path names for the report
    let mut names: HashMap<u64, String> = HashMap::new();
    names.insert(ROOT_INO, "/".into());
    let mut queue = vec![ROOT_INO];
    let mut dangling = 0u64;
    while let Some(d) = queue.pop() {
        match c.readdir(d) {
            Ok(list) => for (ino, kind, name) in list {
                if name == b"." || name == b".." { continue; }
                if !live.contains(&ino) {
                    dangling += 1;
                    println!("directory entry {:?} in inode {d} points at missing inode {ino}", String::from_utf8_lossy(&name));
                    continue;
                }
                let base = names[&d].trim_end_matches('/').to_string();
                names.insert(ino, format!("{base}/{}", String::from_utf8_lossy(&name)));
                if kind == T_DIR { queue.push(ino); }
            },
            Err(_) => { errors += 1; println!("directory inode {d} is unreadable"); }
        }
    }
    for (ino, lbn) in &st.bad_list {
        println!("  -> damaged file: {} (logical block {lbn})", names.get(ino).map(|s| s.as_str()).unwrap_or("<unreachable inode>"));
    }
    // compare what the tree references with the allocation bitmaps, 64 blocks at a time
    let (mut leaked, mut missing) = (0u64, 0u64);
    for (sw, bw) in seen.w.iter().zip(c.bb.words().iter()) {
        missing += (sw & !bw).count_ones() as u64;
        leaked += (!sw & bw).count_ones() as u64;
    }
    let imiss = live.iter().filter(|i| !c.ib.test(**i - 1)).count() as u64;
    let ileak = c.ib.iter_set().filter(|n| !live.contains(&(n + 1))).count() as u64;
    let bad_refs = c.refs.diff(&extra);
    let shared = extra.blocks();
    errors += bad_refs as u64;
    let recovered = c.dev.recovered.get();
    // Mirrors are compared only where content matters: referenced data/index blocks, the bitmaps and the superblock
    // copies. The journal body and unused inode-table slots hold leftovers (live inodes are verified individually).
    // Inode-table blocks that hold an in-use inode count too (a commit always writes such a block whole, to every copy):
    // without them a rotted copy on a mirror that reads do not visit first went unnoticed until the good copy was lost.
    let ibm = &c.ib;
    let used = |b: u64| (b < sb.total && b >= sb.data_start && seen.test(b)) || b == 0 || b == sb.total - 1 || (b >= sb.ib_start && b < sb.it_start)
        || (b >= sb.it_start && b < sb.data_start && {
            let first = (b - sb.it_start) * INODES_PER_BLOCK;
            (first..first + INODES_PER_BLOCK).any(|k| k < sb.inodes && ibm.test(k))
        });
    let red_bad = c.dev.vol.verify_redundancy(repair, &used)?;
    errors += st.bad + st.dup + dangling + missing + imiss;
    println!("scrub: inode scan: {} ({} of {} inode-table blocks read)",
        if deep { "deep, every slot" } else { "bitmap-guided; use --deep to also look for in-use inodes the bitmap misses" }, tblocks_read, sb.it_blocks);
    println!("scrub: {} inodes, {} blocks verified ({} blocks shared by reflinks)", live.len(), st.checked, shared);
    if bad_refs > 0 { println!("scrub: reflink refcount table disagrees with the block tree in {bad_refs} place(s)"); }
    println!("scrub: {} checksum errors, {} duplicate refs, {} dangling entries", st.bad, st.dup, dangling);
    if recovered > 0 {
        println!("scrub: {recovered} block(s) failed verification but were {} from RAID redundancy",
            if repair { "REPAIRED" } else { "recoverable (run with --repair to rewrite them)" });
    }
    if (c.dev.vol.level != Level::Single && c.dev.vol.level != Level::Raid0) || c.dev.vol.is_nested() {
        println!("scrub: redundancy check: {red_bad} {} inconsistenc{}{}",
            if c.dev.vol.is_nested() { "group/array" } else if c.dev.vol.has_parity() { "parity" } else { "mirror" },
            if red_bad == 1 { "y" } else { "ies" }, if repair && red_bad > 0 { " (fixed)" } else { "" });
        if !repair { errors += red_bad; }
    }
    println!("scrub: bitmap: {missing} in-use blocks marked free, {leaked} leaked blocks; inodes: {imiss} unmarked, {ileak} leaked/orphaned ({} orphans)", orphans.len());
    if repair {
        let mut nb = Bitmap::from_words(sb.bb_start, sb.total, sb.bb_blocks, &seen.w);
        let mut ni = Bitmap::new(sb.ib_start, sb.inodes, sb.ib_blocks);
        for ino in &live { ni.set(ino - 1); }
        if !c.bitmap_damaged { // rewrite only the bitmap blocks that change (damaged bitmaps: rewrite them all)
            nb.only_changed(&c.bb);
            ni.only_changed(&c.ib);
        }
        c.bb = nb;
        c.ib = ni;
        c.bulk_ok = true;
        for ino in orphans { c.put_inode(ino, Inode::default()); }
        if bad_refs > 0 { c.refs = extra.clone(); c.refs_dirty = true; }
        c.shutdown().map_err(io::Error::from_raw_os_error)?;
        println!("scrub: bitmaps rebuilt from the verified block tree; orphans released");
        if st.bad > 0 { println!("scrub: {} block(s) could not be recovered (no intact copy); the affected files return EIO", st.bad); }
        return Ok(st.bad + st.dup + dangling == 0);
    }
    Ok(errors == 0)
}
