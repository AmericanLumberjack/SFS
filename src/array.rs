//! The redundancy tree of a volume.
//!
//! A volume is a [`Node`]: an array of `kids` combined with one RAID level. A kid is either a physical disk
//! ([`Kid::Disk`]) or, for nested arrays (RAID 10, 50, 60, 51, ...), a whole inner group ([`Kid::Grp`]) that is itself a
//! `Node`. Every kid of a node has the same size, and a node presents `logical` 4 KiB blocks to its parent.
//!
//! Levels: Single, RAID 0 (stripe), RAID 1 (mirror), RAID 5 (single parity), RAID 6 (double parity, P + Q over GF(2^8)).
//!
//! All disk access goes through the owning [`Volume`] (failure bookkeeping, labels), so nodes only hold geometry.
//!
//! Parity consistency is per 4 KiB *position*: a write recomputes parity from the data units at that position
//! (reconstruct-write), so a unit may legitimately mix written and never-written positions; only positions that the
//! filesystem references are ever judged by the scrub.

use crate::engine::BS;
use crate::volume::{Level, Volume};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::OnceLock;

const BSU: u64 = BS as u64;
const NONE: usize = usize::MAX;

fn other(m: &str) -> io::Error { io::Error::new(io::ErrorKind::Other, m.to_string()) }
fn xor(a: &mut [u8], b: &[u8]) { for (x, y) in a.iter_mut().zip(b) { *x ^= *y; } }

// ------------------------------------------------------------------------------------------ GF(2^8)
struct Gf { exp: [u8; 512], log: [u8; 256] }
fn gf() -> &'static Gf {
    static G: OnceLock<Gf> = OnceLock::new();
    G.get_or_init(|| {
        // polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1), generator 2: the same field as Linux md RAID 6
        let (mut exp, mut log) = ([0u8; 512], [0u8; 256]);
        let mut x: u16 = 1;
        for i in 0..255 { exp[i] = x as u8; log[x as usize] = i as u8; x <<= 1; if x & 0x100 != 0 { x ^= 0x11d; } }
        for i in 255..512 { exp[i] = exp[i - 255]; }
        Gf { exp, log }
    })
}
pub fn gmul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 { 0 } else { let g = gf(); g.exp[g.log[a as usize] as usize + g.log[b as usize] as usize] }
}
fn ginv(a: u8) -> u8 { let g = gf(); g.exp[255 - g.log[a as usize] as usize] } // a != 0
/// g^i: the Q coefficient of data unit i
fn coef(i: usize) -> u8 { gf().exp[i % 255] }
fn table(c: u8) -> [u8; 256] { let mut t = [0u8; 256]; for x in 0..256 { t[x] = gmul(c, x as u8); } t }
/// dst ^= c * src
fn mul_acc(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 { return; }
    if c == 1 { xor(dst, src); return; }
    let t = table(c);
    for (d, s) in dst.iter_mut().zip(src) { *d ^= t[*s as usize]; }
}
fn mul_scale(buf: &mut [u8], c: u8) { if c != 1 { let t = table(c); for b in buf.iter_mut() { *b = t[*b as usize]; } } }

/// RAID 6 erasure decoding. `u` = the `d` data units, then P, then Q (`None` = lost). Fills in up to two lost units.
pub fn decode6(d: usize, mut u: Vec<Option<Vec<u8>>>, len: usize) -> Option<Vec<Vec<u8>>> {
    let miss: Vec<usize> = (0..d + 2).filter(|&i| u[i].is_none()).collect();
    if miss.len() > 2 { return None; }
    let md: Vec<usize> = miss.iter().copied().filter(|&i| i < d).collect();
    match md.len() {
        0 => {}
        1 => {
            let i = md[0];
            let acc = if let Some(p) = u[d].clone() {
                let mut acc = p;
                for j in 0..d { if j != i { xor(&mut acc, u[j].as_ref().unwrap()); } }
                acc
            } else if let Some(q) = u[d + 1].clone() {
                let mut acc = q;
                for j in 0..d { if j != i { mul_acc(&mut acc, u[j].as_ref().unwrap(), coef(j)); } }
                mul_scale(&mut acc, ginv(coef(i)));
                acc
            } else { return None };
            u[i] = Some(acc);
        }
        _ => {
            let (i, j) = (md[0], md[1]);
            let (mut pxy, mut qxy) = (u[d].clone()?, u[d + 1].clone()?);
            for k in 0..d { if k != i && k != j { let x = u[k].as_ref().unwrap(); xor(&mut pxy, x); mul_acc(&mut qxy, x, coef(k)); } }
            // pxy = Di ^ Dj,  qxy = ci*Di ^ cj*Dj   =>   Dj = (qxy ^ ci*pxy) / (ci ^ cj),  Di = pxy ^ Dj
            let mut dj = qxy;
            mul_acc(&mut dj, &pxy, coef(i));
            mul_scale(&mut dj, ginv(coef(i) ^ coef(j)));
            let mut di = pxy;
            xor(&mut di, &dj);
            u[i] = Some(di);
            u[j] = Some(dj);
        }
    }
    if u[d].is_none() { let mut p = vec![0u8; len]; for j in 0..d { xor(&mut p, u[j].as_ref().unwrap()); } u[d] = Some(p); }
    if u[d + 1].is_none() { let mut q = vec![0u8; len]; for j in 0..d { mul_acc(&mut q, u[j].as_ref().unwrap(), coef(j)); } u[d + 1] = Some(q); }
    Some(u.into_iter().map(|x| x.unwrap()).collect())
}
/// RAID 5: the d data units then P; any one lost unit is the XOR of the others.
pub fn decode5(u: Vec<Option<Vec<u8>>>, len: usize) -> Option<Vec<Vec<u8>>> {
    let miss: Vec<usize> = (0..u.len()).filter(|&i| u[i].is_none()).collect();
    if miss.len() > 1 { return None; }
    let mut u = u;
    if let Some(&m) = miss.first() {
        let mut acc = vec![0u8; len];
        for (i, x) in u.iter().enumerate() { if i != m { xor(&mut acc, x.as_ref().unwrap()); } }
        u[m] = Some(acc);
    }
    Some(u.into_iter().map(|x| x.unwrap()).collect())
}

// ------------------------------------------------------------------------------------------ tree
pub enum Kid { Disk(usize), Grp(Node) }

pub struct Node {
    pub level: Level,
    pub chunk: u64,
    pub kids: Vec<Kid>,
    pub kid_blocks: u64, // blocks per kid
    pub logical: u64,    // blocks presented upward
}

/// Where a logical block lives in a parity array.
struct PMap { row: u64, p: usize, q: usize, idx: usize, dm: usize, k: u64 }

impl Kid {
    pub fn alive(&self, v: &Volume) -> bool { match self { Kid::Disk(d) => !v.disk_failed(*d), Kid::Grp(g) => g.alive(v) } }
    fn read(&self, v: &Volume, k: u64, nb: usize) -> io::Result<Vec<u8>> {
        match self { Kid::Disk(d) => v.dread(*d, k, nb), Kid::Grp(g) => g.read_range(v, k, nb as u64) }
    }
    fn write(&self, v: &Volume, k: u64, buf: &[u8]) -> io::Result<()> {
        match self {
            Kid::Disk(d) => v.dwrite(*d, k, buf),
            Kid::Grp(g) => if g.alive(v) { g.write_range(v, k, buf) } else { Err(other("group unavailable")) },
        }
    }
    fn candidates(&self, v: &Volume, k: u64) -> usize { match self { Kid::Disk(_) => 1, Kid::Grp(g) => g.candidates(v, k) } }
    fn read_candidate(&self, v: &Volume, k: u64, i: usize) -> io::Result<Vec<u8>> {
        match self { Kid::Disk(d) => v.dread(*d, k, 1), Kid::Grp(g) => g.read_candidate(v, k, i) }
    }
    fn heal(&self, v: &Volume, k: u64, i: usize, good: &[u8]) {
        match self { Kid::Disk(d) => { if v.dwrite(*d, k, good).is_ok() { v.bump_healed(); } } Kid::Grp(g) => g.heal(v, k, i, good) }
    }
    fn discard(&self, v: &Volume, k: u64, n: u64) -> io::Result<()> {
        match self { Kid::Disk(d) => v.ddiscard(*d, k, n), Kid::Grp(g) => g.discard(v, k, n) }
    }
}

impl Node {
    pub fn new(level: Level, chunk: u64, kids: Vec<Kid>, kid_blocks: u64) -> Node {
        let n = kids.len() as u64;
        let logical = match level {
            Level::Single | Level::Raid1 => kid_blocks,
            Level::Raid0 => kid_blocks * n,
            Level::Raid5 => kid_blocks * (n - 1),
            Level::Raid6 => kid_blocks * (n - 2),
        };
        Node { level, chunk, kids, kid_blocks, logical }
    }
    fn n(&self) -> usize { self.kids.len() }
    /// number of data units per stripe row
    fn d(&self) -> usize { match self.level { Level::Raid5 => self.n() - 1, Level::Raid6 => self.n() - 2, _ => self.n() } }
    pub fn dead_kids(&self, v: &Volume) -> usize { self.kids.iter().filter(|k| !k.alive(v)).count() }
    pub fn alive(&self, v: &Volume) -> bool { self.dead_kids(v) <= self.level.tolerance(self.n()) }
    /// Is there any redundancy anywhere in this tree to rebuild from?
    pub fn redundant(&self) -> bool {
        matches!(self.level, Level::Raid1 | Level::Raid5 | Level::Raid6) || self.kids.iter().any(|k| matches!(k, Kid::Grp(g) if g.redundant()))
    }
    pub fn has_parity(&self) -> bool {
        matches!(self.level, Level::Raid5 | Level::Raid6) || self.kids.iter().any(|k| matches!(k, Kid::Grp(g) if g.has_parity()))
    }
    pub fn disks(&self, out: &mut Vec<usize>) {
        for k in &self.kids { match k { Kid::Disk(d) => out.push(*d), Kid::Grp(g) => g.disks(out) } }
    }
    /// The node that directly holds disk `d`, and the disk's position in it.
    pub fn parent_of(&self, d: usize) -> Option<(&Node, usize)> {
        for (j, k) in self.kids.iter().enumerate() {
            match k { Kid::Disk(x) if *x == d => return Some((self, j)), Kid::Grp(g) => if let Some(r) = g.parent_of(d) { return Some(r); }, _ => {} }
        }
        None
    }
    fn check(&self, a: u64, nb: u64) -> io::Result<()> {
        if a + nb > self.logical { Err(io::Error::new(io::ErrorKind::InvalidInput, "block out of range")) } else { Ok(()) }
    }

    // -------------------------------------------------------------------------------- geometry
    fn map0(&self, a: u64) -> (usize, u64) {
        let u = a / self.chunk;
        ((u % self.n() as u64) as usize, (u / self.n() as u64) * self.chunk + a % self.chunk)
    }
    /// (parity kid, Q kid or NONE, kid holding data unit 0) for a stripe row: left-symmetric, parity rotating
    fn roles(&self, row: u64) -> (usize, usize, usize) {
        let n = self.n();
        let p = (n - 1) - (row as usize % n);
        if self.level == Level::Raid6 { let q = (p + 1) % n; (p, q, (q + 1) % n) } else { (p, NONE, (p + 1) % n) }
    }
    fn pmap(&self, a: u64) -> PMap {
        let d = self.d() as u64;
        let unit = a / self.chunk;
        let (row, idx) = (unit / d, (unit % d) as usize);
        let (p, q, first) = self.roles(row);
        PMap { row, p, q, idx, dm: (first + idx) % self.n(), k: row * self.chunk + a % self.chunk }
    }
    /// Does the filesystem use block `k` of kid `j`? `used` is in this node's own block numbers.
    fn phys_used(&self, j: usize, k: u64, used: &dyn Fn(u64) -> bool) -> bool {
        let (c, n) = (self.chunk, self.n() as u64);
        match self.level {
            Level::Single | Level::Raid1 => used(k),
            Level::Raid0 => used(((k / c) * n + j as u64) * c + k % c),
            Level::Raid5 | Level::Raid6 => {
                let (row, pos, d) = (k / c, k % c, self.d() as u64);
                let (p, q, first) = self.roles(row);
                if j == p || j == q { (0..d).any(|x| used((row * d + x) * c + pos)) }
                else { used((row * d + ((j as u64 + n - first as u64) % n)) * c + pos) }
            }
        }
    }

    // -------------------------------------------------------------------------------- reading
    pub fn read(&self, v: &Volume, a: u64) -> io::Result<Vec<u8>> {
        self.check(a, 1)?;
        match self.level {
            Level::Single => self.kids[0].read(v, a, 1),
            Level::Raid0 => { let (j, k) = self.map0(a); self.kids[j].read(v, k, 1) }
            Level::Raid1 => {
                let mut last = other("no member could be read");
                for i in 0..self.n() {
                    let j = (a as usize + i) % self.n();
                    if !self.kids[j].alive(v) { continue; }
                    match self.kids[j].read(v, a, 1) { Ok(b) => return Ok(b), Err(e) => last = e }
                }
                Err(last)
            }
            Level::Raid5 | Level::Raid6 => {
                let m = self.pmap(a);
                match self.kids[m.dm].read(v, m.k, 1) { Ok(b) => Ok(b), Err(_) => self.recover(v, &m, None) }
            }
        }
    }
    /// Rebuild a data block from the rest of its stripe. `only`: Some(0) = use P only, Some(1) = use Q only (RAID 6).
    fn recover(&self, v: &Volume, m: &PMap, only: Option<usize>) -> io::Result<Vec<u8>> {
        let (n, d) = (self.n(), self.d());
        let (_, _, first) = self.roles(m.row);
        let mut u: Vec<Option<Vec<u8>>> = Vec::with_capacity(d + 2);
        for i in 0..d { u.push(if i == m.idx { None } else { self.kids[(first + i) % n].read(v, m.k, 1).ok() }); }
        u.push(if only == Some(1) { None } else { self.kids[m.p].read(v, m.k, 1).ok() });
        if self.level == Level::Raid6 { u.push(if only == Some(0) { None } else { self.kids[m.q].read(v, m.k, 1).ok() }); }
        let full = if self.level == Level::Raid6 { decode6(d, u, BS) } else { decode5(u, BS) };
        full.map(|mut f| f.swap_remove(m.idx)).ok_or_else(|| other("cannot reconstruct the block: too many members unavailable"))
    }

    pub fn read_range(&self, v: &Volume, a: u64, nb: u64) -> io::Result<Vec<u8>> {
        self.check(a, nb)?;
        let mut out = Vec::with_capacity(nb as usize * BS);
        let (mut cur, end) = (a, a + nb);
        while cur < end {
            let seg = match self.level { Level::Single | Level::Raid1 => end - cur, _ => (self.chunk - cur % self.chunk).min(end - cur) };
            let fast = match self.level {
                Level::Single => self.kids[0].read(v, cur, seg as usize),
                Level::Raid0 => { let (j, k) = self.map0(cur); self.kids[j].read(v, k, seg as usize) }
                Level::Raid1 => { let j = cur as usize % self.n(); if self.kids[j].alive(v) { self.kids[j].read(v, cur, seg as usize) } else { Err(other("skip")) } }
                _ => { let m = self.pmap(cur); self.kids[m.dm].read(v, m.k, seg as usize) }
            };
            match fast {
                Ok(b) => out.extend_from_slice(&b),
                Err(_) => for i in 0..seg { out.extend_from_slice(&self.read(v, cur + i)?); },
            }
            cur += seg;
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------------- checksum-driven recovery
    /// Number of independent ways to obtain block `a`.
    pub fn candidates(&self, v: &Volume, a: u64) -> usize {
        match self.level {
            Level::Single => self.kids[0].candidates(v, a),
            Level::Raid0 => { let (j, k) = self.map0(a); self.kids[j].candidates(v, k) }
            Level::Raid1 => self.kids.iter().map(|k| k.candidates(v, a)).sum(),
            Level::Raid5 => { let m = self.pmap(a); self.kids[m.dm].candidates(v, m.k) + 1 }
            Level::Raid6 => { let m = self.pmap(a); self.kids[m.dm].candidates(v, m.k) + 2 }
        }
    }
    pub fn read_candidate(&self, v: &Volume, a: u64, i: usize) -> io::Result<Vec<u8>> {
        self.check(a, 1)?;
        match self.level {
            Level::Single => self.kids[0].read_candidate(v, a, i),
            Level::Raid0 => { let (j, k) = self.map0(a); self.kids[j].read_candidate(v, k, i) }
            Level::Raid1 => { let (j, sub) = self.mirror_pick(v, a, i); self.kids[j].read_candidate(v, a, sub) }
            Level::Raid5 | Level::Raid6 => {
                let m = self.pmap(a);
                let nd = self.kids[m.dm].candidates(v, m.k);
                if i < nd { self.kids[m.dm].read_candidate(v, m.k, i) }
                else if self.level == Level::Raid5 { self.recover(v, &m, None) }
                else { self.recover(v, &m, if i == nd { None } else { Some(1) }) } // full decode, then Q alone (for a rotted P)
            }
        }
    }
    fn mirror_pick(&self, v: &Volume, a: u64, mut i: usize) -> (usize, usize) {
        for (j, k) in self.kids.iter().enumerate() {
            let c = k.candidates(v, a);
            if i < c { return (j, i); }
            i -= c;
        }
        (self.n() - 1, 0)
    }
    /// Overwrite one bad copy with known-good (raw, still-encrypted) content.
    pub fn heal(&self, v: &Volume, a: u64, i: usize, good: &[u8]) {
        match self.level {
            Level::Single => self.kids[0].heal(v, a, i, good),
            Level::Raid0 => { let (j, k) = self.map0(a); self.kids[j].heal(v, k, i, good) }
            Level::Raid1 => { let (j, sub) = self.mirror_pick(v, a, i); self.kids[j].heal(v, a, sub, good) }
            Level::Raid5 | Level::Raid6 => {
                let m = self.pmap(a);
                let nd = self.kids[m.dm].candidates(v, m.k);
                if i < nd { self.kids[m.dm].heal(v, m.k, i, good) }
                // a reconstruction from parity did not verify: the parity (P, or Q for RAID 6) at this position is what
                // is bad. Rewrite the unit through the normal parity path, which recomputes P and Q from the data.
                else if self.w_par(v, a, good).is_ok() { v.bump_healed(); }
            }
        }
    }

    // -------------------------------------------------------------------------------- writing
    pub fn write(&self, v: &Volume, a: u64, buf: &[u8]) -> io::Result<()> {
        self.check(a, 1)?;
        match self.level {
            Level::Single => self.kids[0].write(v, a, buf),
            Level::Raid0 => { let (j, k) = self.map0(a); self.kids[j].write(v, k, buf) }
            Level::Raid1 => self.mirror_write(v, a, buf),
            Level::Raid5 | Level::Raid6 => self.w_par(v, a, buf),
        }
    }
    fn mirror_write(&self, v: &Volume, k: u64, buf: &[u8]) -> io::Result<()> {
        let mut ok = 0;
        for kid in &self.kids { if kid.alive(v) && kid.write(v, k, buf).is_ok() { ok += 1; } }
        if ok == 0 { Err(other("raid1: write failed on every member")) } else { Ok(()) }
    }
    fn w_par(&self, v: &Volume, a: u64, buf: &[u8]) -> io::Result<()> {
        for _ in 0..3 {
            let before = v.epoch();
            if self.dead_kids(v) > self.level.tolerance(self.n()) { return Err(other(&format!("{}: too many members failed", self.level.name()))); }
            match self.w_par_once(v, &self.pmap(a), buf) {
                Ok(()) => return Ok(()),
                Err(e) => if v.epoch() == before { return Err(e); },
            }
        }
        Err(other("parity write failed"))
    }
    fn w_par_once(&self, v: &Volume, m: &PMap, buf: &[u8]) -> io::Result<()> {
        let (n, d) = (self.n(), self.d());
        let (p, q, first) = self.roles(m.row);
        let dk = |i: usize| (first + i) % n;
        let others_ok = (0..d).all(|i| i == m.idx || self.kids[dk(i)].alive(v));
        let mut data: Vec<Vec<u8>> = Vec::with_capacity(d);
        if others_ok {
            // reconstruct-write: parity from the new data and the other data units (never from old parity,
            // which may be stale at positions that were never written)
            for i in 0..d { data.push(if i == m.idx { buf.to_vec() } else { self.kids[dk(i)].read(v, m.k, 1)? }); }
        } else {
            // another data member is down: decode the old stripe from the survivors, then swap in the new unit
            let mut u: Vec<Option<Vec<u8>>> = (0..d).map(|i| self.kids[dk(i)].read(v, m.k, 1).ok()).collect();
            u.push(self.kids[p].read(v, m.k, 1).ok());
            if q != NONE { u.push(self.kids[q].read(v, m.k, 1).ok()); }
            let full = if q != NONE { decode6(d, u, BS) } else { decode5(u, BS) };
            let mut full = full.ok_or_else(|| other("cannot reconstruct the stripe"))?;
            full.truncate(d);
            data = full;
            data[m.idx] = buf.to_vec();
        }
        let mut pp = vec![0u8; BS];
        let mut qq = if q != NONE { vec![0u8; BS] } else { vec![] };
        for (i, u) in data.iter().enumerate() { xor(&mut pp, u); if q != NONE { mul_acc(&mut qq, u, coef(i)); } }
        if self.kids[dk(m.idx)].alive(v) { self.kids[dk(m.idx)].write(v, m.k, buf)?; }
        if self.kids[p].alive(v) { self.kids[p].write(v, m.k, &pp)?; }
        if q != NONE && self.kids[q].alive(v) { self.kids[q].write(v, m.k, &qq)?; }
        Ok(())
    }

    /// Write consecutive blocks; full stripes of parity arrays need no reads at all.
    pub fn write_range(&self, v: &Volume, a: u64, buf: &[u8]) -> io::Result<()> {
        let nb = (buf.len() / BS) as u64;
        self.check(a, nb)?;
        match self.level {
            Level::Single => self.kids[0].write(v, a, buf),
            Level::Raid1 => self.mirror_write(v, a, buf),
            Level::Raid0 => {
                let mut cur = a;
                while cur < a + nb {
                    let n = (self.chunk - cur % self.chunk).min(a + nb - cur);
                    let (j, k) = self.map0(cur);
                    self.kids[j].write(v, k, &buf[((cur - a) as usize) * BS..][..n as usize * BS])?;
                    cur += n;
                }
                Ok(())
            }
            Level::Raid5 | Level::Raid6 => {
                let row_blocks = self.chunk * self.d() as u64;
                let mut cur = a;
                while cur < a + nb {
                    let rem = a + nb - cur;
                    if cur % row_blocks == 0 && rem >= row_blocks && self.dead_kids(v) == 0 {
                        let before = v.epoch();
                        let row = &buf[((cur - a) as usize) * BS..][..row_blocks as usize * BS];
                        if let Err(e) = self.full_stripe(v, cur, row) {
                            // a member failed part-way: redo the row unit by unit on the survivors (degraded write)
                            if v.epoch() == before { return Err(e); }
                            for i in 0..row_blocks { self.w_par(v, cur + i, &row[i as usize * BS..][..BS])?; }
                        }
                        cur += row_blocks;
                    } else {
                        let n = (row_blocks - cur % row_blocks).min(rem);
                        for i in 0..n { self.w_par(v, cur + i, &buf[((cur + i - a) as usize) * BS..][..BS])?; }
                        cur += n;
                    }
                }
                Ok(())
            }
        }
    }
    fn full_stripe(&self, v: &Volume, a: u64, data: &[u8]) -> io::Result<()> {
        let m = self.pmap(a);
        let (n, d) = (self.n(), self.d());
        let (p, q, first) = self.roles(m.row);
        let cb = self.chunk as usize * BS;
        let mut pp = vec![0u8; cb];
        let mut qq = if q != NONE { vec![0u8; cb] } else { vec![] };
        for i in 0..d {
            let unit = &data[i * cb..][..cb];
            xor(&mut pp, unit);
            if q != NONE { mul_acc(&mut qq, unit, coef(i)); }
            self.kids[(first + i) % n].write(v, m.k, unit)?;
        }
        self.kids[p].write(v, m.k, &pp)?;
        if q != NONE { self.kids[q].write(v, m.k, &qq)?; }
        Ok(())
    }

    // -------------------------------------------------------------------------------- discard
    pub fn discard(&self, v: &Volume, a: u64, n: u64) -> io::Result<()> {
        match self.level {
            Level::Single => self.kids[0].discard(v, a, n),
            Level::Raid1 => { let mut r = Ok(()); for k in &self.kids { if let Err(e) = k.discard(v, a, n) { r = Err(e); } } r }
            Level::Raid0 => {
                let mut cur = a;
                while cur < a + n {
                    let len = (self.chunk - cur % self.chunk).min(a + n - cur);
                    let (j, k) = self.map0(cur);
                    self.kids[j].discard(v, k, len)?;
                    cur += len;
                }
                Ok(())
            }
            Level::Raid5 | Level::Raid6 => Ok(()), // never: parity over discarded (unstable) blocks would be wrong
        }
    }

    // -------------------------------------------------------------------------------- rebuild support
    /// What kid `j` holds at blocks `[k, k+nb)`, recomputed from the other kids (for parity levels the range must lie in
    /// one stripe unit). Kids that are unavailable count as lost.
    pub fn kid_range(&self, v: &Volume, j: usize, k: u64, nb: u64) -> io::Result<Vec<u8>> {
        let len = nb as usize * BS;
        match self.level {
            Level::Raid1 => {
                for (x, kid) in self.kids.iter().enumerate() {
                    if x != j && kid.alive(v) { if let Ok(b) = kid.read(v, k, nb as usize) { return Ok(b); } }
                }
                Err(other("no surviving mirror to copy from"))
            }
            Level::Raid5 | Level::Raid6 => {
                let (n, d) = (self.n(), self.d());
                let row = k / self.chunk;
                let (p, q, first) = self.roles(row);
                let role = if j == p { d } else if j == q { d + 1 } else { (j + n - first) % n };
                let mut u: Vec<Option<Vec<u8>>> = vec![None; d + if q != NONE { 2 } else { 1 }];
                for x in 0..n {
                    if x == j || !self.kids[x].alive(v) { continue; }
                    let r = if x == p { d } else if x == q { d + 1 } else { (x + n - first) % n };
                    u[r] = self.kids[x].read(v, k, nb as usize).ok();
                }
                let full = if q != NONE { decode6(d, u, len) } else { decode5(u, len) };
                full.map(|mut f| f.swap_remove(role)).ok_or_else(|| other("too many members lost to reconstruct"))
            }
            _ => Err(other("this level has no redundancy to rebuild from")),
        }
    }

    // -------------------------------------------------------------------------------- scrub
    /// Count (and with `repair` fix) inconsistencies between redundant copies. `used(block)` (in this node's block
    /// numbers) says whether the filesystem references a block: only referenced positions are judged.
    pub fn verify(&self, v: &Volume, repair: bool, used: &dyn Fn(u64) -> bool) -> io::Result<u64> {
        let mut bad = 0;
        for (j, kid) in self.kids.iter().enumerate() {
            if let Kid::Grp(g) = kid {
                if g.alive(v) { bad += g.verify(v, repair, &|k| self.phys_used(j, k, used))?; }
            }
        }
        match self.level {
            Level::Raid1 => bad += self.verify_mirror(v, repair, used)?, // compares the surviving copies
            Level::Raid5 | Level::Raid6 if self.dead_kids(v) == 0 => bad += self.verify_parity(v, repair, used)?, // degraded: nothing to compare
            _ => {}
        }
        Ok(bad)
    }
    fn verify_mirror(&self, v: &Volume, repair: bool, used: &dyn Fn(u64) -> bool) -> io::Result<u64> {
        let live: Vec<usize> = (0..self.n()).filter(|&m| self.kids[m].alive(v)).collect();
        if live.len() < 2 { return Ok(0); }
        let (mut bad, mut k) = (0u64, 0u64);
        while k < self.kid_blocks {
            let n = 256.min(self.kid_blocks - k) as usize;
            if !(0..n as u64).any(|i| used(k + i)) { k += n as u64; continue; } // nothing referenced here
            let base = self.kids[live[0]].read(v, k, n)?;
            for &m in &live[1..] {
                let o = self.kids[m].read(v, k, n)?;
                if o != base {
                    for i in 0..n {
                        if used(k + i as u64) && o[i * BS..][..BS] != base[i * BS..][..BS] {
                            bad += 1;
                            if repair { self.kids[m].write(v, k + i as u64, &base[i * BS..][..BS])?; }
                        }
                    }
                }
            }
            k += n as u64;
        }
        Ok(bad)
    }
    /// Scan stripes in large batches (~2 MiB per member instead of 64 KiB); with every member a separate block device
    /// each is read by its own thread so all disks stream at once. Returns the number of stripe units with an
    /// inconsistent judged position.
    fn verify_parity(&self, v: &Volume, repair: bool, used: &dyn Fn(u64) -> bool) -> io::Result<u64> {
        let (n, d) = (self.n(), self.d());
        let rows = self.kid_blocks / self.chunk;
        let cb = self.chunk as usize * BS;
        let batch = ((2usize << 20) / cb).max(1) as u64;
        let dr = self.chunk * d as u64; // logical blocks per stripe row
        let files: Option<Vec<&File>> = if v.all_blockdev() {
            self.kids.iter().map(|k| if let Kid::Disk(x) = k { v.raw_file(*x) } else { None }).collect()
        } else { None };
        let mut bufs: Vec<Vec<u8>> = (0..n).map(|_| vec![0u8; batch as usize * cb]).collect();
        let (mut bad, mut next) = (0u64, rows / 10);
        let mut r0 = 0;
        while r0 < rows {
            let nr = batch.min(rows - r0);
            if (r0 * dr..(r0 + nr) * dr).any(|b| used(b)) {
                let len = nr as usize * cb;
                if let Some(files) = &files {
                    let off = (1 + r0 * self.chunk) * BSU;
                    let res: Vec<io::Result<()>> = std::thread::scope(|sc| {
                        let hs: Vec<_> = bufs.iter_mut().zip(files.iter()).map(|(b, f)| sc.spawn(move || f.read_exact_at(&mut b[..len], off))).collect();
                        hs.into_iter().map(|h| h.join().unwrap()).collect()
                    });
                    for (m, r) in res.into_iter().enumerate() {
                        if let Err(e) = r { if let Kid::Disk(x) = &self.kids[m] { v.fail_disk(*x, &e.to_string()); } return Err(e); }
                    }
                } else {
                    for (m, kid) in self.kids.iter().enumerate() {
                        let b = kid.read(v, r0 * self.chunk, nr as usize * self.chunk as usize)?;
                        bufs[m][..len].copy_from_slice(&b);
                    }
                }
                for i in 0..nr as usize {
                    let row = r0 + i as u64;
                    let (p, q, first) = self.roles(row);
                    let unit = |m: usize| &bufs[m][i * cb..][..cb];
                    let mut ep = vec![0u8; cb];
                    let mut eq = if q != NONE { vec![0u8; cb] } else { vec![] };
                    for x in 0..d {
                        let u = unit((first + x) % n);
                        xor(&mut ep, u);
                        if q != NONE { mul_acc(&mut eq, u, coef(x)); }
                    }
                    if ep[..] == *unit(p) && (q == NONE || eq[..] == *unit(q)) { continue; }
                    let (mut row_bad, mut np, mut nq) = (false, unit(p).to_vec(), if q != NONE { unit(q).to_vec() } else { vec![] });
                    for j in 0..self.chunk as usize {
                        let r = j * BS..(j + 1) * BS;
                        let pbad = ep[r.clone()] != np[r.clone()];
                        let qbad = q != NONE && eq[r.clone()] != nq[r.clone()];
                        if !(pbad || qbad) { continue; }
                        // judged only if one of the data blocks sharing this position is referenced
                        if !(0..d as u64).any(|x| used((row * d as u64 + x) * self.chunk + j as u64)) { continue; }
                        row_bad = true;
                        if repair { np[r.clone()].copy_from_slice(&ep[r.clone()]); if q != NONE { nq[r.clone()].copy_from_slice(&eq[r]); } }
                    }
                    if row_bad {
                        bad += 1;
                        if repair {
                            self.kids[p].write(v, row * self.chunk, &np)?;
                            if q != NONE { self.kids[q].write(v, row * self.chunk, &nq)?; }
                        }
                    }
                }
            }
            r0 += nr;
            if rows >= 100 && r0 >= next { slog!("sfs: parity scan {}%", r0 * 100 / rows); next += rows / 10; }
        }
        Ok(bad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rnd(len: usize, seed: &mut u64) -> Vec<u8> {
        (0..len).map(|_| { *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (*seed >> 33) as u8 }).collect()
    }
    #[test]
    fn gf_basics() {
        for a in 1..=255u8 { assert_eq!(gmul(a, ginv(a)), 1); }
        assert_eq!(gmul(2, 0x80), 0x1d);
    }
    #[test]
    fn raid6_every_one_and_two_loss_pattern() {
        let mut seed = 7;
        for d in 2..=10usize {
            let len = 64;
            let data: Vec<Vec<u8>> = (0..d).map(|_| rnd(len, &mut seed)).collect();
            let full = decode6(d, data.iter().cloned().map(Some).chain([None, None]).collect(), len).unwrap();
            assert_eq!(&full[..d], &data[..]);
            for a in 0..d + 2 { for b in a..d + 2 {
                let mut u: Vec<Option<Vec<u8>>> = full.iter().cloned().map(Some).collect();
                u[a] = None; if b != a { u[b] = None; }
                let r = decode6(d, u, len).unwrap();
                assert_eq!(r, full, "d={d} lost {a},{b}");
            } }
            let mut u: Vec<Option<Vec<u8>>> = full.iter().cloned().map(Some).collect();
            u[0] = None; u[1] = None; u[d] = None;
            assert!(decode6(d, u, len).is_none());
        }
    }
    #[test]
    fn raid5_decode() {
        let mut seed = 3;
        let data: Vec<Vec<u8>> = (0..4).map(|_| rnd(32, &mut seed)).collect();
        let full = decode5(data.iter().cloned().map(Some).chain([None]).collect(), 32).unwrap();
        for a in 0..5 { let mut u: Vec<Option<Vec<u8>>> = full.iter().cloned().map(Some).collect(); u[a] = None; assert_eq!(decode5(u, 32).unwrap(), full); }
    }
}
