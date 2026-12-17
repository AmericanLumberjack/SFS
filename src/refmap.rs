//! Reference counts for data blocks that more than one file (or snapshot) points to.
//!
//! The count of a block is the number of references *beyond the first*; blocks with count 0 are not stored.
//! Stored as ranges (start, length, count) with adjacent equal ranges merged, so a snapshot of a mostly contiguous
//! filesystem costs a few ranges, not one entry per block. The map is canonical (always maximally merged), so two
//! maps describing the same counts compare equal.

use std::collections::BTreeMap;

#[derive(Default, Clone, PartialEq, Debug)]
pub struct RefMap { m: BTreeMap<u64, (u64, u32)> } // start -> (length, count > 0)

const MAGIC: &[u8; 8] = b"SFSREFv2";

impl RefMap {
    pub fn new() -> RefMap { RefMap::default() }
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool { self.m.is_empty() }
    #[allow(dead_code)]
    pub fn ranges(&self) -> usize { self.m.len() }
    /// Number of distinct blocks with at least one extra reference.
    pub fn blocks(&self) -> u64 { self.m.values().map(|v| v.0).sum() }
    fn hit(&self, a: u64) -> Option<(u64, u64, u32)> {
        self.m.range(..=a).next_back().map(|(&s, &(l, c))| (s, l, c)).filter(|&(s, l, _)| a < s + l)
    }
    #[allow(dead_code)]
    pub fn get(&self, a: u64) -> u32 { self.hit(a).map_or(0, |h| h.2) }
    fn put(&mut self, mut s: u64, mut len: u64, c: u32) {
        if let Some((&ps, &(pl, pc))) = self.m.range(..s).next_back() {
            if ps + pl == s && pc == c { self.m.remove(&ps); s = ps; len += pl; }
        }
        if let Some(&(nl, nc)) = self.m.get(&(s + len)) {
            if nc == c { self.m.remove(&(s + len)); len += nl; }
        }
        self.m.insert(s, (len, c));
    }
    pub fn inc(&mut self, a: u64) {
        match self.hit(a) {
            None => self.put(a, 1, 1),
            Some((s, l, c)) => self.change(a, s, l, c, c + 1),
        }
    }
    /// Drop one extra reference. False if the block had none.
    pub fn dec(&mut self, a: u64) -> bool {
        match self.hit(a) {
            None => false,
            Some((s, l, c)) => { self.change(a, s, l, c, c - 1); true }
        }
    }
    fn change(&mut self, a: u64, s: u64, l: u64, c: u32, nc: u32) {
        self.m.remove(&s);
        if a > s { self.m.insert(s, (a - s, c)); }
        if a + 1 < s + l { self.m.insert(a + 1, (s + l - a - 1, c)); }
        if nc > 0 { self.put(a, 1, nc); }
    }
    #[allow(dead_code)]
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64, u32)> + '_ { self.m.iter().map(|(&s, &(l, c))| (s, l, c)) }
    /// How many ranges differ between the two maps (0 = identical counts).
    pub fn diff(&self, o: &RefMap) -> usize {
        self.m.iter().filter(|(s, v)| o.m.get(s) != Some(v)).count() + o.m.iter().filter(|(s, v)| self.m.get(s) != Some(v)).count()
    }

    /// v2: magic, range count, (start, length, count) x n, zero padding so the length is 4 mod 12 (SFS 0.9 and older, which
    /// read 12-byte entries, then call the table malformed instead of misreading it).
    pub fn encode(&self) -> Vec<u8> {
        if self.m.is_empty() { return vec![]; }
        let mut o = Vec::with_capacity(16 + self.m.len() * 20 + 12);
        o.extend_from_slice(MAGIC);
        o.extend_from_slice(&(self.m.len() as u64).to_le_bytes());
        for (s, (l, c)) in &self.m { o.extend_from_slice(&s.to_le_bytes()); o.extend_from_slice(&l.to_le_bytes()); o.extend_from_slice(&c.to_le_bytes()); }
        while o.len() % 12 != 4 { o.push(0); }
        o
    }
    /// Reads v2 and the legacy format (12-byte entries: block, count).
    pub fn decode(b: &[u8]) -> Option<RefMap> {
        let mut r = RefMap::new();
        if b.len() >= 16 && &b[..8] == MAGIC {
            let n = u64::from_le_bytes(b[8..16].try_into().unwrap()) as usize;
            if b.len() < 16 + n.checked_mul(20)? { return None; }
            for k in 0..n {
                let e = &b[16 + k * 20..36 + k * 20];
                let (s, l, c) = (u64::from_le_bytes(e[..8].try_into().unwrap()), u64::from_le_bytes(e[8..16].try_into().unwrap()), u32::from_le_bytes(e[16..].try_into().unwrap()));
                if l == 0 || c == 0 || s.checked_add(l).is_none() { return None; }
                if let Some((&ps, &(pl, _))) = r.m.range(..=s).next_back() { if ps + pl > s { return None; } }
                r.put(s, l, c);
            }
            return Some(r);
        }
        if b.len() % 12 != 0 { return None; }
        for c in b.chunks(12) {
            let (a, n) = (u64::from_le_bytes(c[..8].try_into().unwrap()), u32::from_le_bytes(c[8..].try_into().unwrap()));
            if n == 0 || r.hit(a).is_some() { return None; }
            r.put(a, 1, n);
        }
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_merge_split_and_roundtrip() {
        let mut r = RefMap::new();
        for a in 100..200 { r.inc(a); }
        assert_eq!(r.ranges(), 1);
        assert_eq!(r.blocks(), 100);
        r.inc(150);
        assert_eq!((r.get(149), r.get(150), r.get(151)), (1, 2, 1));
        assert_eq!(r.ranges(), 3);
        assert!(r.dec(150));
        assert_eq!(r.ranges(), 1); // merged back
        for a in (100..200).step_by(2) { assert!(r.dec(a)); }
        assert_eq!(r.blocks(), 50);
        assert!(!r.dec(100));
        let e = r.encode();
        assert_eq!(e.len() % 12, 4);
        assert_eq!(RefMap::decode(&e).unwrap(), r);
        let mut legacy = vec![];
        for a in [5u64, 6, 9] { legacy.extend_from_slice(&a.to_le_bytes()); legacy.extend_from_slice(&2u32.to_le_bytes()); }
        let l = RefMap::decode(&legacy).unwrap();
        assert_eq!((l.get(5), l.get(6), l.get(7), l.get(9), l.ranges()), (2, 2, 0, 2, 2));
        assert_eq!(r.diff(&r.clone()), 0);
        assert!(r.diff(&l) > 0);
    }
    #[test]
    fn random_ops_match_a_plain_map() {
        use std::collections::HashMap;
        let (mut r, mut h): (RefMap, HashMap<u64, u32>) = (RefMap::new(), HashMap::new());
        let mut x = 12345u64;
        for _ in 0..20000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let a = (x >> 33) % 300;
            if (x >> 20) % 3 != 0 { r.inc(a); *h.entry(a).or_insert(0) += 1; }
            else { let had = h.get(&a).copied().unwrap_or(0) > 0; assert_eq!(r.dec(a), had); if had { *h.get_mut(&a).unwrap() -= 1; } }
        }
        for a in 0..300 { assert_eq!(r.get(a), h.get(&a).copied().unwrap_or(0)); }
        let rebuilt = RefMap::decode(&r.encode()).unwrap_or_default();
        assert_eq!(rebuilt, r);
    }
}
