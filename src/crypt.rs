//! SFS encryption: AES-256-XTS for blocks, Argon2id + AES-256-GCM key wrapping.
//!
//! * A random 512-bit master key (two AES-256 keys for XTS) encrypts every block of the
//!   filesystem except the two superblock copies. The XTS tweak is the logical block number.
//! * The master key is stored *wrapped* (AES-256-GCM) in the superblock under a key-encryption
//!   key derived from a passphrase or key file with Argon2id. Changing the passphrase only
//!   re-wraps the master key; no data is re-encrypted. A wrong secret fails the GCM tag check.
//! * Integrity of data still comes from the checksum tree; XTS is length-preserving so the
//!   on-disk layout is identical to an unencrypted volume.

use aes::cipher::KeyInit;
use aes::Aes256;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use std::io::{self, Read};
use xts_mode::Xts128;

#[derive(Clone, Copy, Debug)]
pub struct KdfParams { pub mem_kib: u32, pub time: u32, pub lanes: u32 }
impl Default for KdfParams {
    fn default() -> Self { KdfParams { mem_kib: 128 * 1024, time: 3, lanes: 4 } }
}

#[derive(Clone, Debug)]
pub struct KeyHeader {
    pub kdf: KdfParams,
    pub salt: [u8; 32],
    pub nonce: [u8; 12],
    pub wrapped: [u8; 80], // 64-byte master key + 16-byte GCM tag
}
impl Default for KeyHeader {
    fn default() -> Self {
        KeyHeader { kdf: KdfParams { mem_kib: 0, time: 0, lanes: 0 }, salt: [0; 32], nonce: [0; 12], wrapped: [0; 80] }
    }
}

pub fn random(buf: &mut [u8]) {
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(buf)).expect("cannot read /dev/urandom");
}

fn derive_kek(secret: &[u8], h: &KeyHeader) -> io::Result<[u8; 32]> {
    let bad = |e: argon2::Error| io::Error::new(io::ErrorKind::InvalidInput, format!("kdf: {e}"));
    let p = argon2::Params::new(h.kdf.mem_kib, h.kdf.time, h.kdf.lanes, Some(32)).map_err(bad)?;
    let mut out = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p)
        .hash_password_into(secret, &h.salt, &mut out).map_err(bad)?;
    Ok(out)
}

const AAD: &[u8] = b"SFS-KEYWRAP-v1";

fn wrap(master: &[u8; 64], secret: &[u8], kdf: KdfParams) -> io::Result<KeyHeader> {
    let mut h = KeyHeader { kdf, ..Default::default() };
    random(&mut h.salt);
    random(&mut h.nonce);
    let kek = derive_kek(secret, &h)?;
    let c = Aes256Gcm::new_from_slice(&kek).unwrap();
    let ct = c.encrypt(Nonce::from_slice(&h.nonce), Payload { msg: master, aad: AAD })
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "key wrap failed"))?;
    h.wrapped.copy_from_slice(&ct);
    Ok(h)
}

/// Create a new random master key wrapped under `secret`.
pub fn new_header(secret: &[u8], kdf: KdfParams) -> io::Result<(KeyHeader, [u8; 64])> {
    let mut master = [0u8; 64];
    random(&mut master);
    Ok((wrap(&master, secret, kdf)?, master))
}

/// Recover the master key; Err means wrong passphrase / key file (or a damaged header).
pub fn unwrap_key(h: &KeyHeader, secret: &[u8]) -> io::Result<[u8; 64]> {
    let kek = derive_kek(secret, h)?;
    let c = Aes256Gcm::new_from_slice(&kek).unwrap();
    let pt = c.decrypt(Nonce::from_slice(&h.nonce), Payload { msg: &h.wrapped, aad: AAD })
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "wrong passphrase or key file"))?;
    let mut m = [0u8; 64];
    m.copy_from_slice(&pt);
    Ok(m)
}

pub fn rewrap(master: &[u8; 64], new_secret: &[u8], kdf: KdfParams) -> io::Result<KeyHeader> {
    wrap(master, new_secret, kdf)
}

pub struct Crypt { xts: Xts128<Aes256>, master: [u8; 64] }
impl Crypt {
    pub fn new(master: &[u8; 64]) -> Crypt {
        let c1 = Aes256::new_from_slice(&master[..32]).unwrap();
        let c2 = Aes256::new_from_slice(&master[32..]).unwrap();
        // keep keys out of core dumps
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        Crypt { xts: Xts128::new(c1, c2), master: *master }
    }
    #[inline]
    pub fn encrypt(&self, block: u64, buf: &mut [u8]) { self.xts.encrypt_sector(buf, (block as u128).to_le_bytes()); }
    #[inline]
    pub fn decrypt(&self, block: u64, buf: &mut [u8]) { self.xts.decrypt_sector(buf, (block as u128).to_le_bytes()); }
}
impl Drop for Crypt {
    fn drop(&mut self) { for b in self.master.iter_mut() { unsafe { std::ptr::write_volatile(b, 0) }; } }
}
