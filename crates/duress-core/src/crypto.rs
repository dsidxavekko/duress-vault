//! Thin wrappers over the standard primitives: Argon2id, HKDF-SHA256, HMAC-SHA256, XChaCha20-Poly1305.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::format::{KdfParams, NONCE_LEN};

pub type Key = Zeroizing<[u8; 32]>;

#[cfg(feature = "insecure-test-rng")]
thread_local! {
    pub(crate) static TEST_RNG: std::cell::RefCell<Option<rand_chacha::ChaCha20Rng>> =
        const { std::cell::RefCell::new(None) };
}

pub fn random_bytes(buf: &mut [u8]) {
    #[cfg(feature = "insecure-test-rng")]
    if TEST_RNG.with(|r| r.borrow_mut().as_mut().map(|g| g.fill_bytes(buf)).is_some()) {
        return;
    }
    OsRng.fill_bytes(buf);
}

pub fn random_key() -> Key {
    let mut k = Zeroizing::new([0u8; 32]);
    random_bytes(k.as_mut());
    k
}

/// Uniform random index in `0..n` (rejection sampling).
pub fn random_index(n: usize) -> usize {
    assert!(n > 0 && n <= 256);
    let limit = 256 - (256 % n);
    loop {
        let mut b = [0u8; 1];
        random_bytes(&mut b);
        if (b[0] as usize) < limit {
            return b[0] as usize % n;
        }
    }
}

pub fn hkdf32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Key {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

/// Equality whose time depends only on the lengths, not on where the bytes first differ.
pub fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// One Argon2id evaluation: PIN → 32-byte PIN key. The working memory is wiped before it is freed. Memory that cannot
/// be allocated is [`Error::Kdf`], not an abort.
pub fn argon2id(pin: &[u8], salt: &[u8], kdf: &KdfParams, secret: Option<&[u8]>) -> Result<Key> {
    #[cfg(test)]
    work::KDF_RUNS.set(work::KDF_RUNS.get() + 1);
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32)).map_err(|_| Error::Kdf)?;
    let block_count = params.block_count();
    let argon = match secret {
        Some(s) => Argon2::new_with_secret(s, Algorithm::Argon2id, Version::V0x13, params).map_err(|_| Error::Kdf)?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
    };
    let mut out = Zeroizing::new([0u8; 32]);
    let mut blocks = Zeroizing::new(Vec::new());
    blocks.try_reserve_exact(block_count).map_err(|_| Error::Kdf)?;
    blocks.resize(block_count, Block::default());
    argon.hash_password_into_with_memory(pin, salt, out.as_mut(), blocks.as_mut_slice()).map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// Encrypts `plaintext` with a fresh random nonce. Output: `nonce || ciphertext || tag`.
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce);
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .expect("XChaCha20-Poly1305 encryption cannot fail for bounded input");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Opens `nonce || ciphertext || tag`. Returns `None` on any authentication failure.
pub fn open(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    #[cfg(test)]
    work::OPENS.set(work::OPENS.get() + 1);
    if data.len() < NONCE_LEN {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let (nonce, ct) = data.split_at(NONCE_LEN);
    cipher.decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad }).ok().map(Zeroizing::new)
}

/// Work done on this thread, for tests of the rule that every PIN outcome costs the same (SPEC §5).
#[cfg(test)]
pub(crate) mod work {
    use std::cell::Cell;

    thread_local! {
        pub static KDF_RUNS: Cell<usize> = const { Cell::new(0) };
        pub static OPENS: Cell<usize> = const { Cell::new(0) };
    }

    /// `(Argon2id runs, AEAD openings)` since the last call.
    pub fn take() -> (usize, usize) {
        (KDF_RUNS.take(), OPENS.take())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Data too short to hold a nonce or a tag is refused like any other forgery, without a panic.
    #[test]
    fn truncated_data_does_not_open() {
        let key = random_key();
        let sealed = seal(&key, b"aad", b"");
        assert!(open(&key, b"aad", &sealed).is_some());
        for len in 0..sealed.len() {
            assert!(open(&key, b"aad", &sealed[..len]).is_none(), "{len} bytes");
        }
    }

    /// A byte has 256 values, so `n` = 200 shows both ways to get the rejection wrong: without it 0..56 come up twice as
    /// often, and with a limit that is off by one 0 does. Each index is expected 200 times, with a standard deviation of 14.
    #[test]
    fn random_index_is_uniform() {
        const N: usize = 200;
        let mut counts = [0u32; N];
        for _ in 0..N * 200 {
            counts[random_index(N)] += 1;
        }
        for (i, count) in counts.into_iter().enumerate() {
            assert!((80..320).contains(&count), "{i} came up {count} times");
        }
    }
}
