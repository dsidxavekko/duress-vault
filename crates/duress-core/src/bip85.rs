//! Decoy seeds derived from the main seed with BIP-85, so a decoy is restorable from the same backup.
//!
//! Linkability: a BIP-85 decoy is a deterministic function of the main seed. It does not reveal the main seed, but
//! whoever later obtains the main seed (a second coercion, a found backup) can re-derive the decoys at the standard
//! indexes and prove that the wallet shown earlier was a decoy of this one. Where that matters, give the decoy an
//! independent seed and its own backup.
//!
//! Coldcard trick PINs use BIP-39 application indexes 1001–1003 (24 words) and 2001–2003 (12 words);
//! [`coldcard_decoy_index`] returns those so decoys match across devices.
//!
//! Key material: the `bitcoin` crate's `Xpriv` is `Copy` and has no `Zeroize`/`Drop`, so it cannot wipe itself.
//! Every `Xpriv` this module creates (the master from a seed, the derived child) lives in one function and is wiped
//! in place with `wipe_xpriv` before that function returns, on the error path too. The derived entropy and the
//! returned phrase are `Zeroizing`, and the intermediate `bip39::Mnemonic` wipes its word indices when dropped (the
//! crate's `zeroize` feature). What this cannot reach, all of it short-lived: the intermediate keys and HMAC-SHA512
//! states inside `bitcoin`'s `new_master`/`derive_priv`, the HMAC-SHA512 state of `hmac_sha512` (the `hmac`
//! crate does not wipe it; the tag is wiped), and by-value stack temporaries the compiler makes when values move. The
//! phrase is written into a buffer of its full size, so no part of it stays behind in a smaller one. Stack residue is
//! the usual caveat (see `docs/INTEGRATION.md` §2). The 64-byte seed passed to [`derive_bip39_from_seed`] is
//! borrowed, so wiping it is the caller's job. Through the bindings, `bip85MnemonicBytesFromSeed` returns the phrase as
//! bytes the app can wipe; `bip85MnemonicFromSeed` returns a plain string, which no bound language can wipe.

use std::fmt::Write;

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::NetworkKind;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

const BIP85_PURPOSE: u32 = 83696968;
const BIP39_APP: u32 = 39;
const ENGLISH: u32 = 0;
const ENTROPY_KEY: &[u8] = b"bip-entropy-from-k";
/// 24 English words of at most 8 letters, each with a space.
const MAX_PHRASE_LEN: usize = 24 * 9;

/// Raw BIP-85 entropy (64 bytes) at `m/83696968'/{path}'` (all indices hardened).
pub fn derive_entropy(master: &Xpriv, path: &[u32]) -> Result<Zeroizing<[u8; 64]>> {
    let secp = Secp256k1::signing_only();
    let mut full = vec![hardened(BIP85_PURPOSE)?];
    for &i in path {
        full.push(hardened(i)?);
    }
    let mut child = master.derive_priv(&secp, &full).map_err(|_| Error::InvalidArgument("BIP-32 derivation failed"))?;
    let k = Zeroizing::new(child.private_key.secret_bytes());
    wipe_xpriv(&mut child);
    Ok(hmac_sha512(ENTROPY_KEY, k.as_ref()))
}

/// BIP-85 BIP-39 application: an English mnemonic of `words` (12, 18 or 24) at `index`.
pub fn derive_bip39(master: &Xpriv, words: u32, index: u32) -> Result<Zeroizing<String>> {
    let len = match words {
        12 => 16,
        18 => 24,
        24 => 32,
        _ => return Err(Error::InvalidArgument("BIP-85 BIP-39 supports 12, 18 or 24 words")),
    };
    let entropy = derive_entropy(master, &[BIP39_APP, ENGLISH, words, index])?;
    let m = bip39::Mnemonic::from_entropy(&entropy[..len]).map_err(|_| Error::InvalidArgument("bad entropy"))?;
    // `to_string` would grow its buffer and free each smaller one with most of the phrase in it.
    let mut phrase = Zeroizing::new(String::with_capacity(MAX_PHRASE_LEN));
    write!(phrase, "{m}").expect("writing to a string cannot fail");
    Ok(phrase)
}

/// Same as [`derive_bip39`], starting from a BIP-39 seed (the 64 bytes from mnemonic + passphrase).
pub fn derive_bip39_from_seed(seed: &[u8], words: u32, index: u32) -> Result<Zeroizing<String>> {
    if seed.len() != 64 {
        return Err(Error::InvalidArgument("a BIP-39 seed is 64 bytes"));
    }
    let mut master = Xpriv::new_master(NetworkKind::Main, seed).map_err(|_| Error::InvalidArgument("bad seed"))?;
    let out = derive_bip39(&master, words, index);
    wipe_xpriv(&mut master);
    out
}

/// Coldcard-compatible decoy index: `n` is 1-based (1..=3).
pub fn coldcard_decoy_index(words: u32, n: u32) -> Result<u32> {
    if !(1..=3).contains(&n) {
        return Err(Error::InvalidArgument("Coldcard uses decoys 1..=3"));
    }
    match words {
        24 => Ok(1000 + n),
        12 => Ok(2000 + n),
        _ => Err(Error::InvalidArgument("Coldcard decoys are 12 or 24 words")),
    }
}

fn hardened(i: u32) -> Result<ChildNumber> {
    ChildNumber::from_hardened_idx(i).map_err(|_| Error::InvalidArgument("index must be < 2^31"))
}

/// Overwrites the secret parts of an `Xpriv` in place: the private key with secp256k1's volatile
/// `non_secure_erase` (it becomes the constant key 1; a valid `SecretKey` cannot be all zeros) and the chain code
/// with `zeroize`. Safe code only; the other fields (depth, fingerprint, child number) are public data.
fn wipe_xpriv(x: &mut Xpriv) {
    x.private_key.non_secure_erase();
    AsMut::<[u8; 32]>::as_mut(&mut x.chain_code).zeroize();
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(data);
    let mut out = Zeroizing::new([0u8; 64]);
    let mut tag = mac.finalize().into_bytes();
    out.copy_from_slice(&tag);
    tag.as_mut_slice().zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wiping itself; this does not show that every path calls it.
    #[test]
    fn wiping_an_xpriv_leaves_neither_key_nor_chain_code() {
        let seed = crate::crypto::random_key();
        let mut x = Xpriv::new_master(NetworkKind::Main, seed.as_ref()).unwrap();
        let (key, chain_code) = (x.private_key.secret_bytes(), x.chain_code.to_bytes());
        wipe_xpriv(&mut x);
        assert_ne!(x.private_key.secret_bytes(), key);
        assert_ne!(x.chain_code.to_bytes(), chain_code);
        assert_eq!(x.chain_code.to_bytes(), [0; 32]);
    }
}
