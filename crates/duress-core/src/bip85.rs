//! Decoy seeds derived from the main seed with BIP-85, so a decoy is restorable from the same backup.
//!
//! Coldcard trick PINs use BIP-39 application indexes 1001–1003 (24 words) and 2001–2003 (12 words);
//! [`coldcard_decoy_index`] returns those so decoys match across devices.

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::NetworkKind;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const BIP85_PURPOSE: u32 = 83696968;
const BIP39_APP: u32 = 39;
const ENGLISH: u32 = 0;
const ENTROPY_KEY: &[u8] = b"bip-entropy-from-k";

/// Raw BIP-85 entropy (64 bytes) at `m/83696968'/{path}'` (all indices hardened).
pub fn derive_entropy(master: &Xpriv, path: &[u32]) -> Result<Zeroizing<[u8; 64]>> {
    let secp = Secp256k1::signing_only();
    let mut full = vec![hardened(BIP85_PURPOSE)?];
    for &i in path {
        full.push(hardened(i)?);
    }
    let child = master.derive_priv(&secp, &full).map_err(|_| Error::InvalidArgument("BIP-32 derivation failed"))?;
    let k = Zeroizing::new(child.private_key.secret_bytes());
    Ok(Zeroizing::new(hmac_sha512(ENTROPY_KEY, k.as_ref())))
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
    Ok(Zeroizing::new(m.to_string()))
}

/// Same as [`derive_bip39`], starting from a BIP-39 seed (the 64 bytes from mnemonic + passphrase).
pub fn derive_bip39_from_seed(seed: &[u8], words: u32, index: u32) -> Result<Zeroizing<String>> {
    if seed.len() != 64 {
        return Err(Error::InvalidArgument("a BIP-39 seed is 64 bytes"));
    }
    let master = Xpriv::new_master(NetworkKind::Main, seed).map_err(|_| Error::InvalidArgument("bad seed"))?;
    derive_bip39(&master, words, index)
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

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}
