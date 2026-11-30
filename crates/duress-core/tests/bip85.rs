#![cfg(feature = "bip85")]

use std::str::FromStr;

use bitcoin::bip32::Xpriv;
use duress_core::bip85;

// Test vectors from BIP-85.
const MASTER: &str =
    "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";

fn master() -> Xpriv {
    Xpriv::from_str(MASTER).unwrap()
}

#[test]
fn raw_entropy_vector() {
    let e = bip85::derive_entropy(&master(), &[0, 0]).unwrap();
    assert_eq!(
        hex::encode(&e[..]),
        "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7"
    );
}

#[test]
fn bip39_vectors() {
    let m = master();
    assert_eq!(
        bip85::derive_bip39(&m, 12, 0).unwrap().as_str(),
        "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose"
    );
    assert_eq!(
        bip85::derive_bip39(&m, 18, 0).unwrap().as_str(),
        "near account window bike charge season chef number sketch tomorrow excuse sniff circle vital hockey outdoor supply token"
    );
    assert_eq!(
        bip85::derive_bip39(&m, 24, 0).unwrap().as_str(),
        "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano"
    );
}

#[test]
fn coldcard_indexes() {
    assert_eq!(bip85::coldcard_decoy_index(24, 1).unwrap(), 1001);
    assert_eq!(bip85::coldcard_decoy_index(12, 3).unwrap(), 2003);
    assert!(bip85::coldcard_decoy_index(18, 1).is_err());
    assert!(bip85::coldcard_decoy_index(24, 4).is_err());
    assert!(bip85::derive_bip39(&master(), 15, 0).is_err());
}

#[test]
fn decoys_differ_from_each_other() {
    let m = master();
    let a = bip85::derive_bip39(&m, 24, 1001).unwrap();
    let b = bip85::derive_bip39(&m, 24, 1002).unwrap();
    assert_ne!(*a, *b);
    assert_eq!(a.split(' ').count(), 24);
}
