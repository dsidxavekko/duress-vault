//! Header parser on arbitrary bytes: as they are, as a whole inner file, and at lengths just beside that. No panics, KDF
//! bounds enforced, and parse → serialise round-trips.
#![no_main]
use duress_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzzing::parse_inner(data);
    let mut inner = data.to_vec();
    // Inputs rarely grow to a whole file, so the lengths next to the valid one are tried here. A file accepted at such a
    // length would not round-trip.
    for len in [fuzzing::INNER_LEN - 1, fuzzing::INNER_LEN, fuzzing::INNER_LEN + 1] {
        inner.resize(len, 0);
        fuzzing::parse_inner(&inner);
    }
});
