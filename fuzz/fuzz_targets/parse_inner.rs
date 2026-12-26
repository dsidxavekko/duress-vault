//! Inner file parser on arbitrary bytes, as a v1 and as a v2 file: no panics, KDF bounds enforced, and parse → serialise
//! round-trips.
#![no_main]
use duress_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut inner = data.to_vec();
    inner.resize(fuzzing::INNER_LEN, 0);
    fuzzing::parse_inner(&inner);

    // The slots between the header and the v2 trailer are not parsed, so the end of the input goes to the trailer.
    inner.resize(fuzzing::V2_INNER_LEN, 0);
    let tail = &data[data.len().saturating_sub(fuzzing::V2_INNER_LEN - fuzzing::INNER_LEN)..];
    inner[fuzzing::V2_INNER_LEN - tail.len()..].copy_from_slice(tail);
    fuzzing::parse_inner(&inner);
});
