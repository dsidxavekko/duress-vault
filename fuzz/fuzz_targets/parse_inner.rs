//! Header parser on arbitrary bytes: no panics, KDF bounds enforced, and parse → serialise round-trips.
#![no_main]
use duress_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut inner = data.to_vec();
    inner.resize(fuzzing::INNER_LEN, 0);
    fuzzing::parse_inner(&inner);
});
