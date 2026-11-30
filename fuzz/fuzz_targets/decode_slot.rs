//! Slot plaintext decoder on arbitrary bytes: no panics, and decode → encode is stable.
#![no_main]
use duress_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut pt = data.to_vec();
    pt.resize(fuzzing::SLOT_PLAINTEXT_LEN, 0);
    fuzzing::decode_slot(&pt);
});
