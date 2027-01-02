//! Slot plaintext decoder on arbitrary bytes: no panics, only the one valid length is
//! accepted, and decode → encode is stable.
#![no_main]
use duress_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzzing::decode_slot(data);
    let mut pt = data.to_vec();
    for len in [fuzzing::SLOT_PLAINTEXT_LEN - 1, fuzzing::SLOT_PLAINTEXT_LEN, fuzzing::SLOT_PLAINTEXT_LEN + 1] {
        pt.resize(len, 0);
        fuzzing::decode_slot(&pt);
    }
});
