//! Inner file parser on arbitrary bytes: as they are, as a v1 and as a v2 file, and at lengths just beside those. No panics,
//! KDF bounds enforced, and parse → serialise round-trips.
#![no_main]
use duress_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzzing::parse_inner(data);
    let mut inner = data.to_vec();
    inner.resize(fuzzing::INNER_LEN, 0);
    fuzzing::parse_inner(&inner);

    // The slots between the header and the v2 trailer are not parsed, so the end of the input goes to the trailer.
    inner.resize(fuzzing::V2_INNER_LEN, 0);
    let tail = &data[data.len().saturating_sub(fuzzing::V2_INNER_LEN - fuzzing::INNER_LEN)..];
    inner[fuzzing::V2_INNER_LEN - tail.len()..].copy_from_slice(tail);
    fuzzing::parse_inner(&inner);

    // Inputs rarely grow to a whole file, so the lengths next to the two valid ones are tried here. Four bytes less is the
    // v2 file of an earlier preview (SPEC). A file accepted at such a length would not round-trip.
    for len in [fuzzing::INNER_LEN, fuzzing::V2_INNER_LEN] {
        for cut in [len - 4, len - 1, len + 1] {
            inner.resize(cut, 0);
            fuzzing::parse_inner(&inner);
        }
    }
});
