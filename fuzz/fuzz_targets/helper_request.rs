//! SEC-3: every helper request is parsed and validated against the schema.
#![no_main]
use farfield::helper::Request;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = serde_json::from_slice::<Request>(data) {
        let _ = r.validate(1_800_000_000_000);
    }
});
