//! The ASN table is read from disk: a corrupt file must be an error.
#![no_main]
use farfield::labels::asn::AsnTable;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(t) = AsnTable::from_bytes(data) {
        let _ = t.lookup("8.8.8.8".parse().unwrap());
        let _ = t.lookup("2001:db8::1".parse().unwrap());
    }
});
