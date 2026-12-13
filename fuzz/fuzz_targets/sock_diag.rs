//! SEC-5: netlink sock_diag responses.
#![no_main]
use farfield::collector::linux_parse::parse_diag;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_diag(data);
});
