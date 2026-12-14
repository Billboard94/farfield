//! SEC-5: netlink messages farfieldd reads (sock_diag, proc connector and
//! acks) and inotify events.
#![no_main]
use farfield::collector::linux_parse::{parse_ack, parse_diag, parse_inotify, parse_proc_events};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_diag(data);
    let _ = parse_proc_events(data);
    let _ = parse_inotify(data);
    let _ = parse_ack(data);
});
