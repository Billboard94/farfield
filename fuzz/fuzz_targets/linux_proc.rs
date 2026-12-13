//! SEC-5: /proc parsers (net tables, stat, status, maps, DRM fdinfo).
#![no_main]
use farfield::collector::linux_parse as p;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = p::parse_proc_net(&text);
    let _ = p::parse_stat(&text);
    let _ = p::parse_status_uid(&text);
    let _ = p::parse_maps_paths(&text);
    let _ = p::parse_drm_fdinfo(&text);
    for w in text.split_whitespace() {
        let _ = p::parse_hex_endpoint(w);
    }
});
