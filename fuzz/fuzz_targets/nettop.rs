//! SEC-5: nettop CSV, whole samples and line-by-line splitting.
#![no_main]
use farfield::collector::nettop::{parse_sample, SampleSplitter};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = parse_sample(&text);
    let mut s = SampleSplitter::default();
    for line in text.lines() {
        if let Some(sample) = s.push_line(line) {
            let _ = parse_sample(&sample);
        }
    }
});
