//! Release-time tasks. Not part of the shipped binary.
//!
//! ```text
//! cargo run -p xtask -- asn <ip2asn-combined.tsv> <out/asn.bin>
//! ```
//!
//! Converts the iptoasn.com dataset (PDDL) into farfield's compact table
//! (§6.4). Download and `gunzip` the dataset yourself as part of the release
//! process: neither farfield nor this task ever fetches it (P1).

use std::io::{BufRead, BufReader};
use std::net::IpAddr;

use anyhow::{bail, Context, Result};
use farfield::labels::asn::{org_display, Builder};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("asn") if args.len() == 3 => asn(&args[1], &args[2]),
        _ => {
            eprintln!("usage: cargo run -p xtask -- asn <ip2asn-combined.tsv> <out/asn.bin>");
            std::process::exit(2);
        }
    }
}

fn asn(input: &str, output: &str) -> Result<()> {
    let f = std::fs::File::open(input).with_context(|| format!("opening {input}"))?;
    let mut b = Builder::default();
    let (mut rows, mut skipped) = (0usize, 0usize);
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            skipped += 1;
            continue;
        }
        let (Ok(start), Ok(end)) = (cols[0].parse::<IpAddr>(), cols[1].parse::<IpAddr>()) else {
            skipped += 1;
            continue;
        };
        // AS 0 is "Not routed".
        if cols[2] == "0" {
            continue;
        }
        let org = org_display(cols[4]);
        if org.is_empty() {
            skipped += 1;
            continue;
        }
        b.add(start, end, &org).with_context(|| format!("line {}", i + 1))?;
        rows += 1;
    }
    if rows == 0 {
        bail!("no usable rows in {input}");
    }
    let table = b.build();
    let bytes = table.to_bytes();
    std::fs::write(output, &bytes).with_context(|| format!("writing {output}"))?;
    eprintln!("{rows} rows ({skipped} skipped) → {} ranges, {:.1} MB → {output}", table.len(), bytes.len() as f64 / 1e6);
    if bytes.len() > 8_000_000 {
        eprintln!("warning: table exceeds the 8 MB target (§6.4)");
    }
    Ok(())
}
