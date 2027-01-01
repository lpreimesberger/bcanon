// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! Command line of the independent `binaric-canon-relay/1` verifier.

mod objects;
mod relay;
mod source;

use relay::{canonical_head_bytes, HeadFields};
use source::Source;
use std::process::ExitCode;

const USAGE: &str = "usage:
  bcanon-verifier verify-tree <data_dir> --trust <relay.bpub.json>
  bcanon-verifier verify-url <http://host:port> --trust <relay.bpub.json>
  bcanon-verifier object <record|msg|bundle> <file>        (prints the id of a valid object)
  bcanon-verifier preimage --pubkey-hex <hex> --seq <n> --timestamp <n> --total <n> --chunk-index <n> [--chunk-sha <hex>] [--prev-sha <hex>]
  bcanon-verifier vectors                                  (golden head vectors)";

pub type Res<T> = Result<T, String>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Res<String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["verify-tree", dir, "--trust", key] => verify(&Source::Tree(dir.into()), key),
        ["verify-url", url, "--trust", key] => verify(&Source::http(url)?, key),
        ["object", kind, file] => {
            let raw = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            objects::object_id(kind, &raw)
        }
        ["preimage", rest @ ..] => preimage(rest),
        ["vectors"] => Ok(vectors()),
        _ => Err(USAGE.to_string()),
    }
}

fn verify(src: &Source, trust: &str) -> Res<String> {
    let raw = std::fs::read(trust).map_err(|e| format!("{trust}: {e}"))?;
    let key = relay::parse_trust(&raw)?;
    let report = relay::verify_relay(src, &key)?;
    Ok(format!(
        "OK seq={} total_entries={} chunks={} records={} msgs={} bundles={} head_sha256={}",
        report.seq,
        report.total,
        report.chunks,
        report.records,
        report.msgs,
        report.bundles,
        report.head_sha256
    ))
}

fn preimage(rest: &[&str]) -> Res<String> {
    let opt = |name: &str| {
        rest.chunks(2)
            .find(|p| p[0] == name)
            .and_then(|p| p.get(1))
            .copied()
    };
    let need = |name: &str| opt(name).ok_or(format!("missing {name}"));
    let num = |name: &str| -> Res<u64> { need(name)?.parse().map_err(|e| format!("{name}: {e}")) };
    let hash = |name: &str| opt(name).map(relay::hex32).transpose();
    let pubkey = relay::unhex(need("--pubkey-hex")?)?;
    let bytes = canonical_head_bytes(&HeadFields {
        relay_fp: relay::sha256(&pubkey),
        seq: num("--seq")?,
        timestamp_unix: num("--timestamp")?,
        total_entries: num("--total")?,
        head_chunk_index: num("--chunk-index")?
            .try_into()
            .map_err(|_| "--chunk-index exceeds u32")?,
        head_chunk: hash("--chunk-sha")?,
        prev_head: hash("--prev-sha")?,
    });
    Ok(format!(
        "preimage={}\nhead_sha256={}",
        relay::hex(&bytes),
        relay::hex(&relay::sha256(&bytes))
    ))
}

/// The fake public key of the golden vectors: byte `i` is `i mod 251`.
fn fake_pubkey() -> Vec<u8> {
    (0..2592u32).map(|i| (i % 251) as u8).collect()
}

fn vectors() -> String {
    let fp = relay::sha256(&fake_pubkey());
    let cases = [
        ("empty", 1, 1_700_000_000, 0, 0, None, None),
        (
            "full",
            7,
            1_767_225_600,
            205,
            2,
            Some([0xab; 32]),
            Some([0xcd; 32]),
        ),
        (
            "large",
            i64::MAX as u64,
            0x0102_0304_0506_0708,
            u32::MAX as u64 * 100 + 1,
            u32::MAX,
            Some([0x01; 32]),
            Some([0xfe; 32]),
        ),
    ];
    let mut out = format!(
        "pubkey: 2592 bytes, byte i = i mod 251\nrelay_fp={}",
        relay::hex(&fp)
    );
    for (name, seq, timestamp_unix, total_entries, head_chunk_index, head_chunk, prev_head) in cases
    {
        let bytes = canonical_head_bytes(&HeadFields {
            relay_fp: fp,
            seq,
            timestamp_unix,
            total_entries,
            head_chunk_index,
            head_chunk,
            prev_head,
        });
        out += &format!(
            "\n[{name}] seq={seq} timestamp_unix={timestamp_unix} total_entries={total_entries} head_chunk_index={head_chunk_index} head_chunk_sha256={} prev_head_sha256={} len={}\npreimage={}\nhead_sha256={}",
            head_chunk.map_or("null".into(), |h| relay::hex(&h)),
            prev_head.map_or("null".into(), |h| relay::hex(&h)),
            bytes.len(),
            relay::hex(&bytes),
            relay::hex(&relay::sha256(&bytes)),
        );
    }
    out
}
