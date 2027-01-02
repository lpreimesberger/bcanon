// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! Command line of the independent `binaric-canon-relay/1` verifier.

mod forms;
mod objects;
mod relay;
mod source;
mod takedown;

use relay::{canonical_head_bytes, HeadFields};
use source::Source;
use std::process::ExitCode;
use takedown::{canonical_takedown_bytes, TakedownFields};

const USAGE: &str = "usage:
  bcanon-verifier verify-tree <data_dir> --trust <relay.bpub.json>
  bcanon-verifier verify-url <http://host:port> --trust <relay.bpub.json>
  bcanon-verifier takedown <receipt.json> --trust <relay.bpub.json> <record|msg|bundle> <id>   (prints receipt_sha256)
  bcanon-verifier takedown-preimage <pubkey_hex> <record|msg|bundle> <id> <removed_at> <reason>
  bcanon-verifier object <record|msg|bundle> <file>        (prints the id of a valid object)
  bcanon-verifier submission <file>                        (the same for a message, by the rules for new ones)
  bcanon-verifier form <kind> <payload-file> <seq>         (prints ok if the payload has the form of its kind)
  bcanon-verifier form-vectors <file>                      (JSON lines of kind, seq, payload_hex: ok or bad for each)
  bcanon-verifier pin-record <record> <bundle> <bkey.json>   (test fixtures: signs the record again with bundle_file_blake3)
  bcanon-verifier unpin-record <record> <bkey.json>          (test fixtures: signs it again without)
  bcanon-verifier preimage --pubkey-hex <hex> --seq <n> --timestamp <n> --total <n> --chunk-index <n> [--chunk-sha <hex>] [--prev-sha <hex>]
  bcanon-verifier vectors                                  (golden head and takedown vectors)";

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
        ["takedown", file, "--trust", key, kind, id] => {
            let raw = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            takedown::verify_takedown(&raw, &read_trust(key)?, kind, id).map(|h| relay::hex(&h))
        }
        ["takedown-preimage", pubkey, kind, id, removed_at, reason] => {
            takedown_vector(&TakedownFields {
                relay_fp: relay::sha256(&relay::unhex(pubkey)?),
                kind,
                id: relay::hex32(id)?,
                removed_at: removed_at.parse().map_err(|e| format!("removed_at: {e}"))?,
                reason,
            })
        }
        ["object", kind, file] => {
            let raw = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            objects::object_id(kind, &raw)
        }
        ["submission", file] => {
            let raw = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            objects::submission_id(&raw)
        }
        ["form", kind, file, seq] => {
            let raw = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            let seq = seq.parse().map_err(|e| format!("seq: {e}"))?;
            forms::check(kind, &raw, seq).map(|()| "ok".into())
        }
        ["form-vectors", file] => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            form_vectors(&text)
        }
        ["pin-record", files @ ..] if files.len() == 3 => {
            let read = |f: &str| std::fs::read(f).map_err(|e| format!("{f}: {e}"));
            objects::pin_record(&read(files[0])?, Some(&read(files[1])?), &read(files[2])?)
        }
        ["unpin-record", record, key] => {
            let read = |f: &str| std::fs::read(f).map_err(|e| format!("{f}: {e}"));
            objects::pin_record(&read(record)?, None, &read(key)?)
        }
        ["preimage", rest @ ..] => preimage(rest),
        ["vectors"] => Ok(vectors()),
        _ => Err(USAGE.to_string()),
    }
}

#[derive(serde::Deserialize)]
struct FormVector {
    kind: String,
    seq: u64,
    payload_hex: String,
}

/// One line of output for each line of input. A line that is no vector stops it, so that the two stay in step.
fn form_vectors(text: &str) -> Res<String> {
    let line = |(i, line): (usize, &str)| {
        let at = |e: String| format!("line {}: {e}", i + 1);
        let v: FormVector = serde_json::from_str(line).map_err(|e| at(e.to_string()))?;
        let payload = relay::unhex(&v.payload_hex).map_err(at)?;
        Ok(match forms::check(&v.kind, &payload, v.seq) {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("bad: {e}"),
        })
    };
    let out: Res<Vec<String>> = text.lines().enumerate().map(line).collect();
    Ok(out?.join("\n"))
}

fn read_trust(file: &str) -> Res<Vec<u8>> {
    let raw = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    relay::parse_trust(&raw)
}

fn takedown_vector(t: &TakedownFields) -> Res<String> {
    let bytes = canonical_takedown_bytes(t)?;
    Ok(format!(
        "preimage={}\nreceipt_sha256={}",
        relay::hex(&bytes),
        relay::hex(&relay::sha256(&bytes))
    ))
}

fn verify(src: &Source, trust: &str) -> Res<String> {
    let report = relay::verify_relay(src, &read_trust(trust)?)?;
    Ok(format!(
        "OK seq={} total_entries={} chunks={} records={} msgs={} bundles={} gone={} head_sha256={}",
        report.seq,
        report.total,
        report.chunks,
        report.records,
        report.msgs,
        report.bundles,
        report.gone,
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
    for (kind, id, removed_at, reason) in [
        ("record", [0x11; 32], 1_767_225_600, "x"),
        (
            "msg",
            [0xab; 32],
            0x0102_0304_0506_0708,
            "caf\u{e9} \"quoted\" \\ reason",
        ),
        ("bundle", [0xff; 32], 0, "court order 42"),
    ] {
        let t = TakedownFields {
            relay_fp: fp,
            kind,
            id,
            removed_at,
            reason,
        };
        out += &format!(
            "\n[takedown {kind}] id={} removed_at={removed_at} reason={reason}\n{}",
            relay::hex(&id),
            takedown_vector(&t).expect("known kind")
        );
    }
    out
}
