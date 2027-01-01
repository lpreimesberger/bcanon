// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
use super::*;
use ml_dsa::signature::Keypair;
use ml_dsa::{Seed, SigningKey};
use serde_json::{json, Value};

fn key() -> (SigningKey<MlDsa87>, Vec<u8>) {
    let sk = SigningKey::<MlDsa87>::from_seed(&Seed::from([7u8; 32]));
    let pk = sk.verifying_key().encode().to_vec();
    (sk, pk)
}

fn sign(sk: &SigningKey<MlDsa87>, msg: &[u8], ctx: &[u8]) -> String {
    hex(&sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .unwrap()
        .encode())
}

fn head(total: u64, chunk: Option<Hash>, prev: Option<Hash>) -> (Value, Vec<u8>) {
    let (sk, pk) = key();
    let fields = HeadFields {
        relay_fp: sha256(&pk),
        seq: if prev.is_some() { 2 } else { 1 },
        timestamp_unix: 1_700_000_000,
        total_entries: total,
        head_chunk_index: (total.saturating_sub(1) / 100) as u32,
        head_chunk: chunk,
        prev_head: prev,
    };
    let pre = canonical_head_bytes(&fields);
    let doc = json!({
        "format": "binaric-canon-head/1", "relay_pubkey_alg": "ml-dsa-87", "relay_pubkey_hex": hex(&pk),
        "relay_fp": hex(&fields.relay_fp), "seq": fields.seq, "timestamp_unix": fields.timestamp_unix,
        "chunk_size": 100, "total_entries": total, "head_chunk_index": fields.head_chunk_index,
        "head_chunk_sha256": chunk.map(|h| hex(&h)), "prev_head_sha256": prev.map(|h| hex(&h)),
        "head_sha256": hex(&sha256(&pre)), "signature_hex": sign(&sk, &pre, HEAD_CTX),
    });
    (doc, pk)
}

fn chunk(index: u32, prev: Option<Hash>, seqs: impl Iterator<Item = u64>) -> Vec<u8> {
    let prev = prev.map_or("null".into(), |h| format!("\"{}\"", hex(&h)));
    let mut out = format!("{{\"format\":\"binaric-canon-chunk-header/1\",\"chunk_index\":{index},\"prev_chunk_sha256\":{prev}}}\n");
    for s in seqs {
        out += &format!("{{\"format\":\"binaric-canon-log-entry/1\",\"log_seq\":{s},\"kind\":\"msg\",\"id\":\"{s:064x}\",\"ingested_at\":5}}\n");
    }
    out.into_bytes()
}

fn check(doc: &Value, pk: &[u8]) -> Res<()> {
    verify_head(doc.to_string().as_bytes(), pk).map(|_| ())
}

#[test]
fn valid_heads_pass() {
    for (total, c, p) in [(0, None, None), (101, Some([1; 32]), Some([2; 32]))] {
        let (doc, pk) = head(total, c, p);
        check(&doc, &pk).unwrap();
    }
}

#[test]
fn preimage_layout() {
    let (doc, pk) = head(101, Some([1; 32]), Some([2; 32]));
    let (fields, digest) = verify_head(doc.to_string().as_bytes(), &pk).unwrap();
    let pre = canonical_head_bytes(&fields);
    assert_eq!(pre.len(), 22 + 32 + 8 + 8 + 4 + 8 + 4 + 33 + 33);
    assert_eq!(&pre[..22], b"binaric-canon-head-v1\0");
    assert_eq!(pre[54..62], 2u64.to_le_bytes());
    assert_eq!(pre[70..74], 100u32.to_le_bytes());
    assert_eq!(digest, sha256(&pre));
}

#[test]
fn every_changed_head_field_is_refused() {
    let (doc, pk) = head(101, Some([1; 32]), Some([2; 32]));
    let other = hex(&[9; 32]);
    let edits = [
        ("format", json!("binaric-canon-head/2")),
        ("relay_pubkey_alg", json!("ed25519")),
        ("relay_fp", json!(other)),
        ("seq", json!(3)),
        ("timestamp_unix", json!(1)),
        ("chunk_size", json!(99)),
        ("total_entries", json!(102)),
        ("head_chunk_index", json!(0)),
        ("head_chunk_sha256", json!(other)),
        ("prev_head_sha256", json!(other)),
        ("head_chunk_sha256", Value::Null),
        ("prev_head_sha256", Value::Null),
        ("head_sha256", json!(other)),
        (
            "head_sha256",
            json!(doc["head_sha256"].as_str().unwrap().to_uppercase()),
        ),
        ("surplus", json!(1)),
    ];
    for (field, value) in edits {
        let mut bad = doc.clone();
        bad[field] = value;
        assert!(check(&bad, &pk).is_err(), "{field}");
    }
    for field in doc.as_object().unwrap().keys() {
        let mut bad = doc.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(check(&bad, &pk).is_err(), "missing {field}");
    }
}

#[test]
fn signature_bit_context_and_pinned_key() {
    let (doc, pk) = head(0, None, None);
    let mut sig = unhex(doc["signature_hex"].as_str().unwrap()).unwrap();
    sig[100] ^= 1;
    let mut bad = doc.clone();
    bad["signature_hex"] = json!(hex(&sig));
    assert!(check(&bad, &pk).unwrap_err().contains("signature"));

    let (sk, _) = key();
    let (fields, _) = verify_head(doc.to_string().as_bytes(), &pk).unwrap();
    bad["signature_hex"] = json!(sign(&sk, &canonical_head_bytes(&fields), b"binaric-msg-v1"));
    assert!(check(&bad, &pk).unwrap_err().contains("signature"));

    let mut pinned = pk.clone();
    pinned[0] ^= 1;
    assert!(check(&doc, &pinned).unwrap_err().contains("pinned"));
}

#[test]
fn chunk_tampering_is_detected() {
    let good = chunk(0, None, 0..3);
    assert_eq!(
        verify_chunk(&good, 0, 3, &sha256(&good)).unwrap().0.len(),
        3
    );
    let mut flipped = good.clone();
    flipped[150] ^= 1;
    assert!(verify_chunk(&flipped, 0, 3, &sha256(&good)).is_err());

    // The rest carry the right hash, as a dishonest relay could sign them.
    let refuse =
        |raw: &[u8], index, count| assert!(verify_chunk(raw, index, count, &sha256(raw)).is_err());
    refuse(&good, 0, 2);
    refuse(&good, 0, 4);
    refuse(&good, 1, 3);
    refuse(&good[..good.len() - 1], 0, 3);
    refuse(&chunk(0, None, [0, 2, 3].into_iter()), 0, 3);
    refuse(&chunk(0, Some([1; 32]), 0..3), 0, 3);
    refuse(&chunk(1, None, 100..103), 1, 3);
    refuse(
        String::from_utf8(good)
            .unwrap()
            .replace("\"msg\"", "\"mail\"")
            .as_bytes(),
        0,
        3,
    );
}

#[test]
fn chain_walk_finds_a_broken_link() {
    let dir = std::env::temp_dir().join(format!("bcanon-verifier-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("v1/log")).unwrap();
    let c0 = chunk(0, None, 0..100);
    // Chunk 1 names a wrong predecessor and logs nothing that exists, so check links with a headless walk.
    let c1 = chunk(1, Some([3; 32]), 100..101);
    let (_, prev) = verify_chunk(&c1, 1, 1, &sha256(&c1)).unwrap();
    assert!(verify_chunk(&c0, 0, 100, &prev.unwrap())
        .unwrap_err()
        .contains("chain"));

    let (doc, pk) = head(0, None, None);
    std::fs::write(dir.join("v1/log/head.json"), doc.to_string()).unwrap();
    let tree = Source::Tree(dir.clone());
    assert_eq!(verify_relay(&tree, &pk).unwrap().total, 0);
    std::fs::write(dir.join("v1/log/000000.jsonl"), c0).unwrap();
    assert!(verify_relay(&tree, &pk)
        .unwrap_err()
        .contains("not covered"));
    std::fs::remove_dir_all(dir).unwrap();
}
