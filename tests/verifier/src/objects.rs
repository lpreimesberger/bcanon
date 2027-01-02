// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! Package records, signed messages and bundles: each has an id computed from its content.

use crate::forms;
use crate::relay::{hex, hex32, sha256, sign_ml, unhex, verify_sig};
use crate::Res;
use serde::Deserialize;
use std::collections::BTreeMap;

const RECORD_CTX: &str = "binaric-pkg-record-v1";
const MSG_CTX: &str = "binaric-msg-v1";
/// Accepted before MESSAGE_FORMS.md. Those already in a log stay there and are still served.
const FORMER_KINDS: [&str; 4] = ["note", "review", "vouch", "mute_list"];
pub const EFFECTS: [&str; 16] = [
    "io",
    "kv",
    "secret",
    "clock",
    "http",
    "fs",
    "net",
    "crypto",
    "hw",
    "raw",
    "sched",
    "proc",
    "env",
    "ui",
    "clipboard",
    "trust",
];

/// Fully checks an object that a relay serves, signature included, and returns its id. A message may be older than
/// the forms, so its payload is not held to them and the former kinds still count: see `submission_id`.
pub fn object_id(kind: &str, raw: &[u8]) -> Res<String> {
    match kind {
        "record" => record_id(raw),
        "msg" => message_id(raw),
        "bundle" => bundle_id(raw),
        _ => Err(format!("unknown kind '{kind}'")),
    }
}

#[derive(Deserialize)]
struct Author {
    alg: String,
    alg_id: u16,
    pubkey_hex: String,
    pubkey_sha256: String,
}

#[derive(Deserialize)]
struct RecordSig {
    alg: String,
    alg_id: u16,
    domain: String,
    sig_hex: String,
}

#[derive(Deserialize)]
struct RootSig {
    args: Vec<String>,
    results: Vec<String>,
    #[serde(default)]
    declared_effects: Vec<String>,
    #[serde(default)]
    derived_effects: Vec<String>,
    #[serde(default)]
    entry_caps: Vec<String>,
}

#[derive(Deserialize)]
struct Record {
    format: String,
    author: Author,
    name: String,
    seq: u64,
    bundle_id: String,
    hash_version: u32,
    root_hashes: BTreeMap<String, String>,
    #[serde(default)]
    effects: Vec<String>,
    #[serde(default)]
    entry_caps: Vec<String>,
    root_signatures: BTreeMap<String, RootSig>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    license: String,
    #[serde(default)]
    copyright: Vec<String>,
    bundle_file_blake3: Option<String>,
    signature: RecordSig,
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_le_bytes());
    out.extend(b);
}

fn put_strs(out: &mut Vec<u8>, list: &[String]) {
    out.extend((list.len() as u32).to_le_bytes());
    for s in list {
        put_bytes(out, s.as_bytes());
    }
}

fn put_effects(out: &mut Vec<u8>, names: &[String]) -> Res<()> {
    let mut mask = 0u64;
    for name in names {
        let bit = EFFECTS
            .iter()
            .position(|e| e == name)
            .ok_or(format!("unknown effect '{name}'"))?;
        if mask & 1 << bit != 0 {
            return Err(format!("duplicate effect '{name}'"));
        }
        mask |= 1 << bit;
    }
    out.extend(mask.to_le_bytes());
    Ok(())
}

/// Checks a record but for its signature: (record, public key, digest).
fn record_digest(raw: &[u8]) -> Res<(Record, Vec<u8>, [u8; 32])> {
    let r: Record = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    if r.format != "binaric-pkg-record/1" || r.signature.domain != RECORD_CTX || r.seq == 0 {
        return Err("wrong record format, signature domain or seq".into());
    }
    let alg = (r.author.alg.as_str(), r.author.alg_id);
    if !matches!(alg, ("ml-dsa-87", 2) | ("ed25519", 1))
        || alg != (r.signature.alg.as_str(), r.signature.alg_id)
    {
        return Err("unknown or contradictory algorithm".into());
    }
    let pubkey = unhex(&r.author.pubkey_hex)?;
    if hex32(&r.author.pubkey_sha256)? != sha256(&pubkey) {
        return Err("author fingerprint mismatch".into());
    }
    if r.root_hashes.is_empty() || !r.root_hashes.keys().eq(r.root_signatures.keys()) {
        return Err("root_hashes and root_signatures must name the same roots".into());
    }

    let mut out = format!("{RECORD_CTX}\0").into_bytes();
    out.extend(r.author.alg_id.to_le_bytes());
    put_bytes(&mut out, &pubkey);
    put_bytes(&mut out, r.name.as_bytes());
    out.extend(r.seq.to_le_bytes());
    out.extend(hex32(&r.bundle_id)?);
    out.extend(r.hash_version.to_le_bytes());
    out.extend((r.root_hashes.len() as u32).to_le_bytes());
    for (name, hash) in &r.root_hashes {
        put_bytes(&mut out, name.as_bytes());
        out.extend(hex32(hash)?);
    }
    put_effects(&mut out, &r.effects)?;
    put_strs(&mut out, &r.entry_caps);
    out.extend((r.root_signatures.len() as u32).to_le_bytes());
    for (name, sig) in &r.root_signatures {
        put_bytes(&mut out, name.as_bytes());
        put_strs(&mut out, &sig.args);
        put_strs(&mut out, &sig.results);
        put_effects(&mut out, &sig.declared_effects)?;
        put_effects(&mut out, &sig.derived_effects)?;
        put_strs(&mut out, &sig.entry_caps);
    }
    put_bytes(&mut out, r.summary.as_bytes());
    put_bytes(&mut out, r.license.as_bytes());
    put_strs(&mut out, &r.copyright);

    if let Some(hash) = &r.bundle_file_blake3 {
        out.extend(b"bundle_file_blake3\0");
        out.extend(hex32(hash)?);
    }
    let digest = *blake3::hash(&out).as_bytes();
    Ok((r, pubkey, digest))
}

fn record_id(raw: &[u8]) -> Res<String> {
    let (r, pubkey, digest) = record_digest(raw)?;
    if r.author.alg_id != 2 {
        return Err("record is not signed with ml-dsa-87".into());
    }
    verify_sig(
        &pubkey,
        &digest,
        RECORD_CTX.as_bytes(),
        &unhex(&r.signature.sig_hex)?,
    )?;
    Ok(hex(&digest))
}

/// Signs a record again with the hash of the given bundle file in it, or with none, as the CLI did before v0.33.
pub fn pin_record(record: &[u8], bundle: Option<&[u8]>, key: &[u8]) -> Res<String> {
    let json = |raw| serde_json::from_slice::<serde_json::Value>(raw).map_err(|e| e.to_string());
    let (mut r, key) = (json(record)?, json(key)?);
    match bundle {
        Some(b) => r["bundle_file_blake3"] = blake3::hash(b).to_hex().as_str().into(),
        None => {
            let fields = r.as_object_mut().ok_or("the record is no object")?;
            fields.remove("bundle_file_blake3");
        }
    }
    let (parsed, _, digest) = record_digest(r.to_string().as_bytes())?;
    let secret = unhex(key["seckey_hex"].as_str().ok_or("no seckey_hex")?)?;
    let sig = if parsed.author.alg_id == 2 {
        sign_ml(&secret, &digest, RECORD_CTX.as_bytes())?
    } else {
        use ed25519_dalek::{Signer, SigningKey};
        let secret: [u8; 32] = secret.try_into().map_err(|_| "wrong key length")?;
        let msg = [RECORD_CTX.as_bytes(), b"\0", &digest].concat();
        SigningKey::from_bytes(&secret)
            .sign(&msg)
            .to_bytes()
            .to_vec()
    };
    r["signature"]["sig_hex"] = hex(&sig).into();
    Ok(r.to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    kind: String,
    payload_hex: String,
    payload_blake3: String,
    signer_alg: String,
    signer_pubkey_hex: String,
    signer_fingerprint_sha256: String,
    seq: u64,
    sig_hex: String,
}

fn envelope(raw: &[u8]) -> Res<Envelope> {
    serde_json::from_slice(raw).map_err(|e| e.to_string())
}

/// Checks a message as a relay must before it accepts one: a kind on the closed list, in its form, and signed.
pub fn submission_id(raw: &[u8]) -> Res<String> {
    let m = envelope(raw)?;
    forms::check(&m.kind, &unhex(&m.payload_hex)?, m.seq)?;
    message_id(raw)
}

fn message_id(raw: &[u8]) -> Res<String> {
    let m = envelope(raw)?;
    if m.format != MSG_CTX {
        return Err(format!("format '{}' is not {MSG_CTX}", m.format));
    }
    if !forms::KINDS.contains(&&*m.kind) && !FORMER_KINDS.contains(&&*m.kind) {
        return Err(format!("kind '{}' is not carried by a v1 relay", m.kind));
    }
    if m.signer_alg != "ml-dsa-87" {
        return Err("message is not signed with ml-dsa-87".into());
    }
    let digest = blake3::hash(&unhex(&m.payload_hex)?);
    if hex32(&m.payload_blake3)? != *digest.as_bytes() {
        return Err("payload_blake3 mismatch".into());
    }
    let pubkey = unhex(&m.signer_pubkey_hex)?;
    if hex32(&m.signer_fingerprint_sha256)? != sha256(&pubkey) {
        return Err("signer fingerprint mismatch".into());
    }
    let mut signed = format!("{MSG_CTX}\0").into_bytes();
    let fields: [&[u8]; 6] = [
        m.format.as_bytes(),
        m.kind.as_bytes(),
        digest.as_bytes(),
        m.signer_alg.as_bytes(),
        &pubkey,
        &m.seq.to_be_bytes(),
    ];
    for field in fields {
        signed.extend((field.len() as u32).to_be_bytes());
        signed.extend(field);
    }
    verify_sig(&pubkey, &signed, MSG_CTX.as_bytes(), &unhex(&m.sig_hex)?)?;
    Ok(blake3::hash(&signed).to_hex().to_string())
}

/// `BLAKE3("binaric-bundle-v1" || ROOTS)`. The id covers the cells only through their hashes, which
/// are not recomputed here.
fn bundle_id(raw: &[u8]) -> Res<String> {
    let take = |at: usize, n: usize| {
        at.checked_add(n)
            .and_then(|end| raw.get(at..end))
            .ok_or("truncated bundle")
    };
    if take(0, 8)? != b"BINARIC\0" {
        return Err("not a bundle".into());
    }
    let count = u16::from_le_bytes(take(14, 2)?.try_into().unwrap());
    for i in 0..usize::from(count) {
        let row = take(16 + i * 18, 18)?;
        if row[..2] == [1, 0] {
            let at = u64::from_le_bytes(row[2..10].try_into().unwrap()) as usize;
            let len = u64::from_le_bytes(row[10..].try_into().unwrap()) as usize;
            let mut h = blake3::Hasher::new();
            h.update(b"binaric-bundle-v1").update(take(at, len)?);
            return Ok(h.finalize().to_hex().to_string());
        }
    }
    Err("bundle has no ROOTS section".into())
}
