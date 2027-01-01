// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! Signed head and hash-chained log.

use crate::{
    objects,
    source::{Object, Source},
    takedown::verify_takedown,
    Res,
};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const HEAD_CTX: &[u8] = b"binaric-crypto-v1";
const CHUNK_SIZE: u64 = 100;

pub type Hash = [u8; 32];

pub fn sha256(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase hex only.
pub fn unhex(s: &str) -> Res<Vec<u8>> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("not lowercase hex".to_string()),
    };
    if !s.len().is_multiple_of(2) {
        return Err("odd number of hex digits".into());
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| Ok(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

pub fn hex32(s: &str) -> Res<Hash> {
    unhex(s)?
        .try_into()
        .map_err(|_| format!("'{s}' is not 64 hex digits"))
}

/// Pure ML-DSA-87 (FIPS 204) verification with a context string.
pub fn verify_sig(pubkey: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Res<()> {
    let pk =
        EncodedVerifyingKey::<MlDsa87>::try_from(pubkey).map_err(|_| "wrong public key length")?;
    let sig = EncodedSignature::<MlDsa87>::try_from(sig).map_err(|_| "wrong signature length")?;
    let sig = Signature::<MlDsa87>::decode(&sig).ok_or("malformed signature")?;
    if VerifyingKey::<MlDsa87>::decode(&pk).verify_with_context(msg, ctx, &sig) {
        Ok(())
    } else {
        Err("signature verification failed".into())
    }
}

/// For test fixtures only: signs with the expanded secret key of a `.bkey.json`.
pub fn sign_ml(secret: &[u8], msg: &[u8], ctx: &[u8]) -> Res<Vec<u8>> {
    let key = ml_dsa::ExpandedSigningKeyBytes::<MlDsa87>::try_from(secret)
        .map_err(|_| "wrong secret key length")?;
    #[allow(deprecated)]
    let key = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_expanded(&key);
    let sig = key
        .sign_deterministic(msg, ctx)
        .map_err(|e| e.to_string())?;
    Ok(sig.encode().to_vec())
}

pub struct HeadFields {
    pub relay_fp: Hash,
    pub seq: u64,
    pub timestamp_unix: u64,
    pub total_entries: u64,
    pub head_chunk_index: u32,
    pub head_chunk: Option<Hash>,
    pub prev_head: Option<Hash>,
}

pub fn canonical_head_bytes(h: &HeadFields) -> Vec<u8> {
    let mut out = b"binaric-canon-head-v1\0".to_vec();
    out.extend(h.relay_fp);
    out.extend(h.seq.to_le_bytes());
    out.extend(h.timestamp_unix.to_le_bytes());
    out.extend((CHUNK_SIZE as u32).to_le_bytes());
    out.extend(h.total_entries.to_le_bytes());
    out.extend(h.head_chunk_index.to_le_bytes());
    for hash in [&h.head_chunk, &h.prev_head] {
        match hash {
            None => out.push(0),
            Some(raw) => {
                out.push(1);
                out.extend(raw);
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct PubKeyFile {
    format: String,
    alg: String,
    alg_id: u16,
    pubkey_hex: String,
    pubkey_sha256: String,
}

pub fn parse_trust(raw: &[u8]) -> Res<Vec<u8>> {
    let f: PubKeyFile = serde_json::from_slice(raw).map_err(|e| format!("trust key: {e}"))?;
    let key = unhex(&f.pubkey_hex)?;
    if f.format != "binaric-pubkey-v1" || f.alg != "ml-dsa-87" || f.alg_id != 2 || key.len() != 2592
    {
        return Err("trust key is not a binaric-pubkey-v1 ml-dsa-87 key".into());
    }
    if hex32(&f.pubkey_sha256)? != sha256(&key) {
        return Err("trust key fingerprint mismatch".into());
    }
    Ok(key)
}

/// `Option` fields must be present, as a hash or `null`.
fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadJson {
    format: String,
    relay_pubkey_alg: String,
    relay_pubkey_hex: String,
    relay_fp: String,
    seq: u64,
    timestamp_unix: u64,
    chunk_size: u32,
    total_entries: u64,
    head_chunk_index: u32,
    #[serde(deserialize_with = "nullable")]
    head_chunk_sha256: Option<String>,
    #[serde(deserialize_with = "nullable")]
    prev_head_sha256: Option<String>,
    head_sha256: String,
    signature_hex: String,
}

/// The four MUSTs of the specification, plus every format rule of the head.
pub fn verify_head(raw: &[u8], pinned: &[u8]) -> Res<(HeadFields, Hash)> {
    let h: HeadJson = serde_json::from_slice(raw).map_err(|e| format!("head: {e}"))?;
    if h.format != "binaric-canon-head/1" || h.relay_pubkey_alg != "ml-dsa-87" {
        return Err("head: wrong format or relay_pubkey_alg".into());
    }
    if u64::from(h.chunk_size) != CHUNK_SIZE || h.seq == 0 {
        return Err("head: chunk_size must be 100 and seq >= 1".into());
    }
    let pubkey = unhex(&h.relay_pubkey_hex)?;
    let fields = HeadFields {
        relay_fp: hex32(&h.relay_fp)?,
        seq: h.seq,
        timestamp_unix: h.timestamp_unix,
        total_entries: h.total_entries,
        head_chunk_index: h.head_chunk_index,
        head_chunk: h.head_chunk_sha256.as_deref().map(hex32).transpose()?,
        prev_head: h.prev_head_sha256.as_deref().map(hex32).transpose()?,
    };
    if fields.head_chunk.is_none() != (h.total_entries == 0) {
        return Err("head: head_chunk_sha256 must be null iff total_entries == 0".into());
    }
    if fields.prev_head.is_none() != (h.seq == 1) {
        return Err("head: prev_head_sha256 must be null iff seq == 1".into());
    }
    if u64::from(h.head_chunk_index) != h.total_entries.saturating_sub(1) / CHUNK_SIZE {
        return Err("head: head_chunk_index does not fit total_entries".into());
    }
    if sha256(&pubkey) != fields.relay_fp {
        return Err("head: relay_fp is not SHA-256 of the relay key".into());
    }
    if pubkey != pinned {
        return Err("head: relay key is not the pinned key".into());
    }
    let preimage = canonical_head_bytes(&fields);
    let digest = sha256(&preimage);
    if hex32(&h.head_sha256)? != digest {
        return Err("head: head_sha256 mismatch".into());
    }
    verify_sig(&pubkey, &preimage, HEAD_CTX, &unhex(&h.signature_hex)?)
        .map_err(|e| format!("head: {e}"))?;
    Ok((fields, digest))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkHeader {
    format: String,
    chunk_index: u32,
    #[serde(deserialize_with = "nullable")]
    prev_chunk_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryLine {
    format: String,
    log_seq: u64,
    kind: String,
    id: String,
    ingested_at: u64,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Entry {
    pub kind: String,
    pub id: String,
}

/// Checks one chunk of `count` entries; returns its entries and the hash of the chunk before it.
pub fn verify_chunk(
    raw: &[u8],
    index: u32,
    count: u64,
    expected: &Hash,
) -> Res<(Vec<Entry>, Option<Hash>)> {
    let at = |m: String| format!("chunk {index:06}: {m}");
    if sha256(raw) != *expected {
        return Err(at("SHA-256 does not match the chain".into()));
    }
    let text = std::str::from_utf8(raw).map_err(|e| at(e.to_string()))?;
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| at("last line is not terminated".into()))?;
    let mut lines = body.split('\n');
    let first = lines.next().unwrap_or_default();
    let h: ChunkHeader = serde_json::from_str(first).map_err(|e| at(format!("header: {e}")))?;
    let prev = h
        .prev_chunk_sha256
        .as_deref()
        .map(hex32)
        .transpose()
        .map_err(at)?;
    // The specification gives the lines literally, so their bytes are checked, not only their values.
    let prev_json = h
        .prev_chunk_sha256
        .as_ref()
        .map_or("null".to_string(), |p| format!("\"{p}\""));
    let exact = format!(
        "{{\"format\":\"binaric-canon-chunk-header/1\",\"chunk_index\":{index},\"prev_chunk_sha256\":{prev_json}}}"
    );
    if h.format != "binaric-canon-chunk-header/1" || h.chunk_index != index || first != exact {
        return Err(at("wrong header line".into()));
    }
    if prev.is_none() != (index == 0) {
        return Err(at(
            "prev_chunk_sha256 must be null iff chunk_index == 0".into()
        ));
    }
    let mut entries = Vec::new();
    for line in lines {
        let e: EntryLine = serde_json::from_str(line).map_err(|e| at(format!("entry: {e}")))?;
        let seq = u64::from(index) * CHUNK_SIZE + entries.len() as u64;
        let exact = format!(
            "{{\"format\":\"binaric-canon-log-entry/1\",\"log_seq\":{seq},\"kind\":\"{}\",\"id\":\"{}\",\"ingested_at\":{}}}",
            e.kind, e.id, e.ingested_at
        );
        if e.format != "binaric-canon-log-entry/1" || e.log_seq != seq || line != exact {
            return Err(at(format!("wrong entry line at log_seq {seq}")));
        }
        if !matches!(e.kind.as_str(), "record" | "msg" | "bundle") {
            return Err(at(format!("unknown kind '{}'", e.kind)));
        }
        hex32(&e.id).map_err(at)?;
        entries.push(Entry {
            kind: e.kind,
            id: e.id,
        });
    }
    if entries.len() as u64 != count {
        return Err(at(format!(
            "{} entries, the head implies {count}",
            entries.len()
        )));
    }
    Ok((entries, prev))
}

#[derive(Debug)]
pub struct Report {
    pub seq: u64,
    pub total: u64,
    pub chunks: u32,
    pub records: usize,
    pub msgs: usize,
    pub bundles: usize,
    /// Entries of any kind answered by a valid takedown receipt; not in the counts above.
    pub gone: usize,
    pub head_sha256: String,
}

pub fn verify_relay(src: &Source, pinned: &[u8]) -> Res<Report> {
    let (head, digest) = verify_head(&src.get("v1/log/head")?, pinned)?;
    let last = (head.total_entries > 0).then_some(head.head_chunk_index);
    if let Some(name) = src.stray_chunk(last)? {
        return Err(format!("{name} is not covered by the signed head"));
    }
    let mut chunks = 0;
    let mut seen = HashSet::new();
    let (mut records, mut msgs, mut bundles, mut gone) = (0, 0, 0, 0);
    let mut expected = head.head_chunk;
    let mut index = head.head_chunk_index;
    while let Some(hash) = expected {
        let count = (head.total_entries - u64::from(index) * CHUNK_SIZE).min(CHUNK_SIZE);
        let (entries, prev) = verify_chunk(
            &src.get(&format!("v1/log/{index:06}.jsonl"))?,
            index,
            count,
            &hash,
        )?;
        for entry in entries {
            let path = format!("v1/{}/{}", entry.kind, entry.id);
            match src.object(&entry.kind, &entry.id)? {
                Object::Gone(receipt) => {
                    verify_takedown(&receipt, pinned, &entry.kind, &entry.id)
                        .map_err(|e| format!("{path}: {e}"))?;
                    gone += 1;
                }
                Object::Body(body) => {
                    let id = objects::object_id(&entry.kind, &body)
                        .map_err(|e| format!("{path}: {e}"))?;
                    if id != entry.id {
                        return Err(format!("{path}: content has id {id}"));
                    }
                    match entry.kind.as_str() {
                        "record" => records += 1,
                        "msg" => msgs += 1,
                        _ => bundles += 1,
                    }
                }
            }
            if !seen.insert(entry) {
                return Err(format!("{path} is logged twice"));
            }
        }
        chunks += 1;
        expected = prev;
        index = index.saturating_sub(1);
    }
    Ok(Report {
        seq: head.seq,
        total: head.total_entries,
        chunks,
        records,
        msgs,
        bundles,
        gone,
        head_sha256: hex(&digest),
    })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
