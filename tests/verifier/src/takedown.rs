// SPDX-FileCopyrightText: 2026 Creative Artistic Technology Camp
// SPDX-License-Identifier: MIT
//! Signed takedown receipts, `binaric-canon-takedown/1`.

use crate::relay::{hex32, sha256, unhex, verify_sig, Hash};
use crate::Res;
use serde::Deserialize;

pub const TAKEDOWN_CTX: &[u8] = b"binaric-canon-takedown-v1";

pub struct TakedownFields<'a> {
    pub relay_fp: Hash,
    pub kind: &'a str,
    pub id: Hash,
    pub removed_at: u64,
    pub reason: &'a str,
}

pub fn canonical_takedown_bytes(t: &TakedownFields) -> Res<Vec<u8>> {
    let kind = match t.kind {
        "record" => 1,
        "msg" => 2,
        "bundle" => 3,
        other => return Err(format!("takedown: unknown kind '{other}'")),
    };
    let mut out = b"binaric-canon-takedown-v1\0".to_vec();
    out.extend(t.relay_fp);
    out.push(kind);
    out.extend(t.id);
    out.extend(t.removed_at.to_le_bytes());
    out.extend((t.reason.len() as u32).to_le_bytes());
    out.extend(t.reason.as_bytes());
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptJson {
    format: String,
    relay_pubkey_alg: String,
    relay_pubkey_hex: String,
    relay_fp: String,
    kind: String,
    id: String,
    removed_at: u64,
    reason: String,
    receipt_sha256: String,
    signature_hex: String,
}

/// The seven MUSTs of the specification, for the object that was asked for. Returns the receipt hash.
pub fn verify_takedown(raw: &[u8], pinned: &[u8], kind: &str, id: &str) -> Res<Hash> {
    let t: ReceiptJson = serde_json::from_slice(raw).map_err(|e| format!("takedown: {e}"))?;
    if t.format != "binaric-canon-takedown/1" || t.relay_pubkey_alg != "ml-dsa-87" {
        return Err("takedown: wrong format or relay_pubkey_alg".into());
    }
    let pubkey = unhex(&t.relay_pubkey_hex)?;
    let fields = TakedownFields {
        relay_fp: hex32(&t.relay_fp)?,
        kind: &t.kind,
        id: hex32(&t.id)?,
        removed_at: t.removed_at,
        reason: &t.reason,
    };
    let claimed = hex32(&t.receipt_sha256)?;
    let sig = unhex(&t.signature_hex)?;
    if t.kind != kind || t.id != id {
        return Err(format!("takedown: is for {} {}", t.kind, t.id));
    }
    if !(1..=512).contains(&t.reason.len()) || t.reason.bytes().any(|b| b.is_ascii_control()) {
        return Err("takedown: reason must be 1 to 512 bytes without control characters".into());
    }
    if sha256(&pubkey) != fields.relay_fp {
        return Err("takedown: relay_fp is not SHA-256 of the relay key".into());
    }
    if pubkey != pinned {
        return Err("takedown: relay key is not the pinned key".into());
    }
    let preimage = canonical_takedown_bytes(&fields)?;
    let digest = sha256(&preimage);
    if claimed != digest {
        return Err("takedown: receipt_sha256 mismatch".into());
    }
    verify_sig(&pubkey, &preimage, TAKEDOWN_CTX, &sig).map_err(|e| format!("takedown: {e}"))?;
    Ok(digest)
}
