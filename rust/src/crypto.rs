//! Signing and hashing primitives.
//!
//! Every verdict from the endpoint is HMAC-SHA256 signed over the canonical
//! (sorted-key, no-whitespace) JSON body with the `signature` field removed.
//! The agent refuses to act on anything it cannot verify.
//!
//! SRS refs: NFR-S-04, FR-AN-09, §5.4.4.

use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Byte-stable JSON used for both signing and verification.
///
/// `serde_json` with the default `Map` (a `BTreeMap` unless the
/// `preserve_order` feature is enabled) already emits keys in sorted order, so
/// this matches the Python side's `sort_keys=True, separators=(",",":")`.
pub fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sign_bytes(body: &[u8], secret: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(body);
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

/// Sign a verdict payload, excluding any existing `signature` field.
///
/// The agent only ever *verifies*; signing lives here as the counterpart used
/// by the test suite and by any Rust-side endpoint implementation.
#[cfg_attr(not(test), allow(dead_code))]
pub fn sign_payload(payload: &serde_json::Value, secret: &str) -> String {
    let mut body = payload.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("signature");
    }
    sign_bytes(&canonical_json(&body), secret)
}

/// Constant-time verification of a signed verdict (NFR-S-04).
pub fn verify_payload(payload: &serde_json::Value, secret: &str) -> bool {
    let Some(sig) = payload.get("signature").and_then(|v| v.as_str()) else {
        return false;
    };
    if secret.is_empty() || sig.is_empty() {
        return false;
    }
    let mut body = payload.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("signature");
    }
    let expected = sign_bytes(&canonical_json(&body), secret);
    // Both are base64 of a fixed-length digest; compare in constant time.
    constant_time_eq(expected.as_bytes(), sig.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn roundtrip_verifies() {
        let mut v = json!({"verdict": "benign", "risk_score": 0});
        let sig = sign_payload(&v, "s3cret");
        v["signature"] = json!(sig);
        assert!(verify_payload(&v, "s3cret"));
    }

    #[test]
    fn tampering_is_detected() {
        let mut v = json!({"verdict": "benign", "risk_score": 0});
        let sig = sign_payload(&v, "s3cret");
        v["signature"] = json!(sig);
        v["verdict"] = json!("benign_but_actually_evil");
        assert!(!verify_payload(&v, "s3cret"));
    }

    #[test]
    fn wrong_secret_rejected() {
        let mut v = json!({"verdict": "benign"});
        let sig = sign_payload(&v, "s3cret");
        v["signature"] = json!(sig);
        assert!(!verify_payload(&v, "other"));
    }

    #[test]
    fn missing_signature_rejected() {
        assert!(!verify_payload(&json!({"verdict": "benign"}), "s3cret"));
    }

    #[test]
    fn empty_secret_never_verifies() {
        let v = json!({"verdict": "benign", "signature": ""});
        assert!(!verify_payload(&v, ""));
    }

    #[test]
    fn key_order_does_not_change_the_signature() {
        let a = json!({"b": 1, "a": 2});
        let b = json!({"a": 2, "b": 1});
        assert_eq!(sign_payload(&a, "k"), sign_payload(&b, "k"));
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
