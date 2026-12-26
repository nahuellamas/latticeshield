//! One-time VK download token store and HTTP handler.
//!
//! `VkShareStore` is initialised once at bridge startup and shared via Arc
//! between the admin endpoint handler (:8444) and the TLS listener (:8440).
//! Tokens are UUID v4, single-use, and expire after a configurable TTL.
//! Token state is in-memory only — lost on bridge restart (by design).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::VerifyingKey;

/// Default token TTL: 10 minutes (600 seconds) as per spec REQ-2.3.
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 600;

/// Default maximum number of tokens in the store (SEC-H10-1c).
pub const DEFAULT_TOKEN_MAX: usize = 1000;

/// Error returned when `create_token()` cannot insert due to capacity constraints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VkShareError {
    /// The token store is at capacity (expired tokens were already evicted).
    TooManyTokens,
}

// ── Types ─────────────────────────────────────────────────────────────────────

/// A single token entry in the store.
pub struct VkShareEntry {
    /// Lowercase hex of the encoded `LSK2` verifying-key file.
    pub vk_hex: String,
    /// "ML-DSA-65" or "ML-DSA-87".
    pub algorithm: &'static str,
    /// `keyfile::fingerprint` of the key (SHA-384, 96 lowercase hex chars).
    pub fingerprint: String,
    pub expires_at: Instant,
    pub used: bool,
}

/// Shared in-memory token store.
/// `Arc<Mutex<...>>` — GET /vk/:token WRITES (marks used=true), so a Mutex
/// is correct and simpler than RwLock.
pub type VkShareStore = Arc<Mutex<HashMap<String, VkShareEntry>>>;

/// Creates a new, empty `VkShareStore`.
pub fn new_store() -> VkShareStore {
    Arc::new(Mutex::new(HashMap::new()))
}

// ── Private helpers ───────────────────────────────────────────────────────────

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Creates a one-time download token for the given verifying key.
///
/// Before inserting:
/// 1. Evicts all expired entries from the store (SEC-H10-1a).
/// 2. Checks if `store.len() >= max_tokens`; returns `Err(TooManyTokens)` if so (SEC-H10-1b).
///
/// Returns `Ok((token, fingerprint))` on success — token is UUID v4, fingerprint is
/// `keyfile::fingerprint` (SHA-384 hex).
/// Returns `Err(VkShareError::TooManyTokens)` when the cap is reached after eviction.
pub fn create_token(
    store: &VkShareStore,
    vk: &VerifyingKey,
    ttl: Duration,
    max_tokens: usize,
) -> Result<(String, String), VkShareError> {
    let token = uuid::Uuid::new_v4().to_string();
    let vk_hex = hex_encode(&keyfile::encode_verifying_key(vk));
    let algorithm = vk.algorithm().name();
    let fingerprint = keyfile::fingerprint(vk);

    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());

    // Step 1: evict all expired entries (SEC-H10-1a)
    let now = Instant::now();
    guard.retain(|_, v| v.expires_at > now);

    // Step 2: enforce cap after eviction (SEC-H10-1b)
    if guard.len() >= max_tokens {
        return Err(VkShareError::TooManyTokens);
    }

    // Step 3: insert the new token
    let entry = VkShareEntry {
        vk_hex,
        algorithm,
        fingerprint: fingerprint.clone(),
        expires_at: now + ttl,
        used: false,
    };
    guard.insert(token.clone(), entry);

    Ok((token, fingerprint))
}

/// Produces a raw HTTP/1.1 response for `GET /vk/:token`.
///
/// Checks token validity (exists, not expired, not used), marks the token as
/// used on success, and returns the response bytes to write to the TLS stream.
/// This function is synchronous — it only touches in-memory state.
pub fn vk_response(token: &str, store: &VkShareStore, peer: std::net::SocketAddr) -> Vec<u8> {
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
    match guard.get_mut(token) {
        None => {
            tracing::debug!(%peer, token, "vk-share: token not found");
            http_json_response(404, r#"{"error":"token not found"}"#)
        }
        Some(entry) if entry.expires_at < Instant::now() => {
            tracing::debug!(%peer, token, "vk-share: token expired");
            // Lazy expiry: remove the entry now that we know it's expired
            guard.remove(token);
            http_json_response(410, r#"{"error":"token expired"}"#)
        }
        Some(entry) if entry.used => {
            tracing::debug!(%peer, token, "vk-share: token already used");
            http_json_response(410, r#"{"error":"token already used"}"#)
        }
        Some(entry) => {
            entry.used = true;
            let body = format!(
                r#"{{"server_vk":"{}","algorithm":"{}","fingerprint":"{}"}}"#,
                entry.vk_hex, entry.algorithm, entry.fingerprint
            );
            tracing::info!(%peer, token, "vk-share: token consumed successfully");
            http_json_response(200, &body)
        }
    }
}

fn http_json_response(status: u16, body: &str) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        410 => "Gone",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use latticeshield_crypto::suite::SignatureAlgorithm;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    fn dummy_peer() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345)
    }

    fn dummy_vk_bytes() -> VerifyingKey {
        latticeshield_crypto::sig::generate(SignatureAlgorithm::MlDsa65, &mut rand_core::OsRng).1
    }

    fn body_of(response: Vec<u8>) -> serde_json::Value {
        let response_str = String::from_utf8(response).unwrap();
        let body_start = response_str
            .find("\r\n\r\n")
            .expect("response must have header separator")
            + 4;
        serde_json::from_str(&response_str[body_start..]).expect("body must be valid JSON")
    }

    #[test]
    fn create_token_returns_uuid_v4() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (token, _) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        let parsed = uuid::Uuid::parse_str(&token).expect("token must be a valid UUID");
        assert_eq!(parsed.get_version_num(), 4, "token must be UUID v4");
    }

    #[test]
    fn create_token_fingerprint_is_sha384_hex() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (_, fingerprint) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        assert_eq!(fingerprint.len(), 96, "fingerprint must be 96 hex chars");
        assert_eq!(fingerprint, keyfile::fingerprint(&vk));
        assert!(
            fingerprint
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
            "fingerprint must be lowercase hex"
        );
    }

    #[test]
    fn create_token_inserted_in_store() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (token, _) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        assert!(
            store.lock().unwrap().contains_key(&token),
            "token must be present in store after create"
        );
    }

    #[test]
    fn vk_response_valid_token_returns_200() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (token, _) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        let response = vk_response(&token, &store, dummy_peer());
        let response_str = String::from_utf8(response).unwrap();
        assert!(
            response_str.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK, got: {response_str}"
        );
    }

    #[test]
    fn vk_response_marks_token_used() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (token, _) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        let _ = vk_response(&token, &store, dummy_peer());
        let guard = store.lock().unwrap();
        let entry = guard
            .get(&token)
            .expect("entry should still exist after use");
        assert!(entry.used, "entry.used must be true after first call");
    }

    #[test]
    fn vk_response_second_use_returns_410() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (token, _) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        let _ = vk_response(&token, &store, dummy_peer());
        let response2 = vk_response(&token, &store, dummy_peer());
        let response_str = String::from_utf8(response2).unwrap();
        assert!(
            response_str.starts_with("HTTP/1.1 410"),
            "second use must return 410 Gone, got: {response_str}"
        );
    }

    #[test]
    fn vk_response_expired_token_returns_410() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        // TTL of 1 nanosecond — will be expired by the time we check
        let (token, _) =
            create_token(&store, &vk, Duration::from_nanos(1), DEFAULT_TOKEN_MAX).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let response = vk_response(&token, &store, dummy_peer());
        let response_str = String::from_utf8(response).unwrap();
        assert!(
            response_str.starts_with("HTTP/1.1 410"),
            "expired token must return 410 Gone, got: {response_str}"
        );
    }

    #[test]
    fn vk_response_unknown_token_returns_404() {
        let store = new_store();
        let response = vk_response("nonexistent-token", &store, dummy_peer());
        let response_str = String::from_utf8(response).unwrap();
        assert!(
            response_str.starts_with("HTTP/1.1 404"),
            "unknown token must return 404 Not Found, got: {response_str}"
        );
    }

    #[test]
    fn vk_response_body_contains_correct_fields() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (token, expected_fp) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        let body = body_of(vk_response(&token, &store, dummy_peer()));
        let server_vk = body["server_vk"]
            .as_str()
            .expect("server_vk must be present");
        assert_eq!(server_vk, hex_encode(&keyfile::encode_verifying_key(&vk)));
        let raw: Vec<u8> = (0..server_vk.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&server_vk[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(&raw[..4], b"LSK2");
        assert_eq!(keyfile::decode_verifying_key(&raw).unwrap(), vk);
        assert_eq!(body["algorithm"], "ML-DSA-65");
        assert_eq!(body["fingerprint"], expected_fp.as_str());
        assert_eq!(expected_fp, keyfile::fingerprint(&vk));
        assert_eq!(expected_fp.len(), 96);
    }

    #[test]
    fn vk_response_names_ml_dsa_87() {
        let store = new_store();
        let vk =
            latticeshield_crypto::sig::generate(SignatureAlgorithm::MlDsa87, &mut rand_core::OsRng)
                .1;
        let (token, fp) = create_token(&store, &vk, Duration::from_secs(300), 5).unwrap();
        let body = body_of(vk_response(&token, &store, dummy_peer()));
        assert_eq!(body["algorithm"], "ML-DSA-87");
        assert_eq!(body["fingerprint"], keyfile::fingerprint(&vk).as_str());
        assert_eq!(fp, keyfile::fingerprint(&vk));
        assert_eq!(
            body["server_vk"],
            hex_encode(&keyfile::encode_verifying_key(&vk)).as_str()
        );
    }

    #[test]
    fn hex_encode_known_value() {
        assert_eq!(hex_encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn create_token_recovers_from_poisoned_mutex() {
        let store = new_store();
        let store_clone = Arc::clone(&store);

        // Poison the mutex by panicking while holding the lock
        let _ = std::panic::catch_unwind(|| {
            let _guard = store_clone.lock().unwrap();
            panic!("intentional poison");
        });

        // Verify the mutex is poisoned
        assert!(store.lock().is_err(), "mutex should be poisoned");

        // create_token must not panic — should recover via unwrap_or_else and insert the token
        let vk = dummy_vk_bytes();
        let (token, _fingerprint) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();

        // Token was actually inserted — recover from poison to inspect
        let guard = store.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            guard.contains_key(&token),
            "token must be present after create_token on poisoned mutex"
        );
    }

    #[test]
    fn vk_response_recovers_from_poisoned_mutex() {
        let store = new_store();
        let vk = dummy_vk_bytes();

        // Insert a token normally before poisoning
        let (token, _) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();

        // Poison the mutex
        let store_clone = Arc::clone(&store);
        let _ = std::panic::catch_unwind(|| {
            let _guard = store_clone.lock().unwrap();
            panic!("intentional poison");
        });

        // vk_response must not panic — should recover via unwrap_or_else and return a valid response
        let response = vk_response(&token, &store, dummy_peer());
        let response_str = String::from_utf8(response).unwrap();

        // Token was inserted before poison, so it must still be found — expect 200
        assert!(
            response_str.starts_with("HTTP/1.1 200 OK"),
            "vk_response on poisoned mutex must not panic and must return 200, got: {response_str}"
        );
    }

    /// REQ-7.4-A: `GET /vk/:token` response body MUST contain only `server_vk`,
    /// `algorithm` and `fingerprint` — no other keys (in particular, no signing key material).
    #[test]
    fn vk_response_body_contains_only_vk_and_fingerprint_fields() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let (token, _) =
            create_token(&store, &vk, Duration::from_secs(300), DEFAULT_TOKEN_MAX).unwrap();
        let response = vk_response(&token, &store, dummy_peer());
        let response_str = String::from_utf8(response).unwrap();
        let body_start = response_str
            .find("\r\n\r\n")
            .expect("response must have header separator")
            + 4;
        let body: serde_json::Value =
            serde_json::from_str(&response_str[body_start..]).expect("body must be valid JSON");
        let obj = body.as_object().expect("body must be a JSON object");
        // Only the two allowed fields must be present
        assert!(obj.contains_key("server_vk"), "server_vk must be present");
        assert!(
            obj.contains_key("fingerprint"),
            "fingerprint must be present"
        );
        assert!(obj.contains_key("algorithm"), "algorithm must be present");
        assert_eq!(
            obj.len(),
            3,
            "response must contain ONLY server_vk, algorithm and fingerprint, got keys: {:?}",
            obj.keys().collect::<Vec<_>>()
        );
    }

    // ── H10: VK-share token cap + eviction tests ──────────────────────────────

    #[test]
    fn create_token_under_cap_succeeds() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let result = create_token(&store, &vk, Duration::from_secs(300), 5);
        assert!(result.is_ok(), "create_token under cap must succeed");
    }

    #[test]
    fn create_token_at_cap_returns_too_many_tokens() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let cap = 3;

        // Fill up to cap
        for _ in 0..cap {
            create_token(&store, &vk, Duration::from_secs(300), cap).unwrap();
        }

        // Next insert must fail
        let err = create_token(&store, &vk, Duration::from_secs(300), cap).unwrap_err();
        assert_eq!(
            err,
            VkShareError::TooManyTokens,
            "insert at cap must return TooManyTokens"
        );
    }

    #[test]
    fn create_token_evicts_expired_entries_before_cap_check() {
        // Insert cap entries that have already expired, then insert one more.
        // Eviction should purge the expired entries so the new insert succeeds.
        let store = new_store();
        let vk = dummy_vk_bytes();
        let cap = 5;

        // Insert `cap` tokens with 1 ns TTL (effectively instant expiry)
        for _ in 0..cap {
            create_token(&store, &vk, Duration::from_nanos(1), cap).unwrap();
        }

        // Wait long enough for the tokens to expire
        std::thread::sleep(Duration::from_millis(5));

        // Now the store is "full" but all tokens are expired.
        // A new insert must succeed after eviction.
        let result = create_token(&store, &vk, Duration::from_secs(300), cap);
        assert!(
            result.is_ok(),
            "create_token must succeed when all existing tokens are expired (evict-then-insert)"
        );
    }

    #[test]
    fn create_token_cap_enforced_after_eviction_with_live_tokens() {
        // Insert cap tokens that will NOT expire, then try one more.
        // After eviction (nothing to evict) the cap check must fire.
        let store = new_store();
        let vk = dummy_vk_bytes();
        let cap = 4;

        for _ in 0..cap {
            create_token(&store, &vk, Duration::from_secs(300), cap).unwrap();
        }

        // Try to insert another — none expired, so cap still enforced.
        let err = create_token(&store, &vk, Duration::from_secs(300), cap).unwrap_err();
        assert_eq!(err, VkShareError::TooManyTokens);
    }

    #[test]
    fn create_token_custom_cap_respected() {
        let store = new_store();
        let vk = dummy_vk_bytes();
        let custom_cap = 2;

        // Insert up to custom cap
        for _ in 0..custom_cap {
            create_token(&store, &vk, Duration::from_secs(300), custom_cap).unwrap();
        }

        // One more must fail
        let err = create_token(&store, &vk, Duration::from_secs(300), custom_cap).unwrap_err();
        assert_eq!(err, VkShareError::TooManyTokens);
    }
}
