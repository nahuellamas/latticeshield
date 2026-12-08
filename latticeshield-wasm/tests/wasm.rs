use wasm_bindgen_test::*;

// Run tests in Node.js (no chromedriver required — works in headless CI)
// wasm_bindgen_test_configure!(run_in_browser); // disabled — use --node runner

use latticeshield_wasm::handshake::{
    generate_client_response, CLIENT_RESPONSE_LEN, MLKEM768_EK_LEN, NONCE_LEN, SERVER_HELLO_LEN,
    SERVER_HELLO_SIGNED_LEN, SESSION_KEY_LEN, X25519_KEY_LEN,
};
use latticeshield_wasm::signing::{
    generate_keypair, sign_msg, verify_msg, SIGNATURE_LEN, SIGNING_KEY_LEN, VERIFYING_KEY_LEN,
};

// ── Task 4.1: sign+verify round-trip ─────────────────────────────────────────

#[wasm_bindgen_test]
fn sign_verify_round_trip() {
    let mut rng = rand_core::OsRng;
    let (sk, vk) = generate_keypair(&mut rng);
    let msg = b"latticeshield firmware v1.0";

    let sig = sign_msg(sk.to_bytes(), msg).expect("sign should succeed");
    assert_eq!(
        sig.len(),
        SIGNATURE_LEN,
        "signature must be {} bytes",
        SIGNATURE_LEN
    );

    verify_msg(vk.to_bytes(), msg, &sig).expect("verify should succeed for valid sig");
}

// ── Task 4.2: tampered message fails verify ───────────────────────────────────

#[wasm_bindgen_test]
fn tampered_message_fails_verify() {
    let mut rng = rand_core::OsRng;
    let (sk, vk) = generate_keypair(&mut rng);
    let msg = b"latticeshield firmware v1.0";
    let tampered = b"latticeshield firmware v2.0";

    let sig = sign_msg(sk.to_bytes(), msg).expect("sign should succeed");
    let result = verify_msg(vk.to_bytes(), tampered, &sig);
    assert!(result.is_err(), "tampered message must fail verification");
}

// ── Task 4.3: keypair byte lengths ───────────────────────────────────────────

#[wasm_bindgen_test]
fn keypair_byte_lengths() {
    let mut rng = rand_core::OsRng;
    let (sk, vk) = generate_keypair(&mut rng);

    assert_eq!(
        sk.to_bytes().len(),
        SIGNING_KEY_LEN,
        "SK must be {} bytes",
        SIGNING_KEY_LEN
    );
    assert_eq!(
        vk.to_bytes().len(),
        VERIFYING_KEY_LEN,
        "VK must be {} bytes",
        VERIFYING_KEY_LEN
    );
}

#[wasm_bindgen_test]
fn wrong_key_length_returns_err() {
    // sign with wrong-length key must return Err, not panic
    let result = sign_msg(&[0u8; 10], b"msg");
    assert!(result.is_err(), "wrong key length must return Err");

    // verify with wrong-length vk must return Err
    let result2 = verify_msg(&[0u8; 10], b"msg", &[0u8; SIGNATURE_LEN]);
    assert!(result2.is_err(), "wrong VK length must return Err");
}

// ── Task 4.4: ML-KEM client response round-trip ───────────────────────────────
//
// We build a synthetic server_hello_signed in pure Rust (no latticeshield-crypto dep):
// 1. Generate server ML-DSA-65 keypair
// 2. Construct SERVER_HELLO bytes: random X25519 pubkey + ML-KEM EK + nonce
// 3. Sign SERVER_HELLO with server SK → SERVER_HELLO_SIGNED
// 4. Call wasm_generate_client_response → get (client_response, session_key)
// 5. Assert sizes

#[wasm_bindgen_test]
fn ml_kem_client_response_round_trip() {
    use libcrux_ml_dsa::ml_dsa_65;
    use ml_kem::{DecapsulationKey768, KeyExport};
    use rand_core::RngCore;
    let mut rng = rand_core::OsRng;

    // 1. Server ML-DSA-65 keypair (for signing ServerHello)
    let mut seed = [0u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut seed);
    let kp = ml_dsa_65::portable::generate_key_pair(seed);

    // 2. Build SERVER_HELLO: [32B X25519 pub] [1184B ML-KEM EK] [32B nonce]
    let mut server_hello = [0u8; SERVER_HELLO_LEN];

    // Random X25519 ephemeral key
    let mut x25519_sk_bytes = [0u8; 32];
    rng.fill_bytes(&mut x25519_sk_bytes);
    let x25519_secret = x25519_dalek::StaticSecret::from(x25519_sk_bytes);
    let x25519_pub = x25519_dalek::PublicKey::from(&x25519_secret);
    server_hello[..X25519_KEY_LEN].copy_from_slice(x25519_pub.as_bytes());

    // ML-KEM-768 keypair (server generates DK + EK)
    let mut kem_seed = [0u8; 64];
    rng.fill_bytes(&mut kem_seed);
    let kem_dk = DecapsulationKey768::from_seed(kem_seed.into());
    let ek_encoded = kem_dk.encapsulation_key().to_bytes();
    let ek_bytes: &[u8] = ek_encoded.as_ref();
    server_hello[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN].copy_from_slice(ek_bytes);

    // Random nonce
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    server_hello[X25519_KEY_LEN + MLKEM768_EK_LEN..].copy_from_slice(&nonce);

    // 3. Sign SERVER_HELLO → SERVER_HELLO_SIGNED
    let sk_bytes: &[u8; latticeshield_wasm::signing::SIGNING_KEY_LEN] = kp.signing_key.as_ref();
    let vk_bytes: &[u8; latticeshield_wasm::signing::VERIFYING_KEY_LEN] =
        kp.verification_key.as_ref();

    let mut signing_randomness = [0u8; libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut signing_randomness);
    let sk_inner = ml_dsa_65::MLDSA65SigningKey::new(*sk_bytes);
    let sig = ml_dsa_65::portable::sign(
        &sk_inner,
        &server_hello,
        b"latticeshield-v1",
        signing_randomness,
    )
    .expect("signing server_hello must succeed");
    let sig_bytes: &[u8; latticeshield_wasm::signing::SIGNATURE_LEN] = sig.as_ref();

    let mut server_hello_signed = [0u8; SERVER_HELLO_SIGNED_LEN];
    server_hello_signed[..SERVER_HELLO_LEN].copy_from_slice(&server_hello);
    server_hello_signed[SERVER_HELLO_LEN..].copy_from_slice(sig_bytes);

    // 4. Call generate_client_response
    let (cr_bytes, sk_session) = generate_client_response(&server_hello_signed, vk_bytes)
        .expect("generate_client_response must succeed");

    // 5. Assert output sizes
    assert_eq!(
        cr_bytes.len(),
        CLIENT_RESPONSE_LEN,
        "client_response must be {} bytes",
        CLIENT_RESPONSE_LEN
    );
    assert_eq!(
        sk_session.len(),
        SESSION_KEY_LEN,
        "session_key must be {} bytes",
        SESSION_KEY_LEN
    );

    // 6. Verify client_response is non-zero (real crypto ran)
    assert!(
        cr_bytes.iter().any(|&b| b != 0),
        "client_response must not be all zeros"
    );
    assert!(
        sk_session.iter().any(|&b| b != 0),
        "session_key must not be all zeros"
    );
}

// ── ML-KEM encapsulation key validation (FIPS 203 modulus check) ─────────────
//
// Runs natively under `cargo test` and in wasm under the wasm-bindgen runner.

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn invalid_ml_kem_encapsulation_key_is_rejected() {
    use libcrux_ml_dsa::ml_dsa_65;
    use ml_kem::{DecapsulationKey768, KeyExport};
    use rand_core::RngCore;
    let mut rng = rand_core::OsRng;

    // ServerHello with a valid X25519 key and nonce, and an ML-KEM-768 key whose
    // first coefficient is re-encoded as 0xFFF (4095 >= q = 3329).
    let mut server_hello = [0u8; SERVER_HELLO_LEN];
    rng.fill_bytes(&mut server_hello);
    let mut x25519_sk_bytes = [0u8; 32];
    rng.fill_bytes(&mut x25519_sk_bytes);
    let x25519_secret = x25519_dalek::StaticSecret::from(x25519_sk_bytes);
    server_hello[..X25519_KEY_LEN]
        .copy_from_slice(x25519_dalek::PublicKey::from(&x25519_secret).as_bytes());
    let mut kem_seed = [0u8; 64];
    rng.fill_bytes(&mut kem_seed);
    let kem_dk = DecapsulationKey768::from_seed(kem_seed.into());
    let ek_encoded = kem_dk.encapsulation_key().to_bytes();
    let ek_bytes: &[u8] = ek_encoded.as_ref();
    server_hello[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN].copy_from_slice(ek_bytes);
    server_hello[X25519_KEY_LEN] = 0xFF;
    server_hello[X25519_KEY_LEN + 1] |= 0x0F;

    // Validly signed, so the rejection must come from the key check.
    let mut seed = [0u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut seed);
    let kp = ml_dsa_65::portable::generate_key_pair(seed);
    let mut signing_randomness = [0u8; libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut signing_randomness);
    let sig = ml_dsa_65::portable::sign(
        &kp.signing_key,
        &server_hello,
        b"latticeshield-v1",
        signing_randomness,
    )
    .expect("signing server_hello must succeed");
    let sig_bytes: &[u8; SIGNATURE_LEN] = sig.as_ref();
    let mut server_hello_signed = [0u8; SERVER_HELLO_SIGNED_LEN];
    server_hello_signed[..SERVER_HELLO_LEN].copy_from_slice(&server_hello);
    server_hello_signed[SERVER_HELLO_LEN..].copy_from_slice(sig_bytes);
    let vk_bytes: &[u8; VERIFYING_KEY_LEN] = kp.verification_key.as_ref();

    let result = generate_client_response(&server_hello_signed, vk_bytes);

    // Err means neither a client response nor a session key is produced.
    match result {
        Err(latticeshield_wasm::error::WasmError::HandshakeError(msg)) => {
            assert_eq!(msg, "ML-KEM encapsulation key rejected (FIPS 203 check)")
        }
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("invalid encapsulation key must not yield a session key"),
    }
}

// ── ML-KEM round trip: client response decapsulates to the client session key ─
//
// Runs natively under `cargo test` and in wasm under the wasm-bindgen runner.

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn client_response_decapsulates_to_client_session_key() {
    use hkdf::Hkdf;
    use latticeshield_wasm::handshake::MLKEM768_CT_LEN;
    use libcrux_ml_dsa::ml_dsa_65;
    use ml_kem::{array::Array, Decapsulate, DecapsulationKey768, Kem, KeyExport, MlKem768};
    use rand_core::RngCore;
    use sha2::Sha256;
    let mut rng = rand_core::OsRng;

    // Server side: X25519 + ML-KEM-768 keys and nonce, kept to complete the handshake.
    let mut server_hello = [0u8; SERVER_HELLO_LEN];
    let mut x25519_sk_bytes = [0u8; 32];
    rng.fill_bytes(&mut x25519_sk_bytes);
    let x25519_secret = x25519_dalek::StaticSecret::from(x25519_sk_bytes);
    server_hello[..X25519_KEY_LEN]
        .copy_from_slice(x25519_dalek::PublicKey::from(&x25519_secret).as_bytes());
    let mut kem_seed = [0u8; 64];
    rng.fill_bytes(&mut kem_seed);
    let kem_dk = DecapsulationKey768::from_seed(kem_seed.into());
    let ek_encoded = kem_dk.encapsulation_key().to_bytes();
    let ek_bytes: &[u8] = ek_encoded.as_ref();
    server_hello[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN].copy_from_slice(ek_bytes);
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    server_hello[X25519_KEY_LEN + MLKEM768_EK_LEN..].copy_from_slice(&nonce);

    let mut seed = [0u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut seed);
    let kp = ml_dsa_65::portable::generate_key_pair(seed);
    let mut signing_randomness = [0u8; libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut signing_randomness);
    let sig = ml_dsa_65::portable::sign(
        &kp.signing_key,
        &server_hello,
        b"latticeshield-v1",
        signing_randomness,
    )
    .expect("signing server_hello must succeed");
    let sig_bytes: &[u8; SIGNATURE_LEN] = sig.as_ref();
    let mut server_hello_signed = [0u8; SERVER_HELLO_SIGNED_LEN];
    server_hello_signed[..SERVER_HELLO_LEN].copy_from_slice(&server_hello);
    server_hello_signed[SERVER_HELLO_LEN..].copy_from_slice(sig_bytes);
    let vk_bytes: &[u8; VERIFYING_KEY_LEN] = kp.verification_key.as_ref();

    // Client side: the latticeshield-wasm handshake code.
    let (cr_bytes, client_key) = generate_client_response(&server_hello_signed, vk_bytes)
        .expect("valid ServerHello must yield a client response");
    assert_eq!(cr_bytes.len(), CLIENT_RESPONSE_LEN);

    // Server completes: decapsulate the ciphertext, X25519 with the client key,
    // HKDF-SHA256 exactly as latticeshield-crypto derives the session key.
    let ct_arr: [u8; MLKEM768_CT_LEN] = cr_bytes[X25519_KEY_LEN..].try_into().unwrap();
    let ct: Array<u8, <MlKem768 as Kem>::CiphertextSize> = Array::from(ct_arr);
    let kem_shared = kem_dk.decapsulate(&ct);
    let client_x25519: [u8; X25519_KEY_LEN] = cr_bytes[..X25519_KEY_LEN].try_into().unwrap();
    let x25519_shared = x25519_secret.diffie_hellman(&x25519_dalek::PublicKey::from(client_x25519));
    let mut ikm = x25519_shared.as_bytes().to_vec();
    let kem_shared_bytes: &[u8] = kem_shared.as_ref();
    ikm.extend_from_slice(kem_shared_bytes);
    let mut server_key = [0u8; SESSION_KEY_LEN];
    Hkdf::<Sha256>::new(Some(&nonce), &ikm)
        .expand(b"latticeshield-v1-session-key", &mut server_key)
        .expect("HKDF expansion must succeed");

    assert_eq!(
        &client_key[..],
        &server_key[..],
        "server must derive the client's session key"
    );
}

// ── FIPS 203 modulus check boundary: q is rejected, q - 1 is accepted ─────────
//
// The encapsulation key holds 768 12-bit coefficients (1152 bytes) followed by
// the 32-byte seed rho. Each case sets one coefficient, the first or the last,
// and goes through the public entry point with a validly signed ServerHello.

const Q: u16 = 3329;

/// Builds a validly signed ServerHello whose ML-KEM key has coefficient
/// `index` (0 or 767) set to `value`, and runs `generate_client_response`.
fn client_response_with_coefficient(
    index: usize,
    value: u16,
) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>), latticeshield_wasm::error::WasmError> {
    use libcrux_ml_dsa::ml_dsa_65;
    use ml_kem::{DecapsulationKey768, KeyExport};
    use rand_core::RngCore;
    let mut rng = rand_core::OsRng;

    let mut server_hello = [0u8; SERVER_HELLO_LEN];
    rng.fill_bytes(&mut server_hello);
    let mut x25519_sk_bytes = [0u8; 32];
    rng.fill_bytes(&mut x25519_sk_bytes);
    let x25519_secret = x25519_dalek::StaticSecret::from(x25519_sk_bytes);
    server_hello[..X25519_KEY_LEN]
        .copy_from_slice(x25519_dalek::PublicKey::from(&x25519_secret).as_bytes());
    let mut kem_seed = [0u8; 64];
    rng.fill_bytes(&mut kem_seed);
    let kem_dk = DecapsulationKey768::from_seed(kem_seed.into());
    let ek_encoded = kem_dk.encapsulation_key().to_bytes();
    let ek_bytes: &[u8] = ek_encoded.as_ref();
    let ek = &mut server_hello[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN];
    ek.copy_from_slice(ek_bytes);

    // Coefficients pair up in 3 bytes: c0 = b0 | (b1 & 0x0F) << 8,
    // c1 = b1 >> 4 | b2 << 4.
    let base = (index / 2) * 3;
    if index.is_multiple_of(2) {
        ek[base] = (value & 0xFF) as u8;
        ek[base + 1] = (ek[base + 1] & 0xF0) | (value >> 8) as u8;
    } else {
        ek[base + 1] = (ek[base + 1] & 0x0F) | ((value & 0x0F) << 4) as u8;
        ek[base + 2] = (value >> 4) as u8;
    }

    let mut seed = [0u8; libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut seed);
    let kp = ml_dsa_65::portable::generate_key_pair(seed);
    let mut signing_randomness = [0u8; libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE];
    rng.fill_bytes(&mut signing_randomness);
    let sig = ml_dsa_65::portable::sign(
        &kp.signing_key,
        &server_hello,
        b"latticeshield-v1",
        signing_randomness,
    )
    .expect("signing server_hello must succeed");
    let sig_bytes: &[u8; SIGNATURE_LEN] = sig.as_ref();
    let mut server_hello_signed = [0u8; SERVER_HELLO_SIGNED_LEN];
    server_hello_signed[..SERVER_HELLO_LEN].copy_from_slice(&server_hello);
    server_hello_signed[SERVER_HELLO_LEN..].copy_from_slice(sig_bytes);
    let vk_bytes: &[u8; VERIFYING_KEY_LEN] = kp.verification_key.as_ref();

    generate_client_response(&server_hello_signed, vk_bytes)
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn ml_kem_coefficient_equal_to_q_is_rejected() {
    for index in [0, 767] {
        match client_response_with_coefficient(index, Q) {
            Err(latticeshield_wasm::error::WasmError::HandshakeError(msg)) => assert_eq!(
                msg, "ML-KEM encapsulation key rejected (FIPS 203 check)",
                "coefficient {index}"
            ),
            Err(other) => panic!("coefficient {index}: unexpected error: {other}"),
            Ok(_) => panic!("coefficient {index} = q must not yield a session key"),
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
fn ml_kem_coefficient_equal_to_q_minus_one_is_accepted() {
    for index in [0, 767] {
        let (cr, sk) = client_response_with_coefficient(index, Q - 1)
            .unwrap_or_else(|e| panic!("coefficient {index} = q - 1 must be accepted: {e}"));
        assert_eq!(cr.len(), CLIENT_RESPONSE_LEN);
        assert_eq!(sk.len(), SESSION_KEY_LEN);
    }
}
