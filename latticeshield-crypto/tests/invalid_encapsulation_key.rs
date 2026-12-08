//! A received ML-KEM-768 encapsulation key that fails the FIPS 203 modulus
//! check (a coefficient not below q = 3329) must be rejected on both public
//! parse paths, so no `ClientHello` and therefore no session key exists.

use latticeshield_crypto::{
    generate_keypair, parse_server_hello, parse_server_hello_signed, sign, HandshakeError,
    ServerHandshake, SERVER_HELLO_LEN, SERVER_HELLO_SIGNED_LEN,
};
use rand_core::OsRng;

const X25519_KEY_LEN: usize = 32;

/// A valid ServerHello whose first ML-KEM coefficient is re-encoded as 0xFFF
/// (4095 >= q = 3329). The rest of the key, the X25519 key and nonce are valid.
fn server_hello_with_invalid_ek() -> [u8; SERVER_HELLO_LEN] {
    let mut hello = ServerHandshake::new(&mut OsRng).server_hello_bytes();
    // Coefficient 0 is the low 12 bits of the first 3 bytes of the key.
    hello[X25519_KEY_LEN] = 0xFF;
    hello[X25519_KEY_LEN + 1] |= 0x0F;
    hello
}

#[test]
fn unsigned_parse_rejects_encapsulation_key_failing_fips203_check() {
    let hello = server_hello_with_invalid_ek();

    let result = parse_server_hello(&hello);

    assert!(
        matches!(result, Err(HandshakeError::InvalidEncapsulationKey)),
        "expected Err(InvalidEncapsulationKey), got {:?}",
        result.as_ref().map(|_| "ClientHello")
    );
}

#[test]
fn signed_parse_rejects_encapsulation_key_failing_fips203_check() {
    let hello = server_hello_with_invalid_ek();
    // Validly signed: the rejection must come from the key check, not ML-DSA.
    let (sk, vk) = generate_keypair(&mut OsRng);
    let sig = sign(&sk, &hello, &mut OsRng).expect("signing must succeed");
    let mut signed = [0u8; SERVER_HELLO_SIGNED_LEN];
    signed[..SERVER_HELLO_LEN].copy_from_slice(&hello);
    signed[SERVER_HELLO_LEN..].copy_from_slice(sig.to_bytes());

    let result = parse_server_hello_signed(&signed, &vk);

    assert!(
        matches!(result, Err(HandshakeError::InvalidEncapsulationKey)),
        "expected Err(InvalidEncapsulationKey), got {:?}",
        result.as_ref().map(|_| "ClientHello")
    );
}

#[test]
fn valid_encapsulation_key_still_parses_on_both_paths() {
    let server = ServerHandshake::new(&mut OsRng);
    let hello = server.server_hello_bytes();
    let (sk, vk) = generate_keypair(&mut OsRng);
    let signed = server
        .server_hello_signed_bytes(&sk, &mut OsRng)
        .expect("signing must succeed");

    assert!(parse_server_hello(&hello).is_ok());
    assert!(parse_server_hello_signed(&signed, &vk).is_ok());
}
