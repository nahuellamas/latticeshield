//! FIPS 203 modulus check boundary through the public API: an ML-KEM-768
//! encapsulation key coefficient equal to q = 3329 is rejected, and q - 1 =
//! 3328 is accepted, at the first and at the last coefficient of the key.
//!
//! Coefficients are 12-bit little-endian packed; the 1184-byte key starts at
//! offset 32 of the ServerHello (after the X25519 public key).

use latticeshield_crypto::{
    client_respond, parse_server_hello, HandshakeError, ServerHandshake, SERVER_HELLO_LEN,
};
use rand_core::OsRng;

/// Offset of the ML-KEM encapsulation key inside the ServerHello.
const EK_OFFSET: usize = 32;
const Q: u16 = 3329;

/// Valid ServerHello with coefficient 0 set to `v` (bytes 0 and low nibble of 1).
fn with_first_coefficient(v: u16) -> [u8; SERVER_HELLO_LEN] {
    let mut hello = ServerHandshake::new(&mut OsRng).server_hello_bytes();
    hello[EK_OFFSET] = (v & 0xFF) as u8;
    hello[EK_OFFSET + 1] = (hello[EK_OFFSET + 1] & 0xF0) | (v >> 8) as u8;
    hello
}

/// Valid ServerHello with coefficient 767 set to `v` (high nibble of byte 1150
/// and byte 1151 of the key; bytes 1152.. are the seed rho).
fn with_last_coefficient(v: u16) -> [u8; SERVER_HELLO_LEN] {
    let mut hello = ServerHandshake::new(&mut OsRng).server_hello_bytes();
    hello[EK_OFFSET + 1150] = (hello[EK_OFFSET + 1150] & 0x0F) | (((v & 0xF) as u8) << 4);
    hello[EK_OFFSET + 1151] = (v >> 4) as u8;
    hello
}

#[test]
fn coefficient_equal_to_q_is_rejected_at_first_and_last_position() {
    for (position, hello) in [
        ("first", with_first_coefficient(Q)),
        ("last", with_last_coefficient(Q)),
    ] {
        let result = parse_server_hello(&hello);
        assert!(
            matches!(result, Err(HandshakeError::InvalidEncapsulationKey)),
            "{position} coefficient = q: expected Err(InvalidEncapsulationKey), got {:?}",
            result.as_ref().map(|_| "ClientHello")
        );
    }
}

#[test]
fn coefficient_just_below_q_is_accepted_at_first_and_last_position() {
    for (position, hello) in [
        ("first", with_first_coefficient(Q - 1)),
        ("last", with_last_coefficient(Q - 1)),
    ] {
        let hello = parse_server_hello(&hello)
            .unwrap_or_else(|e| panic!("{position} coefficient = q - 1 must be accepted: {e:?}"));
        assert!(
            client_respond(&hello, &mut OsRng).is_ok(),
            "{position} coefficient = q - 1: encapsulation must succeed"
        );
    }
}
