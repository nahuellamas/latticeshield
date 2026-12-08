//! 64 seeded handshakes hashed into one pinned SHA-256 digest.
//!
//! Each handshake uses a deterministic SHA-256 counter-stream RNG. The digest
//! covers every ServerHello, ClientResponse, session key, the session key from
//! a tampered ciphertext (implicit rejection) and the number of RNG bytes each
//! side drew. The pinned value was measured identically on ml-kem 0.2.3 and
//! 0.3.5; a change means the wire bytes or the RNG consumption changed.

use latticeshield_crypto::{
    client_respond, generate_keypair, parse_server_hello_signed, serialize_client_response, sign,
    ServerHandshake, SERVER_HELLO_LEN, SERVER_HELLO_SIGNED_LEN,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha256};

const PINNED_WIRE_DIGEST: &str = "fed5bc42ca6eb814511518bc686d89b9b41cf1652a2965be2c8d316073999710";

/// Test-only deterministic RNG: SHA-256(seed || counter) blocks, consumed byte
/// by byte. Never use outside tests: its output is predictable.
#[derive(Clone)]
struct StreamRng {
    seed: [u8; 32],
    ctr: u64,
    buf: Vec<u8>,
    drawn: usize,
}

impl StreamRng {
    fn new(i: u32) -> Self {
        let mut seed = [0xA5u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        Self {
            seed,
            ctr: 0,
            buf: Vec::new(),
            drawn: 0,
        }
    }

    fn byte(&mut self) -> u8 {
        if self.buf.is_empty() {
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(self.ctr.to_le_bytes());
            self.ctr += 1;
            self.buf = h.finalize().to_vec();
            self.buf.reverse();
        }
        self.drawn += 1;
        self.buf.pop().unwrap()
    }
}

impl RngCore for StreamRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for x in dest.iter_mut() {
            *x = self.byte();
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for StreamRng {}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn sixty_four_seeded_handshakes_match_pinned_wire_digest() {
    let (sk, vk) = generate_keypair(&mut OsRng);
    let mut acc = Sha256::new();
    for i in 0..64u32 {
        let mut rng = StreamRng::new(i);
        let mut rng2 = rng.clone();
        let server = ServerHandshake::new(&mut rng);
        let server2 = ServerHandshake::new(&mut rng2);
        let server_drawn = rng.drawn;
        let hello = server.server_hello_bytes();
        assert_eq!(
            hello,
            server2.server_hello_bytes(),
            "seeded server is deterministic"
        );

        let sig = sign(&sk, &hello, &mut OsRng).expect("signing must succeed");
        let mut signed = [0u8; SERVER_HELLO_SIGNED_LEN];
        signed[..SERVER_HELLO_LEN].copy_from_slice(&hello);
        signed[SERVER_HELLO_LEN..].copy_from_slice(sig.to_bytes());
        let client_hello = parse_server_hello_signed(&signed, &vk).expect("valid hello parses");

        let before = rng.drawn;
        let (response, client_key) = client_respond(&client_hello, &mut rng).expect("respond");
        let client_drawn = rng.drawn - before;
        let cr = serialize_client_response(&response);
        let server_key = server.complete_from_wire(&cr).expect("complete");
        assert_eq!(client_key.as_bytes(), server_key.as_bytes());

        let mut tampered = cr;
        tampered[32 + (i as usize * 17 % 1088)] ^= 1 << (i % 8);
        let rejected_key = server2
            .complete_from_wire(&tampered)
            .expect("implicit rejection returns a key");
        assert_ne!(rejected_key.as_bytes(), client_key.as_bytes());

        acc.update(hello);
        acc.update(cr);
        acc.update(client_key.as_bytes());
        acc.update(rejected_key.as_bytes());
        acc.update((server_drawn as u32).to_le_bytes());
        acc.update((client_drawn as u32).to_le_bytes());
    }
    assert_eq!(to_hex(&acc.finalize()), PINNED_WIRE_DIGEST);
}
