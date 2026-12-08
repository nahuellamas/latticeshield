//! ML-KEM-768 known-answer tests through the public handshake API.
//!
//! These tests pin the bytes that go on the wire for fixed, deterministic RNG
//! inputs. They were captured on `ml-kem` 0.2.3 and must keep passing,
//! unmodified in their expected values, on every later `ml-kem` version: a
//! failure means the wire format or the RNG consumption order changed.

use hkdf::Hkdf;
use latticeshield_crypto::{
    client_respond, generate_keypair, parse_server_hello_signed, serialize_client_response, sign,
    ServerHandshake, SERVER_HELLO_LEN, SERVER_HELLO_SIGNED_LEN,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const X25519_KEY_LEN: usize = 32;
const MLKEM768_EK_LEN: usize = 1184;
const HKDF_INFO: &[u8] = b"latticeshield-v1-session-key";

/// Test-only RNG that returns a fixed byte script and panics when exhausted.
///
/// Never use outside tests: its output is public.
struct ScriptedRng {
    script: Vec<u8>,
    pos: usize,
}

impl ScriptedRng {
    fn new(chunks: &[&[u8]]) -> Self {
        Self {
            script: chunks.concat(),
            pos: 0,
        }
    }

    fn remaining(&self) -> usize {
        self.script.len() - self.pos
    }
}

impl RngCore for ScriptedRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.pos + dest.len();
        assert!(end <= self.script.len(), "scripted RNG exhausted");
        dest.copy_from_slice(&self.script[self.pos..end]);
        self.pos = end;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ScriptedRng {}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Signs `hello` with a fresh ML-DSA-65 key and parses it back through the
/// public signed parse path, as a real client does.
fn parse_via_signed_path(
    hello: &[u8; SERVER_HELLO_LEN],
) -> Result<latticeshield_crypto::ClientHello, latticeshield_crypto::HandshakeError> {
    let (sk, vk) = generate_keypair(&mut OsRng);
    let sig = sign(&sk, hello, &mut OsRng).expect("signing must succeed");
    let mut signed = [0u8; SERVER_HELLO_SIGNED_LEN];
    signed[..SERVER_HELLO_LEN].copy_from_slice(hello);
    signed[SERVER_HELLO_LEN..].copy_from_slice(sig.to_bytes());
    parse_server_hello_signed(&signed, &vk)
}

// ── Baseline pinned on ml-kem 0.2.3 ──────────────────────────────────────────

const SERVER_X25519_SECRET: [u8; 32] = [0x11; 32];
const SERVER_KEM_D: [u8; 32] = [0x22; 32];
const SERVER_KEM_Z: [u8; 32] = [0x33; 32];
const SERVER_NONCE: [u8; 32] = [0x44; 32];
const CLIENT_X25519_SECRET: [u8; 32] = [0x55; 32];
const CLIENT_KEM_M: [u8; 32] = [0x66; 32];

const PINNED_EK_SHA256: &str = "35818cf22b7ec19f99e196636a482c55a7b33aa58764d0fdf00d5b456876d23f";
const PINNED_SERVER_HELLO_SHA256: &str =
    "b34346ddc4295f30cf8dd10eb602c26609e2f3638de8fdfe89aa22a0cc56ce17";
const PINNED_CIPHERTEXT_SHA256: &str =
    "4c6ea68a8d8cbdc0994abf2718d3875a6ec9f35d3d537a834d04dc5f36fe3ba3";
const PINNED_CLIENT_RESPONSE_SHA256: &str =
    "60e4d414b905bf1f416b287f525cee21a613dc58fcddbcd414b7918b8c919cd6";
const PINNED_SESSION_KEY: &str = "40a7c71ab1db3f5a755071d7e6f2c553d98e175a417f5972a7c051c11d427f06";

#[test]
fn mlkem768_wire_bytes_match_pinned_baseline() {
    let mut server_rng = ScriptedRng::new(&[
        &SERVER_X25519_SECRET,
        &SERVER_KEM_D,
        &SERVER_KEM_Z,
        &SERVER_NONCE,
    ]);
    let server = ServerHandshake::new(&mut server_rng);
    assert_eq!(
        server_rng.remaining(),
        0,
        "server must draw exactly 128 bytes"
    );

    let hello_bytes = server.server_hello_bytes();
    let ek = &hello_bytes[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN];
    assert_eq!(sha256_hex(ek), PINNED_EK_SHA256, "encapsulation key bytes");
    assert_eq!(
        sha256_hex(&hello_bytes),
        PINNED_SERVER_HELLO_SHA256,
        "ServerHello bytes"
    );

    let hello = parse_via_signed_path(&hello_bytes).expect("valid ServerHello must parse");
    let mut client_rng = ScriptedRng::new(&[&CLIENT_X25519_SECRET, &CLIENT_KEM_M]);
    let (response, client_key) = client_respond(&hello, &mut client_rng).expect("encapsulation");
    assert_eq!(
        client_rng.remaining(),
        0,
        "client must draw exactly 64 bytes"
    );

    let cr_bytes = serialize_client_response(&response);
    assert_eq!(
        sha256_hex(&cr_bytes[X25519_KEY_LEN..]),
        PINNED_CIPHERTEXT_SHA256,
        "ciphertext bytes"
    );
    assert_eq!(
        sha256_hex(&cr_bytes),
        PINNED_CLIENT_RESPONSE_SHA256,
        "ClientResponse bytes"
    );
    // The session key is HKDF over (X25519 secret || ML-KEM shared secret);
    // X25519 inputs are fixed, so this pins the ML-KEM shared secret.
    assert_eq!(
        client_key.as_bytes().to_vec(),
        hex(PINNED_SESSION_KEY),
        "client session key"
    );

    // Decapsulation of the pinned ciphertext yields the same session key.
    let server_key = server.complete_from_wire(&cr_bytes).expect("decapsulation");
    assert_eq!(
        server_key.as_bytes().to_vec(),
        hex(PINNED_SESSION_KEY),
        "server session key"
    );
}

// ── Official FIPS 203 vectors (NIST ACVP) ────────────────────────────────────
//
// Source: NIST ACVP-Server, commit 65370b861b96efd30dfe0daae607bde26a78a5c8
// keyGen:     https://github.com/usnistgov/ACVP-Server/blob/65370b861b96efd30dfe0daae607bde26a78a5c8/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
//             (tgId 2, ML-KEM-768, tcId 26)
// encapDecap: https://github.com/usnistgov/ACVP-Server/blob/65370b861b96efd30dfe0daae607bde26a78a5c8/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
//             (tgId 2, ML-KEM-768 encapsulation, tcId 26)

#[test]
fn acvp_mlkem768_keygen_vector_matches_server_hello() {
    let d = hex(ACVP_KEYGEN_D);
    let z = hex(ACVP_KEYGEN_Z);
    let mut rng = ScriptedRng::new(&[&SERVER_X25519_SECRET, &d, &z, &SERVER_NONCE]);
    let server = ServerHandshake::new(&mut rng);
    assert_eq!(rng.remaining(), 0, "server must draw exactly 128 bytes");

    let hello_bytes = server.server_hello_bytes();
    assert_eq!(
        hello_bytes[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN].to_vec(),
        hex(ACVP_KEYGEN_EK),
        "ServerHello must carry the FIPS 203 encapsulation key for (d, z)"
    );
}

#[test]
fn acvp_mlkem768_encapsulation_vector_matches_client_response() {
    let server_x25519 = StaticSecret::from(SERVER_X25519_SECRET);
    let server_x25519_pub = X25519PublicKey::from(&server_x25519);

    let mut hello_bytes = [0u8; SERVER_HELLO_LEN];
    hello_bytes[..X25519_KEY_LEN].copy_from_slice(server_x25519_pub.as_bytes());
    hello_bytes[X25519_KEY_LEN..X25519_KEY_LEN + MLKEM768_EK_LEN]
        .copy_from_slice(&hex(ACVP_ENCAP_EK));
    hello_bytes[X25519_KEY_LEN + MLKEM768_EK_LEN..].copy_from_slice(&SERVER_NONCE);

    let hello = parse_via_signed_path(&hello_bytes).expect("ACVP key must be accepted");
    let m = hex(ACVP_ENCAP_M);
    let mut rng = ScriptedRng::new(&[&CLIENT_X25519_SECRET, &m]);
    let (response, client_key) = client_respond(&hello, &mut rng).expect("encapsulation");
    assert_eq!(rng.remaining(), 0, "client must draw exactly 64 bytes");

    let cr_bytes = serialize_client_response(&response);
    assert_eq!(
        cr_bytes[X25519_KEY_LEN..].to_vec(),
        hex(ACVP_ENCAP_C),
        "ciphertext must match the FIPS 203 vector"
    );

    // Recompute the expected session key from the official shared secret k.
    let x25519_shared = StaticSecret::from(CLIENT_X25519_SECRET).diffie_hellman(&server_x25519_pub);
    let mut ikm = x25519_shared.as_bytes().to_vec();
    ikm.extend_from_slice(&hex(ACVP_ENCAP_K));
    let mut expected = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&SERVER_NONCE), &ikm)
        .expand(HKDF_INFO, &mut expected)
        .unwrap();
    assert_eq!(
        client_key.as_bytes(),
        &expected,
        "session key must embed the FIPS 203 shared secret"
    );
}

const ACVP_KEYGEN_D: &str = "e34a701c4c87582f42264ee422d3c684d97611f2523efe0c998af05056d693dc";
const ACVP_KEYGEN_Z: &str = "a85768f3486bd32a01bf9a8f21ea938e648eae4e5448c34c3eb88820b159eedd";
const ACVP_KEYGEN_EK: &str = concat!(
    "6d14a071f7cc452558d5e71a7b087062ecb1386844588246126402b1fa163773",
    "3cd5f60cc84bcb646a7892614d7c51b1c7f1a2799132f13427dc482158da2544",
    "70a59e00a4e49686fdc077559367270c2153f11007592c9c4310cf8a12c6a871",
    "3bd6bb51f3124f989ba0d54073cc242e0968780b875a869efb851586b9a868a3",
    "84b9e6821b201b932c455369a739ec22569c977c212b381871813656af5b567e",
    "f893b584624c863a259000f17b254b98b185097c50ebb68b244342e05d4de520",
    "125b8e1033b1436093ace7ce8e71b458d525673363045a3b3eea9455428a3987",
    "05a42327adb3774b7057f42b017ec0739a983f19e8214d09195fa24d2d571db7",
    "3c19a6f8460e50830d415f627b88e94a7b153791a0c0c7e9484c74d53c714889",
    "f0e321b6660a532a5bc0e557fbca35e29bc611200ed3c633077a4d873c5cc670",
    "06b753bf6d6b7af6ca402ab618236c0affbc801f8222fbc36ce0984e2b18c944",
    "bbcbef03b1e1361c1f44b0d734afb1566cff8744da8b9943d6b45a3c09030702",
    "ca201ffe20cb7ec5b0d4149ee2c28e8b23374f471b57150d0ec9336261a2d5cb",
    "84a3acacc4289473a4c0abc617c9abc178734434c82e1685588a5c2ea2678f6b",
    "3c2228733130c466e5b86ef491153e48662247b875d201020b566b81b64d839a",
    "b4633baa8ace202baab4496297f9807adbbb1e332c6f8022b2a18cfdd4a82530",
    "b6d3f007c3353898d966cc2c21cb4244bd00443f209870acc42bc33068c724ec",
    "17223619c1093cca6aeb29500664d1225036b4b81091906969481f1c723c140b",
    "9d6c168f5b64bea69c5fd6385df7364b8723bcc85e038c7e464a900d68a21278",
    "18994217aec8bdb39a970a9963de93688e2ac82abcc22fb9277ba22009e87838",
    "1a38163901c7d4c85019538d35caae9c41af8c929ee20bb08ca619e72c2f2262",
    "c1c9938572551ac02dc9268fbcc35d79011c3c090ad40a4f111c9be55c427eb7",
    "96c1932d8673579af1b4c638b0944489012a2559a3b02481b01ac30ba8960f80",
    "c0c2b3947d36a12c080498bee448716c973416c8242804a3da099ee137b0ba90",
    "fe4a5c6a89200276a0cfb643ec2c56a2d708d7b4373e44c1502a763a600586e6",
    "cda6273897d44448287dc2e602dc39200bf6166236559fd12a60892aeb153dd6",
    "51bb469910b4b34669f91da8654d1eb72eb6e02800b3b0a7d0a48c836854d3a8",
    "3e65569cb7230bb44f3f143a6dec5f2c39ab90f274f2088bd3d6a6fca0070273",
    "bedc84777fb52e3c558b0ae06183d5a48d452f68e15207f861627aca14279630",
    "f82ec3a0ca078633b600afa79743a600215be5637458ce2ce8aff5a08eb5017b",
    "2c766577479f8dc6bf9f5cc75089932161b96cea406620aedb630407f7687ebb",
    "b4814c7981637a48a90de68031e062a7af7612b4f5c7a6da86bd136529e64295",
    "a5613ea73bd3d4448cb81f243135c0a660beb9c17e651def469a7d90a15d3481",
    "090bcbf227012328941fa46f39c5006ad93d458aa6add655862b418c3094f551",
    "460df2153a5810a7da74f0614c2588be49dc6f5e88154642bd1d376256332643",
    "3507156a57c57694bdd26e7a246feb723aed67b04887c8e476b48cab59e5362f",
    "26a9ef50c2bc80ba146226216fe62968a60d04e8c170d741c7a2b0e1abdac968",
);
const ACVP_ENCAP_EK: &str = concat!(
    "89d2cb65f94dcbfc890efc7d0e5a7a38344d1641a3d0b024d50797a5f23c3a18",
    "b3101a1269069f43a842bacc098a8821271c673db1beb33034e4d7774d16635c",
    "7c2c3c2763453538bc1632e1851591a51642974e5928abb8e55fe55612f9b141",
    "aff015545394b2092e590970ec29a7b7e7aa1fb4493bf7cb731906c2a5cb49e6",
    "614859064e19b8fa26af51c44b5e7535bfdac072b646d3ea490d277f0d97ced4",
    "7395fed91e8f2bce0e3ca122c2025f74067ab928a822b35653a74f06757629af",
    "b1a1caf237100ea935e793c8f58a71b3d6ae2c8658b10150d4a38f572a0d49d2",
    "8ae89451d338326fdb3b4350036c1081117740edb86b12081c5c1223dbb5660d",
    "5b3cb3787d481849304c68be875466f14ee5495c2bd795ae412d09002d65b871",
    "9b90cba3603ac4958ea03cc138c86f7851593125334701b677f82f4952a4c93b",
    "5b4c134bb42a857fd15c650864a6aa94eb691c0b691be4684c1f5b7490467fc0",
    "1b1d1fda4dda35c4ecc231bc73a6fef42c99d34eb82a4d014987b3e386910c62",
    "679a118f3c5bd9f467e4162042424357db92ef484a4a1798c1257e870a30cb20",
    "aaa0335d83314fe0aa7e63a862648041a72a6321523220b1ace9bb701b21ac12",
    "53cb812c15575a9085eabeade73a4ae76e6a7b158a20586d78a5ac620a5c9abc",
    "c9c043350a73656b0abe822da5e0ba76045fad75401d7a3b703791b7e9926171",
    "0f86b72421d240a347638377205a152c794130a4e047742b888303bddc309116",
    "764de7424cebea6db65348ac537e01a9cc56ea667d5aa87ac9aaa4317d262c10",
    "143050b8d07a728ca633c13e468abcead372c77b8ecf3b986b98c1e55860b2b4",
    "216766ad874c35ed7205068739230220b5a2317d102c598356f168acbe80608d",
    "e4c9a710b8dd07078cd7c671058af1b0b8304a314f7b29be78a933c7b9294424",
    "954a1bf8bc745de86198659e0e1225a910726074969c39a97c19240601a46e01",
    "3dcdcb677a8cbd2c95a40629c256f24a328951df57502ab30772cc7e5b850027",
    "c8551781ce4985bdacf6b865c104e8a4bc65c41694d456b7169e45ab3d7acabe",
    "afe23ad6a7b94d1979a2f4c1cae7cd77d681d290b5d8e451bfdcccf5310b9d12",
    "a88ec29b10255d5e17a192670aa9731c5ca67ec784c502781be8527d6fc003c6",
    "701b3632284b40307a527c7620377feb0b73f722c9e3cd4dec64876b93ab5b7c",
    "fc4a657f852b659282864384f442b22e8a21109387b8b47585fc680d0ba45c7a",
    "8b1d7274bda57845d100d0f42a3b74628773351fd7ac305b2497639be90b3f4f",
    "71a6aa3561eecc6a691bb5cb3914d8634ca1e1af543c049a8c6e868c51f0423b",
    "d2d5ae09b79e57c27f3fe3ae2b26a441babfc6718ce8c05b4fe793b910b8fbcb",
    "be7f1013242b40e0514d0bdc5c88bac594c794ce5122fbf34896819147b92838",
    "1587963b0b90034aa07a10be176e01c80ad6a4b71b10af4241400a2a4cbbc059",
    "61a15ec1474ed51a3cc6d35800679a462809caa3ab4f7094cd6610b4a700cba9",
    "39e7eac93e38c99755908727619ed76a34e53c4fa25bfc97008206697dd145e5",
    "b9188e5b014e941681e15fe3e132b8a3903474148ba28b987111c9bcb3989bbb",
    "c671c581b44a492845f288e62196e471fed3c39c1bbddb0837d0d4706b0922c4",
);
const ACVP_ENCAP_M: &str = "2ce74ad291133518fe60c7df5d251b9d82add48462ff505c6e547e949e6b6bf7";
const ACVP_ENCAP_C: &str = concat!(
    "56b42d593aab8e8773bd92d76eabddf3b1546f8326f57a7b773764b6c0dd3047",
    "0f68dff82e0dca92509274ecfe83a954735fde6e14676daaa3680c30d524f4ef",
    "a79ed6a1f9ed7e1c00560e8683538c3105ab931be0d2b249b38cb9b13af5ceaf",
    "7887a59dba16688a7f28de0b14d19f391eb41832a56479416ccf94e997390ed7",
    "878eeaff49328a70e0ab5fce6c63c09b35f4e45994de615b88bb722f70e87d2b",
    "bd72ae71e1ee9008e459d8e743039a8ddeb874fce5301a2f8c0ee8c2fee7a4ee",
    "68b5ed6a6d9ab74f98bb3ba0fe89e82bd5a525c5e8790f818ccc605877d46c8b",
    "db5c337b025bb840ff471896e43bfa99d73dbe31805c27a43e57f0618b3ae522",
    "a4644e0d4e4c1c548489431be558f3bfc50e16617e110dd7af9a6fd83e3fbb68",
    "c304d15f6cb700d61d7aa915a6751ea3ba80223e654132a20999a43bf4085927",
    "30b9a9499636c09fa729f9cb1f9d3442f47357a2b9cf15d3103b9bf396c23088",
    "f118ede346b5c03891cfa5d517cef8471322e7e31087c4b036abad784bff72a9",
    "b11fa198facbcb91f067feaf76fcfe5327c1070b3da6988400756760d2d1f060",
    "298f1683d51e3616e98c51c9c03aa42f2e633651a47ad3cc2ab4a852ae0c4b04",
    "b4e1c3dd944445a2b12b4f42a6435105c04122fc3587afe409a00b308d63c5dd",
    "8163654504eedbb7b5329577c35fbeb3f463872cac28142b3c12a740ec6ea7ce",
    "9ad78c6fc8fe1b4df5fc55c1667f31f2312da07799dc870a478608549fedafe0",
    "21f1cf2984180364e90ad98d845652aa3cdd7a8eb09f5e51423fab42a7b7bb4d",
    "514864be8d71297e9c3b17a993f0ae62e8ef52637bd1b885bd9b6ab727854d70",
    "3d8dc478f96cb81fce4c60383ac01fcf0f971d4c8f352b7a82e218652f2c106c",
    "a92ae686bacfcef5d327347a97a9b375d67341552bc2c538778e0f9801823ccd",
    "fcd1eaaded55b18c9757e3f212b2889d3857db51f981d16185fd0f900853a750",
    "05e3020a8b95b7d8f2f2631c70d78a957c7a62e1b3719070acd1fd480c25b838",
    "47da027b6ebbc2eec2df22c87f9b46d5d7baf156b53cee929572b92c4784c4e8",
    "29f3446a1ffe47f99decd0436029ddebd3ed8e87e5e73d123dbe8a4ddacf2abd",
    "e87f33ae2b621c0ec5d5cad1259deec2aeff6088f04f27a20338b5762543e510",
    "0899a4cbfb7b3ca456b3a19b83a4c432230c23e1c7f107c4cb112152f1c0f30d",
    "a0bb33f4f11f47eea43872bafa84ae22256d708e0604dade4b2a4dde8cccf119",
    "30e13553934ae3ece52f3d7ccc00287377879fe6b8ece7ef79423507c9da3395",
    "59c20de1c51955999bae47401dc3cdfaa1b256d09c7db9fc8698bfcefa7302d5",
    "6fbcde1fbaaa1c653454e6fd3d84e4f79a931c681cbb6cb462b10dae112bdfb7",
    "f65c7fdf6e5fc594ec3a474a94bd97e6ec81f71c230bf70ca0f13ce3dffbd9ff",
    "9804efd8f37a4d3629b43a8f55544ebc5ac0abd9a33d79699068346a0f1a3a96",
    "e115a5d80be165b562d082984d5aacc3a2301981a6418f8ba7d7b0d7ca5875c6",
);
const ACVP_ENCAP_K: &str = "2696d28e9c61c2a01ce9b1608dcb9d292785a0cd58efb7fe13b1de95f0db55b3";
