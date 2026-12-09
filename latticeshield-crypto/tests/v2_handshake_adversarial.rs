//! Adversarial cases for the protocol v2 handshake (L43, L44), adapted from the
//! independent verifier's probe of T4.2b: forged and replayed server answers,
//! the full negotiation matrix, M1 rewrites, crafted client authentication,
//! hash helper misuse and a fixed-seed mutation sweep over M1, M2 and M3.

use latticeshield_crypto::handshake_v2::{
    server_respond, ClientConfig, ClientFinished, ClientHandshake, HandshakeError,
    ServerAwaitingClientAuth, ServerConfig, ServerNext,
};
use latticeshield_crypto::keyfile::fingerprint;
use latticeshield_crypto::sig::{
    self, SigningKey, VerifyingKey, CLIENT_AUTH_CONTEXT, CLOUD_COMMAND_CONTEXT,
    SERVER_HELLO_CONTEXT,
};
use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};
use latticeshield_crypto::wire::{
    client_auth_hash, server_hello_signed_len, transcript_hash, ClientAuth, ClientHello,
    ErrorReason, Offer, ServerHello, KEY_ID_LEN,
};
use latticeshield_crypto::ChannelRole;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

const S1: SuiteId = SuiteId::X25519MlKem768;
const S2: SuiteId = SuiteId::P384MlKem1024;
type HE = HandshakeError;

/// Fixed-seed RNG: SHA-256(seed || counter) blocks. For tests only.
struct TestRng {
    seed: u64,
    counter: u64,
    buf: Vec<u8>,
}

fn rng(seed: u64) -> TestRng {
    TestRng {
        seed,
        counter: 0,
        buf: Vec::new(),
    }
}

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest {
            if self.buf.is_empty() {
                let block = Sha256::new()
                    .chain_update(self.seed.to_be_bytes())
                    .chain_update(self.counter.to_be_bytes())
                    .finalize();
                self.counter += 1;
                self.buf = block.to_vec();
            }
            *d = self.buf.remove(0);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for TestRng {}

fn alg(s: SuiteId) -> SignatureAlgorithm {
    s.params().signature
}

fn other(s: SuiteId) -> SuiteId {
    if s == S1 {
        S2
    } else {
        S1
    }
}

fn key(a: SignatureAlgorithm, tag: u8) -> SigningKey {
    SigningKey::from_seed(a, &[tag; 32]).unwrap()
}

fn ccfg(suites: &[SuiteId], pinned: VerifyingKey, client_key: Option<SigningKey>) -> ClientConfig {
    ClientConfig {
        suites: suites.to_vec(),
        server_key: pinned,
        client_key,
    }
}

fn scfg(
    suites: &[SuiteId],
    signing_key: SigningKey,
    client_keys: Option<Vec<VerifyingKey>>,
) -> ServerConfig {
    ServerConfig {
        suites: suites.to_vec(),
        signing_key,
        client_keys,
    }
}

fn sig_range(s: SuiteId) -> std::ops::Range<usize> {
    let n = server_hello_signed_len(s);
    n..n + s.params().signature_len
}

fn start(c: &ClientConfig, seed: u64) -> (ClientHandshake<'_>, Vec<u8>) {
    ClientHandshake::start(c, &mut rng(seed)).unwrap()
}

/// Restarts the client with `seed` (same M1) and finishes it on `m2`.
fn cfin(c: &ClientConfig, seed: u64, m2: &[u8]) -> Result<ClientFinished, HE> {
    start(c, seed).0.finish(m2, &mut rng(seed + 7777))
}

fn await_state<'a>(
    srv: &'a ServerConfig,
    m1: &[u8],
    seed: u64,
) -> (Vec<u8>, ServerAwaitingClientAuth<'a>) {
    let r = server_respond(srv, m1, &mut rng(seed)).unwrap();
    match r.next {
        ServerNext::AwaitClientAuth(st) => (r.server_hello, st),
        ServerNext::Done(_) => panic!("Done although client authentication is on"),
    }
}

/// Raw key id: the SHA-384 fingerprint of the verifying-key file.
fn key_id(vk: &VerifyingKey) -> [u8; KEY_ID_LEN] {
    let h = fingerprint(vk);
    let v: Vec<u8> = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

#[test]
fn forged_replayed_and_recontextualized_server_answers_are_rejected() {
    for s in SuiteId::ALL {
        let a = alg(s);
        let sk = key(a, 1);
        let c = ccfg(&[s], sk.verifying_key(), None);
        let srv = scfg(&[s], key(a, 1), None);
        let evil = scfg(&[s], key(a, 66), None);
        // Another key, valid MAC: the attacker runs the whole key exchange.
        let (_, m1) = start(&c, 1);
        let m2e = server_respond(&evil, &m1, &mut rng(11))
            .unwrap()
            .server_hello;
        assert_eq!(
            cfin(&c, 1, &m2e).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
        // Replay of an honest M2 against a fresh M1.
        let (_, m1a) = start(&c, 2);
        let m2a = server_respond(&srv, &m1a, &mut rng(12))
            .unwrap()
            .server_hello;
        assert!(cfin(&c, 2, &m2a).is_ok());
        assert_eq!(
            cfin(&c, 3, &m2a).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
        // Same client nonce, other key shares.
        let (_, m1x) = start(&c, 4);
        let (_, m1o) = start(&c, 5);
        let mut hx = ClientHello::decode(&m1x).unwrap();
        hx.offers = ClientHello::decode(&m1o).unwrap().offers;
        let m1f = hx.encode().unwrap();
        assert_ne!(m1f, m1x);
        let m2f = server_respond(&srv, &m1f, &mut rng(13))
            .unwrap()
            .server_hello;
        assert_eq!(
            cfin(&c, 4, &m2f).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
        // Signature contexts and signed message.
        let (_, m1) = start(&c, 6);
        let m2 = server_respond(&srv, &m1, &mut rng(14))
            .unwrap()
            .server_hello;
        let th = transcript_hash(&m1, &m2[..server_hello_signed_len(s)]).unwrap();
        let splice = |ctx: &[u8], msg: &[u8]| {
            let sg = sig::sign(&sk, msg, ctx, &mut rng(99)).unwrap();
            let mut f = m2.clone();
            f[sig_range(s)].copy_from_slice(sg.as_bytes());
            f
        };
        assert!(cfin(&c, 6, &splice(SERVER_HELLO_CONTEXT, &th)).is_ok());
        for ctx in [CLIENT_AUTH_CONTEXT, b"", CLOUD_COMMAND_CONTEXT] {
            assert_eq!(
                cfin(&c, 6, &splice(ctx, &th)).unwrap_err(),
                HE::ServerAuthenticationFailed
            );
        }
        let cah = client_auth_hash(&m1, &m2).unwrap();
        assert_eq!(
            cfin(&c, 6, &splice(SERVER_HELLO_CONTEXT, &cah)).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
        // Signature and MAC combinations: the signature is checked first.
        let last = m2.len() - 1;
        let mut bad_mac = m2.clone();
        bad_mac[last] ^= 1;
        assert_eq!(cfin(&c, 6, &bad_mac).unwrap_err(), HE::ConfirmationFailed);
        let mut bad_sig = m2.clone();
        bad_sig[sig_range(s).start + 5] ^= 1;
        assert_eq!(
            cfin(&c, 6, &bad_sig).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
        let mut both = bad_sig.clone();
        both[last] ^= 1;
        assert_eq!(
            cfin(&c, 6, &both).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
        // The signature covers the ciphertext and the flag.
        let mut ct = m2.clone();
        ct[5 + 3 + 32 + s.params().ecdh_public_key_len + 9] ^= 1;
        assert_eq!(
            cfin(&c, 6, &ct).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
        let mut fl = m2.clone();
        fl[server_hello_signed_len(s) - 1] ^= 1;
        assert_eq!(
            cfin(&c, 6, &fl).unwrap_err(),
            HE::ServerAuthenticationFailed
        );
    }
}

#[test]
fn negotiation_matrix_over_every_configuration() {
    let lists: [&[SuiteId]; 5] = [&[], &[S1], &[S2], &[S1, S2], &[S2, S1]];
    let algs = [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87];
    let (mut ok, mut none, mut bad_client, mut bad_server) = (0, 0, 0, 0);
    for offer in &lists[1..] {
        for allow in lists {
            for ka in algs {
                for pa in algs {
                    let c = ccfg(offer, key(pa, 1).verifying_key(), None);
                    let srv = scfg(allow, key(ka, 1), None);
                    let offered: Vec<SuiteId> =
                        offer.iter().copied().filter(|x| alg(*x) == pa).collect();
                    let (hs, m1) = match ClientHandshake::start(&c, &mut rng(20)) {
                        Err(e) => {
                            assert!(offered.is_empty(), "{offer:?} {pa:?}");
                            assert_eq!(e, HE::InvalidConfig);
                            bad_client += 1;
                            continue;
                        }
                        Ok(x) => x,
                    };
                    let hello = ClientHello::decode(&m1).unwrap();
                    assert_eq!(hello.offered_suites().collect::<Vec<_>>(), offered);
                    let server_ok = allow.iter().any(|x| alg(*x) == ka);
                    let expect = allow
                        .iter()
                        .copied()
                        .find(|x| alg(*x) == ka && offered.contains(x));
                    match server_respond(&srv, &m1, &mut rng(21)) {
                        Err(HE::InvalidConfig) => {
                            assert!(!server_ok, "{allow:?} {ka:?}");
                            bad_server += 1;
                        }
                        Err(e) => {
                            assert!(server_ok && expect.is_none(), "{offer:?} {allow:?}");
                            assert_eq!(e, HE::NoAcceptableSuite);
                            let f = e.error_frame().unwrap();
                            assert_eq!(f, vec![4, 0, 0, 0, 1, 1]);
                            assert_eq!(
                                hs.finish(&f, &mut rng(1)).unwrap_err(),
                                HE::PeerReported(ErrorReason::NoAcceptableSuite)
                            );
                            none += 1;
                        }
                        Ok(resp) => {
                            let chosen = expect.expect("server answered although no suite fits");
                            assert_eq!(
                                ServerHello::decode(&resp.server_hello).unwrap().suite,
                                chosen
                            );
                            let f = hs.finish(&resp.server_hello, &mut rng(22)).unwrap();
                            assert_eq!(
                                (f.session.suite(), pa, ka),
                                (chosen, alg(chosen), alg(chosen))
                            );
                            ok += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(ok + none + bad_client + bad_server, 4 * 5 * 2 * 2);
    assert!(ok > 0 && none > 0 && bad_client > 0 && bad_server > 0);
    // A well-formed M2 of a suite the client did not offer.
    let c2 = ccfg(&[S2], key(alg(S2), 1).verifying_key(), None);
    let c1 = ccfg(&[S1], key(alg(S1), 1).verifying_key(), None);
    let (_, m1_s1) = start(&c1, 30);
    let m2_s1 = server_respond(&scfg(&[S1], key(alg(S1), 1), None), &m1_s1, &mut rng(31))
        .unwrap()
        .server_hello;
    assert_eq!(cfin(&c2, 32, &m2_s1).unwrap_err(), HE::SuiteRejected(1));
    // Suite bytes rewritten in place.
    let m2h = server_respond(
        &scfg(&[S2], key(alg(S2), 1), None),
        &start(&c2, 33).1,
        &mut rng(35),
    )
    .unwrap()
    .server_hello;
    assert!(cfin(&c2, 33, &m2h).is_ok());
    for id in [1u16, 3, 0x7777, 0] {
        let mut f = m2h.clone();
        f[6..8].copy_from_slice(&id.to_be_bytes());
        assert!(cfin(&c2, 33, &f).is_err(), "{id:#06x}");
    }
}

fn raw_m1(ids: &[u16], nonce: &[u8; 32], shares: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![2u8, ids.len() as u8];
    for i in ids {
        b.extend(i.to_be_bytes());
    }
    b.extend(nonce);
    for sh in shares {
        b.extend((sh.len() as u16).to_be_bytes());
        b.extend(sh);
    }
    let mut f = vec![1u8];
    f.extend((b.len() as u32).to_be_bytes());
    f.extend(b);
    f
}

fn share_of(o: &Offer) -> Vec<u8> {
    match o {
        Offer::Known {
            ecdh_public,
            kem_encapsulation_key,
            ..
        } => [&ecdh_public[..], &kem_encapsulation_key[..]].concat(),
        Offer::Unknown { key_share, .. } => key_share.clone(),
    }
}

#[test]
fn rewritten_m1_never_completes_either_side() {
    let (mut served, mut refused) = (0, 0);
    for s in SuiteId::ALL {
        let a = alg(s);
        let c = ccfg(&[s, other(s)], key(a, 1).verifying_key(), Some(key(a, 2)));
        let srv = scfg(&[S1, S2], key(a, 1), Some(vec![key(a, 2).verifying_key()]));
        let (_, m1) = start(&c, 40);
        let (m2, st) = await_state(&srv, &m1, 41);
        let m3 = cfin(&c, 40, &m2).unwrap().client_auth.unwrap();
        assert!(st.finish(&m3).is_ok());
        let h = ClientHello::decode(&m1).unwrap();
        assert_eq!(
            h.offers.len(),
            1,
            "the client offers only the suite of its pinned key"
        );
        let id = s.wire_id();
        let sh = share_of(&h.offers[0]);
        let n = &h.client_nonce;
        // A share of the other suite, from another client.
        let foreign = ccfg(&[other(s)], key(alg(other(s)), 1).verifying_key(), None);
        let fsh = share_of(&ClientHello::decode(&start(&foreign, 42).1).unwrap().offers[0]);
        let ssh = share_of(&ClientHello::decode(&start(&c, 43).1).unwrap().offers[0]);
        let mut nn = *n;
        nn[0] ^= 1;
        let variants: Vec<(&str, Vec<u8>)> = vec![
            (
                "prepend other suite",
                raw_m1(&[other(s).wire_id(), id], n, &[fsh.clone(), sh.clone()]),
            ),
            (
                "append other suite",
                raw_m1(&[id, other(s).wire_id()], n, &[sh.clone(), fsh.clone()]),
            ),
            (
                "only other suite",
                raw_m1(&[other(s).wire_id()], n, std::slice::from_ref(&fsh)),
            ),
            (
                "id unknown",
                raw_m1(&[0x7777], n, std::slice::from_ref(&sh)),
            ),
            (
                "add unknown",
                raw_m1(&[id, 0x0003], n, &[sh.clone(), vec![1, 2, 3]]),
            ),
            ("duplicate", raw_m1(&[id, id], n, &[sh.clone(), sh.clone()])),
            ("share from another session", raw_m1(&[id], n, &[ssh])),
            ("nonce bit", raw_m1(&[id], &nn, std::slice::from_ref(&sh))),
            ("empty offer", raw_m1(&[], n, &[])),
        ];
        assert_eq!(
            raw_m1(&[id], n, std::slice::from_ref(&sh)),
            m1,
            "raw encoder control"
        );
        for (name, m1t) in variants {
            assert_ne!(m1t, m1);
            match server_respond(&srv, &m1t, &mut rng(41)) {
                Err(e) => {
                    refused += 1;
                    let f = e.error_frame().expect(name);
                    assert!(cfin(&c, 40, &f).is_err());
                }
                Ok(resp) => {
                    served += 1;
                    let e = cfin(&c, 40, &resp.server_hello).expect_err(name);
                    assert!(
                        matches!(e, HE::ServerAuthenticationFailed | HE::SuiteRejected(_)),
                        "{name}: {e:?}"
                    );
                    let ServerNext::AwaitClientAuth(st) = resp.next else {
                        panic!("Done although client authentication is on")
                    };
                    assert_eq!(
                        st.finish(&m3).expect_err(name),
                        HE::ClientAuthenticationFailed
                    );
                }
            }
        }
    }
    assert!(served > 0 && refused > 0);
}

#[test]
fn crafted_client_authentication_is_rejected() {
    for s in SuiteId::ALL {
        let a = alg(s);
        let o = alg(other(s));
        let ck = key(a, 2);
        let accepted = vec![
            key(a, 9).verifying_key(),
            key(o, 2).verifying_key(),
            key(o, 10).verifying_key(),
            ck.verifying_key(),
            key(a, 11).verifying_key(),
        ];
        let srv = scfg(&[s], key(a, 1), Some(accepted));
        let c = ccfg(&[s], key(a, 1).verifying_key(), Some(key(a, 2)));
        // Honest run.
        let (_, m1) = start(&c, 50);
        let (m2, st) = await_state(&srv, &m1, 51);
        let fin = cfin(&c, 50, &m2).unwrap();
        let m3a = fin.client_auth.clone().unwrap();
        let ss = st.finish(&m3a).unwrap();
        assert_eq!(ss.peer_key(), Some(&ck.verifying_key()));
        assert_eq!(
            ss.peer_fingerprint(),
            Some(fingerprint(&ck.verifying_key()))
        );
        assert_eq!(fin.session.peer_key(), Some(&key(a, 1).verifying_key()));
        assert_eq!(
            (ss.role(), fin.session.role()),
            (ChannelRole::Server, ChannelRole::Client)
        );
        // Another accepted key is reported as itself.
        let c11 = ccfg(&[s], key(a, 1).verifying_key(), Some(key(a, 11)));
        let (_, m1k) = start(&c11, 52);
        let (m2k, stk) = await_state(&srv, &m1k, 53);
        let ssk = stk
            .finish(&cfin(&c11, 52, &m2k).unwrap().client_auth.unwrap())
            .unwrap();
        assert_eq!(ssk.peer_key(), Some(&key(a, 11).verifying_key()));
        // Replay of an M3 into another session, and into the same M1 with fresh server randomness.
        let (_, m1b) = start(&c, 54);
        let (_, stb) = await_state(&srv, &m1b, 55);
        assert_eq!(
            stb.finish(&m3a).unwrap_err(),
            HE::ClientAuthenticationFailed
        );
        let (_, stc) = await_state(&srv, &m1, 56);
        assert_eq!(
            stc.finish(&m3a).unwrap_err(),
            HE::ClientAuthenticationFailed
        );
        // Client key not in the list.
        let cbad = ccfg(&[s], key(a, 1).verifying_key(), Some(key(a, 5)));
        let (_, m1d) = start(&cbad, 57);
        let (m2d, std_) = await_state(&srv, &m1d, 58);
        let m3d = cfin(&cbad, 57, &m2d).unwrap().client_auth.unwrap();
        assert_eq!(
            std_.finish(&m3d).unwrap_err(),
            HE::ClientAuthenticationFailed
        );
        // Crafted M3s under the signer's own id: (context, over th instead of the
        // client-auth hash, signer tag, accepted).
        let craft = |m1: &[u8], m2: &[u8], ctx: &[u8], over_th: bool, k: &SigningKey| {
            let h = if over_th {
                transcript_hash(m1, &m2[..server_hello_signed_len(s)]).unwrap()
            } else {
                client_auth_hash(m1, m2).unwrap()
            };
            ClientAuth {
                suite: s,
                key_id: key_id(&k.verifying_key()),
                signature: sig::sign(k, &h, ctx, &mut rng(98))
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            }
            .encode()
            .unwrap()
        };
        let cases: [(&[u8], bool, u8, bool); 6] = [
            (CLIENT_AUTH_CONTEXT, false, 2, true),
            (SERVER_HELLO_CONTEXT, false, 2, false),
            (CLIENT_AUTH_CONTEXT, true, 2, false),
            (b"", false, 2, false),
            (CLIENT_AUTH_CONTEXT, false, 1, false),
            (SERVER_HELLO_CONTEXT, true, 1, false),
        ];
        for (i, (ctx, over_th, tag, good)) in cases.into_iter().enumerate() {
            let (_, m1e) = start(&c, 60 + i as u64);
            let (m2e, ste) = await_state(&srv, &m1e, 70 + i as u64);
            let r = ste.finish(&craft(&m1e, &m2e, ctx, over_th, &key(a, tag)));
            if good {
                assert_eq!(r.unwrap().peer_key(), Some(&ck.verifying_key()));
            } else {
                assert_eq!(r.unwrap_err(), HE::ClientAuthenticationFailed, "case {i}");
            }
        }
        // Reflection: the server signature of M2 sent back as M3 under the server
        // key's id, with the server key in the accepted list.
        let srv_r = scfg(&[s], key(a, 1), Some(vec![key(a, 1).verifying_key()]));
        let (_, m1r) = start(&c, 80);
        let (m2r, str_) = await_state(&srv_r, &m1r, 81);
        let refl = ClientAuth {
            suite: s,
            key_id: key_id(&key(a, 1).verifying_key()),
            signature: m2r[sig_range(s)].to_vec(),
        }
        .encode()
        .unwrap();
        assert_eq!(
            str_.finish(&refl).unwrap_err(),
            HE::ClientAuthenticationFailed
        );
        // The client has no key, or one of the other algorithm.
        for ckx in [None, Some(key(o, 2))] {
            let cx = ccfg(&[s], key(a, 1).verifying_key(), ckx);
            let (_, m1x) = start(&cx, 82);
            let (m2x, stx) = await_state(&srv, &m1x, 83);
            let e = cfin(&cx, 82, &m2x).unwrap_err();
            assert_eq!(e, HE::ClientAuthUnavailable);
            assert_eq!(e.error_frame().unwrap(), vec![4, 0, 0, 0, 1, 5]);
            assert_eq!(
                stx.finish(&e.error_frame().unwrap()).unwrap_err(),
                HE::PeerReported(ErrorReason::ClientAuthRequired)
            );
        }
        // Client authentication on with no usable accepted key: refused before answering.
        let (_, m10) = start(&c, 84);
        for keys in [vec![], vec![key(o, 2).verifying_key()]] {
            let e =
                server_respond(&scfg(&[s], key(a, 1), Some(keys)), &m10, &mut rng(85)).unwrap_err();
            assert_eq!((e, e.error_frame()), (HE::InvalidConfig, None));
        }
        // Not requested.
        let srvn = scfg(&[s], key(a, 1), None);
        let (_, m1n) = start(&c, 88);
        let rn = server_respond(&srvn, &m1n, &mut rng(89)).unwrap();
        assert!(matches!(rn.next, ServerNext::Done(_)));
        assert!(cfin(&c, 88, &rn.server_hello)
            .unwrap()
            .client_auth
            .is_none());
    }
}

#[test]
fn hash_helpers_refuse_misplaced_frames() {
    for s in SuiteId::ALL {
        let a = alg(s);
        let srv = scfg(&[s], key(a, 1), None);
        let c = ccfg(&[s], key(a, 1).verifying_key(), None);
        let (_, m1) = start(&c, 300);
        let m2 = server_respond(&srv, &m1, &mut rng(301))
            .unwrap()
            .server_hello;
        let n = server_hello_signed_len(s);
        let sp = m2[..n].to_vec();
        let ef = vec![4u8, 0, 0, 0, 1, 1];
        assert!(transcript_hash(&m1, &sp).is_ok() && client_auth_hash(&m1, &m2).is_ok());
        let edit = |b: &[u8], i: usize, v: u8| {
            let mut f = b.to_vec();
            f[i] = v;
            f
        };
        let bad_th: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
            ("swapped", sp.clone(), m1.clone()),
            ("m1 twice", m1.clone(), m1.clone()),
            ("full m2", m1.clone(), m2.clone()),
            ("m2 type 3", m1.clone(), edit(&sp, 0, 3)),
            ("m2 type 1", m1.clone(), edit(&sp, 0, 1)),
            ("m2 version", m1.clone(), edit(&sp, 5, 3)),
            ("m2 header len", m1.clone(), edit(&sp, 4, sp[4] ^ 1)),
            (
                "m2 suite other",
                m1.clone(),
                edit(&sp, 7, other(s).wire_id() as u8),
            ),
            ("m2 suite unknown", m1.clone(), edit(&sp, 7, 9)),
            ("m2 flag 2", m1.clone(), edit(&sp, n - 1, 2)),
            ("short", m1.clone(), sp[..n - 1].to_vec()),
            ("m1 type", edit(&m1, 0, 2), sp.clone()),
            ("m1 version", edit(&m1, 5, 1), sp.clone()),
            ("m1 header len", edit(&m1, 4, m1[4] ^ 1), sp.clone()),
            ("m1 truncated", m1[..m1.len() - 1].to_vec(), sp.clone()),
            ("m1 trailing", [&m1[..], &[0]].concat(), sp.clone()),
            ("error as m1", ef.clone(), sp.clone()),
            ("error as m2", m1.clone(), ef.clone()),
            ("empty", vec![], vec![]),
        ];
        for (name, x, y) in &bad_th {
            assert!(
                transcript_hash(x, y).is_err(),
                "{s:?} transcript_hash {name}"
            );
        }
        let bad_ca: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
            ("swapped", m2.clone(), m1.clone()),
            ("signed part only", m1.clone(), sp.clone()),
            ("m2 type 3", m1.clone(), edit(&m2, 0, 3)),
            ("m2 version", m1.clone(), edit(&m2, 5, 3)),
            ("m2 header len", m1.clone(), edit(&m2, 4, m2[4] ^ 1)),
            ("m2 trailing", m1.clone(), [&m2[..], &[0]].concat()),
            ("m1 type", edit(&m1, 0, 3), m2.clone()),
            ("m1 version", edit(&m1, 5, 0), m2.clone()),
            ("m1 header len", edit(&m1, 4, m1[4] ^ 1), m2.clone()),
            ("error as m1", ef.clone(), m2.clone()),
            ("error as m2", m1.clone(), ef.clone()),
        ];
        for (name, x, y) in &bad_ca {
            assert!(
                client_auth_hash(x, y).is_err(),
                "{s:?} client_auth_hash {name}"
            );
        }
    }
}

/// xorshift64, for the mutation sweep only.
struct X(u64);

impl X {
    fn n(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, m: usize) -> usize {
        (self.n() % m as u64) as usize
    }
}

fn mutate(base: &[u8], x: &mut X) -> Vec<u8> {
    let mut f = base.to_vec();
    match x.below(12) {
        0 | 1 => {
            let i = x.below(f.len());
            f[i] ^= 1 << x.below(8);
        }
        2 | 3 => {
            let i = x.below(53.min(f.len()));
            f[i] ^= 1 << x.below(8);
        }
        4 => f.truncate(x.below(base.len())),
        5 => {
            for _ in 0..1 + x.below(16) {
                f.push(x.n() as u8);
            }
        }
        6 => {
            let v = (x.n() as u32).to_be_bytes();
            f[1..5].copy_from_slice(&v);
        }
        7 => {
            let i = x.below(f.len());
            let l = (1 + x.below(32)).min(f.len() - i);
            for b in &mut f[i..i + l] {
                *b = x.n() as u8;
            }
        }
        8 => f[0] = x.below(8) as u8,
        9 => {
            for b in &mut f[5..] {
                *b = x.n() as u8;
            }
        }
        10 => {
            let d = x.below(5) as i64 - 2;
            let l = (u32::from_be_bytes(f[1..5].try_into().unwrap()) as i64 + d) as u32;
            f[1..5].copy_from_slice(&l.to_be_bytes());
            if d > 0 && x.below(2) == 0 {
                f.extend(vec![0; d as usize]);
            }
        }
        _ => {
            let i = x.below(f.len());
            f[i] = x.n() as u8;
            let j = x.below(f.len());
            f[j] = x.n() as u8;
        }
    }
    f
}

const SWEEP_INPUTS: usize = 3000;
/// Fixed split so every machine runs the same inputs (seed per worker).
const SWEEP_WORKERS: usize = 8;

#[test]
fn mutation_sweep_never_completes_on_a_modified_message() {
    let accepted: usize = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..SWEEP_WORKERS)
            .map(|w| scope.spawn(move || sweep_worker(w, SWEEP_INPUTS / SWEEP_WORKERS)))
            .collect();
        workers.into_iter().map(|h| h.join().unwrap()).sum()
    });
    // Unmodified inputs (and M1 rewrites the server answers) do occur.
    assert!(accepted > 0);
}

/// Runs `count` mutated inputs; returns how many were accepted.
fn sweep_worker(worker: usize, count: usize) -> usize {
    let mut x = X(0x9E37_79B9_7F4A_7C15 ^ ((worker as u64 + 1) * 0x0123_4567));
    let mats: Vec<_> = SuiteId::ALL
        .into_iter()
        .map(|s| {
            let a = alg(s);
            let srv = scfg(&[s], key(a, 1), Some(vec![key(a, 2).verifying_key()]));
            let c = ccfg(&[s], key(a, 1).verifying_key(), Some(key(a, 2)));
            let m1 = start(&c, 500).1;
            let m2 = await_state(&srv, &m1, 501).0;
            let m3 = cfin(&c, 500, &m2).unwrap().client_auth.unwrap();
            (srv, c, m1, m2, m3)
        })
        .collect();
    let mut accepted = 0;
    for i in 0..count {
        let (srv, c, m1, m2, m3) = &mats[(i / 3) % 2];
        let target = i % 3;
        let base = [m1, m2, m3][target];
        let input = mutate(base, &mut x);
        let same = &input == base;
        let ok = match target {
            0 => match server_respond(srv, &input, &mut rng(501)) {
                Err(_) => false,
                Ok(r) => {
                    if !same {
                        assert!(
                            cfin(c, 500, &r.server_hello).is_err(),
                            "worker {worker} input {i}"
                        );
                        let ServerNext::AwaitClientAuth(st) = r.next else {
                            panic!("Done although client authentication is on")
                        };
                        assert!(st.finish(m3).is_err(), "worker {worker} input {i}");
                    }
                    true
                }
            },
            1 => cfin(c, 500, &input).is_ok(),
            _ => await_state(srv, m1, 501).1.finish(&input).is_ok(),
        };
        // M2 and M3 are accepted only unmodified.
        assert!(
            !ok || same || target == 0,
            "worker {worker} input {i} target {target}"
        );
        accepted += usize::from(ok);
    }
    accepted
}
