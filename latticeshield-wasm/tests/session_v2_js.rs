//! What JavaScript sees of `WasmClientSession`: object shapes and errors. The protocol
//! rules are tested natively in `session_v2.rs`.
#![cfg(target_arch = "wasm32")]

use js_sys::{Array, Error, Function, Reflect, Uint8Array};
use latticeshield_crypto::handshake_v2::{server_respond, ServerConfig, ServerNext};
use latticeshield_crypto::keyfile::{encode_verifying_key, fingerprint};
use latticeshield_crypto::sig::SigningKey;
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::{ChannelRole, EncryptedChannel, FrameResult};
use latticeshield_wasm::WasmClientSession;
use rand_core::OsRng;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::*;

const MAX: usize = 1024;

fn get(object: &JsValue, name: &str) -> JsValue {
    Reflect::get(object, &name.into()).unwrap()
}

fn bytes(object: &JsValue, name: &str) -> Vec<u8> {
    get(object, name).dyn_into::<Uint8Array>().unwrap().to_vec()
}

fn text(object: &JsValue, name: &str) -> String {
    get(object, name).as_string().unwrap()
}

/// `session[method](Uint8Array)`, called as JavaScript does.
fn call(session: &JsValue, method: &str, arg: &[u8]) -> Result<JsValue, JsValue> {
    let method: Function = get(session, method).dyn_into().unwrap();
    method.call1(session, &Uint8Array::from(arg))
}

fn events(session: &JsValue, wire: &[u8]) -> Vec<JsValue> {
    let list: Array = call(session, "push", wire).unwrap().dyn_into().unwrap();
    list.iter().collect()
}

/// The message of `result`, which must have thrown an `Error`.
fn thrown<T>(result: Result<T, JsValue>) -> String {
    let error: Error = result.err().unwrap().dyn_into().unwrap();
    error.message().into()
}

#[wasm_bindgen_test]
fn session_objects_and_errors_seen_from_javascript() {
    for (suite, name) in [
        (SuiteId::X25519MlKem768, "x25519-mlkem768"),
        (SuiteId::P384MlKem1024, "p384-mlkem1024"),
    ] {
        let key = SigningKey::from_seed(suite.params().signature, &[7; 32]).unwrap();
        let pinned = key.verifying_key();
        let started = WasmClientSession::start(&encode_verifying_key(&pinned), MAX as f64).unwrap();
        let session = get(&started, "session");
        let message = thrown(call(&session, "seal", b"early"));
        assert!(message.starts_with("not_established: "), "{message}");
        let config = ServerConfig::new(vec![suite], key, None).unwrap();
        let reply = server_respond(&config, &bytes(&started, "client_hello"), &mut OsRng).unwrap();
        let ServerNext::Done(keys) = reply.next else {
            panic!("client authentication was not required");
        };
        let (c2s, s2c) = keys.into_traffic_keys();
        let mut bridge =
            EncryptedChannel::new_v2(suite, ChannelRole::Server, c2s, s2c, MAX).unwrap();
        let mut opened = |wire: &[u8]| match bridge.open_frame(wire).unwrap() {
            FrameResult::Data(d) => d,
            FrameResult::KeyRotate(_) => panic!("unexpected KEY_ROTATE"),
            FrameResult::End => panic!("unexpected END"),
        };

        let list = events(&session, &reply.server_hello);
        assert_eq!(list.len(), 2);
        assert_eq!(text(&list[0], "type"), "send");
        assert_eq!(opened(&bytes(&list[0], "bytes")), b"");
        assert_eq!(text(&list[1], "type"), "established");
        assert_eq!(text(&list[1], "suite"), name);
        assert_eq!(text(&list[1], "fingerprint"), fingerprint(&pinned));

        let sealed = call(&session, "seal", b"up").unwrap();
        let sealed: Uint8Array = sealed.dyn_into().unwrap();
        assert_eq!(opened(&sealed.to_vec()), b"up");

        let mut wire = Vec::new();
        bridge.seal_frame(b"down", &mut wire).unwrap();
        let list = events(&session, &wire);
        assert_eq!(list.len(), 1);
        assert_eq!(text(&list[0], "type"), "data");
        assert_eq!(bytes(&list[0], "bytes"), b"down");

        // END: a list with one object without fields, and one record to send.
        let mut wire = Vec::new();
        bridge.seal_frame(b"", &mut wire).unwrap();
        assert_eq!(events(&session, &wire).len(), 0);
        let end: Function = get(&session, "end").dyn_into().unwrap();
        let ended: Uint8Array = end.call0(&session).unwrap().dyn_into().unwrap();
        assert!(matches!(
            bridge.open_frame(&ended.to_vec()).unwrap(),
            FrameResult::End
        ));
        for refused in [call(&session, "seal", b"x"), end.call0(&session)] {
            let message = thrown(refused);
            assert!(message.starts_with("send_finished: "), "{message}");
        }

        // A good record and then its replay: the data, then the error, nothing thrown.
        let mut good = Vec::new();
        bridge.seal_frame(b"good", &mut good).unwrap();
        let list = events(&session, &good.repeat(2));
        assert_eq!(list.len(), 2);
        assert_eq!(bytes(&list[0], "bytes"), b"good");
        assert_eq!(text(&list[1], "type"), "error");
        assert_eq!(text(&list[1], "code"), "protocol_violation");
        assert!(text(&list[1], "message").contains("replay"));

        let list = events(&session, b"x");
        assert_eq!(list.len(), 1);
        assert_eq!(text(&list[0], "type"), "error");
        assert_eq!(text(&list[0], "code"), "session_dead");
        let message = thrown(call(&session, "seal", b"x"));
        assert!(message.starts_with("session_dead: "), "{message}");
    }
    let message = thrown(WasmClientSession::start(b"LSK2", MAX as f64));
    assert!(message.starts_with("invalid_pinned_key: "), "{message}");
}

#[wasm_bindgen_test]
fn start_refuses_a_size_that_is_not_an_integer_in_range() {
    let key = SigningKey::from_seed(SuiteId::X25519MlKem768.params().signature, &[7; 32]).unwrap();
    let pinned = encode_verifying_key(&key.verifying_key());
    let started = WasmClientSession::start(&pinned, MAX as f64).unwrap();
    // Through the JavaScript class, so the number crosses the generated glue.
    let class = get(&get(&started, "session"), "constructor");
    let method: Function = get(&class, "start").dyn_into().unwrap();
    let start = |size: f64| method.call2(&class, &Uint8Array::from(&pinned[..]), &size.into());

    for (size, shown) in [
        (4294968320.0, "4294968320"),
        (1024.5, "1024.5"),
        (-1.0, "-1"),
        (f64::NAN, "NaN"),
        (f64::INFINITY, "inf"),
        (0.0, "0"),
    ] {
        assert_eq!(
            thrown(start(size)),
            format!("invalid_max_frame_size: max frame size must be an integer between 1024 and 16777216 bytes, got {shown}")
        );
    }
    for size in [1024.0, 16777216.0] {
        let started = start(size).unwrap();
        assert!(!bytes(&started, "client_hello").is_empty(), "{size}");
    }
}

/// The bridge finishes, and the error frame of a handshake that fails.
#[wasm_bindgen_test]
fn end_event_and_handshake_failure_seen_from_javascript() {
    let suite = SuiteId::X25519MlKem768;
    for (tag, types) in [
        (7, &["send", "established", "data", "end"][..]),
        (8, &["send", "error"][..]),
    ] {
        let key = |tag: u8| SigningKey::from_seed(suite.params().signature, &[tag; 32]).unwrap();
        let pinned = encode_verifying_key(&key(7).verifying_key());
        let started = WasmClientSession::start(&pinned, MAX as f64).unwrap();
        let config = ServerConfig::new(vec![suite], key(tag), None).unwrap();
        let reply = server_respond(&config, &bytes(&started, "client_hello"), &mut OsRng).unwrap();
        let ServerNext::Done(keys) = reply.next else {
            panic!("client authentication was not required");
        };
        let (c2s, s2c) = keys.into_traffic_keys();
        let mut bridge =
            EncryptedChannel::new_v2(suite, ChannelRole::Server, c2s, s2c, MAX).unwrap();
        let mut wire = reply.server_hello;
        bridge.seal_frame(b"down", &mut wire).unwrap();
        bridge.seal_end(&mut wire).unwrap();

        let list = events(&get(&started, "session"), &wire);
        let seen: Vec<_> = list.iter().map(|e| text(e, "type")).collect();
        assert_eq!(seen, types);
        if tag == 7 {
            assert_eq!(
                js_sys::Object::keys(list[3].unchecked_ref::<js_sys::Object>()).length(),
                1
            );
        } else {
            // Error frame, reason 4: authentication failed.
            assert_eq!(bytes(&list[0], "bytes"), [4, 0, 0, 0, 1, 4]);
            assert_eq!(text(&list[1], "code"), "server_auth_failed");
        }
    }
}
