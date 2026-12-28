#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;

pub mod error;
pub mod handshake;
pub mod session;
pub mod signing;

use error::WasmError;
use session::{ClientSession, SessionEvent};
use signing::{
    generate_keypair as crypto_generate_keypair, sign_msg, verify_msg, SIGNING_KEY_LEN,
    VERIFYING_KEY_LEN,
};

// ── Signing exports ───────────────────────────────────────────────────────────

/// Genera un par de claves ML-DSA-65.
///
/// Retorna un objeto JS con propiedades `sk` (Uint8Array, 4032B) y `vk` (Uint8Array, 1952B).
#[wasm_bindgen]
pub fn wasm_generate_keypair() -> Result<JsValue, JsValue> {
    let mut rng = rand_core::OsRng;
    let (sk, vk) = crypto_generate_keypair(&mut rng);

    let obj = js_sys::Object::new();

    let sk_arr = js_sys::Uint8Array::from(sk.to_bytes().as_ref());
    let vk_arr = js_sys::Uint8Array::from(vk.to_bytes().as_ref());

    js_sys::Reflect::set(&obj, &JsValue::from_str("sk"), &sk_arr)
        .map_err(|e| WasmError::from_js(e).into_js())?;
    js_sys::Reflect::set(&obj, &JsValue::from_str("vk"), &vk_arr)
        .map_err(|e| WasmError::from_js(e).into_js())?;

    Ok(obj.into())
}

/// Firma `msg` con la clave de firma ML-DSA-65 provista.
///
/// `sk_bytes` debe ser exactamente 4032 bytes. Retorna la firma (3309 bytes).
#[wasm_bindgen]
pub fn wasm_sign(sk_bytes: &[u8], msg: &[u8]) -> Result<Vec<u8>, JsValue> {
    if sk_bytes.len() != SIGNING_KEY_LEN {
        return Err(WasmError::InvalidKeyLength {
            expected: SIGNING_KEY_LEN,
            got: sk_bytes.len(),
        }
        .into_js());
    }
    sign_msg(sk_bytes, msg).map_err(|e| e.into_js())
}

/// Verifica `sig` sobre `msg` con la clave de verificacion ML-DSA-65 provista.
///
/// Retorna `Ok(())` si la firma es valida, `Err` en caso contrario.
#[wasm_bindgen]
pub fn wasm_verify(vk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> Result<(), JsValue> {
    if vk_bytes.len() != VERIFYING_KEY_LEN {
        return Err(WasmError::InvalidKeyLength {
            expected: VERIFYING_KEY_LEN,
            got: vk_bytes.len(),
        }
        .into_js());
    }
    verify_msg(vk_bytes, msg, sig_bytes).map_err(|e| e.into_js())
}

// ── Handshake exports ─────────────────────────────────────────────────────────

/// Genera la respuesta del cliente dado un ServerHello firmado y la VerifyingKey pre-shared.
///
/// `server_hello_signed` debe ser 4557 bytes ([1248B hello][3309B sig]).
/// `server_vk_bytes` debe ser 1952 bytes.
///
/// Retorna un objeto JS con:
/// - `client_response`: Uint8Array(1120)
/// - `session_key`: Uint8Array(32)
#[wasm_bindgen]
pub fn wasm_generate_client_response(
    server_hello_signed: &[u8],
    server_vk_bytes: &[u8],
) -> Result<JsValue, JsValue> {
    let (cr_bytes, sk_bytes) =
        handshake::generate_client_response(server_hello_signed, server_vk_bytes)
            .map_err(|e| e.into_js())?;

    let obj = js_sys::Object::new();

    let cr_arr = js_sys::Uint8Array::from(cr_bytes.as_ref());
    let sk_arr = js_sys::Uint8Array::from(sk_bytes.as_ref());

    js_sys::Reflect::set(&obj, &JsValue::from_str("client_response"), &cr_arr)
        .map_err(|e| WasmError::from_js(e).into_js())?;
    js_sys::Reflect::set(&obj, &JsValue::from_str("session_key"), &sk_arr)
        .map_err(|e| WasmError::from_js(e).into_js())?;

    Ok(obj.into())
}

// ── Protocol v2 session ───────────────────────────────────────────────────────

#[wasm_bindgen(typescript_custom_section)]
const SESSION_TYPES: &str = r#"
/** One thing that happened in a `WasmClientSession.push`, in order. */
export type WasmSessionEvent =
  | { type: "send"; bytes: Uint8Array }
  | { type: "established"; suite: string; fingerprint: string }
  | { type: "data"; bytes: Uint8Array }
  | { type: "error"; code: string; message: string };
"#;

/// Protocol v2 client session with the bridge; see the `session` module for the rules.
///
/// `push` reports a session failure as an `error` event. `start` and `seal` throw an
/// `Error` whose message is `code: message`. A failed session is dead: discard it and
/// close the socket.
#[wasm_bindgen]
pub struct WasmClientSession(ClientSession);

#[wasm_bindgen]
impl WasmClientSession {
    /// Starts a session. `pinned_key` is the bridge's `LSK2` verifying-key file and
    /// `max_frame_size` the bridge's setting of that name, an integer from 1024 to
    /// 16777216. Send `client_hello` first.
    #[wasm_bindgen(
        unchecked_return_type = "{ session: WasmClientSession; client_hello: Uint8Array }"
    )]
    pub fn start(pinned_key: &[u8], max_frame_size: f64) -> Result<JsValue, JsValue> {
        let max_frame_size = session::frame_size_from_js(max_frame_size)?;
        let (session, client_hello) =
            ClientSession::start(pinned_key, max_frame_size, &mut rand_core::OsRng)?;
        js_object(&[
            ("session", Self(session).into()),
            ("client_hello", js_bytes(&client_hello)),
        ])
    }

    /// Processes bytes from the socket, in any fragmentation. Handle the returned events
    /// in order: send the bytes of every `send` event. An `error` event is always the last
    /// one, and the events before it are valid.
    #[wasm_bindgen(unchecked_return_type = "WasmSessionEvent[]")]
    pub fn push(&mut self, bytes: &[u8]) -> Result<js_sys::Array, JsValue> {
        let events = self.0.push(bytes, &mut rand_core::OsRng);
        events.iter().map(event_object).collect()
    }

    /// Encrypts application data; returns the bytes to send (one or more records). Before
    /// the `established` event it throws `not_established` and the session goes on.
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.seal(data)?)
    }
}

fn event_object(event: &SessionEvent) -> Result<JsValue, JsValue> {
    match event {
        SessionEvent::Send(bytes) => {
            js_object(&[("type", "send".into()), ("bytes", js_bytes(bytes))])
        }
        SessionEvent::Established { suite, fingerprint } => js_object(&[
            ("type", "established".into()),
            ("suite", suite.into()),
            ("fingerprint", fingerprint.into()),
        ]),
        SessionEvent::Data(bytes) => {
            js_object(&[("type", "data".into()), ("bytes", js_bytes(bytes))])
        }
        SessionEvent::Error(e) => js_object(&[
            ("type", "error".into()),
            ("code", e.code().into()),
            ("message", e.message().into()),
        ]),
    }
}

fn js_bytes(bytes: &[u8]) -> JsValue {
    js_sys::Uint8Array::from(bytes).into()
}

fn js_object(fields: &[(&str, JsValue)]) -> Result<JsValue, JsValue> {
    let obj = js_sys::Object::new();
    for (name, value) in fields {
        js_sys::Reflect::set(&obj, &JsValue::from_str(name), value)?;
    }
    Ok(obj.into())
}
