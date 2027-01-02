#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;

pub mod session;

use session::{ClientSession, SessionError, SessionEvent};

// ── Protocol v2 session ───────────────────────────────────────────────────────

#[wasm_bindgen(typescript_custom_section)]
const SESSION_TYPES: &str = r#"
/** One thing that happened in a `WasmClientSession.push`, in order. */
export type WasmSessionEvent =
  | { type: "send"; bytes: Uint8Array }
  | { type: "established"; suite: string; fingerprint: string }
  | { type: "data"; bytes: Uint8Array }
  | { type: "end" }
  | { type: "error"; code: string; message: string };
"#;

/// Protocol v2 client session with the bridge; see the `session` module for the rules.
///
/// `push` reports a session failure as an `error` event. `start`, `seal` and `end` throw an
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
    /// in order: send the bytes of every `send` event, also those before an `error`, which
    /// tell the bridge why the handshake failed. An `error` event is always the last one,
    /// and the events before it are valid. An `end` event says that the bridge finished
    /// sending: a connection that closes without it was cut.
    #[wasm_bindgen(unchecked_return_type = "WasmSessionEvent[]")]
    pub fn push(&mut self, bytes: &[u8]) -> Result<js_sys::Array, JsValue> {
        let events = self.0.push(bytes, &mut rand_core::OsRng);
        events.iter().map(event_object).collect()
    }

    /// Encrypts application data; returns the bytes to send (one or more records). Before
    /// the `established` event it throws `not_established`, after `end` it throws
    /// `send_finished`, and the session goes on.
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.seal(data)?)
    }

    /// Finishes sending: returns the END record, which must be sent after everything
    /// `seal` returned. Receiving goes on. Every later `seal` or `end` throws
    /// `send_finished`; before the `established` event this throws `not_established`. In
    /// both cases the session goes on.
    pub fn end(&mut self) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.end()?)
    }
}

/// `start`, `seal` and `end` throw a JavaScript `Error` whose message is `code: message`.
impl From<SessionError> for JsValue {
    fn from(e: SessionError) -> Self {
        js_sys::Error::new(&e.to_string()).into()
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
        SessionEvent::End => js_object(&[("type", "end".into())]),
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
