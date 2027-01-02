//! Half-close over the WebSocket listener's transport (T4.3g3): the rules of
//! `half_close.rs`, and what a WebSocket adds to them: close frames, pings and messages.
//! The test plays the browser, with a WebSocket over TCP, and the backend.

use super::*;
use futures_core::Stream as _;
use futures_sink::Sink as _;
use latticeshield_crypto::channel::complete_frame_len;
use latticeshield_crypto::handshake_v2::ClientHandshake;
use latticeshield_crypto::EncryptedChannel;
use std::future::poll_fn;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

const CLEAN: &str = "sesion finalizada: los dos sentidos terminaron con END";
const TRUNCATED: &str = "sesion truncada";
const IDLE: &str = "sesion medio cerrada sin actividad";

async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("timed out")
}

/// What the browser reads next.
#[derive(Debug, PartialEq)]
enum Seen {
    Data(Vec<u8>),
    End,
    Pong(Vec<u8>),
    /// A close frame and its code.
    Close(Option<CloseCode>),
    /// The connection ended; without a close frame before it, a browser reports 1006.
    Gone,
}

type Ws = WebSocketStream<TcpStream>;

async fn send(ws: &mut Ws, m: Message) {
    within(async {
        poll_fn(|cx| Pin::new(&mut *ws).poll_ready(cx)).await?;
        Pin::new(&mut *ws).start_send(m)?;
        poll_fn(|cx| Pin::new(&mut *ws).poll_flush(cx)).await
    })
    .await
    .unwrap();
}

async fn next_message(ws: &mut Ws) -> Option<Result<Message, WsError>> {
    poll_fn(|cx| Pin::new(&mut *ws).poll_next(cx)).await
}

struct Browser {
    ws: Ws,
    channel: EncryptedChannel,
    stream: Vec<u8>,
}

impl Browser {
    async fn message(&mut self, m: Message) {
        send(&mut self.ws, m).await;
    }

    async fn bytes(&mut self, bytes: Vec<u8>) {
        self.message(Message::Binary(bytes.into())).await;
    }

    async fn send(&mut self, data: &[u8]) {
        for chunk in data.chunks(BULK_CHUNK) {
            let mut record = Vec::new();
            self.channel.seal_frame(chunk, &mut record).unwrap();
            self.bytes(record).await;
        }
    }

    async fn end(&mut self) {
        let mut record = Vec::new();
        self.channel.seal_end(&mut record).unwrap();
        self.bytes(record).await;
    }

    async fn next(&mut self) -> Seen {
        loop {
            if let Ok(Some(n)) = complete_frame_len(&self.stream, 16 << 20) {
                let record: Vec<u8> = self.stream.drain(..n).collect();
                return match self.channel.open_frame(&record).unwrap() {
                    FrameResult::Data(d) => Seen::Data(d),
                    FrameResult::End => Seen::End,
                    FrameResult::KeyRotate(_) => panic!("no rotation configured"),
                };
            }
            match within(next_message(&mut self.ws)).await {
                Some(Ok(Message::Binary(b))) => self.stream.extend_from_slice(&b),
                Some(Ok(Message::Pong(p))) => return Seen::Pong(p.to_vec()),
                Some(Ok(Message::Close(c))) => return Seen::Close(c.map(|c| c.code)),
                Some(Ok(other)) => panic!("{other:?}"),
                Some(Err(_)) | None => return Seen::Gone,
            }
        }
    }

    /// Data up to the bridge's END.
    async fn recv_to_end(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        loop {
            match self.next().await {
                Seen::Data(d) => data.extend(d),
                Seen::End => return data,
                other => panic!("{other:?} after {} bytes", data.len()),
            }
        }
    }
}

/// What the backend reads until its connection ends, and the error that ended it.
async fn read_all(backend: &mut TcpStream) -> (Vec<u8>, Option<ErrorKind>) {
    let mut got = Vec::new();
    let end = within(backend.read_to_end(&mut got)).await;
    (got, end.err().map(|e| e.kind()))
}

struct WsSession {
    browser: Browser,
    backend: TcpStream,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    metrics: Arc<MetricsState>,
    logs: LogBuf,
    _guard: tracing::subscriber::DefaultGuard,
}

impl Drop for WsSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WsSession {
    async fn start(configure: impl FnOnce(&mut ValidConfig, &mut SessionContext)) -> Self {
        let (logs, _guard) = capture_logs();
        let identity = test_identity();
        // Small, so that a backend that reads nothing holds little.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let backends = socket.listen(1).unwrap();
        let mut cfg = test_config(backends.local_addr().unwrap());
        let mut ctx = ctx_for(&identity, None, &cfg);
        // As `spawn_ws_listener` builds it.
        ctx.listener = "ws";
        configure(&mut cfg, &mut ctx);
        let metrics = Arc::clone(&ctx.metrics_state);
        let max_frame_size = cfg.max_frame_size;

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, peer) = l.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
            let ws = crate::ws::WsStream::new(ws);
            crate::session::handle(ws, peer, ctx, cfg, shutdown_rx).await
        });
        let socket = TcpStream::connect(addr).await.unwrap();
        let (mut ws, _) = within(tokio_tungstenite::client_async("ws://localhost/", socket))
            .await
            .unwrap();

        let vk = identity.verifying_key.clone();
        let config = ClientConfig::new(DEFAULT_ALLOWED_SUITES.to_vec(), vk, None).unwrap();
        let (handshake, hello) = ClientHandshake::start(&config, &mut OsRng).unwrap();
        send(&mut ws, Message::Binary(hello.into())).await;
        // The bridge writes its hello at once, so it is one message.
        let reply = match within(next_message(&mut ws)).await {
            Some(Ok(Message::Binary(reply))) => reply,
            other => panic!("{other:?}"),
        };
        let session = handshake.finish(&reply, &mut OsRng).unwrap().session;
        let (suite, role) = (session.suite(), session.role());
        let (c2s, s2c) = session.into_traffic_keys();
        let channel = EncryptedChannel::new_v2(suite, role, c2s, s2c, max_frame_size).unwrap();
        let mut browser = Browser {
            ws,
            channel,
            stream: Vec::new(),
        };
        // Confirms the keys.
        let mut record = Vec::new();
        browser.channel.seal_frame(b"", &mut record).unwrap();
        browser.bytes(record).await;
        let (backend, _) = within(backends.accept()).await.unwrap();
        Self {
            browser,
            backend,
            task,
            metrics,
            logs,
            _guard,
        }
    }

    /// Waits for the session: `(channel errors, truncated, stalled)`.
    async fn finish(&mut self) -> (u64, u64, u64) {
        within(&mut self.task).await.unwrap().unwrap();
        (
            self.metrics.channel_errors_total.load(Relaxed),
            self.metrics.truncated_sessions_total.load(Relaxed),
            self.metrics.stalled_sessions_total.load(Relaxed),
        )
    }

    /// The one line about how the session ended.
    #[track_caller]
    fn assert_logged(&self, level: &str, what: &str) {
        let text = self.logs.text();
        let ends: Vec<_> = text.lines().filter(|l| l.contains("sesion ")).collect();
        let ends: Vec<_> = ends
            .iter()
            .filter(|l| !l.contains("clave de sesion"))
            .collect();
        assert_eq!(ends.len(), 1, "{text}");
        assert!(
            ends[0].contains(level) && ends[0].contains(what) && ends[0].contains("listener=ws"),
            "{text}"
        );
    }

    /// Both directions finished: a normal closure of the WebSocket, one clean line,
    /// nothing counted.
    async fn assert_clean(&mut self) {
        let closed = Seen::Close(Some(CloseCode::Normal));
        assert_eq!(self.browser.next().await, closed);
        assert_eq!(self.browser.next().await, Seen::Gone);
        assert_eq!(self.finish().await, (0, 0, 0));
        self.assert_logged("INFO", CLEAN);
    }
}

#[tokio::test]
async fn a_browser_that_finished_receives_the_whole_reply_and_a_normal_closure() {
    let mut s = WsSession::start(|_, _| ()).await;
    s.browser.send(b"request").await;
    s.browser.end().await;
    assert_eq!(read_all(&mut s.backend).await, (b"request".to_vec(), None));
    let reply = random_bytes(300_000);
    let (got, _) = tokio::join!(s.browser.recv_to_end(), async {
        within(s.backend.write_all(&reply)).await.unwrap();
        within(s.backend.shutdown()).await.unwrap();
    });
    assert!(got == reply);
    s.assert_clean().await;
}

#[tokio::test]
async fn a_backend_that_finished_receives_what_the_browser_still_sends() {
    let mut s = WsSession::start(|_, _| ()).await;
    within(s.backend.write_all(b"reply")).await.unwrap();
    within(s.backend.shutdown()).await.unwrap();
    assert_eq!(s.browser.recv_to_end().await, b"reply");

    let upload = random_bytes(200_000);
    let (got, ()) = tokio::join!(read_all(&mut s.backend), async {
        s.browser.send(&upload).await;
        s.browser.end().await;
    });
    assert!(got == (upload, None));
    s.assert_clean().await;
}

/// A page that closes its session after the bridge finished: END and the close frame come
/// together.
#[tokio::test]
async fn an_end_followed_by_a_close_frame_is_a_clean_end_if_the_backend_had_finished() {
    let mut s = WsSession::start(|_, _| ()).await;
    within(s.backend.shutdown()).await.unwrap();
    assert_eq!(s.browser.recv_to_end().await, b"");
    s.browser.end().await;
    s.browser.message(Message::Close(None)).await;
    assert_eq!(read_all(&mut s.backend).await, (vec![], None));
    assert_eq!(s.finish().await, (0, 0, 0));
    s.assert_logged("INFO", CLEAN);
}

/// However the WebSocket goes, without both ENDs the session was cut: the backend gets
/// what was verified and, without the browser's END, an error.
#[tokio::test]
async fn a_websocket_that_closes_before_both_ends_is_a_truncation() {
    let close = |code| {
        Message::Close(Some(CloseFrame {
            code,
            reason: "".into(),
        }))
    };
    for (what, frame, mid_record, end) in [
        ("closed tab", Some(close(CloseCode::Away)), false, false),
        ("normal close", Some(close(CloseCode::Normal)), false, false),
        (
            "close without a code",
            Some(Message::Close(None)),
            false,
            false,
        ),
        (
            "close inside a record",
            Some(Message::Close(None)),
            true,
            false,
        ),
        ("cut", None, false, false),
        ("cut inside a record", None, true, false),
        (
            "close before the reply",
            Some(close(CloseCode::Normal)),
            false,
            true,
        ),
    ] {
        let mut s = WsSession::start(|_, _| ()).await;
        s.browser.send(b"request").await;
        if end {
            s.browser.end().await;
            let got = read_all(&mut s.backend).await;
            assert_eq!(got, (b"request".to_vec(), None));
        }
        if mid_record {
            s.browser.bytes(vec![1, 0]).await;
        }
        match frame {
            Some(frame) => s.browser.message(frame).await,
            None => within(s.browser.ws.get_mut().shutdown()).await.unwrap(),
        }
        if !end {
            let want = (b"request".to_vec(), Some(ErrorKind::ConnectionReset));
            assert_eq!(read_all(&mut s.backend).await, want, "{what}");
        }
        assert_eq!(s.finish().await, (0, 1, 0), "{what}");
        s.assert_logged("WARN", TRUNCATED);
    }
}

/// A WebSocket ping is answered with one direction finished, whichever it is, but it is not
/// activity: the idle limit still ends the session, with no close frame, so the browser
/// does not see an orderly close.
#[tokio::test]
async fn pings_are_answered_and_do_not_keep_a_half_closed_session_open() {
    for browser_finished in [true, false] {
        let mut s = WsSession::start(|cfg, _| cfg.half_close_idle_timeout_secs = 2).await;
        if browser_finished {
            s.browser.end().await;
        } else {
            within(s.backend.shutdown()).await.unwrap();
            assert_eq!(s.browser.recv_to_end().await, b"");
        }
        for i in 0..4u8 {
            s.browser.message(Message::Ping(vec![i].into())).await;
            assert_eq!(s.browser.next().await, Seen::Pong(vec![i]));
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert_eq!(s.browser.next().await, Seen::Gone, "{browser_finished}");
        assert_eq!(s.finish().await, (0, 0, 0));
        s.assert_logged("WARN", IDLE);
    }
}

/// An empty WebSocket message carries no byte of the stream, so it ends nothing.
#[tokio::test]
async fn an_empty_message_does_not_end_the_session() {
    let mut s = WsSession::start(|_, _| ()).await;
    s.browser.bytes(vec![]).await;
    s.browser.message(Message::Text("".into())).await;
    s.browser.send(b"after").await;
    s.browser.end().await;
    assert_eq!(read_all(&mut s.backend).await, (b"after".to_vec(), None));
    within(s.backend.shutdown()).await.unwrap();
    assert_eq!(s.browser.recv_to_end().await, b"");
    s.assert_clean().await;
}

/// A record after the browser's END is a protocol error, as on the TCP listener.
#[tokio::test]
async fn anything_after_the_browser_end_is_a_protocol_error() {
    let mut s = WsSession::start(|_, _| ()).await;
    s.browser.end().await;
    s.browser.bytes(vec![1]).await;
    assert_eq!(s.browser.next().await, Seen::Gone);
    assert_eq!(s.finish().await, (1, 0, 0));
    assert!(!s.logs.text().contains(CLEAN), "{}", s.logs.text());
}

const STALL: Duration = Duration::from_secs(2);

/// The stall limit: a backend that takes nothing of a complete upload.
#[tokio::test]
async fn a_backend_that_accepts_nothing_is_a_stalled_session() {
    const LEN: usize = 8 << 20;
    let mut s = WsSession::start(|cfg, ctx| {
        cfg.half_close_idle_timeout_secs = 0;
        cfg.max_frame_size = LEN;
        ctx.drain_stall_limit = STALL;
    })
    .await;
    within(s.backend.shutdown()).await.unwrap();
    assert_eq!(s.browser.recv_to_end().await, b"");
    let mut record = Vec::new();
    let upload = random_bytes(LEN);
    s.browser.channel.seal_frame(&upload, &mut record).unwrap();
    s.browser.bytes(record).await;
    s.browser.end().await;
    let started = tokio::time::Instant::now();
    assert_eq!(s.finish().await, (0, 0, 1), "{}", s.logs.text());
    assert!(started.elapsed() > STALL / 2);
    s.assert_logged("WARN", "sesion cortada: el backend no acepta datos hace 2s");
    assert_eq!(s.browser.next().await, Seen::Gone);
}

/// The stall limit: a browser that does not take the bridge's END is a truncation.
#[tokio::test]
async fn a_browser_that_does_not_take_the_end_is_a_truncation() {
    use tokio_tungstenite::tungstenite::protocol::Role;
    const TUNNEL: usize = 4096;
    let (logs, _guard) = capture_logs();
    let identity = test_identity();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = test_config(l.local_addr().unwrap());
    cfg.half_close_idle_timeout_secs = 0;
    let mut ctx = ctx_for(&identity, None, &cfg);
    ctx.listener = "ws";
    ctx.drain_stall_limit = STALL;
    let counters = Arc::clone(&ctx.metrics_state);
    // A tunnel in memory holds exactly this much.
    let (client, bridge_side) = tokio::io::duplex(TUNNEL);
    let bridge_side = WebSocketStream::from_raw_socket(bridge_side, Role::Server, None).await;
    let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
    let mut client = crate::ws::WsStream::new(client);
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(crate::session::handle(
        crate::ws::WsStream::new(bridge_side),
        "127.0.0.1:1".parse().unwrap(),
        ctx,
        cfg,
        shutdown_rx,
    ));
    let mut est = v2_connect(&mut client, &identity.verifying_key, None).await;
    let (mut backend, _) = within(l.accept()).await.unwrap();
    within(est.channel.send_end(&mut client)).await.unwrap();
    within(client.flush()).await.unwrap();
    assert_eq!(read_all(&mut backend).await, (vec![], None));

    // The reply fills the tunnel, so the END has no room: 41 bytes of a record around its
    // data, and 4 of a WebSocket message of this size around the record.
    let reply = random_bytes(TUNNEL - 41 - 4);
    within(backend.write_all(&reply)).await.unwrap();
    within(backend.shutdown()).await.unwrap();
    let started = tokio::time::Instant::now();
    within(task).await.unwrap().unwrap();
    assert!(started.elapsed() > STALL / 2);

    let text = logs.text();
    let lines: Vec<_> = text.lines().filter(|l| l.contains(TRUNCATED)).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("WARN") && lines[0].contains("listener=ws"));
    assert!(lines[0].contains("(el cliente no acepta datos hace 2s)"));
    assert_eq!(counters.truncated_sessions_total.load(Relaxed), 1);
    assert_eq!(counters.stalled_sessions_total.load(Relaxed), 0);
    let got = read_with_deadline(&mut est, &mut client).await;
    assert!(data_of(got.unwrap()) == reply);
    assert!(read_with_deadline(&mut est, &mut client).await.is_err());
}

/// A backend that fails: what it had sent reaches the browser, and then the WebSocket is
/// closed without an END, whatever its code says.
#[tokio::test]
async fn a_backend_that_fails_closes_the_websocket_without_an_end() {
    let mut s = WsSession::start(|_, _| ()).await;
    within(s.backend.write_all(b"partial")).await.unwrap();
    assert_eq!(s.browser.next().await, Seen::Data(b"partial".to_vec()));
    s.backend.set_zero_linger().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    s.backend = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    assert!(matches!(s.browser.next().await, Seen::Close(_)));
    assert_eq!(s.browser.next().await, Seen::Gone);
    assert_eq!(s.finish().await, (0, 0, 0));
    assert!(!s.logs.text().contains(CLEAN), "{}", s.logs.text());
}
