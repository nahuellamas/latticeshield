//! Half-close and truncation through the full stack (T4.3g2): user, native client,
//! bridge and backend, with a proxy in the tunnel where a test cuts it. Each test runs on
//! the current-thread runtime so `LogCapture` sees what the bridge and the client report.

#[path = "common/mod.rs"]
mod common;

use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::log_capture::LogCapture;
use common::pqc_stack::{spawn_stack_with_options, StackHandles, StackOptions, TempKeyDir};
use latticeshield_crypto::channel::complete_frame_len;
use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const LIMIT: Duration = Duration::from_secs(30);
const BIG: usize = 5 * 1024 * 1024;
const MAX_FRAME: usize = 65536;

const BRIDGE_CLEAN: &str = "sesion finalizada: los dos sentidos terminaron con END";
const BRIDGE_TRUNCATED: &str = "sesion truncada";
const CLIENT_CLEAN: &str = "session ended cleanly";
const CLIENT_TRUNCATED: &str = "tunnel truncated";

#[track_caller]
fn within<F: Future>(f: F) -> impl Future<Output = F::Output> {
    let caller = std::panic::Location::caller();
    async move {
        let out = tokio::time::timeout(LIMIT, f).await;
        out.unwrap_or_else(|_| panic!("timed out at {caller}"))
    }
}

/// Bytes that depend on their position, so loss or reordering shows.
fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect()
}

/// Everything read until the stream ends, and the error that ended it (`None`: EOF).
#[track_caller]
fn outcome(stream: &mut TcpStream) -> impl Future<Output = (Vec<u8>, Option<ErrorKind>)> + use<'_> {
    let mut got = Vec::new();
    let read = within(async move {
        let end = stream.read_to_end(&mut got).await;
        (got, end)
    });
    async move {
        let (got, end) = read.await;
        (got, end.err().map(|e| e.kind()))
    }
}

/// A stack with one user connection and the backend's side of it.
struct Tunnel {
    user: TcpStream,
    backend: TcpStream,
    stack: StackHandles,
    logs: LogCapture,
    _guard: tracing::subscriber::DefaultGuard,
    _keys: TempKeyDir,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("log of the stack: {:#?}", self.logs.events());
        }
        self.stack.shutdown();
    }
}

impl Tunnel {
    async fn open(opts: StackOptions, proxy: Option<&Proxy>) -> Self {
        let (logs, _guard) = LogCapture::install();
        let _keys = TempKeyDir::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let opts = StackOptions {
            client_connects_to: proxy.map(|p| p.addr),
            ..opts
        };
        let backend_addr = listener.local_addr().unwrap();
        let (stack, _events) = spawn_stack_with_options(backend_addr, &opts, _keys.path())
            .await
            .unwrap();
        if let Some(p) = proxy {
            p.target.set(stack.bridge_addr).unwrap();
        }
        let user = within(TcpStream::connect(stack.client_addr)).await.unwrap();
        let (backend, _) = within(listener.accept()).await.unwrap();
        Self {
            user,
            backend,
            stack,
            logs,
            _guard,
            _keys,
        }
    }

    /// Moves both plain connections out, leaving unrelated ones.
    async fn take(&mut self) -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (a, b) = (
            TcpStream::connect(addr).await,
            TcpStream::connect(addr).await,
        );
        (
            std::mem::replace(&mut self.user, a.unwrap()),
            std::mem::replace(&mut self.backend, b.unwrap()),
        )
    }

    /// Waits until one event with every one of `parts` was logged, and requires that no
    /// second one follows by the time it is seen.
    async fn logged(&self, parts: &[&str]) {
        let seen = tokio::time::timeout(LIMIT, async {
            while self.logs.matching(parts).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let all = || format!("{parts:?} in {:#?}", self.logs.events());
        assert!(seen.await.is_ok(), "{}", all());
        assert_eq!(self.logs.matching(parts).len(), 1, "{}", all());
    }

    /// `(channel_errors_total, latticeshield_truncated_sessions_total)`.
    fn counters(&self) -> (u64, u64) {
        let m = &self.stack.bridge_metrics;
        (
            m.channel_errors_total.load(Relaxed),
            m.truncated_sessions_total.load(Relaxed),
        )
    }

    fn assert_not_logged(&self, what: &[&str]) {
        for w in what {
            let found = self.logs.matching(&[w]);
            assert!(found.is_empty(), "{found:?}");
        }
    }

    /// Both ends logged a clean end, and nothing was counted or reported as an error.
    async fn assert_clean(&mut self) {
        self.logged(&["INFO", CLIENT_CLEAN]).await;
        self.logged(&["INFO", BRIDGE_CLEAN, "listener=tcp"]).await;
        self.assert_not_logged(&[BRIDGE_TRUNCATED, CLIENT_TRUNCATED, "WARN", "ERROR"]);
        assert_eq!(self.counters(), (0, 0));
        assert!(self.stack.bridge_errors.try_recv().is_err());
    }
}

fn suite_options(suite: SuiteId) -> StackOptions {
    StackOptions {
        bridge_suites: vec![suite],
        client_suites: vec![suite],
        bridge_key: match suite {
            SuiteId::X25519MlKem768 => SignatureAlgorithm::MlDsa65,
            _ => SignatureAlgorithm::MlDsa87,
        },
        ..StackOptions::default()
    }
}

/// A user that sends a request, shuts its write side and reads a 5 MB reply gets all of
/// it; the backend sees the request and its EOF. User first.
#[tokio::test]
async fn a_half_closed_user_receives_the_whole_reply() {
    for suite in SuiteId::ALL {
        let mut t = Tunnel::open(suite_options(suite), None).await;
        let (mut user, mut backend) = t.take().await;
        let server = tokio::spawn(async move {
            let request = outcome(&mut backend).await;
            within(backend.write_all(&payload(BIG))).await.unwrap();
            request
        });
        user.write_all(b"request").await.unwrap();
        user.shutdown().await.unwrap();
        let (reply, end) = outcome(&mut user).await;
        assert!(reply == payload(BIG), "{suite:?}: {} bytes", reply.len());
        assert_eq!(end, None, "{suite:?}");
        assert_eq!(
            within(server).await.unwrap(),
            (b"request".to_vec(), None),
            "{suite:?}"
        );
        t.assert_clean().await;
    }
}

/// A backend that writes 5 MB and closes at once: the user, which never closes first,
/// gets every byte and an EOF. Backend first.
#[tokio::test]
async fn the_tail_of_a_reply_survives_a_backend_that_closes_after_writing() {
    let mut t = Tunnel::open(StackOptions::default(), None).await;
    let (mut user, mut backend) = t.take().await;
    let server = tokio::spawn(async move {
        within(backend.write_all(&payload(BIG))).await.unwrap();
    });
    let (reply, end) = outcome(&mut user).await;
    assert!(reply == payload(BIG), "{} bytes", reply.len());
    assert_eq!(end, None);
    within(server).await.unwrap();
    drop(user);
    t.assert_clean().await;
}

/// A backend that sends its reply and finishes while the user still sends: the reply and
/// its EOF arrive in the middle of the upload, which then arrives whole.
#[tokio::test]
async fn a_backend_that_finishes_first_still_receives_the_whole_upload() {
    let mut t = Tunnel::open(StackOptions::default(), None).await;
    let (mut user, mut backend) = t.take().await;
    let server = tokio::spawn(async move {
        let mut first = vec![0u8; 1000];
        within(backend.read_exact(&mut first)).await.unwrap();
        within(backend.write_all(b"early reply")).await.unwrap();
        backend.shutdown().await.unwrap();
        let (rest, end) = outcome(&mut backend).await;
        ([first, rest].concat(), end)
    });
    let upload = payload(BIG);
    within(user.write_all(&upload[..BIG / 2])).await.unwrap();
    assert_eq!(outcome(&mut user).await, (b"early reply".to_vec(), None));
    within(user.write_all(&upload[BIG / 2..])).await.unwrap();
    user.shutdown().await.unwrap();
    let (got, end) = within(server).await.unwrap();
    assert!(got == upload, "{} bytes", got.len());
    assert_eq!(end, None);
    t.assert_clean().await;
}

/// A backend that replies and closes for good while the user still sends: the user has
/// the whole reply and its EOF, and learns with a write error that nobody takes the rest.
/// Not a truncation on either end, nothing is counted.
#[tokio::test]
async fn a_user_that_sends_to_a_closed_backend_keeps_the_reply() {
    let mut t = Tunnel::open(StackOptions::default(), None).await;
    let (mut user, mut backend) = t.take().await;
    user.write_all(b"request").await.unwrap();
    let mut request = [0u8; 7];
    within(backend.read_exact(&mut request)).await.unwrap();
    within(backend.write_all(&payload(100_000))).await.unwrap();
    drop(backend);
    // The user sends before it reads the reply, until the bridge cannot deliver more.
    within(async {
        while t
            .logs
            .matching(&["error escribiendo al backend"])
            .is_empty()
        {
            let _ = user.write_all(b"more").await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let (reply, end) = outcome(&mut user).await;
    assert!(reply == payload(100_000), "{} bytes", reply.len());
    assert_eq!(end, None);
    t.logged(&["bridge left after its END"]).await;
    within(async {
        while user.write_all(b"more").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    t.logged(&["INFO", "sesion finalizada"]).await;
    t.assert_not_logged(&[
        BRIDGE_CLEAN,
        CLIENT_CLEAN,
        BRIDGE_TRUNCATED,
        CLIENT_TRUNCATED,
    ]);
    assert_eq!(t.counters(), (0, 0));
}

/// Both sides closing, in either order and without data, is a clean end.
#[tokio::test]
async fn closing_in_either_order_is_clean() {
    for user_first in [true, false] {
        let mut t = Tunnel::open(StackOptions::default(), None).await;
        let (user, backend) = t.take().await;
        let (first, mut second) = if user_first {
            (user, backend)
        } else {
            (backend, user)
        };
        drop(first);
        assert_eq!(outcome(&mut second).await, (vec![], None), "{user_first}");
        t.assert_not_logged(&[BRIDGE_CLEAN, CLIENT_CLEAN]);
        drop(second);
        t.assert_clean().await;
    }
}

/// The bridge keeps rotating its direction after the client's END; the client follows and
/// answers nothing, and the reply is whole.
#[tokio::test]
async fn the_bridge_rotates_after_the_client_finished() {
    let opts = StackOptions {
        key_rotation_interval: Some(Duration::from_millis(20)),
        ..StackOptions::default()
    };
    let mut t = Tunnel::open(opts, None).await;
    let (mut user, mut backend) = t.take().await;
    user.shutdown().await.unwrap();
    assert_eq!(outcome(&mut backend).await, (vec![], None));
    let rotations = |t: &Tunnel| t.stack.bridge_metrics.key_rotations_total.load(Relaxed);
    let before = rotations(&t);
    let server = tokio::spawn(async move {
        for chunk in payload(BIG).chunks(BIG / 40) {
            within(backend.write_all(chunk)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let (reply, end) = outcome(&mut user).await;
    assert!(reply == payload(BIG), "{} bytes", reply.len());
    assert_eq!(end, None);
    within(server).await.unwrap();
    assert!(
        rotations(&t) >= before + 2,
        "{} then {}",
        before,
        rotations(&t)
    );
    t.assert_clean().await;
}

// ── Idle half-closed sessions ──────────────────────────────────────────────────

const BRIDGE_IDLE: &str = "sesion medio cerrada sin actividad";
const CLIENT_IDLE: &str = "half-closed session idle";
const ENDED_BY_BRIDGE: &str = "assuming that the bridge ended the idle half-closed session";

/// A user that finished and a backend that keeps its connection open, after `reply` and
/// then silence. Returns once the user's connection was reset.
async fn idle_session(bridge_secs: u64, client_secs: u64, reply: &[u8]) -> Tunnel {
    let opts = StackOptions {
        bridge_idle_secs: Some(bridge_secs),
        client_idle_secs: Some(client_secs),
        ..StackOptions::default()
    };
    let mut t = Tunnel::open(opts, None).await;
    t.user.write_all(b"request").await.unwrap();
    t.user.shutdown().await.unwrap();
    let request = outcome(&mut t.backend).await;
    assert_eq!(request, (b"request".to_vec(), None));
    within(t.backend.write_all(reply)).await.unwrap();
    let end = outcome(&mut t.user).await;
    assert_eq!(end, (reply.to_vec(), Some(ErrorKind::ConnectionReset)));
    t
}

/// With the same limit on both sides, or a higher one on the client, the bridge ends the
/// session and says so: an idle end, never a truncation, on either side.
#[tokio::test]
async fn an_idle_session_is_ended_by_the_bridge_and_is_no_truncation() {
    for (bridge, client) in [(2, 2), (3, 2), (2, 3)] {
        for reply in [&b""[..], b"half a reply"] {
            let started = std::time::Instant::now();
            let t = idle_session(bridge, client, reply).await;
            let took = started.elapsed().as_secs_f32();
            assert!(took >= bridge as f32 && took < 15.0, "{took}");
            t.logged(&["WARN", BRIDGE_IDLE, "listener=tcp"]).await;
            // A client whose own limit has not passed cannot tell: it reports a cut.
            if client <= bridge {
                t.logged(&["INFO", ENDED_BY_BRIDGE]).await;
                t.assert_not_logged(&[CLIENT_TRUNCATED, "read frame from bridge failed"]);
            } else {
                t.logged(&["WARN", CLIENT_TRUNCATED]).await;
            }
            t.assert_not_logged(&[BRIDGE_TRUNCATED, CLIENT_IDLE, "reconnecting"]);
            assert_eq!(t.counters(), (0, 0), "{bridge} / {client}");
        }
    }
}

/// The backend finished first and then nobody sends: the bridge ends the idle session after
/// its own END. The user keeps its clean end, and the client, which cannot tell why, warns
/// that the bridge left.
#[tokio::test]
async fn an_idle_session_whose_backend_finished_first_keeps_the_clean_end() {
    let opts = StackOptions {
        bridge_idle_secs: Some(2),
        client_idle_secs: Some(2),
        ..StackOptions::default()
    };
    let mut t = Tunnel::open(opts, None).await;
    within(t.backend.write_all(b"whole reply")).await.unwrap();
    within(t.backend.shutdown()).await.unwrap();
    let end = outcome(&mut t.user).await;
    assert_eq!(end, (b"whole reply".to_vec(), None));

    // The backend has no END of the user.
    let end = outcome(&mut t.backend).await;
    assert_eq!(end, (vec![], Some(ErrorKind::ConnectionReset)));
    t.logged(&["WARN", BRIDGE_IDLE, "listener=tcp"]).await;
    t.logged(&["WARN", "bridge left after its END"]).await;
    t.logged(&["INFO", "session ended for"]).await;
    assert_eq!(outcome(&mut t.user).await, (vec![], None), "still clean");
    t.assert_not_logged(&[
        BRIDGE_TRUNCATED,
        CLIENT_TRUNCATED,
        CLIENT_IDLE,
        ENDED_BY_BRIDGE,
        "discarded",
    ]);
    assert_eq!(t.counters(), (0, 0));
}

/// The documented exception: a bridge limit higher than the client's plus its margin. The
/// client ends the session, and the bridge can only see a tunnel that was cut.
#[tokio::test]
async fn an_idle_session_ended_by_the_client_is_a_truncation_for_the_bridge() {
    let t = idle_session(600, 1, b"").await;
    t.logged(&["WARN", CLIENT_IDLE]).await;
    t.logged(&["WARN", BRIDGE_TRUNCATED, "listener=tcp"]).await;
    t.assert_not_logged(&[BRIDGE_IDLE, ENDED_BY_BRIDGE, CLIENT_TRUNCATED]);
    assert_eq!(t.counters(), (0, 1));
}

// ── Cut tunnels ────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
enum Direction {
    ToUser,
    ToBackend,
}

/// Where the proxy cuts: once `records` whole records and `extra` bytes of the next one
/// went through in `direction`.
#[derive(Clone, Copy, Debug)]
struct Cut {
    direction: Direction,
    records: usize,
    extra: usize,
}

/// Forwards one tunnel byte by byte and then cuts it: both of its connections close.
struct Proxy {
    addr: SocketAddr,
    target: Arc<OnceLock<SocketAddr>>,
    task: JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Proxy {
    async fn cutting(cut: Cut) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let target = Arc::new(OnceLock::new());
        let bridge_addr = Arc::clone(&target);
        let task = tokio::spawn(async move {
            let (mut client, _) = l.accept().await.unwrap();
            let mut bridge = TcpStream::connect(*bridge_addr.get().unwrap())
                .await
                .unwrap();
            let (cr, cw) = client.split();
            let (br, bw) = bridge.split();
            let limit = |d| (d == cut.direction).then_some((cut.records, cut.extra));
            tokio::select! {
                _ = forward(cr, bw, limit(Direction::ToBackend)) => {}
                _ = forward(br, cw, limit(Direction::ToUser)) => {}
            }
        });
        Self { addr, target, task }
    }
}

/// Copies until EOF, an error or `limit`: whole records after the handshake message, and
/// bytes of the next record.
async fn forward(
    mut from: tokio::net::tcp::ReadHalf<'_>,
    mut to: tokio::net::tcp::WriteHalf<'_>,
    limit: Option<(usize, usize)>,
) {
    let mut seen = Vec::new();
    let (mut frames, mut start, mut sent) = (0, 0, 0);
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        seen.extend_from_slice(&buf[..n]);
        let mut allowed = seen.len();
        if let Some((records, extra)) = limit {
            // Frame 0 is the hello: type, u32 length, body.
            while frames <= records {
                let rest = &seen[start..];
                let len = match (frames, rest.get(1..5)) {
                    (0, None) => None,
                    (0, Some(l)) => {
                        let l = 5 + u32::from_be_bytes(l.try_into().unwrap()) as usize;
                        (rest.len() >= l).then_some(l)
                    }
                    _ => complete_frame_len(rest, MAX_FRAME).unwrap(),
                };
                let Some(len) = len else { break };
                start += len;
                frames += 1;
            }
            // `start` is the end of the last whole frame allowed so far.
            if frames > records {
                allowed = allowed.min(start + extra);
                // Cut when there is more to forward, so the stream is not at rest.
                let cut = seen.len() > allowed;
                if to.write_all(&seen[sent..allowed]).await.is_err() || cut {
                    return;
                }
                sent = allowed;
                continue;
            }
        }
        if to.write_all(&seen[sent..allowed]).await.is_err() {
            return;
        }
        sent = allowed;
    }
}

/// The places of a cut: at the end of a record, inside a header and inside a body.
fn cuts(direction: Direction) -> impl Iterator<Item = Cut> {
    [(8, 0), (8, 3), (8, 200), (0, 0)]
        .into_iter()
        .map(move |(records, extra)| Cut {
            direction,
            records,
            extra,
        })
}

/// The tunnel cut in the middle of a reply: the user gets a prefix and an error, never a
/// clean EOF; the client logs a truncation; the bridge, which had no END either, counts
/// one and resets the backend.
#[tokio::test]
async fn a_tunnel_cut_during_a_reply_is_an_error_for_the_user() {
    for cut in cuts(Direction::ToUser) {
        let proxy = Proxy::cutting(cut).await;
        let mut t = Tunnel::open(StackOptions::default(), Some(&proxy)).await;
        let (mut user, mut backend) = t.take().await;
        let server = tokio::spawn(async move {
            let _ = within(backend.write_all(&payload(BIG))).await;
            outcome(&mut backend).await
        });
        let (got, end) = outcome(&mut user).await;
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "{cut:?}");
        assert!(payload(BIG).starts_with(&got) && got.len() < BIG, "{cut:?}");
        assert_eq!(got.is_empty(), cut.records == 0, "{cut:?}");
        t.logged(&["WARN", CLIENT_TRUNCATED]).await;
        t.logged(&["WARN", BRIDGE_TRUNCATED, "listener=tcp"]).await;
        t.assert_not_logged(&[BRIDGE_CLEAN, CLIENT_CLEAN]);
        assert_eq!(t.counters(), (0, 1), "{cut:?}");
        // The write error consumes the reset, so the read after it may say nothing.
        assert!(within(server).await.unwrap().0.is_empty());
    }
}

/// The same with a user that had finished: the bridge has the user's END, but its own
/// never went out, so both ends report a truncation.
#[tokio::test]
async fn a_tunnel_cut_during_the_reply_to_a_half_closed_user_is_an_error_too() {
    for cut in cuts(Direction::ToUser) {
        let proxy = Proxy::cutting(cut).await;
        let mut t = Tunnel::open(StackOptions::default(), Some(&proxy)).await;
        let (mut user, mut backend) = t.take().await;
        user.write_all(b"request").await.unwrap();
        user.shutdown().await.unwrap();
        assert_eq!(outcome(&mut backend).await, (b"request".to_vec(), None));
        let server = tokio::spawn(async move {
            let _ = within(backend.write_all(&payload(BIG))).await;
        });
        let (got, end) = outcome(&mut user).await;
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "{cut:?}");
        assert!(payload(BIG).starts_with(&got) && got.len() < BIG, "{cut:?}");
        t.logged(&["WARN", CLIENT_TRUNCATED]).await;
        t.logged(&["WARN", BRIDGE_TRUNCATED, "listener=tcp"]).await;
        t.assert_not_logged(&[BRIDGE_CLEAN, CLIENT_CLEAN]);
        assert_eq!(t.counters(), (0, 1), "{cut:?}");
        within(server).await.unwrap();
    }
}

/// The tunnel cut in the middle of an upload: the backend gets a prefix and an error,
/// never a clean EOF, and so does the user.
#[tokio::test]
async fn a_tunnel_cut_during_an_upload_is_an_error_for_the_backend() {
    for cut in cuts(Direction::ToBackend) {
        // Record 0 of this direction is the client's key confirmation.
        let cut = Cut {
            records: cut.records + 1,
            ..cut
        };
        let proxy = Proxy::cutting(cut).await;
        let mut t = Tunnel::open(StackOptions::default(), Some(&proxy)).await;
        let (mut user, mut backend) = t.take().await;
        let sender = tokio::spawn(async move {
            let _ = within(user.write_all(&payload(BIG))).await;
            let (got, end) = outcome(&mut user).await;
            assert!(got.is_empty());
            end
        });
        let (got, end) = outcome(&mut backend).await;
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "{cut:?}");
        assert!(payload(BIG).starts_with(&got) && got.len() < BIG, "{cut:?}");
        assert_eq!(got.is_empty(), cut.records == 1, "{cut:?}");
        t.logged(&["WARN", CLIENT_TRUNCATED]).await;
        t.logged(&["WARN", BRIDGE_TRUNCATED, "listener=tcp"]).await;
        t.assert_not_logged(&[BRIDGE_CLEAN, CLIENT_CLEAN]);
        assert_eq!(t.counters(), (0, 1), "{cut:?}");
        within(sender).await.unwrap();
    }
}

/// A cut between the bridge and the backend. A FIN from the backend is an ordinary close:
/// nobody can tell it from a finished reply, and the user gets a clean EOF. A reset is
/// not: the bridge sends no END, the user gets an error after what had arrived, the client
/// logs a truncation and the bridge, whose tunnel was fine, counts none.
#[tokio::test]
async fn a_cut_between_bridge_and_backend_reaches_the_user() {
    for reset in [false, true] {
        let mut t = Tunnel::open(StackOptions::default(), None).await;
        let (mut user, mut backend) = t.take().await;
        within(backend.write_all(b"partial")).await.unwrap();
        let mut got = [0u8; 7];
        within(user.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"partial");
        if reset {
            backend.set_zero_linger().unwrap();
        }
        drop(backend);
        let (rest, end) = outcome(&mut user).await;
        assert!(rest.is_empty());
        drop(user);
        if reset {
            assert_eq!(end, Some(ErrorKind::ConnectionReset));
            t.logged(&["WARN", CLIENT_TRUNCATED]).await;
            t.logged(&["WARN", "error leyendo del backend"]).await;
            t.logged(&["INFO", "sesion finalizada"]).await;
            t.assert_not_logged(&[BRIDGE_CLEAN, CLIENT_CLEAN, BRIDGE_TRUNCATED]);
            assert_eq!(t.counters(), (0, 0));
        } else {
            assert_eq!(end, None);
            t.assert_clean().await;
        }
    }
}
