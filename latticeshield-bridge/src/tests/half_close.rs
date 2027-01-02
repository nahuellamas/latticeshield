//! Half-close through the tunnel with the END record, and tunnels that end without it
//! (T4.3g2). The test plays the native client (`Established`) and the backend.

use super::*;
use std::io::ErrorKind;
use std::sync::atomic::Ordering::Relaxed;

const CLEAN: &str = "sesion finalizada: los dos sentidos terminaron con END";
const TRUNCATED: &str = "sesion truncada";
const LIMIT: Duration = Duration::from_secs(20);

async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(LIMIT, f).await.expect("timed out")
}

/// One bridge session between a test client and a test backend.
struct Session {
    est: Established,
    client: TcpStream,
    backend: TcpStream,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    metrics: Arc<MetricsState>,
    logs: LogBuf,
    _guard: tracing::subscriber::DefaultGuard,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Session {
    async fn start(half_close: bool, rotation: Option<Duration>) -> Self {
        Self::start_with(half_close, |cfg| {
            if let Some(every) = rotation {
                cfg.key_rotation_enabled = true;
                cfg.key_rotation_interval = every;
            }
        })
        .await
    }

    async fn start_with(half_close: bool, configure: impl FnOnce(&mut ValidConfig)) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let limit = crate::session::DRAIN_STALL_LIMIT;
        Self::start_on(l, half_close, limit, configure).await
    }

    /// `l`: where the backend listens.
    async fn start_on(
        l: TcpListener,
        half_close: bool,
        drain_stall_limit: Duration,
        configure: impl FnOnce(&mut ValidConfig),
    ) -> Self {
        let (logs, _guard) = capture_logs();
        let identity = test_identity();
        let mut cfg = test_config(l.local_addr().unwrap());
        configure(&mut cfg);
        let mut ctx = ctx_for(&identity, None, &cfg);
        ctx.half_close = half_close;
        ctx.drain_stall_limit = drain_stall_limit;
        let metrics = Arc::clone(&ctx.metrics_state);
        let max_frame_size = cfg.max_frame_size;
        let (addr, task) = spawn_bridge_session(ctx, cfg).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let vk = identity.verifying_key.clone();
        let hs = ClientConfig::new(DEFAULT_ALLOWED_SUITES.to_vec(), vk, None).unwrap();
        let est = within(transport::client_handshake(
            &mut client,
            &hs,
            &mut OsRng,
            max_frame_size,
        ))
        .await
        .expect("v2 handshake");
        let (backend, _) = within(l.accept()).await.unwrap();
        Self {
            est,
            client,
            backend,
            task,
            metrics,
            logs,
            _guard,
        }
    }

    async fn send(&mut self, data: &[u8]) {
        for chunk in data.chunks(BULK_CHUNK) {
            within(self.est.channel.write_frame(&mut self.client, chunk))
                .await
                .unwrap();
        }
    }

    async fn send_end(&mut self) {
        within(self.est.channel.send_end(&mut self.client))
            .await
            .unwrap();
    }

    /// Data up to the bridge's END, and the rotations seen (answered when owed).
    async fn recv_to_end(&mut self) -> (Vec<u8>, usize) {
        let (mut data, mut rotations) = (Vec::new(), 0);
        loop {
            match read_with_deadline(&mut self.est, &mut self.client)
                .await
                .unwrap()
            {
                FrameResult::Data(d) => data.extend_from_slice(&d),
                FrameResult::End => return (data, rotations),
                FrameResult::KeyRotate(_) => {
                    rotations += 1;
                    if self.est.channel.send_epoch_behind() {
                        let mut salt = [0u8; 32];
                        OsRng.fill_bytes(&mut salt);
                        within(self.est.channel.send_key_rotate(&mut self.client, &salt))
                            .await
                            .unwrap();
                    }
                }
            }
        }
    }

    /// `n` bytes at the backend.
    async fn at_backend(&mut self, n: usize) -> Vec<u8> {
        let mut got = vec![0u8; n];
        within(self.backend.read_exact(&mut got)).await.unwrap();
        got
    }

    /// Waits for the session; `(channel errors, truncated sessions)`.
    async fn finish(&mut self) -> (u64, u64) {
        within(&mut self.task).await.unwrap().unwrap();
        (
            self.metrics.channel_errors_total.load(Relaxed),
            self.metrics.truncated_sessions_total.load(Relaxed),
        )
    }

    fn stalled(&self) -> u64 {
        self.metrics.stalled_sessions_total.load(Relaxed)
    }

    fn lines(&self, what: &str) -> Vec<String> {
        let text = self.logs.text();
        text.lines()
            .filter(|l| l.contains(what))
            .map(str::to_string)
            .collect()
    }

    /// The session ended with both ENDs: one clean line naming the listener, nothing
    /// counted, no truncation.
    async fn assert_clean(&mut self) {
        assert_eq!(self.finish().await, (0, 0));
        assert_eq!(self.stalled(), 0);
        let clean = self.lines(CLEAN);
        assert_eq!(clean.len(), 1, "{}", self.logs.text());
        assert!(clean[0].contains("INFO") && clean[0].contains("listener=tcp"));
        assert!(self.lines(TRUNCATED).is_empty());
        // The bridge closed the tunnel and sent nothing after its END.
        assert_eq!(outcome(&mut self.client).await, (vec![], None));
    }

    /// The session ended without both ENDs and without a truncation.
    async fn assert_not_truncated(&mut self, channel_errors: u64) {
        assert_eq!(self.finish().await, (channel_errors, 0));
        assert_eq!(self.stalled(), 0);
        assert!(self.lines(TRUNCATED).is_empty(), "{}", self.logs.text());
        assert!(self.lines(CLEAN).is_empty(), "{}", self.logs.text());
    }
}

/// Everything read until the stream ends, and the error that ended it (`None`: EOF).
async fn outcome(stream: &mut TcpStream) -> (Vec<u8>, Option<ErrorKind>) {
    let mut got = Vec::new();
    let end = within(stream.read_to_end(&mut got)).await;
    (got, end.err().map(|e| e.kind()))
}

fn reset(stream: TcpStream) {
    stream.set_zero_linger().unwrap();
}

/// Moves a stream out of the session, leaving an unrelated one in its place.
async fn take(stream: &mut TcpStream) -> TcpStream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    std::mem::replace(stream, other)
}

/// Rule 1: at the backend's EOF the client gets every byte, then one END, and the other
/// direction goes on. Rule 3 with the backend first.
#[tokio::test]
async fn backend_eof_reaches_the_client_as_an_end_and_the_client_goes_on_sending() {
    let mut s = Session::start(true, None).await;
    let reply = random_bytes(300_000);
    within(s.backend.write_all(&reply)).await.unwrap();
    within(s.backend.shutdown()).await.unwrap();
    assert!(s.recv_to_end().await.0 == reply);

    let upload = random_bytes(200_000);
    s.send(&upload).await;
    assert!(s.at_backend(upload.len()).await == upload);
    assert!(!s.task.is_finished());
    s.send_end().await;
    assert_eq!(outcome(&mut s.backend).await, (vec![], None));
    s.assert_clean().await;
}

/// Rule 2: the client's END reaches the backend as an EOF after every byte, and the
/// backend can still reply. Rule 3 with the client first.
#[tokio::test]
async fn client_end_reaches_the_backend_as_an_eof_and_the_reply_still_arrives() {
    let mut s = Session::start(true, None).await;
    let request = random_bytes(200_000);
    s.send(&request).await;
    s.send_end().await;
    let (got, end) = outcome(&mut s.backend).await;
    assert!(got == request);
    assert_eq!(end, None);

    let reply = random_bytes(300_000);
    let mut backend = take(&mut s.backend).await;
    let sent = reply.clone();
    let writer = tokio::spawn(async move { backend.write_all(&sent).await.unwrap() });
    assert!(s.recv_to_end().await.0 == reply);
    within(writer).await.unwrap();
    s.assert_clean().await;
}

/// How the tunnel ends without the client's END.
#[derive(Clone, Copy, Debug)]
enum Cut {
    Boundary,
    MidRecord,
    Reset,
}

/// Rule 4: the backend gets the verified bytes and then a reset, never a clean EOF; the
/// session is logged with its listener and counted once, not as a channel error.
#[tokio::test]
async fn a_tunnel_that_ends_without_end_is_a_truncation() {
    for cut in [Cut::Boundary, Cut::MidRecord, Cut::Reset] {
        let mut s = Session::start(true, None).await;
        let sent = random_bytes(3 * BULK_CHUNK);
        s.send(&sent).await;
        let got = s.at_backend(1000).await;
        let mut half = Vec::new();
        s.est
            .channel
            .seal_frame(b"never verified", &mut half)
            .unwrap();
        let mut client = take(&mut s.client).await;
        let mut rest = Vec::new();
        match cut {
            Cut::Boundary => drop(client),
            Cut::MidRecord => {
                within(client.write_all(&half[..half.len() - 1]))
                    .await
                    .unwrap();
                drop(client);
            }
            Cut::Reset => {
                rest = s.at_backend(sent.len() - 1000).await;
                reset(client);
            }
        }
        let (tail, end) = outcome(&mut s.backend).await;
        rest.extend(tail);
        assert!([got, rest].concat() == sent, "{cut:?}");
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "{cut:?}");
        assert_eq!(s.finish().await, (0, 1), "{cut:?}");
        let lines = s.lines(TRUNCATED);
        assert_eq!(lines.len(), 1, "{cut:?}: {}", s.logs.text());
        assert!(lines[0].contains("WARN") && lines[0].contains("listener=tcp"));
        assert!(s.lines(CLEAN).is_empty(), "{cut:?}");
    }
}

/// The new counter is on the metrics page.
#[tokio::test]
async fn a_truncation_is_counted_on_the_metrics_page() {
    // A recorder of this test's own: the sessions of other tests are not in it.
    let recorder = PrometheusBuilder::new().build_recorder();
    let page = recorder.handle();
    let _local = metrics::set_default_local_recorder(&recorder);
    let mut s = Session::start(true, None).await;
    within(s.client.shutdown()).await.unwrap();
    assert_eq!(s.finish().await, (0, 1));
    let counted = metric_value(&page.render(), crate::metrics::TRUNCATED_SESSIONS);
    assert_eq!(counted, 1.0);
}

/// Rule 7: the drain is bounded. After a backend reset the bridge waits for the client to
/// close the tunnel, but not for ever.
#[tokio::test]
async fn a_client_that_never_closes_does_not_hold_a_dead_session() {
    let mut s = Session::start(true, None).await;
    reset(take(&mut s.backend).await);
    // LIMIT is above the bridge's bound on that wait (10 s).
    s.assert_not_truncated(0).await;
    assert_eq!(outcome(&mut s.client).await, (vec![], None));
}

/// The client finished its direction and left before the backend finished: the backend
/// has the whole request and its EOF, but the reply was cut, which is a truncation.
#[tokio::test]
async fn a_client_that_leaves_before_the_backend_finished_is_a_truncation() {
    let mut s = Session::start(true, None).await;
    s.send(b"request").await;
    s.send_end().await;
    assert_eq!(outcome(&mut s.backend).await, (b"request".to_vec(), None));
    within(s.client.shutdown()).await.unwrap();
    assert_eq!(s.finish().await, (0, 1));
    let lines = s.lines(TRUNCATED);
    assert_eq!(lines.len(), 1, "{}", s.logs.text());
    assert!(lines[0].contains("WARN") && lines[0].contains("listener=tcp"));
    assert!(s.lines(CLEAN).is_empty());
}

/// The backend never gets a clean EOF without the client's END, not even when the session
/// itself is dropped (the bridge stops); after the END it has one.
#[tokio::test]
async fn a_dropped_session_resets_the_backend_unless_the_client_finished() {
    for finished in [false, true] {
        let mut s = Session::start(true, None).await;
        s.send(b"request").await;
        if finished {
            s.send_end().await;
        }
        assert_eq!(s.at_backend(7).await, b"request");
        if finished {
            assert_eq!(outcome(&mut s.backend).await, (vec![], None));
        }
        s.task.abort();
        let want = (!finished).then_some(ErrorKind::ConnectionReset);
        assert_eq!(outcome(&mut s.backend).await, (vec![], want), "{finished}");
    }
}

/// Rule 4 with a slow backend (4 KB every 5 ms): it reads every verified byte and then
/// the error, 100 times out of 100.
#[test]
fn a_slow_backend_reads_every_verified_byte_before_the_reset() {
    let run = || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut results = Vec::new();
            for _ in 0..10 {
                let mut s = Session::start(true, None).await;
                let sent = random_bytes(1_000_000);
                let mut backend = take(&mut s.backend).await;
                let reader = tokio::spawn(async move { slowly(&mut backend).await });
                s.send(&sent).await;
                drop(take(&mut s.client).await);
                let (got, end) = within(reader).await.unwrap();
                assert!(sent.starts_with(&got));
                results.push((sent.len() - got.len(), end));
                assert_eq!(s.finish().await, (0, 1));
            }
            results
        })
    };
    let threads: Vec<_> = (0..10).map(|_| std::thread::spawn(run)).collect();
    let results: Vec<_> = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    let bad: Vec<_> = results
        .iter()
        .filter(|r| **r != (0, Some(ErrorKind::ConnectionReset)))
        .collect();
    assert_eq!(results.len(), 100);
    assert!(bad.is_empty(), "{} (bytes lost, end): {bad:?}", bad.len());
}

/// The same backend, which had finished its own direction, with a complete upload: every
/// byte and a clean end, although the session is over long before it reads them.
#[tokio::test]
async fn a_slow_backend_reads_a_complete_upload_and_a_clean_end() {
    let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = 0).await;
    within(s.backend.shutdown()).await.unwrap();
    s.recv_to_end().await;
    let upload = random_bytes(1_000_000);
    let mut backend = take(&mut s.backend).await;
    let reader = tokio::spawn(async move { slowly(&mut backend).await });
    s.send(&upload).await;
    s.send_end().await;
    s.assert_clean().await;
    let (got, end) = within(reader).await.unwrap();
    assert!(got == upload, "{} bytes", got.len());
    assert_eq!(end, None);
}

/// The limit of these tests on a plain side that accepts nothing.
const STALL: Duration = Duration::from_secs(2);

/// Nobody sets the limit in production: this is the one that applies.
#[test]
fn the_production_stall_limit_is_ten_minutes() {
    let limit = crate::session::DRAIN_STALL_LIMIT;
    assert_eq!(limit, Duration::from_secs(600));
}

/// A session without the idle limit whose backend finished and reads nothing of an upload of
/// one record of `len` bytes. What the kernel does not take waits in the bridge, which sees
/// what comes next: with `complete` an END, otherwise the end of the tunnel.
///
/// Only the backend's receive buffer can be fixed: the connection is opened by the bridge,
/// and the send buffer grows by itself. So the record has to be larger than what the kernel
/// can take, and then it does not matter how much that is.
async fn session_with_unread_tail(
    len: usize,
    complete: bool,
    stall: Duration,
) -> (Session, Vec<u8>) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let mut s = Session::start_on(listener, true, stall, |c| {
        c.half_close_idle_timeout_secs = 0;
        c.max_frame_size = len;
    })
    .await;
    within(s.backend.shutdown()).await.unwrap();
    s.recv_to_end().await;
    let upload = random_bytes(len);
    within(s.est.channel.write_frame(&mut s.client, &upload))
        .await
        .unwrap();
    if complete {
        s.send_end().await;
    } else {
        drop(take(&mut s.client).await);
    }
    (s, upload)
}

/// Without the idle limit: a backend that accepts nothing of what is left when both
/// directions have finished, or when the tunnel was cut, holds the session for the stall
/// limit and no longer. That is counted on its own, never as a truncation.
#[tokio::test]
async fn a_backend_that_stops_reading_a_complete_upload_does_not_hold_the_session() {
    for complete in [true, false] {
        // A recorder of this test's own: the sessions of other tests are not in it.
        let recorder = PrometheusBuilder::new().build_recorder();
        let page = recorder.handle();
        let _local = metrics::set_default_local_recorder(&recorder);
        let (mut s, upload) = session_with_unread_tail(8 << 20, complete, STALL).await;
        let started = tokio::time::Instant::now();
        assert_eq!(s.finish().await, (0, 0), "{}", s.logs.text());
        let took = started.elapsed();
        assert!(
            took > STALL / 2 && took < Duration::from_secs(15),
            "{complete}: {took:?}\n{}",
            s.logs.text()
        );
        assert_eq!(s.stalled(), 1);
        let counted = metric_value(&page.render(), "latticeshield_stalled_sessions_total");
        assert_eq!(counted, 1.0);
        let lines = s.lines("sesion cortada: el backend no acepta datos hace 2s");
        assert_eq!(lines.len(), 1, "{}", s.logs.text());
        assert!(lines[0].contains("WARN") && lines[0].contains("listener=tcp"));
        assert!(s.lines(CLEAN).is_empty() && s.lines(TRUNCATED).is_empty());
        let (got, end) = outcome(&mut s.backend).await;
        assert!(upload.starts_with(&got) && got.len() < upload.len());
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "never a clean end");
    }
}

/// A backend that reads `rate` bytes per second gets a complete upload and a clean end with
/// the limit of production, although its kernel accepts nothing for a long time.
async fn a_slow_backend_gets_everything(rate: usize) {
    let limit = crate::session::DRAIN_STALL_LIMIT;
    let (mut s, upload) = session_with_unread_tail(768 << 10, true, limit).await;
    let mut read = 0;
    while !s.task.is_finished() {
        let n = (rate / 10).min(upload.len() - read);
        assert!(s.at_backend(n).await == upload[read..read + n]);
        read += n;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(s.at_backend(upload.len() - read).await == upload[read..]);
    assert_eq!(outcome(&mut s.backend).await, (vec![], None));
    s.assert_clean().await;
}

#[tokio::test]
async fn a_backend_that_reads_20_kb_per_second_gets_a_complete_upload() {
    a_slow_backend_gets_everything(20_000).await;
}

#[tokio::test]
#[ignore = "takes about five minutes on macOS"]
async fn a_backend_that_reads_1_kb_per_second_gets_a_complete_upload() {
    a_slow_backend_gets_everything(1_000).await;
}

/// Both directions finished, and a client that does not take the bridge's END: the tunnel
/// ends at the stall limit before our END was written, which is a truncation. The backend,
/// which has the whole request, had its clean end before.
#[tokio::test]
async fn a_client_that_does_not_take_the_end_is_a_truncation_at_the_stall_limit() {
    const TUNNEL: usize = 4096;
    let (logs, _guard) = capture_logs();
    let identity = test_identity();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = test_config(l.local_addr().unwrap());
    cfg.half_close_idle_timeout_secs = 0;
    let mut ctx = ctx_for(&identity, None, &cfg);
    ctx.drain_stall_limit = STALL;
    let counters = Arc::clone(&ctx.metrics_state);
    // A tunnel in memory holds exactly this much.
    let (mut client, bridge_side) = tokio::io::duplex(TUNNEL);
    let peer = "127.0.0.1:1".parse().unwrap();
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(crate::session::handle(
        bridge_side,
        peer,
        ctx,
        cfg,
        shutdown_rx,
    ));
    let mut est = v2_connect(&mut client, &identity.verifying_key, None).await;
    let (mut backend, _) = within(l.accept()).await.unwrap();

    // An empty record has the size that every record adds to its data.
    let mut wire = Vec::new();
    est.channel.seal_frame(b"", &mut wire).unwrap();
    let overhead = wire.len();
    est.channel.seal_frame(b"request", &mut wire).unwrap();
    est.channel.seal_end(&mut wire).unwrap();
    within(client.write_all(&wire)).await.unwrap();
    assert_eq!(outcome(&mut backend).await, (b"request".to_vec(), None));
    // The reply fills the tunnel, so the END has no room.
    let reply = random_bytes(TUNNEL - overhead);
    within(backend.write_all(&reply)).await.unwrap();
    within(backend.shutdown()).await.unwrap();
    let started = tokio::time::Instant::now();
    within(task).await.unwrap().unwrap();
    let took = started.elapsed();
    assert!(
        took > STALL / 2 && took < Duration::from_secs(15),
        "{took:?}"
    );

    let text = logs.text();
    let lines: Vec<_> = text.lines().filter(|l| l.contains(TRUNCATED)).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("WARN") && lines[0].contains("listener=tcp"));
    assert!(lines[0].contains("(el cliente no acepta datos hace 2s)"));
    assert!(!text.contains(CLEAN), "{text}");
    assert_eq!(counters.truncated_sessions_total.load(Relaxed), 1);
    assert_eq!(counters.stalled_sessions_total.load(Relaxed), 0);
    assert_eq!(counters.channel_errors_total.load(Relaxed), 0);
    // A client that reads at last finds the reply and no END.
    let got = read_with_deadline(&mut est, &mut client).await;
    assert!(data_of(got.unwrap()) == reply);
    assert!(read_with_deadline(&mut est, &mut client).await.is_err());
}

/// Reads 4 KB every 5 ms until the stream ends.
async fn slowly(stream: &mut TcpStream) -> (Vec<u8>, Option<ErrorKind>) {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => return (got, None),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => return (got, Some(e.kind())),
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

const IDLE: &str = "sesion medio cerrada sin actividad";

impl Session {
    /// The session ended by the idle limit: one line with its listener, not counted.
    async fn assert_idle_end(&mut self) {
        self.assert_not_truncated(0).await;
        let lines = self.lines(IDLE);
        assert_eq!(lines.len(), 1, "{}", self.logs.text());
        assert!(lines[0].contains("WARN") && lines[0].contains("listener=tcp"));
    }
}

/// The idle limit with one finished direction: whichever side finished, the session ends
/// after the limit, with a reset for a backend that has no END.
#[tokio::test]
async fn a_half_closed_session_without_bytes_ends_at_the_idle_limit() {
    let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = 1).await;
    // Taken before the direction finishes, so the limit cannot have started earlier.
    let finished = tokio::time::Instant::now();
    within(s.backend.shutdown()).await.unwrap();
    s.recv_to_end().await;
    let end = (vec![], Some(ErrorKind::ConnectionReset));
    assert_eq!(outcome(&mut s.backend).await, end);
    let took = finished.elapsed();
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_secs(8),
        "{took:?}"
    );
    s.assert_idle_end().await;

    let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = 1).await;
    s.send_end().await;
    assert_eq!(outcome(&mut s.backend).await, (vec![], None));
    s.assert_idle_end().await;
    let end = read_with_deadline(&mut s.est, &mut s.client).await;
    assert!(end.is_err(), "no END for a backend that did not finish");
}

/// Any byte in either direction restarts the limit.
#[tokio::test]
async fn bytes_in_either_direction_keep_a_half_closed_session_open() {
    for client_finished in [true, false] {
        let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = 1).await;
        if client_finished {
            s.send_end().await;
        } else {
            within(s.backend.shutdown()).await.unwrap();
        }
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if client_finished {
                within(s.backend.write_all(b"x")).await.unwrap();
            } else {
                s.send(b"x").await;
            }
        }
        if client_finished {
            within(s.backend.shutdown()).await.unwrap();
        } else {
            s.send_end().await;
        }
        s.recv_to_end().await;
        s.assert_clean().await;
    }
}

/// Key rotations are not activity, whichever side rotates: the session ends as if there
/// were none.
#[tokio::test]
async fn rotations_do_not_keep_a_half_closed_session_open() {
    // The client finished: the bridge rotates every second.
    let mut s = Session::start_with(true, |c| {
        c.half_close_idle_timeout_secs = 2;
        c.key_rotation_enabled = true;
        c.key_rotation_interval = Duration::from_secs(1);
    })
    .await;
    // Taken before the direction finishes, so the limit cannot have started earlier.
    let finished = tokio::time::Instant::now();
    s.send_end().await;
    s.assert_idle_end().await;
    let took = finished.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(8),
        "{took:?}"
    );
    assert!(s.metrics.key_rotations_total.load(Relaxed) >= 1);

    // The backend finished: the client rotates twice a second.
    let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = 2).await;
    let finished = tokio::time::Instant::now();
    within(s.backend.shutdown()).await.unwrap();
    s.recv_to_end().await;
    while !s.task.is_finished() && finished.elapsed() < LIMIT / 2 {
        let rotation = s.est.channel.send_key_rotate(&mut s.client, &[7; 32]);
        let _ = within(rotation).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let took = finished.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(8),
        "{took:?}"
    );
    s.assert_idle_end().await;
}

/// The limit counts from the moment a direction finishes, not from the last byte of a
/// session that was open and silent before.
#[tokio::test]
async fn the_idle_limit_starts_when_a_direction_finishes() {
    for client_finishes in [true, false] {
        let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = 2).await;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        if client_finishes {
            s.send_end().await;
        } else {
            within(s.backend.shutdown()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        if client_finishes {
            within(s.backend.shutdown()).await.unwrap();
        } else {
            s.send_end().await;
        }
        s.recv_to_end().await;
        s.assert_clean().await;
    }
}

/// The limit does not apply while both directions are open, and 0 disables it.
#[tokio::test]
async fn the_idle_limit_needs_a_finished_direction_and_a_value() {
    for (limit, half_closed) in [(1, false), (0, true)] {
        let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = limit).await;
        if half_closed {
            s.send_end().await;
        }
        tokio::time::sleep(Duration::from_millis(2500)).await;
        within(s.backend.write_all(b"reply")).await.unwrap();
        within(s.backend.shutdown()).await.unwrap();
        assert_eq!(s.recv_to_end().await.0, b"reply");
        if !half_closed {
            s.send_end().await;
        }
        s.assert_clean().await;
    }
}

/// A write that the client does not take is no progress.
#[tokio::test]
async fn a_stalled_write_counts_as_idle() {
    let mut s = Session::start_with(true, |c| c.half_close_idle_timeout_secs = 1).await;
    s.send_end().await;
    let mut backend = take(&mut s.backend).await;
    let writer = tokio::spawn(async move { backend.write_all(&vec![7; 32 << 20]).await });
    s.assert_idle_end().await;
    assert!(within(writer).await.unwrap().is_err());
}

/// Rule 5: any byte after the client's END, a valid record or not, is a protocol error.
#[tokio::test]
async fn anything_after_the_client_end_is_a_protocol_error() {
    for tail in ["END again", "one byte of a DATA", "unknown type"] {
        let mut s = Session::start(true, None).await;
        let mut wire = Vec::new();
        s.est.channel.seal_frame(b"last", &mut wire).unwrap();
        let data = wire.len();
        s.est.channel.seal_end(&mut wire).unwrap();
        match tail {
            "END again" => wire.extend_from_within(data..),
            "one byte of a DATA" => wire.push(0x01),
            _ => wire.push(0x05),
        }
        within(s.client.write_all(&wire)).await.unwrap();
        assert_eq!(outcome(&mut s.backend).await.0, b"last", "{tail}");
        s.assert_not_truncated(1).await;
        let lines = s.lines("error leyendo frame del cliente");
        assert_eq!(lines.len(), 1, "{tail}: {}", s.logs.text());
        assert!(lines[0].contains("receive direction finished"));
        // No END for the client: its stream did not complete.
        let end = read_with_deadline(&mut s.est, &mut s.client).await;
        assert!(end.is_err(), "{tail}: {end:?}");
    }
}

/// Rule 5: a record that breaks the record rules ends the backend connection with a
/// reset, not with an EOF.
#[tokio::test]
async fn a_record_that_breaks_the_rules_resets_the_backend() {
    for what in ["forged END", "END after a gap", "DATA after a gap"] {
        let mut s = Session::start(true, None).await;
        s.send(b"good").await;
        let mut wire = Vec::new();
        if what != "forged END" {
            s.est
                .channel
                .seal_frame(b"dropped", &mut Vec::new())
                .unwrap();
        }
        if what == "DATA after a gap" {
            s.est.channel.seal_frame(b"late", &mut wire).unwrap();
        } else {
            s.est.channel.seal_end(&mut wire).unwrap();
        }
        if what == "forged END" {
            wire[28] ^= 1;
        }
        within(s.client.write_all(&wire)).await.unwrap();
        let want = (b"good".to_vec(), Some(ErrorKind::ConnectionReset));
        assert_eq!(outcome(&mut s.backend).await, want, "{what}");
        s.assert_not_truncated(1).await;
    }
}

/// Rule 6: after its END the bridge neither rotates by time nor answers a rotation of
/// the client, whose records keep arriving.
#[tokio::test]
async fn after_its_end_the_bridge_neither_rotates_nor_answers_a_rotation() {
    let mut s = Session::start(true, Some(Duration::from_millis(30))).await;
    // Rotations before the END are answered as always.
    tokio::time::sleep(Duration::from_millis(100)).await;
    within(s.backend.shutdown()).await.unwrap();
    assert!(s.recv_to_end().await.1 >= 1);
    let rotations = s.metrics.key_rotations_total.load(Relaxed);

    let mut wire = Vec::new();
    s.est.channel.seal_key_rotate(&[7; 32], &mut wire).unwrap();
    s.est.channel.seal_frame(b"rekeyed", &mut wire).unwrap();
    within(s.client.write_all(&wire)).await.unwrap();
    assert_eq!(s.at_backend(7).await, b"rekeyed");
    let quiet = tokio::time::timeout(Duration::from_millis(200), s.client.read_u8()).await;
    assert!(quiet.is_err(), "the bridge sent something after its END");
    assert_eq!(s.metrics.key_rotations_total.load(Relaxed), rotations);
    s.send_end().await;
    s.assert_clean().await;
}

/// Rule 6: a bridge whose client finished still rotates its own direction, and the
/// client owes no answer.
#[tokio::test]
async fn after_the_client_end_the_bridge_still_rotates() {
    let mut s = Session::start(true, Some(Duration::from_millis(30))).await;
    s.send_end().await;
    assert_eq!(outcome(&mut s.backend).await, (vec![], None));
    let before = s.metrics.key_rotations_total.load(Relaxed);
    for i in 0..5u8 {
        within(s.backend.write_all(&[i; 10])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    within(s.backend.shutdown()).await.unwrap();
    let (data, rotations) = s.recv_to_end().await;
    assert_eq!(data, (0..5u8).flat_map(|i| [i; 10]).collect::<Vec<_>>());
    let after = s.metrics.key_rotations_total.load(Relaxed);
    assert!(rotations as u64 == after && after >= before + 2);
    s.assert_clean().await;
}

/// Rule 8: a backend that resets ends the tunnel without an END, after what it sent, and
/// is not a truncation of the tunnel.
#[tokio::test]
async fn a_backend_reset_ends_the_tunnel_without_an_end() {
    let mut s = Session::start(true, None).await;
    within(s.backend.write_all(b"partial")).await.unwrap();
    let first = read_with_deadline(&mut s.est, &mut s.client).await;
    assert_eq!(data_of(first.unwrap()), b"partial");
    reset(take(&mut s.backend).await);
    let end = read_with_deadline(&mut s.est, &mut s.client).await;
    assert!(
        matches!(&end, Err(latticeshield_crypto::FrameError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof),
        "{end:?}"
    );
    within(s.client.shutdown()).await.unwrap();
    s.assert_not_truncated(0).await;
}

/// Rule 8 after the backend's reply: a backend that replied and closed while the client
/// still sends. The client gets the whole reply and its END even if it reads them after
/// the bridge failed to write to the backend, and nothing is counted.
#[tokio::test]
async fn a_backend_that_replied_and_closed_does_not_lose_its_reply() {
    let mut s = Session::start(true, None).await;
    let reply = random_bytes(100_000);
    let mut backend = take(&mut s.backend).await;
    within(backend.write_all(&reply)).await.unwrap();
    drop(backend);
    within(async {
        while s.lines("backend cerro la conexion").is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        while s.lines("error escribiendo al backend").is_empty() {
            s.send(b"still sending").await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    for _ in 0..5 {
        s.send(b"dropped").await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(s.recv_to_end().await.0 == reply);
    assert_eq!(outcome(&mut s.client).await, (vec![], None));
    within(s.client.shutdown()).await.unwrap();
    s.assert_not_truncated(0).await;
}

/// Rule 8 when the write fails before the backend's EOF was read: whether the reply is
/// complete is unknown, so the client gets its bytes and no END unless all of it arrived.
#[tokio::test]
async fn an_end_is_never_sent_for_a_reply_that_may_be_cut() {
    let mut s = Session::start(true, None).await;
    let reply = random_bytes(4_000_000);
    let mut backend = take(&mut s.backend).await;
    let sent = reply.clone();
    let writer = tokio::spawn(async move {
        let _ = backend.write_all(&sent[..2_000_000]).await;
        // macOS can lose a reset sent while the kernel still has bytes to send, and the
        // bridge would wait for ever: the reset goes out as soon as it has none.
        crate::abort::reset(&backend).await.unwrap();
    });
    // The reply waits in the bridge while the client sends to a backend that resets.
    for _ in 0..20 {
        s.send(b"still sending").await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut data = Vec::new();
    let end = loop {
        match read_with_deadline(&mut s.est, &mut s.client).await {
            Ok(FrameResult::Data(d)) => data.extend_from_slice(&d),
            other => break other,
        }
    };
    within(writer).await.unwrap();
    assert!(end.is_err(), "{end:?} after {} bytes", data.len());
    assert!(reply.starts_with(&data));
    within(s.client.shutdown()).await.unwrap();
    s.assert_not_truncated(0).await;
}

/// An empty DATA carries no bytes; only END ends a direction.
#[tokio::test]
async fn an_empty_record_does_not_end_the_session() {
    let mut s = Session::start(true, None).await;
    within(s.est.channel.write_frame(&mut s.client, b""))
        .await
        .unwrap();
    s.send(b"after").await;
    assert_eq!(s.at_backend(5).await, b"after");
    s.send_end().await;
    within(s.backend.shutdown()).await.unwrap();
    assert!(s.recv_to_end().await.0.is_empty());
    s.assert_clean().await;
}

/// A listener without half-close (WebSocket) keeps its behaviour: the first close ends
/// the session, no END is sent, the backend sees an ordinary EOF, nothing is counted.
#[tokio::test]
async fn without_half_close_the_first_close_ends_the_session() {
    for backend_first in [true, false] {
        let mut s = Session::start(false, None).await;
        if backend_first {
            within(s.backend.write_all(b"reply")).await.unwrap();
            within(s.backend.shutdown()).await.unwrap();
            let got = read_with_deadline(&mut s.est, &mut s.client).await;
            assert_eq!(data_of(got.unwrap()), b"reply");
            // The tunnel ends there, with no byte after the reply.
            assert_eq!(outcome(&mut s.client).await, (vec![], None));
        } else {
            s.send(b"request").await;
            within(s.client.shutdown()).await.unwrap();
        }
        let want: &[u8] = if backend_first { b"" } else { b"request" };
        assert_eq!(outcome(&mut s.backend).await, (want.to_vec(), None));
        s.assert_not_truncated(0).await;
        assert_eq!(s.lines("sesion finalizada").len(), 1);
    }
}

/// A listener without half-close (WebSocket): an END from the client ends the session as
/// a protocol error and counts a channel error, as an unknown frame type does.
#[tokio::test]
async fn without_half_close_an_end_closes_the_session_like_an_unknown_frame_type() {
    for end in [true, false] {
        let identity = test_identity();
        let backend_addr = spawn_echo_backend().await;
        let cfg = test_config(backend_addr);
        let mut ctx = ctx_for(&identity, None, &cfg);
        ctx.half_close = false;
        let ms = Arc::clone(&ctx.metrics_state);
        let (bridge_addr, task) = spawn_bridge_session(ctx, cfg).await;

        let mut client = TcpStream::connect(bridge_addr).await.unwrap();
        let mut est = v2_connect(&mut client, &identity.verifying_key, None).await;
        est.channel.write_frame(&mut client, b"one").await.unwrap();
        let echoed = data_of(read_with_deadline(&mut est, &mut client).await.unwrap());
        assert_eq!(echoed, b"one");
        if end {
            est.channel.send_end(&mut client).await.unwrap();
        } else {
            client.write_all(&[0x05]).await.unwrap();
        }
        join_with_deadline(task).await.unwrap();
        let mut rest = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rest))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "end={end}: nothing more reaches the client");
        assert_eq!(
            ms.channel_errors_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "end={end}"
        );
    }
}
