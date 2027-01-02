//! Half-close through the tunnel with the END record, and tunnels that end without it
//! (T4.3g2). The test plays the user and the bridge (`Established`).

use super::*;
use latticeshield_crypto::FrameError;
use std::io::ErrorKind;

const CLEAN: &str = "session ended cleanly";
const TRUNCATED: &str = "tunnel truncated";
const CHUNK: usize = 16 * 1024;

#[derive(Clone, Default)]
struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One user connection through the client, and the bridge that accepts its tunnels.
struct Session {
    user: TcpStream,
    est: Established,
    bridge: TcpStream,
    listener: TcpListener,
    server: Arc<ServerConfig>,
    task: JoinHandle<anyhow::Result<()>>,
    logs: Logs,
    _guard: tracing::subscriber::DefaultGuard,
    _dir: tempfile::TempDir,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Session {
    async fn start(max_retries: u32) -> Self {
        Self::start_with(max_retries, 600).await
    }

    async fn start_with(max_retries: u32, half_close_idle_timeout_secs: u64) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (accepted, _) = l.accept().await.unwrap();
        let limit = client_session::DRAIN_STALL_LIMIT;
        Self::start_on(
            (user, accepted),
            max_retries,
            half_close_idle_timeout_secs,
            limit,
        )
        .await
    }

    /// `user`: the two ends of the user connection, the user's first.
    async fn start_on(
        (user, accepted): (TcpStream, TcpStream),
        max_retries: u32,
        half_close_idle_timeout_secs: u64,
        drain_stall_limit: Duration,
    ) -> Self {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let (_dir, sk, vk_path) = server_keys(ML87);
        let suites = [SuiteId::P384MlKem1024];
        let server = server_config(&suites, sk, None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = client_config(listener.local_addr().unwrap(), &suites, None);
        retries(&mut config, max_retries);
        config.half_close_idle_timeout_secs = half_close_idle_timeout_secs;
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let task = start_client_with_stall_limit(accepted, config, hs, drain_stall_limit);
        let (est, bridge) = accept(&listener, &server).await;
        Self {
            user,
            est,
            bridge,
            listener,
            server,
            task,
            logs,
            _guard,
            _dir,
        }
    }

    async fn send(&mut self, data: &[u8]) {
        for chunk in data.chunks(CHUNK) {
            let write = self.est.channel.write_frame(&mut self.bridge, chunk);
            within(write).await.unwrap();
        }
    }

    async fn send_end(&mut self) {
        within(self.est.channel.send_end(&mut self.bridge))
            .await
            .unwrap();
    }

    /// The data the bridge gets before what is not data: END or an error.
    async fn recv(&mut self) -> (Vec<u8>, Result<FrameResult, FrameError>) {
        let mut data = Vec::new();
        loop {
            match within(self.est.channel.read_frame(&mut self.bridge)).await {
                Ok(FrameResult::Data(d)) => data.extend_from_slice(&d),
                other => return (data, other),
            }
        }
    }

    async fn at_user(&mut self, n: usize) -> Vec<u8> {
        let mut got = vec![0u8; n];
        within(self.user.read_exact(&mut got)).await.unwrap();
        got
    }

    async fn finish(&mut self) {
        within(&mut self.task).await.unwrap().unwrap();
    }

    fn lines(&self, what: &str) -> Vec<String> {
        let text = String::from_utf8(self.logs.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .filter(|l| l.contains(what))
            .map(str::to_string)
            .collect()
    }

    /// The session ended with both ENDs: one clean line, no truncation, and the client
    /// closed the tunnel with nothing after its END.
    async fn assert_clean(&mut self) {
        self.finish().await;
        let clean = self.lines(CLEAN);
        assert_eq!(clean.len(), 1, "{:?}", self.lines(""));
        assert!(clean[0].contains("INFO"));
        assert!(self.lines(TRUNCATED).is_empty());
        assert_eq!(outcome(&mut self.bridge).await, (vec![], None));
    }

    /// The session ended without both ENDs and without a truncation of the tunnel.
    async fn assert_not_truncated(&mut self) {
        self.finish().await;
        assert!(self.lines(TRUNCATED).is_empty(), "{:?}", self.lines(""));
        assert!(self.lines(CLEAN).is_empty(), "{:?}", self.lines(""));
    }
}

async fn accept(listener: &TcpListener, server: &ServerConfig) -> (Established, TcpStream) {
    let (stream, _) = within(listener.accept()).await.unwrap();
    within(serve(stream, server)).await.expect("handshake")
}

/// Everything read until the stream ends, and the error that ended it (`None`: EOF).
async fn outcome(stream: &mut TcpStream) -> (Vec<u8>, Option<ErrorKind>) {
    let mut got = Vec::new();
    let end = within(stream.read_to_end(&mut got)).await;
    (got, end.err().map(|e| e.kind()))
}

/// Moves a stream out of the session, leaving an unrelated one in its place.
async fn take(stream: &mut TcpStream) -> TcpStream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    std::mem::replace(stream, other)
}

fn random(len: usize) -> Vec<u8> {
    let mut data = vec![0u8; len];
    OsRng.fill_bytes(&mut data);
    data
}

/// Rule 1: at the user's EOF the bridge gets every byte, then one END, with the tunnel
/// still open for the reply. Rule 3 with the user first.
#[tokio::test]
async fn user_eof_reaches_the_bridge_as_an_end_and_the_reply_still_arrives() {
    let mut s = Session::start(3).await;
    let request = random(200_000);
    let mut user = take(&mut s.user).await;
    let sent = request.clone();
    let writer = tokio::spawn(async move {
        user.write_all(&sent).await.unwrap();
        user.shutdown().await.unwrap();
        user
    });
    let (data, end) = s.recv().await;
    assert!(data == request);
    assert!(matches!(end, Ok(FrameResult::End)), "{end:?}");
    let quiet = tokio::time::timeout(Duration::from_millis(150), s.bridge.read_u8()).await;
    assert!(quiet.is_err(), "the tunnel must stay open: {quiet:?}");

    let reply = random(300_000);
    let mut user = within(writer).await.unwrap();
    let reader = tokio::spawn(async move { outcome(&mut user).await });
    s.send(&reply).await;
    s.send_end().await;
    let (got, end) = within(reader).await.unwrap();
    assert!(got == reply);
    assert_eq!(end, None);
    s.assert_clean().await;
}

/// Rule 2: the bridge's END reaches the user as an EOF after every byte, and the user can
/// still send. Rule 3 with the bridge first.
#[tokio::test]
async fn bridge_end_reaches_the_user_as_an_eof_and_the_user_goes_on_sending() {
    let mut s = Session::start(3).await;
    let reply = random(300_000);
    let mut user = take(&mut s.user).await;
    let reader = tokio::spawn(async move { (outcome(&mut user).await, user) });
    s.send(&reply).await;
    s.send_end().await;
    let ((got, end), mut user) = within(reader).await.unwrap();
    assert!(got == reply);
    assert_eq!(end, None);

    let upload = random(200_000);
    let sent = upload.clone();
    let writer = tokio::spawn(async move {
        user.write_all(&sent).await.unwrap();
        user.shutdown().await.unwrap();
        user
    });
    let (data, end) = s.recv().await;
    assert!(data == upload);
    assert!(matches!(end, Ok(FrameResult::End)), "{end:?}");
    within(writer).await.unwrap();
    s.assert_clean().await;
}

/// Rule 4: however the tunnel ends without the bridge's END, the user gets the verified
/// bytes and then a reset, never a clean EOF, also when the user had already finished.
#[tokio::test]
async fn a_tunnel_that_ends_without_end_is_a_truncation() {
    for cut in ["at a record boundary", "inside a record", "with a reset"] {
        for user_finished in [false, true] {
            let tag = format!("{cut}, user finished: {user_finished}");
            let mut s = Session::start(0).await;
            if user_finished {
                s.user.shutdown().await.unwrap();
                assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
            }
            let reply = random(3 * CHUNK);
            s.send(&reply).await;
            let mut got = s.at_user(1000).await;
            let mut bridge = take(&mut s.bridge).await;
            match cut {
                "inside a record" => {
                    let mut half = Vec::new();
                    s.est.channel.seal_frame(b"never", &mut half).unwrap();
                    bridge.write_all(&half[..half.len() - 1]).await.unwrap();
                }
                "with a reset" => {
                    got.extend(s.at_user(reply.len() - 1000).await);
                    bridge.set_zero_linger().unwrap();
                }
                _ => {}
            }
            drop(bridge);
            let (rest, end) = outcome(&mut s.user).await;
            got.extend(rest);
            assert!(got == reply, "{tag}: {} bytes", got.len());
            assert_eq!(end, Some(ErrorKind::ConnectionReset), "{tag}");
            s.finish().await;
            let lines = s.lines(TRUNCATED);
            assert_eq!(lines.len(), 1, "{tag}: {:?}", s.lines(""));
            assert!(lines[0].contains("WARN"), "{lines:?}");
            assert!(s.lines(CLEAN).is_empty(), "{tag}");
        }
    }
}

/// Rule 5: any byte after the bridge's END is a protocol error, not retried.
#[tokio::test]
async fn anything_after_the_bridge_end_is_a_protocol_error() {
    for tail in ["END again", "one byte of a DATA", "unknown type"] {
        let mut s = Session::start(3).await;
        let mut wire = Vec::new();
        s.est.channel.seal_frame(b"last", &mut wire).unwrap();
        let data = wire.len();
        s.est.channel.seal_end(&mut wire).unwrap();
        match tail {
            "END again" => wire.extend_from_within(data..),
            "one byte of a DATA" => wire.push(0x01),
            _ => wire.push(0x05),
        }
        s.bridge.write_all(&wire).await.unwrap();
        assert_eq!(outcome(&mut s.user).await.0, b"last", "{tail}");
        s.assert_not_truncated().await;
        let lines = s.lines("protocol error from bridge");
        assert_eq!(lines.len(), 1, "{tail}: {:?}", s.lines(""));
        assert!(lines[0].contains("receive direction finished"));
        // No END for the bridge: the user's stream did not complete.
        assert!(matches!(s.recv().await, (d, Err(_)) if d.is_empty()));
        assert_not_reconnected(&s, tail).await;
    }
}

async fn assert_not_reconnected(s: &Session, tag: &str) {
    let again = tokio::time::timeout(Duration::from_millis(200), s.listener.accept()).await;
    assert!(again.is_err(), "{tag}: the client reconnected");
}

/// Rule 5: a record that breaks the record rules resets the user connection after what
/// was verified, and is not retried.
#[tokio::test]
async fn a_record_that_breaks_the_rules_resets_the_user() {
    for what in [
        "forged END",
        "END after a gap",
        "DATA after a gap",
        "unknown type",
    ] {
        let mut s = Session::start(3).await;
        let mut wire = Vec::new();
        s.est.channel.seal_frame(b"good", &mut wire).unwrap();
        if what.contains("gap") {
            let dropped = &mut Vec::new();
            s.est.channel.seal_frame(b"dropped", dropped).unwrap();
        }
        match what {
            "DATA after a gap" => s.est.channel.seal_frame(b"late", &mut wire).unwrap(),
            "unknown type" => wire.push(0x05),
            _ => s.est.channel.seal_end(&mut wire).unwrap(),
        }
        if what == "forged END" {
            *wire.last_mut().unwrap() ^= 1;
        }
        s.bridge.write_all(&wire).await.unwrap();
        let want = (b"good".to_vec(), Some(ErrorKind::ConnectionReset));
        assert_eq!(outcome(&mut s.user).await, want, "{what}");
        s.assert_not_truncated().await;
        assert_eq!(s.lines("protocol error from bridge").len(), 1, "{what}");
        assert_not_reconnected(&s, what).await;
    }
}

/// Rule 6: after its END the client follows the bridge's rotations without answering.
/// (The client never starts one.)
#[tokio::test]
async fn after_its_end_the_client_does_not_answer_rotations() {
    let mut s = Session::start(0).await;
    s.user.shutdown().await.unwrap();
    assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
    let mut wire = Vec::new();
    for i in 0..3u8 {
        s.est.channel.seal_key_rotate(&[i; 32], &mut wire).unwrap();
        s.est.channel.seal_frame(&[i; 10], &mut wire).unwrap();
    }
    s.bridge.write_all(&wire).await.unwrap();
    let want: Vec<u8> = (0..3u8).flat_map(|i| [i; 10]).collect();
    assert_eq!(s.at_user(30).await, want);
    let quiet = tokio::time::timeout(Duration::from_millis(150), s.bridge.read_u8()).await;
    assert!(quiet.is_err(), "the client sent something after its END");
    s.send_end().await;
    assert_eq!(outcome(&mut s.user).await, (vec![], None));
    s.assert_clean().await;
}

/// Rule 6: a client that has not finished still answers a rotation, right before the
/// bridge's END too, and keeps sending under its new key after it.
#[tokio::test]
async fn before_its_end_the_client_answers_a_rotation() {
    let mut s = Session::start(0).await;
    let mut wire = Vec::new();
    s.est.channel.seal_key_rotate(&[7; 32], &mut wire).unwrap();
    s.est.channel.seal_end(&mut wire).unwrap();
    s.bridge.write_all(&wire).await.unwrap();
    assert_eq!(outcome(&mut s.user).await, (vec![], None));
    assert!(matches!(s.recv().await.1, Ok(FrameResult::KeyRotate(_))));
    s.user.write_all(b"rekeyed").await.unwrap();
    s.user.shutdown().await.unwrap();
    let (data, end) = s.recv().await;
    assert_eq!(data, b"rekeyed");
    assert!(matches!(end, Ok(FrameResult::End)), "{end:?}");
    s.assert_clean().await;
}

/// Rule 8: a user that resets ends the tunnel without an END, after what it sent; the
/// client reports no truncation and does not wait for ever for the bridge.
#[tokio::test]
async fn a_user_reset_ends_the_tunnel_without_an_end() {
    let mut s = Session::start(3).await;
    s.user.write_all(b"partial").await.unwrap();
    let got = within(s.est.channel.read_frame(&mut s.bridge)).await;
    assert!(matches!(got, Ok(FrameResult::Data(d)) if d == b"partial"));
    take(&mut s.user).await.set_zero_linger().unwrap();
    let (data, end) = s.recv().await;
    assert!(data.is_empty());
    assert!(
        matches!(&end, Err(FrameError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof),
        "{end:?}"
    );
    // The bridge side stays open: the client's drain is bounded.
    s.assert_not_truncated().await;
    assert_eq!(s.lines("read from user failed").len(), 1);
    assert_not_reconnected(&s, "user reset").await;
}

/// The bridge finished its direction and then closed the tunnel (its backend failed)
/// while the user still sends: the user keeps the whole reply and its clean EOF, and the
/// session ends without a retry.
#[tokio::test]
async fn a_bridge_that_leaves_after_its_end_does_not_lose_the_reply() {
    let mut s = Session::start(3).await;
    let reply = random(300_000);
    s.send(&reply[..100_000]).await;
    let mut bridge = take(&mut s.bridge).await;
    let mut wire = Vec::new();
    for chunk in reply[100_000..].chunks(CHUNK) {
        s.est.channel.seal_frame(chunk, &mut wire).unwrap();
    }
    s.est.channel.seal_end(&mut wire).unwrap();
    let bridge = tokio::spawn(async move {
        bridge.write_all(&wire).await.unwrap();
        bridge.shutdown().await.unwrap();
        outcome(&mut bridge).await
    });
    // The user sends first and reads later.
    for _ in 0..10 {
        let _ = s.user.write_all(b"still sending").await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (got, end) = outcome(&mut s.user).await;
    assert!(got == reply, "{} of {} bytes", got.len(), reply.len());
    assert_eq!(end, None);
    within(bridge).await.unwrap();
    // Its sends still succeed; the client drops them until the user closes and says how
    // many bytes nobody got.
    for _ in 0..20 {
        s.user.write_all(&[7; 1000]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    s.user.shutdown().await.unwrap();
    s.assert_not_truncated().await;
    assert!(s.discarded().unwrap() >= 20_000);
    assert_not_reconnected(&s, "after the bridge's END").await;
}

impl Session {
    /// The count of the warning about discarded user bytes, if it was logged.
    fn discarded(&self) -> Option<usize> {
        let lines = self.lines("bytes of the user were discarded");
        assert!(lines.len() <= 1, "{lines:?}");
        let line = lines.first()?;
        assert!(line.contains("WARN"));
        let after = line.split("discarded=").nth(1).expect("discarded=");
        Some(after.split_whitespace().next().unwrap().parse().unwrap())
    }
}

/// What the bridge can open plus what the warning counts is all that the user sent: the
/// bytes that waited in the client for the bridge are in the count.
#[tokio::test]
async fn the_discarded_count_includes_what_was_queued_for_the_bridge() {
    let mut s = Session::start(0).await;
    s.send_end().await;
    let mut user = take(&mut s.user).await;
    let sent = 4_000_000;
    let writer = tokio::spawn(async move {
        user.write_all(&vec![7; sent]).await.unwrap();
        user.shutdown().await.unwrap();
        user
    });
    // The bridge reads nothing, so the client ends up with a record it cannot write.
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.bridge.shutdown().await.unwrap();
    within(writer).await.unwrap();
    s.finish().await;
    let (opened, end) = s.recv().await;
    assert!(end.is_err());
    assert_eq!(opened.len() + s.discarded().unwrap(), sent);
}

/// Nothing was discarded: no warning.
#[tokio::test]
async fn a_bridge_that_leaves_with_nothing_unsent_logs_no_discarded_bytes() {
    let mut s = Session::start(0).await;
    s.user.write_all(b"all of it").await.unwrap();
    let got = within(s.est.channel.read_frame(&mut s.bridge)).await;
    assert!(matches!(got, Ok(FrameResult::Data(d)) if d == b"all of it"));
    s.send_end().await;
    s.bridge.shutdown().await.unwrap();
    assert_eq!(outcome(&mut s.user).await, (vec![], None));
    s.user.shutdown().await.unwrap();
    s.assert_not_truncated().await;
    assert_eq!(s.lines("bridge left after its END").len(), 1);
    assert_eq!(s.discarded(), None);
}

/// A connection whose kernel buffers have a fixed size, so that they always take the same.
async fn fixed_buffers() -> (TcpStream, TcpStream) {
    let socket = || {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(4096).unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket
    };
    let l = socket();
    l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let l = l.listen(1).unwrap();
    let user = socket().connect(l.local_addr().unwrap()).await.unwrap();
    (user, l.accept().await.unwrap().0)
}

/// Bytes that `fixed_buffers` takes when nobody reads.
async fn fixed_capacity() -> usize {
    let (_reader, writer) = fixed_buffers().await;
    let mut taken = 0;
    while let Ok(ready) = tokio::time::timeout(Duration::from_millis(300), writer.writable()).await
    {
        ready.unwrap();
        taken += writer.try_write(&[0; CHUNK]).unwrap_or(0);
    }
    taken
}

/// A session without the idle limit whose user has a reply of which the kernel takes all
/// but the end: that waits in the client, which has seen everything the bridge sends.
/// `complete`: the user had finished and the reply ends with an END; otherwise the tunnel is
/// cut, and the client may try `max_retries` others.
async fn session_with_unread_tail(
    complete: bool,
    max_retries: u32,
    stall: Duration,
) -> (Session, Vec<u8>) {
    let reply = random(fixed_capacity().await + 3 * CHUNK);
    let mut s = Session::start_on(fixed_buffers().await, max_retries, 0, stall).await;
    if complete {
        s.user.shutdown().await.unwrap();
        assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
    }
    s.send(&reply).await;
    let seen = if complete {
        s.send_end().await;
        "the bridge finished its direction (END)"
    } else {
        drop(take(&mut s.bridge).await);
        "read frame from bridge failed"
    };
    within(async {
        while s.lines(seen).is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(!s.task.is_finished());
    (s, reply)
}

/// The limit of these tests on a plain side that accepts nothing.
const STALL: Duration = Duration::from_secs(2);

/// Nobody sets the limit in production: this is the one that applies.
#[test]
fn the_production_stall_limit_is_ten_minutes() {
    let limit = client_session::DRAIN_STALL_LIMIT;
    assert_eq!(limit, Duration::from_secs(600));
}

/// Without the idle limit: a user that accepts nothing of what is left when both directions
/// have finished, or when the tunnel was cut, holds the session for the stall limit and no
/// longer, and no new tunnel is opened for it. The warning says how many bytes it lost.
#[tokio::test]
async fn a_user_that_stops_reading_does_not_hold_the_session() {
    for (complete, max_retries) in [(true, 0), (false, 0), (false, 3)] {
        let tag = format!("{complete}, {max_retries}");
        let (mut s, reply) = session_with_unread_tail(complete, max_retries, STALL).await;
        let started = Instant::now();
        s.finish().await;
        let took = started.elapsed();
        assert!(
            took > STALL / 2 && took < Duration::from_secs(15),
            "{tag}: {took:?}"
        );
        assert_eq!(s.lines(TRUNCATED).len(), usize::from(!complete));
        assert!(s.lines(CLEAN).is_empty());
        assert_not_reconnected(&s, &tag).await;
        let (got, end) = outcome(&mut s.user).await;
        assert!(reply.starts_with(&got) && got.len() < reply.len());
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "never a clean end");

        let lines = s.lines("the user accepted no data for 2s");
        assert_eq!(lines.len(), 1, "{tag}: {:?}", s.lines(""));
        assert!(lines[0].contains("WARN"));
        let count = lines[0].split("undelivered=").nth(1).unwrap();
        let count = count.split_whitespace().next().unwrap();
        let undelivered: usize = count.parse().unwrap();
        // The user may also lose what its kernel had not taken.
        assert!(undelivered > 0 && got.len() + undelivered <= reply.len());
    }
}

/// A user that reads `rate` bytes per second gets a complete reply and a clean end with the
/// limit of production, although its kernel accepts nothing for a long time.
async fn a_slow_user_gets_everything(rate: usize) {
    let limit = client_session::DRAIN_STALL_LIMIT;
    let (mut s, reply) = session_with_unread_tail(true, 0, limit).await;
    let mut read = 0;
    while !s.task.is_finished() {
        let n = (rate / 10).min(reply.len() - read);
        assert!(s.at_user(n).await == reply[read..read + n]);
        read += n;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(s.at_user(reply.len() - read).await == reply[read..]);
    assert_eq!(outcome(&mut s.user).await, (vec![], None));
    s.assert_clean().await;
}

#[tokio::test]
async fn a_user_that_reads_20_kb_per_second_gets_a_complete_reply() {
    a_slow_user_gets_everything(20_000).await;
}

#[tokio::test]
#[ignore = "takes about five minutes on macOS"]
async fn a_user_that_reads_1_kb_per_second_gets_a_complete_reply() {
    a_slow_user_gets_everything(1_000).await;
}

/// The bridge's idle limit is told from a cut by our own clock, which is behind by the time
/// the last byte travelled. (With the real bridge: `latticeshield-integration-tests`.)
#[tokio::test]
async fn a_tunnel_that_closes_at_our_idle_limit_was_ended_by_the_bridge() {
    const ENDED_BY_BRIDGE: &str = "assuming that the bridge ended the idle half-closed session";
    for (limit, silence, inside, idle) in [
        (2, 2100, false, true),
        (2, 1900, false, true),
        (2, 1000, false, false),
        (2, 2100, true, false),
        (0, 2100, false, false),
    ] {
        let tag = format!("limit {limit}, silence {silence}, inside a record: {inside}");
        let mut s = Session::start_with(3, limit).await;
        s.user.shutdown().await.unwrap();
        assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
        s.send(b"part").await;
        assert_eq!(s.at_user(4).await, b"part");
        tokio::time::sleep(Duration::from_millis(silence)).await;
        if inside {
            s.bridge.write_all(&[0x01, 0]).await.unwrap();
        }
        drop(take(&mut s.bridge).await);
        let end = outcome(&mut s.user).await;
        assert_eq!(end, (vec![], Some(ErrorKind::ConnectionReset)), "{tag}");
        s.finish().await;
        let lines = s.lines(ENDED_BY_BRIDGE);
        assert_eq!(lines.len(), usize::from(idle), "{tag}: {:?}", s.lines(""));
        assert!(lines.iter().all(|l| l.contains("INFO")));
        assert_eq!(s.lines("WARN").is_empty(), idle, "{tag}");
        assert_eq!(s.lines(TRUNCATED).len(), usize::from(!idle), "{tag}");
        assert_not_reconnected(&s, &tag).await;
    }
}

/// Rule 9: the retry rules are those of before. Without an END, a user that has not
/// finished gets `max_retries` new tunnels; one that has finished gets none.
#[tokio::test]
async fn a_truncated_tunnel_is_retried_only_as_before() {
    for user_finished in [false, true] {
        let mut s = Session::start(1).await;
        if user_finished {
            s.user.shutdown().await.unwrap();
            assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
        }
        drop(take(&mut s.bridge).await);
        if !user_finished {
            let (_, second) = accept(&s.listener, &s.server).await;
            drop(second);
        }
        let end = outcome(&mut s.user).await;
        assert_eq!(end, (vec![], Some(ErrorKind::ConnectionReset)));
        s.finish().await;
        assert_not_reconnected(&s, "retries used").await;
        let truncated = s.lines(TRUNCATED).len();
        assert_eq!(truncated, if user_finished { 1 } else { 2 });
    }
}

/// Rule 4 across a retry: a new tunnel cannot restore what the cut one lost, so a stream
/// that lost bytes never ends with a clean EOF, whatever ends the later attempts.
#[tokio::test]
async fn a_retry_never_turns_a_cut_stream_into_a_complete_one() {
    for second in ["ends cleanly", "is refused"] {
        let mut s = Session::start(1).await;
        s.send(b"first half").await;
        assert_eq!(s.at_user(10).await, b"first half");
        drop(take(&mut s.bridge).await);
        if second == "ends cleanly" {
            (s.est, s.bridge) = accept(&s.listener, &s.server).await;
            s.send(b" tail").await;
            s.send_end().await;
        } else {
            drop(within(s.listener.accept()).await.unwrap());
        }
        let (rest, end) = outcome(&mut s.user).await;
        let want: &[u8] = if second == "ends cleanly" {
            b" tail"
        } else {
            b""
        };
        assert_eq!(rest, want, "{second}");
        assert_eq!(end, Some(ErrorKind::ConnectionReset), "{second}");
        s.finish().await;
        assert!(s.lines(CLEAN).is_empty(), "{second}");
    }
}

/// Rule 4: an error frame is not authenticated, so one that arrives after the user's
/// data went through the tunnel cannot end the user's stream with a clean EOF.
#[tokio::test]
async fn a_forged_error_frame_after_relayed_data_is_not_a_clean_end() {
    for reason in [0x04u8, 0x05, 0x01] {
        let mut s = Session::start(3).await;
        s.user.write_all(b"request").await.unwrap();
        let got = within(s.est.channel.read_frame(&mut s.bridge)).await;
        assert!(matches!(got, Ok(FrameResult::Data(d)) if d == b"request"));
        let mut bridge = take(&mut s.bridge).await;
        bridge.write_all(&[0x04, 0, 0, 0, 1, reason]).await.unwrap();
        drop(bridge);
        let end = outcome(&mut s.user).await;
        assert_eq!(end, (vec![], Some(ErrorKind::ConnectionReset)), "{reason}");
        s.finish().await;
        // As the first message it is still read as the rejection it may be: no retry.
        assert_eq!(s.lines("session rejected").len(), 1, "{reason}");
        assert!(s.lines(CLEAN).is_empty(), "{reason}");
        assert_not_reconnected(&s, "rejected").await;
    }
}

/// An error frame after any record of the bridge is a protocol error, not a rejection.
#[tokio::test]
async fn an_error_frame_after_a_record_is_a_protocol_error() {
    for first in ["data", "rotation", "end"] {
        for reason in [0x04u8, 0x05, 0x01] {
            let mut s = Session::start(3).await;
            let mut wire = Vec::new();
            let channel = &mut s.est.channel;
            match first {
                "data" => channel.seal_frame(b"part", &mut wire).unwrap(),
                "rotation" => channel.seal_key_rotate(&[1; 32], &mut wire).unwrap(),
                _ => channel.seal_end(&mut wire).unwrap(),
            }
            wire.extend_from_slice(&[0x04, 0, 0, 0, 1, reason]);
            s.bridge.write_all(&wire).await.unwrap();
            let (got, end) = outcome(&mut s.user).await;
            let want: &[u8] = if first == "data" { b"part" } else { b"" };
            assert_eq!(got, want, "{first}");
            if first != "end" {
                assert_eq!(end, Some(ErrorKind::ConnectionReset), "{first}");
            }
            s.assert_not_truncated().await;
            assert_eq!(s.lines("protocol error from bridge").len(), 1, "{first}");
            assert!(s.lines("rejected").is_empty(), "{first}");
            assert_not_reconnected(&s, first).await;
        }
    }
}

/// The user never gets a clean EOF without the bridge's END, not even when the session
/// itself is dropped (the client stops); after the END it has one.
#[tokio::test]
async fn a_dropped_session_resets_the_user_unless_the_bridge_finished() {
    for finished in [false, true] {
        let mut s = Session::start(0).await;
        s.send(b"reply").await;
        if finished {
            s.send_end().await;
        }
        assert_eq!(s.at_user(5).await, b"reply");
        if finished {
            assert_eq!(outcome(&mut s.user).await, (vec![], None));
        }
        s.task.abort();
        let want = (!finished).then_some(ErrorKind::ConnectionReset);
        assert_eq!(outcome(&mut s.user).await, (vec![], want), "{finished}");
    }
}

/// A user whose first tunnel was cut after it carried data: the tail of its upload never
/// reaches a bridge as a complete stream.
#[tokio::test]
async fn after_a_cut_the_user_eof_is_never_sent_as_an_end() {
    let mut s = Session::start(1).await;
    s.user.write_all(b"head").await.unwrap();
    let got = within(s.est.channel.read_frame(&mut s.bridge)).await;
    assert!(matches!(got, Ok(FrameResult::Data(d)) if d == b"head"));
    drop(take(&mut s.bridge).await);
    (s.est, s.bridge) = accept(&s.listener, &s.server).await;
    s.user.write_all(b"tail").await.unwrap();
    s.user.shutdown().await.unwrap();
    let (data, end) = s.recv().await;
    assert_eq!(data, b"tail");
    assert!(matches!(end, Err(FrameError::Io(_))), "{end:?}");
    let end = outcome(&mut s.user).await;
    assert_eq!(end, (vec![], Some(ErrorKind::ConnectionReset)));
    s.finish().await;
    assert!(s.lines(CLEAN).is_empty());
    assert_not_reconnected(&s, "cut").await;
}

/// Rule 4 with a slow user (4 KB every 5 ms): it reads every verified byte and then the
/// error, 100 times out of 100.
#[test]
fn a_slow_user_reads_every_verified_byte_before_the_reset() {
    let run = || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut results = Vec::new();
            for _ in 0..10 {
                let mut s = Session::start(0).await;
                let sent = random(1_000_000);
                let mut user = take(&mut s.user).await;
                let reader = tokio::spawn(async move { slowly(&mut user).await });
                s.send(&sent).await;
                drop(take(&mut s.bridge).await);
                let (got, end) = within(reader).await.unwrap();
                assert!(sent.starts_with(&got));
                results.push((sent.len() - got.len(), end));
                s.finish().await;
                assert_eq!(s.lines(TRUNCATED).len(), 1);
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

/// The same user with a complete reply, which it had asked for with a half-close: every
/// byte and a clean end, although the session is over long before it reads them.
#[tokio::test]
async fn a_slow_user_reads_a_complete_reply_and_a_clean_end() {
    let mut s = Session::start(0).await;
    s.user.shutdown().await.unwrap();
    assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
    let reply = random(1_000_000);
    let mut user = take(&mut s.user).await;
    let reader = tokio::spawn(async move { slowly(&mut user).await });
    s.send(&reply).await;
    s.send_end().await;
    s.assert_clean().await;
    let (got, end) = within(reader).await.unwrap();
    assert!(got == reply, "{} bytes", got.len());
    assert_eq!(end, None);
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

const IDLE: &str = "half-closed session idle";

impl Session {
    /// The session ended by the idle limit: one line of its own, no retry.
    async fn assert_idle_end(&mut self) {
        self.assert_not_truncated().await;
        let lines = self.lines(IDLE);
        assert_eq!(lines.len(), 1, "{:?}", self.lines(""));
        assert!(lines[0].contains("WARN"));
        assert_not_reconnected(self, "idle").await;
    }
}

/// The client's own end of an idle session comes this long after its limit, so that a
/// bridge with the same limit is the one that ends it.
const MARGIN: Duration = Duration::from_secs(5);

/// The idle limit with one finished direction: whichever side finished, the session ends
/// after the limit and the margin, with a reset for a user that has no END.
#[tokio::test]
async fn a_half_closed_session_without_bytes_ends_at_the_idle_limit() {
    let mut s = Session::start_with(3, 1).await;
    // Taken before the direction finishes, so the limit cannot have started earlier.
    let finished = Instant::now();
    s.user.shutdown().await.unwrap();
    assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
    let end = (vec![], Some(ErrorKind::ConnectionReset));
    assert_eq!(outcome(&mut s.user).await, end);
    let took = finished.elapsed();
    assert!(
        took >= Duration::from_secs(1) + MARGIN && took < Duration::from_secs(12),
        "{took:?}"
    );
    s.assert_idle_end().await;

    let mut s = Session::start_with(3, 1).await;
    s.send_end().await;
    assert_eq!(outcome(&mut s.user).await, (vec![], None));
    s.assert_idle_end().await;
    let (_, end) = s.recv().await;
    assert!(end.is_err(), "no END for a user that did not finish");
}

/// Any byte in either direction restarts the limit.
#[tokio::test]
async fn bytes_in_either_direction_keep_a_half_closed_session_open() {
    for user_finished in [true, false] {
        let mut s = Session::start_with(0, 1).await;
        if user_finished {
            s.user.shutdown().await.unwrap();
        } else {
            s.send_end().await;
        }
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            if user_finished {
                s.send(b"x").await;
            } else {
                s.user.write_all(b"x").await.unwrap();
            }
        }
        if user_finished {
            s.send_end().await;
        } else {
            s.user.shutdown().await.unwrap();
        }
        assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
        s.assert_clean().await;
    }
}

/// Key rotations are not activity: with the bridge rotating twice a second the session
/// ends as if there were none.
#[tokio::test]
async fn rotations_do_not_keep_a_half_closed_session_open() {
    let mut s = Session::start_with(3, 2).await;
    // Taken before the direction finishes, so the limit cannot have started earlier.
    let finished = Instant::now();
    s.user.shutdown().await.unwrap();
    assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
    while !s.task.is_finished() && finished.elapsed() < LIMIT / 2 {
        let rotation = s.est.channel.send_key_rotate(&mut s.bridge, &[7; 32]);
        let _ = within(rotation).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let took = finished.elapsed();
    assert!(
        took >= Duration::from_secs(2) + MARGIN && took < Duration::from_secs(13),
        "{took:?}"
    );
    let end = (vec![], Some(ErrorKind::ConnectionReset));
    assert_eq!(outcome(&mut s.user).await, end);
    s.assert_idle_end().await;
}

/// The limit counts from the moment a direction finishes, not from the last byte of a
/// session that was open and silent before.
#[tokio::test]
async fn the_idle_limit_starts_when_a_direction_finishes() {
    for user_finishes in [true, false] {
        let mut s = Session::start_with(0, 1).await;
        tokio::time::sleep(MARGIN + Duration::from_millis(1500)).await;
        if user_finishes {
            s.user.shutdown().await.unwrap();
        } else {
            s.send_end().await;
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        if user_finishes {
            s.send_end().await;
        } else {
            s.user.shutdown().await.unwrap();
        }
        assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
        s.assert_clean().await;
    }
}

/// The limit does not apply while both directions are open, and 0 disables it.
#[tokio::test]
async fn the_idle_limit_needs_a_finished_direction_and_a_value() {
    for (limit, half_closed) in [(1, false), (0, true)] {
        let mut s = Session::start_with(0, limit).await;
        if half_closed {
            s.user.shutdown().await.unwrap();
        }
        tokio::time::sleep(MARGIN + Duration::from_millis(1500)).await;
        s.send(b"reply").await;
        s.send_end().await;
        assert_eq!(outcome(&mut s.user).await, (b"reply".to_vec(), None));
        s.user.shutdown().await.unwrap();
        assert!(matches!(s.recv().await.1, Ok(FrameResult::End)));
        s.assert_clean().await;
    }
}

/// A write that the bridge does not take is no progress.
#[tokio::test]
async fn a_stalled_write_counts_as_idle() {
    let mut s = Session::start_with(0, 1).await;
    s.send_end().await;
    let mut user = take(&mut s.user).await;
    let writer = tokio::spawn(async move { user.write_all(&vec![7; 32 << 20]).await });
    s.assert_idle_end().await;
    assert!(within(writer).await.unwrap().is_err());
}
