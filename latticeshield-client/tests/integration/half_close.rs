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
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let (user, task) = start_client(config, hs).await;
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
    drop(take(&mut s.user).await);
    s.assert_not_truncated().await;
    assert_not_reconnected(&s, "after the bridge's END").await;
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
