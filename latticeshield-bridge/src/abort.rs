//! Close of a plain TCP connection (the backend's side of a relay) with a reset.
//!
//! The backend may take an end of file for the end of a complete stream, so it gets one
//! only after the peer's authenticated END. [`arm`] makes every other way of closing the
//! socket a reset, also when the session is dropped or the process ends; [`disarm`]
//! restores the ordinary close; [`reset`] is the orderly abort of a session.

use std::io;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{sleep, Instant};

/// Bound on waiting for the receiver to take what was already written to it.
const DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// Between two looks at the send queue.
const POLL: Duration = Duration::from_millis(5);

/// From now on closing `stream` resets the connection.
pub(crate) fn arm(stream: &TcpStream) -> io::Result<()> {
    stream.set_zero_linger()
}

/// Closing `stream` is an ordinary close again.
pub(crate) fn disarm(stream: &TcpStream) -> io::Result<()> {
    // Deprecated for the values that block the thread on close; `None` does not.
    #[allow(deprecated)]
    stream.set_linger(None)
}

/// Waits until the receiver's kernel has everything written to `stream`, at most
/// [`DRAIN_LIMIT`] and not at all once the connection is gone, and arms the reset, which
/// the caller triggers by dropping `stream`.
///
/// A reset discards the bytes still in the send queue, and macOS can lose a reset sent
/// while there are any: the receiver would then wait for ever.
pub(crate) async fn reset(stream: &TcpStream) -> io::Result<()> {
    let limit = Instant::now() + DRAIN_LIMIT;
    while matches!(unsent(stream), Ok(n) if n > 0) && !gone(stream) && Instant::now() < limit {
        sleep(POLL).await;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    sleep(Duration::from_millis(100)).await;
    arm(stream)
}

/// Whether the connection failed or was reset, so nobody will take what is queued. The
/// queue does not tell: it can keep its bytes. An error that a read or a write already
/// reported is no longer pending, but the socket has no peer any more.
fn gone(stream: &TcpStream) -> bool {
    !matches!(stream.take_error(), Ok(None)) || stream.peer_addr().is_err()
}

/// Bytes written to `stream` that the receiver's kernel has not acknowledged.
#[cfg(target_os = "linux")]
fn unsent(stream: &TcpStream) -> io::Result<libc::c_int> {
    use std::os::fd::AsRawFd;
    let mut n: libc::c_int = 0;
    // SAFETY: the descriptor is valid for the whole call because `stream`, which owns it,
    // is borrowed. TIOCOUTQ writes exactly one c_int to its argument, which points to `n`:
    // a live, aligned, initialized c_int that nothing else refers to. `n` is used only if
    // the return value reports success.
    let rc = unsafe { libc::ioctl(stream.as_raw_fd(), libc::TIOCOUTQ, &mut n) };
    if rc == 0 {
        Ok(n)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Bytes written to `stream` that the receiver's kernel has not acknowledged.
#[cfg(target_os = "macos")]
fn unsent(stream: &TcpStream) -> io::Result<libc::c_int> {
    use std::os::fd::AsRawFd;
    let mut n: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&n) as libc::socklen_t;
    // SAFETY: the descriptor is valid for the whole call because `stream`, which owns it,
    // is borrowed. The kernel writes at most `len` bytes, the size of `n`, to the value
    // pointer, and one socklen_t to the length pointer: both point to live, aligned,
    // initialized locals that nothing else refers to. `n` is used only if the return value
    // reports success.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NWRITE,
            (&mut n as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(n)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The queue cannot be read here: [`reset`] waits a fixed short time instead.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn unsent(_: &TcpStream) -> io::Result<i32> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A connection with unread data queued towards a peer that then resets it. `seen`: the
    /// error was already reported by a read.
    async fn reset_by_peer(seen: bool) -> TcpStream {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut ours = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (peer, _) = l.accept().await.unwrap();
        // Until nothing more fits for a while.
        while tokio::time::timeout(Duration::from_millis(100), ours.writable())
            .await
            .is_ok()
        {
            let _ = ours.try_write(&[7; 65536]);
        }
        assert!(unsent(&ours).unwrap() > 0);
        arm(&peer).unwrap();
        drop(peer);
        sleep(Duration::from_millis(50)).await;
        if seen {
            assert!(ours.read(&mut [0; 1]).await.is_err());
        }
        ours
    }

    #[tokio::test]
    async fn reset_does_not_wait_for_a_peer_that_is_gone() {
        for seen in [false, true] {
            let ours = reset_by_peer(seen).await;
            let started = Instant::now();
            // The option may be refused on a dead socket; only the wait matters.
            let _ = reset(&ours).await;
            let took = started.elapsed();
            assert!(took < Duration::from_millis(500), "{seen}: {took:?}");
        }
    }

    /// What this kernel reports for such a connection, whatever its queue says.
    #[tokio::test]
    async fn a_connection_the_peer_reset_is_gone() {
        for seen in [false, true] {
            assert!(gone(&reset_by_peer(seen).await), "{seen}");
        }
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ours = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (peer, _) = l.accept().await.unwrap();
        assert!(!gone(&ours));
        // A peer that only closed may still have data on its way to it.
        drop(peer);
        sleep(Duration::from_millis(50)).await;
        assert!(!gone(&ours));
    }
}
