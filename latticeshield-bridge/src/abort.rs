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
/// [`DRAIN_LIMIT`], and arms the reset, which the caller triggers by dropping `stream`.
///
/// A reset discards the bytes still in the send queue, and macOS can lose a reset sent
/// while there are any: the receiver would then wait for ever.
pub(crate) async fn reset(stream: &TcpStream) -> io::Result<()> {
    let limit = Instant::now() + DRAIN_LIMIT;
    // An error means that the connection is already gone.
    while matches!(unsent(stream), Ok(n) if n > 0) && Instant::now() < limit {
        sleep(POLL).await;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    sleep(Duration::from_millis(100)).await;
    arm(stream)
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
