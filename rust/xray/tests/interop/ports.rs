//! Ephemeral loopback binds that survive Windows port-exclusion ranges.
//!
//! Windows reserves parts of its dynamic port range (49152-65535) for TCP and,
//! at different numbers, for UDP. A bind that lands inside a reserved range
//! fails with `PermissionDenied` (`WSAEACCES`, os error 10013) even though no
//! process owns the port. Go's `net` package retries such an ephemeral bind
//! internally; `std::net` does not, so a fixture that binds `:0` directly keeps
//! a few-percent chance of failing per bind on this host. [`acquire`] is the
//! single retry point for every interoperability fixture: it asks the OS for a
//! fresh ephemeral port until the bind is granted, and gives up with the last
//! OS error rather than spinning.
//!
//! Tokio's `bind` is the same OS call followed by adoption into the runtime, so
//! async fixtures bind through [`acquire`] and then adopt the socket with
//! `tokio::net::*::from_std`.

use std::io;

/// Attempts before reporting the last OS error. Every attempt asks for a fresh
/// ephemeral port and Windows currently excludes only a few percent of the
/// dynamic range, so exhausting the budget means the host cannot bind at all
/// rather than that the loop was unlucky.
const ATTEMPTS: usize = 64;

/// Whether binding again can plausibly succeed.
///
/// `AddrInUse` is another process still holding the ephemeral port the OS just
/// handed out. `PermissionDenied` is `WSAEACCES` (10013): the OS excludes that
/// port from new binds for this protocol. Neither kind says anything about the
/// code under test, which is why a release-wait loop must not treat either one
/// as evidence on its own.
pub fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    )
}

fn exhausted(what: &str, last_error: Option<io::Error>) -> io::Error {
    let kind = last_error
        .as_ref()
        .map_or(io::ErrorKind::Other, io::Error::kind);
    let detail = last_error.map_or_else(String::new, |error| format!(": {error}"));
    io::Error::new(
        kind,
        format!("no bindable ephemeral {what} after {ATTEMPTS} attempts{detail}"),
    )
}

/// Bind an ephemeral socket, retrying while the OS refuses it for a
/// [`retryable`] reason and surfacing every other error immediately.
///
/// `attempt` must request a *new* ephemeral port on each call, which every
/// fixture call site does by binding port 0 again.
pub fn acquire<T>(what: &str, mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut last_error = None;
    for _ in 0..ATTEMPTS {
        match attempt() {
            Ok(socket) => return Ok(socket),
            Err(error) if retryable(&error) => last_error = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(exhausted(what, last_error))
}
