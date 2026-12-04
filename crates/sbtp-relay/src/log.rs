//! Operational logs: a fixed `event` vocabulary (deploy/README.md), a per-event throttle for
//! what a remote client can trigger, and the panic hook. Never an IP address, a key or a payload.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// At most one line per `period` per event name. The names come from a fixed set, so the map
/// stays small: a client that triggers an event in a loop costs one line per period, not one
/// line per request (a log that fills the disk is a denial of service).
pub(crate) struct Throttle {
    period: Duration,
    seen: Mutex<HashMap<&'static str, (Option<Instant>, u64)>>,
}

impl Throttle {
    /// One line per `period` per event name.
    #[must_use]
    pub fn new(period: Duration) -> Self {
        Self {
            period,
            seen: Mutex::default(),
        }
    }

    /// `Some(lines suppressed since the last one)` when `event` may be logged now.
    pub fn pass(&self, event: &'static str) -> Option<u64> {
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let (at, suppressed) = seen.entry(event).or_insert((None, 0));
        if at.is_some_and(|at| now.duration_since(at) < self.period) {
            *suppressed = suppressed.saturating_add(1);
            return None;
        }
        *at = Some(now);
        Some(std::mem::take(suppressed))
    }
}

/// Logs `event` through `throttle` at `level`, with a `suppressed` count and the given fields.
macro_rules! throttled {
    ($throttle:expr, $level:ident, $event:literal $(, $($field:tt)*)?) => {
        if let Some(suppressed) = $throttle.pass($event) {
            tracing::$level!(event = %$event, suppressed $(, $($field)*)?);
        }
    };
}
pub(crate) use throttled;

/// Replaces the default panic hook, which writes to stderr past the logger and its throttle,
/// with one `panic` event: the location and the message, which come from the relay's code and
/// its libraries, never from a payload.
pub fn install_panic_hook() {
    let throttle = Throttle::new(Duration::from_secs(60));
    std::panic::set_hook(Box::new(move |info| {
        let location = info.location().map(ToString::to_string);
        let payload = info.payload();
        let message = (payload.downcast_ref::<&str>().copied())
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str));
        throttled!(throttle, error, "panic", location = ?location, message = ?message);
    }));
}
