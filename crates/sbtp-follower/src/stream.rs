//! Reading blocks from relays (SPEC §5, §6; TAKEDOWN F2): one `/subscribe` per stream, on its own
//! thread, every block validated here before it is handed over.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use sbtp_core::{BlockId, MAX_BLOCK_LEN};
use serde_json::Value;
use tokio_tungstenite::tungstenite::{self, Message, stream::MaybeTlsStream};

/// First pause before reconnecting; it doubles after each error (SPEC §6: exponential back-off).
const RECONNECT: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A relay pings every 20 s (SPEC §6); this much silence is a dead connection.
const SILENCE: Duration = Duration::from_secs(90);

/// A valid block, and the issuer whose feed it came from (`None`: an unfiltered stream).
pub type Event = (Option<usize>, Vec<u8>);

/// A stream: relay URL, feed root filter, and the issuer whose feed it is.
pub struct Stream(pub String, pub Option<[u8; 32]>, pub Option<usize>);

/// `GET url`: the status and at most `max` bytes of body; relay answers are untrusted.
/// SPEC §7: after a `429` it waits `Retry-After` (1 s without it), so nobody repeats sooner.
pub fn get(url: &str, max: u64) -> Result<(u16, Vec<u8>), String> {
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .proxy(None);
    // SPEC §5: a client MUST NOT follow a redirect.
    let config = config
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(30)));
    let agent: ureq::Agent = config.build().into();
    let mut reply = agent.get(url).call().map_err(|e| e.to_string())?;
    let status = reply.status().as_u16();
    if status == 429 {
        let after = reply
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok());
        let after = after.and_then(|v| v.trim().parse().ok()).unwrap_or(1);
        std::thread::sleep(Duration::from_secs(after).min(MAX_BACKOFF));
    }
    let body = reply.body_mut().with_config().limit(max.saturating_add(1));
    let body = body.read_to_vec().map_err(|e| e.to_string())?;
    let small = body.len() as u64 <= max;
    small
        .then_some((status, body))
        .ok_or_else(|| "body too large".into())
}

/// The block `id` from `relay`, valid under SPEC §4 with R1; `None` when not served.
pub fn block(relay: &str, id: &[u8; 32]) -> Option<Vec<u8>> {
    let url = format!("{relay}/sbtp/v1/block/{}", BlockId(*id));
    let (status, bytes) = get(&url, MAX_BLOCK_LEN as u64).ok()?;
    let valid = status == 200 && sbtp_core::validate_requested(&bytes, 0, &BlockId(*id)).is_ok();
    valid.then_some(bytes)
}

/// Follows `s` until `stop`. Its cursor is (`relay_id`, `since`), in memory (F2).
pub fn follow(s: &Stream, tx: &SyncSender<Event>, stop: &AtomicBool) {
    let (mut cursor, mut backoff) = ((String::new(), 0), RECONNECT);
    while !stop.load(Ordering::Relaxed) {
        let result = subscribe(s, &mut cursor, tx, stop);
        if let Err(error) = &result {
            tracing::warn!(relay = %s.0, %error, "stream interrupted");
        }
        let next = backoff.saturating_mul(2).min(MAX_BACKOFF);
        backoff = if result.is_ok() { RECONNECT } else { next };
        let jitter = 1.0 + f64::from(getrandom::u32().unwrap_or(0)) / f64::from(u32::MAX);
        let start = Instant::now();
        while !stop.load(Ordering::Relaxed) && start.elapsed() < backoff.mul_f64(jitter) {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// One `/subscribe` connection, from the cursor, until the relay closes it or `stop`.
fn subscribe(
    Stream(relay, parent, issuer): &Stream,
    cursor: &mut (String, u64),
    tx: &SyncSender<Event>,
    stop: &AtomicBool,
) -> Result<(), String> {
    // SPEC §5, §6: `/info` before each connection; another `relay_id` means resume from 0.
    let (_, body) = get(&format!("{relay}/sbtp/v1/info"), 16_384)?;
    let info: Value = serde_json::from_slice(&body).unwrap_or_default();
    let id = info
        .get("relay_id")
        .and_then(Value::as_str)
        .ok_or("/info: no relay_id")?;
    if id != cursor.0 {
        tracing::info!(relay, "reading from position 0 of a new relay_id");
        *cursor = (id.to_owned(), 0);
    }
    let filter = parent
        .map(|p| format!("&parent={}", BlockId(p)))
        .unwrap_or_default();
    let rest = relay.strip_prefix("http").ok_or("relay URL")?;
    let url = format!("ws{rest}/sbtp/v1/subscribe?since={}{filter}", cursor.1);
    let (mut ws, _) = tungstenite::connect(url.as_str()).map_err(|e| e.to_string())?;
    if let MaybeTlsStream::Plain(tcp) = ws.get_ref() {
        // Wakes up every second to see `stop` and the silence bound.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(1)));
    }
    let mut heard = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let frame = match ws.read() {
            Ok(Message::Binary(frame)) => frame,
            Ok(Message::Close(_)) => return Ok(()),
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                    && heard.elapsed() < SILENCE =>
            {
                continue;
            }
            Err(e) => return Err(e.to_string()),
            Ok(_) => tungstenite::Bytes::new(), // a ping, answered by `read`
        };
        heard = Instant::now();
        let Some((position, block)) = frame.split_first_chunk::<8>() else {
            continue;
        };
        // SPEC §6: a position not above the previous one is a relay error.
        let position = u64::from_be_bytes(*position);
        if position <= cursor.1 {
            return Err("position out of order".into());
        }
        cursor.1 = position;
        // SPEC §6: the client validates each block itself and drops one outside its filter.
        let Ok(valid) = sbtp_core::validate_submitted(block, 0) else {
            continue;
        };
        if parent.is_none_or(|p| valid.block().parents().contains(&BlockId(p))) {
            tx.send((*issuer, block.to_vec()))
                .map_err(|_| "follower stopped")?;
        }
    }
    Ok(())
}
