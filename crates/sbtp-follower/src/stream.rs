//! Reading blocks from relays (SPEC §5, §6; TAKEDOWN F2): one `/subscribe` per stream, on its own
//! thread, every block in the stream's filter handed over.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use sbtp_core::{BlockId, MAX_BLOCK_LEN};
use serde_json::Value;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{self, Message, stream::MaybeTlsStream};

/// First pause before reconnecting; it doubles after each error (SPEC §6: exponential back-off).
const RECONNECT: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A relay pings every 20 s (SPEC §6); this much silence is a dead connection.
const SILENCE: Duration = Duration::from_secs(90);
/// SPEC §6: a frame is a position and one block; anything larger is refused unread.
const MAX_FRAME: usize = MAX_BLOCK_LEN + 8;

/// A valid block, and the issuer whose feed it came from (`None`: an unfiltered stream).
pub type Event = (Option<usize>, Vec<u8>);

/// A stream: relay URL, feed root filter, and the issuer whose feed it is.
pub struct Stream(pub String, pub Option<[u8; 32]>, pub Option<usize>);

/// `GET url`: the status and at most `max` bytes of body; relay answers are untrusted.
/// SPEC §7: after a `429` it waits `Retry-After` (1 s without it), so nobody repeats sooner;
/// at most 30 s, since the decision loop waits with it (the caller retries later anyway).
pub fn get(url: &str, max: u64) -> Result<(u16, Vec<u8>), String> {
    let builder = ureq::Agent::config_builder().http_status_as_error(false);
    let builder = builder.proxy(None).max_redirects(0); // SPEC §5: never follow a redirect
    let timeout = Some(Duration::from_secs(30));
    let agent: ureq::Agent = builder.timeout_global(timeout).build().into();
    let mut reply = agent.get(url).call().map_err(|e| e.to_string())?;
    let status = reply.status().as_u16();
    if status == 429 {
        let after = reply.headers().get("retry-after").map(|v| v.to_str());
        let after = after.and_then(|v| v.ok()?.trim().parse().ok()).unwrap_or(1);
        std::thread::sleep(Duration::from_secs(after.min(30)));
    }
    // Reading past `max + 1` bytes is an error: memory stays bounded; the callers' own checks
    // (layer 0 length, JSON) reject a body of exactly `max + 1`.
    let body = reply.body_mut().with_config().limit(max.saturating_add(1));
    Ok((status, body.read_to_vec().map_err(|e| e.to_string())?))
}

/// The `field` of the relay's `/info` (SPEC §5), as `read` reads it.
pub fn info<T>(relay: &str, field: &str, read: fn(&Value) -> Option<T>) -> Result<T, String> {
    let (_, body) = get(&format!("{relay}/sbtp/v1/info"), 16_384)?;
    let info: Value = serde_json::from_slice(&body).unwrap_or_default();
    let value = info.get(field).and_then(read);
    value.ok_or_else(|| format!("/info: no {field}"))
}

/// The block `id` from `relay`, valid under SPEC §4 at difficulty `d` with R1. `None` only when
/// the relay says it does not serve it (`404`, `451`) or serves an invalid one; any other
/// failure is an error, so that the caller retries rather than wait for a block already gone by.
pub fn block(relay: &str, id: &[u8; 32], d: u32) -> Result<Option<Vec<u8>>, String> {
    let id = BlockId(*id);
    let url = format!("{relay}/sbtp/v1/block/{id}");
    match get(&url, MAX_BLOCK_LEN as u64)? {
        (200, b) if sbtp_core::validate_requested(&b, d, &id).is_ok() => Ok(Some(b)),
        (200 | 404 | 451, _) => Ok(None),
        (status, _) => Err(format!("{url}: status {status}")),
    }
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
    let id = info(relay, "relay_id", |v| v.as_str().map(str::to_owned))?;
    if id != cursor.0 {
        tracing::info!(relay, "reading from position 0 of a new relay_id");
        *cursor = (id, 0);
    }
    let filter = parent.map_or_else(String::new, |p| format!("&parent={}", BlockId(p)));
    let rest = relay.strip_prefix("http").ok_or("relay URL")?;
    let url = format!("ws{rest}/sbtp/v1/subscribe?since={}{filter}", cursor.1);
    let limits = WebSocketConfig::default().max_message_size(Some(MAX_FRAME));
    let limits = Some(limits.max_frame_size(Some(MAX_FRAME)));
    let ws = tungstenite::client::connect_with_config(url.as_str(), limits, 0);
    let (mut ws, _) = ws.map_err(|e| e.to_string())?;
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
        // SPEC §6: a block outside the filter is dropped; the decision loop validates the rest
        // at the own relay's difficulty (SPEC §4).
        let Ok(parsed) = sbtp_core::parse(block) else {
            continue;
        };
        if parent.is_none_or(|p| parsed.parents().contains(&BlockId(p))) {
            tx.send((*issuer, block.to_vec()))
                .map_err(|_| "follower stopped")?;
        }
    }
    Ok(())
}
