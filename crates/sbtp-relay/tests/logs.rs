//! The operational logs: fixed event names, throttling, and never a client address or a key.
//! One test per binary: the subscriber that captures the output is global.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#![allow(clippy::arithmetic_side_effects, missing_docs)]

mod common;

use std::io::Write;
use std::sync::Mutex;
use std::time::Duration;

use common::{Relay, block, config, key};
use tempfile::TempDir;

static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logs() -> String {
    String::from_utf8(LOGS.lock().unwrap().clone()).unwrap()
}

fn lines<'a>(logs: &'a str, event: &str) -> Vec<&'a str> {
    let field = format!("event={event} ");
    logs.lines().filter(|l| l.contains(&field)).collect()
}

const A: &str = "X-Forwarded-For: 198.51.100.23";
const B: &str = "X-Forwarded-For: 2001:db8:abcd:12::99";

#[tokio::test]
async fn events_are_throttled_and_hold_no_address_or_key() {
    // The options of `main.rs`, writing to a buffer.
    tracing_subscriber::fmt()
        .with_writer(|| Capture)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    let dir = TempDir::new().unwrap();
    let mut c = config(&dir);
    c.client_ip_header = Some("x-forwarded-for".parse().unwrap());
    c.submission_log_days = 365;
    c.log_period = Duration::from_secs(2);
    (c.rate_per_sec, c.rate_burst) = (1.0, 30.0);
    let relay = Relay::start(c).await;

    let (a, a_bytes) = block(&[], b"a");
    let (_, b_bytes) = block(&[], b"b");
    for bytes in [&a_bytes, &b_bytes] {
        let r = relay.raw("PUT", "/sbtp/v1/block", &[A], bytes).await;
        assert_eq!(r.status, 201);
    }
    // 451 on GET and on PUT.
    relay.write_deny(&format!("block {a}\n"));
    let get_a = format!("/sbtp/v1/block/{a}");
    for _ in 0..200 {
        if relay.raw("GET", &get_a, &[A], b"").await.status == 451 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r = relay.raw("PUT", "/sbtp/v1/block", &[A], &a_bytes).await;
    assert_eq!((r.status, r.error()), (451, "Denied".into()));
    // 429 from another client, many times.
    let mut limited = 0;
    for _ in 0..40 {
        let r = relay.raw("GET", "/sbtp/v1/info", &[B], b"").await;
        limited += usize::from(r.status == 429);
    }
    assert!(limited >= 5, "{limited}");

    // Within one period, one line per event name, the first with nothing suppressed.
    let first = logs();
    for event in ["block_stored", "denied", "rate_limited"] {
        let found = lines(&first, event);
        assert_eq!(found.len(), 1, "{event}: {first}");
        assert!(found[0].contains("suppressed=0"), "{}", found[0]);
    }
    assert!(lines(&first, "denied")[0].contains("error=\"Denied\""));
    assert!(lines(&first, "rate_limited")[0].contains("error=\"RateLimited\""));
    assert_eq!(lines(&first, "relay_started").len(), 1);

    // After the period, the next line counts what was suppressed.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(relay.raw("GET", &get_a, &[A], b"").await.status, 451);
    let all = logs();
    let denied = lines(&all, "denied");
    assert_eq!(denied.len(), 2, "{all}");
    assert!(!denied[1].contains("suppressed=0"), "{}", denied[1]);
    relay.stop().await;

    // Never an address, a prefix of one, or a key; block ids are allowed.
    let all = logs();
    // Hex as `BlockId` prints it.
    let pubkey = sbtp_core::BlockId(key(1).verifying_key().to_bytes()).to_string();
    for secret in ["198.51.100", "2001:db8", "127.0.0.1", &pubkey] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }
    assert!(all.contains(&a.to_string()));
    // The journal holds the address the logs do not.
    let journal = std::fs::read_dir(dir.path().join("submissions")).unwrap();
    let path = journal.map(|e| e.unwrap().path()).next().unwrap();
    assert!(
        std::fs::read_to_string(path)
            .unwrap()
            .contains("198.51.100.23")
    );
}
