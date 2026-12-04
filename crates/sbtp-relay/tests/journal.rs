//! The submission journal: off by default, its line format, owner-only files, retention by
//! day (time injected, no sleeping), and its share of the disk quota.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, missing_docs)]

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{Relay, block, config};
use sbtp_core::BlockId;
use sbtp_relay::journal::{Journal, date};
use tempfile::TempDir;

const DAY: u64 = 86_400;
/// 2026-12-04T23:59:59Z.
const LATE: u64 = 1_796_428_799;

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.join("submissions"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn dates() {
    assert_eq!(date(0), "1970-01-01");
    assert_eq!(date(19_782), "2024-02-29");
    assert_eq!(date(LATE / DAY), "2026-12-04");
}

#[tokio::test]
async fn off_by_default() {
    let dir = TempDir::new().unwrap();
    let relay = Relay::start(config(&dir)).await;
    assert_eq!(relay.put(&block(&[], b"x").1).await.status, 201);
    relay.stop().await;
    assert!(!dir.path().join("submissions").exists());
}

#[tokio::test]
async fn one_owner_only_line_per_new_block() {
    let dir = TempDir::new().unwrap();
    let mut c = config(&dir);
    c.client_ip_header = Some("x-forwarded-for".parse().unwrap());
    c.submission_log_days = 365;
    let relay = Relay::start(c).await;
    let (id, bytes) = block(&[], b"x");
    let header = ["X-Forwarded-For: 2001:db8::1234"];
    assert_eq!(
        relay
            .raw("PUT", "/sbtp/v1/block", &header, &bytes)
            .await
            .status,
        201
    );
    // A duplicate is not a new submission.
    assert_eq!(
        relay
            .raw("PUT", "/sbtp/v1/block", &header, &bytes)
            .await
            .status,
        200
    );
    assert!(
        !relay
            .get("/sbtp/v1/info")
            .await
            .text()
            .contains("submission")
    );
    relay.stop().await;

    let names = files(dir.path());
    assert_eq!(names.len(), 1);
    let path = dir.path().join("submissions").join(&names[0]);
    let text = std::fs::read_to_string(&path).unwrap();
    let fields: Vec<&str> = text.strip_suffix('\n').unwrap().split('\t').collect();
    // UTC time, RFC 3339, of the file's day; the block id; the full address, not its /64; the
    // TCP peer, here the stand-in proxy, so that a forged header shows (review R-M-1).
    assert_eq!(fields.len(), 4, "{text}");
    let (time, day) = (fields[0], names[0].strip_suffix(".log").unwrap());
    assert!(time.len() == 20 && time.starts_with(&format!("{day}T")) && time.ends_with('Z'));
    assert_eq!(fields[1], id.to_string());
    assert_eq!(fields[2], "2001:db8::1234");
    assert_eq!(fields[3], "127.0.0.1");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&dir.path().join("submissions")), 0o700);
}

#[test]
fn retention_at_start_and_at_day_change() {
    let dir = TempDir::new().unwrap();
    let sub = dir.path().join("submissions");
    std::fs::create_dir(&sub).unwrap();
    let today = LATE / DAY;
    for name in [
        format!("{}.log", date(today - 400)),
        format!("{}.log", date(today - 366)),
        format!("{}.log", date(today - 365)),
        format!("{}.log", date(today - 364)),
        "notes.txt".into(),
        "1999-1-01.log".into(),
    ] {
        std::fs::write(sub.join(name), b"x\n").unwrap();
    }
    // At start: more than 365 days old goes; other names are never touched.
    let journal = Journal::open(dir.path(), 365, at(LATE)).unwrap().unwrap();
    let kept = [date(today - 365), date(today - 364), date(today)].map(|d| format!("{d}.log"));
    let mut expected = vec!["1999-1-01.log".to_string()];
    expected.extend(kept.iter().cloned());
    expected.push("notes.txt".into());
    assert_eq!(files(dir.path()), expected);

    // A line one second before midnight, one at midnight: two files, and the oldest one goes.
    let id = BlockId([7; 32]);
    let (ip, peer) = ("192.0.2.1".parse().unwrap(), "192.0.2.9".parse().unwrap());
    journal.record(at(LATE), &id, ip, peer).unwrap();
    journal.record(at(LATE + 1), &id, ip, peer).unwrap();
    let names = files(dir.path());
    assert!(!names.contains(&kept[0]), "{names:?}");
    assert!(names.contains(&format!("{}.log", date(today + 1))));
    let late = std::fs::read_to_string(sub.join(&kept[2])).unwrap();
    assert_eq!(
        late,
        format!("2026-12-04T23:59:59Z\t{id}\t192.0.2.1\t192.0.2.9\n")
    );
    let next = std::fs::read_to_string(sub.join(format!("{}.log", date(today + 1)))).unwrap();
    assert_eq!(
        next,
        format!("2026-12-05T00:00:00Z\t{id}\t192.0.2.1\t192.0.2.9\n")
    );

    // The day change with no block at all applies the retention too.
    assert!(files(dir.path()).contains(&kept[1]));
    journal.rotate(at(LATE + 2 * DAY)).unwrap();
    assert!(!files(dir.path()).contains(&kept[1]));
    // A day whose file cannot be created fails the write, which refuses the `PUT` (503).
    std::fs::set_permissions(&sub, PermissionsExt::from_mode(0o500)).unwrap();
    assert!(journal.record(at(LATE + 3 * DAY), &id, ip, peer).is_err());
    std::fs::set_permissions(&sub, PermissionsExt::from_mode(0o700)).unwrap();
}

/// Disk space allocated to `path`, as the relay counts it.
fn allocated(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().blocks() * 512
}

#[tokio::test]
async fn journal_counts_in_the_quota() {
    let dir = TempDir::new().unwrap();
    let mut c = config(&dir);
    let relay = Relay::start(c.clone()).await;
    assert_eq!(relay.put(&block(&[], b"first").1).await.status, 201);
    relay.stop().await;
    // Today's journal file, 4 MiB of real data; the quota leaves 2 MiB above the store.
    let store = allocated(&dir.path().join("relay.redb"));
    let sub = dir.path().join("submissions");
    std::fs::create_dir(&sub).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    std::fs::write(
        sub.join(format!("{}.log", date(now / DAY))),
        vec![b'x'; 4 << 20],
    )
    .unwrap();
    c.max_store_bytes = store + (2 << 20);

    // Journal off: its old files are left alone and not counted.
    let relay = Relay::start(c.clone()).await;
    assert_eq!(relay.put(&block(&[], b"second").1).await.status, 201);
    relay.stop().await;
    // Journal on: store and journal together are over the quota.
    c.submission_log_days = 365;
    let relay = Relay::start(c).await;
    let r = relay.put(&block(&[], b"third").1).await;
    assert_eq!((r.status, r.error()), (507, "StorageFull".into()));
    relay.stop().await;
}
