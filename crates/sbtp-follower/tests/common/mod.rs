//! Test harness: in-process relays on loopback ports with temporary stores, a follower on its
//! own thread, and a builder of grammar blocks. Keys come from public seeds only.
//!
//! Until the `sbtp-l2` takedown API lands, `stand_in` plays its part: each takedown block built
//! here is recorded with the decision it carries, and `stand_in` runs the real grammar check
//! (`sbtp_l2::validate`) then returns the recorded decision. It parses no takedown body.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc
)]
#![allow(missing_docs)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use sbtp_core::{BlockId, SigningKey, UnsignedBlock};
use sbtp_follower::{Decision, Notice};
use sbtp_l2::cbor::Value;
use sbtp_l2::{NewEdge, Rel, Target};
use tempfile::TempDir;

/// Proof of work of the test relays: cheap to mine in a debug build.
const TEST_POW: u32 = 8;

type Key = (Vec<[u8; 32]>, Vec<u8>);
static RECORDED: LazyLock<Mutex<HashMap<Key, Decision>>> = LazyLock::new(Mutex::default);

/// The stand-in `Decode`: the real grammar check, then the recorded decision.
pub fn stand_in(parents: &[[u8; 32]], payload: &[u8]) -> Option<Decision> {
    sbtp_l2::validate(parents, payload).ok()?;
    RECORDED
        .lock()
        .unwrap()
        .get(&(parents.to_vec(), payload.to_vec()))
        .cloned()
}

/// Fields drop in order: the relay stops before its directory is removed.
pub struct Relay {
    runtime: tokio::runtime::Runtime,
    pub url: String,
    pub dir: TempDir,
}

impl Relay {
    pub fn start() -> Self {
        Self::start_at("127.0.0.1:0")
    }

    /// A relay with a new store on `addr`.
    pub fn start_at(addr: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let mut config = sbtp_relay::Config::new(dir.path().to_path_buf());
        config.min_pow_difficulty = TEST_POW;
        config.deny_reload = Duration::from_millis(50);
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind(addr))
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        runtime.spawn(async move {
            let _ = sbtp_relay::run(listener, config, std::future::pending()).await;
        });
        Self { runtime, url, dir }
    }

    pub fn deny_file(&self) -> PathBuf {
        self.dir.path().join("deny.txt")
    }

    pub fn put(&self, block: &[u8]) {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build();
        let agent: ureq::Agent = agent.into();
        let reply = agent
            .put(&format!("{}/sbtp/v1/block", self.url))
            .send(block)
            .unwrap();
        assert!(
            matches!(reply.status().as_u16(), 200 | 201),
            "{}",
            reply.status()
        );
    }

    /// The status of `GET /block/{id}`.
    pub fn status(&self, id: &[u8; 32]) -> u16 {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build();
        let agent: ureq::Agent = agent.into();
        let url = format!("{}/sbtp/v1/block/{}", self.url, BlockId(*id));
        agent.get(&url).call().unwrap().status().as_u16()
    }
}

/// A follower on its own thread; stopped and joined on drop.
pub struct Follower {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), String>>>,
}

impl Follower {
    /// Starts a follower of `own` with these `issuer` config lines, its state in `state`.
    pub fn start(own: &Relay, issuers: &[String], state: &Path) -> Self {
        Self::start_with(&own.url, &own.deny_file(), issuers, state)
    }

    /// A follower of the relay at `url` writing `deny`.
    pub fn start_with(url: &str, deny: &Path, issuers: &[String], state: &Path) -> Self {
        let mut text = format!(
            "# test\ndeny_file {}\nstate_dir {}\nown_relay {url}/\n",
            deny.display(),
            state.display(),
        );
        for i in issuers {
            text.push_str(i);
            text.push('\n');
        }
        let config = sbtp_follower::Config::parse(&text).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || sbtp_follower::run(config, stand_in, &flag));
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.thread.take().map(JoinHandle::join);
        if !std::thread::panicking() {
            assert!(
                matches!(result, Some(Ok(Ok(())))),
                "follower failed: {result:?}"
            );
        }
    }
}

pub fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

pub fn hex(id: &[u8; 32]) -> String {
    BlockId(*id).to_string()
}

/// Waits up to 30 s for `cond`.
pub fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn pubkey(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

/// A signed block: (id, bytes).
pub fn block(seed: u8, parents: &[[u8; 32]], payload: &[u8]) -> ([u8; 32], Vec<u8>) {
    let parents: Vec<BlockId> = parents.iter().map(|p| BlockId(*p)).collect();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let mut b = UnsignedBlock {
        timestamp: u64::try_from(now.as_millis()).unwrap(),
        nonce: 0,
        pubkey: pubkey(seed),
        parents: &parents,
        payload,
    };
    let id = b.mine(TEST_POW, u64::MAX).unwrap();
    (id.0, b.sign(&key(seed)).unwrap())
}

/// An `sbtp.note` with no parent: a target, or an issuer's feed root.
pub fn note(seed: u8, text: &str) -> ([u8; 32], Vec<u8>) {
    let body = Value::Map(vec![("text", Value::Text(text))]);
    block(
        seed,
        &[],
        &sbtp_l2::encode(&[], "sbtp.note", &[], &body).unwrap(),
    )
}

fn edge<'a>(target: Target<'a>, rel: &'static str) -> NewEdge<'a> {
    NewEdge {
        target,
        rel: Rel::Core(rel),
        meta: Vec::new(),
    }
}

/// An `sbtp.erase_request` by `seed` retracting `targets`.
pub fn erase(seed: u8, targets: &[[u8; 32]]) -> ([u8; 32], Vec<u8>) {
    let edges: Vec<_> = (0..targets.len())
        .map(|i| edge(Target::Parent(i), "retracts"))
        .collect();
    let body = Value::Map(Vec::new());
    let payload = sbtp_l2::encode(targets, "sbtp.erase_request", &edges, &body).unwrap();
    RECORDED.lock().unwrap().insert(
        (targets.to_vec(), payload.clone()),
        Decision::Erase(targets.to_vec()),
    );
    block(seed, targets, &payload)
}

/// An `sbtp.notice` by `seed` on `feed_root`: `parents` as `p` targets, `others` as `block`
/// targets, `keys` in the body.
pub fn notice(
    seed: u8,
    feed_root: [u8; 32],
    deny: bool,
    parents: &[[u8; 32]],
    others: &[[u8; 32]],
    keys: &[[u8; 32]],
) -> ([u8; 32], Vec<u8>) {
    let all: Vec<[u8; 32]> = std::iter::once(feed_root)
        .chain(parents.iter().copied())
        .collect();
    let mut edges = vec![edge(Target::Parent(0), "in")];
    edges.extend((1..all.len()).map(|i| edge(Target::Parent(i), "cites")));
    edges.extend(others.iter().map(|b| edge(Target::Block(b), "cites")));
    let mut body = vec![
        ("action", Value::Text(if deny { "deny" } else { "undeny" })),
        ("category", Value::Text("other")),
        ("ref", Value::Text("case-1")),
    ];
    if !keys.is_empty() {
        body.push((
            "keys",
            Value::Array(keys.iter().map(|k| Value::Bytes(k)).collect()),
        ));
    }
    let payload = sbtp_l2::encode(&all, "sbtp.notice", &edges, &Value::Map(body)).unwrap();
    let decision = Decision::Notice(Notice {
        deny,
        category: "other".into(),
        reference: Some("case-1".into()),
        blocks: parents.iter().chain(others).copied().collect(),
        keys: keys.to_vec(),
    });
    RECORDED
        .lock()
        .unwrap()
        .insert((all.clone(), payload.clone()), decision);
    block(seed, &all, &payload)
}

/// An `issuer` configuration line.
pub fn issuer(seed: u8, feed_root: [u8; 32], policy: &str, source: &Relay) -> String {
    format!(
        "issuer {} {} {policy} {}",
        hex(&pubkey(seed)),
        hex(&feed_root),
        source.url
    )
}
