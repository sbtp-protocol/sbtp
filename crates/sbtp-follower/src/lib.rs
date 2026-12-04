//! # sbtp-follower
//!
//! The notice follower of `TAKEDOWN.md` §4: it reads `sbtp.erase_request` and `sbtp.notice` blocks
//! from relays, validates them itself and writes the deny file of the one relay it runs next to.
//! "Fx" names a rule of `TAKEDOWN.md` §4. It never purges a block (F8) and never logs a payload
//! or a key.
//!
//! It keeps no cursor on disk: every start reads every stream from position 0, which F2 makes
//! harmless (a block applied twice gives the same file) and leaves no state to corrupt. Pending
//! erase targets are rebuilt the same way. Its only file of its own is `review.txt` in
//! `state_dir`, the queue the operator reads.

mod decision;
mod stream;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use decision::{Decision, Notice, decode};
use sbtp_core::{BlockId, MAX_BLOCK_LEN};
use stream::Stream;

/// The relay reloads its deny file every 2 s; the `451` check waits a little longer (F6).
const CHECK_AFTER: Duration = Duration::from_secs(3);
/// Bound on pending erase targets (96 bytes each), so that requests naming blocks that never
/// arrive cannot grow memory without limit.
const MAX_PENDING: usize = 100_000;
/// Pending targets fetched again per pass (F4), so that a pass never holds the decision loop long.
const MAX_RECHECK: usize = 64;

/// A block identifier or a public key.
type Id = [u8; 32];

/// A trusted issuer (F1): its key, its feed root (parent 0 of its notices, N1), policy `auto`
/// (`true`) or `review` (F5), and the one relay its feed is read from.
pub struct Issuer(pub Id, pub Id, pub bool, pub String);

/// The configuration file, one setting per line, `#` starts a comment:
/// `deny_file <path>`, `state_dir <path>`, `own_relay <url>` and any number of
/// `issuer <key hex> <feed root hex> auto|review <source relay url>`. URLs are `http://` only.
#[derive(Default)]
pub struct Config {
    /// The relay's `deny.txt`.
    pub deny_file: PathBuf,
    /// Where `review.txt` is written.
    pub state_dir: PathBuf,
    /// The relay whose deny file this is, read unfiltered for erase requests (F2).
    pub own_relay: String,
    /// Trusted issuers (F1).
    pub issuers: Vec<Issuer>,
    /// How often pending erase targets are fetched again (F4): 60 s from [`Config::parse`].
    pub recheck: Duration,
}

impl Config {
    /// Reads and parses the configuration file at `path`.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or [`Config::parse`] fails.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()));
        Self::parse(&text?)
    }

    /// Parses the configuration file text.
    ///
    /// # Errors
    ///
    /// The first line that does not parse (a repeated issuer key included), or a missing setting.
    pub fn parse(text: &str) -> Result<Self, String> {
        let recheck = Duration::from_secs(60);
        let mut c = Self {
            recheck,
            ..Self::default()
        };
        // No `wss://` support yet: an `https://` relay could never be streamed.
        let url = |u: &str| {
            u.starts_with("http://")
                .then(|| u.trim_end_matches('/').to_owned())
        };
        let id = |h: &str| h.parse::<BlockId>().ok().map(|b| b.0);
        for (line, n) in text.lines().zip(1_usize..) {
            let line = line.split('#').next().unwrap_or_default();
            let ok = match line.split_whitespace().collect::<Vec<_>>().as_slice() {
                [] => true,
                ["deny_file", p] => set(&mut c.deny_file, p.into()),
                ["state_dir", p] => set(&mut c.state_dir, p.into()),
                ["own_relay", u] => url(u).map(|u| c.own_relay = u).is_some(),
                ["peer_relay", ..] => return Err("peer_relay: not supported yet".into()),
                ["issuer", key, root, policy @ ("auto" | "review"), source] => {
                    let auto = *policy == "auto";
                    let issuer = id(key).zip(id(root)).zip(url(source));
                    // F1: one source relay per issuer, so one order of its decisions.
                    let new = |k: &Id| c.issuers.iter().all(|i| i.0 != *k);
                    let issuer = issuer.filter(|((k, _), _)| new(k));
                    let issuer = issuer.map(|((k, r), s)| Issuer(k, r, auto, s));
                    issuer.map(|i| c.issuers.push(i)).is_some()
                }
                _ => false,
            };
            if !ok {
                return Err(format!("config line {n}: not understood"));
            }
        }
        let missing = [&c.deny_file, &c.state_dir].map(|p| p.as_os_str().is_empty());
        if c.own_relay.is_empty() || missing.contains(&true) {
            return Err("config: deny_file, state_dir and own_relay are required".into());
        }
        Ok(c)
    }
}

/// Runs the follower until `stop` is set and every stream has seen it.
///
/// # Errors
///
/// The state directory cannot be created, or every stream stopped.
pub fn run(config: Config, stop: &Arc<AtomicBool>) -> Result<(), String> {
    std::fs::create_dir_all(&config.state_dir).map_err(|e| e.to_string())?;
    let (tx, rx) = sync_channel(64);
    let feeds = config.issuers.iter().enumerate();
    let feeds = feeds.map(|(i, is)| Stream(is.3.clone(), Some(is.1), Some(i)));
    let own = Stream(config.own_relay.clone(), None, None);
    for s in feeds.chain(std::iter::once(own)) {
        let (tx, stop) = (tx.clone(), Arc::clone(stop));
        std::thread::spawn(move || stream::follow(&s, &tx, &stop));
    }
    drop(tx);
    let f = &mut Follower(config, BTreeSet::new(), None, [0; 32]);
    let (stopped, mut last) = (|| stop.load(Ordering::Relaxed), Instant::now());
    // Ends when every stream has ended: after `stop`, or never (they reconnect forever).
    loop {
        let event = rx.recv_timeout(Duration::from_secs(1));
        // F4: a target denied here when its request was read is served once that line goes.
        if last.elapsed() >= f.0.recheck {
            last = Instant::now();
            _ = f
                .recheck(None)
                .inspect_err(|error| tracing::warn!(%error, "recheck"));
        }
        let (issuer, block) = match event {
            Ok(event) => event,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => continue,
        };
        // Nothing is skipped: a decision that cannot be written is retried, in order.
        while !stopped()
            && let Err(error) = f.handle(issuer, &block)
        {
            tracing::error!(%error, "decision not applied, retrying in 5 s");
            std::thread::sleep(Duration::from_secs(5));
        }
    }
    let ended = stopped().then_some(());
    ended.ok_or_else(|| "every stream stopped".into())
}

/// Combined mode: the relay (`sbtp_relay::run` on `listener` until `shutdown`) and the follower
/// of the configuration file at `path`, in one process. The follower runs on its own threads and
/// is restarted (configuration re-read) 5 s after it fails or panics, so it never stops the relay.
///
/// # Errors
///
/// The relay fails.
pub async fn with_relay(
    path: &Path,
    relay: sbtp_relay::Config,
    listener: tokio::net::TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let (path, stop) = (path.to_owned(), Arc::new(AtomicBool::new(false)));
    let flag = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            let (path, stop) = (path.clone(), Arc::clone(&flag));
            let ended = std::thread::spawn(move || run(Config::load(&path)?, &stop)).join();
            let ended = ended.unwrap_or_else(|_| Err("panic".into()));
            let Err(error) = ended else { continue };
            tracing::error!(%error, "follower failed, restarting in 5 s; the relay goes on");
            std::thread::sleep(Duration::from_secs(5));
        }
    });
    let served = sbtp_relay::run(listener, relay, shutdown).await;
    stop.store(true, Ordering::Relaxed); // the follower ends with the relay
    served.map_err(|e| e.to_string())
}

/// Configuration, the erase targets not held yet (F4): (target, key, request), and the own
/// relay's `min_pow_difficulty`, read from its `/info` on first use.
/// and where the next recheck pass starts.
struct Follower(Config, BTreeSet<(Id, Id, Id)>, Option<u32>, Id);

impl Follower {
    /// Applies one valid block, read from `issuer`'s feed or from an unfiltered stream.
    fn handle(&mut self, issuer: Option<usize>, bytes: &[u8]) -> Result<(), String> {
        // SPEC §4 "its own d": the own relay's `min_pow_difficulty`, read once per run.
        let read = |v: &serde_json::Value| u32::try_from(v.as_u64()?).ok();
        let own = || stream::info(&self.0.own_relay, "min_pow_difficulty", read);
        let d = self.2.map_or_else(own, Ok)?;
        self.2 = Some(d);
        // F3, SPEC §4: every block at the own relay's d, whichever relay it came from.
        let Ok(valid) = sbtp_core::validate_submitted(bytes, d) else {
            return Ok(());
        };
        let (block, id, key) = (valid.block(), valid.block_id().0, *valid.block().pubkey());
        // F4: a pending target arrived; denied only under its request's key.
        self.resolve(id, key)?;
        let parents: Vec<Id> = block.parents().iter().map(|p| p.0).collect();
        let feed = issuer.and_then(|i| self.0.issuers.get(i));
        // F3: only the issuer's own notices, on its own feed root.
        let trusted = feed.filter(|is| is.0 == key && parents.first() == Some(&is.1));
        let trusted = trusted.map(|is| is.2);
        match (decode(&parents, block.payload()), feed.is_some(), trusted) {
            (Some(Decision::Erase(targets)), false, _) => self.erase(id, key, &targets, d),
            (Some(Decision::Notice(n)), _, Some(auto)) => self.notice(id, key, auto, &n),
            _ => Ok(()),
        }
    }

    /// F4: `target`, by `author`, is held: its pending entries with that key are denied, the
    /// others dropped.
    fn resolve(&mut self, target: Id, author: Id) -> Result<(), String> {
        let from = (target, [0; 32], [0; 32]);
        let entries: Vec<_> = self
            .1
            .range(from..)
            .take_while(|p| p.0 == target)
            .copied()
            .collect();
        let mine = entries.iter().filter(|p| p.1 == author);
        let lines: Vec<_> = mine.map(|p| erase_line(&target, &p.2)).collect();
        if !lines.is_empty() {
            self.edit(&lines, |_| false)?;
        }
        for p in &entries {
            self.1.remove(p);
        }
        Ok(())
    }

    /// F4: fetches pending targets again, each once, at most `MAX_RECHECK`: `only` these, or the
    /// next distinct ones after the last pass. One answer serves all of a target's entries.
    fn recheck(&mut self, only: Option<&[Id]>) -> Result<(), String> {
        let Some(d) = self.2 else { return Ok(()) };
        let after = |t: Id| self.1.range((t, [255; 32], [255; 32])..).next();
        let first = after(self.3).or_else(|| self.1.first()).map(|p| p.0);
        let next = std::iter::successors(first, |t| after(*t).map(|p| p.0));
        let targets: Vec<Id> =
            only.map_or_else(|| next.take(MAX_RECHECK).collect(), <[Id]>::to_vec);
        for t in targets.into_iter().take(MAX_RECHECK) {
            self.3 = t;
            if let Some(bytes) = stream::block(&self.0.own_relay, &t, d)? {
                let author = sbtp_core::parse(&bytes).map(|b| *b.pubkey());
                self.resolve(t, author.map_err(|_| "target")?)?;
            }
        }
        Ok(())
    }

    /// F4: a target held with the request's key is denied, for good; one held with another key
    /// is ignored; one the own relay does not hold waits until it arrives.
    fn erase(&mut self, request: Id, key: Id, targets: &[Id], d: u32) -> Result<(), String> {
        let mut deny = Vec::new();
        for t in targets {
            let held = stream::block(&self.0.own_relay, t, d)?; // a transient failure: retried
            match held.as_deref().map(sbtp_core::parse) {
                Some(Ok(b)) if *b.pubkey() == key => deny.push(erase_line(t, &request)),
                Some(_) => {} // another author's block: never denied because of this request
                None if self.1.len() < MAX_PENDING => _ = self.1.insert((*t, key, request)),
                None => tracing::warn!(request = %hex(&request), "too many pending targets"),
            }
        }
        if deny.is_empty() {
            return Ok(()); // nothing to add: the file is not even read
        }
        self.edit(&deny, |_| false)
    }

    /// F5 and F7 for the notice `id` of `issuer`.
    fn notice(&mut self, id: Id, issuer: Id, auto: bool, n: &Notice) -> Result<(), String> {
        let mark = format!("# follower notice {} {}", hex(&id), hex(&issuer));
        let blocks = n.blocks.iter().map(|b| format!("block {} {mark}", hex(b)));
        let keys = n.keys.iter().map(|k| format!("key {} {mark}", hex(k)));
        let lines: Vec<String> = blocks.chain(keys).collect();
        // F5: a notice with keys always goes to review (a stolen issuer key silencing authors).
        if !auto || !n.keys.is_empty() {
            return self.queue(id, n, &lines);
        }
        if n.deny {
            return self.edit(&lines, |_| false);
        }
        // F7: only the lines marked for this issuer whose target is a target of this notice.
        let issuer = hex(&issuer);
        self.edit(&[], |line| {
            let (rule, mark) = line.split_once('#').unwrap_or_default();
            let mark: Vec<&str> = mark.split_whitespace().collect();
            let target = rule.trim().strip_prefix("block ").map(str::trim);
            let target = target.and_then(|h| h.parse::<BlockId>().ok());
            matches!(mark.as_slice(), ["follower", "notice", _, k] if *k == issuer)
                && target.is_some_and(|t| n.blocks.contains(&t.0))
        })?;
        // F4: an erase request read while a target was denied here (`451`) left it pending.
        // Once the relay has reloaded the file (one wait per notice), fetch each lifted target
        // once. The block is served meanwhile, for a few seconds.
        if self.1.iter().any(|p| n.blocks.contains(&p.0)) {
            std::thread::sleep(CHECK_AFTER);
            self.recheck(Some(&n.blocks))?;
        }
        Ok(())
    }

    /// F5: adds the notice to `review.txt` once, as the lines the operator would paste.
    fn queue(&self, id: Id, n: &Notice, lines: &[String]) -> Result<(), String> {
        let path = self.0.state_dir.join("review.txt");
        let (text, head) = (read(&path)?, format!("# notice {}", hex(&id)));
        if text.lines().any(|l| l.starts_with(&head)) {
            return Ok(());
        }
        let category = &n.category; // `sbtp-l2` reads an unknown one as `other` (TAKEDOWN §2)
        let reference = n.reference.as_deref().unwrap_or_default().escape_default();
        let action = if n.deny { "deny" } else { "undeny" };
        let head = format!("{head} category {category} ref \"{reference}\" {action}");
        let prefix = if n.deny { "" } else { "# " };
        let entry = lines.iter().map(|l| format!("{prefix}{l}"));
        let entry = join(std::iter::once(head).chain(entry));
        replace(&path, &(text + &entry + "\n"))?;
        tracing::info!(notice = %hex(&id), "notice queued for review");
        Ok(())
    }

    /// F6: re-reads the deny file, adds `add`, drops the lines `remove` selects, and replaces the
    /// file if that changed it; then checks that the relay answers `451` for added blocks.
    fn edit(&self, add: &[String], remove: impl Fn(&str) -> bool) -> Result<(), String> {
        let old = read(&self.0.deny_file)?;
        // A file the relay rejects is never rewritten: the operator fixes it first.
        check_deny(&old).map_err(|e| format!("deny file invalid, left unchanged: {e}"))?;
        let mut lines: Vec<&str> = old.lines().filter(|l| !remove(l)).collect();
        let removed = old.lines().count().saturating_sub(lines.len());
        let fresh = add.iter().filter(|a| !lines.contains(&a.as_str()));
        let fresh: Vec<&String> = fresh.collect();
        if removed == 0 && fresh.is_empty() {
            return Ok(());
        }
        lines.extend(fresh.iter().map(|a| a.as_str()));
        let text = join(lines.iter().map(|l| (*l).to_owned()));
        check_deny(&text)?;
        replace(&self.0.deny_file, &text)?;
        tracing::info!(added = fresh.len(), removed, "deny file written");
        let ids = fresh
            .iter()
            .filter_map(|l| l.strip_prefix("block ")?.get(..64));
        let url = |id| format!("{}/sbtp/v1/block/{id}", self.0.own_relay);
        let urls: Vec<_> = ids.map(url).collect();
        std::thread::spawn(move || {
            std::thread::sleep(CHECK_AFTER);
            for url in urls {
                if stream::get(&url, MAX_BLOCK_LEN as u64).is_ok_and(|r| r.0 == 200) {
                    tracing::warn!(%url, "relay still serves a denied block: deny file rejected?");
                }
            }
        });
        Ok(())
    }
}

/// The relay's deny file grammar (`sbtp-relay` `DenyList::load`): after removing a `#` comment,
/// each line is empty or `block|key <64 lowercase hex>`. Any other line rejects the whole file.
///
/// # Errors
///
/// The first line that the relay would reject.
pub fn check_deny(text: &str) -> Result<(), String> {
    for (line, n) in text.lines().zip(1_usize..) {
        let rule = line.split('#').next().unwrap_or_default().trim();
        let (kind, hex) = rule.split_once(char::is_whitespace).unwrap_or((rule, ""));
        let ok = matches!(kind, "block" | "key") && hex.trim().parse::<BlockId>().is_ok();
        if !ok && !rule.is_empty() {
            return Err(format!("line {n}: not `block|key <hex>`"));
        }
    }
    Ok(())
}

fn erase_line(target: &Id, request: &Id) -> String {
    format!("block {} # follower erase {}", hex(target), hex(request))
}

fn hex(id: &Id) -> String {
    BlockId(*id).to_string()
}

fn set<T>(slot: &mut T, value: T) -> bool {
    *slot = value;
    true
}

/// Each line followed by a newline.
fn join(lines: impl Iterator<Item = String>) -> String {
    lines.fold(String::new(), |text, line| text + &line + "\n")
}

/// The file's text, empty when it does not exist.
fn read(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        r => r.map_err(|e| format!("{}: {e}", path.display())),
    }
}

/// Writes a temporary file in the same directory, syncs it, then renames it over `path` (F6).
fn replace(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("follower-tmp");
    let write = || {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    write().map_err(|e| format!("{}: {e}", path.display()))
}
