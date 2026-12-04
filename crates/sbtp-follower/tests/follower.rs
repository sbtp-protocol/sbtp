//! End-to-end tests of the follower against real in-process relays (TAKEDOWN.md §4).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{
    Follower, Relay, block, erase, hex, issuer, note, notice, notice_mined, pubkey, put, read,
    status, wait_for,
};
use tempfile::TempDir;

fn has(path: &Path, needle: &str) -> bool {
    read(path).contains(needle)
}

fn erase_line(target: &[u8; 32], request: &[u8; 32]) -> String {
    format!("block {} # follower erase {}", hex(target), hex(request))
}

/// F4: an erase request denies its author's targets (`451` after), never another key's. F2: a
/// restart reads every block again from position 0 and gives the same file.
#[test]
fn erase_request_end_to_end() {
    let relay = Relay::start();
    let state = TempDir::new().unwrap();
    let follower = Follower::start(&relay, &[], state.path());
    let (mine, mine_bytes) = note(1, "mine");
    let (other, other_bytes) = note(2, "someone else's");
    relay.put(&mine_bytes);
    relay.put(&other_bytes);
    let (request, request_bytes) = erase(1, &[mine, other]);
    relay.put(&request_bytes);
    let deny = relay.deny_file();
    wait_for("the erase line", || {
        has(&deny, &erase_line(&mine, &request))
    });
    wait_for("451", || relay.status(&mine) == 451);

    // Replay: a restarted follower reads every block again; a fresh request comes last.
    drop(follower);
    let before = read(&deny);
    let _follower = Follower::start(&relay, &[], state.path());
    let (third, third_bytes) = note(3, "after the restart");
    relay.put(&third_bytes);
    let (again, again_bytes) = erase(3, &[third]);
    relay.put(&again_bytes);
    let last = erase_line(&third, &again);
    wait_for("the replay", || has(&deny, &last));
    assert_eq!(read(&deny), format!("{before}{last}\n"));
    assert!(sbtp_follower::check_deny(&before).is_ok());
    // Read twice by now: another key's target is never denied.
    assert!(!before.contains(&hex(&other)));
    assert_eq!(relay.status(&other), 200);
}

/// F4: a target held nowhere waits, and is denied when it arrives with the request's key, or
/// dropped when it arrives with another key.
#[test]
fn pending_target_applied_when_it_arrives() {
    let relay = Relay::start();
    let state = TempDir::new().unwrap();
    let _follower = Follower::start(&relay, &[], state.path());
    let (late, late_bytes) = note(1, "published after its erasure");
    let (foreign, foreign_bytes) = note(2, "another author");
    let (request, request_bytes) = erase(1, &[late, foreign]);
    relay.put(&request_bytes);
    // The request is the relay's only block: read well before the targets arrive.
    std::thread::sleep(Duration::from_secs(2));
    assert!(!has(&relay.deny_file(), &hex(&late)));

    relay.put(&late_bytes);
    relay.put(&foreign_bytes);
    let line = erase_line(&late, &request);
    wait_for("the late target denied", || has(&relay.deny_file(), &line));
    wait_for("451", || relay.status(&late) == 451);
    assert!(!has(&relay.deny_file(), &hex(&foreign)));
    assert_eq!(relay.status(&foreign), 200);
}

/// F3, F5, F7: `auto` applies, `review` queues, keys always queue, an untrusted signer is
/// ignored, and `undeny` lifts only its issuer's lines, never an operator or erasure line.
#[test]
fn notices_policies_and_undeny_scope() {
    let relay = Relay::start();
    let (t1, t1_bytes) = note(1, "t1");
    let (t2, t2_bytes) = note(1, "t2");
    let (t3, t3_bytes) = note(1, "t3");
    let (t4, t4_bytes) = note(1, "t4");
    let mut lines = Vec::new();
    let mut root = |seed, policy| {
        let (root, root_bytes) = note(seed, "feed root");
        relay.put(&root_bytes);
        lines.push(issuer(seed, root, policy, &relay));
        root
    };
    let (auto, review, other_auto) = (root(11, "auto"), root(12, "review"), root(13, "auto"));
    for b in [&t1_bytes, &t2_bytes, &t3_bytes, &t4_bytes] {
        relay.put(b);
    }
    let operator = format!("block {}", hex(&t1));
    std::fs::write(relay.deny_file(), format!("# operator\n{operator}\n")).unwrap();
    let state = TempDir::new().unwrap();
    let _follower = Follower::start(&relay, &lines, state.path());
    let (erase_t3, erase_bytes) = erase(1, &[t3]);
    relay.put(&erase_bytes);
    // The erasure is applied before any notice: the erase request and the notices come on
    // different streams, and an erase request read after a notice denied its target waits for
    // the undeny (`erase_request_for_a_denied_target`), which comes only at the end here.
    let erasure = erase_line(&t3, &erase_t3);
    wait_for("the erasure", || has(&relay.deny_file(), &erasure));
    let (deny_auto, auto_bytes) = notice(11, auto, true, &[t1, t2, t3], &[], &[]);
    let (deny_other, other_bytes) = notice(13, other_auto, true, &[], &[t1], &[]);
    let (deny_review, review_bytes) = notice(12, review, true, &[t2], &[], &[]);
    let (deny_key, key_bytes) = notice(11, auto, true, &[], &[], &[pubkey(2)]);
    let (_, forged) = notice(14, auto, true, &[t4], &[], &[]);
    for bytes in [
        &auto_bytes,
        &other_bytes,
        &review_bytes,
        &key_bytes,
        &forged,
    ] {
        relay.put(bytes);
    }
    let deny = relay.deny_file();
    let mark = |n: &[u8; 32], seed| format!("# follower notice {} {}", hex(n), hex(&pubkey(seed)));
    let expected = [
        format!("block {} {}", hex(&t1), mark(&deny_auto, 11)),
        format!("block {} {}", hex(&t2), mark(&deny_auto, 11)),
        format!("block {} {}", hex(&t3), mark(&deny_auto, 11)),
        format!("block {} {}", hex(&t1), mark(&deny_other, 13)),
        erasure.clone(),
    ];
    wait_for("auto notices and the erasure", || {
        expected.iter().all(|l| has(&deny, l))
    });
    let queue = state.path().join("review.txt");
    wait_for("review entries", || {
        has(&queue, &hex(&deny_review)) && has(&queue, &hex(&deny_key))
    });
    let queued = read(&queue);
    let key_line = format!("key {} {}", hex(&pubkey(2)), mark(&deny_key, 11));
    assert!(queued.lines().any(|l| l == key_line), "{queued}");
    let review_line = format!("block {} {}", hex(&t2), mark(&deny_review, 12));
    assert!(queued.lines().any(|l| l == review_line), "{queued}");
    assert!(!has(&deny, &mark(&deny_review, 12)) && !has(&deny, "key "));

    // F7: issuer 11 lifts t1 and t3.
    relay.put(&notice(11, auto, false, &[t1, t3], &[], &[]).1);
    let [lifted1, kept2, lifted3, kept_other, _] = &expected;
    wait_for("undeny", || !has(&deny, lifted1) && !has(&deny, lifted3));
    let text = read(&deny);
    for kept in [&operator, kept2, kept_other, &erasure] {
        assert!(
            text.lines().any(|l| l == kept),
            "{kept} missing from\n{text}"
        );
    }
    assert!(sbtp_follower::check_deny(&text).is_ok());
    assert_eq!(relay.status(&t1), 451);
    // The forged notice came before the undeny on the same feed: read, and ignored (F3).
    assert!(!text.contains(&hex(&t4)));
}

/// F2: when the relay's `relay_id` changes, the stream resumes from position 0.
#[test]
fn relay_id_change_resumes_from_zero() {
    let first = Relay::start();
    let addr = first.url.trim_start_matches("http://").to_owned();
    let (deny_dir, state) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let deny = deny_dir.path().join("deny.txt");
    let _follower = Follower::start_with(&first.url, &deny, &[], state.path());
    for i in 0..3 {
        first.put(&note(2, &format!("filler {i}")).1);
    }
    let (t0, t0_bytes) = note(1, "first store");
    first.put(&t0_bytes);
    first.put(&erase(1, &[t0]).1); // position 5: the cursor is 5 once this is denied
    wait_for("the first store read", || has(&deny, &hex(&t0)));
    drop(first);

    // A new store at the same address: the request sits at position 2, below the old cursor.
    let second = Relay::start_at(&addr);
    let (target, target_bytes) = note(1, "second store");
    second.put(&target_bytes);
    let (request, request_bytes) = erase(1, &[target]);
    second.put(&request_bytes);
    for i in 0..4 {
        second.put(&note(2, &format!("later {i}")).1);
    }
    let line = erase_line(&target, &request);
    wait_for("the new store read from 0", || has(&deny, &line));
}

/// F6: a deny file the relay would reject is never rewritten; once fixed, the decision applies.
#[test]
fn malformed_deny_file_never_produced() {
    let relay = Relay::start();
    let (target, target_bytes) = note(1, "target");
    relay.put(&target_bytes);
    // Broken while the relay runs (it keeps its previous list; it would not start with it).
    let broken = "block not-hex\n";
    std::fs::write(relay.deny_file(), broken).unwrap();
    let state = TempDir::new().unwrap();
    let _follower = Follower::start(&relay, &[], state.path());
    relay.put(&erase(1, &[target]).1);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(read(&relay.deny_file()), broken);
    // The operator's fix, as a temporary file then a rename.
    let tmp = relay.dir.path().join("deny.txt.new");
    std::fs::write(&tmp, "# fixed\n").unwrap();
    std::fs::rename(&tmp, relay.deny_file()).unwrap();
    let deny = relay.deny_file();
    wait_for("the retried write", || has(&deny, &hex(&target)));
    assert!(sbtp_follower::check_deny(&read(&deny)).is_ok());
    wait_for("451", || relay.status(&target) == 451);
    let names = std::fs::read_dir(relay.dir.path()).unwrap().flatten();
    let names: Vec<String> = names
        .map(|e| e.file_name().to_string_lossy().into())
        .collect();
    assert!(
        names.iter().all(|n| !n.contains("follower-tmp")),
        "{names:?}"
    );
}

/// The deny grammar matches the relay's (`DenyList::load`).
#[test]
fn deny_grammar() {
    let id = "ab".repeat(32);
    let ok = format!("# c\n\nblock {id}\nkey {id} # note\n  block\t{id}  \n");
    assert!(sbtp_follower::check_deny(&ok).is_ok());
    let upper = format!("block {}", "AB".repeat(32));
    for bad in ["block", &format!("blocks {id}"), &upper, "x"] {
        assert!(sbtp_follower::check_deny(bad).is_err(), "{bad}");
    }
}

/// Configuration: exactly one source relay per issuer, every setting checked.
#[test]
fn config_rejects_bad_lines() {
    let parse = |text: &str| sbtp_follower::Config::parse(text).is_ok();
    let base = "deny_file /d\nstate_dir /s\nown_relay http://127.0.0.1:1\n";
    assert!(parse(base));
    let (k, r) = (hex(&pubkey(1)), hex(&block(1, &[], b"x").0));
    let line = format!("issuer {k} {r} auto http://a.example");
    assert!(parse(&format!("{base}{line}\n")));
    for bad in [
        format!("{line}\n{line}\n"),
        format!("issuer {k} {r} sometimes http://a.example\n"),
        format!("issuer {k} {r} auto http://a.example http://b.example\n"),
        format!("issuer {k} {r} auto https://a.example\n"), // no `wss://` yet
        "own_relay ftp://x\n".into(),
        "own_relay https://x\n".into(),
    ] {
        assert!(!parse(&format!("{base}{bad}")), "{bad}");
    }
    assert!(!parse("deny_file /d\nstate_dir /s\n"));
    // Peer relays are not supported yet: refused with a clear error, not ignored.
    let peer = sbtp_follower::Config::parse(&format!("{base}peer_relay http://p.example\n"));
    assert!(
        peer.err()
            .unwrap()
            .contains("peer_relay: not supported yet")
    );
}

/// Combined mode: relay and follower in one process. A follower that cannot start (its state
/// directory is a file) never stops the relay, and is restarted with its configuration re-read.
#[test]
fn combined_mode_isolates_the_follower() {
    let (dir, state) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"));
    let listener = listener.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut relay = sbtp_relay::Config::new(dir.path().to_path_buf());
    relay.min_pow_difficulty = 8;
    relay.deny_reload = Duration::from_millis(50);
    let deny = dir.path().join("deny.txt");
    let blocker = state.path().join("a-file");
    std::fs::write(&blocker, "").unwrap();
    let config = state.path().join("follower.conf");
    let text = |state: &Path| {
        let (deny, state) = (deny.display(), state.display());
        format!("deny_file {deny}\nstate_dir {state}\nown_relay {url}\n")
    };
    std::fs::write(&config, text(&blocker.join("state"))).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let path = config.clone();
    let served = runtime.spawn(async move {
        let shutdown = async {
            let _ = stopped.await;
        };
        sbtp_follower::with_relay(&path, relay, listener, shutdown).await
    });

    // The follower fails; the relay serves.
    let (target, target_bytes) = note(1, "target");
    put(&url, &target_bytes);
    let (request, request_bytes) = erase(1, &[target]);
    put(&url, &request_bytes);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(status(&url, &target), 200);
    assert!(!has(&deny, &hex(&target)));

    // Fixed configuration: the restarted follower applies the request.
    std::fs::write(&config, text(state.path())).unwrap();
    wait_for("the restarted follower", || {
        has(&deny, &erase_line(&target, &request))
    });
    wait_for("451", || status(&url, &target) == 451);
    let _ = stop.send(());
    runtime.block_on(served).unwrap().unwrap();
}

/// H-1, SPEC §4: blocks are validated at the own relay's difficulty, whichever relay they come
/// from. An issuer feed read from a relay at `d = 0` carries a notice below the own relay's `d`:
/// it is ignored, and the valid notice after it on the same feed is applied.
#[test]
fn blocks_below_the_own_difficulty_are_ignored() {
    let own = Relay::start();
    let source = Relay::start_with("127.0.0.1:0", 0);
    let (root, root_bytes) = note(5, "feed root");
    source.put(&root_bytes);
    let (weak_target, strong_target) = (note(1, "weak").0, note(1, "strong").0);
    let (_, weak) = notice_mined(5, root, true, &[weak_target], &[], &[], false);
    let (_, strong) = notice(5, root, true, &[strong_target], &[], &[]);
    assert!(sbtp_core::validate_submitted(&weak, 8).is_err());
    source.put(&weak);
    source.put(&strong);
    let state = TempDir::new().unwrap();
    let issuers = [issuer(5, root, "auto", &source)];
    let _follower = Follower::start(&own, &issuers, state.path());
    let deny = own.deny_file();
    wait_for("the valid notice", || has(&deny, &hex(&strong_target)));
    assert!(!has(&deny, &hex(&weak_target)));
}

/// M-1, F4: a transient failure (`503`) while fetching a target is retried, so the erasure is
/// applied; it does not wait for a target whose position has already gone by.
#[test]
fn transient_target_fetch_failure_is_retried() {
    let relay = Relay::start();
    let (target, target_bytes) = note(1, "target");
    relay.put(&target_bytes);
    let (request, request_bytes) = erase(1, &[target]);
    relay.put(&request_bytes);
    let fail = format!("GET /sbtp/v1/block/{}", hex(&target));
    let (proxy, failed) = flaky_proxy(&relay.url, fail);
    let state = TempDir::new().unwrap();
    let deny = relay.deny_file();
    let _follower = Follower::start_with(&proxy, &deny, &[], state.path());
    wait_for("the erase line", || {
        has(&deny, &erase_line(&target, &request))
    });
    assert!(
        failed.load(Ordering::SeqCst),
        "the proxy never failed a fetch"
    );
}

/// A loopback proxy to `upstream` that answers `503` to the first request whose head contains
/// `fail` and forwards everything else, WebSocket upgrades included: (URL, failed yet).
fn flaky_proxy(upstream: &str, fail: String) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = upstream.trim_start_matches("http://").to_owned();
    let failed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&failed);
    std::thread::spawn(move || {
        for mut client in listener.incoming().flatten() {
            let (upstream, fail, flag) = (upstream.clone(), fail.clone(), Arc::clone(&flag));
            std::thread::spawn(move || {
                let (mut head, mut byte) = (Vec::new(), [0_u8]);
                while !head.ends_with(b"\r\n\r\n") {
                    if client.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                if String::from_utf8_lossy(&head).contains(&fail)
                    && !flag.swap(true, Ordering::SeqCst)
                {
                    let reply = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = client.write_all(reply.as_bytes());
                    return;
                }
                let Ok(mut server) = TcpStream::connect(&upstream) else {
                    return;
                };
                let _ = server.write_all(&head);
                let (mut back, mut from) =
                    (client.try_clone().unwrap(), server.try_clone().unwrap());
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut back);
                    let _ = back.shutdown(Shutdown::Both);
                });
                let _ = std::io::copy(&mut client, &mut server);
                let _ = server.shutdown(Shutdown::Both);
            });
        }
    });
    (url, failed)
}

/// F4 with F7: an erase request read while a notice denies its target cannot fetch it (`451`), so
/// the target waits. When the notice's issuer lifts it, the follower fetches it again and the
/// erasure applies: the block stays denied, by its author's request.
#[test]
fn erase_request_for_a_denied_target() {
    let relay = Relay::start();
    let (t, t_bytes) = note(1, "t");
    relay.put(&t_bytes);
    let (root, root_bytes) = note(11, "feed root");
    relay.put(&root_bytes);
    let state = TempDir::new().unwrap();
    let lines = [issuer(11, root, "auto", &relay)];
    let _follower = Follower::start(&relay, &lines, state.path());
    relay.put(&notice(11, root, true, &[t], &[], &[]).1);
    wait_for("451", || relay.status(&t) == 451);
    let (request, request_bytes) = erase(1, &[t]);
    relay.put(&request_bytes);
    let deny = relay.deny_file();
    // The request is read once its position is past; nothing to write while `t` is denied.
    std::thread::sleep(Duration::from_secs(2));
    relay.put(&notice(11, root, false, &[t], &[], &[]).1);
    let line = erase_line(&t, &request);
    wait_for("the erasure after the undeny", || has(&deny, &line));
    let text = read(&deny);
    assert!(!text.contains("follower notice"), "{text}");
    wait_for("451", || relay.status(&t) == 451);
}

/// F4, F-M-1: many erase requests naming one target the relay does not hold cost one fetch when
/// an `undeny` lifts that target, not one wait per request: the next notice applies promptly.
#[test]
fn lifting_a_target_with_many_pending_requests_is_fast() {
    let relay = Relay::start();
    let (root, root_bytes) = note(11, "feed root");
    relay.put(&root_bytes);
    let (absent, _) = note(2, "never published here");
    let state = TempDir::new().unwrap();
    let lines = [issuer(11, root, "auto", &relay)];
    let _follower = Follower::start(&relay, &lines, state.path());
    relay.put(&notice(11, root, true, &[absent], &[], &[]).1);
    for seed in 20..60 {
        relay.put(&erase(seed, &[absent]).1);
    }
    // The unfiltered stream is in order: once this erasure is written, all 40 are pending.
    let (held, held_bytes) = note(3, "held");
    relay.put(&held_bytes);
    let (marker, marker_bytes) = erase(3, &[held]);
    relay.put(&marker_bytes);
    let deny = relay.deny_file();
    wait_for("the marker erasure", || {
        has(&deny, &erase_line(&held, &marker))
    });
    let start = Instant::now();
    relay.put(&notice(11, root, false, &[absent], &[], &[]).1);
    let (next, _) = note(4, "denied after the undeny");
    relay.put(&notice(11, root, true, &[next], &[], &[]).1);
    wait_for("the next notice", || has(&deny, &hex(&next)));
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "{:?}",
        start.elapsed()
    );
    assert!(!has(&deny, &hex(&absent)));
}

/// F4, F-M-2: an erase request read while an operator line denies its target is applied, without
/// a restart, once the operator removes that line: pending targets are fetched again on a timer.
#[test]
fn pending_target_rechecked_after_an_operator_line_goes() {
    let relay = Relay::start();
    let (target, target_bytes) = note(1, "denied by the operator");
    relay.put(&target_bytes);
    let deny = relay.deny_file();
    let operator = format!("block {}\n", hex(&target));
    std::fs::write(&deny, &operator).unwrap();
    wait_for("451", || relay.status(&target) == 451);
    let state = TempDir::new().unwrap();
    let recheck = Duration::from_secs(1);
    let _follower = Follower::start_tuned(&relay.url, &deny, &[], state.path(), recheck);
    let (request, request_bytes) = erase(1, &[target]);
    relay.put(&request_bytes);
    let (held, held_bytes) = note(3, "held");
    relay.put(&held_bytes);
    let (marker, marker_bytes) = erase(3, &[held]);
    relay.put(&marker_bytes);
    wait_for("the marker erasure", || {
        has(&deny, &erase_line(&held, &marker))
    });
    assert!(!has(&deny, &erase_line(&target, &request)));
    // The operator lifts the line by hand (copy, then rename).
    let text = read(&deny).replace(&operator, "");
    let tmp = deny.with_extension("tmp");
    std::fs::write(&tmp, text).unwrap();
    std::fs::rename(&tmp, &deny).unwrap();
    wait_for("the erasure", || has(&deny, &erase_line(&target, &request)));
}
