//! The follower binary, logs to stderr:
//! - `sbtp-follower <config file>`: the follower alone, next to a relay;
//! - `sbtp-follower --with-relay <config file>`: the relay, configured by its `SBTP_*` variables
//!   (`deploy/README.md`), and the follower in one process.
//!
//! Any signal may stop it: every file it writes is replaced whole, and a restart reads every
//! stream again (F2).

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use sbtp_follower::Config;

fn main() -> ExitCode {
    let log = tracing_subscriber::fmt(); // no ANSI support compiled in
    log.with_writer(std::io::stderr).init();
    let alone = |config| sbtp_follower::run(config, &Arc::default());
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [path] => Config::load(Path::new(path)).and_then(alone),
        [flag, path] if flag == "--with-relay" => with_relay(Path::new(path)),
        _ => Err("usage: sbtp-follower [--with-relay] <config file>".into()),
    };
    if let Err(error) = &result {
        tracing::error!(%error, "stopped");
    }
    ExitCode::from(u8::from(result.is_err()))
}

/// Combined mode: a bad follower configuration fails at once; later follower failures do not.
fn with_relay(path: &Path) -> Result<(), String> {
    use tokio::signal::unix::{SignalKind, signal};
    Config::load(path)?;
    sbtp_relay::log::install_panic_hook();
    let relay = sbtp_relay::Config::from_env().map_err(|name| format!("{name}: invalid value"))?;
    // As the relay binary: loopback by default, public exposure through a TLS reverse proxy.
    let listen = std::env::var("SBTP_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind(&listen).await;
        let listener = listener.map_err(|e| format!("{listen}: {e}"))?;
        tracing::info!(listen, "listening");
        let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
        let shutdown = async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        };
        sbtp_follower::with_relay(path, relay, listener, shutdown).await
    })
}
