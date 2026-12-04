//! The follower binary: `sbtp-follower <config file>`, logs to stderr. Any signal may stop it:
//! every file it writes is replaced whole, and a restart reads every stream again (F2).

use std::process::ExitCode;

use sbtp_follower::Config;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let path = std::env::args().nth(1).unwrap_or_default();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("config {path:?}: {e}"));
    let result = text.and_then(|text| Config::parse(&text)).and_then(start);
    let Err(error) = result else {
        return ExitCode::SUCCESS;
    };
    tracing::error!(%error, "follower stopped");
    ExitCode::FAILURE
}

#[cfg(feature = "l2-takedown")]
fn start(config: Config) -> Result<(), String> {
    sbtp_follower::run(config, sbtp_follower::decode, &std::sync::Arc::default())
}

/// Until the `sbtp-l2` takedown API lands, the binary has no decoder and refuses to start.
#[cfg(not(feature = "l2-takedown"))]
fn start(_: Config) -> Result<(), String> {
    Err("built without the sbtp-l2 takedown API (feature `l2-takedown`)".into())
}
