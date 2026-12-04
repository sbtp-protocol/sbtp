//! The submission journal (deploy/README.md): one line per block stored for the first time, with
//! the time and the client address, so that an operator can answer as a host for what its relay
//! stores. Off by default. Kept apart from the logs, which never hold an address.

use std::fs::Permissions;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use sbtp_core::BlockId;

const DAY: u64 = 86_400;

/// `YYYY-MM-DD` of `days` since 1970-01-01 (H. Hinnant's `civil_from_days`).
// `days` comes from the system clock: far below any overflow.
#[allow(clippy::arithmetic_side_effects)]
#[must_use]
pub fn date(days: u64) -> String {
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{d:02}", era * 400 + yoe + u64::from(m <= 2))
}

/// The file of the current day and the allocated bytes of the other files.
struct Today {
    day: u64,
    file: File,
    older: u64,
}

/// One file per UTC day, `submissions/YYYY-MM-DD.log`, owner-only.
pub struct Journal {
    dir: PathBuf,
    days: u64,
    today: Mutex<Today>,
}

fn day_of(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / DAY
}

impl Journal {
    /// The journal under `data_dir`, keeping each day `days` days; `None` when `days` is 0.
    ///
    /// # Errors
    ///
    /// The directory or today's file cannot be created.
    pub fn open(data_dir: &Path, days: u64, now: SystemTime) -> io::Result<Option<Self>> {
        if days == 0 {
            return Ok(None);
        }
        let dir = data_dir.join("submissions");
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        // Personal data: owner-only even if the directory existed with wider rights.
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
        let today = Mutex::new(rotate(&dir, days, day_of(now))?);
        Ok(Some(Self { dir, days, today }))
    }

    /// The file of `now`'s day, moving to it (and applying the retention) at a day change.
    fn current(&self, now: SystemTime) -> io::Result<MutexGuard<'_, Today>> {
        let mut t = self.today.lock().unwrap_or_else(PoisonError::into_inner);
        if t.day != day_of(now) {
            *t = rotate(&self.dir, self.days, day_of(now))?;
        }
        Ok(t)
    }

    /// Applies the retention at a day change, even on a day without blocks.
    ///
    /// # Errors
    ///
    /// The new day's file cannot be opened.
    pub fn rotate(&self, now: SystemTime) -> io::Result<()> {
        self.current(now).map(drop)
    }

    /// Allocated bytes of every journal file, as the store's quota counts them.
    pub fn bytes(&self) -> u64 {
        let t = self.today.lock().unwrap_or_else(PoisonError::into_inner);
        let current = t
            .file
            .metadata()
            .map_or(0, |m| m.blocks().saturating_mul(512));
        t.older.saturating_add(current)
    }

    /// Appends `time ⇥ block id ⇥ client address ⇥ TCP peer` and syncs it, so that no stored block lacks
    /// its line after a crash (the store commits only after this returns).
    ///
    /// # Errors
    ///
    /// Rotation or the write failed.
    pub fn record(
        &self,
        now: SystemTime,
        id: &BlockId,
        client: IpAddr,
        peer: IpAddr,
    ) -> io::Result<()> {
        let mut t = self.current(now)?;
        let s = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() % DAY;
        let (h, m, s) = (s / 3600, s % 3600 / 60, s % 60);
        let line = format!(
            "{}T{h:02}:{m:02}:{s:02}Z\t{id}\t{client}\t{peer}\n",
            date(t.day)
        );
        // A write cut short is truncated away, so that the next line never starts mid-line.
        let len = t.file.metadata()?.len();
        if let Err(e) = t.file.write_all(line.as_bytes()) {
            let _ = t.file.set_len(len);
            return Err(e);
        }
        t.file.sync_data()
    }
}

/// Opens the file of `day` and deletes the files more than `days` days older, so that every
/// line is kept at least `days` days.
fn rotate(dir: &Path, days: u64, day: u64) -> io::Result<Today> {
    let name = format!("{}.log", date(day));
    // Names sort as dates; anything not shaped `YYYY-MM-DD.log` is never touched.
    let cutoff = format!("{}.log", date(day.saturating_sub(days)));
    let (mut older, mut deleted, mut failed) = (0u64, 0u32, 0u32);
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.file_name();
        let Some(file) = file.to_str().filter(|f| is_day_file(f)) else {
            continue;
        };
        if *file < *cutoff {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => deleted = deleted.saturating_add(1),
                Err(_) => failed = failed.saturating_add(1),
            }
        } else if *file != *name {
            older = older.saturating_add(entry.metadata()?.blocks().saturating_mul(512));
        }
    }
    if deleted > 0 || failed > 0 {
        tracing::info!(event = %"journal_pruned", deleted, failed);
    }
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(dir.join(name))?;
    Ok(Today { day, file, older })
}

fn is_day_file(name: &str) -> bool {
    let shape = "0000-00-00.log".bytes();
    name.len() == 14
        && (name.bytes().zip(shape)).all(|(c, p)| c == p || (p == b'0' && c.is_ascii_digit()))
}
