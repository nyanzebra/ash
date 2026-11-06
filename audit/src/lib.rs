//! A tamper-evident audit log shared by the ASH daemons.
//!
//! One JSON object per line. Every record carries the SHA-256 of the record
//! before it, so deleting, reordering or editing a record is detectable with
//! [`verify`]. The file is opened append-only with mode 0640.
//!
//! The log fails closed: once a write has failed, [`Audit::record`] keeps
//! failing, so callers that must not act unaudited can simply propagate the
//! error.
//!
//! **Never put secrets in a record** (tokens, keys, CSRs, terminal content).
//! `detail` is for identifiers.

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{BufRead as _, BufReader, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

/// `prev_hash` of the first record of a log.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("audit log io error on '{0}': {1}")]
    Io(PathBuf, std::io::Error),

    #[error("audit log '{0}' is corrupt at line {1}: {2}")]
    Corrupt(PathBuf, usize, &'static str),

    #[error("audit log is unavailable after an earlier write failure")]
    Poisoned,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// An operation is about to be performed, written before it starts.
    Attempt,
    Ok,
    /// Refused for lack of permission.
    Denied,
    /// Permitted but failed.
    Error,
}

/// A record as stored, field order is part of the hash.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Record {
    /// Milliseconds since the unix epoch.
    pub ts: u64,
    pub seq: u64,
    /// The daemon that wrote it (`authd`, `ashd`, `ash-priv`).
    pub source: String,
    pub event: String,
    pub outcome: Outcome,
    /// Who did it: `admin:<id>`, `account:<id>`, `local`, `anonymous@<ip>`.
    pub actor: String,
    /// Identifiers and short reasons. Never secrets.
    pub detail: BTreeMap<String, String>,
    pub prev_hash: String,
    pub hash: String,
}

impl Record {
    fn compute_hash(&self) -> String {
        let mut unhashed = self.clone();
        unhashed.hash = String::new();
        let bytes = serde_json::to_vec(&unhashed).expect("record serialises");
        hex(digest(&SHA256, &bytes).as_ref())
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

struct State {
    file: Option<File>,
    seq: u64,
    prev_hash: String,
}

pub struct Audit {
    path: PathBuf,
    source: String,
    state: Mutex<State>,
}

/// Where a log ended, used to continue the chain.
struct Tail {
    seq: u64,
    hash: String,
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |err| Error::Io(path.to_owned(), err)
}

/// Verifies every record of the log at `path` and returns how many there are
/// and the hash of the last one.
pub fn verify(path: impl AsRef<Path>) -> Result<(u64, String)> {
    let tail = read_tail(path.as_ref())?;
    Ok((tail.seq, tail.hash))
}

fn read_tail(path: &Path) -> Result<Tail> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Tail {
                seq: 0,
                hash: GENESIS.to_owned(),
            });
        }
        Err(err) => return Err(io_err(path)(err)),
    };

    let corrupt = |line: usize, why| Error::Corrupt(path.to_owned(), line, why);
    let (mut seq, mut hash) = (0, GENESIS.to_owned());
    for (n, line) in BufReader::new(file).lines().enumerate() {
        let n = n + 1;
        let line = line.map_err(io_err(path))?;
        let record: Record = serde_json::from_str(&line).map_err(|_| corrupt(n, "not a record"))?;
        if record.seq != seq + 1 {
            return Err(corrupt(n, "sequence gap"));
        }
        if record.prev_hash != hash {
            return Err(corrupt(n, "chain broken"));
        }
        if record.hash != record.compute_hash() {
            return Err(corrupt(n, "record was modified"));
        }
        seq = record.seq;
        hash = record.hash;
    }
    Ok(Tail { seq, hash })
}

impl Audit {
    /// Opens (creating if needed) the log at `path` for `source`, after
    /// verifying the existing chain. A log that does not verify is refused:
    /// the daemon must not carry on writing to evidence that was tampered
    /// with.
    pub fn open(path: impl Into<PathBuf>, source: &str) -> Result<Self> {
        let path = path.into();
        let tail = read_tail(&path)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(&path)
            .map_err(io_err(&path))?;
        Ok(Self {
            path,
            source: source.to_owned(),
            state: Mutex::new(State {
                file: Some(file),
                seq: tail.seq,
                prev_hash: tail.hash,
            }),
        })
    }

    /// Stops the log as if a write had failed. For testing code that must
    /// fail closed when it can not audit.
    pub fn poison(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).file = None;
    }

    /// Appends a record. Returns once it is on disk.
    pub fn record(
        &self,
        event: &str,
        outcome: Outcome,
        actor: &str,
        detail: BTreeMap<String, String>,
    ) -> Result<Record> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut *guard;
        let Some(file) = state.file.as_mut() else {
            return Err(Error::Poisoned);
        };

        let mut record = Record {
            ts: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default(),
            seq: state.seq + 1,
            source: self.source.clone(),
            event: event.to_owned(),
            outcome,
            actor: actor.to_owned(),
            detail,
            prev_hash: state.prev_hash.clone(),
            hash: String::new(),
        };
        record.hash = record.compute_hash();

        let mut line = serde_json::to_vec(&record).expect("record serialises");
        line.push(b'\n');
        // One write call, so concurrent writers on O_APPEND never interleave.
        let written = file.write_all(&line).and_then(|()| file.sync_data());
        if let Err(err) = written {
            // A partial line would break the chain, stop writing for good.
            state.file = None;
            return Err(io_err(&self.path)(err));
        }

        state.seq = record.seq;
        state.prev_hash = record.hash.clone();
        Ok(record)
    }
}

/// Builds a `detail` map from pairs.
pub fn detail<'a>(pairs: impl IntoIterator<Item = (&'a str, String)>) -> BTreeMap<String, String> {
    pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn log() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        (dir, path)
    }

    fn write(audit: &Audit, n: usize) {
        for i in 0..n {
            audit
                .record(
                    "test.event",
                    Outcome::Ok,
                    "admin:1",
                    detail([("n", i.to_string())]),
                )
                .unwrap();
        }
    }

    #[test]
    fn chain_verifies_and_survives_reopen() {
        let (_dir, path) = log();
        let audit = Audit::open(&path, "authd").unwrap();
        write(&audit, 3);
        drop(audit);

        let (count, last) = verify(&path).unwrap();
        assert_eq!(count, 3);

        // continues the chain
        let audit = Audit::open(&path, "authd").unwrap();
        let next = audit
            .record("again", Outcome::Ok, "local", BTreeMap::new())
            .unwrap();
        assert_eq!(next.seq, 4);
        assert_eq!(next.prev_hash, last);
        assert_eq!(verify(&path).unwrap().0, 4);
    }

    #[test]
    fn file_is_private() {
        let (_dir, path) = log();
        Audit::open(&path, "authd").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn detects_edits_deletions_and_reordering() {
        let (_dir, path) = log();
        write(&Audit::open(&path, "authd").unwrap(), 4);
        let original = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = original.lines().collect();

        let check = |content: String, why: &str| {
            std::fs::write(&path, content).unwrap();
            let err = verify(&path).expect_err(why);
            assert!(matches!(err, Error::Corrupt(..)), "{why}: {err}");
            // and a daemon refuses to keep writing to it
            assert!(Audit::open(&path, "authd").is_err(), "{why}");
        };

        check(original.replace("admin:1", "admin:9"), "edited actor");
        check(
            [lines[0], lines[2], lines[3]].join("\n") + "\n",
            "deleted a record",
        );
        check(
            [lines[0], lines[2], lines[1], lines[3]].join("\n") + "\n",
            "reordered",
        );
        check(lines[..3].join("\n") + "\nnot json\n", "garbage");
        // truncating the tail is only detectable against an external copy of
        // the last hash, but the remaining prefix must still be consistent
        std::fs::write(&path, lines[..2].join("\n") + "\n").unwrap();
        assert_eq!(verify(&path).unwrap().0, 2);
    }

    #[test]
    fn records_are_one_line_json_with_the_documented_fields() {
        let (_dir, path) = log();
        let audit = Audit::open(&path, "ashd").unwrap();
        audit
            .record(
                "session.open",
                Outcome::Denied,
                "account:7",
                detail([("role", "ro".to_owned())]),
            )
            .unwrap();
        let line = std::fs::read_to_string(&path).unwrap();
        assert_eq!(line.lines().count(), 1);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        for field in [
            "ts",
            "seq",
            "source",
            "event",
            "outcome",
            "actor",
            "detail",
            "prev_hash",
            "hash",
        ] {
            assert!(value.get(field).is_some(), "{field}");
        }
        assert_eq!(value["outcome"], "denied");
        assert_eq!(value["source"], "ashd");
        assert_eq!(value["prev_hash"], GENESIS);
    }

    #[test]
    fn fails_closed_after_a_write_error() {
        let (_dir, path) = log();
        let audit = Audit::open(&path, "authd").unwrap();
        write(&audit, 1);
        // simulate a failing disk by replacing the handle with a read-only one
        audit.state.lock().unwrap().file = Some(File::open(&path).unwrap());
        assert!(
            audit
                .record("x", Outcome::Ok, "local", BTreeMap::new())
                .is_err()
        );
        assert!(matches!(
            audit.record("y", Outcome::Ok, "local", BTreeMap::new()),
            Err(Error::Poisoned)
        ));
        // nothing half written
        assert_eq!(verify(&path).unwrap().0, 1);
    }

    #[test]
    fn concurrent_writers_keep_the_chain() {
        let (_dir, path) = log();
        let audit = std::sync::Arc::new(Audit::open(&path, "authd").unwrap());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let audit = audit.clone();
                std::thread::spawn(move || write(&audit, 25))
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(verify(&path).unwrap().0, 200);
    }
}
