use std::{
    fs::read_dir,
    io::{self, ErrorKind},
    path::Path,
    sync::{Arc, OnceLock, atomic::Ordering},
};

use ash_log::{
    AuditBackend, FileBackend, FnErrorSink, HmacChainIntegrity, KeyRedactor, Logger,
    MultiAuditBackend, StderrAuditBackend,
};

use crate::{Bridge, Config, Error, HEALTHY, Result, tail::Tail};

pub(crate) static LOGGER: OnceLock<Arc<Logger>> = OnceLock::new();

/// Key names whose values never reach the log, a backstop for `params` and
/// metadata. Identifiers (account, role, session, ...) are not listed on
/// purpose, they are what an audit log is for.
const REDACTED_KEYS: &[&str] = &[
    "password",
    "secret",
    "token",
    "private_key",
    "csr",
    "credential",
    "authorization",
];

pub(crate) fn init_with_key(cfg: &Config, key: &[u8]) -> Result<()> {
    if LOGGER.get().is_some() {
        return Err(Error::LogAlreadyInitialized);
    }

    let level = cfg.effective_level();
    let logger = Arc::new(
        Logger::builder(backend(cfg)?)
            .integrity(Arc::new(chain(cfg, key)?))
            .min_level(level.into())
            .redact(Arc::new(KeyRedactor::new(REDACTED_KEYS.iter().copied())))
            .build(),
    );
    LOGGER
        .set(logger.clone())
        .map_err(|_| Error::LogAlreadyInitialized)?;

    if cfg.install_log_bridge {
        log::set_boxed_logger(Box::new(Bridge::from(logger)))?;
        log::set_max_level(level.into());
    }
    Ok(())
}

/// The audit file, and stderr (the journal, under systemd).
fn backend(cfg: &Config) -> Result<Arc<dyn AuditBackend>> {
    HEALTHY.store(true, Ordering::SeqCst);
    let file = FileBackend::builder(&cfg.audit_path)
        .rotation(cfg.rotation())
        .errors(Arc::new(FnErrorSink::new(|_err| {
            HEALTHY.store(false, Ordering::SeqCst);
            eprintln!("[ash] AUDIT WRITE FAILED: refusing new sessions");
        })))
        .build()?;
    Ok(Arc::new(MultiAuditBackend::from_arcs(vec![
        Arc::new(file),
        Arc::new(StderrAuditBackend),
    ])))
}

/// The chain, continued from the files of a previous run if there are any.
fn chain(cfg: &Config, key: &[u8]) -> Result<HmacChainIntegrity> {
    let chain = match find_resume_point(&cfg.audit_path)? {
        Some(tail) => HmacChainIntegrity::resume(key, tail.mac, tail.index),
        None => HmacChainIntegrity::new(key),
    };
    Ok(chain.writer(cfg.writer.clone()))
}

/// The highest chain index across the active file and its rotated siblings.
/// `None` if there is nothing yet, an error if there are files that hold no
/// chained entry, so a new chain is never started over them.
fn find_resume_point(active: &Path) -> Result<Option<Tail>> {
    let dir = active.parent().unwrap_or_else(|| Path::new("."));
    let base = active
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "audit path has no file name"))?;

    let mut best: Option<Tail> = None;
    let mut saw_data = false;

    for entry in read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(|name| name.starts_with(base)) {
            continue;
        }
        saw_data |= entry.metadata()?.len() > 0;
        if let Some(tail) = Tail::last_in(&entry.path())?
            && best.as_ref().is_none_or(|best| tail.index > best.index)
        {
            best = Some(tail);
        }
    }

    match best {
        None if saw_data => Err(Error::ChainIsInvalid),
        best => Ok(best),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod resume {
        use super::*;

        #[test]
        fn continues_from_what_the_logger_wrote() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit.jsonl");
            // the shape `FileBackend` writes: the stamp lives in the metadata
            std::fs::write(
                &path,
                concat!(
                    r#"{"metadata":{"chain_index":6,"mac":"aa","writer":"w"}}"#,
                    "\n",
                    r#"{"metadata":{"chain_index":7,"mac":"bb","writer":"w"}}"#,
                    "\n",
                    "{torn",
                ),
            )
            .unwrap();

            let tail = find_resume_point(&path).unwrap().unwrap();
            assert_eq!((tail.index, tail.mac.as_str()), (7, "bb"));
        }

        #[test]
        fn starts_a_new_chain_when_there_is_nothing_yet() {
            let dir = tempfile::tempdir().unwrap();
            assert!(
                find_resume_point(&dir.path().join("audit.jsonl"))
                    .unwrap()
                    .is_none()
            );
        }

        #[test]
        fn refuses_files_without_a_chained_entry() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit.jsonl");
            std::fs::write(&path, "{}\n").unwrap();

            assert!(matches!(
                find_resume_point(&path),
                Err(Error::ChainIsInvalid)
            ));
        }
    }
}
