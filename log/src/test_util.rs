//! The `tests` feature: one logger per process, writing to a temporary file,
//! with a fixed key. Reached through [`crate::init`].

use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

use crate::{Config, init_with_key};

static PATH: OnceLock<PathBuf> = OnceLock::new();

pub(crate) fn init() {
    PATH.get_or_init(|| {
        let path = tempfile::tempdir().unwrap().keep().join("audit.jsonl");
        init_with_key(&Config::new(&path, "test"), &[b'k'; 32]).unwrap();
        path
    });
}

/// The audit file. Every test in the process shares it, so match on what a
/// test caused itself, other tests write there too.
pub fn path_for_tests() -> &'static Path {
    PATH.get().expect("audit_log::init() must run first")
}

/// Everything the process has logged so far.
pub fn read_for_tests() -> String {
    crate::flush();
    std::fs::read_to_string(path_for_tests()).unwrap()
}
