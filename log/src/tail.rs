use std::{
    fs::File,
    io::{Read as _, Seek as _, SeekFrom},
    path::Path,
};

use crate::Result;

/// How much of the end of a file is searched for its last entry.
const TAIL_WINDOW: u64 = 256 * 1024;

/// The stamp of the last entry of a chain.
pub(crate) struct Tail {
    pub(crate) mac: String,
    pub(crate) index: u64,
}

impl Tail {
    /// The stamp of one line of the log, which carries it in the metadata of
    /// its event. `None` for a line that is not a chained entry.
    fn parse(line: &str) -> serde_json::Result<Option<Self>> {
        let event: serde_json::Value = serde_json::from_str(line)?;
        let stamp = || {
            let metadata = event.get("metadata")?;
            Some(Self {
                mac: metadata.get("mac")?.as_str()?.to_owned(),
                index: metadata.get("chain_index")?.as_u64()?,
            })
        };
        Ok(stamp())
    }

    /// The last valid chained entry in one file, scanning back from the end.
    pub(crate) fn last_in(path: &Path) -> Result<Option<Self>> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(TAIL_WINDOW)))?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;

        for line in String::from_utf8_lossy(&buf).lines().rev() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match Self::parse(line) {
                Ok(Some(tail)) => return Ok(Some(tail)),
                Ok(None) => {}
                // a torn write, or the partial first line of the window
                Err(_) => eprintln!("[ash] skipping unparseable line while resuming audit chain"),
            }
        }
        Ok(None)
    }
}
