use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::Result;

#[derive(Serialize, Deserialize)]
pub struct Bootstrap {
    pub path: String,
    pub content: String,
}

impl Bootstrap {
    pub(crate) fn install(&self) -> Result<()> {
        if PathBuf::from(&self.path).exists() {
            return Ok(());
        }

        std::fs::write(&self.path, &self.content)?;

        Ok(())
    }

    pub(crate) fn uninstall(self) -> Result<()> {
        std::fs::remove_file(&self.path)?;

        Ok(())
    }
}
