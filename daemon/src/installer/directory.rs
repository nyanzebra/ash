use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Serialize, Deserialize)]
pub struct Directory {
    pub path: String,
    pub permissions: i32,
    pub group: String,
    pub user: String,
}

impl Directory {
    pub(crate) fn create(&self) -> Result<()> {
        std::fs::create_dir_all(&self.path)?;

        // Set permissions
        let status = Command::new("chmod")
            .arg(format!("{:o}", self.permissions))
            .arg(self.path.as_str())
            .status()?;

        if !status.success() {
            return Err(Error::Command {
                thing: format!("set permissions on {}", self.path),
                reason: status,
            });
        }

        // Set ownership
        let status = Command::new("chown")
            .arg(format!("{}:{}", self.user, self.group))
            .arg(self.path.as_str())
            .status()?;

        if !status.success() {
            return Err(Error::Command {
                thing: format!("set ownership on {}", self.path),
                reason: status,
            });
        }

        Ok(())
    }

    pub(crate) fn delete(self) -> Result<()> {
        std::fs::remove_dir_all(&self.path)?;

        Ok(())
    }
}
