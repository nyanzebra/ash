use std::os::unix::fs::PermissionsExt as _;

use serde::{Deserialize, Serialize};

use crate::Result;

#[derive(Serialize, Deserialize)]
pub struct Binary {
    pub name: String,
    pub src: String,
    pub dest: String,
}

impl Binary {
    pub(crate) fn install(&self) -> Result<()> {
        std::fs::copy(&self.src, &self.dest)?;
        std::fs::set_permissions(&self.dest, std::fs::Permissions::from_mode(0o755))?;

        Ok(())
    }

    pub(crate) fn uninstall(self) -> Result<()> {
        std::fs::remove_file(&self.dest)?;
        Ok(())
    }
}
