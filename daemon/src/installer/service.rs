use std::{os::unix::fs::PermissionsExt as _, process::Command};

use serde::{Deserialize, Serialize};

use crate::Result;

#[derive(Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub content: String,
}

impl Service {
    pub(crate) fn install(&self) -> Result<()> {
        let path = format!("/etc/systemd/system/{}.service", self.name);
        std::fs::write(&path, &self.content)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        Ok(())
    }

    pub(crate) fn uninstall(self) -> Result<()> {
        let path = format!("/etc/systemd/system/{}.service", self.name);
        std::fs::remove_file(&path)?;
        Ok(())
    }

    pub(crate) fn reload(&self) -> Result<()> {
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        Ok(())
    }

    pub(crate) fn start(&self) -> Result<()> {
        let _ = Command::new("systemctl")
            .arg("start")
            .arg(&self.name)
            .status();
        Ok(())
    }

    pub(crate) fn stop(&self) -> Result<()> {
        let _ = Command::new("systemctl")
            .arg("stop")
            .arg(&self.name)
            .status();
        Ok(())
    }

    pub(crate) fn restart(&self) -> Result<()> {
        let _ = Command::new("systemctl")
            .arg("restart")
            .arg(&self.name)
            .status();
        Ok(())
    }

    pub(crate) fn disable(&self) -> Result<()> {
        let _ = Command::new("systemctl")
            .arg("disable")
            .arg(&self.name)
            .status();
        Ok(())
    }
}
