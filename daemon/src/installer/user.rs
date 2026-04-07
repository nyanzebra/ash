use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{Error, Group, Result};

#[derive(Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub belongs_to: Vec<Group>,
}

impl User {
    pub(crate) fn create(&self) -> Result<()> {
        let status = Command::new("useradd")
            .arg("-M")
            .arg("-r")
            .arg("-s")
            .arg("/usr/sbin/nologin")
            .arg(self.name.as_str())
            .status()?;

        if !status.success() {
            return Err(Error::Command {
                thing: format!("create user '{}'", self.name),
                reason: status,
            });
        }

        Ok(())
    }

    pub(crate) fn delete(self) -> Result<()> {
        let status = Command::new("userdel").arg(self.name.as_str()).status()?;

        if !status.success() {
            return Err(Error::Command {
                thing: format!("delete user '{}'", self.name),
                reason: status,
            });
        }

        Ok(())
    }
}
