use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{Error, Result, User};

#[derive(Serialize, Deserialize)]
pub struct Group(String);

impl From<String> for Group {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for Group {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl Group {
    pub(crate) fn create(&self) -> Result<()> {
        let output = Command::new("getent")
            .args(["group", self.0.as_str()])
            .output();

        if output.is_err() || !output.unwrap().status.success() {
            println!("Creating '{}' group...", self.0);
            let status = Command::new("groupadd").arg(self.0.as_str()).status()?;

            if !status.success() {
                return Err(Error::Command {
                    thing: format!("create group '{}'", self.0),
                    reason: status,
                });
            }
        }

        Ok(())
    }

    pub(crate) fn add_user(&self, user: &User) -> Result<()> {
        println!("Adding '{}' to '{}' group...", user.name, self.0);
        let status = Command::new("usermod")
            .args(["-aG", self.0.as_str(), user.name.as_str()])
            .status()?;

        if !status.success() {
            return Err(Error::Command {
                thing: format!("add user '{}' to group '{}'", user.name, self.0),
                reason: status,
            });
        }

        Ok(())
    }

    pub(crate) fn remove_user(&self, user: &User) -> Result<()> {
        println!("Removing '{}' from '{}' group...", user.name, self.0);
        let status = Command::new("gpasswd")
            .args(["-d", user.name.as_str(), self.0.as_str()])
            .status()?;

        if !status.success() {
            return Err(Error::Command {
                thing: format!("remove user '{}' from group '{}'", user.name, self.0),
                reason: status,
            });
        }

        Ok(())
    }

    pub(crate) fn delete(self) -> Result<()> {
        println!("Deleting '{}' group...", self.0);
        let status = Command::new("groupdel").arg(self.0.as_str()).status()?;

        if !status.success() {
            return Err(Error::Command {
                thing: format!("delete group '{}'", self.0),
                reason: status,
            });
        }

        Ok(())
    }
}
