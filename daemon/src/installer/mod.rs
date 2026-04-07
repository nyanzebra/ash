mod binary;
pub use binary::Binary;

mod bootstrap;
pub use bootstrap::Bootstrap;

mod directory;
pub use directory::Directory;

mod group;
pub use group::Group;

mod service;
pub use service::Service;

mod user;
pub use user::User;

use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Daemon installer
#[derive(Serialize, Deserialize)]
pub struct Daemon {
    pub users: Vec<User>,
    pub groups: Vec<Group>,

    pub directories: Vec<Directory>,

    pub bootstrap: Option<Bootstrap>,
    pub service: Service,
    pub binary: Binary,
    pub help: String,
}

impl Daemon {
    /// Install the daemon (requires root)
    pub fn install(&self) -> Result<()> {
        println!("Installing daemon...");

        // Check if running as root
        if !is_root() {
            return Err(Error::NotRoot);
        }

        // Create groups
        for group in &self.groups {
            group.create()?;
        }

        // Create users
        for user in &self.users {
            user.create()?;
            for group in &user.belongs_to {
                group.add_user(user)?;
            }
        }

        // Create directories
        for dir in &self.directories {
            dir.create()?;
        }

        // Install binary
        self.binary.install()?;

        // Install systemd service
        self.service.install()?;

        // Create any necessary bootstrap files
        if let Some(bootstrap) = self.bootstrap.as_ref() {
            bootstrap.install()?
        };

        // Reload service
        self.service.reload()?;

        println!("{}", self.help);

        Ok(())
    }

    /// Uninstall the daemon
    pub fn uninstall(mut self) -> Result<()> {
        println!("Uninstalling daemon...");

        if !is_root() {
            return Err(Error::NotRoot);
        }

        // Remove service file
        self.service.stop()?;
        self.service.disable()?;
        self.service.uninstall()?;

        // Remove bootstrapping files
        if let Some(bootstrap) = self.bootstrap.take() {
            bootstrap.uninstall()?
        };

        // Remove binary
        self.binary.uninstall()?;

        // Reload systemd
        let _ = Command::new("systemctl").arg("daemon-reload").status();

        // Remove directories
        for directory in self.directories {
            directory.delete()?;
        }

        // Remove users
        for user in self.users {
            for group in &user.belongs_to {
                group.remove_user(&user)?;
            }
            user.delete()?;
        }

        // Remove groups
        for group in self.groups {
            group.delete()?;
        }

        Ok(())
    }
}

/// Check if running as root
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}
