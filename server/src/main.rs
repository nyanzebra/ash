use std::{
    fmt::{Display, Formatter, Result as FmtResult},
    path::PathBuf,
};

use clap::Parser;
use log::info;

use daemon::{Binary, Daemon, Directory, Group, Service, User};
use uuid::Uuid;

mod cgroup;
mod config;
// mod daemon;
mod error;
// mod server;

use crate::error::Result;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Role(String);

impl From<&str> for Role {
    fn from(s: &str) -> Self {
        Role(s.to_string())
    }
}

impl Display for Role {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct SessionId {
    pub role: Role,
    pub id: Uuid,
}

impl SessionId {
    pub(crate) fn new(role: Role, id: Uuid) -> Self {
        SessionId { role, id }
    }
}

impl Display for SessionId {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(f, "{}-{}", self.role, self.id)
    }
}

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH Daemon - Secure containerized shell server", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start {
        #[arg(short, long, default_value = "/etc/ash/config.toml")]
        config: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let matches = Args::parse();

    let dirs = [
        ("/etc/ash/roles", 0o755, "root", "root"),
        ("/etc/ash/authorized_keys", 0o755, "ash", "ash"),
        ("/var/lib/ash", 0o750, "ash", "ash"),
        ("/var/lib/ash/ebpf", 0o750, "ash", "ash"),
        ("/var/log/ash", 0o750, "ash", "ash"),
    ];

    let daemon = Daemon {
        users: vec![User {
            name: "ash".to_owned(),
            belongs_to: vec!["bpf".into()],
        }],
        groups: vec!["bpf".into()],
        directories: vec![Directory {
            path: "/etc/ash".to_owned(),
            permissions: 0o755,
            group: "root".to_owned(),
            user: "root".to_owned(),
        }],
        bootstrap: None,
        service: Service {
            name: "ashd.service".to_owned(),
            content: "empty".to_owned(),
        },
        binary: Binary {
            name: "ashd".to_owned(),
            src: "ashd".to_owned(),
            dest: "/usr/local/bin/ashd".to_owned(),
        },
        help: "todo".to_owned(),
    };

    println!("{:?}", toml::to_string(&daemon));

    match matches {
        Args::Install => {
            daemon.install()?;
            info!("Daemon installed successfully");
            info!("Start with: sudo systemctl start ashd");
        }
        Args::Uninstall => {
            daemon.uninstall()?;
            info!("Daemon uninstalled successfully");
        }
        Args::Start { config } => {
            // let daemon = DaemonServer::from_config_path(PathBuf::from(config).as_path())?;
            // info!("Starting ASH daemon...");
            // daemon.start().await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use daemon::*;

    #[test]
    fn example() {
        let daemon: Daemon = toml::from_str(include_str!("../daemon.toml")).unwrap();

        println!("{:?}", toml::to_string(&daemon));
    }
}
