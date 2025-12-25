use std::path::PathBuf;

use clap::Parser;
use log::info;

mod cgroup;
mod config;
mod daemon;
mod ebpf;
mod error;
mod server;

use crate::{
    daemon::{DaemonInstaller, DaemonServer},
    error::Result,
};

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

    match matches {
        Args::Install => {
            let installer = DaemonInstaller::new();
            installer.install()?;
            info!("Daemon installed successfully");
            info!("Start with: sudo systemctl start ashd");
        }
        Args::Uninstall => {
            let installer = DaemonInstaller::new();
            installer.uninstall()?;
            info!("Daemon uninstalled successfully");
        }
        Args::Start { config } => {
            let daemon = DaemonServer::from_config_path(PathBuf::from(config).as_path())?;
            info!("Starting ASH daemon...");
            daemon.start().await?;
        }
    }

    Ok(())
}
