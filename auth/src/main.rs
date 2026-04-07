use std::{ffi::CString, fs::Permissions, io::Read, os::unix::fs::PermissionsExt as _};

use daemon::Daemon;

use clap::Parser as _;
use serde::{Deserialize, Serialize};

mod error;
use error::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Config {
    address: String,
    port: u16,
}

#[derive(Debug, clap::Parser)]
#[command(version, about = "ASH Daemon - Secure containerized shell server", long_about = None)]
enum Args {
    Install,
    Uninstall,
    Start,
}

#[tokio::main]
async fn main() -> Result<()> {
    let daemon: Daemon = toml::from_str(include_str!("../daemon.toml")).expect("daemon");
    match Args::parse() {
        Args::Install => {
            daemon.install()?;
        }
        Args::Uninstall => {
            daemon.uninstall()?;
        }
        Args::Start => {
            let (writer, reader) = fifo::open("/tmp/ash-auth")?;
            loop {
                reader.read_exact()
            }
        }
    }

    Ok(())
}
