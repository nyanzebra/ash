mod config;
mod error;
pub use error::{Error, Result};

mod installer;
pub use installer::{Binary, Bootstrap, Daemon, Directory, Group, Service, User};
