use std::process::ExitStatus;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("Not root")]
    NotRoot,

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to modify group {0}")]
    Group(String),

    #[error("Failed to modify user {0} in group {1}")]
    UserInGroup(String, String),

    #[error("Failed to modify user {0}")]
    User(String),

    #[error("Failed to modify directory {0}")]
    Directory(String),

    #[error("Command failed for {thing} due to {reason}")]
    Command { thing: String, reason: ExitStatus },
}

pub type Result<T> = std::result::Result<T, Error>;
