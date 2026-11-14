#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame too large ({0} bytes)")]
    TooLarge(usize),
    #[error("malformed frame: {0}")]
    Malformed(#[from] broto::Error),
    #[error("{0} unused bytes after the message")]
    Trailing(usize),
    #[error("the peer closed the connection")]
    Closed,
}

pub type Result<T> = std::result::Result<T, Error>;
