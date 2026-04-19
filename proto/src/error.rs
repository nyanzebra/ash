#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Invalid discriminant '{got}' (max: '{max}')")]
    InvalidDiscriminant { got: u8, max: usize },

    #[error("Invalid data")]
    InvalidData,

    #[error("Insufficient buffer space")]
    InsufficientBuffer,

    #[error("Content too large; must be <= '{max}' but was '{size}'")]
    ContentTooLarge { max: usize, size: usize },

    #[error("IO '{0}'")]
    IO(#[from] std::io::Error),
}

// in proto
impl Error {
    pub fn invalid_discriminant(got: u8, max: usize) -> Self {
        Self::InvalidDiscriminant { got, max }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
