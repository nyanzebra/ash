#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cgroup fs err `{0}`")]
    CgroupFs(#[from] cgroups_rs::fs::error::Error),

    #[error("cgroup not found: {0}")]
    CgroupNotFound(String),

    #[error("cgroup operation failed: {0}")]
    CgroupOperation(String),
}

pub type Result<T> = std::result::Result<T, Error>;
