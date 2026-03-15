#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("eBPF error: {0}")]
    Ebpf(#[from] aya::EbpfError),

    #[error("eBPF program error: {0}")]
    EbpfProgram(#[from] aya::programs::ProgramError),

    #[error("eBPF map error: {0}")]
    EbpfMap(#[from] aya::maps::MapError),

    #[error("General error: {0}")]
    Anyhow(#[from] anyhow::Error),

    #[error("eBPF Program does not exist: {0}")]
    EbpfProgramNotFound(String),

    #[error("eBPF Map does not exist: {0}")]
    EbpfMapNotFound(String),
}

pub type Result<T> = std::result::Result<T, Error>;
