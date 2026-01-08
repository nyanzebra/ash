#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("eBPF error: {0}")]
    Ebpf(#[from] aya::EbpfError),

    #[error("eBPF program error: {0}")]
    EbpfProgram(#[from] aya::programs::ProgramError),
}

pub type Result<T> = std::result::Result<T, Error>;
