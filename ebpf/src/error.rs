use crate::config::PortRange;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("eBPF error: {}", chain(.0))]
    Ebpf(#[from] aya::EbpfError),

    #[error("eBPF program error: {}", chain(.0))]
    EbpfProgram(#[from] aya::programs::ProgramError),

    #[error("eBPF map error: {}", chain(.0))]
    EbpfMap(#[from] aya::maps::MapError),

    #[error("General error: {0}")]
    Anyhow(#[from] anyhow::Error),

    #[error("eBPF Program does not exist: {0}")]
    EbpfProgramNotFound(String),

    #[error("eBPF Map does not exist: {0}")]
    EbpfMapNotFound(String),

    #[error("an address can have at most {0} port ranges in one policy")]
    TooManyRanges(usize),

    #[error("allowed_addresses has no effect in blacklist mode, set mode = \"whitelist\"")]
    AllowedWithoutWhitelist,

    #[error("invalid address '{0}'")]
    InvalidAddress(String),

    #[error("invalid port range {0}")]
    InvalidPortRange(PortRange),
}

/// An error and its causes. aya keeps the errno of a failed syscall as the
/// `source()` of a `ProgramError`/`MapError`, so printing the error alone says
/// "`bpf_link_create` failed" and not why.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cause_of_a_failed_syscall_is_in_the_message() {
        let error = Error::from(aya::programs::ProgramError::SyscallError(
            aya::sys::SyscallError {
                call: "bpf_link_create",
                io_error: std::io::Error::from_raw_os_error(22),
            },
        ));
        let text = error.to_string();
        assert!(text.contains("bpf_link_create"), "{text}");
        assert!(text.contains("Invalid argument"), "{text}");
    }
}
