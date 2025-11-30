use serde::{Deserialize, Serialize};

pub mod controllers;
use controllers::cpu::CpuLimits;

/// Cgroup resource limits
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct CgroupLimits {
    /// CPU limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuLimits>,

    /// Memory limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryLimits>,

    /// I/O limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io: Option<IoLimits>,

    /// Process limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids: Option<PidsLimits>,
}
