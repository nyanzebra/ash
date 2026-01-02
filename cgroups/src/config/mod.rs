use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub mod controllers;
use controllers::{
    cpu::CpuLimits, cpuset::CpuSet, hugetlb::HugetlbLimits, io::IoLimits, mem::MemoryLimits,
    pid::PidsLimits, rdma::RdmaLimits,
};

/// Cgroup v2 resource limits configuration
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct CgroupLimits {
    /// CPU controller limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuLimits>,

    /// CPUSet controller limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpuset: Option<CpuSet>,

    /// Memory controller limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryLimits>,

    /// I/O controller limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io: Option<IoLimits>,

    /// Process/thread limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids: Option<PidsLimits>,

    /// Hugetlb controller limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hugetlb: Option<HugetlbLimits>,

    /// RDMA controller limits
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdma: Option<RdmaLimits>,
}

fn default_cgroup_base() -> PathBuf {
    PathBuf::from("/sys/fs/cgroup")
}

fn default_session_prefix() -> String {
    "ash.session".to_string()
}

impl CgroupLimits {
    /// Create empty cgroup limits
    pub fn new() -> Self {
        Self::default()
    }

    /// Set CPU limits
    pub fn with_cpu(mut self, cpu: CpuLimits) -> Self {
        self.cpu = Some(cpu);
        self
    }

    /// Set memory limits
    pub fn with_memory(mut self, memory: MemoryLimits) -> Self {
        self.memory = Some(memory);
        self
    }

    /// Set I/O limits
    pub fn with_io(mut self, io: IoLimits) -> Self {
        self.io = Some(io);
        self
    }

    /// Set PID limits
    pub fn with_pids(mut self, pids: PidsLimits) -> Self {
        self.pids = Some(pids);
        self
    }

    /// Set CPUSet limits
    pub fn with_cpuset(mut self, cpuset: CpuSet) -> Self {
        self.cpuset = Some(cpuset);
        self
    }

    /// Set hugetlb limits
    pub fn with_hugetlb(mut self, hugetlb: HugetlbLimits) -> Self {
        self.hugetlb = Some(hugetlb);
        self
    }

    /// Set RDMA limits
    pub fn with_rdma(mut self, rdma: RdmaLimits) -> Self {
        self.rdma = Some(rdma);
        self
    }
}
