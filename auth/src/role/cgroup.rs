use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::Quantity;

/// Root cgroup configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct GlobalConfig {
    /// Base path for cgroup filesystem (usually /sys/fs/cgroup)
    #[serde(default = "default_cgroup_base")]
    pub base_path: PathBuf,

    /// Prefix for session cgroups
    #[serde(default = "default_session_prefix")]
    pub session_prefix: String,

    /// Whether to use cgroup v2 (unified hierarchy)
    #[serde(default = "default_use_v2")]
    pub use_v2: bool,

    /// Default limits if not specified in role
    #[serde(default)]
    pub default_limits: CgroupLimits,
}

fn default_cgroup_base() -> PathBuf {
    PathBuf::from("/sys/fs/cgroup")
}

fn default_session_prefix() -> String {
    "sshv2.session".to_string()
}

fn default_use_v2() -> bool {
    true
}

/// Cgroup resource limits
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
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

/// CPU controller configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CpuLimits {
    /// CPU weight (1-10000, default 100)
    /// Higher values get more CPU time
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,

    /// Maximum CPU bandwidth
    /// Format: "max period" e.g. "100000 100000" for 100% of 1 core
    /// "200000 100000" for 200% (2 cores)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,

    /// CPU cores to pin to (cpuset)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<String>,

    /// NUMA memory nodes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mems: Option<String>,
}

/// Memory controller configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MemoryLimits {
    /// Hard memory limit (e.g., "8G", "512M")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<Quantity>,

    /// Memory soft limit (best-effort)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high: Option<Quantity>,

    /// Memory + swap limit
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_max: Option<Quantity>,

    /// Disable OOM killer for this cgroup
    #[serde(default)]
    pub oom_kill_disable: bool,
}

/// I/O controller configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct IoLimits {
    /// I/O weight (1-10000, default 100)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,

    /// Per-device limits
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_limits: Vec<IoDeviceLimit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct IoDeviceLimit {
    /// Device major:minor (e.g., "8:0" for /dev/sda)
    pub device: String,

    /// Read bytes per second (e.g., "10M")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rbps: Option<Quantity>,

    /// Write bytes per second
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wbps: Option<Quantity>,

    /// Read IOPS
    #[serde(skip_serializing_if = "Option::is_none")]
    pub riops: Option<u64>,

    /// Write IOPS
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wiops: Option<u64>,
}

/// Process limits
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PidsLimits {
    /// Maximum number of processes/threads
    pub max: u32,
}

/// Role-specific cgroup configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoleCgroupConfig {
    /// Role name
    pub name: String,

    /// Cgroup limits for this role
    pub limits: CgroupLimits,

    /// Whether to create a slice for this role
    #[serde(default)]
    pub use_slice: bool,

    /// Custom cgroup path (relative to base_path)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_path: Option<String>,
}
