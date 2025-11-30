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

/// Process limits (cgroup v2)
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PidsLimits {
    /// Maximum number of processes/threads
    /// Maps to: pids.max
    pub max: PidsMax,
}

/// Hard limit for number of processes/threads.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PidsMax {
    /// Maximum number of processes/threads
    #[default]
    Max,
    /// Limited number of processes/threads
    Limited(u32),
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
