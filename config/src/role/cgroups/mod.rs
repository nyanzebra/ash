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

/// Default cgroup configuration applied to all roles
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DefaultConfig {
    /// Base path for cgroup v2 filesystem (usually /sys/fs/cgroup)
    #[serde(default = "default_cgroup_base")]
    pub base_path: PathBuf,

    /// Prefix for session cgroups - each user session gets isolated in a cgroup
    /// named like "{session_prefix}.{session_id}" for resource isolation
    #[serde(default = "default_session_prefix")]
    pub session_prefix: String,

    /// Default resource limits applied when roles don't specify overrides
    #[serde(default)]
    pub default_limits: CgroupLimits,
}

/// Per-role cgroup configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Config {
    /// Role name
    pub name: String,

    /// Resource limits for this role (overrides default_limits)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<CgroupLimits>,

    /// Whether to create a systemd slice for this role
    #[serde(default)]
    pub use_slice: bool,

    /// Custom cgroup path (relative to base_path)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_path: Option<String>,
}

fn default_cgroup_base() -> PathBuf {
    PathBuf::from("/sys/fs/cgroup")
}

fn default_session_prefix() -> String {
    "ash.session".to_string()
}

impl Default for DefaultConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultConfig {
    /// Create a new default cgroup configuration
    pub fn new() -> Self {
        Self {
            base_path: default_cgroup_base(),
            session_prefix: default_session_prefix(),
            default_limits: CgroupLimits::default(),
        }
    }

    /// Set default resource limits
    pub fn with_default_limits(mut self, limits: CgroupLimits) -> Self {
        self.default_limits = limits;
        self
    }
}

impl Config {
    /// Create a new role cgroup configuration
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            limits: None,
            use_slice: false,
            custom_path: None,
        }
    }

    /// Set resource limits for this role
    pub fn with_limits(mut self, limits: CgroupLimits) -> Self {
        self.limits = Some(limits);
        self
    }

    /// Enable systemd slice creation for this role
    pub fn with_slice(mut self) -> Self {
        self.use_slice = true;
        self
    }

    /// Set custom cgroup path
    pub fn with_custom_path(mut self, path: impl Into<String>) -> Self {
        self.custom_path = Some(path.into());
        self
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Quantity;
    use controllers::*;

    fn create_test_quantity() -> Quantity {
        Quantity {
            base: 1,
            magnitude: 1,
            power: 9,
        } // 1GB
    }

    #[test]
    fn test_default_config_serialization() {
        let config = DefaultConfig::new().with_default_limits(
            CgroupLimits::new()
                .with_memory(mem::MemoryLimits::new().with_max(create_test_quantity()))
                .with_cpu(cpu::CpuLimits::new().with_weight(1000u16))
                .with_pids(pid::PidsLimits::new().with_max(500u64)),
        );

        let serialized = serde_json::to_string(&config).unwrap();
        let deserialized: DefaultConfig = serde_json::from_str(&serialized).unwrap();

        assert_eq!(config, deserialized);
    }

    #[test]
    fn test_cgroup_limits_serialization() {
        let limits = CgroupLimits::new()
            .with_cpu(cpu::CpuLimits::new().with_weight(1000u16))
            .with_memory(mem::MemoryLimits::new().with_max(create_test_quantity()))
            .with_io(io::IoLimits::default())
            .with_pids(pid::PidsLimits::new().with_max(100u64))
            .with_cpuset(cpuset::CpuSet::new())
            .with_hugetlb(hugetlb::HugetlbLimits::new())
            .with_rdma(rdma::RdmaLimits::new());

        let serialized = serde_json::to_string(&limits).unwrap();
        let deserialized: CgroupLimits = serde_json::from_str(&serialized).unwrap();

        assert_eq!(limits, deserialized);
    }

    #[test]
    fn test_role_config_serialization() {
        let role_config = Config::new("test-role")
            .with_limits(CgroupLimits::new().with_pids(pid::PidsLimits::new().with_max(50u64)))
            .with_slice()
            .with_custom_path("custom/path");

        let serialized = serde_json::to_string(&role_config).unwrap();
        let deserialized: Config = serde_json::from_str(&serialized).unwrap();

        assert_eq!(role_config, deserialized);
    }

    #[test]
    fn test_empty_cgroup_limits() {
        let limits = CgroupLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }

    #[test]
    fn test_default_config_defaults() {
        let config = DefaultConfig::new();

        assert_eq!(config.base_path.to_str().unwrap(), "/sys/fs/cgroup");
        assert_eq!(config.session_prefix, "ash.session");
        assert_eq!(config.default_limits, CgroupLimits::default());
    }

    #[test]
    fn test_comprehensive_cgroup_config() {
        let config = DefaultConfig {
            base_path: "/custom/cgroup".into(),
            session_prefix: "test.session".to_string(),
            default_limits: CgroupLimits::new()
                .with_cpu(
                    cpu::CpuLimits::new()
                        .with_weight(500u16)
                        .with_max(cpu::CpuMax::from_cores(2.0))
                        .with_burst(1000000),
                )
                .with_memory(
                    mem::MemoryLimits::new()
                        .with_max(create_test_quantity())
                        .with_high(create_test_quantity())
                        .with_oom_group(),
                )
                .with_io(io::IoLimits {
                    max: Some(io::IoMax {
                        devices: vec![
                            io::IoDeviceLimit::new("8:0")
                                .with_read_bps(1000000u64)
                                .with_write_bps(500000u64),
                        ],
                    }),
                    weight: Some(200),
                })
                .with_pids(pid::PidsLimits::new().with_max(1000u64))
                .with_cpuset(cpuset::CpuSet::new().with_partition(cpuset::PartitionType::Isolated))
                .with_hugetlb(hugetlb::HugetlbLimits::new().with_page_size(
                    hugetlb::HugetlbPageLimit::new("2MB").with_max(create_test_quantity()),
                ))
                .with_rdma({
                    let mut limits = rdma::RdmaLimits::new();
                    limits.limits.insert(
                        "mlx5_0".to_string(),
                        rdma::RdmaDeviceLimit::new().with_hca_handle(1000u64),
                    );
                    limits
                }),
        };

        // Test serialization roundtrip
        let serialized = serde_json::to_string_pretty(&config).unwrap();
        println!("Serialized config: {}", serialized);

        let deserialized: DefaultConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(config, deserialized);
    }

    #[test]
    fn test_role_config_builder() {
        let role_config = Config::new("web-server")
            .with_limits(
                CgroupLimits::new()
                    .with_cpu(cpu::CpuLimits::new().with_weight(500u16))
                    .with_memory(mem::MemoryLimits::new().with_max(create_test_quantity())),
            )
            .with_slice()
            .with_custom_path("services/web");

        assert_eq!(role_config.name, "web-server");
        assert!(role_config.limits.is_some());
        assert_eq!(role_config.use_slice, true);
        assert_eq!(role_config.custom_path.as_deref(), Some("services/web"));
    }
}
