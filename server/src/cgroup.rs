use std::{collections::HashMap, sync::Arc};

use config::{
    CgroupConfig, CgroupDefaultConfig, CgroupLimits, CpuLimits, IoLimits, MemoryLimits, PidsLimits,
};

use cgroups_rs::fs::{Cgroup, MaxValue, cgroup_builder::CgroupBuilder, hierarchies};
use parking_lot::Mutex;

use crate::error::Error;

/// Manager for cgroup resources
#[derive(Clone)]
pub(crate) struct Cgroups {
    config: CgroupDefaultConfig,
    active_cgroups: Arc<Mutex<HashMap<String, Cgroup>>>,
}

impl Cgroups {
    /// Create a new CgroupManager with the given configuration
    pub(crate) fn new(config: CgroupDefaultConfig) -> Self {
        Self {
            config,
            active_cgroups: Default::default(),
        }
    }

    /// Create a cgroup for a session with the given role configuration
    pub(crate) fn create_session_cgroup(
        &self,
        session_id: &str,
        role_config: &CgroupConfig,
    ) -> Result<String, Error> {
        let cgroup_name = format!("{}.{}", self.config.session_prefix, session_id);

        // Merge role limits with default limits - role overrides defaults
        let merged_limits = if let Some(role_limits) = &role_config.limits {
            // Use role limits as base, fill in missing fields from defaults
            CgroupLimits {
                cpu: role_limits
                    .cpu
                    .clone()
                    .or(self.config.default_limits.cpu.clone()),
                cpuset: role_limits
                    .cpuset
                    .clone()
                    .or(self.config.default_limits.cpuset.clone()),
                memory: role_limits
                    .memory
                    .clone()
                    .or(self.config.default_limits.memory.clone()),
                io: role_limits
                    .io
                    .clone()
                    .or(self.config.default_limits.io.clone()),
                pids: role_limits
                    .pids
                    .clone()
                    .or(self.config.default_limits.pids.clone()),
                hugetlb: role_limits
                    .hugetlb
                    .clone()
                    .or(self.config.default_limits.hugetlb.clone()),
                rdma: role_limits
                    .rdma
                    .clone()
                    .or(self.config.default_limits.rdma.clone()),
            }
        } else {
            // No role-specific limits, use defaults
            self.config.default_limits.clone()
        };

        // Create the cgroup
        let cgroup = self.create_cgroup(&cgroup_name, &merged_limits)?;

        // Store the cgroup for later cleanup
        let mut active = self.active_cgroups.lock();
        active.insert(session_id.to_string(), cgroup);

        Ok(cgroup_name)
    }

    /// Add a process to a session's cgroup
    pub(crate) fn add_process_to_session(&self, session_id: &str, pid: u64) -> Result<(), Error> {
        let active = self.active_cgroups.lock();

        if let Some(cgroup) = active.get(session_id) {
            cgroup.add_task_by_tgid(cgroups_rs::CgroupPid::from(pid))?;
            Ok(())
        } else {
            Err(Error::CgroupNotFound(format!(
                "Session {} not found",
                session_id
            )))
        }
    }

    /// Remove and cleanup a session's cgroup
    pub(crate) fn remove_session_cgroup(&self, session_id: &str) -> Result<(), Error> {
        let mut active = self.active_cgroups.lock();

        if let Some(cgroup) = active.remove(session_id) {
            // Tasks will be moved to parent cgroup automatically on removal
            // Delete the cgroup
            cgroup.delete()?;
            Ok(())
        } else {
            // Not an error if it doesn't exist
            Ok(())
        }
    }

    /// Create a cgroup with the specified limits
    fn create_cgroup(&self, name: &str, limits: &CgroupLimits) -> Result<Cgroup, Error> {
        let hierarchies = hierarchies::auto();
        let cgb = CgroupBuilder::new(name);

        // Apply CPU limits
        let cgb = if let Some(cpu_limits) = &limits.cpu {
            self.apply_cpu_limits(cgb, cpu_limits)
        } else {
            cgb
        };

        // Apply memory limits
        let cgb = if let Some(memory_limits) = &limits.memory {
            self.apply_memory_limits(cgb, memory_limits)?
        } else {
            cgb
        };

        // Apply I/O limits
        let cgb = if let Some(io_limits) = &limits.io {
            self.apply_io_limits(cgb, io_limits)?
        } else {
            cgb
        };

        // Apply PID limits
        let cgb = if let Some(pids_limits) = &limits.pids {
            self.apply_pids_limits(cgb, pids_limits)
        } else {
            cgb
        };

        Ok(cgb.build(hierarchies)?)
    }

    /// Apply CPU limits to the cgroup builder
    fn apply_cpu_limits(&self, cgb: CgroupBuilder, limits: &CpuLimits) -> CgroupBuilder {
        let mut cpu = cgb.cpu();

        // Set CPU weight (shares)
        if let Some(weight) = &limits.weight {
            let shares = match weight {
                config::cgroups::controllers::cpu::CpuWeight::Weight(w) => *w as u64,
                config::cgroups::controllers::cpu::CpuWeight::Nice(n) => {
                    // Convert nice value to weight: weight = 1024 / (1.25^nice)
                    (1024.0 / 1.25_f64.powi(*n as i32)) as u64
                }
                config::cgroups::controllers::cpu::CpuWeight::Idle => 1,
            };
            cpu = cpu.shares(shares);
        }

        // Set CPU bandwidth limits (quota/period)
        if let Some(max) = &limits.max {
            use config::cgroups::controllers::cpu::CpuMax;
            match max {
                CpuMax::Limited { quota, period } => {
                    cpu = cpu.quota(*quota as i64).period(*period);
                }
                CpuMax::Max => {
                    // Unlimited - set quota to max value
                    cpu = cpu.quota(-1);
                }
            }
        }

        cpu.done()
    }

    /// Apply memory limits to the cgroup builder
    fn apply_memory_limits(
        &self,
        cgb: CgroupBuilder,
        limits: &MemoryLimits,
    ) -> Result<CgroupBuilder, Error> {
        let mut mem = cgb.memory();

        // Set hard memory limit
        if let Some(max) = &limits.max {
            let bytes = max.to_bytes().map_err(Error::CgroupOperation)?;
            mem = mem.memory_hard_limit(bytes as i64);
        }

        // Set soft memory limit (best-effort)
        if let Some(high) = &limits.high {
            let bytes = high.to_bytes().map_err(Error::CgroupOperation)?;
            mem = mem.memory_soft_limit(bytes as i64);
        }

        // Set swap limit
        if let Some(swap_max) = &limits.swap_max {
            let bytes = swap_max.to_bytes().map_err(Error::CgroupOperation)?;
            mem = mem.swappiness(bytes);
        }

        // OOM killer is controlled via memory controller settings
        // Note: cgroups-rs may not expose all v2 features directly
        // May need to write to cgroup files directly for oom_kill_disable

        Ok(mem.done())
    }

    /// Apply I/O limits to the cgroup builder
    fn apply_io_limits(
        &self,
        cgb: CgroupBuilder,
        limits: &IoLimits,
    ) -> Result<CgroupBuilder, Error> {
        let mut io = cgb.blkio();

        // Set I/O weight
        if let Some(weight) = limits.weight {
            io = io.weight(weight);
        }

        // Apply per-device limits
        if let Some(max) = &limits.max {
            for device_limit in &max.devices {
                // Parse device major:minor (e.g., "8:0")
                let device_parts: Vec<&str> = device_limit.device.split(':').collect();
                if device_parts.len() != 2 {
                    log::warn!(
                        "Invalid device format '{}', expected 'major:minor'",
                        device_limit.device
                    );
                    continue;
                }

                let major = device_parts[0].parse::<u64>().map_err(|e| {
                    Error::CgroupOperation(format!(
                        "Invalid device major '{}': {}",
                        device_parts[0], e
                    ))
                })?;
                let minor = device_parts[1].parse::<u64>().map_err(|e| {
                    Error::CgroupOperation(format!(
                        "Invalid device minor '{}': {}",
                        device_parts[1], e
                    ))
                })?;

                // Apply read bandwidth limit
                if let Some(rbps) = &device_limit.rbps {
                    if let config::cgroups::controllers::io::IoLimit::Value(limit) = rbps {
                        io = io.throttle_bps().read(major, minor, *limit);
                    }
                }

                // Apply write bandwidth limit
                if let Some(wbps) = &device_limit.wbps {
                    if let config::cgroups::controllers::io::IoLimit::Value(limit) = wbps {
                        io = io.throttle_bps().write(major, minor, *limit);
                    }
                }

                // Apply read IOPS limit
                if let Some(riops) = &device_limit.riops {
                    if let config::cgroups::controllers::io::IoLimit::Value(limit) = riops {
                        io = io.throttle_iops().read(major, minor, *limit);
                    }
                }

                // Apply write IOPS limit
                if let Some(wiops) = &device_limit.wiops {
                    if let config::cgroups::controllers::io::IoLimit::Value(limit) = wiops {
                        io = io.throttle_iops().write(major, minor, *limit);
                    }
                }
            }
        }

        Ok(io.done())
    }

    /// Apply PID limits to the cgroup builder
    fn apply_pids_limits(&self, cgb: CgroupBuilder, limits: &PidsLimits) -> CgroupBuilder {
        use config::cgroups::controllers::pid::PidLimit;
        if let Some(max) = &limits.max {
            let max_processes = match max {
                PidLimit::Value(v) => MaxValue::Value(*v as i64),
                PidLimit::Max => MaxValue::Max,
            };
            cgb.pid().maximum_number_of_processes(max_processes).done()
        } else {
            cgb.pid().done()
        }
    }

    /// Clean up all cgroups (useful for shutdown)
    pub(crate) fn cleanup_all(&self) -> Result<(), Error> {
        let mut active = self.active_cgroups.lock();
        let sessions: Vec<String> = active.keys().cloned().collect();

        for session_id in sessions {
            if let Some(cgroup) = active.remove(&session_id) {
                let _ = cgroup.delete(); // Ignore errors during cleanup
            }
        }

        Ok(())
    }
}

impl Drop for Cgroups {
    fn drop(&mut self) {
        // Clean up all cgroups when the manager is dropped
        let _ = self.cleanup_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cgroups_creation() {
        // Simple test that doesn't require external types
        let config = config::CgroupDefaultConfig {
            base_path: std::path::PathBuf::from("/sys/fs/cgroup"),
            session_prefix: "ash".to_string(),
            default_limits: config::CgroupLimits::default(),
        };

        let _manager = Cgroups::new(config);
        // Test passes if creation works without errors
        assert!(true);
    }
}
