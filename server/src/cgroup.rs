use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use auth::{
    CgroupLimits, CpuLimits, GlobalConfig, IoLimits, MemoryLimits, PidsLimits, RoleCgroupConfig,
};

use cgroups_rs::fs::{Cgroup, MaxValue, cgroup_builder::CgroupBuilder, hierarchies};

use crate::error::Error;

/// Manager for cgroup resources
pub struct Cgroups {
    config: GlobalConfig,
    active_cgroups: Arc<Mutex<HashMap<String, Cgroup>>>,
}

impl Cgroups {
    /// Create a new CgroupManager with the given configuration
    pub fn new(config: GlobalConfig) -> Self {
        Self {
            config,
            active_cgroups: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Create a cgroup for a session with the given role configuration
    pub fn create_session_cgroup(
        &self,
        session_id: &str,
        role_config: &RoleCgroupConfig,
    ) -> Result<String, Error> {
        let cgroup_name = format!("{}.{}", self.config.session_prefix, session_id);

        // Merge role limits with default limits
        let merged_limits = self.merge_limits(&role_config.limits);

        // Create the cgroup
        let cgroup = self.create_cgroup(&cgroup_name, &merged_limits)?;

        // Store the cgroup for later cleanup
        let mut active = self.active_cgroups.lock().unwrap();
        active.insert(session_id.to_string(), cgroup);

        Ok(cgroup_name)
    }

    /// Add a process to a session's cgroup
    pub fn add_process_to_session(&self, session_id: &str, pid: u64) -> Result<(), Error> {
        let active = self.active_cgroups.lock().unwrap();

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
    pub fn remove_session_cgroup(&self, session_id: &str) -> Result<(), Error> {
        let mut active = self.active_cgroups.lock().unwrap();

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

    /// Merge role limits with default limits (role limits take precedence)
    fn merge_limits(&self, role_limits: &CgroupLimits) -> CgroupLimits {
        CgroupLimits {
            cpu: role_limits
                .cpu
                .clone()
                .or(self.config.default_limits.cpu.clone()),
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
        if let Some(weight) = limits.weight {
            cpu = cpu.shares(weight as u64);
        }

        // Set CPU bandwidth limits (quota/period)
        if let Some(max) = &limits.max {
            // Format: "max period" e.g. "100000 100000"
            let parts: Vec<&str> = max.split_whitespace().collect();
            if parts.len() == 2 {
                if let (Ok(quota), Ok(period)) = (parts[0].parse::<i64>(), parts[1].parse::<u64>())
                {
                    cpu = cpu.quota(quota).period(period);
                }
            }
        }

        // Set CPU affinity (cpuset)
        if let Some(cpus) = &limits.cpus {
            cpu = cpu.cpus(cpus.clone());
        }

        // Set NUMA memory nodes
        if let Some(mems) = &limits.mems {
            cpu = cpu.mems(mems.clone());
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
            let bytes = max.to_bytes().map_err(|e| Error::CgroupOperation(e))?;
            mem = mem.memory_hard_limit(bytes as i64);
        }

        // Set soft memory limit (best-effort)
        if let Some(high) = &limits.high {
            let bytes = high.to_bytes().map_err(|e| Error::CgroupOperation(e))?;
            mem = mem.memory_soft_limit(bytes as i64);
        }

        // Set swap limit
        if let Some(swap_max) = &limits.swap_max {
            let bytes = swap_max.to_bytes().map_err(|e| Error::CgroupOperation(e))?;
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
            io = io.weight(weight as u16);
        }

        // Apply per-device limits
        // Note: cgroups-rs may not expose all blkio throttle methods
        // These would need to be written directly to cgroup files for full control
        for _device_limit in &limits.device_limits {
            // TODO: Implement device-specific I/O limits
            // This may require direct file writes to:
            // - blkio.throttle.read_bps_device
            // - blkio.throttle.write_bps_device
            // - blkio.throttle.read_iops_device
            // - blkio.throttle.write_iops_device
        }

        Ok(io.done())
    }

    /// Apply PID limits to the cgroup builder
    fn apply_pids_limits(&self, cgb: CgroupBuilder, limits: &PidsLimits) -> CgroupBuilder {
        cgb.pid()
            .maximum_number_of_processes(MaxValue::Value(limits.max as i64))
            .done()
    }

    /// Get statistics for a session's cgroup
    pub fn get_session_stats(&self, session_id: &str) -> Result<CgroupStats, Error> {
        let active = self.active_cgroups.lock().unwrap();

        if let Some(_cgroup) = active.get(session_id) {
            // Note: Getting stats requires accessing controller-specific methods
            // which may not be directly available through the Cgroup reference
            // This would need direct file reading from cgroup directories
            let stats = CgroupStats {
                memory_usage: 0, // TODO: Read from memory.current or memory.usage_in_bytes
                memory_limit: 0, // TODO: Read from memory.max or memory.limit_in_bytes
                cpu_usage: 0,    // TODO: Read from cpu.stat
                nr_processes: 0, // TODO: Read from pids.current
            };
            Ok(stats)
        } else {
            Err(Error::CgroupNotFound(format!(
                "Session {} not found",
                session_id
            )))
        }
    }

    /// List all active session IDs
    pub fn list_active_sessions(&self) -> Vec<String> {
        let active = self.active_cgroups.lock().unwrap();
        active.keys().cloned().collect()
    }

    /// Clean up all cgroups (useful for shutdown)
    pub fn cleanup_all(&self) -> Result<(), Error> {
        let mut active = self.active_cgroups.lock().unwrap();
        let sessions: Vec<String> = active.keys().cloned().collect();

        for session_id in sessions {
            if let Some(cgroup) = active.remove(&session_id) {
                let _ = cgroup.delete(); // Ignore errors during cleanup
            }
        }

        Ok(())
    }
}

/// Statistics for a cgroup
#[derive(Debug, Clone)]
pub struct CgroupStats {
    pub memory_usage: u64,
    pub memory_limit: i64,
    pub cpu_usage: u64,
    pub nr_processes: u64,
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
    use auth::Quantity;
    use std::path::PathBuf;

    fn test_config() -> GlobalConfig {
        GlobalConfig {
            base_path: PathBuf::from("/tmp/test_cgroup"),
            session_prefix: "test_session".to_string(),
            use_v2: true,
            default_limits: CgroupLimits {
                cpu: None,
                memory: Some(MemoryLimits {
                    max: Some(Quantity::from_str("1G").unwrap()),
                    high: None,
                    swap_max: None,
                    oom_kill_disable: false,
                }),
                io: None,
                pids: Some(PidsLimits { max: 100 }),
            },
        }
    }

    fn test_role_config() -> RoleCgroupConfig {
        RoleCgroupConfig {
            name: "test_role".to_string(),
            limits: CgroupLimits {
                cpu: Some(CpuLimits {
                    weight: Some(500),
                    max: None,
                    cpus: None,
                    mems: None,
                }),
                memory: Some(MemoryLimits {
                    max: Some(Quantity::from_str("512M").unwrap()),
                    high: None,
                    swap_max: None,
                    oom_kill_disable: false,
                }),
                io: None,
                pids: None,
            },
            use_slice: false,
            custom_path: None,
        }
    }

    #[test]
    fn test_merge_limits() {
        let manager = Cgroups::new(test_config());
        let role_config = test_role_config();

        let merged = manager.merge_limits(&role_config.limits);

        // CPU should come from role
        assert!(merged.cpu.is_some());
        assert_eq!(merged.cpu.as_ref().unwrap().weight, Some(500));

        // Memory should come from role (overrides default)
        assert!(merged.memory.is_some());
        assert_eq!(
            merged
                .memory
                .as_ref()
                .unwrap()
                .max
                .as_ref()
                .unwrap()
                .to_bytes()
                .unwrap(),
            512_000_000
        );

        // PIDs should come from default (not in role)
        assert!(merged.pids.is_some());
        assert_eq!(merged.pids.as_ref().unwrap().max, 100);
    }

    #[test]
    fn test_session_name_generation() {
        let manager = Cgroups::new(test_config());
        let session_id = "user123_1234567890";

        // This would fail if we don't have permissions, but we can test the name generation
        let expected_name = format!("test_session.{}", session_id);

        // The actual creation would require root/proper permissions
        // So we just verify the logic compiles and the name format is correct
        assert_eq!(
            format!("{}.{}", manager.config.session_prefix, session_id),
            expected_name
        );
    }
}
