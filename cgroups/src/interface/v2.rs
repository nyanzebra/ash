use std::{
    borrow::Cow,
    fs::{OpenOptions, create_dir_all, remove_dir},
    io::Write as _,
    path::{Path, PathBuf},
};

use libc::pid_t;
use log::error;

use crate::config::{
    Config,
    controllers::{
        cpu::{CpuLimits, CpuMax, CpuWeight, Uclamp, UclampMax, UclampMin},
        cpuset::{CpuSet, Cpus},
        hugetlb::{HugetlbLimit, HugetlbLimits, HugetlbPageLimit},
        io::IoLimits,
        mem::{MemoryLimit, MemoryLimits},
        pid::{PidLimit, PidsLimits},
    },
};

const CGROUP_BASE: &str = "/sys/fs/cgroup/ash";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgroup<'a> {
    name: Cow<'a, String>,
}

// https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html
impl Cgroup<'_> {
    pub fn path(&self) -> PathBuf {
        cgroup_path(self.name.as_ref())
    }

    pub fn build(name: &str, config: &Config) -> crate::Result<Self> {
        let Config {
            cpu,
            cpuset,
            memory,
            io,
            pids,
            hugetlb,
            rdma,
        } = config;

        let mut subtree_control = Vec::new();

        if let Some(CpuLimits {
            weight,
            max,
            burst,
            idle,
            uclamp,
        }) = cpu
        {
            subtree_control.push("+cpu");

            if let Some(weight) = weight {
                match weight {
                    CpuWeight::Weight(w) => {
                        create_full_cgroup_path_and_write(name, "cpu.weight", w)?;
                    }
                    CpuWeight::Nice(n) => {
                        create_full_cgroup_path_and_write(name, "cpu.weight.nice", n)?;
                    }
                }
            }

            if let Some(max) = max {
                match max {
                    CpuMax::Limited { quota, period } => {
                        create_full_cgroup_path_and_write(
                            name,
                            "cpu.max",
                            format!("{quota} {period}"),
                        )?;
                    }
                    CpuMax::Max => {
                        create_full_cgroup_path_and_write(name, "cpu.max", "max 100000")?;
                    }
                }
            }

            if let Some(burst) = burst {
                create_full_cgroup_path_and_write(name, "cpu.max.burst", burst)?;
            }

            if let Some(idle) = idle {
                create_full_cgroup_path_and_write(name, "cpu.idle", if *idle { "1" } else { "0" })?;
            }

            if let Some(Uclamp { min, max }) = uclamp {
                match min {
                    UclampMin::Value(val) => {
                        create_full_cgroup_path_and_write(name, "cpu.uclamp.min", val)?
                    }
                    UclampMin::Default => {
                        create_full_cgroup_path_and_write(name, "cpu.uclamp.min", "0")?
                    }
                }

                match max {
                    UclampMax::Value(val) => {
                        create_full_cgroup_path_and_write(name, "cpu.uclamp.max", val)?
                    }
                    UclampMax::Default => {
                        create_full_cgroup_path_and_write(name, "cpu.uclamp.max", "max")?
                    }
                }
            }
        }

        if let Some(MemoryLimits {
            max,
            high,
            low,
            min,
            swap_max,
            swap_high,
            zswap_max,
            oom_group,
        }) = memory
        {
            subtree_control.push("+memory");

            if let Some(max) = max {
                match max {
                    MemoryLimit::Max => {
                        create_full_cgroup_path_and_write(name, "memory.max", "max")?;
                    }
                    MemoryLimit::Value(qty) => {
                        create_full_cgroup_path_and_write(name, "memory.max", qty)?;
                    }
                }
            }

            if let Some(high) = high {
                match high {
                    MemoryLimit::Max => {
                        create_full_cgroup_path_and_write(name, "memory.high", "max")?;
                    }
                    MemoryLimit::Value(qty) => {
                        create_full_cgroup_path_and_write(name, "memory.high", qty)?;
                    }
                }
            }

            if let Some(low) = low {
                match low {
                    MemoryLimit::Max => {
                        create_full_cgroup_path_and_write(name, "memory.low", "0")?;
                    }
                    MemoryLimit::Value(qty) => {
                        create_full_cgroup_path_and_write(name, "memory.low", qty)?;
                    }
                }
            }

            if let Some(min) = min {
                match min {
                    MemoryLimit::Max => {
                        create_full_cgroup_path_and_write(name, "memory.min", "0")?;
                    }
                    MemoryLimit::Value(qty) => {
                        create_full_cgroup_path_and_write(name, "memory.min", qty)?;
                    }
                }
            }

            if let Some(swap_max) = swap_max {
                create_full_cgroup_path_and_write(name, "memory.swap.max", swap_max)?;
            }

            if let Some(swap_high) = swap_high {
                create_full_cgroup_path_and_write(name, "memory.swap.high", swap_high)?;
            }

            if let Some(zswap_max) = zswap_max {
                create_full_cgroup_path_and_write(name, "memory.zswap.max", zswap_max)?;
            }

            if let Some(oom_group) = oom_group {
                create_full_cgroup_path_and_write(
                    name,
                    "memory.oom.group",
                    if *oom_group { "1" } else { "0" },
                )?;
            }
        }

        if let Some(IoLimits { max, weight }) = io {
            subtree_control.push("+io");

            if let Some(max) = max {
                create_full_cgroup_path_and_write(name, "io.max", max)?;
            }

            if let Some(weight) = weight {
                create_full_cgroup_path_and_write(name, "io.weight", weight)?;
            }
        }

        if let Some(PidsLimits { max }) = pids {
            subtree_control.push("+pids");

            if let Some(max) = max {
                match max {
                    PidLimit::Max => {
                        create_full_cgroup_path_and_write(name, "pids.max", "max")?;
                    }
                    PidLimit::Value(value) => {
                        create_full_cgroup_path_and_write(name, "pids.max", value)?;
                    }
                }
            }
        }

        if let Some(CpuSet {
            cpus,
            mems,
            partition,
        }) = cpuset
        {
            subtree_control.push("+cpuset");

            if let Some(Cpus { cpus, exclusive }) = cpus {
                if let Some(cpus) = cpus {
                    create_full_cgroup_path_and_write(name, "cpuset.cpus", cpus)?;
                }

                if let Some(exclusive) = exclusive {
                    create_full_cgroup_path_and_write(name, "cpuset.cpus.exclusive", exclusive)?;
                }
            }

            if let Some(mems) = mems {
                create_full_cgroup_path_and_write(name, "cpuset.mems", mems)?;
            }

            if let Some(partition) = partition {
                create_full_cgroup_path_and_write(name, "cpuset.partition", partition)?;
            }
        }

        if let Some(rdma) = rdma {
            subtree_control.push("+rdma");

            create_full_cgroup_path_and_write(name, "rdma.max", rdma)?;
        }

        if let Some(HugetlbLimits { limits }) = hugetlb {
            subtree_control.push("+hugetlb");

            for HugetlbPageLimit { page_size, max } in limits {
                if let Some(max) = max {
                    match max {
                        HugetlbLimit::Max => {
                            create_full_cgroup_path_and_write(
                                name,
                                &format!("hugetlb.{}.max", page_size),
                                "max",
                            )?;
                        }
                        HugetlbLimit::Value(qty) => {
                            create_full_cgroup_path_and_write(
                                name,
                                &format!("hugetlb.{}.max", page_size),
                                qty,
                            )?;
                        }
                    }
                }
            }
        }

        // Mark all controllers we configured as enabled in subtree_control
        create_full_file_path_and_write(
            PathBuf::from(name).join("cgroup.subtree_control"),
            &subtree_control.join(" "),
        )?;

        Ok(Cgroup {
            name: Cow::Owned(name.to_string()),
        })
    }

    pub fn add(&self, pid: pid_t) -> crate::Result<()> {
        create_cgroup(pid, self.name.as_ref())
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for Cgroup<'_> {
    fn drop(&mut self) {
        let result = cleanup_cgroup(self.name.as_ref());
        if let Err(err) = result {
            error!("failed to cleanup cgroup for '{}': '{err}'", self.name);
        }
    }
}

fn create_cgroup<P>(pid: pid_t, name: P) -> crate::Result<()>
where
    P: AsRef<Path>,
{
    create_full_file_path_and_write(name.as_ref().join("cgroup.procs"), &pid.to_string())?;
    Ok(())
}

fn cleanup_cgroup<P>(name: P) -> crate::Result<()>
where
    P: AsRef<Path>,
{
    create_full_file_path_and_write(name.as_ref().join("cgroup.kill"), "1")?;
    remove_dir(cgroup_path(name))?;
    Ok(())
}

fn create_full_cgroup_path_and_write<P, Q, S>(sub: P, name: Q, content: S) -> crate::Result<()>
where
    P: AsRef<Path>,
    Q: AsRef<Path>,
    S: ToString,
{
    create_full_file_path_and_write(sub.as_ref().join(name), content.to_string())
}

fn create_full_file_path_and_write<P, S>(path: P, content: S) -> crate::Result<()>
where
    P: AsRef<Path>,
    S: AsRef<str>,
{
    let cgroup_path = cgroup_path(path);
    create_dir_all(&cgroup_path)?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(cgroup_path)?;
    writeln!(file, "{}", content.as_ref())?;
    Ok(())
}

fn cgroup_path<P>(name: P) -> PathBuf
where
    P: AsRef<Path>,
{
    PathBuf::from(CGROUP_BASE).join(name.as_ref())
}
