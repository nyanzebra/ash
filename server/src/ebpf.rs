use aya::Ebpf;
use std::collections::HashMap;
use std::path::Path;

use crate::error::{Error, Result};

// Re-export types for convenience
pub use config::ebpf::{Config, ProgramConfig, ProgramType, TcDirection, XdpMode};

/// eBPF program manager
pub(crate) struct Ebpfs {
    config: Config,
    loaded_programs: HashMap<String, Ebpf>,
}

impl Ebpfs {
    /// Create new eBPF manager with configuration
    pub(crate) fn new(config: Config) -> Self {
        let mut ebpfs = Self {
            config,
            loaded_programs: HashMap::new(),
        };

        // Try to unload any existing programs to ensure clean state
        ebpfs.unload_programs();

        ebpfs
    }

    /// Load configured eBPF programs
    pub(crate) fn load_programs(&mut self) -> Result<()> {
        // Clone the programs vector to avoid borrow checker issues
        let programs = self.config.programs.clone();

        for program_config in &programs {
            self.load_program(program_config)?;
        }

        Ok(())
    }

    /// Load a single eBPF program
    pub(crate) fn load_program(&mut self, config: &ProgramConfig) -> Result<()> {
        let program_path = if config.path.starts_with('/') {
            config.path.clone()
        } else {
            format!("{}/{}", self.config.programs_path, config.path)
        };

        if !Path::new(&program_path).exists() {
            return Err(Error::Ebpf(format!(
                "eBPF program not found: {}",
                program_path
            )));
        }

        // Read the eBPF program file
        let program_bytes = std::fs::read(&program_path).map_err(|e| {
            Error::Ebpf(format!(
                "Failed to read eBPF program {}: {}",
                program_path, e
            ))
        })?;

        // Load the eBPF program
        let ebpf = Ebpf::load(&program_bytes).map_err(|e| {
            Error::Ebpf(format!(
                "Failed to load eBPF program {}: {}",
                config.name, e
            ))
        })?;

        // Log program type details
        self.log_program_type(&config.program_type);

        self.loaded_programs.insert(config.name.clone(), ebpf);

        println!(
            "✅ Loaded eBPF program: {} ({})",
            config.name,
            self.program_type_description(&config.program_type)
        );
        Ok(())
    }

    /// Get human-readable description of program type
    fn program_type_description(&self, program_type: &ProgramType) -> String {
        match program_type {
            ProgramType::Xdp { interface, mode } => format!("XDP on {} ({:?})", interface, mode),
            ProgramType::KProbe { function, .. } => format!("KProbe on {}", function),
            ProgramType::KRetProbe { function, .. } => format!("KRetProbe on {}", function),
            ProgramType::UProbe {
                target, function, ..
            } => format!("UProbe {}::{}", target, function),
            ProgramType::URetProbe {
                target, function, ..
            } => format!("URetProbe {}::{}", target, function),
            ProgramType::Tracepoint { group, name } => format!("Tracepoint {}:{}", group, name),
            ProgramType::RawTracepoint { name } => format!("RawTracepoint {}", name),
            ProgramType::Lsm { hook } => format!("LSM hook {}", hook),
            ProgramType::Tc {
                interface,
                direction,
            } => format!("TC {} {:?}", interface, direction),
            ProgramType::SchedCls { interface } => format!("SchedCLS on {}", interface),
            ProgramType::SchedAct { interface } => format!("SchedACT on {}", interface),
            ProgramType::SocketFilter { socket_type } => format!("SocketFilter {}", socket_type),
            ProgramType::SkSkb { map_type } => format!("SkSkb {}", map_type),
            ProgramType::SkMsg { map_type } => format!("SkMsg {}", map_type),
            ProgramType::CgroupSkb {
                cgroup_path,
                direction,
            } => format!("CgroupSkb {} {}", cgroup_path, direction),
            ProgramType::CgroupSock {
                cgroup_path,
                attach_type,
            } => format!("CgroupSock {} {:?}", cgroup_path, attach_type),
            ProgramType::CgroupSockAddr {
                cgroup_path,
                attach_type,
            } => format!("CgroupSockAddr {} {:?}", cgroup_path, attach_type),
            ProgramType::CgroupDevice { cgroup_path } => format!("CgroupDevice {}", cgroup_path),
            ProgramType::CgroupSysctl { cgroup_path } => format!("CgroupSysctl {}", cgroup_path),
            ProgramType::PerfEvent { event_type, config } => {
                format!("PerfEvent {:?} config={}", event_type, config)
            }
            ProgramType::FlowDissector => "FlowDissector".to_string(),
            ProgramType::LircMode2 { device } => format!("LircMode2 {}", device),
        }
    }

    /// Log detailed program type information
    fn log_program_type(&self, program_type: &ProgramType) {
        match program_type {
            ProgramType::Xdp { interface, mode } => {
                println!(
                    "  📡 XDP program - Interface: {}, Mode: {:?}",
                    interface, mode
                );
            }
            ProgramType::KProbe { function, offset } => {
                println!("  🔍 KProbe - Function: {}, Offset: {}", function, offset);
            }
            ProgramType::Tc {
                interface,
                direction,
            } => {
                println!(
                    "  🚦 Traffic Control - Interface: {}, Direction: {:?}",
                    interface, direction
                );
            }
            ProgramType::Lsm { hook } => {
                println!("  🔒 LSM Security Hook: {}", hook);
            }
            ProgramType::PerfEvent { event_type, config } => {
                println!(
                    "  📊 Performance Event - Type: {:?}, Config: {}",
                    event_type, config
                );
            }
            _ => {
                // Basic logging for other types
                println!(
                    "  ⚙️  Program type: {}",
                    self.program_type_description(program_type)
                );
            }
        }
    }

    /// Unload all programs
    pub(crate) fn unload_programs(&mut self) {
        if !self.loaded_programs.is_empty() {
            self.loaded_programs.clear();
            println!("Unloaded all eBPF programs");
        }
    }
}

impl Drop for Ebpfs {
    fn drop(&mut self) {
        self.unload_programs();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::ebpf::{CgroupSockAttachType, PerfEventType};

    // Test-only methods for Ebpfs
    impl Ebpfs {
        /// Get loaded program names (test-only)
        fn loaded_program_names(&self) -> Vec<String> {
            self.loaded_programs.keys().cloned().collect()
        }

        /// Get reference to a loaded program (test-only)
        fn get_program(&self, name: &str) -> Option<&Ebpf> {
            self.loaded_programs.get(name)
        }
    }

    #[test]
    fn test_config_default() {
        let config = Config::default();
        assert_eq!(config.programs_path, "/opt/ash/ebpf");
        assert!(config.programs.is_empty());
    }

    #[test]
    fn test_config_serialization() {
        let config = Config {
            programs_path: "/custom/path".to_string(),
            programs: vec![
                ProgramConfig {
                    name: "xdp-filter".to_string(),
                    path: "packet_filter.o".to_string(),
                    program_type: ProgramType::Xdp {
                        interface: "eth0".to_string(),
                        mode: XdpMode::Generic,
                    },
                },
                ProgramConfig {
                    name: "syscall-monitor".to_string(),
                    path: "syscall_tracer.o".to_string(),
                    program_type: ProgramType::KProbe {
                        function: "sys_openat".to_string(),
                        offset: 0,
                    },
                },
            ],
        };

        let serialized = serde_json::to_string(&config).unwrap();
        let deserialized: Config = serde_json::from_str(&serialized).unwrap();

        assert_eq!(config.programs_path, deserialized.programs_path);
        assert_eq!(config.programs.len(), deserialized.programs.len());
        assert_eq!(config.programs[0].name, deserialized.programs[0].name);
    }

    #[test]
    fn test_comprehensive_program_types() {
        // Test all major program types
        let programs = vec![
            ProgramConfig {
                name: "xdp-test".to_string(),
                path: "xdp.o".to_string(),
                program_type: ProgramType::Xdp {
                    interface: "lo".to_string(),
                    mode: XdpMode::Generic,
                },
            },
            ProgramConfig {
                name: "kprobe-test".to_string(),
                path: "kprobe.o".to_string(),
                program_type: ProgramType::KProbe {
                    function: "vfs_read".to_string(),
                    offset: 0,
                },
            },
            ProgramConfig {
                name: "tc-test".to_string(),
                path: "tc.o".to_string(),
                program_type: ProgramType::Tc {
                    interface: "eth0".to_string(),
                    direction: TcDirection::Ingress,
                },
            },
            ProgramConfig {
                name: "lsm-test".to_string(),
                path: "lsm.o".to_string(),
                program_type: ProgramType::Lsm {
                    hook: "file_open".to_string(),
                },
            },
        ];

        let config = Config {
            programs_path: "/test".to_string(),
            programs,
        };

        assert_eq!(config.programs.len(), 4);

        // Test serialization with all types
        let serialized = serde_json::to_string_pretty(&config).unwrap();
        let _deserialized: Config = serde_json::from_str(&serialized).unwrap();
    }

    #[test]
    fn test_advanced_program_types() {
        // Test advanced program types
        let advanced_programs = vec![
            ProgramConfig {
                name: "perf-event-test".to_string(),
                path: "perf.o".to_string(),
                program_type: ProgramType::PerfEvent {
                    event_type: PerfEventType::Hardware,
                    config: 0,
                },
            },
            ProgramConfig {
                name: "cgroup-sock-test".to_string(),
                path: "cgroup_sock.o".to_string(),
                program_type: ProgramType::CgroupSock {
                    cgroup_path: "/sys/fs/cgroup".to_string(),
                    attach_type: CgroupSockAttachType::SockCreate,
                },
            },
            ProgramConfig {
                name: "tc-ingress".to_string(),
                path: "tc.o".to_string(),
                program_type: ProgramType::Tc {
                    interface: "eth0".to_string(),
                    direction: TcDirection::Ingress,
                },
            },
            ProgramConfig {
                name: "raw-tracepoint".to_string(),
                path: "raw_tp.o".to_string(),
                program_type: ProgramType::RawTracepoint {
                    name: "sys_enter".to_string(),
                },
            },
        ];

        let config = Config {
            programs_path: "/test".to_string(),
            programs: advanced_programs,
        };

        // Test serialization with advanced types
        let serialized = serde_json::to_string_pretty(&config).unwrap();
        let _deserialized: Config = serde_json::from_str(&serialized).unwrap();

        assert_eq!(config.programs.len(), 4);

        // Test TOML serialization as well
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let _parsed: Config = toml::from_str(&toml_str).unwrap();
    }

    #[test]
    fn test_ebpfs_creation() {
        let config = Config::default();
        let ebpfs = Ebpfs::new(config);

        assert!(ebpfs.loaded_program_names().is_empty());
        assert!(ebpfs.get_program("nonexistent").is_none());
    }

    #[test]
    fn test_toml_serialization() {
        let config = Config {
            programs_path: "/opt/ash/ebpf".to_string(),
            programs: vec![
                ProgramConfig {
                    name: "packet_filter".to_string(),
                    path: "packet_filter.o".to_string(),
                    program_type: ProgramType::Xdp {
                        interface: "eth0".to_string(),
                        mode: XdpMode::Generic,
                    },
                },
                ProgramConfig {
                    name: "syscall_monitor".to_string(),
                    path: "syscall_monitor.o".to_string(),
                    program_type: ProgramType::Tracepoint {
                        group: "syscalls".to_string(),
                        name: "sys_enter_openat".to_string(),
                    },
                },
            ],
        };

        let toml_str = toml::to_string_pretty(&config).unwrap();
        let _parsed: Config = toml::from_str(&toml_str).unwrap();

        // Verify TOML contains expected sections
        assert!(toml_str.contains("programs_path"));
        assert!(toml_str.contains("[[programs]]"));
        assert!(toml_str.contains("type = \"xdp\""));
        assert!(toml_str.contains("type = \"tracepoint\""));
    }
}
