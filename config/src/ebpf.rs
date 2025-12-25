use serde::{Deserialize, Serialize};

/// eBPF Configuration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    /// Base path where eBPF programs are stored
    pub programs_path: String,
    /// List of eBPF programs to load
    pub programs: Vec<ProgramConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            programs_path: "/opt/ash/ebpf".to_string(),
            programs: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_program_type_serialization() {
        // Test XDP serialization
        let xdp = ProgramType::Xdp {
            interface: "eth0".to_string(),
            mode: XdpMode::Generic,
        };

        let serialized = serde_json::to_string(&xdp).unwrap();
        let deserialized: ProgramType = serde_json::from_str(&serialized).unwrap();

        match deserialized {
            ProgramType::Xdp { interface, mode } => {
                assert_eq!(interface, "eth0");
                assert_eq!(mode, XdpMode::Generic);
            }
            _ => panic!("Expected XDP program type"),
        }
    }

    #[test]
    fn test_tc_direction() {
        let ingress = TcDirection::Ingress;
        let egress = TcDirection::Egress;

        assert_ne!(ingress, egress);

        // Test serialization
        let serialized = serde_json::to_string(&ingress).unwrap();
        let deserialized: TcDirection = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, TcDirection::Ingress);
    }

    #[test]
    fn test_program_config_creation() {
        let config = ProgramConfig {
            name: "test-program".to_string(),
            path: "/path/to/program.o".to_string(),
            program_type: ProgramType::KProbe {
                function: "sys_open".to_string(),
                offset: 0,
            },
        };

        assert_eq!(config.name, "test-program");
        assert_eq!(config.path, "/path/to/program.o");

        match config.program_type {
            ProgramType::KProbe { function, .. } => {
                assert_eq!(function, "sys_open");
            }
            _ => panic!("Expected KProbe program type"),
        }
    }

    #[test]
    fn test_config_with_multiple_programs() {
        let config = Config {
            programs_path: "/opt/ebpf".to_string(),
            programs: vec![
                ProgramConfig {
                    name: "xdp-filter".to_string(),
                    path: "/opt/ebpf/xdp-filter.o".to_string(),
                    program_type: ProgramType::Xdp {
                        interface: "eth0".to_string(),
                        mode: XdpMode::Native,
                    },
                },
                ProgramConfig {
                    name: "syscall-tracer".to_string(),
                    path: "/opt/ebpf/syscall-tracer.o".to_string(),
                    program_type: ProgramType::Tracepoint {
                        group: "syscalls".to_string(),
                        name: "sys_enter_open".to_string(),
                    },
                },
            ],
        };

        assert_eq!(config.programs_path, "/opt/ebpf");
        assert_eq!(config.programs.len(), 2);
        assert_eq!(config.programs[0].name, "xdp-filter");
        assert_eq!(config.programs[1].name, "syscall-tracer");
    }

    #[test]
    fn test_cgroup_sock_attach_types() {
        let sock_create = CgroupSockAttachType::SockCreate;
        let sock_ops = CgroupSockAttachType::SockBind;

        assert_ne!(sock_create, sock_ops);

        // Test that they can be serialized (using snake_case)
        let serialized = serde_json::to_string(&sock_create).unwrap();
        assert!(serialized.contains("sock_create"));
    }

    #[test]
    fn test_perf_event_types() {
        let hw = PerfEventType::Hardware;
        let sw = PerfEventType::Software;
        let trace = PerfEventType::Tracepoint;

        assert_ne!(hw, sw);
        assert_ne!(sw, trace);

        // Test serialization - JSON uses lowercase by default
        let serialized = serde_json::to_string(&hw).unwrap();
        assert!(serialized.contains("hardware") || serialized.contains("Hardware"));
    }
}

/// Configuration for a single eBPF program
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProgramConfig {
    /// Name identifier for the program
    pub name: String,
    /// Path to the compiled eBPF object file (relative to programs_path)
    pub path: String,
    /// Type and parameters for the eBPF program
    pub program_type: ProgramType,
}

/// eBPF program types with their specific parameters
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProgramType {
    /// XDP program for network packet processing at the driver level
    Xdp { interface: String, mode: XdpMode },
    /// KProbe for kernel function entry tracing
    KProbe { function: String, offset: u64 },
    /// KRetProbe for kernel function return tracing
    KRetProbe { function: String, offset: u64 },
    /// UProbe for user-space function entry tracing
    UProbe {
        target: String,
        function: String,
        offset: u64,
    },
    /// URetProbe for user-space function return tracing
    URetProbe {
        target: String,
        function: String,
        offset: u64,
    },
    /// Tracepoint for static kernel tracing points
    Tracepoint { group: String, name: String },
    /// Raw tracepoint for low-level kernel tracing
    RawTracepoint { name: String },
    /// LSM (Linux Security Module) hook
    Lsm { hook: String },
    /// TC (Traffic Control) for network traffic shaping
    Tc {
        interface: String,
        direction: TcDirection,
    },
    /// Scheduler classifier for packet classification
    SchedCls { interface: String },
    /// Scheduler action for packet actions
    SchedAct { interface: String },
    /// Socket filter for packet filtering
    SocketFilter { socket_type: String },
    /// Socket SKB program for socket buffer processing
    SkSkb { map_type: String },
    /// Socket message redirection
    SkMsg { map_type: String },
    /// Cgroup SKB for container network control
    CgroupSkb {
        cgroup_path: String,
        direction: String,
    },
    /// Cgroup socket operations
    CgroupSock {
        cgroup_path: String,
        attach_type: CgroupSockAttachType,
    },
    /// Cgroup socket address operations
    CgroupSockAddr {
        cgroup_path: String,
        attach_type: CgroupSockAddrAttachType,
    },
    /// Cgroup device access control
    CgroupDevice { cgroup_path: String },
    /// Cgroup sysctl access control
    CgroupSysctl { cgroup_path: String },
    /// Performance event monitoring
    PerfEvent {
        event_type: PerfEventType,
        config: u64,
    },
    /// Flow dissector for network packet parsing
    FlowDissector,
    /// LIRC mode 2 for infrared remote control
    LircMode2 { device: String },
}

/// XDP attachment modes
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum XdpMode {
    /// Native XDP (requires driver support)
    Native,
    /// Generic XDP (fallback mode)
    Generic,
    /// Hardware offload XDP
    Offload,
}

/// TC (Traffic Control) directions
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum TcDirection {
    /// Ingress traffic (incoming)
    Ingress,
    /// Egress traffic (outgoing)
    Egress,
}

/// Cgroup socket attach types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CgroupSockAttachType {
    /// Socket creation
    SockCreate,
    /// Socket bind
    SockBind,
    /// Socket connect
    SockConnect,
    /// Socket listen
    SockListen,
    /// Socket accept
    SockAccept,
    /// Socket release
    SockRelease,
}

/// Cgroup socket address attach types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CgroupSockAddrAttachType {
    /// IPv4 bind
    CgroupInet4Bind,
    /// IPv6 bind
    CgroupInet6Bind,
    /// IPv4 connect
    CgroupInet4Connect,
    /// IPv6 connect
    CgroupInet6Connect,
    /// UDP sendmsg
    CgroupUdp4Sendmsg,
    /// UDP recvmsg
    CgroupUdp4Recvmsg,
    /// IPv6 UDP sendmsg
    CgroupUdp6Sendmsg,
    /// IPv6 UDP recvmsg
    CgroupUdp6Recvmsg,
    /// Get socket options
    CgroupGetsockopt,
    /// Set socket options
    CgroupSetsockopt,
}

/// Performance event types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PerfEventType {
    /// Hardware performance events
    Hardware,
    /// Software performance events
    Software,
    /// Tracepoint events
    Tracepoint,
    /// Hardware cache events
    HwCache,
    /// Raw hardware events
    Raw,
    /// Dynamic PMU events
    Breakpoint,
}
