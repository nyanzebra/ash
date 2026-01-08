use aya::{Ebpf, programs::Program};

use serde::{Deserialize, Serialize};

mod error;
pub use error::{Error, Result};

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Config {
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub programs: Vec<ProgramConfig>,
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

pub fn load_ebpf_programs(pid: u32, config: Config) -> Result<()> {
    for ProgramConfig {
        name,
        path,
        program_type,
    } in config.programs
    {
        let mut bpf = Ebpf::load_file(&path)?;

        let cpath = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?
            .replace("0::", "/sys/fs/cgroup");

        for (_name, program) in bpf.programs_mut() {
            match program {
                Program::BtfTracePoint(btf_trace_point) => {
                    btf_trace_point.load()?;
                }
                Program::KProbe(kprobe) => {
                    kprobe.load()?;
                    kprobe.attach(fn_name, offset)
                }
                Program::UProbe(uprobe) => {
                    uprobe.load()?;
                    uprobe.attach(fn_name, offset, target, pid)
                }
                Program::TracePoint(trace_point) => todo!(),
                Program::SocketFilter(socket_filter) => todo!(),
                Program::Xdp(xdp) => todo!(),
                Program::SkMsg(sk_msg) => todo!(),
                Program::SkSkb(sk_skb) => todo!(),
                Program::CgroupSockAddr(cgroup_sock_addr) => todo!(),
                Program::SockOps(sock_ops) => todo!(),
                Program::SchedClassifier(sched_classifier) => todo!(),
                Program::CgroupSkb(cgroup_skb) => todo!(),
                Program::CgroupSysctl(cgroup_sysctl) => todo!(),
                Program::CgroupSockopt(cgroup_sockopt) => todo!(),
                Program::LircMode2(lirc_mode2) => todo!(),
                Program::PerfEvent(perf_event) => todo!(),
                Program::RawTracePoint(raw_trace_point) => todo!(),
                Program::Lsm(lsm) => todo!(),
                Program::FEntry(fentry) => todo!(),
                Program::FExit(fexit) => todo!(),
                Program::Extension(extension) => todo!(),
                Program::SkLookup(sk_lookup) => todo!(),
                Program::CgroupSock(cgroup_sock) => todo!(),
                Program::CgroupDevice(cgroup_device) => todo!(),
            }
        }
    }

    Ok(())
}
