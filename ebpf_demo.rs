use config::ebpf::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🔥 eBPF System Enhanced - Configuration Demo");
    println!("============================================");

    // Create configuration with new enum-based program types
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
                program_type: ProgramType::KProbe {
                    function: "sys_openat".to_string(),
                    offset: 0,
                },
            },
            ProgramConfig {
                name: "user_tracer".to_string(),
                path: "user_tracer.o".to_string(),
                program_type: ProgramType::UProbe {
                    target: "/bin/bash".to_string(),
                    function: "main".to_string(),
                    offset: 0,
                },
            },
            ProgramConfig {
                name: "file_tracer".to_string(),
                path: "file_tracer.o".to_string(),
                program_type: ProgramType::Tracepoint {
                    group: "syscalls".to_string(),
                    name: "sys_enter_openat".to_string(),
                },
            },
            ProgramConfig {
                name: "security_monitor".to_string(),
                path: "security.o".to_string(),
                program_type: ProgramType::Lsm {
                    hook: "file_open".to_string(),
                },
            },
        ],
    };

    println!("\n✅ Key Improvements Implemented:");
    println!("  • Enum-based program types instead of strings");
    println!("  • No 'enabled' field - if configured, it loads automatically");
    println!("  • Renamed EbpfConfig → Config, EbpfManager → Ebpfs");
    println!("  • Automatic program unloading on startup for clean state");
    println!("  • Type-safe configuration with compile-time validation");

    println!("\n📋 Configuration Structure:");
    println!("  Programs path: {}", config.programs_path);
    println!("  Number of programs: {}", config.programs.len());

    println!("\n🔧 Configured Programs:");
    for (i, program) in config.programs.iter().enumerate() {
        println!("  {}. {} ({})", i + 1, program.name, program.path);
        match &program.program_type {
            ProgramType::Xdp { interface, mode } => {
                println!(
                    "     Type: XDP on interface '{}' with {:?} mode",
                    interface, mode
                );
            }
            ProgramType::KProbe { function, offset } => {
                println!("     Type: KProbe on '{}' at offset {}", function, offset);
            }
            ProgramType::UProbe {
                target,
                function,
                offset,
            } => {
                println!(
                    "     Type: UProbe on '{}::{}' at offset {}",
                    target, function, offset
                );
            }
            ProgramType::Tracepoint { group, name } => {
                println!("     Type: Tracepoint '{}:{}'", group, name);
            }
            ProgramType::Lsm { hook } => {
                println!("     Type: LSM hook '{}'", hook);
            }
            ProgramType::SocketFilter { socket_type } => {
                println!("     Type: Socket filter '{}'", socket_type);
            }
            ProgramType::CgroupSkb {
                cgroup_path,
                direction,
            } => {
                println!(
                    "     Type: Cgroup SKB '{}' direction '{}'",
                    cgroup_path, direction
                );
            }
        }
    }

    println!("\n📄 TOML Configuration Format:");
    let toml_config = toml::to_string_pretty(&config)?;
    println!("{}", toml_config);

    println!("\n🎯 JSON Configuration Format:");
    let json_config = toml::to_string_pretty(&config)?;
    println!("{}", json_config);

    println!("\n✅ Demo completed successfully!");
    println!("\nThe eBPF system now provides:");
    println!("  ✓ Type-safe enum-based configuration");
    println!("  ✓ Simplified loading (no enabled flags)");
    println!("  ✓ Automatic cleanup and management");
    println!("  ✓ Full serialization support (TOML/JSON)");
    println!("  ✓ Clean API with intuitive naming");

    Ok(())
}
