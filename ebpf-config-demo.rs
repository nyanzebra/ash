// eBPF Configuration System Demo
// This demonstrates the simplified eBPF configuration and management system

use serde_json;

/// Simple eBPF configuration structures for demo
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct EbpfConfig {
    pub enabled: bool,
    pub programs_path: String,
    pub programs: Vec<ProgramConfig>,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct ProgramConfig {
    pub name: String,
    pub path: String,
    pub program_type: String,
    pub enabled: bool,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            programs_path: "/opt/ash/ebpf".to_string(),
            programs: Vec::new(),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== eBPF Configuration System Demo ===\n");

    // Example 1: Default configuration
    println!("1. Default eBPF Configuration:");
    let default_config = EbpfConfig::default();
    let default_json = serde_json::to_string_pretty(&default_config)?;
    println!("{}\n", default_json);

    // Example 2: Configuration with programs
    println!("2. eBPF Configuration with Programs:");
    let config_with_programs = EbpfConfig {
        enabled: true,
        programs_path: "/opt/ash/ebpf".to_string(),
        programs: vec![
            ProgramConfig {
                name: "packet_filter".to_string(),
                path: "packet_filter.o".to_string(),
                program_type: "xdp".to_string(),
                enabled: true,
            },
            ProgramConfig {
                name: "syscall_monitor".to_string(),
                path: "syscall_monitor.o".to_string(),
                program_type: "kprobe".to_string(),
                enabled: false,
            },
            ProgramConfig {
                name: "security_monitor".to_string(),
                path: "security_monitor.o".to_string(),
                program_type: "lsm".to_string(),
                enabled: true,
            },
        ],
    };

    let programs_json = serde_json::to_string_pretty(&config_with_programs)?;
    println!("{}\n", programs_json);

    // Example 3: TOML serialization
    println!("3. TOML Configuration:");
    let toml_config = toml::to_string_pretty(&config_with_programs)?;
    println!("{}\n", toml_config);

    // Example 4: Configuration summary
    println!("4. Configuration Summary:");
    println!("- eBPF enabled: {}", config_with_programs.enabled);
    println!("- Programs path: {}", config_with_programs.programs_path);
    println!("- Total programs: {}", config_with_programs.programs.len());
    
    let enabled_programs: Vec<_> = config_with_programs.programs
        .iter()
        .filter(|p| p.enabled)
        .map(|p| &p.name)
        .collect();
    println!("- Enabled programs: {:?}", enabled_programs);

    println!("\n=== Demo completed successfully! ===");
    Ok(())
}