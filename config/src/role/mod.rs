use std::{fmt, path::PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

pub mod cgroups;
pub use cgroups::{
    CgroupLimits, Config as CgroupConfig, DefaultConfig as CgroupDefaultConfig,
    controllers::{cpu::CpuLimits, io::IoLimits, mem::MemoryLimits, pid::PidsLimits},
};
mod fs;
pub use fs::Config as FileSystemConfig;
mod network;
pub use network::{Address, Config as NetworkConfig, PortRange};
mod syscalls;
pub use syscalls::{Config as SyscallConfig, Group as SyscallGroup};


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub cgroup: CgroupDefaultConfig,
    pub roles: Vec<Role>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub role: String,
    pub cert_path: PathBuf,
    pub cgroup: CgroupConfig,
    pub file_system: fs::Config,
    pub network: network::Config,
    pub syscalls: syscalls::Config,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowList<T>(pub Vec<T>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantity_parse() {
        // Test basic parsing
        assert_eq!(
            Quantity::from_str("100").unwrap(),
            Quantity {
                base: 100,
                magnitude: 0,
                power: 0
            }
        );

        // Test kilobytes (decimal)
        assert_eq!(
            Quantity::from_str("4K").unwrap(),
            Quantity {
                base: 4,
                magnitude: 1,
                power: 3
            }
        );

        // Test megabytes (decimal)
        assert_eq!(
            Quantity::from_str("512M").unwrap(),
            Quantity {
                base: 512,
                magnitude: 1,
                power: 6
            }
        );

        // Test gigabytes (decimal)
        assert_eq!(
            Quantity::from_str("4G").unwrap(),
            Quantity {
                base: 4,
                magnitude: 1,
                power: 9
            }
        );

        // Test gibibytes (binary)
        assert_eq!(
            Quantity::from_str("2Gi").unwrap(),
            Quantity {
                base: 2,
                magnitude: 1,
                power: 30
            }
        );
    }

    #[test]
    fn quantity_to_bytes() {
        // Plain bytes
        assert_eq!(Quantity::from_str("100").unwrap().to_bytes().unwrap(), 100);

        // Kilobytes (decimal)
        assert_eq!(Quantity::from_str("4K").unwrap().to_bytes().unwrap(), 4_000);

        // Kibibytes (binary)
        assert_eq!(
            Quantity::from_str("4Ki").unwrap().to_bytes().unwrap(),
            4_096
        );

        // Megabytes (decimal)
        assert_eq!(
            Quantity::from_str("512M").unwrap().to_bytes().unwrap(),
            512_000_000
        );

        // Gibibytes (binary)
        assert_eq!(
            Quantity::from_str("4Gi").unwrap().to_bytes().unwrap(),
            4_294_967_296
        );
    }

    #[test]
    fn quantity_display() {
        assert_eq!(Quantity::from_str("100").unwrap().to_string(), "100");
        assert_eq!(Quantity::from_str("4K").unwrap().to_string(), "4K");
        assert_eq!(Quantity::from_str("512M").unwrap().to_string(), "512M");
        assert_eq!(Quantity::from_str("4G").unwrap().to_string(), "4G");
        assert_eq!(Quantity::from_str("2Gi").unwrap().to_string(), "2Gi");
        assert_eq!(Quantity::from_str("1T").unwrap().to_string(), "1T");
    }

    #[test]
    fn quantity_serde() {
        // Serialize to YAML
        let q = Quantity::from_str("4G").unwrap();
        let yaml = serde_yaml::to_string(&q).unwrap();
        assert_eq!(yaml.trim(), "4G");

        // Deserialize from YAML
        let deserialized: Quantity = serde_yaml::from_str("8G").unwrap();
        assert_eq!(
            deserialized,
            Quantity {
                base: 8,
                magnitude: 1,
                power: 9
            }
        );

        // Round-trip
        let original = Quantity::from_str("2Gi").unwrap();
        let serialized = serde_yaml::to_string(&original).unwrap();
        let deserialized: Quantity = serde_yaml::from_str(&serialized).unwrap();
        assert_eq!(original, deserialized);
    }
}
