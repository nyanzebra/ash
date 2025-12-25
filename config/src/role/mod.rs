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

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Quantity {
    pub base: isize,
    pub magnitude: i8,
    pub power: i8,
}

impl Serialize for Quantity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = self.to_string();
        serializer.serialize_str(&value)
    }
}

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Quantity::from_str(&s).map_err(de::Error::custom)
    }
}

impl Quantity {
    /// Parse a quantity string like "4G", "512M", "1024K"
    pub fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();

        if s.is_empty() {
            return Err("Empty quantity string".to_string());
        }

        // Find where the numeric part ends
        let numeric_end = s
            .chars()
            .position(|c| !c.is_numeric() && c != '-' && c != '+')
            .unwrap_or(s.len());

        if numeric_end == 0 {
            return Err(format!("No numeric value found in '{}'", s));
        }

        let (num_str, suffix) = s.split_at(numeric_end);
        let base: isize = num_str
            .parse()
            .map_err(|e| format!("Invalid number '{}': {}", num_str, e))?;

        let (magnitude, power) = match suffix.trim().to_uppercase().as_str() {
            "" | "B" => (0, 0),      // Bytes
            "K" | "KB" => (1, 3),    // Kilobytes (10^3)
            "KI" | "KIB" => (1, 10), // Kibibytes (2^10)
            "M" | "MB" => (1, 6),    // Megabytes (10^6)
            "MI" | "MIB" => (1, 20), // Mebibytes (2^20)
            "G" | "GB" => (1, 9),    // Gigabytes (10^9)
            "GI" | "GIB" => (1, 30), // Gibibytes (2^30)
            "T" | "TB" => (1, 12),   // Terabytes (10^12)
            "TI" | "TIB" => (1, 40), // Tebibytes (2^40)
            _ => return Err(format!("Unknown suffix '{}'", suffix)),
        };

        Ok(Quantity {
            base,
            magnitude,
            power,
        })
    }

    /// Convert quantity to bytes
    pub fn to_bytes(&self) -> Result<u64, String> {
        if self.base < 0 {
            return Err("Negative quantities not supported for byte conversion".to_string());
        }

        let base = self.base as u64;

        if self.magnitude == 0 {
            return Ok(base);
        }

        // Calculate multiplier based on magnitude and power
        let multiplier = if self.power >= 10 {
            // Binary (powers of 2)
            2u64.checked_pow(self.power as u32)
                .ok_or_else(|| format!("Overflow calculating 2^{}", self.power))?
        } else {
            // Decimal (powers of 10)
            10u64
                .checked_pow(self.power as u32)
                .ok_or_else(|| format!("Overflow calculating 10^{}", self.power))?
        };

        base.checked_mul(multiplier)
            .ok_or_else(|| format!("Overflow calculating {} * {}", base, multiplier))
    }
}

impl fmt::Display for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.magnitude == 0 && self.power == 0 {
            write!(f, "{}", self.base)
        } else {
            let suffix = match (self.magnitude, self.power) {
                (0, 0) => "",
                (1, 3) => "K",
                (1, 10) => "Ki",
                (1, 6) => "M",
                (1, 20) => "Mi",
                (1, 9) => "G",
                (1, 30) => "Gi",
                (1, 12) => "T",
                (1, 40) => "Ti",
                _ => return write!(f, "{}*{}^{}", self.base, self.magnitude, self.power),
            };
            write!(f, "{}{}", self.base, suffix)
        }
    }
}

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
