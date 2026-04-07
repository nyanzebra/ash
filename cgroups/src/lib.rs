use std::fmt::{self, Display};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

pub mod config;
pub use config::Config;

mod error;
pub use crate::error::{Error, Result};

pub mod interface;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Quantity {
    pub base: isize,
    pub magnitude: i8,
    pub power: i8,
}

impl Serialize for Quantity {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = self.to_string();
        serializer.serialize_str(&value)
    }
}

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Quantity::parse(&s).map_err(de::Error::custom)
    }
}

impl Quantity {
    /// Parse a quantity string like "4G", "512M", "1024K"
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();

        if s.is_empty() {
            return Err(Error::QuantityEmpty);
        }

        // Find where the numeric part ends
        let numeric_end = s
            .chars()
            .position(|c| !c.is_numeric() && c != '-' && c != '+')
            .unwrap_or(s.len());

        if numeric_end == 0 {
            return Err(Error::InvalidQuantity(s.to_string()));
        }

        let (num_str, suffix) = s.split_at(numeric_end);
        let base: isize = num_str.parse().map_err(Error::ParseQuantity)?;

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
            _ => return Err(Error::InvalidQuantity(s.to_string())),
        };

        Ok(Quantity {
            base,
            magnitude,
            power,
        })
    }
}

impl Display for Quantity {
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

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn quantity_parse() {
        // Test basic parsing
        assert_eq!(
            Quantity::parse("100").unwrap(),
            Quantity {
                base: 100,
                magnitude: 0,
                power: 0
            }
        );

        // Test kilobytes (decimal)
        assert_eq!(
            Quantity::parse("4K").unwrap(),
            Quantity {
                base: 4,
                magnitude: 1,
                power: 3
            }
        );

        // Test megabytes (decimal)
        assert_eq!(
            Quantity::parse("512M").unwrap(),
            Quantity {
                base: 512,
                magnitude: 1,
                power: 6
            }
        );

        // Test gigabytes (decimal)
        assert_eq!(
            Quantity::parse("4G").unwrap(),
            Quantity {
                base: 4,
                magnitude: 1,
                power: 9
            }
        );

        // Test gibibytes (binary)
        assert_eq!(
            Quantity::parse("2Gi").unwrap(),
            Quantity {
                base: 2,
                magnitude: 1,
                power: 30
            }
        );
    }

    #[test]
    fn quantity_display() {
        assert_eq!(Quantity::parse("100").unwrap().to_string(), "100");
        assert_eq!(Quantity::parse("4K").unwrap().to_string(), "4K");
        assert_eq!(Quantity::parse("512M").unwrap().to_string(), "512M");
        assert_eq!(Quantity::parse("4G").unwrap().to_string(), "4G");
        assert_eq!(Quantity::parse("2Gi").unwrap().to_string(), "2Gi");
        assert_eq!(Quantity::parse("1T").unwrap().to_string(), "1T");
    }

    #[test]
    fn quantity_serde() {
        // Serialize to JSON
        let q = Quantity::parse("4G").unwrap();
        let json = serde_json::to_string(&q).unwrap();
        assert_eq!(json, r#""4G""#);

        // Deserialize from JSON
        let deserialized: Quantity = serde_json::from_str(r#""8G""#).unwrap();
        assert_eq!(
            deserialized,
            Quantity {
                base: 8,
                magnitude: 1,
                power: 9
            }
        );

        // Round-trip
        let original = Quantity::parse("2Gi").unwrap();
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: Quantity = serde_json::from_str(&serialized).unwrap();
        assert_eq!(original, deserialized);
    }
}
