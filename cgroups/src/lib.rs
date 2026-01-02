use std::fmt::{self, Display};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

pub mod config;

mod error;
pub use crate::error::{Error, Result};

pub mod interface;

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Quantity {
    base: isize,
    magnitude: i8,
    power: i8,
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
    fn parse(s: &str) -> Result<Self> {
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
        let base: isize = num_str
            .parse()
            .map_err(Error::ParseQuantity)?;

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
