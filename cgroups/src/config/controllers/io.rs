use std::fmt::Display;

use serde::{Deserialize, Serialize};

/// IO controller configuration for cgroup v2
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct IoLimits {
    /// IO bandwidth and IOPS limits per device
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<IoMax>,
    /// IO weight (1-10000, default 100)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
}

/// IO bandwidth and IOPS limits
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct IoMax {
    /// Per-device IO limits
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub devices: Vec<IoDeviceLimit>,
}

impl Display for IoMax {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for device_limit in &self.devices {
            write!(f, "{} ", device_limit)?;
        }
        Ok(())
    }
}

/// IO limits for a specific device
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IoDeviceLimit {
    /// Device major:minor (e.g., "8:0" for /dev/sda)
    pub device: String,
    /// Read bytes per second limit ("max" for unlimited)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rbps: Option<IoLimit>,
    /// Write bytes per second limit ("max" for unlimited)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wbps: Option<IoLimit>,
    /// Read IOPS limit ("max" for unlimited)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub riops: Option<IoLimit>,
    /// Write IOPS limit ("max" for unlimited)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wiops: Option<IoLimit>,
}

impl Display for IoDeviceLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:", self.device)?;
        if let Some(rbps) = &self.rbps {
            write!(f, " rbps={}", rbps)?;
        }
        if let Some(wbps) = &self.wbps {
            write!(f, " wbps={}", wbps)?;
        }
        if let Some(riops) = &self.riops {
            write!(f, " riops={}", riops)?;
        }
        if let Some(wiops) = &self.wiops {
            write!(f, " wiops={}", wiops)?;
        }
        Ok(())
    }
}

/// IO limit value
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IoLimit {
    /// Specific limit value
    Value(u64),
    /// Unlimited
    Max,
}

impl Display for IoLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoLimit::Value(v) => write!(f, "{}", v),
            IoLimit::Max => write!(f, "max"),
        }
    }
}

impl Serialize for IoLimit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            IoLimit::Value(v) => serializer.serialize_u64(*v),
            IoLimit::Max => serializer.serialize_str("max"),
        }
    }
}

impl<'de> Deserialize<'de> for IoLimit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct IoLimitVisitor;

        impl<'de> serde::de::Visitor<'de> for IoLimitVisitor {
            type Value = IoLimit;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a u64 or the string \"max\"")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(IoLimit::Value(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value == "max" {
                    Ok(IoLimit::Max)
                } else {
                    Err(serde::de::Error::unknown_variant(value, &["max"]))
                }
            }
        }

        deserializer.deserialize_any(IoLimitVisitor)
    }
}

impl From<u64> for IoLimit {
    fn from(value: u64) -> Self {
        Self::Value(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_io_limit_max_serialization() {
        let limit = IoLimit::Max;
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "\"max\"");

        let deserialized: IoLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_io_limit_value_serialization() {
        let limit = IoLimit::Value(1000000);
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "1000000");

        let deserialized: IoLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_empty_io_limits() {
        let limits = IoLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
