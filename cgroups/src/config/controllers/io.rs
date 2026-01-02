use serde::{Deserialize, Serialize};

/// IO controller configuration for cgroup v2
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct IoLimits {
    /// IO bandwidth and IOPS limits per device
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<IoMax>,
    /// IO weight (1-10000, default 100)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
}

/// IO bandwidth and IOPS limits
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct IoMax {
    /// Per-device IO limits
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub devices: Vec<IoDeviceLimit>,
}

/// IO limits for a specific device
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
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

/// IO limit value
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoLimit {
    /// Specific limit value
    Value(u64),
    /// Unlimited
    Max,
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

impl IoDeviceLimit {
    /// Create a new device limit
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            rbps: None,
            wbps: None,
            riops: None,
            wiops: None,
        }
    }

    /// Set read bandwidth limit
    pub fn with_read_bps(mut self, limit: impl Into<IoLimit>) -> Self {
        self.rbps = Some(limit.into());
        self
    }

    /// Set write bandwidth limit
    pub fn with_write_bps(mut self, limit: impl Into<IoLimit>) -> Self {
        self.wbps = Some(limit.into());
        self
    }

    /// Set read IOPS limit
    pub fn with_read_iops(mut self, limit: impl Into<IoLimit>) -> Self {
        self.riops = Some(limit.into());
        self
    }

    /// Set write IOPS limit
    pub fn with_write_iops(mut self, limit: impl Into<IoLimit>) -> Self {
        self.wiops = Some(limit.into());
        self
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
    fn test_io_limits_serialization() {
        let limits = IoLimits {
            max: Some(IoMax {
                devices: vec![
                    IoDeviceLimit::new("8:0")
                        .with_read_bps(1000000u64)
                        .with_write_bps(500000u64)
                        .with_read_iops(1000u64)
                        .with_write_iops(500u64),
                ],
            }),
            weight: Some(200),
        };

        let serialized = serde_json::to_string(&limits).unwrap();
        let deserialized: IoLimits = serde_json::from_str(&serialized).unwrap();

        assert_eq!(limits, deserialized);
    }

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
    fn test_io_device_limit_builder() {
        let device = IoDeviceLimit::new("8:0")
            .with_read_bps(1000000u64)
            .with_write_bps(500000u64);

        assert_eq!(device.device, "8:0");
        assert_eq!(device.rbps, Some(IoLimit::Value(1000000)));
        assert_eq!(device.wbps, Some(IoLimit::Value(500000)));
    }

    #[test]
    fn test_empty_io_limits() {
        let limits = IoLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
