use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// RDMA controller configuration for cgroup v2
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RdmaLimits {
    /// RDMA resource limits per device
    #[serde(skip_serializing_if = "HashMap::is_empty", default)]
    pub limits: HashMap<String, RdmaDeviceLimit>,
}

/// RDMA resource limits for a specific device
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RdmaDeviceLimit {
    /// Maximum RDMA handles
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hca_handle: Option<RdmaLimit>,
    /// Maximum RDMA objects
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hca_object: Option<RdmaLimit>,
}

/// RDMA limit value
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdmaLimit {
    /// Specific limit
    Value(u64),
    /// Unlimited
    Max,
}

impl Serialize for RdmaLimit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            RdmaLimit::Value(v) => serializer.serialize_u64(*v),
            RdmaLimit::Max => serializer.serialize_str("max"),
        }
    }
}

impl<'de> Deserialize<'de> for RdmaLimit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RdmaLimitVisitor;

        impl<'de> serde::de::Visitor<'de> for RdmaLimitVisitor {
            type Value = RdmaLimit;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a u64 or the string \"max\"")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RdmaLimit::Value(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value == "max" {
                    Ok(RdmaLimit::Max)
                } else {
                    Err(serde::de::Error::unknown_variant(value, &["max"]))
                }
            }
        }

        deserializer.deserialize_any(RdmaLimitVisitor)
    }
}

impl RdmaLimits {
    /// Create a new RDMA limits configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Add device limits
    pub fn with_device(mut self, device: impl Into<String>, limits: RdmaDeviceLimit) -> Self {
        self.limits.insert(device.into(), limits);
        self
    }
}

impl RdmaDeviceLimit {
    /// Create a new device limit
    pub fn new() -> Self {
        Self::default()
    }

    /// Set HCA handle limit
    pub fn with_hca_handle(mut self, limit: impl Into<RdmaLimit>) -> Self {
        self.hca_handle = Some(limit.into());
        self
    }

    /// Set HCA object limit
    pub fn with_hca_object(mut self, limit: impl Into<RdmaLimit>) -> Self {
        self.hca_object = Some(limit.into());
        self
    }
}

impl From<u64> for RdmaLimit {
    fn from(value: u64) -> Self {
        Self::Value(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rdma_limits_serialization() {
        let limits = RdmaLimits::new().with_device(
            "mlx5_0",
            RdmaDeviceLimit::new()
                .with_hca_handle(1000u64)
                .with_hca_object(5000u64),
        );

        let serialized = serde_json::to_string(&limits).unwrap();
        let deserialized: RdmaLimits = serde_json::from_str(&serialized).unwrap();

        assert_eq!(limits, deserialized);
    }

    #[test]
    fn test_rdma_limit_max_serialization() {
        let limit = RdmaLimit::Max;
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "\"max\"");

        let deserialized: RdmaLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_rdma_device_limit_builder() {
        let device_limit = RdmaDeviceLimit::new()
            .with_hca_handle(1000u64)
            .with_hca_object(5000u64);

        assert_eq!(device_limit.hca_handle, Some(RdmaLimit::Value(1000)));
        assert_eq!(device_limit.hca_object, Some(RdmaLimit::Value(5000)));
    }

    #[test]
    fn test_empty_rdma_limits() {
        let limits = RdmaLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
