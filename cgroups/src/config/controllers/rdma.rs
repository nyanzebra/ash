use std::{collections::HashMap, fmt::Display};

use serde::{Deserialize, Serialize};

/// RDMA controller configuration for cgroup v2
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct RdmaLimits {
    /// RDMA resource limits per device
    #[serde(skip_serializing_if = "HashMap::is_empty", default)]
    pub limits: HashMap<String, RdmaDeviceLimit>,
}

impl Display for RdmaLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (device, limit) in &self.limits {
            write!(f, "{} {}\n", device, limit)?;
        }
        Ok(())
    }
}

/// RDMA resource limits for a specific device
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct RdmaDeviceLimit {
    /// Maximum RDMA handles
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hca_handle: Option<RdmaLimit>,
    /// Maximum RDMA objects
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hca_object: Option<RdmaLimit>,
}

impl Display for RdmaDeviceLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(hca_handle) = &self.hca_handle {
            write!(f, "hca_handle={} ", hca_handle)?;
        }
        if let Some(hca_object) = &self.hca_object {
            write!(f, "hca_object={} ", hca_object)?;
        }
        Ok(())
    }
}

/// RDMA limit value
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RdmaLimit {
    /// Specific limit
    Value(u64),
    /// Unlimited
    Max,
}

impl Display for RdmaLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RdmaLimit::Value(v) => write!(f, "{}", v),
            RdmaLimit::Max => write!(f, "max"),
        }
    }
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

impl From<u64> for RdmaLimit {
    fn from(value: u64) -> Self {
        Self::Value(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rdma_limit_max_serialization() {
        let limit = RdmaLimit::Max;
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "\"max\"");

        let deserialized: RdmaLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_empty_rdma_limits() {
        let limits = RdmaLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
