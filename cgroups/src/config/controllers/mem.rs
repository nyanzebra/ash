use serde::{Deserialize, Serialize};

use crate::Quantity;

/// Memory controller configuration for cgroup v2
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct MemoryLimits {
    /// Hard memory limit (memory.max)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<MemoryLimit>,

    /// Memory reclaim threshold (memory.high) - soft limit
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high: Option<MemoryLimit>,

    /// Memory protection threshold (memory.low) - best-effort protection
    #[serde(skip_serializing_if = "Option::is_none")]
    pub low: Option<MemoryLimit>,

    /// Memory hard protection threshold (memory.min) - hard guarantee
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<MemoryLimit>,

    /// Swap usage limit (memory.swap.max)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_max: Option<MemoryLimit>,

    /// Swap reclaim threshold (memory.swap.high)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_high: Option<MemoryLimit>,

    /// zswap usage limit (memory.zswap.max)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zswap_max: Option<MemoryLimit>,

    /// Kill all processes in cgroup on OOM (memory.oom.group)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_group: Option<bool>,
}

/// Memory limit value
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryLimit {
    /// Specific memory limit
    Value(Quantity),
    /// Unlimited memory
    Max,
}

impl Display for MemoryLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemoryLimit::Value(q) => write!(f, "{}", q),
            MemoryLimit::Max => write!(f, "max"),
        }
    }
}

impl Serialize for MemoryLimit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            MemoryLimit::Value(q) => q.serialize(serializer),
            MemoryLimit::Max => serializer.serialize_str("max"),
        }
    }
}

impl<'de> Deserialize<'de> for MemoryLimit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct MemoryLimitVisitor;

        impl<'de> serde::de::Visitor<'de> for MemoryLimitVisitor {
            type Value = MemoryLimit;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a quantity string or \"max\"")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value == "max" {
                    Ok(MemoryLimit::Max)
                } else {
                    match Quantity::from_str(value) {
                        Ok(q) => Ok(MemoryLimit::Value(q)),
                        Err(e) => Err(serde::de::Error::custom(e)),
                    }
                }
            }
        }

        deserializer.deserialize_str(MemoryLimitVisitor)
    }
}

impl MemoryLimits {
    /// Create a new memory limits configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set hard memory limit
    pub fn with_max(mut self, limit: impl Into<MemoryLimit>) -> Self {
        self.max = Some(limit.into());
        self
    }

    /// Set memory reclaim threshold
    pub fn with_high(mut self, limit: impl Into<MemoryLimit>) -> Self {
        self.high = Some(limit.into());
        self
    }

    /// Set memory protection threshold
    pub fn with_low(mut self, limit: impl Into<MemoryLimit>) -> Self {
        self.low = Some(limit.into());
        self
    }

    /// Set memory hard protection
    pub fn with_min(mut self, limit: impl Into<MemoryLimit>) -> Self {
        self.min = Some(limit.into());
        self
    }

    /// Set swap limit
    pub fn with_swap_max(mut self, limit: impl Into<MemoryLimit>) -> Self {
        self.swap_max = Some(limit.into());
        self
    }

    /// Enable OOM group killing
    pub fn with_oom_group(mut self) -> Self {
        self.oom_group = Some(true);
        self
    }
}

impl From<Quantity> for MemoryLimit {
    fn from(value: Quantity) -> Self {
        Self::Value(value)
    }
}

impl MemoryLimit {
    /// Convert to bytes, return max value for unlimited
    pub fn to_bytes(&self) -> Result<u64, String> {
        match self {
            MemoryLimit::Value(q) => q.to_bytes(),
            MemoryLimit::Max => Ok(u64::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Quantity;

    fn create_test_quantity() -> Quantity {
        Quantity {
            base: 1,
            magnitude: 1,
            power: 9,
        } // 1GB
    }

    #[test]
    fn test_memory_limits_serialization() {
        let limits = MemoryLimits {
            max: Some(MemoryLimit::Value(create_test_quantity())),
            high: Some(MemoryLimit::Value(create_test_quantity())),
            low: Some(MemoryLimit::Value(create_test_quantity())),
            min: Some(MemoryLimit::Value(create_test_quantity())),
            swap_max: Some(MemoryLimit::Max),
            swap_high: None,
            zswap_max: None,
            oom_group: Some(true),
        };

        let serialized = serde_json::to_string(&limits).unwrap();
        let deserialized: MemoryLimits = serde_json::from_str(&serialized).unwrap();

        assert_eq!(limits, deserialized);
    }

    #[test]
    fn test_memory_limit_max_serialization() {
        let limit = MemoryLimit::Max;
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "\"max\"");

        let deserialized: MemoryLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_memory_limit_value_serialization() {
        let limit = MemoryLimit::Value(create_test_quantity());
        let serialized = serde_json::to_string(&limit).unwrap();

        let deserialized: MemoryLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_memory_limits_builder() {
        let limits = MemoryLimits::new()
            .with_max(create_test_quantity())
            .with_high(create_test_quantity())
            .with_oom_group();

        assert_eq!(limits.max, Some(MemoryLimit::Value(create_test_quantity())));
        assert_eq!(
            limits.high,
            Some(MemoryLimit::Value(create_test_quantity()))
        );
        assert_eq!(limits.oom_group, Some(true));
    }

    #[test]
    fn test_empty_memory_limits() {
        let limits = MemoryLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
