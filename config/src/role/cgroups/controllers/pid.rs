use serde::{Deserialize, Serialize};

/// PID controller configuration for cgroup v2
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct PidsLimits {
    /// Maximum number of processes/threads allowed ("max" for unlimited)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<PidLimit>,
}

/// PID limit value
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PidLimit {
    /// Specific process limit
    Value(u64),
    /// Unlimited processes
    Max,
}

impl Serialize for PidLimit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            PidLimit::Value(v) => serializer.serialize_u64(*v),
            PidLimit::Max => serializer.serialize_str("max"),
        }
    }
}

impl<'de> Deserialize<'de> for PidLimit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PidLimitVisitor;

        impl<'de> serde::de::Visitor<'de> for PidLimitVisitor {
            type Value = PidLimit;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a u64 or the string \"max\"")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PidLimit::Value(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value == "max" {
                    Ok(PidLimit::Max)
                } else {
                    Err(serde::de::Error::unknown_variant(value, &["max"]))
                }
            }
        }

        deserializer.deserialize_any(PidLimitVisitor)
    }
}

impl PidsLimits {
    /// Create a new PID limits configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum number of processes
    pub fn with_max(mut self, max: impl Into<PidLimit>) -> Self {
        self.max = Some(max.into());
        self
    }

    /// Set unlimited processes
    pub fn unlimited() -> Self {
        Self {
            max: Some(PidLimit::Max),
        }
    }
}

impl From<u64> for PidLimit {
    fn from(value: u64) -> Self {
        Self::Value(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pids_limits_serialization() {
        let limits = PidsLimits {
            max: Some(PidLimit::Value(1000)),
        };

        let serialized = serde_json::to_string(&limits).unwrap();
        let deserialized: PidsLimits = serde_json::from_str(&serialized).unwrap();

        assert_eq!(limits, deserialized);
    }

    #[test]
    fn test_pid_limit_max_serialization() {
        let limit = PidLimit::Max;
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "\"max\"");

        let deserialized: PidLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_pid_limit_value_serialization() {
        let limit = PidLimit::Value(1000);
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "1000");

        let deserialized: PidLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_pids_limits_builder() {
        let limits = PidsLimits::new().with_max(500u64);
        assert_eq!(limits.max, Some(PidLimit::Value(500)));
    }

    #[test]
    fn test_pids_unlimited() {
        let limits = PidsLimits::unlimited();
        assert_eq!(limits.max, Some(PidLimit::Max));
    }

    #[test]
    fn test_empty_pids_limits() {
        let limits = PidsLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
