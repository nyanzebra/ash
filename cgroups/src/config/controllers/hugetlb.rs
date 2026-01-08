use serde::{Deserialize, Serialize};

use crate::Quantity;

/// Hugetlb controller configuration for cgroup v2
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct HugetlbLimits {
    /// Hugetlb limits per page size
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub limits: Vec<HugetlbPageLimit>,
}

/// Hugetlb limit for a specific page size
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HugetlbPageLimit {
    /// Page size (e.g., "2MB", "1GB")
    pub page_size: String,
    /// Maximum hugetlb usage (hugetlb.<size>.max)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<HugetlbLimit>,
}

/// Hugetlb limit value
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HugetlbLimit {
    /// Specific limit
    Value(Quantity),
    /// Unlimited
    Max,
}

impl Serialize for HugetlbLimit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            HugetlbLimit::Value(q) => q.serialize(serializer),
            HugetlbLimit::Max => serializer.serialize_str("max"),
        }
    }
}

impl<'de> Deserialize<'de> for HugetlbLimit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct HugetlbLimitVisitor;

        impl<'de> serde::de::Visitor<'de> for HugetlbLimitVisitor {
            type Value = HugetlbLimit;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a quantity string or \"max\"")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value == "max" {
                    Ok(HugetlbLimit::Max)
                } else {
                    match Quantity::parse(value) {
                        Ok(q) => Ok(HugetlbLimit::Value(q)),
                        Err(e) => Err(serde::de::Error::custom(e)),
                    }
                }
            }
        }

        deserializer.deserialize_str(HugetlbLimitVisitor)
    }
}

impl From<Quantity> for HugetlbLimit {
    fn from(value: Quantity) -> Self {
        Self::Value(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Quantity;

    #[test]
    fn test_hugetlb_limit_max_serialization() {
        let limit = HugetlbLimit::Max;
        let serialized = toml::to_string(&limit).unwrap();
        assert_eq!(serialized, "\"max\"");

        let deserialized: HugetlbLimit = toml::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_empty_hugetlb_limits() {
        let limits = HugetlbLimits::default();
        let serialized = toml::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
