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
    /// Maximum reserved hugetlb usage (hugetlb.<size>.rsvd.max)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rsvd_max: Option<HugetlbLimit>,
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
                    match Quantity::from_str(value) {
                        Ok(q) => Ok(HugetlbLimit::Value(q)),
                        Err(e) => Err(serde::de::Error::custom(e)),
                    }
                }
            }
        }

        deserializer.deserialize_str(HugetlbLimitVisitor)
    }
}

impl HugetlbLimits {
    /// Create a new hugetlb limits configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a page size limit
    pub fn with_page_size(mut self, limit: HugetlbPageLimit) -> Self {
        self.limits.push(limit);
        self
    }
}

impl HugetlbPageLimit {
    /// Create a new page size limit
    pub fn new(page_size: impl Into<String>) -> Self {
        Self {
            page_size: page_size.into(),
            max: None,
            rsvd_max: None,
        }
    }

    /// Set maximum usage limit
    pub fn with_max(mut self, limit: impl Into<HugetlbLimit>) -> Self {
        self.max = Some(limit.into());
        self
    }

    /// Set maximum reserved usage limit
    pub fn with_rsvd_max(mut self, limit: impl Into<HugetlbLimit>) -> Self {
        self.rsvd_max = Some(limit.into());
        self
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

    fn create_test_quantity() -> Quantity {
        Quantity {
            base: 2,
            magnitude: 1,
            power: 20,
        } // 2MB
    }

    #[test]
    fn test_hugetlb_limits_serialization() {
        let limits = HugetlbLimits {
            limits: vec![
                HugetlbPageLimit::new("2MB")
                    .with_max(create_test_quantity())
                    .with_rsvd_max(create_test_quantity()),
                HugetlbPageLimit::new("1GB").with_max(HugetlbLimit::Max),
            ],
        };

        let serialized = serde_json::to_string(&limits).unwrap();
        let deserialized: HugetlbLimits = serde_json::from_str(&serialized).unwrap();

        assert_eq!(limits, deserialized);
    }

    #[test]
    fn test_hugetlb_limit_max_serialization() {
        let limit = HugetlbLimit::Max;
        let serialized = serde_json::to_string(&limit).unwrap();
        assert_eq!(serialized, "\"max\"");

        let deserialized: HugetlbLimit = serde_json::from_str(&serialized).unwrap();
        assert_eq!(limit, deserialized);
    }

    #[test]
    fn test_hugetlb_page_limit_builder() {
        let page_limit = HugetlbPageLimit::new("2MB").with_max(create_test_quantity());

        assert_eq!(page_limit.page_size, "2MB");
        assert_eq!(
            page_limit.max,
            Some(HugetlbLimit::Value(create_test_quantity()))
        );
    }

    #[test]
    fn test_empty_hugetlb_limits() {
        let limits = HugetlbLimits::default();
        let serialized = serde_json::to_string(&limits).unwrap();
        assert_eq!(serialized, "{}");
    }
}
