use serde::{Deserialize, Serialize};

/// CPU weight
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum CpuWeight {
    /// Idle cpu weight
    #[default]
    Idle,
    /// Nice cpu weight, range -20 to 19
    Nice(i8),
    /// Weighted cpu weight, range 1 to 10000
    Weight(u16),
}

/// CPU bandwidth limit
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum CpuMax {
    /// Maximum CPU ("max")
    #[default]
    Max,
    /// Limited bandwidth with quota and period
    Limited {
        /// CPU quota in microseconds (e.g., 100000 = 1 core with period 100000)
        quota: u64,
        /// Period in microseconds (typically 100000 = 100ms)
        period: u64,
    },
}

/// Uclamp min
#[derive(Debug, Default, Clone, PartialEq, Deserialize, Serialize)]
pub enum UclampMin {
    /// Minimum CPU utilization (%)
    Value(f32),
    /// Default of 0
    #[default]
    Default,
}

/// Uclamp max
#[derive(Debug, Default, Clone, PartialEq, Deserialize, Serialize)]
pub enum UclampMax {
    /// Maximum CPU utilization (%)
    Value(f32),
    /// Default of unlimited (max cpus)
    #[default]
    Default,
}

/// Uclamp
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct Uclamp {
    /// Minimum CPU weight
    pub min: UclampMin,
    /// Maximum CPU weight
    pub max: UclampMax,
}

/// CPU controller configuration
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CpuLimits {
    /// CPU weight
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<CpuWeight>,

    /// Maximum CPU bandwidth
    /// Format: "max period" e.g. "100000 100000" for 100% of 1 core
    /// "200000 100000" for 200% (2 cores)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<CpuMax>,

    /// CPU burst limit
    /// Range: 0-1000000000 (default 0)
    /// Higher values allow more CPU time during bursts
    #[serde(skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,

    /// CPU uclamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uclamp: Option<Uclamp>,

    /// CPU idle
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle: Option<bool>,
}
