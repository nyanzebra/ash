use serde::{Deserialize, Serialize};

use crate::Quantity;

/// Memory controller configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MemoryLimits {
    /// Hard memory limit (e.g., "8G", "512M")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<Quantity>,

    /// Memory soft limit (best-effort)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub high: Option<Quantity>,

    /// Memory + swap limit
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_max: Option<Quantity>,

    /// Disable OOM killer for this cgroup
    #[serde(default)]
    pub oom_kill_disable: bool,
}
