use std::ops::Range;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct CpuSet {
    /// CPU configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<Cpus>,
    /// Memory node configuration  
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mems: Option<Mems>,
    /// Partition type configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<PartitionType>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Cpus {
    /// The list of requested CPUs (cpuset.cpus)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<CpuRanges>,
    /// The list of onlined CPUs that are granted to the cgroup
    /// (cpuset.cpus.effective)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective: Option<CpuRanges>,
    /// The list of exclusive CPUs (cpuset.cpus.exclusive)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusive: Option<CpuRanges>,
    /// The list of exclusive CPUs that are granted
    /// (cpuset.cpus.exclusive.effective)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusive_effective: Option<CpuRanges>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Mems {
    /// The list of requested memory nodes (cpuset.mems)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mems: Option<MemRanges>,
    /// The list of memory nodes that are granted to the cgroup
    /// (cpuset.mems.effective)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective: Option<MemRanges>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum PartitionType {
    /// Regular member cgroup (default)
    #[serde(rename = "member")]
    Member,
    /// Root partition cgroup
    #[serde(rename = "root")]
    Root,
    /// Isolated partition cgroup
    #[serde(rename = "isolated")]
    Isolated,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuRanges(Vec<Range<u8>>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemRanges(Vec<Range<u8>>);

impl Serialize for CpuRanges {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut parts = Vec::new();
        for range in &self.0 {
            if range.start + 1 == range.end {
                parts.push(format!("{}", range.start));
            } else {
                parts.push(format!("{}-{}", range.start, range.end - 1));
            }
        }
        let s = parts.join(",");
        serializer.serialize_str(&s)
    }
}

impl<'de> Deserialize<'de> for CpuRanges {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let mut ranges = Vec::new();
        for part in s.split(',') {
            if let Some((start, end)) = part.split_once('-') {
                let start: u8 = start.parse().map_err(serde::de::Error::custom)?;
                let end: u8 = end.parse().map_err(serde::de::Error::custom)?;
                ranges.push(start..(end + 1));
            } else {
                let cpu: u8 = part.parse().map_err(serde::de::Error::custom)?;
                ranges.push(cpu..(cpu + 1));
            }
        }
        Ok(Self(ranges))
    }
}

impl Serialize for MemRanges {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut parts = Vec::new();
        for range in &self.0 {
            if range.start + 1 == range.end {
                parts.push(format!("{}", range.start));
            } else {
                parts.push(format!("{}-{}", range.start, range.end - 1));
            }
        }
        let s = parts.join(",");
        serializer.serialize_str(&s)
    }
}

impl<'de> Deserialize<'de> for MemRanges {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let mut ranges = Vec::new();
        for part in s.split(',') {
            if let Some((start, end)) = part.split_once('-') {
                let start: u8 = start.parse().map_err(serde::de::Error::custom)?;
                let end: u8 = end.parse().map_err(serde::de::Error::custom)?;
                ranges.push(start..(end + 1));
            } else {
                let mem: u8 = part.parse().map_err(serde::de::Error::custom)?;
                ranges.push(mem..(mem + 1));
            }
        }
        Ok(Self(ranges))
    }
}

impl CpuSet {
    /// Create a new CpuSet configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the CPU configuration
    pub fn with_cpus(mut self, cpus: Cpus) -> Self {
        self.cpus = Some(cpus);
        self
    }

    /// Set the memory node configuration
    pub fn with_mems(mut self, mems: Mems) -> Self {
        self.mems = Some(mems);
        self
    }

    /// Set the partition type
    pub fn with_partition(mut self, partition: PartitionType) -> Self {
        self.partition = Some(partition);
        self
    }
}

impl CpuRanges {
    /// Create CpuRanges from a comma-separated string (e.g., "0-3,6,8-10")
    pub fn from_str(s: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut ranges = Vec::new();
        for part in s.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((start, end)) = part.split_once('-') {
                let start: u8 = start.parse()?;
                let end: u8 = end.parse()?;
                ranges.push(start..(end + 1));
            } else {
                let cpu: u8 = part.parse()?;
                ranges.push(cpu..(cpu + 1));
            }
        }
        Ok(Self(ranges))
    }

    /// Create CpuRanges from individual CPU IDs
    pub fn from_cpus(cpus: &[u8]) -> Self {
        let ranges = cpus.iter().map(|&cpu| cpu..(cpu + 1)).collect();
        Self(ranges)
    }

    /// Create CpuRanges from a single range
    pub fn from_range(start: u8, end: u8) -> Self {
        Self(vec![start..(end + 1)])
    }
}

impl MemRanges {
    /// Create MemRanges from a comma-separated string (e.g., "0-1,3")
    pub fn from_str(s: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut ranges = Vec::new();
        for part in s.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((start, end)) = part.split_once('-') {
                let start: u8 = start.parse()?;
                let end: u8 = end.parse()?;
                ranges.push(start..(end + 1));
            } else {
                let mem: u8 = part.parse()?;
                ranges.push(mem..(mem + 1));
            }
        }
        Ok(Self(ranges))
    }

    /// Create MemRanges from individual memory node IDs
    pub fn from_nodes(nodes: &[u8]) -> Self {
        let ranges = nodes.iter().map(|&node| node..(node + 1)).collect();
        Self(ranges)
    }

    /// Create MemRanges from a single range
    pub fn from_range(start: u8, end: u8) -> Self {
        Self(vec![start..(end + 1)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cpuset_serialization() {
        let cpuset = CpuSet::new()
            .with_cpus(Cpus {
                cpus: Some(CpuRanges::from_str("0-3,6").unwrap()),
                effective: Some(CpuRanges::from_str("0-1").unwrap()),
                exclusive: Some(CpuRanges::from_str("2-3").unwrap()),
                exclusive_effective: Some(CpuRanges::from_str("2").unwrap()),
            })
            .with_mems(Mems {
                mems: Some(MemRanges::from_str("0").unwrap()),
                effective: Some(MemRanges::from_str("0").unwrap()),
            })
            .with_partition(PartitionType::Isolated);

        let serialized = serde_json::to_string(&cpuset).unwrap();
        let deserialized: CpuSet = serde_json::from_str(&serialized).unwrap();

        assert_eq!(cpuset, deserialized);
    }

    #[test]
    fn test_cpu_ranges_serialization() {
        let ranges = CpuRanges::from_str("0-3,6,8-10").unwrap();
        let serialized = serde_json::to_string(&ranges).unwrap();
        assert_eq!(serialized, "\"0-3,6,8-10\"");

        let deserialized: CpuRanges = serde_json::from_str(&serialized).unwrap();
        assert_eq!(ranges, deserialized);
    }

    #[test]
    fn test_mem_ranges_serialization() {
        let ranges = MemRanges::from_str("0-1,3").unwrap();
        let serialized = serde_json::to_string(&ranges).unwrap();
        assert_eq!(serialized, "\"0-1,3\"");

        let deserialized: MemRanges = serde_json::from_str(&serialized).unwrap();
        assert_eq!(ranges, deserialized);
    }

    #[test]
    fn test_partition_type_serialization() {
        let partition = PartitionType::Isolated;
        let serialized = serde_json::to_string(&partition).unwrap();
        assert_eq!(serialized, "\"isolated\"");

        let deserialized: PartitionType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(partition, deserialized);
    }

    #[test]
    fn test_single_cpu_range() {
        let ranges = CpuRanges::from_str("5").unwrap();
        let serialized = serde_json::to_string(&ranges).unwrap();
        assert_eq!(serialized, "\"5\"");
    }

    #[test]
    fn test_from_cpus() {
        let ranges = CpuRanges::from_cpus(&[0, 2, 4]);
        let serialized = serde_json::to_string(&ranges).unwrap();
        assert_eq!(serialized, "\"0,2,4\"");
    }

    #[test]
    fn test_from_range() {
        let ranges = CpuRanges::from_range(1, 4);
        let serialized = serde_json::to_string(&ranges).unwrap();
        assert_eq!(serialized, "\"1-4\"");
    }
}
