use std::fmt::{Display, Formatter, Result as FmtResult};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

// Ports
const ALL: &str = "*";
const SEPERATOR: &str = "-";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PortRange {
    One(u16),
    Range(u16, u16),
    All,
}

impl From<PortRange> for [u16; 2] {
    fn from(port_range: PortRange) -> Self {
        match port_range {
            PortRange::One(port) => [port, port],
            PortRange::Range(start, end) => [start, end],
            PortRange::All => [0, u16::MAX],
        }
    }
}

impl From<&PortRange> for [u16; 2] {
    fn from(port_range: &PortRange) -> Self {
        match port_range {
            PortRange::One(port) => [*port, *port],
            PortRange::Range(start, end) => [*start, *end],
            PortRange::All => [0, u16::MAX],
        }
    }
}

impl Display for PortRange {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::All => write!(f, "*"),
            Self::One(p) => write!(f, "{}", p),
            Self::Range(start, end) => write!(f, "{}{}{}", start, SEPERATOR, end),
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::One(port) => serializer.serialize_str(&port.to_string()),
            Self::Range(start, end) => {
                serializer.serialize_str(&format!("{}{}{}", start, SEPERATOR, end))
            }
            Self::All => serializer.serialize_str(ALL),
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let str = String::deserialize(deserializer)?;

        let trim = str.trim();

        if trim == ALL {
            Ok(Self::All)
        } else if let Some((start, end)) = trim.split_once(SEPERATOR) {
            let start = start
                .parse::<u16>()
                .map_err(|_| serde::de::Error::custom(format!("invalid port range: {trim}")))?;
            let end = end
                .parse::<u16>()
                .map_err(|_| serde::de::Error::custom(format!("invalid port range: {trim}")))?;
            Ok(Self::Range(start, end))
        } else {
            let port = trim
                .parse::<u16>()
                .map_err(|_| serde::de::Error::custom(format!("invalid port: {trim}")))?;
            Ok(Self::One(port))
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Address {
    pub ip: String,
    pub port: PortRange,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NetworkConfig {
    pub denied_addresses: AllowList<Address>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Config {
    pub network: NetworkConfig,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AllowList<T>(pub Vec<T>);

impl<T> AllowList<T> {
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter()
    }

    pub fn into_iter(self) -> impl Iterator<Item = T> {
        self.0.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json;

    #[test]
    fn test_port_range_one() {
        let port = PortRange::One(8080);
        assert_eq!(port.to_string(), "8080");
    }

    #[test]
    fn test_port_range_range() {
        let port = PortRange::Range(8000, 9000);
        assert_eq!(port.to_string(), "8000-9000");
    }

    #[test]
    fn test_port_range_all() {
        let port = PortRange::All;
        assert_eq!(port.to_string(), "*");
    }

    #[test]
    fn test_port_range_equality() {
        assert_eq!(PortRange::One(80), PortRange::One(80));
        assert_ne!(PortRange::One(80), PortRange::One(443));
        assert_eq!(PortRange::Range(80, 443), PortRange::Range(80, 443));
        assert_ne!(PortRange::Range(80, 443), PortRange::Range(80, 444));
        assert_eq!(PortRange::All, PortRange::All);
        assert_ne!(PortRange::One(80), PortRange::All);
    }

    #[test]
    fn test_port_range_serialize_one() {
        let port = PortRange::One(8080);
        let json = serde_json::to_string(&port).unwrap();
        assert_eq!(json, "\"8080\"");
    }

    #[test]
    fn test_port_range_serialize_range() {
        let port = PortRange::Range(8000, 9000);
        let json = serde_json::to_string(&port).unwrap();
        assert_eq!(json, "\"8000-9000\"");
    }

    #[test]
    fn test_port_range_serialize_all() {
        let port = PortRange::All;
        let json = serde_json::to_string(&port).unwrap();
        assert_eq!(json, "\"*\"");
    }

    #[test]
    fn test_port_range_deserialize_one() {
        let json = "\"8080\"";
        let port: PortRange = serde_json::from_str(json).unwrap();
        assert_eq!(port, PortRange::One(8080));
    }

    #[test]
    fn test_port_range_deserialize_range() {
        let json = "\"8000-9000\"";
        let port: PortRange = serde_json::from_str(json).unwrap();
        assert_eq!(port, PortRange::Range(8000, 9000));
    }

    #[test]
    fn test_port_range_deserialize_all() {
        let json = "\"*\"";
        let port: PortRange = serde_json::from_str(json).unwrap();
        assert_eq!(port, PortRange::All);
    }

    #[test]
    fn test_port_range_deserialize_with_whitespace() {
        let json = "\" 8080 \"";
        let port: PortRange = serde_json::from_str(json).unwrap();
        assert_eq!(port, PortRange::One(8080));

        let json = "\" 8000-9000 \"";
        let port: PortRange = serde_json::from_str(json).unwrap();
        assert_eq!(port, PortRange::Range(8000, 9000));

        let json = "\" * \"";
        let port: PortRange = serde_json::from_str(json).unwrap();
        assert_eq!(port, PortRange::All);
    }

    #[test]
    fn test_port_range_deserialize_invalid() {
        let json = "\"invalid\"";
        let result: Result<PortRange, _> = serde_json::from_str(json);
        assert!(result.is_err());

        let json = "\"80-\"";
        let result: Result<PortRange, _> = serde_json::from_str(json);
        assert!(result.is_err());

        let json = "\"-80\"";
        let result: Result<PortRange, _> = serde_json::from_str(json);
        assert!(result.is_err());

        let json = "\"70000\""; // Port out of range
        let result: Result<PortRange, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_port_range_roundtrip() {
        let ports = vec![
            PortRange::One(80),
            PortRange::One(443),
            PortRange::Range(8000, 9000),
            PortRange::Range(1024, 65535),
            PortRange::All,
        ];

        for port in ports {
            let json = serde_json::to_string(&port).unwrap();
            let deserialized: PortRange = serde_json::from_str(&json).unwrap();
            assert_eq!(port, deserialized);
        }
    }

    #[test]
    fn test_port_range_edge_cases() {
        // Minimum port
        let port = PortRange::One(0);
        assert_eq!(port.to_string(), "0");

        // Maximum port
        let port = PortRange::One(65535);
        assert_eq!(port.to_string(), "65535");

        // Full range
        let port = PortRange::Range(0, 65535);
        assert_eq!(port.to_string(), "0-65535");

        // Same start and end (technically valid)
        let port = PortRange::Range(80, 80);
        assert_eq!(port.to_string(), "80-80");
    }

    #[test]
    fn test_allow_list_empty() {
        let allow_list: AllowList<String> = AllowList(vec![]);
        assert_eq!(allow_list.0.len(), 0);
    }

    #[test]
    fn test_allow_list_with_items() {
        let items = vec!["item1".to_string(), "item2".to_string()];
        let allow_list: AllowList<String> = AllowList(items.clone());
        assert_eq!(allow_list.0, items);
    }

    #[test]
    fn test_allow_list_serialize() {
        let allow_list: AllowList<String> = AllowList(vec!["a".to_string(), "b".to_string()]);
        let json = serde_json::to_string(&allow_list).unwrap();
        assert_eq!(json, "[\"a\",\"b\"]");
    }

    #[test]
    fn test_allow_list_deserialize() {
        let json = "[\"a\",\"b\"]";
        let allow_list: AllowList<String> = serde_json::from_str(json).unwrap();
        assert_eq!(allow_list.0, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn test_allow_list_clone() {
        let original: AllowList<i32> = AllowList(vec![1, 2, 3]);
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn test_allow_list_equality() {
        let list1: AllowList<i32> = AllowList(vec![1, 2, 3]);
        let list2: AllowList<i32> = AllowList(vec![1, 2, 3]);
        let list3: AllowList<i32> = AllowList(vec![1, 2, 4]);

        assert_eq!(list1, list2);
        assert_ne!(list1, list3);
    }
}
