use std::fmt::{Display, Formatter, Result as FmtResult};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

// Ports
const ALL: &str = "*";
const SEPERATOR: &str = "-";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortRange {
    One(u16),
    Range(u16, u16),
    All,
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
            Self::One(port) => serializer.serialize_u16(*port),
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

pub struct Address {
    pub ip: String,
    pub port: PortRange,
}

pub struct NetworkConfig {
    pub allowed_addresses: AllowList<Address>,
}

pub struct Config {
    network: NetworkConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowList<T>(pub Vec<T>);
