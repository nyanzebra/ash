use std::fmt::{Display, Formatter, Result as FmtResult};

use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeMap};

use super::AllowList;

// Ports
const ALL: &'static str = "*";
const SEPERATOR: &'static str = "-";
// Config
const ALLOW: &'static str = "allow";
const DENY: &'static str = "deny";

#[derive(Debug, PartialEq, Eq)]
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
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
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
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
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

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    host: String,
    port: PortRange,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Config {
    Allow,
    Custom {
        allow: AllowList<Address>,
        deny: AllowList<Address>,
    },
    Deny,
}

impl Serialize for Config {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Allow => serializer.serialize_str(ALLOW),
            Self::Deny => serializer.serialize_str("deny"),
            Self::Custom { allow, deny } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry(ALLOW, allow)?;
                map.serialize_entry("deny", deny)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(deserialize::ConfigVisitor)
    }
}

mod deserialize {
    use std::fmt::{self, Formatter};

    use serde::de::{self, MapAccess, Visitor};

    use super::{ALLOW, Config, DENY};

    pub(super) struct ConfigVisitor;

    impl<'de> Visitor<'de> for ConfigVisitor {
        type Value = Config;

        fn expecting(&self, formatter: &mut Formatter) -> fmt::Result {
            formatter.write_str("'allow', 'deny', or a map with 'allow' and 'deny' keys")
        }

        fn visit_str<E>(self, value: &str) -> Result<Config, E>
        where
            E: de::Error,
        {
            match value {
                ALLOW => Ok(Config::Allow),
                DENY => Ok(Config::Deny),
                _ => Err(E::custom(format!("unknown variant: {}", value))),
            }
        }

        fn visit_map<M>(self, mut map: M) -> Result<Config, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut allow = None;
            let mut deny = None;

            while let Some(key) = map.next_key::<String>()? {
                match key.as_str() {
                    ALLOW => {
                        if allow.is_some() {
                            return Err(de::Error::duplicate_field(ALLOW));
                        }
                        allow = Some(map.next_value()?);
                    }
                    DENY => {
                        if deny.is_some() {
                            return Err(de::Error::duplicate_field(DENY));
                        }
                        deny = Some(map.next_value()?);
                    }
                    _ => {
                        let _: serde::de::IgnoredAny = map.next_value()?;
                    }
                }
            }

            let allow = allow.ok_or_else(|| de::Error::missing_field(ALLOW))?;
            let deny = deny.ok_or_else(|| de::Error::missing_field(DENY))?;

            Ok(Config::Custom { allow, deny })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_allow() {
        let config = Config::Allow;
        let serialized = serde_yaml::to_string(&config).unwrap();
        println!("{serialized}");
        let deserialized: Config = serde_yaml::from_str(&serialized).unwrap();
        assert_eq!(config, deserialized);
    }

    #[test]
    fn serde_deny() {
        let config = Config::Deny;
        let serialized = serde_yaml::to_string(&config).unwrap();
        println!("{serialized}");
        let deserialized: Config = serde_yaml::from_str(&serialized).unwrap();
        assert_eq!(config, deserialized);
    }

    #[test]
    fn serde_custom() {
        let config = Config::Custom {
            allow: AllowList(vec![
                Address {
                    host: "10.0.0.0/8".to_string(),
                    port: PortRange::All,
                },
                Address {
                    host: "https://github.com".to_string(),
                    port: PortRange::One(443),
                },
            ]),
            deny: AllowList(vec![
                Address {
                    host: "0.0.0.0/0".to_string(),
                    port: PortRange::Range(0, 1024),
                },
                Address {
                    host: "https://db.prod".to_string(),
                    port: PortRange::All,
                },
            ]),
        };

        let serialized = serde_yaml::to_string(&config).unwrap();
        println!("{serialized}");

        assert_eq!(config, serde_yaml::from_str(&serialized).unwrap());
    }
}
