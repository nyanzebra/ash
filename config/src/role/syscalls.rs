use serde::{Deserialize, Serialize};

use super::AllowList;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    pub syscalls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub allow: AllowList<Group>,
    pub deny: AllowList<Group>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde() {
        let config = Config {
            allow: AllowList(vec![
                Group {
                    name: "io".to_string(),
                    syscalls: vec![
                        "open".to_string(),
                        "write".to_string(),
                        "execve".to_string(),
                    ],
                },
                Group {
                    name: "network".to_string(),
                    syscalls: vec!["socket".to_string()],
                },
            ]),
            deny: AllowList(vec![Group {
                name: "system".to_string(),
                syscalls: vec!["reboot".to_string()],
            }]),
        };

        let serialized = serde_yaml::to_string(&config).unwrap();
        let deserialized: Config = serde_yaml::from_str(&serialized).unwrap();

        assert_eq!(config.allow, deserialized.allow);
        assert_eq!(config.deny, deserialized.deny);
    }
}
