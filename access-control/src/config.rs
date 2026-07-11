use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Config {
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Rule {
    pub path: String,
    pub permissions: Vec<Permission>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Permission {
    User {
        name: String,
        flags: u32,
        perms: String,
    },
    Group {
        name: String,
        flags: u32,
        perms: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config() {
        let config = Config {
            rules: vec![Rule {
                path: "/etc".to_string(),
                permissions: vec![
                    Permission::User {
                        name: "root".to_string(),
                        flags: 0,
                        perms: "rwx".to_string(),
                    },
                    Permission::Group {
                        name: "foo".to_string(),
                        flags: 0,
                        perms: "-w-".to_string(),
                    },
                ],
            }],
        };

        let serialized = serde_json::to_string(&config).unwrap();
        let deserialized: Config = serde_json::from_str(&serialized).unwrap();
        assert_eq!(config, deserialized);
    }
}
