use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Config {
    paths: Vec<Path>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Path {
    name: String,
    allow: Vec<Permission>,
    deny: Vec<Permission>,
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
            paths: vec![Path {
                name: "/etc".to_string(),
                allow: vec![Permission::User {
                    name: "root".to_string(),
                    flags: 0,
                    perms: "rwx".to_string(),
                }],
                deny: vec![Permission::Group {
                    name: "foo".to_string(),
                    flags: 0,
                    perms: "-w-".to_string(),
                }],
            }],
        };

        let serialized = serde_json::to_string(&config).unwrap();
        let deserialized: Config = serde_json::from_str(&serialized).unwrap();
        assert_eq!(config, deserialized);
    }
}
