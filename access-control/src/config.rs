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
        /// Deny instead of allow. POSIX ACLs have no deny entries, so this
        /// grants the user an empty set, see `set_perms`.
        #[serde(default)]
        deny: bool,
    },
    Group {
        name: String,
        flags: u32,
        perms: String,
        #[serde(default)]
        deny: bool,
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
                        deny: false,
                    },
                    Permission::Group {
                        name: "foo".to_string(),
                        flags: 0,
                        perms: "-w-".to_string(),
                        deny: true,
                    },
                ],
            }],
        };

        let serialized = serde_json::to_string(&config).unwrap();
        let deserialized: Config = serde_json::from_str(&serialized).unwrap();
        assert_eq!(config, deserialized);
    }
}
