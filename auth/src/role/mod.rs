use serde::{Deserialize, Serialize};

mod cgroup;
mod fs;
mod network;
mod syscalls;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    cgroup: cgroup::GlobalConfig,
    roles: Vec<Role>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    role: String,
    cgroup: Vec<cgroup::RoleCgroupConfig>,
    file_system: fs::Config,
    network: network::Config,
    syscalls: syscalls::Config,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowList<T>(pub Vec<T>);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group<T> {
    pub name: String,
    pub content: T,
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::role::cgroup::{CgroupLimits, MemoryLimits};

    use super::*;

    #[test]
    fn serde() {
        let config = Config {
            cgroup: cgroup::GlobalConfig {
                base_path: PathBuf::new(),
                session_prefix: "session".to_owned(),
                use_v2: true,
                default_limits: CgroupLimits {
                    cpu: None,
                    memory: Some(MemoryLimits {
                        max: Some("4G".to_owned()),
                        high: Some("2G".to_owned()),
                        swap_max: Some("1G".to_owned()),
                        oom_kill_disable: false,
                    }),
                    io: None,
                    pids: None,
                },
            },
            roles: vec![Role {
                role: "test".to_string(),
                cgroup: vec![cgroup::RoleCgroupConfig {
                    name: "engineer".to_owned(),
                    limits: CgroupLimits {
                        cpu: None,
                        memory: None,
                        io: None,
                        pids: None,
                    },
                    use_slice: false,
                    custom_path: None,
                }],
                file_system: fs::Config {
                    allow: AllowList(vec![]),
                    deny: AllowList(vec![]),
                },
                network: network::Config::Custom {
                    allow: AllowList(vec![]),
                    deny: AllowList(vec![]),
                },
                syscalls: syscalls::Config {
                    allow: AllowList(vec![]),
                    deny: AllowList(vec![]),
                },
            }],
        };

        let serialized = serde_yaml::to_string(&config).unwrap();
        println!("{}", serialized);
        let deserialized: Config = serde_yaml::from_str(&serialized).unwrap();

        assert_eq!(config, deserialized);
    }
}
