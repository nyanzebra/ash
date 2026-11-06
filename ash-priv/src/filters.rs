//! The network filters, loaded once and shared by all sessions.

use std::net::IpAddr;

use cgroups::interface::v2::Cgroup;
use ebpf::{Address, AllowList, CgroupSkbEgress, CgroupSkbIngress, NetworkConfig, NetworkMode};

use crate::{Error, Result};

fn ebpf(err: ebpf::Error) -> Error {
    Error::Other(format!("ebpf: {err}"))
}

pub struct Filters {
    ingress: CgroupSkbIngress,
    egress: CgroupSkbEgress,
}

impl Filters {
    pub fn load() -> Result<Self> {
        Ok(Self {
            ingress: CgroupSkbIngress::load().map_err(ebpf)?,
            egress: CgroupSkbEgress::load().map_err(ebpf)?,
        })
    }

    /// Attaches both filters to `cgroup` and applies the role's network
    /// policy in both directions. A policy that does not parse fails the
    /// whole session, a rule that is silently skipped would be a hole.
    ///
    /// In whitelist mode the default is set first, so there is no moment in
    /// which the cgroup is open while its rules are still being added.
    pub fn attach(&mut self, cgroup: &Cgroup<'_>, network: &NetworkConfig) -> Result<()> {
        let policy = Policy::parse(network)?;

        let in_id = self.ingress.attach(cgroup).map_err(ebpf)?;
        let out_id = match self.egress.attach(cgroup) {
            Ok(id) => id,
            Err(err) => {
                let _ = self.ingress.detach(cgroup.name());
                return Err(ebpf(err));
            }
        };
        if let Err(err) = self.apply(in_id, out_id, &policy) {
            self.detach(cgroup.name());
            return Err(err);
        }
        Ok(())
    }

    fn apply(&mut self, in_id: u64, out_id: u64, policy: &Policy) -> Result<()> {
        if policy.whitelist {
            self.ingress.whitelist_in(in_id).map_err(ebpf)?;
            self.egress.whitelist_out(out_id).map_err(ebpf)?;
        }
        for (ip, range) in &policy.allowed {
            self.ingress.allow_in(in_id, *ip, *range).map_err(ebpf)?;
            self.egress.allow_out(out_id, *ip, *range).map_err(ebpf)?;
        }
        for (ip, range) in &policy.denied {
            self.ingress.block_in(in_id, *ip, *range).map_err(ebpf)?;
            self.egress.block_out(out_id, *ip, *range).map_err(ebpf)?;
        }
        Ok(())
    }

    pub fn detach(&mut self, name: &str) {
        if let Err(err) = self.ingress.detach(name) {
            log::error!("unable to detach ingress filter '{name}': {err}");
        }
        if let Err(err) = self.egress.detach(name) {
            log::error!("unable to detach egress filter '{name}': {err}");
        }
    }
}

/// A role's network policy, parsed and checked.
#[derive(Debug, Eq, PartialEq)]
pub struct Policy {
    pub whitelist: bool,
    pub allowed: Vec<(IpAddr, [u16; 2])>,
    pub denied: Vec<(IpAddr, [u16; 2])>,
}

impl Policy {
    pub fn parse(network: &NetworkConfig) -> Result<Self> {
        network
            .validate()
            .map_err(|e| Error::Refused(format!("network policy: {e}")))?;
        let rules = |list: &AllowList<Address>| {
            list.iter()
                .map(|Address { ip, port }| {
                    let ip = ip
                        .parse::<IpAddr>()
                        .map_err(|_| Error::Refused(format!("invalid address '{ip}' in role")))?;
                    Ok((ip, <[u16; 2]>::from(port)))
                })
                .collect::<Result<Vec<_>>>()
        };
        Ok(Self {
            whitelist: network.mode == NetworkMode::Whitelist,
            allowed: rules(&network.allowed_addresses)?,
            denied: rules(&network.denied_addresses)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml: &str) -> Result<Policy> {
        Policy::parse(&toml::from_str(toml).unwrap())
    }

    #[test]
    fn the_default_policy_is_an_open_blacklist() {
        assert_eq!(
            parse("").unwrap(),
            Policy {
                whitelist: false,
                allowed: vec![],
                denied: vec![]
            }
        );
    }

    #[test]
    fn a_whitelist_policy_keeps_both_lists() {
        let policy = parse(
            r#"
mode = "whitelist"
allowed_addresses = [{ ip = "10.0.0.5", port = "443" }, { ip = "::1", port = "*" }]
denied_addresses = [{ ip = "10.0.0.5", port = "22-23" }]
"#,
        )
        .unwrap();
        assert!(policy.whitelist);
        assert_eq!(
            policy.allowed,
            [
                ("10.0.0.5".parse().unwrap(), [443, 443]),
                ("::1".parse().unwrap(), [0, 65535])
            ]
        );
        assert_eq!(policy.denied, [("10.0.0.5".parse().unwrap(), [22, 23])]);
    }

    #[test]
    fn invalid_policies_fail_the_session() {
        for bad in [
            r#"allowed_addresses = [{ ip = "10.0.0.5", port = "443" }]"#,
            r#"denied_addresses = [{ ip = "nope", port = "*" }]"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
