//! The network filters, loaded once and shared by all sessions.

use std::net::IpAddr;

use cgroups::interface::v2::Cgroup;
use ebpf::{Address, CgroupSkbEgress, CgroupSkbIngress};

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

    /// Attaches both filters to `cgroup` and blocks `denied` in both
    /// directions. An address that does not parse fails the whole session,
    /// a rule that is silently skipped would be a hole.
    pub fn attach(&mut self, cgroup: &Cgroup<'_>, denied: &[Address]) -> Result<()> {
        let rules = denied
            .iter()
            .map(|Address { ip, port }| {
                let ip = ip
                    .parse::<IpAddr>()
                    .map_err(|_| Error::Refused(format!("invalid address '{ip}' in role")))?;
                Ok((ip, <[u16; 2]>::from(port)))
            })
            .collect::<Result<Vec<_>>>()?;

        let in_id = self.ingress.attach(cgroup).map_err(ebpf)?;
        let out_id = match self.egress.attach(cgroup) {
            Ok(id) => id,
            Err(err) => {
                let _ = self.ingress.detach(cgroup.name());
                return Err(ebpf(err));
            }
        };
        for (ip, range) in rules {
            let blocked = self
                .ingress
                .block_in(in_id, ip, range)
                .and_then(|()| self.egress.block_out(out_id, ip, range));
            if let Err(err) = blocked {
                self.detach(cgroup.name());
                return Err(ebpf(err));
            }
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
