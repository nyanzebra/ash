use std::{fs::read_to_string, net::IpAddr};

use access_control::{config::Rule, set_perms};
use api::session::SessionId;
use cgroups::interface::v2::Cgroup;
use ebpf::{Address, CgroupSkbEgress, CgroupSkbIngress};

use crate::config::Role;

pub(crate) struct Sandbox<'a> {
    cgroup: Cgroup<'a>,
    role: Role,
    session_id: SessionId,
}

impl<'a> Sandbox<'a> {
    pub(crate) fn new(role: api::Role, session_id: SessionId) -> crate::Result<Self> {
        let role = toml::from_str::<Role>(&read_to_string(format!("/etc/ash/roles/{}", role))?)?;

        let cgroup = {
            let Role {
                role,
                acl,
                cgroup: cgroup_config,
                ebpf: ebpf::Config { network },
            } = &role;

            let cgroup = Cgroup::build("test", &cgroup_config)?;

            let mut ingress = CgroupSkbIngress::load()?;
            let mut egress = CgroupSkbEgress::load()?;

            for Address { ip, port } in network.denied_addresses.iter() {
                let ip = ip.parse::<IpAddr>()?;
                let range = port.into();
                ingress.block_in(ip, range)?;
                egress.block_out(ip, range)?;
            }

            ingress.attach(cgroup.clone())?;
            egress.attach(cgroup.clone())?;

            for Rule { path, permissions } in &acl.rules {
                log::info!(
                    "applying permission to '{path}' for '{role}' with session_id '{session_id}'"
                );

                set_perms(
                    &path,
                    None,
                    permissions
                        .into_iter()
                        .map(|perm| perm.clone().try_into().ok())
                        .flatten(),
                )?;
            }

            cgroup
        };

        Ok(Self {
            cgroup,
            role,
            session_id,
        })
    }

    pub(crate) fn add_proc_to_sandbox(&self, pid: libc::pid_t) -> crate::Result<()> {
        self.cgroup.add(pid)?;
        Ok(())
    }
}

impl Drop for Sandbox<'_> {
    fn drop(&mut self) {
        log::info!(
            "dropping sandbox with role '{:?}' and session_id '{}'",
            self.role,
            self.session_id
        );
    }
}
