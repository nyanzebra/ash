use std::{fs::read_to_string, net::IpAddr};

use access_control::{config::Rule, set_perms};
use api::session::SessionId;
use cgroups::interface::v2::Cgroup;
use ebpf::{Address, CgroupSkbEgress, CgroupSkbIngress};

use crate::config::Role;

pub(crate) struct Sandbox {
    cgroup: Cgroup<'static>,
    role: Role,
    session_id: SessionId,
    // The filters are detached when the loaded programs are dropped, so they
    // must live as long as the session.
    ingress: CgroupSkbIngress,
    egress: CgroupSkbEgress,
}

impl Sandbox {
    pub(crate) fn new(role: api::Role, session_id: SessionId) -> crate::Result<Self> {
        // The name is used to build a path.
        if !role.is_valid() {
            return Err(crate::Error::PermissionDenied(format!(
                "invalid role name '{role}'"
            )));
        }
        let role = toml::from_str::<Role>(&read_to_string(format!("/etc/ash/roles/{}", role))?)?;

        let (cgroup, ingress, egress) = {
            let Role {
                role,
                acl,
                cgroup: cgroup_config,
                ebpf: ebpf::Config { network },
            } = &role;

            let cgroup = Cgroup::build(&format!("ash-{session_id}"), cgroup_config)?;

            let mut ingress = CgroupSkbIngress::load()?;
            let mut egress = CgroupSkbEgress::load()?;

            // The rules are keyed by the cgroup id, which is only known once
            // the program is attached.
            let ingress_id = ingress.attach(cgroup.clone())?;
            let egress_id = egress.attach(cgroup.clone())?;

            for Address { ip, port } in network.denied_addresses.iter() {
                let ip = ip.parse::<IpAddr>()?;
                let range: [u16; 2] = port.into();
                ingress.block_in(ingress_id, ip, range)?;
                egress.block_out(egress_id, ip, range)?;
            }

            for Rule { path, permissions } in &acl.rules {
                log::info!(
                    "applying permission to '{path}' for '{role}' with session_id '{session_id}'"
                );

                // An invalid rule must fail the session, not be skipped.
                let permissions = permissions
                    .iter()
                    .map(|perm| perm.clone().try_into())
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                set_perms(path, None, permissions)?;
            }

            (cgroup, ingress, egress)
        };

        Ok(Self {
            cgroup,
            role,
            session_id,
            ingress: ingress,
            egress: egress,
        })
    }

    pub(crate) fn add_proc_to_sandbox(&self, pid: libc::pid_t) -> crate::Result<()> {
        self.cgroup.add(pid)?;
        Ok(())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let name = self.cgroup.name().to_owned();
        if let Err(err) = self.ingress.detach(&name) {
            log::error!("unable to detach ingress filter '{name}': {err}");
        }
        if let Err(err) = self.egress.detach(&name) {
            log::error!("unable to detach egress filter '{name}': {err}");
        }
        log::info!(
            "dropping sandbox with role '{:?}' and session_id '{}'",
            self.role,
            self.session_id
        );
    }
}
