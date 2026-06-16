use std::collections::HashMap;

use api::Role;

use super::{IntermediateCA, RootCA, intermediates};

pub(crate) struct Store {
    root: RootCA,
    roles: HashMap<Role, IntermediateCA>,
}

impl Store {
    pub(crate) fn new() -> crate::Result<Self> {
        match RootCA::load() {
            Ok(root) => {
                let roles = intermediates()
                    .inspect_err(|err| {
                        log::debug!("unable to load intermediate CAs due to '{err}'")
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(|ca| (ca.role().into(), ca))
                    .collect::<HashMap<_, _>>();
                Ok(Self { root, roles })
            }
            Err(err) => {
                log::debug!("unable to load root CA due to '{err}', generating");
                let root = RootCA::generate()?;
                root.save()?;
                Ok(Self {
                    root,
                    roles: Default::default(),
                })
            }
        }
    }

    pub(crate) fn add(&mut self, role: Role) -> crate::Result<()> {
        let ca = self.root.intermediate(role.as_ref())?;
        ca.save()?;
        self.roles.insert(role, ca);
        Ok(())
    }

    pub(crate) fn get(&self, role: &Role) -> Option<&IntermediateCA> {
        self.roles.get(role)
    }

    pub(crate) fn remove(&mut self, role: &Role) {
        if let Some(ca) = self.roles.remove(role)
            && let Err(err) = ca.delete()
        {
            log::error!("unable to delete CA for role '{role}': {err}");
        }
    }
}
