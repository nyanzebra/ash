use std::collections::HashMap;

use api::Role;

use super::{IntermediateCA, RootCA, intermediates};

pub(crate) struct Store {
    root: RootCA,
    roles: HashMap<Role, IntermediateCA>,
}

impl Store {
    pub(crate) async fn new() -> crate::Result<Self> {
        match RootCA::load().await {
            Ok(root) => {
                let roles = intermediates()
                    .await
                    .inspect_err(|err| {
                        log::debug!("unable to load intermediate CAs due to '{err}'")
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(|ca| (ca.role().to_string().into(), ca))
                    .collect::<HashMap<_, _>>();
                Ok(Self { root, roles })
            }
            Err(err) => {
                log::debug!("unable to load root CA due to '{err}', generating");
                let root = RootCA::generate()
                    .inspect_err(|err| log::error!("unable to generate root CA: {err}"))?;
                root.save()
                    .await
                    .inspect_err(|err| log::error!("unable to save root CA: {err}"))?;
                Ok(Self {
                    root,
                    roles: Default::default(),
                })
            }
        }
    }

    pub(crate) async fn add(&mut self, role: Role) -> crate::Result<()> {
        let ca = self.root.intermediate(role.as_ref())?;
        ca.save().await?;
        self.roles.insert(role, ca);
        Ok(())
    }

    pub(crate) fn get(&self, role: &Role) -> Option<&IntermediateCA> {
        self.roles.get(role)
    }

    pub(crate) async fn remove(&mut self, role: &Role) {
        if let Some(ca) = self.roles.remove(role)
            && let Err(err) = ca.delete().await
        {
            log::error!("unable to delete CA for role '{role}': {err}");
        }
    }
}
