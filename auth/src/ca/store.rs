use std::{collections::HashMap, path::Path};

use api::Role;

use super::{IntermediateCA, Paths, RootCA, intermediates, validate_role};

pub(crate) struct Store {
    root: RootCA,
    roles: HashMap<Role, IntermediateCA>,
}

impl Store {
    /// Loads the CAs below `root_dir`, generating the root CA on first use.
    ///
    /// An existing but unreadable root CA is an error: regenerating it would
    /// silently invalidate every certificate that was ever issued.
    pub(crate) async fn new(root_dir: impl AsRef<Path>) -> crate::Result<Self> {
        let paths = Paths::new(root_dir.as_ref());

        if paths.root_key().exists() || paths.root_cert().exists() {
            let root = RootCA::load(&paths)
                .await
                .inspect_err(|err| log::error!("unable to load root CA: {err}"))?;
            let roles = intermediates(&paths)
                .await
                .inspect_err(|err| log::error!("unable to load intermediate CAs: {err}"))?
                .into_iter()
                .map(|ca| (ca.role().clone(), ca))
                .collect::<HashMap<_, _>>();
            return Ok(Self { root, roles });
        }

        log::info!("no root CA found, generating");
        let root = RootCA::generate(&paths)
            .inspect_err(|err| log::error!("unable to generate root CA: {err}"))?;
        root.save()
            .await
            .inspect_err(|err| log::error!("unable to save root CA: {err}"))?;
        Ok(Self {
            root,
            roles: Default::default(),
        })
    }

    /// Creates the intermediate CA for `role` if it does not exist yet.
    pub(crate) async fn add(&mut self, role: Role) -> crate::Result<()> {
        validate_role(&role)?;
        if self.roles.contains_key(&role) {
            return Ok(());
        }
        let ca = self.root.intermediate(&role)?;
        ca.save().await?;
        self.roles.insert(role, ca);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn root_pem(&self) -> &str {
        self.root.cert_pem()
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
