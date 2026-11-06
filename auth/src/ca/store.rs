use std::{collections::HashMap, path::Path};

use api::Role;

use super::{AdminCA, IntermediateCA, Paths, RootCA, ServerCert, intermediates, validate_role};

pub(crate) struct Store {
    paths: Paths,
    root: RootCA,
    admin: AdminCA,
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
            let admin = if paths.admin_key().exists() || paths.admin_cert().exists() {
                AdminCA::load(&paths)
                    .await
                    .inspect_err(|err| log::error!("unable to load admin CA: {err}"))?
            } else {
                let admin = root.admin()?;
                admin.save().await?;
                admin
            };
            let roles = intermediates(&paths)
                .await
                .inspect_err(|err| log::error!("unable to load intermediate CAs: {err}"))?
                .into_iter()
                .map(|ca| (ca.role().clone(), ca))
                .collect::<HashMap<_, _>>();
            return Ok(Self {
                paths,
                root,
                admin,
                roles,
            });
        }

        log::info!("no root CA found, generating");
        let root = RootCA::generate(&paths)
            .inspect_err(|err| log::error!("unable to generate root CA: {err}"))?;
        root.save()
            .await
            .inspect_err(|err| log::error!("unable to save root CA: {err}"))?;
        let admin = root.admin()?;
        admin.save().await?;
        Ok(Self {
            paths,
            root,
            admin,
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

    pub(crate) fn root_pem(&self) -> &str {
        self.root.cert_pem()
    }

    pub(crate) fn admin(&self) -> &AdminCA {
        &self.admin
    }

    pub(crate) fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Creates the TLS server certificate for `names` unless one exists.
    /// Returns whether it was created.
    pub(crate) async fn ensure_server_cert(&self, names: &[String]) -> crate::Result<bool> {
        if self.paths.server_cert().exists() || self.paths.server_key().exists() {
            return Ok(false);
        }
        let cert: ServerCert = self.root.server_cert(names)?;
        cert.save(&self.paths).await?;
        Ok(true)
    }

    /// Issues a new TLS server certificate with the names of the current
    /// one if that expires within `within`, or always with `force`. Returns
    /// the new expiry (unix time). The running daemon keeps serving the old
    /// one until it is restarted.
    pub(crate) async fn renew_server_cert(
        &self,
        within: std::time::Duration,
        force: bool,
    ) -> crate::Result<Option<i64>> {
        let current = super::ServerCertInfo::read(&self.paths.server_cert())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_default();
        if !force && current.not_after - now > within.as_secs() as i64 {
            return Ok(None);
        }
        let cert = self.root.server_cert(&current.names)?;
        cert.replace(&self.paths).await?;
        Ok(Some(
            super::ServerCertInfo::read(&self.paths.server_cert())?.not_after,
        ))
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
