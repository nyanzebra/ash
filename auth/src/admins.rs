use std::sync::Arc;

use ash_types::{AdminId, Id};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::{Error, error::Stored};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Admin {
    pub(crate) handle: String,
    /// When the admin certificate expires (unix seconds).
    pub(crate) not_after: u64,
    pub(crate) revoked: bool,
}

impl Admin {
    fn active(&self, now: u64) -> bool {
        !self.revoked && self.not_after > now
    }
}

/// The administrators, keyed by their id. An admin certificate is only valid
/// while its record is here and not revoked, whatever its own validity says.
pub(crate) struct Admins {
    db: Arc<Database>,
}

/// Each record is JSON, so a field can be added without a migration.
const ADMINS: TableDefinition<u128, &[u8]> = TableDefinition::new("admins");

fn raw(id: AdminId) -> u128 {
    Id::from(id).into()
}

impl Admins {
    pub(crate) fn new(db: &Arc<Database>) -> crate::Result<Self> {
        let tx = db.begin_write()?;
        tx.open_table(ADMINS)?;
        tx.commit()?;
        Ok(Self { db: db.clone() })
    }

    fn put(&self, id: AdminId, admin: &Admin) -> crate::Result<()> {
        let value = serde_json::to_vec(admin).expect("admin record serialises");
        let tx = self.db.begin_write()?;
        tx.open_table(ADMINS)?.insert(raw(id), value.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn get(&self, id: AdminId) -> crate::Result<Option<Admin>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(ADMINS)?;
        let Some(value) = table.get(raw(id))? else {
            return Ok(None);
        };
        serde_json::from_slice(value.value())
            .map(Some)
            .map_err(|_| Error::Corrupt(Stored::Admin))
    }

    pub(crate) fn add(&self, id: AdminId, handle: String, not_after: u64) -> crate::Result<()> {
        self.put(
            id,
            &Admin {
                handle,
                not_after,
                revoked: false,
            },
        )
    }

    pub(crate) fn list(&self) -> crate::Result<Vec<(AdminId, Admin)>> {
        let tx = self.db.begin_read()?;
        let mut admins = vec![];
        for entry in tx.open_table(ADMINS)?.iter()? {
            let (id, value) = entry?;
            let admin =
                serde_json::from_slice(value.value()).map_err(|_| Error::Corrupt(Stored::Admin))?;
            admins.push((AdminId::from(id.value()), admin));
        }
        Ok(admins)
    }

    pub(crate) fn is_active(&self, id: AdminId, now: u64) -> bool {
        matches!(self.get(id), Ok(Some(admin)) if admin.active(now))
    }

    pub(crate) fn active_count(&self, now: u64) -> crate::Result<usize> {
        Ok(self
            .list()?
            .iter()
            .filter(|(_, admin)| admin.active(now))
            .count())
    }

    /// Revokes the admin. Unless `force` is set the last active admin can
    /// not be revoked, that would lock everybody out.
    pub(crate) fn revoke(&self, id: AdminId, now: u64, force: bool) -> crate::Result<()> {
        let mut admin = self.get(id)?.ok_or(Error::AdminNotFound(id))?;
        if admin.revoked {
            return Ok(());
        }
        if !force && admin.active(now) && self.active_count(now)? <= 1 {
            return Err(Error::LastAdmin);
        }
        admin.revoked = true;
        self.put(id, &admin)
    }
}

#[cfg(test)]
mod tests {
    use ash_types::Id;

    use super::*;

    fn admins() -> (tempfile::TempDir, Admins) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("t.redb")).unwrap());
        (dir, Admins::new(&db).unwrap())
    }

    fn id(n: u128) -> AdminId {
        AdminId::from(Id::from(n))
    }

    #[test]
    fn add_list_get() {
        let (_dir, admins) = admins();
        admins.add(id(1), "alice".into(), 1000).unwrap();
        admins.add(id(2), "carol".into(), 2000).unwrap();
        assert_eq!(admins.get(id(1)).unwrap().unwrap().handle, "alice");
        assert!(admins.get(id(3)).unwrap().is_none());
        assert_eq!(admins.list().unwrap().len(), 2);
    }

    #[test]
    fn activity_depends_on_revocation_and_expiry() {
        let (_dir, admins) = admins();
        admins.add(id(1), "alice".into(), 1000).unwrap();
        admins.add(id(2), "carol".into(), 2000).unwrap();
        assert!(admins.is_active(id(1), 999));
        assert!(!admins.is_active(id(1), 1000), "expired");
        assert!(!admins.is_active(id(3), 0), "unknown");
        admins.revoke(id(1), 0, false).unwrap();
        assert!(!admins.is_active(id(1), 0), "revoked");
        assert!(admins.is_active(id(2), 0));
    }

    #[test]
    fn last_admin_can_not_be_revoked() {
        let (_dir, admins) = admins();
        admins.add(id(1), "alice".into(), 1000).unwrap();
        assert!(matches!(
            admins.revoke(id(1), 0, false),
            Err(Error::LastAdmin)
        ));
        assert!(admins.is_active(id(1), 0));

        admins.add(id(2), "carol".into(), 1000).unwrap();
        admins.revoke(id(1), 0, false).unwrap();
        assert!(matches!(
            admins.revoke(id(2), 0, false),
            Err(Error::LastAdmin)
        ));

        // break glass
        admins.revoke(id(2), 0, true).unwrap();
        assert_eq!(admins.active_count(0).unwrap(), 0);
    }

    #[test]
    fn expired_admins_do_not_count_as_the_last_one() {
        let (_dir, admins) = admins();
        admins.add(id(1), "old".into(), 10).unwrap();
        admins.add(id(2), "new".into(), 1000).unwrap();
        // `old` is already expired, so `new` is the only active admin.
        assert!(matches!(
            admins.revoke(id(2), 100, false),
            Err(Error::LastAdmin)
        ));
    }

    #[test]
    fn revoke_unknown_and_twice() {
        let (_dir, admins) = admins();
        assert!(matches!(
            admins.revoke(id(9), 0, false),
            Err(Error::AdminNotFound(_))
        ));
        admins.add(id(1), "a".into(), 100).unwrap();
        admins.add(id(2), "b".into(), 100).unwrap();
        admins.revoke(id(1), 0, false).unwrap();
        admins.revoke(id(1), 0, false).unwrap();
    }
}
