use std::sync::Arc;

use api::session::Session;
use ash_types::{AccountId, Cert, Id, Role, SessionId, Ttl};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::{Error, error::Stored};

/// The persisted form of an issued certificate. Ids are decimal strings so
/// the 128 bit values survive any JSON reader.
#[derive(Deserialize, Serialize)]
struct Record {
    account: String,
    session: String,
    role: String,
    ttl: u64,
    issued_at: u64,
    cert: String,
}

/// Every certificate authd issued and has not seen revoked or expire, so that
/// a restart does not lock everybody out.
pub(crate) struct SessionLog {
    db: Arc<Database>,
}

const SESSIONS: TableDefinition<u128, &[u8]> = TableDefinition::new("sessions");

fn raw(id: SessionId) -> u128 {
    Id::from(id).into()
}

fn parse(s: &str) -> Option<Id> {
    s.parse().ok()
}

impl SessionLog {
    pub(crate) fn new(db: &Arc<Database>) -> crate::Result<Self> {
        let tx = db.begin_write()?;
        tx.open_table(SESSIONS)?;
        tx.commit()?;
        Ok(Self { db: db.clone() })
    }

    pub(crate) fn put(
        &self,
        account_id: AccountId,
        session: &Session,
        issued_at: u64,
    ) -> crate::Result<()> {
        let record = Record {
            account: account_id.to_string(),
            session: session.id.to_string(),
            role: session.role.to_string(),
            ttl: u64::from(session.ttl),
            issued_at,
            cert: session.cert.as_ref().to_owned(),
        };
        let value = serde_json::to_vec(&record).expect("session record serialises");
        let tx = self.db.begin_write()?;
        tx.open_table(SESSIONS)?
            .insert(raw(session.id), value.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn remove(&self, ids: &[SessionId]) -> crate::Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(SESSIONS)?;
            for id in ids {
                table.remove(raw(*id))?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Everything stored: the account, the session and when it was issued.
    pub(crate) fn load(&self) -> crate::Result<Vec<(AccountId, Session, u64)>> {
        let tx = self.db.begin_read()?;
        let mut all = vec![];
        for entry in tx.open_table(SESSIONS)?.iter()? {
            let (_, value) = entry?;
            let r: Record = serde_json::from_slice(value.value())
                .map_err(|_| Error::Corrupt(Stored::Session))?;
            let (Some(account), Some(session)) = (parse(&r.account), parse(&r.session)) else {
                return Err(Error::Corrupt(Stored::Session));
            };
            all.push((
                AccountId::from(account),
                Session {
                    id: SessionId::from(session),
                    role: Role::from(r.role),
                    cert: Cert::from(r.cert),
                    ttl: Ttl::from(r.ttl),
                },
                r.issued_at,
            ));
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("t.redb")).unwrap());
        let log = SessionLog::new(&db).unwrap();

        let session = |n: u128| Session {
            id: SessionId::from(Id::from(n)),
            role: Role::from("ro"),
            cert: Cert::from("PEM".to_owned()),
            ttl: Ttl::from(60),
        };
        let account = AccountId::from(Id::from(u128::MAX));
        log.put(account, &session(1), 100).unwrap();
        log.put(account, &session(2), 200).unwrap();

        let mut loaded = log.load().unwrap();
        loaded.sort_by_key(|(_, s, _)| s.id);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0], (account, session(1), 100));
        assert_eq!(loaded[1].2, 200);

        log.remove(&[session(1).id]).unwrap();
        assert_eq!(log.load().unwrap().len(), 1);
        log.remove(&[]).unwrap();
    }
}
