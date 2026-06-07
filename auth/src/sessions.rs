use std::collections::{BTreeMap, HashMap};

use api::{
    AccountId, Role, Ttl,
    session::{Session, SessionId},
};

#[derive(Default)]
pub(crate) struct Sessions {
    sessions: HashMap<AccountId, HashMap<SessionId, Session>>,
    inverse: HashMap<SessionId, AccountId>,
    session_cleanup: BTreeMap<Ttl, HashMap<SessionId, AccountId>>,
}

impl Sessions {
    /// Adds a session for the given account, if a session for a given `Role` already exists, it is replaced.
    pub(crate) fn add(&mut self, account_id: AccountId, session: Session) {
        let session_id = session.id.clone();

        let same_role = self
            .sessions
            .get(&account_id)
            .map_or(false, |s| s.values().any(|s| s.role == session.role));

        // Remove any existing session with the same role, if one exists.
        if same_role {
            if let Some(session) = self
                .sessions
                .get_mut(&account_id)
                .expect(format!("account_id not found: {account_id:?}").as_str())
                .remove(&session_id)
            {
                self.session_cleanup
                    .entry(session.ttl)
                    .or_insert(Default::default())
                    .remove(&session_id);
            }
        }

        self.session_cleanup
            .entry(session.ttl)
            .or_insert(Default::default())
            .insert(session_id, account_id);
        self.sessions
            .entry(account_id)
            .or_insert(Default::default())
            .insert(session_id.clone(), session);
        self.inverse.insert(session_id, account_id);
    }

    /// Removes all sessions for the given account ID, cleaning up the session cleanup map as well.
    pub(crate) fn remove_all(&mut self, account_id: AccountId) -> Vec<SessionId> {
        let mut removed = Vec::new();
        if let Some(sessions) = self.sessions.get_mut(&account_id) {
            for (session_id, session) in sessions.drain() {
                if let Some(sessions) = self.session_cleanup.get_mut(&session.ttl) {
                    sessions.remove(&session_id);
                }
                self.inverse.remove(&session_id);
                removed.push(session_id);
            }
            self.sessions.remove(&account_id);
        }
        removed
    }

    pub(crate) fn remove_role(&mut self, account_id: AccountId, role: Role) -> Vec<SessionId> {
        let mut removed = Vec::new();
        if let Some(sessions) = self.sessions.get_mut(&account_id) {
            for (session_id, session) in sessions.iter() {
                if session.role == role {
                    if let Some(sessions) = self.session_cleanup.get_mut(&session.ttl) {
                        sessions.remove(&session_id);
                    }
                    removed.push(session_id.clone());
                }
            }

            // Remove the role from the sessions
            let killed_sessions = sessions
                .iter()
                .filter(|(_, session)| session.role == role)
                .map(|(session_id, _)| session_id.clone())
                .collect::<Vec<_>>();
            for session_id in killed_sessions {
                self.inverse.remove(&session_id);
            }
            sessions.retain(|_, session| session.role != role);

            // Remove the account if there are no more sessions for it
            if sessions.is_empty() {
                self.sessions.remove(&account_id);
            }
        }
        removed
    }

    pub(crate) fn remove_roles(&mut self, account_id: AccountId, roles: &[Role]) -> Vec<SessionId> {
        let mut removed = Vec::new();
        for role in roles {
            removed.extend(self.remove_role(account_id.clone(), role.clone()));
        }
        removed
    }

    /// Removes a session by its ID, returning `true` if the session was found and removed.
    pub(crate) fn remove(&mut self, session_id: SessionId) -> bool {
        let Some(account_id) = self.inverse.remove(&session_id) else {
            return false;
        };

        if let Some(sessions) = self.sessions.get_mut(&account_id) {
            if let Some(session) = sessions.remove(&session_id) {
                if let Some(sessions) = self.session_cleanup.get_mut(&session.ttl) {
                    sessions.remove(&session_id);
                }
                // Remove the account if there are no more sessions for it
                if sessions.is_empty() {
                    self.sessions.remove(&account_id);
                }
                true
            } else {
                false
            }
        } else {
            false
        }
    }

    pub(crate) fn get_sessions(&self, account_id: AccountId) -> Option<Vec<Session>> {
        self.sessions
            .get(&account_id)
            .map(|sessions| sessions.values().cloned().collect::<Vec<_>>())
    }

    /// Removes all expired sessions from the store. Returns a list of session IDs that were removed.
    pub(crate) fn cleanup(&mut self, now: u64) -> Vec<SessionId> {
        let mut removed = Vec::new();
        for (ttl, sessions) in self.session_cleanup.iter_mut() {
            if u64::from(*ttl) <= now {
                for (session_id, account_id) in sessions.drain() {
                    self.sessions
                        .get_mut(&account_id)
                        .and_then(|sessions| sessions.remove(&session_id));
                    self.inverse.remove(&session_id);
                    removed.push(session_id.clone());
                }
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cleanup() {
        let mut sessions = Sessions::default();
        let now = 100;
        sessions.cleanup(now);
        assert!(sessions.sessions.is_empty());
        assert!(sessions.session_cleanup.is_empty());
    }
}
