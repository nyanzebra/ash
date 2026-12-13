use std::collections::{BTreeMap, HashMap};

use api::{session::Entry, session::Session};
use ash_types::{AccountId, Role, SessionId};

/// What a listing is narrowed to.
#[derive(Default)]
pub(crate) struct Filter {
    pub(crate) account_id: Option<AccountId>,
    pub(crate) role: Option<Role>,
}

#[derive(Default)]
pub(crate) struct Sessions {
    sessions: HashMap<AccountId, HashMap<SessionId, Session>>,
    inverse: HashMap<SessionId, AccountId>,
    /// Absolute expiry (unix seconds) of every live session.
    expiry: HashMap<SessionId, u64>,
    /// Sessions grouped by absolute expiry (unix seconds).
    session_cleanup: BTreeMap<u64, Vec<SessionId>>,
}

impl Sessions {
    /// Adds a session for the given account. If a session for the same `Role`
    /// already exists it is replaced, unless `keep_existing` is set (an
    /// additional device).
    ///
    /// `now` is the issue time (unix seconds), the session expires at
    /// `now + session.ttl`.
    ///
    /// Returns the ids of the sessions that were replaced.
    pub(crate) fn add(
        &mut self,
        account_id: AccountId,
        session: Session,
        now: u64,
        keep_existing: bool,
    ) -> Vec<SessionId> {
        let replaced = self
            .sessions
            .get(&account_id)
            .into_iter()
            .flat_map(|s| s.values())
            .filter(|s| !keep_existing && s.role == session.role)
            .map(|s| s.id)
            .collect::<Vec<_>>();
        for id in &replaced {
            self.unlink(*id);
        }

        let session_id = session.id;
        let expires_at = now.saturating_add(u64::from(session.ttl));
        self.expiry.insert(session_id, expires_at);
        self.session_cleanup
            .entry(expires_at)
            .or_default()
            .push(session_id);
        self.sessions
            .entry(account_id)
            .or_default()
            .insert(session_id, session);
        self.inverse.insert(session_id, account_id);
        replaced
    }

    /// Removes a session from every index, returning `true` if it existed.
    fn unlink(&mut self, session_id: SessionId) -> bool {
        let Some(account_id) = self.inverse.remove(&session_id) else {
            return false;
        };

        if let Some(expires_at) = self.expiry.remove(&session_id)
            && let Some(ids) = self.session_cleanup.get_mut(&expires_at)
        {
            ids.retain(|id| *id != session_id);
            if ids.is_empty() {
                self.session_cleanup.remove(&expires_at);
            }
        }

        if let Some(sessions) = self.sessions.get_mut(&account_id) {
            sessions.remove(&session_id);
            if sessions.is_empty() {
                self.sessions.remove(&account_id);
            }
        }
        true
    }

    /// Removes all sessions for the given account ID, cleaning up the session
    /// cleanup map as well.
    pub(crate) fn remove_all(&mut self, account_id: AccountId) -> Vec<SessionId> {
        let ids = self
            .sessions
            .get(&account_id)
            .into_iter()
            .flat_map(|s| s.keys().copied())
            .collect::<Vec<_>>();
        for id in &ids {
            self.unlink(*id);
        }
        ids
    }

    pub(crate) fn remove_role(&mut self, account_id: AccountId, role: &Role) -> Vec<SessionId> {
        let ids = self
            .sessions
            .get(&account_id)
            .into_iter()
            .flat_map(|s| s.values())
            .filter(|s| s.role == *role)
            .map(|s| s.id)
            .collect::<Vec<_>>();
        for id in &ids {
            self.unlink(*id);
        }
        ids
    }

    pub(crate) fn remove_roles(&mut self, account_id: AccountId, roles: &[Role]) -> Vec<SessionId> {
        roles
            .iter()
            .flat_map(|role| self.remove_role(account_id, role))
            .collect()
    }

    /// Removes a session by its ID, returning `true` if the session was found
    /// and removed.
    pub(crate) fn remove(&mut self, session_id: SessionId) -> bool {
        self.unlink(session_id)
    }

    pub(crate) fn get_sessions(&self, account_id: AccountId) -> Option<Vec<Session>> {
        self.sessions
            .get(&account_id)
            .map(|sessions| sessions.values().cloned().collect::<Vec<_>>())
    }

    /// Up to `limit` sessions that match `filter`, in the order of their ids,
    /// starting after `after`. The second value is where the next
    /// page starts, `None` on the last one.
    pub(crate) fn list(
        &self,
        filter: &Filter,
        after: Option<SessionId>,
        limit: usize,
    ) -> (Vec<Entry>, Option<SessionId>) {
        let mut ids: Vec<_> = self
            .inverse
            .keys()
            .copied()
            .filter(|id| after.is_none_or(|after| *id > after))
            .collect();
        ids.sort_unstable();

        let mut entries: Vec<Entry> = vec![];
        for id in ids {
            let Some(account_id) = self.inverse.get(&id).copied() else {
                continue;
            };
            let Some(session) = self.sessions.get(&account_id).and_then(|s| s.get(&id)) else {
                continue;
            };
            if filter.account_id.is_some_and(|a| a != account_id)
                || filter.role.as_ref().is_some_and(|r| *r != session.role)
            {
                continue;
            }
            if entries.len() == limit {
                return (entries.clone(), entries.last().map(|e| e.id));
            }
            entries.push(Entry {
                id,
                account_id,
                role: session.role.clone(),
                expires_at: self.expiry.get(&id).copied().unwrap_or_default(),
            });
        }
        (entries, None)
    }

    /// Removes all expired sessions from the store. Returns a list of session
    /// IDs that were removed.
    pub(crate) fn cleanup(&mut self, now: u64) -> Vec<SessionId> {
        let expired = self
            .session_cleanup
            .range(..=now)
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect::<Vec<_>>();
        for id in &expired {
            self.unlink(*id);
        }
        expired
    }
}

#[cfg(test)]
mod tests {
    use ash_types::{Cert, Ttl};

    use super::*;

    fn session(id: u128, role: &str, ttl: u64) -> Session {
        Session {
            id: SessionId::from(ash_types::Id::from(id)),
            role: Role::from(role),
            cert: Cert::from(String::new()),
            ttl: Ttl::from(ttl),
        }
    }

    fn account(id: u128) -> AccountId {
        AccountId::from(ash_types::Id::from(id))
    }

    #[test]
    fn test_cleanup_empty() {
        let mut sessions = Sessions::default();
        assert!(sessions.cleanup(100).is_empty());
        assert!(sessions.sessions.is_empty());
        assert!(sessions.session_cleanup.is_empty());
    }

    #[test]
    fn cleanup_only_removes_expired() {
        let mut sessions = Sessions::default();
        sessions.add(account(1), session(1, "a", 10), 100, false); // expires 110
        sessions.add(account(1), session(2, "b", 1000), 100, false); // expires 1100

        assert!(sessions.cleanup(109).is_empty());
        assert_eq!(sessions.get_sessions(account(1)).unwrap().len(), 2);

        assert_eq!(sessions.cleanup(110), vec![session(1, "a", 10).id]);
        let left = sessions.get_sessions(account(1)).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].role, Role::from("b"));
        assert_eq!(sessions.session_cleanup.len(), 1);
    }

    #[test]
    fn add_replaces_same_role_session() {
        let mut sessions = Sessions::default();
        sessions.add(account(1), session(1, "a", 10), 100, false);
        let replaced = sessions.add(account(1), session(2, "a", 10), 100, false);
        assert_eq!(replaced, vec![session(1, "a", 10).id]);

        let live = sessions.get_sessions(account(1)).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].id, session(2, "a", 10).id);
        assert!(!sessions.inverse.contains_key(&session(1, "a", 10).id));
        assert!(!sessions.expiry.contains_key(&session(1, "a", 10).id));
        assert_eq!(sessions.session_cleanup[&110], vec![session(2, "a", 10).id]);
    }

    #[test]
    fn additional_device_keeps_the_existing_session() {
        let mut sessions = Sessions::default();
        sessions.add(account(1), session(1, "a", 10), 100, false);
        let replaced = sessions.add(account(1), session(2, "a", 10), 100, true);
        assert!(replaced.is_empty());
        assert_eq!(sessions.get_sessions(account(1)).unwrap().len(), 2);
    }

    #[test]
    fn add_keeps_other_roles_and_accounts() {
        let mut sessions = Sessions::default();
        sessions.add(account(1), session(1, "a", 10), 100, false);
        sessions.add(account(1), session(2, "b", 10), 100, false);
        sessions.add(account(2), session(3, "a", 10), 100, false);

        assert_eq!(sessions.get_sessions(account(1)).unwrap().len(), 2);
        assert_eq!(sessions.get_sessions(account(2)).unwrap().len(), 1);
    }

    #[test]
    fn remove_role_and_all_clean_every_index() {
        let mut sessions = Sessions::default();
        sessions.add(account(1), session(1, "a", 10), 100, false);
        sessions.add(account(1), session(2, "b", 10), 100, false);

        assert_eq!(
            sessions.remove_role(account(1), &Role::from("a")),
            vec![session(1, "a", 10).id]
        );
        assert_eq!(sessions.inverse.len(), 1);
        assert_eq!(sessions.expiry.len(), 1);

        assert_eq!(
            sessions.remove_all(account(1)),
            vec![session(2, "b", 10).id]
        );
        assert!(sessions.sessions.is_empty());
        assert!(sessions.inverse.is_empty());
        assert!(sessions.expiry.is_empty());
        assert!(sessions.session_cleanup.is_empty());
    }

    #[test]
    fn remove_by_id() {
        let mut sessions = Sessions::default();
        sessions.add(account(1), session(1, "a", 10), 100, false);
        assert!(sessions.remove(session(1, "a", 10).id));
        assert!(!sessions.remove(session(1, "a", 10).id));
        assert!(sessions.session_cleanup.is_empty());
    }

    mod listing {
        use super::*;

        /// Sessions 1..=n: account 1 holds the odd ones, account 2 the even
        /// ones, role "a" the first half and "b" the rest.
        fn filled(n: u128) -> Sessions {
            let mut sessions = Sessions::default();
            for id in 1..=n {
                let role = if id <= n / 2 { "a" } else { "b" };
                sessions.add(
                    account(1 + (id + 1) % 2),
                    session(id, role, 100),
                    1000,
                    true,
                );
            }
            sessions
        }

        fn ids(entries: &[Entry]) -> Vec<u128> {
            entries
                .iter()
                .map(|e| u128::from_be_bytes(<[u8; 16]>::from(e.id)))
                .collect()
        }

        #[test]
        fn everything_in_the_order_of_the_ids() {
            let (entries, next) = filled(5).list(&Filter::default(), None, 10);
            assert_eq!(ids(&entries), [1, 2, 3, 4, 5]);
            assert_eq!(next, None);
            assert_eq!(entries[0].expires_at, 1100);
        }

        #[test]
        fn pages_follow_each_other_without_gaps_or_repeats() {
            let sessions = filled(7);
            let mut seen = vec![];
            let mut after = None;
            let mut pages = 0;
            loop {
                let (entries, next) = sessions.list(&Filter::default(), after, 3);
                assert!(entries.len() <= 3);
                seen.extend(ids(&entries));
                pages += 1;
                match next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            assert_eq!(seen, [1, 2, 3, 4, 5, 6, 7]);
            assert_eq!(pages, 3);
        }

        #[test]
        fn a_last_page_that_is_exactly_full_has_no_next() {
            let (entries, next) = filled(6).list(&Filter::default(), None, 6);
            assert_eq!(entries.len(), 6);
            assert_eq!(next, None);
        }

        #[test]
        fn filters_narrow_by_role_and_by_account() {
            let sessions = filled(6);
            let by_role = Filter {
                role: Some(Role::from("a")),
                ..Filter::default()
            };
            assert_eq!(ids(&sessions.list(&by_role, None, 10).0), [1, 2, 3]);

            let by_account = Filter {
                account_id: Some(account(1)),
                ..Filter::default()
            };
            let (entries, _) = sessions.list(&by_account, None, 10);
            assert!(entries.iter().all(|e| e.account_id == account(1)));
            assert_eq!(entries.len(), 3);

            let both = Filter {
                account_id: Some(account(1)),
                role: Some(Role::from("b")),
            };
            let (entries, _) = sessions.list(&both, None, 10);
            assert_eq!(ids(&entries), [5]);
        }

        #[test]
        fn paging_through_a_filter_skips_what_does_not_match() {
            let sessions = filled(8);
            let by_role = Filter {
                role: Some(Role::from("b")),
                ..Filter::default()
            };
            let (first, next) = sessions.list(&by_role, None, 2);
            assert_eq!(ids(&first), [5, 6]);
            let (second, next) = sessions.list(&by_role, next, 2);
            assert_eq!(ids(&second), [7, 8]);
            assert_eq!(next, None);
        }

        #[test]
        fn removed_sessions_are_not_listed() {
            let mut sessions = filled(3);
            sessions.remove(session(2, "a", 100).id);
            assert_eq!(ids(&sessions.list(&Filter::default(), None, 10).0), [1, 3]);
        }
    }
}
