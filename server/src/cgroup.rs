use std::{collections::BTreeMap, sync::Arc};

use api::session::SessionId;
use cgroups::{self, interface::v2::Cgroup};

use log::{info, warn};
use parking_lot::Mutex;

use crate::error::Result;

#[derive(Clone, Default)]
pub(crate) struct Cgroups<'a>(Arc<Mutex<CgroupsInner<'a>>>);

impl Cgroups<'_> {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(CgroupsInner::default())))
    }

    pub(crate) fn create(
        &self,
        session_id: SessionId,
        config: &cgroups::Config,
    ) -> Result<Cgroup<'_>> {
        self.0.lock().create(session_id, config)
    }

    pub(crate) fn remove(&self, session_id: &SessionId) {
        self.0.lock().remove(session_id);
    }

    pub(crate) fn clear(&self) {
        self.0.lock().clear();
    }
}

#[derive(Default)]
struct CgroupsInner<'a>(BTreeMap<SessionId, Cgroup<'a>>);

impl<'a> CgroupsInner<'a> {
    fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    fn create(&mut self, session_id: SessionId, config: &cgroups::Config) -> Result<Cgroup> {
        let pid = unsafe { libc::getpid() };

        let cgroup = Cgroup::build(&session_id.to_string(), config)?;

        self.0.insert(session_id, cgroup.clone());
        Ok(cgroup)
    }

    fn remove(&mut self, session_id: &SessionId) {
        if let Some(_) = self.0.remove(&session_id) {
            info!("cleaning up session {session_id} cgroup");
        } else {
            warn!("session {session_id} not found, cannot clean up cgroup if it exists");
        }
    }
}

#[cfg(test)]
mod tests {}
