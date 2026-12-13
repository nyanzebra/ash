use crate::{AdminId, Reason, Token, provider::Provider, rpc::rpc};

/// What a listing shows of an administrator.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AdminInfo {
    pub id: AdminId,
    pub handle: String,
    /// When the administrator certificate expires (unix seconds).
    pub not_after: u64,
    pub revoked: bool,
}

rpc! {
    Admin, Reason {
        /// A token that enrols a new administrator.
        Invite { handle: String } -> Token, Admin, Admin;
        /// The same, sent by the server to where `provider` leads: the
        /// administrator who asks never sees the token.
        Deliver { handle: String, provider: Provider } -> (), Admin, Admin;
        List {} -> Vec<AdminInfo>, Read, Admin;
        Revoke { id: AdminId } -> (), Admin, Admin;
    }
}
