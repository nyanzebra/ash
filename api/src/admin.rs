use crate::{AdminId, Reason, Token, provider::Provider, rpc::calls};

/// What a listing shows of an administrator.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AdminInfo {
    pub id: AdminId,
    pub handle: String,
    /// When the administrator certificate expires (unix seconds).
    pub not_after: u64,
    pub revoked: bool,
}

#[calls(Admin, error = Reason)]
pub enum Request {
    /// A token that enrols a new administrator.
    #[call(reply = Token, audit = Admin, who = Admin)]
    Invite { handle: String },

    /// The same, sent by the server to where `provider` leads: the
    /// administrator who asks never sees the token.
    #[call(reply = (), audit = Admin, who = Admin)]
    Deliver { handle: String, provider: Provider },

    #[call(reply = Vec<AdminInfo>, audit = Read, who = Admin)]
    List {},

    #[call(reply = (), audit = Admin, who = Admin)]
    Revoke { id: AdminId },
}
