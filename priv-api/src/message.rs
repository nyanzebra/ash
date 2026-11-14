/// The tags are the wire format: do not move them.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    /// From `ashd`, on its socket.
    #[tag(1)]
    Open(Open),
    /// From `authd`, on its own socket: the account no longer exists. Locks
    /// its users and kills their processes, homes are purged later.
    #[tag(2)]
    RemoveAccount { account_id: String },
    /// From `authd`: the role no longer exists, same for all its users.
    #[tag(3)]
    RemoveRole { role: String },
    /// From `authd`: the account lost one role.
    #[tag(4)]
    RemoveAccountRole { account_id: String, role: String },
}

/// Open a shell for (`account_id`, `role`).
///
/// `ash-priv` trusts nothing in here beyond it being what `ashd` verified from
/// the client certificate, and re-validates every field.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Open {
    pub account_id: String,
    pub role: String,
    pub session_id: String,
    pub rows: u16,
    pub cols: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    /// The shell is running, the PTY master is attached to this message.
    #[tag(1)]
    Opened { pid: i32 },
    /// The shell exited, `status` is its exit code or `128 + signal`.
    #[tag(2)]
    Exited { status: i32 },
    /// Answer to a removal: the Unix users that were locked.
    #[tag(3)]
    Removed { users: Vec<String> },
    #[tag(4)]
    Error { reason: String },
}
