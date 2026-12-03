use crate::{AdminId, CorrelationId, Token, provider::Provider};

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct AdminInfo {
    pub id: AdminId,
    pub handle: String,
    pub not_after: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Invite {
    pub correlation_id: CorrelationId,
    pub handle: String,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct InviteAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Token, crate::Reason>,
}

/// Makes the invite of [`Invite`] and sends it through `provider`, like
/// `token::Deliver` does for an account. A new administrator has no account to
/// look a provider up in, so the inviting administrator says where it goes. The
/// ack says only whether it was delivered, never the token, and if it was not,
/// the token is revoked: nothing is left over.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Deliver {
    pub correlation_id: CorrelationId,
    pub handle: String,
    pub provider: Provider,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct DeliverAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct List {
    pub correlation_id: CorrelationId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: Result<Vec<AdminInfo>, crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub id: AdminId,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: Result<(), crate::Reason>,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Invite(Invite),
    List(List),
    Revoke(Revoke),
    Deliver(Deliver),
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    InviteAck(InviteAck),
    ListAck(ListAck),
    RevokeAck(RevokeAck),
    DeliverAck(DeliverAck),
}

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Invite(req) => req.correlation_id,
            Request::List(req) => req.correlation_id,
            Request::Revoke(req) => req.correlation_id,
            Request::Deliver(req) => req.correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::InviteAck(resp) => resp.correlation_id,
            Response::ListAck(resp) => resp.correlation_id,
            Response::RevokeAck(resp) => resp.correlation_id,
            Response::DeliverAck(resp) => resp.correlation_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Reason;

    fn cid() -> CorrelationId {
        CorrelationId::from(42u128)
    }

    fn admin_id(n: u128) -> AdminId {
        AdminId::from(n)
    }

    fn info(n: u128, revoked: bool) -> AdminInfo {
        AdminInfo {
            id: admin_id(n),
            handle: format!("admin-{n}"),
            not_after: 1_700_000_000 + n as u64,
            revoked,
        }
    }

    /// Through the real encoding, the way the daemons see it.
    fn roundtrip<T>(value: T)
    where
        T: Clone + std::fmt::Debug + PartialEq + broto::Encode + broto::Decode,
    {
        use futures::{executor::block_on, io::Cursor};

        let mut bytes = Vec::new();
        block_on(value.encode(&mut bytes)).unwrap();
        let decoded = block_on(T::decode(&mut Cursor::new(bytes))).unwrap();
        assert_eq!(decoded, value);
    }

    fn roundtrip_request(request: Request) {
        roundtrip(crate::wire::Request::from(crate::Request::Admin(request)));
    }

    fn roundtrip_response(response: Response) {
        roundtrip(crate::wire::Response::from(crate::Response::Admin(
            response,
        )));
    }

    #[test]
    fn a_bool_is_one_byte_and_nothing_but_0_or_1() {
        use broto::{Decode as _, Encode as _};
        use futures::{executor::block_on, io::Cursor};

        let mut bytes = Vec::new();
        block_on(info(1, true).encode(&mut bytes)).unwrap();
        assert_eq!(bytes.last(), Some(&1));
        *bytes.last_mut().unwrap() = 2;
        assert!(block_on(AdminInfo::decode(&mut Cursor::new(bytes))).is_err());
    }

    #[test]
    fn admin_id_conversions() {
        let id = admin_id(5);
        assert_eq!(id.to_string(), "5");
        let bytes: [u8; 16] = id.into();
        assert_eq!(AdminId::from(bytes), id);
        roundtrip(id);
    }

    #[test]
    fn request_roundtrip() {
        roundtrip_request(Request::Invite(Invite {
            correlation_id: cid(),
            handle: "alice".into(),
        }));
        roundtrip_request(Request::List(List {
            correlation_id: cid(),
        }));
        roundtrip_request(Request::Revoke(Revoke {
            correlation_id: cid(),
            id: admin_id(5),
        }));
    }

    #[test]
    fn response_roundtrip() {
        roundtrip_response(Response::InviteAck(InviteAck {
            correlation_id: cid(),
            result: Ok(Token::from("token")),
        }));
        roundtrip_response(Response::InviteAck(InviteAck {
            correlation_id: cid(),
            result: Err(Reason::from("denied")),
        }));
        roundtrip_response(Response::ListAck(ListAck {
            correlation_id: cid(),
            result: Ok(vec![info(1, false), info(2, true)]),
        }));
        roundtrip_response(Response::ListAck(ListAck {
            correlation_id: cid(),
            result: Ok(Vec::new()),
        }));
        roundtrip_response(Response::ListAck(ListAck {
            correlation_id: cid(),
            result: Err(Reason::from("denied")),
        }));
        roundtrip_response(Response::RevokeAck(RevokeAck {
            correlation_id: cid(),
            result: Ok(()),
        }));
        roundtrip_response(Response::RevokeAck(RevokeAck {
            correlation_id: cid(),
            result: Err(Reason::from("not found")),
        }));
    }

    #[test]
    fn correlation_id_is_preserved() {
        let wire = crate::wire::Request::from(crate::Request::Admin(Request::Revoke(Revoke {
            correlation_id: cid(),
            id: admin_id(5),
        })));
        assert_eq!(crate::Request::from(wire).correlation_id(), cid());
    }

    #[test]
    fn token_generate_additional_device_roundtrip() {
        let generate = crate::token::Generate {
            correlation_id: cid(),
            account_id: crate::AccountId::from(1u128),
            role: crate::Role::from("admin"),
            ttl: crate::Ttl::from(60u64),
            additional_device: true,
        };
        let request = crate::Request::Token(crate::token::Request::Generate(generate));
        roundtrip(crate::wire::Request::from(request));
    }
}
