use crate::{AdminId, CorrelationId, Token};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminInfo {
    pub id: AdminId,
    pub handle: String,
    pub not_after: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Invite {
    pub correlation_id: CorrelationId,
    pub handle: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<Token>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct List {
    pub correlation_id: CorrelationId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<Vec<AdminInfo>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Revoke {
    pub correlation_id: CorrelationId,
    pub id: AdminId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokeAck {
    pub correlation_id: CorrelationId,
    pub result: crate::Result<()>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Invite(Invite),
    List(List),
    Revoke(Revoke),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    InviteAck(InviteAck),
    ListAck(ListAck),
    RevokeAck(RevokeAck),
}

mod v1 {
    use proto::v1::admin;

    use super::*;

    impl From<AdminInfo> for admin::AdminInfo {
        fn from(value: AdminInfo) -> Self {
            Self {
                id: value.id.into(),
                handle: value.handle,
                not_after: value.not_after,
                revoked: u8::from(value.revoked),
            }
        }
    }

    impl From<admin::AdminInfo> for AdminInfo {
        fn from(value: admin::AdminInfo) -> Self {
            Self {
                id: value.id.into(),
                handle: value.handle,
                not_after: value.not_after,
                revoked: value.revoked != 0,
            }
        }
    }

    impl From<Invite> for admin::Invite {
        fn from(value: Invite) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                handle: value.handle,
            }
        }
    }

    impl From<admin::Invite> for Invite {
        fn from(value: admin::Invite) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                handle: value.handle,
            }
        }
    }

    impl From<InviteAck> for admin::InviteAck {
        fn from(value: InviteAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<admin::InviteAck> for InviteAck {
        fn from(value: admin::InviteAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map(|r| r.into()).map_err(|e| e.into()),
            }
        }
    }

    impl From<List> for admin::List {
        fn from(value: List) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
            }
        }
    }

    impl From<admin::List> for List {
        fn from(value: admin::List) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
            }
        }
    }

    impl From<ListAck> for admin::ListAck {
        fn from(value: ListAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|a| a.into()).collect::<Vec<_>>())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<admin::ListAck> for ListAck {
        fn from(value: admin::ListAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value
                    .result
                    .map(|r| r.into_iter().map(|a| a.into()).collect::<Vec<_>>())
                    .map_err(|e| e.into()),
            }
        }
    }

    impl From<Revoke> for admin::Revoke {
        fn from(value: Revoke) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                id: value.id.into(),
            }
        }
    }

    impl From<admin::Revoke> for Revoke {
        fn from(value: admin::Revoke) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                id: value.id.into(),
            }
        }
    }

    impl From<RevokeAck> for admin::RevokeAck {
        fn from(value: RevokeAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
            }
        }
    }

    impl From<admin::RevokeAck> for RevokeAck {
        fn from(value: admin::RevokeAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                result: value.result.map_err(|e| e.into()),
            }
        }
    }

    impl From<Request> for admin::Request {
        fn from(value: Request) -> Self {
            match value {
                Request::Invite(invite) => Self::Invite(invite.into()),
                Request::List(list) => Self::List(list.into()),
                Request::Revoke(revoke) => Self::Revoke(revoke.into()),
            }
        }
    }

    impl From<admin::Request> for Request {
        fn from(value: admin::Request) -> Self {
            match value {
                admin::Request::Invite(invite) => Self::Invite(invite.into()),
                admin::Request::List(list) => Self::List(list.into()),
                admin::Request::Revoke(revoke) => Self::Revoke(revoke.into()),
            }
        }
    }

    impl From<admin::Response> for Response {
        fn from(value: admin::Response) -> Self {
            match value {
                admin::Response::InviteAck(ack) => Self::InviteAck(ack.into()),
                admin::Response::ListAck(ack) => Self::ListAck(ack.into()),
                admin::Response::RevokeAck(ack) => Self::RevokeAck(ack.into()),
            }
        }
    }

    impl From<Response> for admin::Response {
        fn from(value: Response) -> Self {
            match value {
                Response::InviteAck(ack) => Self::InviteAck(ack.into()),
                Response::ListAck(ack) => Self::ListAck(ack.into()),
                Response::RevokeAck(ack) => Self::RevokeAck(ack.into()),
            }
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

    fn roundtrip_request(request: Request) {
        let top = crate::Request::Admin(request);
        let wire = proto::Request::from(top.clone());
        assert_eq!(crate::Request::from(wire), top);
    }

    fn roundtrip_response(response: Response) {
        let top = crate::Response::Admin(response);
        let wire = proto::Response::from(top.clone());
        assert_eq!(crate::Response::from(wire), top);
    }

    #[test]
    fn admin_id_conversions() {
        let id = admin_id(5);
        assert_eq!(id.to_string(), "5");
        let bytes: [u8; 16] = id.into();
        assert_eq!(AdminId::from(bytes), id);
        let wire = proto::v1::AdminId::from(id);
        assert_eq!(AdminId::from(wire), id);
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
        let wire = proto::Request::from(crate::Request::Admin(Request::Revoke(Revoke {
            correlation_id: cid(),
            id: admin_id(5),
        })));
        assert_eq!(crate::CorrelationId::from(wire.correlation_id()), cid());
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
        let wire = proto::Request::from(request.clone());
        assert_eq!(crate::Request::from(wire), request);
    }
}
