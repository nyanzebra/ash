/// This an auto-generated file. Do not edit directly.
/// Sends an invite to the person a provider reaches. The invite and the
/// address are secrets: neither is ever part of an error.
#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode, Eq)]
pub struct Deliver {
    pub request_id: crate::RequestId,
    pub provider: crate::provider::Provider,
    pub invite: crate::Secret,
    pub expires_at: u64,
    pub fingerprint: String,
}

/// Which kinds of provider are set up.
#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode, Eq)]
pub struct Enabled {
    pub request_id: crate::RequestId,
}

#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Deliver(Deliver),
    Enabled(Enabled),
}

#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    Deliver(Result<(), crate::notify::Refusal>),
    Enabled(Result<::broto::Bounded<Vec<crate::provider::Kind>, 16>, crate::notify::Refusal>),
}

impl ::broto_buff::Call for Deliver {
    const NAME: &'static str = "Notify.Deliver";
    type Request = Request;
    type Response = Response;
    type Reply = ();
    type Error = crate::notify::Refusal;
    fn request(self) -> Request {
        Request::Deliver(self)
    }
    #[allow(unreachable_patterns)]
    fn reply(response: Response) -> Option<Result<(), crate::notify::Refusal>> {
        match response {
            Response::Deliver(r) => Some(r),
            _ => None,
        }
    }
    fn respond(result: Result<(), crate::notify::Refusal>) -> Response {
        Response::Deliver(result)
    }
}

impl ::broto_buff::Call for Enabled {
    const NAME: &'static str = "Notify.Enabled";
    type Request = Request;
    type Response = Response;
    type Reply = ::broto::Bounded<Vec<crate::provider::Kind>, 16>;
    type Error = crate::notify::Refusal;
    fn request(self) -> Request {
        Request::Enabled(self)
    }
    #[allow(unreachable_patterns)]
    fn reply(
        response: Response,
    ) -> Option<Result<::broto::Bounded<Vec<crate::provider::Kind>, 16>, crate::notify::Refusal>>
    {
        match response {
            Response::Enabled(r) => Some(r),
            _ => None,
        }
    }
    fn respond(
        result: Result<::broto::Bounded<Vec<crate::provider::Kind>, 16>, crate::notify::Refusal>,
    ) -> Response {
        Response::Enabled(result)
    }
}

impl Request {
    /// Answers the call with the matching handler.
    pub async fn dispatch<H: Handlers + Sync>(self, handler: &H) -> Response {
        match self {
            Request::Deliver(c) => {
                Response::Deliver(<H as ::broto_buff::Handler<Deliver>>::call(handler, c).await)
            }
            Request::Enabled(c) => {
                Response::Enabled(<H as ::broto_buff::Handler<Enabled>>::call(handler, c).await)
            }
        }
    }
}

/// Something that can answer every call of the group.
pub trait Handlers: ::broto_buff::Handler<Deliver> + ::broto_buff::Handler<Enabled> {}
impl<H: ::broto_buff::Handler<Deliver> + ::broto_buff::Handler<Enabled>> Handlers for H {}
