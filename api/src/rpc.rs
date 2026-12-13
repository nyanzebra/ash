//! How a call is declared, once.
//!
//! A protocol is a table: the name of a call, what it carries, what it answers
//! with, how it is audited and who may make it.
//!
//! ```ignore
//! rpc! {
//!     Account {
//!         /// Creates an account.
//!         Add { account: Account } -> AccountId, Change, Admin;
//!         List { after: Option<AccountId> } -> Page, Read, Admin;
//!     }
//! }
//! ```
//!
//! From that, each module gets the types a call needs and nothing else to
//! write: a struct per call (`Add`), the `Request` enum of the module and its
//! `Response` (`Add(Result<AccountId, Reason>)`), an [`Rpc`] impl per call, and
//! `Request::dispatch`, which hands a request to whoever [`Handler`] is for
//! each of the calls and wraps what comes back.
//!
//! The wire is positional, like every `broto` enum: a call is added at the end
//! of its table.

use std::future::Future;

/// What a call is, for the audit log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audit {
    /// Proving who one is, with a token.
    Authentication,
    /// A change to what accounts and roles exist.
    Change,
    /// An action an administrator takes (invites, revocations).
    Admin,
    /// Only looks: written after the fact, and never refused for want of an
    /// audit log.
    Read,
}

/// Who may make a call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Who {
    /// Anybody, even without credentials. Administrators too.
    Anyone,
    /// `ashd`. Administrators too.
    Server,
    /// Administrators.
    Admin,
}

/// One call of a protocol.
pub trait Rpc: Sized {
    /// `Account.Add`: what the audit log and the errors call it.
    const NAME: &'static str;
    const AUDIT: Audit;
    const WHO: Who;
    /// What the connection carries: the top-level request and response.
    type Request;
    type Response;
    /// What it answers with when it works.
    type Reply;
    /// What it answers with when it does not.
    type Error;

    /// The request that carries this call, to be sent.
    fn request(self) -> Self::Request;
    /// The answer to this call in `response`, if that is what it is.
    fn reply(response: Self::Response) -> Option<Result<Self::Reply, Self::Error>>;
    /// The response that carries `result`, to be sent back.
    fn respond(result: Result<Self::Reply, Self::Error>) -> Self::Response;
}

/// What answers one call. A server implements this once for every call it
/// takes (usually with one generic impl), and `Request::dispatch` finds the
/// right one.
pub trait Handler<T: Rpc> {
    fn call(&self, call: T) -> impl Future<Output = Result<T::Reply, T::Error>> + Send;
}

/// Declares the calls of one group, see the [module](self).
///
/// `Group, Error { .. }` is a group of the protocol of `authd`: the `Group`
/// variant of the top-level `Request` and `Response`. `only Group, Error { .. }`
/// is a protocol of its own, and `Group in module, Error { .. }` is a variant
/// of the `Request` and `Response` of that module. `Group` is also the first half of the name of
/// each call, and `Error` is what a call answers with when it does not work.
macro_rules! rpc {
    // a group of the protocol of `authd`: a variant of the top-level `Request`
    (
        $group:ident, $error:ty { $($calls:tt)+ }
    ) => {
        $crate::rpc::rpc!(@build
            $group, $error, ($crate::Request, $crate::Response),
            wrap_request: |request| $crate::Request::$group(request),
            wrap_response: |response| $crate::Response::$group(response),
            unwrap_response: |response| match response {
                $crate::Response::$group(response) => Some(response),
                _ => None,
            },
            { $($calls)+ }
        );
    };
    // a group of the protocol in module `$top`: a variant of its `Request`
    (
        $group:ident in $top:ident, $error:ty { $($calls:tt)+ }
    ) => {
        $crate::rpc::rpc!(@build
            $group, $error, ($crate::$top::Request, $crate::$top::Response),
            wrap_request: |request| $crate::$top::Request::$group(request),
            wrap_response: |response| $crate::$top::Response::$group(response),
            unwrap_response: |response| match response {
                $crate::$top::Response::$group(response) => Some(response),
                _ => None,
            },
            { $($calls)+ }
        );
    };
    // the whole protocol is this group
    (
        only $group:ident, $error:ty { $($calls:tt)+ }
    ) => {
        $crate::rpc::rpc!(@build
            $group, $error, (Request, Response),
            wrap_request: |request| request,
            wrap_response: |response| response,
            unwrap_response: |response| Some(response),
            { $($calls)+ }
        );
    };
    (@build
        $group:ident, $error:ty, ($top_request:ty, $top_response:ty),
        wrap_request: $wrap_request:expr,
        wrap_response: $wrap_response:expr,
        unwrap_response: $unwrap_response:expr,
        {
            $(
                $(#[$doc:meta])*
                $call:ident { $($field:ident : $type:ty),* $(,)? } -> $reply:ty, $audit:ident, $who:ident;
            )+
        }
    ) => {
        $(
            $(#[$doc])*
            #[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
            pub struct $call {
                $(pub $field: $type),*
            }
        )+

        /// What can be asked.
        #[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
        pub enum Request {
            $($call($call)),+
        }

        /// What is answered, in the order of [`Request`].
        #[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
        pub enum Response {
            $($call(Result<$reply, $error>)),+
        }

        $(
            impl $crate::rpc::Rpc for $call {
                const NAME: &'static str = concat!(stringify!($group), ".", stringify!($call));
                const AUDIT: $crate::rpc::Audit = $crate::rpc::Audit::$audit;
                const WHO: $crate::rpc::Who = $crate::rpc::Who::$who;
                type Request = $top_request;
                type Response = $top_response;
                type Reply = $reply;
                type Error = $error;

                fn request(self) -> $top_request {
                    let wrap: fn(Request) -> $top_request = $wrap_request;
                    wrap(Request::$call(self))
                }

                fn reply(response: $top_response) -> Option<Result<$reply, $error>> {
                    let unwrap: fn($top_response) -> Option<Response> = $unwrap_response;
                    match unwrap(response)? {
                        Response::$call(result) => Some(result),
                        _ => None,
                    }
                }

                fn respond(result: Result<$reply, $error>) -> $top_response {
                    let wrap: fn(Response) -> $top_response = $wrap_response;
                    wrap(Response::$call(result))
                }
            }
        )+

        /// Can answer every call of the group.
        pub trait Handlers: $($crate::rpc::Handler<$call> +)+ {}

        impl<H: $($crate::rpc::Handler<$call> +)+> Handlers for H {}

        impl Request {
            /// Hands the request to `handler`, and wraps its answer.
            pub async fn dispatch<H: Handlers + Sync>(self, handler: &H) -> Response {
                match self {
                    $(Request::$call(call) => Response::$call(handler.call(call).await)),+
                }
            }
        }
    };
}

pub(crate) use rpc;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::{
        AccountId, AdminId, Reason, RequestId, Role, Token, Ttl, account, admin, provider::Kind,
        role, session, session::SessionId, token, token::TokenId, wire,
    };

    /// Answers every call with an error that says which call it was.
    struct Names;

    impl<T: Rpc<Error = Reason>> Handler<T> for Names {
        // `async fn` would not say that the future is `Send`
        #[allow(clippy::manual_async_fn)]
        fn call(&self, _: T) -> impl Future<Output = Result<T::Reply, Reason>> + Send {
            async { Err(Reason::new(T::NAME.to_owned())) }
        }
    }

    /// One call of every group, to see that each is found again where it was put.
    fn samples() -> Vec<crate::Request> {
        let (account_id, role) = (AccountId::from(1u128), Role::from("ops"));
        vec![
            account::Get { id: account_id }.request(),
            account::List { after: None }.request(),
            admin::List {}.request(),
            admin::Revoke {
                id: AdminId::from(2u128),
            }
            .request(),
            role::List {}.request(),
            role::Get { role: role.clone() }.request(),
            session::Revoke {
                session_id: SessionId::from(3u128),
            }
            .request(),
            token::Revoke {
                id: TokenId::from(4u64),
            }
            .request(),
            token::Generate {
                account_id,
                role,
                ttl: Ttl::from(60),
                additional_device: true,
            }
            .request(),
            token::Deliver {
                account_id,
                role: Role::from("ops"),
                ttl: Ttl::from(60),
                additional_device: false,
                kind: Kind::Ntfy,
            }
            .request(),
        ]
    }

    #[tokio::test]
    async fn every_call_is_handed_to_its_own_handler_and_answered_in_kind() {
        for request in samples() {
            let response = request.clone().dispatch(&Names).await;
            // the answer is the error for the call that was made: what the
            // handler said is its name, and the kind of response matches
            let said = match (&request, &response) {
                (crate::Request::Account(_), crate::Response::Account(_))
                | (crate::Request::Admin(_), crate::Response::Admin(_))
                | (crate::Request::Role(_), crate::Response::Role(_))
                | (crate::Request::Session(_), crate::Response::Session(_))
                | (crate::Request::Token(_), crate::Response::Token(_)) => format!("{response:?}"),
                other => panic!("{other:?}"),
            };
            assert!(said.contains("Err("), "{said}");
        }
        let get = account::Get {
            id: AccountId::from(1u128),
        };
        let response = crate::Request::Account(account::Request::Get(get.clone()))
            .dispatch(&Names)
            .await;
        assert_eq!(
            account::Get::reply(response),
            Some(Err(Reason::new("Account.Get".to_owned())))
        );
    }

    #[test]
    fn a_call_is_found_again_in_its_answer_and_only_there() {
        let answer = account::Get::respond(Err(Reason::new("no".to_owned())));
        assert!(account::Get::reply(answer.clone()).is_some());
        assert!(account::Remove::reply(answer).is_none());
        assert!(account::Get::reply(role::List::respond(Ok(vec![].try_into().unwrap()))).is_none());
    }

    #[test]
    fn what_the_audit_log_calls_a_call_is_its_group_and_its_name() {
        let names = [
            account::Add::NAME,
            account::List::NAME,
            admin::Deliver::NAME,
            role::Validate::NAME,
            session::Auth::NAME,
            token::Revoke::NAME,
        ];
        assert_eq!(
            names,
            [
                "Account.Add",
                "Account.List",
                "Admin.Deliver",
                "Role.Validate",
                "Session.Auth",
                "Token.Revoke"
            ]
        );
        // and no two calls are called the same
        let all: BTreeSet<_> = [
            account::Add::NAME,
            account::AddRoles::NAME,
            account::Get::NAME,
            account::Remove::NAME,
            account::RemoveRoles::NAME,
            account::AddProviders::NAME,
            account::RemoveProviders::NAME,
            account::List::NAME,
        ]
        .into();
        assert_eq!(all.len(), 8);
    }

    #[test]
    fn who_may_call_and_how_it_is_audited() {
        assert_eq!(session::Auth::WHO, Who::Anyone);
        assert_eq!(session::Auth::AUDIT, Audit::Authentication);
        assert_eq!(session::Get::WHO, Who::Server);
        assert_eq!(account::Add::AUDIT, Audit::Change);
        assert_eq!(token::Generate::AUDIT, Audit::Admin);
        // what only looks is never written before it runs
        for audit in [
            account::Get::AUDIT,
            account::List::AUDIT,
            role::Get::AUDIT,
            role::Validate::AUDIT,
            admin::List::AUDIT,
            token::List::AUDIT,
            session::List::AUDIT,
        ] {
            assert_eq!(audit, Audit::Read);
        }
    }

    #[tokio::test]
    async fn the_envelope_carries_the_request_id_back() {
        let id = RequestId::from(42u128);
        let response = token::Generate::respond(Ok(Token::from("t")));
        let sent = wire::Response::new(id, response.clone());

        let mut bytes = Vec::new();
        broto::Encode::encode(&sent, &mut bytes).await.unwrap();
        let back = <wire::Response as broto::Decode>::decode(&mut bytes.as_slice())
            .await
            .unwrap();
        assert_eq!(back.into_parts(), (id, response));

        // a request carries none: the server makes it up
        let request = wire::Request::from(account::List { after: None }.request());
        let mut bytes = Vec::new();
        broto::Encode::encode(&request, &mut bytes).await.unwrap();
        assert!(!bytes.is_empty());
    }
}
