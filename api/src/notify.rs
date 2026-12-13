//! The protocol between `authd` and `ash-notify`.
//!
//! `ash-notify` owns the network access and the provider secrets, `authd` owns
//! the CA keys: neither has the other's. One connection is one request. `authd`
//! sends a delivery, and `ash-notify` answers [`Response::Delivered`] or one of
//! the [`Refusal`]s, which are the only reasons that cross the socket and are
//! safe to show: anything else is [`Refusal::Failed`] and stays in
//! `ash-notify`'s log.
//!
//! The invite is a bearer secret ([`Secret`]), and so is the address it goes
//! to: neither is ever part of an error.

use crate::{RequestId, Secret, provider::Provider, rpc::calls};

/// At most one provider of each kind is enabled.
pub type Kinds = broto::Bounded<Vec<crate::provider::Kind>, 16>;

#[calls(Notify, error = Refusal, alone)]
pub enum Request {
    /// Sends an invite to the person a provider reaches. The invite and the
    /// address are secrets: neither is ever part of an error.
    #[call(reply = (), audit = Admin, who = Server)]
    Deliver {
        request_id: RequestId,
        provider: Provider,
        invite: Secret,
        expires_at: u64,
        fingerprint: String,
    },

    /// Which kinds of provider are set up.
    #[call(reply = Kinds, audit = Read, who = Server)]
    Enabled { request_id: RequestId },
}

#[derive(
    Copy, Clone, Debug, Eq, Hash, PartialEq, thiserror::Error, broto::Encode, broto::Decode,
)]
pub enum Refusal {
    #[error("not allowed on this socket")]
    #[tag(1)]
    NotAllowed,
    /// No provider of this kind is configured: the admin did not enable it.
    #[error("that kind of provider is not enabled")]
    #[tag(2)]
    NotEnabled,
    /// The provider value did not pass the shared checks.
    #[error("the provider is not valid")]
    #[tag(3)]
    InvalidProvider,
    /// The message does not fit what the provider can carry.
    #[error("the invite is too long for this provider")]
    #[tag(4)]
    TooLong,
    /// The provider's service did not take it (unreachable, refused, timed
    /// out). Nothing was retried, so it may or may not have arrived.
    #[error("the provider did not accept the message")]
    #[tag(5)]
    Failed,
}

#[cfg(test)]
mod tests {
    use broto::Encode as _;
    use futures::{executor::block_on, io::Cursor};

    use super::*;
    use crate::provider::Kind;

    fn round_trip<T>(value: &T) -> T
    where
        T: broto::Encode + broto::Decode,
    {
        let mut bytes = Vec::new();
        block_on(value.encode(&mut bytes)).unwrap();
        block_on(T::decode(&mut Cursor::new(bytes))).unwrap()
    }

    fn deliver() -> Deliver {
        Deliver {
            request_id: RequestId::from(5u128),
            provider: Provider::new(Kind::Ntfy, "bob-topic-1").unwrap(),
            invite: Secret::from("ash-invite:v1:canary"),
            expires_at: 1_700_000_600,
            fingerprint: "AB:CD".to_owned(),
        }
    }

    mod wire {
        use super::*;

        #[test]
        fn requests_round_trip() {
            for request in [
                Request::Deliver(deliver()),
                Request::Enabled(Enabled {
                    request_id: RequestId::from(6u128),
                }),
            ] {
                assert_eq!(round_trip(&request), request);
            }
        }

        #[test]
        fn responses_round_trip() {
            for response in [
                Response::Deliver(Ok(())),
                Response::Enabled(Ok(vec![Kind::Email, Kind::Ntfy].try_into().unwrap())),
                Response::Deliver(Err(Refusal::NotEnabled)),
            ] {
                assert_eq!(round_trip(&response), response);
            }
        }

        #[test]
        fn the_refusals_are_the_wire_format() {
            let mut bytes = Vec::new();
            block_on(Refusal::Failed.encode(&mut bytes)).unwrap();
            assert_eq!(bytes, [5]);
        }
    }

    mod secrets {
        use super::*;

        #[test]
        fn the_invite_and_the_address_stay_out_of_debug_output_and_errors() {
            let request = Request::Deliver(deliver());
            let shown = format!("{request:?}");
            assert!(!shown.contains("canary"), "{shown}");
            assert!(!shown.contains("bob-topic"), "{shown}");

            // the refusals never carry a value at all
            for refusal in [
                Refusal::NotAllowed,
                Refusal::NotEnabled,
                Refusal::InvalidProvider,
                Refusal::TooLong,
                Refusal::Failed,
            ] {
                assert!(!refusal.to_string().contains("bob-topic"));
            }
        }
    }
}
