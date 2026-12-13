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

use crate::{
    CorrelationId, Secret,
    provider::{Kind, Provider},
};

/// The tags are the wire format: do not move them.
#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    /// Send an invite to a person through one of their providers.
    #[tag(1)]
    Deliver(Deliver),
    /// Which kinds of provider are configured.
    #[tag(2)]
    Enabled { correlation_id: CorrelationId },
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub struct Deliver {
    pub correlation_id: CorrelationId,
    /// Where it goes, as `authd` has it on the account.
    pub provider: Provider,
    /// The invite, in its single-string form.
    pub invite: Secret,
    /// Unix seconds, when the token stops working. For the wording only.
    pub expires_at: u64,
    /// SHA-256 of the root CA, the message tells the person so they can compare
    /// it with what the admin read out.
    pub fingerprint: String,
}

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    #[tag(1)]
    Delivered { correlation_id: CorrelationId },
    #[tag(2)]
    Enabled {
        correlation_id: CorrelationId,
        /// At most one per kind, so at most one of each [`Kind`].
        #[bound(16)]
        kinds: Vec<Kind>,
    },
    #[tag(3)]
    Refused {
        correlation_id: CorrelationId,
        refusal: Refusal,
    },
}

/// Why `ash-notify` did not deliver.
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

impl Request {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Request::Deliver(deliver) => deliver.correlation_id,
            Request::Enabled { correlation_id } => *correlation_id,
        }
    }
}

impl Response {
    pub fn correlation_id(&self) -> CorrelationId {
        match self {
            Response::Delivered { correlation_id }
            | Response::Enabled { correlation_id, .. }
            | Response::Refused { correlation_id, .. } => *correlation_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use broto::Encode as _;
    use futures::{executor::block_on, io::Cursor};

    use super::*;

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
            correlation_id: CorrelationId::from(5),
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
                Request::Enabled {
                    correlation_id: CorrelationId::from(6),
                },
            ] {
                assert_eq!(round_trip(&request), request);
                assert_eq!(
                    round_trip(&request).correlation_id(),
                    request.correlation_id()
                );
            }
        }

        #[test]
        fn responses_round_trip() {
            for response in [
                Response::Delivered {
                    correlation_id: CorrelationId::from(5),
                },
                Response::Enabled {
                    correlation_id: CorrelationId::from(6),
                    kinds: vec![Kind::Email, Kind::Ntfy],
                },
                Response::Refused {
                    correlation_id: CorrelationId::from(7),
                    refusal: Refusal::NotEnabled,
                },
            ] {
                assert_eq!(round_trip(&response), response);
            }
        }

        #[test]
        fn the_tags_are_the_wire_format() {
            let mut bytes = Vec::new();
            block_on(Refusal::Failed.encode(&mut bytes)).unwrap();
            assert_eq!(bytes, [5]);
            let mut bytes = Vec::new();
            block_on(
                Request::Enabled {
                    correlation_id: CorrelationId::from(1),
                }
                .encode(&mut bytes),
            )
            .unwrap();
            assert_eq!(bytes[0], 2);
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
