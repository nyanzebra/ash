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

/// The types and calls, generated from `spec/notify.yaml` by `build.rs`.
mod generated {
    include!(concat!(env!("OUT_DIR"), "/generated.rs"));
}

pub use generated::notify::{Deliver, Enabled, Handlers, Kinds, Refusal, Request, Response};

/// The calls are written in `spec/notify.yaml`, and generated from it: what
/// one asks, what it answers with, and the [`Refusal`] it answers with when it
/// does not work.
#[cfg(test)]
mod tests {
    use broto::Encode as _;
    use futures::{executor::block_on, io::Cursor};

    use super::*;
    use ash_types::{
        RequestId, Secret,
        provider::{Kind, Provider},
    };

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
