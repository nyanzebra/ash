use crate::{Cert, CorrelationId, PublicKey, Response, Token};

#[derive(Debug)]
pub struct Handshake {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Debug)]
pub struct HandshakeAck {
    pub correlation_id: CorrelationId,
    pub issued_cert: Response<Cert>,
}

mod v1 {
    use proto::v1::client::handshake;

    use super::*;

    impl From<handshake::Handshake> for Handshake {
        fn from(value: handshake::Handshake) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                token: value.token.into(),
                public_key: value.public_key.into(),
            }
        }
    }

    impl From<Handshake> for handshake::Handshake {
        fn from(value: Handshake) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                token: value.token.into(),
                public_key: value.public_key.into(),
            }
        }
    }

    impl From<handshake::HandshakeAck> for HandshakeAck {
        fn from(value: handshake::HandshakeAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                issued_cert: value
                    .issued_cert
                    .map(|cert| cert.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }

    impl From<HandshakeAck> for handshake::HandshakeAck {
        fn from(value: HandshakeAck) -> Self {
            Self {
                correlation_id: value.correlation_id.into(),
                issued_cert: value
                    .issued_cert
                    .map(|cert| cert.into())
                    .map_err(|reason| reason.into()),
            }
        }
    }
}
