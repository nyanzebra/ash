use crate::{
    Decode, Encode,
    v1::{Cert, CorrelationId, PublicKey, Response, Token},
};

#[derive(Debug, Encode, Decode)]
pub struct Handshake {
    pub correlation_id: CorrelationId,
    pub token: Token,
    pub public_key: PublicKey,
}

#[derive(Debug, Encode, Decode)]
pub struct HandshakeAck {
    pub correlation_id: CorrelationId,
    pub issued_cert: Response<Cert>,
}
