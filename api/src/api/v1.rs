/// This an auto-generated file. Do not edit directly.
#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode)]
pub struct Ttl(u64);

#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode)]
pub struct Id(u128);

#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode)]
pub enum Request {
    Account(Account),
    Role(Role),
    Session(Session),
    Token(Token),
}

#[derive(Clone, Debug, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    Account(Account),
    Role(Role),
    Session(Session),
    Token(Token),
}
