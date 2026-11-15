//! What goes over the wire between the CLI, `authd` and `ashd`: a request or a
//! response, tagged with the version of the protocol it speaks.

#[derive(Clone, Debug, Eq, PartialEq, derive_more::From, broto::Encode, broto::Decode)]
pub enum Request {
    V1(crate::Request),
}

impl From<Request> for crate::Request {
    fn from(request: Request) -> Self {
        match request {
            Request::V1(request) => request,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, derive_more::From, broto::Encode, broto::Decode)]
pub enum Response {
    V1(crate::Response),
}

impl From<Response> for crate::Response {
    fn from(response: Response) -> Self {
        match response {
            Response::V1(response) => response,
        }
    }
}
