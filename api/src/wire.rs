//! What goes over the wire between the CLI, `authd` and `ashd`: a request, or a
//! response with the id of the request it answers, tagged with the version of
//! the protocol it speaks.

use crate::RequestId;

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

#[derive(Clone, Debug, Eq, PartialEq, broto::Encode, broto::Decode)]
pub enum Response {
    V1 {
        /// Made up by the server for this request, see [`RequestId`].
        request_id: RequestId,
        response: crate::Response,
    },
}

impl Response {
    pub fn new(request_id: RequestId, response: crate::Response) -> Self {
        Response::V1 {
            request_id,
            response,
        }
    }

    pub fn into_parts(self) -> (RequestId, crate::Response) {
        match self {
            Response::V1 {
                request_id,
                response,
            } => (request_id, response),
        }
    }
}
