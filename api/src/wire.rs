//! What goes over the wire between the CLI, `authd` and `ashd`: a request, or a
//! response with the id of the request it answers, tagged with the version of
//! the protocol it speaks.

use ash_types::RequestId;

pub use crate::generated::wire::*;

impl From<Request> for crate::Request {
    fn from(request: Request) -> Self {
        match request {
            Request::V1(request) => request,
        }
    }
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
