//! The protocol between `ashd` (unprivileged) and `ash-priv` (root).
//!
//! One connection is one session lease: `ashd` connects, sends [`Request::Open`]
//! and receives [`Response::Opened`] together with the PTY master file
//! descriptor (`SCM_RIGHTS`). The session lives as long as the connection:
//! if `ashd` closes it, or dies, `ash-priv` kills and removes the session.
//! When the shell exits, `ash-priv` sends [`Response::Exited`].
//!
//! The frames and the descriptor passing are the [`ipc`] crate's; this crate
//! is the messages and the caller's side of them. Only identifiers cross this
//! boundary, never paths, commands, or environment: `ash-priv` decides all of
//! those itself.

mod client;
mod error;
mod message;

pub use client::{Client, Lease, PrivChannel};
pub use error::{Error, Result};
pub use message::{Open, Request, Response};
