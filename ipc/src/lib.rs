//! Messages and file descriptors over a Unix socket.
//!
//! A [`Channel`] sends and receives `broto` messages, each as one frame: a
//! `u16` length, then the encoded message. A frame can carry one file
//! descriptor (`SCM_RIGHTS`), which travels with the first byte of the frame.
//! Received descriptors are close-on-exec.

#[cfg(not(target_os = "linux"))]
compile_error!("this crate only supports Linux");

mod channel;
mod error;

pub use channel::{Channel, MAX_FRAME};
pub use error::{Error, Result};
