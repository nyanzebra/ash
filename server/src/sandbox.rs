use std::path::Path;

use access_control::{AclOption, Flag, Perm, Permission};

pub(crate) struct SandboxBuilder {}

pub(crate) struct Sandbox {}

impl SandboxBuilder {
    fn set_perms<P, O, I, A, F>(
        &mut self,
        path: &P,
        options: O,
        perms: I,
    ) -> crate::Result<&mut Self>
    where
        P: AsRef<Path>,
        O: Into<Option<AclOption>> + Copy,
        I: Iterator<Item = Permission<A, F>>,
        A: Into<Perm>,
        F: Into<Flag>,
    {
    }
}
