//! Writes the Rust for the protocols in `spec/` into `OUT_DIR`, as one file
//! that `src/lib.rs` includes.

use std::{env, path::PathBuf};

struct Parser;

impl broto_buff::Parse for Parser {
    type Error = yaml_serde::Error;

    fn parse(&self, content: &impl AsRef<str>) -> Result<broto_buff::Specification, Self::Error> {
        yaml_serde::from_str(content.as_ref())
    }
}

fn main() -> std::io::Result<()> {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    // The protocols are not versions of one another, so there is no `Version`.
    let options = broto_buff::Options::new()
        .version(false)
        .inline(out.join("generated.rs"));
    broto_buff::generate_with(Parser, "spec", out.join("generated"), "yaml", &options)
}
