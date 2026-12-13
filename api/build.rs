//! Writes the Rust for the protocols in `spec/` into `src/generated`.

struct Parser;

impl broto_buff::Parse for Parser {
    type Error = yaml_serde::Error;

    fn parse(&self, content: &impl AsRef<str>) -> Result<broto_buff::Specification, Self::Error> {
        yaml_serde::from_str(content.as_ref())
    }
}

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=spec");
    broto_buff::generate(Parser, "spec", "src/generated", "yaml")
}
