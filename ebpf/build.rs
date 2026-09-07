use std::env;
use std::path::Path;

use anyhow::{Context as _, Result};
use aya_build::{Toolchain, build_ebpf};

fn main() -> Result<()> {
    println!("cargo:rerun-if-changed=programs");

    // Build eBPF programs using aya_build
    let out_dir = env::var("OUT_DIR").context("OUT_DIR not set")?;
    println!("cargo:warning=Building eBPF programs in {}", out_dir);

    // Get the current directory for absolute paths
    let current_dir = env::var("CARGO_MANIFEST_DIR").context("CARGO_MANIFEST_DIR not set")?;
    let programs_dir = Path::new(&current_dir).join("programs");

    let cgroup_egress_path = programs_dir
        .join("cgroup-skb-egress")
        .to_string_lossy()
        .to_string();
    let cgroup_ingress_path = programs_dir
        .join("cgroup-skb-ingress")
        .to_string_lossy()
        .to_string();
    let xdp_path = programs_dir.join("xdp").to_string_lossy().to_string();

    // Define eBPF programs to build with absolute paths
    let programs = [
        aya_build::Package {
            name: "cgroup-skb-egress",
            root_dir: &cgroup_egress_path,
            ..Default::default()
        },
        aya_build::Package {
            name: "cgroup-skb-ingress",
            root_dir: &cgroup_ingress_path,
            ..Default::default()
        },
        aya_build::Package {
            name: "xdp",
            root_dir: &xdp_path,
            ..Default::default()
        },
    ];

    // Build eBPF programs - fail if this doesn't work
    build_ebpf(programs, Toolchain::default()).context("Failed to build eBPF programs")?;

    println!("cargo:warning=Successfully built eBPF programs");
    Ok(())
}
