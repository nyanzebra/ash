use std::{env, fs, path::Path};

use anyhow::{Context as _, Result};
use aya_build::{Toolchain, build_ebpf};

/// The kernel programs the library embeds, one object file each.
const PROGRAMS: [&str; 3] = ["cgroup-skb-egress", "cgroup-skb-ingress", "xdp"];

/// Uses objects that were built before, from the directory `ASH_EBPF_OBJECTS`
/// names, instead of building the programs. A build that has no network and no
/// nightly toolchain (Nix, a distribution's) builds them once, on their own,
/// and points here.
fn use_prebuilt(objects: &Path, out_dir: &Path) -> Result<()> {
    for program in PROGRAMS {
        let from = objects.join(program);
        fs::copy(&from, out_dir.join(program))
            .with_context(|| format!("no prebuilt eBPF object {}", from.display()))?;
    }
    println!("cargo:rerun-if-changed={}", objects.display());
    Ok(())
}

fn main() -> Result<()> {
    println!("cargo:rerun-if-env-changed=ASH_EBPF_OBJECTS");
    println!("cargo:rerun-if-changed=programs");

    // Build eBPF programs using aya_build
    let out_dir = env::var("OUT_DIR").context("OUT_DIR not set")?;
    if let Some(objects) = env::var_os("ASH_EBPF_OBJECTS") {
        return use_prebuilt(objects.as_ref(), out_dir.as_ref());
    }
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
