{
  lib,
  stdenv,
  symlinkJoin,
  craneLib,
  rustToolchain,
  pkg-config,
  acl,
  bpf-linker,
}:
let
  root = ../.;

  # What the build reads: the Rust sources and manifests, the specs the
  # protocol crates are generated from, and what the binaries embed.
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (craneLib.fileset.commonCargoSources root)
      (root + "/api/spec")
      (root + "/api-notify/spec")
      (root + "/api-priv/spec")
      (root + "/role/spec")
      (root + "/term/spec")
      (root + "/types/spec")
      (root + "/client/web")
      (root + "/templates/roles")
      (root + "/docs/role.example.toml")
    ];
  };

  # The workspace's Cargo.toml uses TOML 1.1 (inline tables over several
  # lines), which Nix cannot read yet: the version comes from the lock file.
  version =
    (lib.findFirst (package: package.name == "ash") null (lib.importTOML (root + "/Cargo.lock")).package)
    .version;

  # The build scripts of the protocol crates run `rustfmt` on what they write.
  commonArgs = {
    inherit src version;
    strictDeps = true;
    nativeBuildInputs = [ pkg-config ];
    buildInputs = [ acl ];
    # Tests need a real host (users, cgroups, a kernel): `nix flake check`
    # runs the unit tests that do not, the rest is `e2e/`.
    doCheck = false;
  };

  # The kernel programs. They are built apart from the rest: they need the
  # standard library's source (`-Z build-std`) and `bpf-linker`, and their own
  # dependencies and those of the standard library vendored.
  ebpfVendor = craneLib.vendorMultipleCargoDeps {
    inherit (craneLib.findCargoFiles src) cargoConfigs;
    cargoLockList = [
      (root + "/Cargo.lock")
      "${rustToolchain.passthru.availableComponents.rust-src}/lib/rustlib/src/rust/library/Cargo.lock"
    ];
  };

  ebpfObjects = stdenv.mkDerivation {
    pname = "ash-ebpf-objects";
    inherit version src;

    nativeBuildInputs = [
      rustToolchain
      bpf-linker
    ];

    buildPhase = ''
      runHook preBuild
      export HOME=$TMPDIR
      export CARGO_HOME=$TMPDIR/cargo
      mkdir -p $CARGO_HOME
      cat ${ebpfVendor}/config.toml > $CARGO_HOME/config.toml
      # `-Z` flags on a stable compiler, as `aya-build` does it
      export RUSTC_BOOTSTRAP=1
      # `aya-build` passes these (see its `lib.rs`): the architecture the
      # programs are for, debug info and BTF for the kernel's loader.
      us=$(printf '\037')
      export CARGO_ENCODED_RUSTFLAGS="--cfg=bpf_target_arch=\"${stdenv.hostPlatform.parsed.cpu.name}\"''${us}-Cdebuginfo=2''${us}-Clink-arg=--btf"
      for program in cgroup-skb-egress cgroup-skb-ingress xdp; do
        cargo build --offline --locked --release \
          --package $program --bins \
          --target bpfel-unknown-none -Z build-std=core \
          --target-dir target
      done
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p $out
      for program in cgroup-skb-egress cgroup-skb-ingress xdp; do
        install -m 0644 target/bpfel-unknown-none/release/$program $out/$program
      done
      runHook postInstall
    '';
  };

  cargoArtifacts = craneLib.buildDepsOnly (
    commonArgs
    // {
      pname = "ash-deps";
      ASH_EBPF_OBJECTS = "${ebpfObjects}";
    }
  );

  build =
    args:
    craneLib.buildPackage (
      commonArgs
      // {
        inherit cargoArtifacts;
        ASH_EBPF_OBJECTS = "${ebpfObjects}";
      }
      // args
    );
in
{
  ebpf-objects = ebpfObjects;

  # The program people run: `ash enrol`, `ash connect`, `ash admin ...`.
  ash = build {
    pname = "ash";
    cargoExtraArgs = "--locked -p ash";
    meta = {
      description = "ASH client: enrol, connect and administer";
      mainProgram = "ash";
    };
  };

  # The four daemons.
  ash-daemons = build {
    pname = "ash-daemons";
    cargoExtraArgs = "--locked -p authd -p ashd -p ash-priv -p ash-notify";
    postInstall = ''
      # `authd` is `ash-authd` everywhere else (its unit, its install path)
      mv $out/bin/authd $out/bin/ash-authd
    '';
    meta.platforms = lib.platforms.linux;
  };

  # Checks that an audit log is whole.
  ash-log-verify = build {
    pname = "ash-log-verify";
    cargoExtraArgs = "--locked -p ash-log --bin ash-log-verify";
    meta = {
      description = "Verifies the hash chain of an ASH audit log";
      mainProgram = "ash-log-verify";
    };
  };
}
