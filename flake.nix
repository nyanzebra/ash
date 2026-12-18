{
  description = "ASH: an ssh replacement built on mTLS and role-based access";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    crane.url = "github:ipetkov/crane";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      crane,
      rust-overlay,
    }:
    let
      # The compiler is the one `rust-toolchain.toml` pins. `rust-src` is for
      # the eBPF programs (`-Z build-std`), `rustfmt` for the build scripts of
      # the protocol crates.
      toolchainFile = (builtins.fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain;

      forSystem =
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
          rustToolchain = pkgs.rust-bin.stable.${toolchainFile.channel}.minimal.override {
            extensions = [
              "rust-src"
              "rustfmt"
            ];
          };
          craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
          built = pkgs.callPackage ./nix/packages.nix { inherit craneLib rustToolchain; };
        in
        {
          inherit
            pkgs
            rustToolchain
            craneLib
            built
            ;
        };
    in
    {
      # `nixpkgs.overlays = [ ash.overlays.default ];` adds `pkgs.ash`,
      # `pkgs.ash-server` and `pkgs.ash-log-verify`.
      overlays.default =
        final: _prev:
        let
          packages = self.packages.${final.stdenv.hostPlatform.system};
        in
        {
          inherit (packages) ash;
        }
        // nixpkgs.lib.optionalAttrs final.stdenv.hostPlatform.isLinux {
          inherit (packages) ash-server ash-log-verify;
        };

      # `programs.ash` (client and admin) and `services.ash.server`.
      nixosModules = {
        ash = import ./nix/module.nix self;
        default = self.nixosModules.ash;
      };
    }
    // flake-utils.lib.eachDefaultSystem (
      system:
      let
        inherit (forSystem system)
          pkgs
          rustToolchain
          craneLib
          built
          ;
        inherit (pkgs) lib;
        linux = pkgs.stdenv.hostPlatform.isLinux;
      in
      {
        packages =
          {
            ash = built.ash;
            default = built.ash;
          }
          // lib.optionalAttrs linux {
            inherit (built) ash-daemons ash-log-verify ebpf-objects;
            ash-server = pkgs.symlinkJoin {
              name = "ash-server-${built.ash.version}";
              paths = [
                built.ash-daemons
                built.ash-log-verify
              ];
              meta.description = "ASH server: authd, ashd, ash-priv, ash-notify and ash-log-verify";
            };
          };

        apps = {
          ash = flake-utils.lib.mkApp { drv = built.ash; };
          default = flake-utils.lib.mkApp { drv = built.ash; };
        };

        devShells.default = craneLib.devShell {
          packages = [
            pkgs.clang
            pkgs.llvmPackages_latest.bintools
            # Native deps for libexacl / acl crate
            pkgs.acl
            pkgs.pkg-config
            # The eBPF programs
            pkgs.bpf-linker
          ];

          # For bindgen
          LIBCLANG_PATH = pkgs.lib.makeLibraryPath [ pkgs.llvmPackages_latest.libclang.lib ];
          BINDGEN_EXTRA_CLANG_ARGS = [
            "-I${pkgs.glibc.dev}/include"
            "-I${pkgs.llvmPackages_latest.libclang.lib}/lib/clang/${pkgs.llvmPackages_latest.libclang.version}/include"
          ];
        };

        formatter = pkgs.nixfmt-rfc-style;
      }
    );
}
