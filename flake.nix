{
  description = "Rust dev shell (rustup only)";
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };
  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in {
        devShells.default = pkgs.mkShell {
          buildInputs = [
            pkgs.rustup
            pkgs.clang
            pkgs.llvmPackages_latest.bintools

            # Native deps for libexacl / acl crate
            pkgs.acl
            pkgs.pkg-config
          ];

          # For bindgen
          LIBCLANG_PATH =
            pkgs.lib.makeLibraryPath [ pkgs.llvmPackages_latest.libclang.lib ];
          BINDGEN_EXTRA_CLANG_ARGS = [
            "-I${pkgs.glibc.dev}/include"
            "-I${pkgs.llvmPackages_latest.libclang.lib}/lib/clang/${pkgs.llvmPackages_latest.libclang.version}/include"
          ];
        };
      });
}
