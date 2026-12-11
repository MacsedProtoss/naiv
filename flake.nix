{
  description = "nai — Lightweight COW-forkable macOS / Darwin MicroVM runtime on Apple Silicon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
    let
      systems = [ "aarch64-darwin" ];
      eachSystem = nixpkgs.lib.genAttrs systems;
    in {
      devShells = eachSystem (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ (import rust-overlay) ];
          };
          rustToolchain = pkgs.rust-bin.stable."1.99.1".default.override {
            extensions = [ "rustfmt" "clippy" "llvm-tools" "rust-src" ];
            targets = [ "aarch64-unknown-none" ];
          };
        in {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cacert
              rustToolchain
              llvmPackages.bintools-unwrapped
              pkg-config
              git
            ];

            shellHook = ''
              export RUST_BACKTRACE=1
              _ca_bundle="''${TMPDIR:-/tmp}/nai-macos-ca-bundle.pem"
              if [ ! -s "$_ca_bundle" ] && [ -x /usr/bin/security ]; then
                {
                  cat "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
                  /usr/bin/security find-certificate -a -p /Library/Keychains/System.keychain 2>/dev/null || true
                } > "$_ca_bundle.tmp" && mv "$_ca_bundle.tmp" "$_ca_bundle"
              fi
              if [ -s "$_ca_bundle" ]; then
                export SSL_CERT_FILE="$_ca_bundle"
                export CARGO_HTTP_CAINFO="$_ca_bundle"
              else
                export SSL_CERT_FILE="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
                export CARGO_HTTP_CAINFO="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
              fi
            '';
          };
        });
    };
}
