{
  description = "nai — Lightweight COW-forkable macOS / Darwin MicroVM runtime on Apple Silicon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    ambrosia = {
      url = "github:nai-vm/ambrosia/ae3790ad7de461ca9632ed5557c090ff19a8cec3";
      flake = false;
    };
    vphone-cli = {
      url = "github:Lakr233/vphone-cli/c06e81be81f3f4cad35484814f3a6f033be6b706";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, rust-overlay, ambrosia, vphone-cli }:
    let
      systems = [ "aarch64-darwin" ];
      eachSystem = nixpkgs.lib.genAttrs systems;

      pkgsFor = system: import nixpkgs {
        inherit system;
        overlays = [ (import rust-overlay) ];
      };

      rustToolchainFor = pkgs: pkgs.rust-bin.stable."1.99.1".default.override {
        extensions = [ "rustfmt" "clippy" "llvm-tools" "rust-src" ];
        targets = [ "aarch64-unknown-none" ];
      };

      rustPlatformFor = pkgs:
        let toolchain = rustToolchainFor pkgs;
        in pkgs.makeRustPlatform {
          cargo = toolchain;
          rustc = toolchain;
        };

      ambrosiaFirmwareFor = system:
        let
          pkgs = pkgsFor system;
          rustPlatform = rustPlatformFor pkgs;
        in
        rustPlatform.buildRustPackage {
          pname = "nai-ambrosia";
          version = "0.1.3";
          src = ambrosia;

          cargoLock.lockFile = "${ambrosia}/Cargo.lock";
          doCheck = false;
          dontFixup = true;
          meta = {
            description = "Ambrosia firmware for nai";
            license = with pkgs.lib.licenses; [ gpl2Plus lgpl3Plus ];
          };

          buildPhase = ''
            runHook preBuild
            make image CARGO_FLAGS="--offline --locked"
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            install -Dm644 target/ambrosia.bin "$out/share/nai/ambrosia.bin"
            mkdir -p "$out/share/doc/ambrosia"
            install -m644 LICENSE "$out/share/doc/ambrosia/LICENSE"
            cp -R LICENSES "$out/share/doc/ambrosia/LICENSES"
            runHook postInstall
          '';
        };

      vphoneHvFor = system:
        let
          pkgs = pkgsFor system;
        in
        pkgs.stdenvNoCC.mkDerivation {
          pname = "nai-vphone-hv";
          version = "0.1.0";
          src = "${vphone-cli}/VPhoneHypervisor";
          dontFixup = true;

          buildPhase = ''
            runHook preBuild
            mkdir -p build
            make CC=/usr/bin/clang AR=/usr/bin/ar OUT=build CODESIGN=0 build/libvphone_hv.a
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            mkdir -p "$out/build"
            install -m 644 build/libvphone_hv.a "$out/build/libvphone_hv.a"
            install -m 644 vphone_hv*.h "$out/"
            runHook postInstall
          '';

          meta = {
            description = "Pinned libvphone_hv static library and headers for nai-vmm-vphone";
            platforms = [ "aarch64-darwin" ];
          };
        };

      runtimeFor = system:
        let
          pkgs = pkgsFor system;
          rust = rustPackageFor system;
          firmware = ambrosiaFirmwareFor system;
          services = goServicesFor system;
          helpers = helpersFor system;
        in
        pkgs.runCommand "nai-0.1.0" {
          dontFixup = true;
          meta = {
            description = "Lightweight COW-forkable macOS / Darwin MicroVM runtime";
            license = pkgs.lib.licenses.gpl3Plus;
            platforms = [ "aarch64-darwin" ];
            mainProgram = "nai";
          };
        } ''
          mkdir -p $out/bin $out/libexec/nai $out/share/nai $out/share/doc/nai

          install -m 755 ${rust}/bin/nai $out/bin/nai
          for binary in nai-manager nai-vmm nai-vmm-vphone nai-storaged nai-mkrootfs nai-agent; do
            install -m 755 ${rust}/bin/$binary $out/libexec/nai/$binary
          done
          install -m 755 ${helpers.nai-ipsw-helper}/bin/nai-ipsw-helper $out/libexec/nai/nai-ipsw-helper
          install -m 755 ${helpers.nai-netinit}/bin/nai-netinit $out/libexec/nai/nai-netinit

          install -m 755 ${services}/bin/* $out/bin/
          install -m 644 ${firmware}/share/nai/ambrosia.bin $out/share/nai/ambrosia.bin
          ln -s ../../share/nai/ambrosia.bin $out/libexec/nai/ambrosia.bin

          install -m 644 ${./README.md} $out/share/doc/nai/README.md
          install -m 644 ${./LICENSE} $out/share/doc/nai/LICENSE
          install -m 644 ${./THIRD-PARTY-NOTICES.md} $out/share/doc/nai/THIRD-PARTY-NOTICES.md
          install -m 644 ${./THIRD-PARTY-AMBROSIA.md} $out/share/doc/nai/THIRD-PARTY-AMBROSIA.md
          cp -R ${firmware}/share/doc/ambrosia $out/share/doc/nai/ambrosia

          /usr/bin/codesign --sign - --entitlements ${./entitlements/nai-vmm.entitlements} --force $out/libexec/nai/nai-vmm
          /usr/bin/codesign -d --entitlements :- $out/libexec/nai/nai-vmm >/dev/null 2>&1
          /usr/bin/codesign --sign - --entitlements ${./entitlements/nai-vmm.entitlements} --force $out/libexec/nai/nai-vmm-vphone
          /usr/bin/codesign -d --entitlements :- $out/libexec/nai/nai-vmm-vphone >/dev/null 2>&1
        '';

      helpersFor = system:
        let
          pkgs = pkgsFor system;
          mk = name: script: pkgs.runCommand "${name}-0.1.0" {
            dontFixup = true;
            meta = {
              license = pkgs.lib.licenses.gpl3Plus;
              platforms = [ "aarch64-darwin" ];
            };
          } ''
            mkdir -p $out/bin
            PATH=/usr/bin:$PATH bash ${self}/scripts/${script} $out/bin/${name}
          '';
        in {
          nai-ipsw-helper = mk "nai-ipsw-helper" "build-ipsw-helper.sh";
          nai-netinit = mk "nai-netinit" "build-netinit.sh";
        };

      goServicesFor = system:
        let
          pkgs = pkgsFor system;
        in
        pkgs.buildGoModule {
          pname = "nai-services";
          version = "0.1.0";
          src = ./services;
          vendorHash = "sha256-tZ//ttK4YZzqUEKrejFqYaDppPosXC4nDwau2w/Bu78=";
          subPackages = [
            "cmd/nai-gateway"
            "cmd/nai-scheduler"
            "cmd/nai-relay"
            "cmd/nai-compose"
          ];
          doCheck = false;
          meta = {
            license = pkgs.lib.licenses.gpl3Plus;
            platforms = [ "aarch64-darwin" ];
          };
        };

      rustPackageFor = system:
        let
          pkgs = pkgsFor system;
          rustPlatform = rustPlatformFor pkgs;
        in
        rustPlatform.buildRustPackage {
          pname = "nai-rust";
          version = "0.1.0";
          src = self;

          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = {
              "oci-client-0.20.0" = "sha256-mVfohfYSrDut7pCQn3czvvuse0zNP0P77sKxxKSOGQI=";
              "object-store-operator-0.1.0" = "sha256-CbXYtYwcJidFF+wB0WNMTu2PTfxGxuosyDQixGXLDIU=";
            };
          };
          cargoBuildFlags = [ "--locked" "--bins" ];
          doCheck = false;
          env = {
            CC = "/usr/bin/clang";
            AR = "/usr/bin/ar";
            NAI_VPHONE_HV_DIR = "${vphoneHvFor system}";
          };
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.aws-lc pkgs.zstd ];

          meta = {
            description = "nai host runtime";
            license = pkgs.lib.licenses.gpl3Plus;
            platforms = [ "aarch64-darwin" ];
            mainProgram = "nai";
          };
        };
    in {
      packages = eachSystem (system: {
        default = runtimeFor system;
        nai = runtimeFor system;
        nai-rust = rustPackageFor system;
        nai-ambrosia = ambrosiaFirmwareFor system;
        nai-vphone-hv = vphoneHvFor system;
        nai-services = goServicesFor system;
        nai-ipsw-helper = (helpersFor system).nai-ipsw-helper;
        nai-netinit = (helpersFor system).nai-netinit;
      });

      apps = eachSystem (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/nai";
          meta = {
            description = "Run the nai CLI";
          };
        };
      });

      checks = eachSystem (system:
        let
          pkgs = pkgsFor system;
          runtime = self.packages.${system}.default;
        in {
          default = pkgs.runCommand "nai-runtime-check" { } ''
            test -x ${runtime}/bin/nai
            test -x ${runtime}/libexec/nai/nai-vmm
            test -x ${runtime}/libexec/nai/nai-vmm-vphone
            test -x ${runtime}/libexec/nai/nai-ipsw-helper
            test -x ${runtime}/libexec/nai/nai-netinit
            test -f ${runtime}/share/nai/ambrosia.bin
            test -f ${runtime}/share/doc/nai/LICENSE
            ${runtime}/bin/nai --version > $out
            /usr/bin/codesign -d --entitlements :- ${runtime}/libexec/nai/nai-vmm 2>&1 | grep -q com.apple.security.hypervisor
            /usr/bin/codesign -d --entitlements :- ${runtime}/libexec/nai/nai-vmm-vphone 2>&1 | grep -q com.apple.security.hypervisor
          '';
        });

      devShells = eachSystem (system:
        let
          pkgs = pkgsFor system;
          rustToolchain = rustToolchainFor pkgs;
        in {
          default = pkgs.mkShell {
            NAI_VPHONE_HV_DIR = "${vphoneHvFor system}";
            packages = with pkgs; [
              cacert
              rustToolchain
              llvmPackages.bintools-unwrapped
              pkg-config
              git
            ];

            shellHook = ''
              export RUST_BACKTRACE=1
              export CC=/usr/bin/clang
              export AR=/usr/bin/ar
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
