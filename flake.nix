{
  description = "naiv — Lightweight virtualization for parallel Darwin workloads on Apple Silicon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    ambrosia = {
      url = "github:nai-virt/ambrosia/ae3790ad7de461ca9632ed5557c090ff19a8cec3";
      flake = false;
    };
    vphone-cli = {
      url = "github:Lakr233/vphone-cli/ee2d12b0161fd58b3745f762b7397e20505d1713";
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
            description = "Ambrosia firmware for naiv";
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
        pkgs.runCommand "naiv-0.1.0" {
          dontFixup = true;
          meta = {
            description = "Lightweight virtualization for parallel Darwin workloads on Apple Silicon";
            license = pkgs.lib.licenses.gpl3Plus;
            platforms = [ "aarch64-darwin" ];
            mainProgram = "naiv";
            homepage = "https://naiv.run";
          };
        } ''
          mkdir -p $out/bin $out/libexec/nai $out/share/nai $out/share/doc/nai

          install -m 755 ${rust}/bin/naiv $out/bin/naiv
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
          install -m 644 ${vphone-cli}/LICENSE $out/share/doc/nai/LICENSE.VPhoneHypervisor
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

      cargoLock = {
        lockFile = ./Cargo.lock;
        outputHashes = {
          "oci-client-0.20.0" = "sha256-MVFMhX37sFWDRGtgnB61XZ09/4G2gDA3QXy0rcagdr8=";
          "object-store-operator-0.1.0" = "sha256-CbXYtYwcJidFF+wB0WNMTu2PTfxGxuosyDQixGXLDIU=";
        };
      };

      # The OverlayBD I/O callbacks live on the fork's exp/libapfsrw-io-obd branch.
      libapfsrwFor = pkgs: pkgs.fetchgit {
        url = "https://github.com/nai-virt/PureDarwin.git";
        rev = "df95ebf88921f6a178ed4ef1ab6844b65543ccf0";
        rootDir = "projects/libapfsrw";
        fetchSubmodules = false;
        hash = "sha256-9wk8gZDy5fShayraBlS9c7BJ+9f/pLECdexiNt4w0/w=";
      };

      packFor = system:
        let
          pkgs = pkgsFor system;
          rustPlatform = rustPlatformFor pkgs;
          libapfsrw = libapfsrwFor pkgs;
        in
        rustPlatform.buildRustPackage {
          pname = "nai-pack";
          version = "0.1.0";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml ./Cargo.lock ./crates ./LICENSE ./THIRD-PARTY-NOTICES.md
            ];
          };
          inherit cargoLock;
          cargoBuildFlags = [ "--locked" "-p" "nai-pack" "--bins" ];
          cargoTestFlags = [ "--locked" "-p" "nai-pack" ];
          env = {
            CC = "/usr/bin/clang";
            AR = "/usr/bin/ar";
            NAI_LIBAPFSRW_DIR = "${libapfsrw}";
          };
          nativeBuildInputs = [ pkgs.pkg-config pkgs.makeWrapper ];
          buildInputs = [ pkgs.aws-lc pkgs.zstd pkgs.e2fsprogs.dev ];

          postInstall = ''
            for tool in nai-pack nai-unpack; do
              wrapProgram "$out/bin/$tool" --set-default E2FSPROGS_DIR "${pkgs.e2fsprogs.bin}"
            done
            docs="$out/share/doc/nai-pack"
            mkdir -p "$docs"
            cp LICENSE THIRD-PARTY-NOTICES.md "$docs/"
            cp ${libapfsrw}/third_party/lzfse/LICENSE "$docs/LICENSE.lzfse"
            cp ${libapfsrw}/third_party/libzbitmap/LICENSE "$docs/LICENSE.libzbitmap"
            cp ${libapfsrw}/third_party/utf8proc/LICENSE.md "$docs/LICENSE.utf8proc.md"
            tar -xOf ${pkgs.e2fsprogs.src} e2fsprogs-${pkgs.e2fsprogs.version}/NOTICE > "$docs/NOTICE.e2fsprogs"
          '';
          meta = {
            description = "Pack and unpack APFS and ext4 OverlayBD disks";
            license = pkgs.lib.licenses.gpl3Plus;
            mainProgram = "nai-pack";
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

          inherit cargoLock;
          cargoBuildFlags = [ "--locked" "--bins" ];
          doCheck = false;
          env = {
            CC = "/usr/bin/clang";
            AR = "/usr/bin/ar";
            NAI_VPHONE_HV_DIR = "${vphoneHvFor system}";
          };
          nativeBuildInputs = [ pkgs.pkg-config ];
          # The same build produces guest binaries. Link the locked zstd and AWS-LC
          # sources statically so a macOS guest never needs the host's Nix store.
          dontCargoUseSystemLibs = true;
          postFixup = ''
            for name in nai-agent nai-mkrootfs; do
              tool="$out/bin/$name"
              # Darwin's Rust toolchain can link against nixpkgs' copy of libiconv.
              iconv=$(/usr/bin/otool -L "$tool" | awk '/^[[:space:]]+\/nix\/store\/.*\/libiconv\.2\.dylib / { print $1 }')
              if [ -n "$iconv" ]; then
                /usr/bin/install_name_tool -change "$iconv" /usr/lib/libiconv.2.dylib "$tool"
              fi
              /usr/bin/codesign --force --sign - "$tool"
            done
          '';

          meta = {
            description = "naiv host runtime";
            license = pkgs.lib.licenses.gpl3Plus;
            platforms = [ "aarch64-darwin" ];
            mainProgram = "naiv";
            homepage = "https://naiv.run";
          };
        };
    in {
      packages = eachSystem (system: {
        default = runtimeFor system;
        naiv = runtimeFor system;
        nai-rust = rustPackageFor system;
        nai-pack = packFor system;
        nai-ambrosia = ambrosiaFirmwareFor system;
        nai-vphone-hv = vphoneHvFor system;
        nai-services = goServicesFor system;
        nai-ipsw-helper = (helpersFor system).nai-ipsw-helper;
        nai-netinit = (helpersFor system).nai-netinit;
      });

      apps = eachSystem (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/naiv";
          meta = {
            description = "Run the naiv CLI";
          };
        };
      });

      checks = eachSystem (system:
        let
          pkgs = pkgsFor system;
          runtime = self.packages.${system}.default;
        in {
          default = pkgs.runCommand "nai-runtime-check" { } ''
            test -x ${runtime}/bin/naiv
            test -x ${runtime}/libexec/nai/nai-vmm
            test -x ${runtime}/libexec/nai/nai-vmm-vphone
            test -x ${runtime}/libexec/nai/nai-ipsw-helper
            test -x ${runtime}/libexec/nai/nai-netinit
            for name in nai-agent nai-mkrootfs nai-netinit; do
              tool="${runtime}/libexec/nai/$name"
              /usr/bin/codesign --verify "$tool"
              /usr/bin/otool -L "$tool" > deps
              if grep -E '^[[:space:]]+/nix/store/' deps; then
                echo "Guest tool $name depends on the host Nix store" >&2
                exit 1
              fi
            done
            test -f ${runtime}/share/nai/ambrosia.bin
            test -f ${runtime}/share/doc/nai/LICENSE
            test -s ${runtime}/share/doc/nai/LICENSE.VPhoneHypervisor
            ${runtime}/bin/naiv --version > $out
            grep -q '^naiv ' "$out"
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
            NAI_LIBAPFSRW_DIR = "${libapfsrwFor pkgs}";
            E2FSPROGS_DIR = "${pkgs.e2fsprogs.bin}";
            packages = with pkgs; [
              cacert
              rustToolchain
              llvmPackages.bintools-unwrapped
              pkg-config
              go
              e2fsprogs.dev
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
