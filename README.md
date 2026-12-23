# nai

`nai` is a lightweight macOS / Darwin microVM runtime for Apple Silicon. It uses copy-on-write memory and disk snapshots to make macOS VMs fast to start and fork.

The project is under active development. Interfaces and image formats may change.

## Components

- `nai` — the CLI.
- `nai-manager`, `nai-vmm`, `nai-storaged` — the local VM manager, hypervisor-side VMM, and storage daemon.
- `nai-mkrootfs`, `nai-agent`, `nai-ipsw-helper`, `nai-netinit` — image preparation and guest-side helpers.
- `nai-gateway`, `nai-scheduler`, `nai-relay`, `nai-compose` — optional multi-node services.
- [nai-kernel](https://github.com/nai-vm/nai-kernel) — an optional, separately installed host plugin for building and registering custom XNU kernels.
- [nai-vm/xnu](https://github.com/nai-vm/xnu) — the custom XNU kernel sources. They are licensed separately under `APSL-2.0`.

The host runtime uses the Ambrosia firmware, which is built from the [nai-vm/ambrosia](https://github.com/nai-vm/ambrosia) source instead of being kept in this repository.

## Requirements

- An Apple Silicon Mac.
- For a source build: Xcode command-line tools, including `clang`, `swiftc`, `xcrun`, and `codesign`, plus network access for Rust and Go dependencies.
- For custom kernels: the Apple KDK for the macOS build you are targeting. KDKs, IPSWs, and Apple kernel caches are not redistributed by nai.

## Build

The supported source build entry point is Nix:

```sh
nix build .#nai
./result/bin/nai --version
nix flake check
```

The flake also exposes the individual components (`nai-rust`, `nai-ambrosia`, `nai-services`, `nai-ipsw-helper`, and `nai-netinit`) for packaging and checks.

For custom kernels, install the separate `nai-kernel` plugin so the CLI can dispatch to it:

```sh
nai kernel ls
```

See the plugin repository for KDK, IPSW, and XNU build-object requirements.

## Development

```sh
nix develop
cargo test --locked
```

The Go services have their own module under `services/`.

## License

`nai` is licensed under `GPL-3.0-or-later`. See [LICENSE](LICENSE).

Third-party component licenses and source links are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); Ambrosia's firmware dependencies are in [THIRD-PARTY-AMBROSIA.md](THIRD-PARTY-AMBROSIA.md).
