# Contributing to naiv

Use the [project repository](https://github.com/nai-virt/naiv) for issues and pull requests. Describe what you expected, what happened, and how to reproduce it on a fresh checkout.

## Set up a development shell

On an Apple Silicon Mac, install Xcode and Nix with flakes enabled. From the repository root, run the following commands.

```sh
nix develop
cargo run --locked -p nai-cli --bin naiv -- --help
```

The shell provides Rust, Go, the pinned VPhoneHypervisor library, PureDarwin libapfsrw and e2fsprogs. The public command is `naiv`, the Cargo package is `nai-cli`, and plugins are named `nai-<command>`. Preserve the existing configuration and wire formats unless your change includes a migration.

## Choose tests for your change

| Area | Check |
|---|---|
| CLI parsing and remote API | `cargo test --locked -p nai-cli --bin naiv --test remote_cli_e2e` |
| Rust libraries | `cargo test --locked -p nai-protocol -p nai-oci --lib` or the affected crate's tests |
| Go services | `(cd services && go test ./...)` |
| APFS and ext4 tools | `nix build .#nai-pack` |
| macOS host packaging | `nix build .#naiv` and `nix flake check` |
| Linux remote client | Run `./scripts/check-linux-cli.sh` on Linux with Rust stable |

Format the files you touch with `rustfmt` or `gofmt`. For dependencies, check the lock files and update [third-party notices](THIRD-PARTY-NOTICES.md) as needed. Keep the reasons for version changes easy to review.

## Test guest behavior

For changes to boot, snapshots or storage, run the [stock macOS example](README.md#optional-macos-guest) on Apple Silicon with your own restore image. Record the host model, host and guest OS versions, and the commands you ran. Verify a cold boot, a guest command, and that writing to a fork leaves the original VM unchanged. Test GUI or shared directories separately if your change affects them. State which checks you could not run.

## Send a pull request

- Explain the user-visible change, link any related issue and include test results.
- Preserve author credit when porting commits. Use a public Git identity and credit collaborators in the commit message.
- Remove tokens, private endpoints, machine identifiers and personal file paths from logs and examples. Use synthetic data and reserved example domains.
- Keep restore images, SDKs, kernel caches, VM disks, snapshots and generated binaries out of the repository.
- Follow the [license of the component you modify](README.md#license). Include the origin and license of any third-party code.
