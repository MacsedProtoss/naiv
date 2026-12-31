# naiv

**[Darwin, containerized.](https://naiv.run)**

naiv (NAI Virtualization) runs parallel Darwin workloads in lightweight virtual machines on Apple Silicon. Define an environment in a Dockerfile, share the image through an OCI registry, and run each workload in its own microVM.

Boot a test environment once, install your dependencies, and take a snapshot. Fork that snapshot for each test suite. With copy-on-write, the VMs share memory and disk pages, and each VM gets a private copy of the pages it changes.

## Build naiv from source

On an Apple Silicon Mac, install Xcode with its command-line tools and Nix with flakes enabled. The build uses the host's `clang`, `swiftc`, `xcrun` and `codesign`. The first build needs network access.

naiv stores local state in `~/.nai` by default. Images from earlier development builds are unsupported. If you used an earlier build, run `export NAI_DATA_DIR="$HOME/.naiv"` before starting naiv to use a fresh directory. Keep that setting in subsequent shells.

```sh
git clone https://github.com/nai-virt/naiv.git
cd naiv
nix build .#naiv
export PATH="$PWD/result/bin:$PATH"
naiv --version
naiv doctor
```

## Run `aloha` on PureDarwin

First, follow the [PureDarwin image guide](images/puredarwin/README.md#build-the-minimal-image) to build `puredarwin:minimal` locally. The VM boots the arm64 PureDarwin kernel directly and mounts an ext4 root disk. No IPSW is required.

Save this as `Dockerfile.nai` in an empty directory. The command asks the guest for its kernel name.

```dockerfile
FROM puredarwin:minimal
CMD ["/bin/sh", "-c", "echo aloha from $(uname -s)"]
```

From that directory, build the image and run its default command.

```sh
naiv build -t aloha .
naiv run --rm -i aloha
```

The guest prints `aloha from Darwin`. The `--rm` flag removes the VM when the command exits. The local `aloha` image remains available.

### Fork a snapshot

Cold-boot `aloha` in the background and check the running guest. Look for `puredarwin` in the kernel output and `ext4` on the root mount.

```sh
naiv run --cold -d --name demo aloha
naiv exec demo -- /bin/sh -c 'uname -a; /sbin/mount'
```

Take a snapshot of the running VM and fork a second VM from it.

```sh
naiv snapshot create demo demo-ready
naiv fork -d --name demo-copy demo-ready
```

Write a file in the fork, read it back, and check that the original VM cannot see it.

```sh
naiv exec demo-copy -- /bin/sh -c 'echo aloha > /tmp/only-in-copy'
naiv exec demo-copy -- /bin/cat /tmp/only-in-copy
naiv exec demo -- /bin/sh -c 'test ! -e /tmp/only-in-copy'
```

The fork prints `aloha`. The last command exits successfully if the file is absent on `demo`. If startup fails, inspect `naiv logs demo --source vmm`.

Remove the two VMs, the snapshot and the example image. This keeps the base image for reuse.

```sh
naiv rm -f demo-copy demo
naiv snapshot rm demo-ready
naiv image rm aloha
```

To share an image, see the [PureDarwin registry example](images/puredarwin/README.md#publish-an-image).

## Optional macOS guest

You can also prepare a separate guest from your own Apple Silicon restore image (IPSW). This example uses macOS 26.5. Allow space for the installer, a temporary disk and the resulting image. The virtual disk defaults to 64 GiB. Preparing APFS can prompt for administrator privileges.

```sh
naiv image init macos:26.5 --from /path/to/restore.ipsw --tag macos:local --no-snapshot
naiv run --rm macos:local /usr/bin/sw_vers
```

## Runtime components

The CLI is `naiv`. Service and plugin executables keep the `nai-` prefix. For example, `naiv compose` launches `nai-compose`. Plugins can be installed next to the CLI or on `PATH`.

- `nai-manager`, `nai-vmm` and `nai-storaged` manage VMs, virtualization and storage.
- `nai-agent`, `nai-mkrootfs`, `nai-ipsw-helper` and `nai-netinit` prepare images and guests.
- [Go services](services/README.md) support cluster scheduling, gateway routing and relays.
- The build compiles [Ambrosia firmware](https://github.com/nai-virt/ambrosia) from the revision pinned in `flake.lock`.
- Custom kernels use separately licensed [XNU sources](https://github.com/nai-virt/xnu). The project does not distribute Apple KDKs, IPSWs or kernel caches.

## Optional disk tools

Build `nai-pack` and `nai-unpack` separately to create and read APFS and ext4 OverlayBD disks.

```sh
nix build .#nai-pack -o result-pack
export PATH="$PWD/result-pack/bin:$PATH"
naiv pack --help
naiv unpack --help
```

The package and `nix develop` use the [pinned PureDarwin libapfsrw sources](https://github.com/nai-virt/PureDarwin/tree/df95ebf88921f6a178ed4ef1ab6844b65543ccf0/projects/libapfsrw) for the OverlayBD I/O callbacks. For a manual Cargo build, set `NAI_LIBAPFSRW_DIR` to the `projects/libapfsrw` directory at that revision. The ext4 backend also uses the e2fsprogs development libraries, `mke2fs` and `e2fsck`.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for build dependencies, tests and pull requests.

## License

`naiv`, including `nai-pack` and `nai-unpack`, is licensed under `GPL-3.0-or-later`. See [LICENSE](LICENSE).
The standalone [nai-git-delta](crates/nai-git-delta/Cargo.toml) crate is available under your choice of [Apache-2.0](crates/nai-git-delta/LICENSE-APACHE) or [MIT](crates/nai-git-delta/LICENSE-MIT). The [optional PureDarwin XNU patch](patches/puredarwin/README.md) is licensed under [APSL-2.0](patches/puredarwin/APSL-2.0.txt).

Third-party component licenses and source links are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Ambrosia's firmware dependencies are in [THIRD-PARTY-AMBROSIA.md](THIRD-PARTY-AMBROSIA.md).
