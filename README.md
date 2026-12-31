# naiv

**[Darwin, containerized.](https://naiv.run)**

naiv (NAI Virtualization) runs parallel Darwin workloads in lightweight virtual machines on Apple Silicon. Define an environment in a Dockerfile and share it through an OCI registry.

Boot a VM once, install your dependencies, and take a snapshot. Fork that snapshot for each test suite. With copy-on-write, each fork shares memory and disk pages until it writes to them.

## Installation

On an Apple Silicon Mac, install Xcode with its command-line tools and Nix with flakes enabled.

<details>
<summary>Upgrading from a development build?</summary>

Images from earlier development builds are incompatible. To keep them intact, choose a fresh data directory and set it in each shell before running naiv.

```sh
export NAI_DATA_DIR="$HOME/.naiv"
```

</details>

```sh
git clone https://github.com/nai-virt/naiv.git
cd naiv
nix build .#naiv
export PATH="$PWD/result/bin:$PATH"
naiv --version
naiv doctor
```

By default, naiv stores images and VM state in `~/.nai`.

## Quick start

[Build the PureDarwin base image](images/puredarwin/README.md#build-the-minimal-image) once. It runs without a macOS restore image (IPSW).

### Build an image

```sh
example=$(mktemp -d)
cat > "$example/Dockerfile.nai" <<'EOF'
FROM puredarwin:minimal
CMD ["/bin/sh", "-c", "echo aloha from $(uname -s)"]
EOF

naiv build -t aloha "$example"
```

### Run a VM

```sh
naiv run --rm -i aloha
```

The guest prints `aloha from Darwin`. `--rm` removes the VM on exit and keeps the image.

### Snapshot and fork

Write a greeting in `demo`, then fork a second VM from its snapshot.

```sh
naiv run --cold -d --name demo aloha
naiv exec demo -- /bin/sh -c 'echo aloha > /tmp/greeting'
naiv snapshot create demo demo-ready
naiv fork -d --name demo-copy demo-ready
```

Change the greeting in the fork, then read it from both VMs.

```sh
naiv exec demo-copy -- /bin/sh -c 'echo hello > /tmp/greeting'
naiv exec demo-copy -- /bin/cat /tmp/greeting
naiv exec demo -- /bin/cat /tmp/greeting
```

The fork prints `hello`. The original still prints `aloha`.

### Clean up

```sh
naiv rm -f demo-copy demo
naiv snapshot rm demo-ready
naiv image rm aloha
```

You can reuse `puredarwin:minimal` locally or [push it to an OCI registry](images/puredarwin/README.md#publish-an-image).

## macOS guests

To run macOS, supply your own Apple Silicon IPSW. This example uses macOS 26.5 and a 64 GiB virtual disk. Allow space for the installer and temporary files. Disk preparation may prompt for administrator privileges.

```sh
naiv image init macos:26.5 --from /path/to/restore.ipsw --tag macos:local --no-snapshot
naiv run --rm macos:local /usr/bin/sw_vers
```

## Architecture

`nai-manager` starts a `nai-vmm` process for each VM. `nai-storaged` caches read-only image layers across VMs. Inside the guest, `nai-agent` handles commands and file transfers.

Plugins extend the CLI. For example, `naiv compose` looks for `nai-compose` next to `naiv`, then on `PATH`.

See [cluster services](services/README.md) for scheduling, routing, and relays.

## Disk tools

To create and read APFS and ext4 OverlayBD disks, build the optional plugins from the repository root.

```sh
nix build .#nai-pack -o result-pack
export PATH="$PWD/result-pack/bin:$PATH"
naiv pack --help
naiv unpack --help
```

## Contributing

See the [contributor guide](CONTRIBUTING.md) for setup, tests, and pull requests.

## License

naiv is licensed under [GPL-3.0-or-later](LICENSE). The [PureDarwin XNU patch](patches/puredarwin/README.md) uses [APSL-2.0](patches/puredarwin/APSL-2.0.txt).

[Third-party notices](THIRD-PARTY-NOTICES.md) · [Ambrosia firmware dependencies](THIRD-PARTY-AMBROSIA.md)
