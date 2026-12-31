# PureDarwin arm64 images

The `puredarwin:minimal` image runs a headless Darwin guest on Apple Silicon. It uses a directly booted kernel and an ext4 root disk. The image includes `nai-agent` so the host can run commands inside the guest.

## Build the minimal image

Run these commands in the same shell from the repository root after [building naiv](../../README.md#build-naiv-from-source). You also need Python 3, `zstd` and `xz`.

Download the [PureDarwin v2026.12.1 arm64 virtual machine image](https://github.com/PureDarwin/PureDarwin/releases/tag/v2026.12.1) and the [matching kernel fix](https://github.com/PureDarwin/PureDarwin/releases/tag/v2026.12.1-kernel-fix). Verify both compressed files before continuing.

```sh
work=$(mktemp -d)
release=https://github.com/PureDarwin/PureDarwin/releases/download/v2026.12.1
disk=puredarwin-arm64-virt-minimal-2026.12.1.20261218.1115.111aea1-arm64.img.zst
curl -fL --retry 3 "$release/$disk" -o "$work/disk.img.zst"
curl -fL --retry 3 "$release-kernel-fix/kernel-arm64-virt-minimal.xz" -o "$work/kernel.xz"
(
  cd "$work" || exit 1
  shasum -a 256 -c - <<'EOF'
2004c5a2c70ed3487934f074a4a5595b45a491f86c86ab92e66df589a125adcc  disk.img.zst
f9e7772e26cec5a12c0e6a00e7d69cb60a06338735a516221b1e7866f7f0f434  kernel.xz
EOF
)
```

After both checks print `OK`, unpack the files. The preparation script boots a disposable copy of the disk to install the guest tools. The `--kernel` option selects the fixed kernel for preparation and for the resulting image.

```sh
zstd -d "$work/disk.img.zst" -o "$work/disk.img"
xz -dc "$work/kernel.xz" > "$work/kernel"
./images/puredarwin/prepare-base.sh \
  --img "$work/disk.img" \
  --kernel "$work/kernel" \
  --vmm "$PWD/result/libexec/nai/nai-vmm" \
  --agent "$PWD/result/libexec/nai/nai-agent" \
  --out-dir "$work/ctx"
naiv build -f images/puredarwin/Dockerfile --target minimal -t puredarwin:minimal "$work/ctx"
```

Continue with [`aloha`, snapshots and forks](../../README.md#run-aloha-on-puredarwin). If you also want the development image, reuse the same build context.

```sh
naiv build -f images/puredarwin/Dockerfile --target dev -t puredarwin:dev "$work/ctx"
```

Once you have built the images you want, the files in `$work` are no longer needed.

## Publish an image

Publishing is optional. Review the image contents and guest configuration first. To push the minimal image to GitHub Container Registry, sign in to the registry and set `GITHUB_NAMESPACE` to your lowercase account or organization name.

```sh
naiv image push puredarwin:minimal "ghcr.io/${GITHUB_NAMESPACE:?set your lowercase GitHub namespace}/puredarwin:minimal"
```

## Stock kernel and disk smoke test

On Apple Silicon, build and sign `nai-vmm` and extract `EFI/BOOT/kernel` from the same minimal image. The smoke test uses disposable root disk clones. It does not require the provisioned agent, a macOS guest image or any kernel patches.

```sh
python3 images/puredarwin/smoke.py --vmm /path/to/signed/nai-vmm \
  --img /path/to/arm64-virt-minimal.img --kernel /path/to/kernel
```

The script starts three HVF guests with two vCPUs each. Each checks Darwin, ext4 and the configured memory size over UART, then powers off. The first runs headless with 1 GiB. The other two use 4 GiB to exercise RAM on both sides of the DMA32 boundary. Both check that the guest publishes a 1024×768 framebuffer and that the host can capture a frame. The last guest also enables VirtIO GPU 2D via `virtio_gpu_2d: true` on the display device.

For the VirtIO GPU test, a separate read-only disk carries [scanout.c](scanout.c) compiled with clang. The program uses the stock IOVirtIOGPU framebuffer client to draw a gradient. Swift and AppKit sample the captured PNG to catch blank or stale output. The test prints the paths of the serial log, VMM log and screenshot. The minimal OCI target continues to declare no display devices.
