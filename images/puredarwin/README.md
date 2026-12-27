# PureDarwin arm64 Images for `nai`

100% open-source Darwin arm64 NaiVirt images (`DirectKernel` + `ext4`, zero Apple proprietary
binaries, zero `aux.img`/`ECID`, zero `unfree` hardware firmware) built natively with `nai build`
and suitable for public distribution on `ghcr.io` / Docker Hub.

## Quickstart (Zero macOS Image Prerequisite)

1. Download an official PureDarwin `arm64-virt-minimal` image (e.g. `v2026.12.1`) and decompress it.
2. Prepare the build context (`puredarwin-base.raw` + `kernel`) with `nai-agent` + `nai-netinit`:
   ```bash
   ./images/puredarwin/prepare-base.sh \
     --img /path/to/puredarwin-arm64-virt-minimal.img \
     --vmm /path/to/signed/nai-vmm \
     --agent /path/to/arm64/nai-agent \
     --out-dir /tmp/puredarwin-ctx
   ```
3. Build layered OverlayBD OCI images with `nai build`:
   ```bash
   nai build -f images/puredarwin/Dockerfile --target minimal -t puredarwin:minimal /tmp/puredarwin-ctx
   nai build -f images/puredarwin/Dockerfile --target dev     -t puredarwin:dev     /tmp/puredarwin-ctx
   ```
4. Run, exec, snapshot, fork, and push to `ghcr.io`:
   ```bash
   nai run -d --name pd1 puredarwin:minimal
   nai exec pd1 -- uname -a
   nai snapshot create pd1 pd-warm
   nai run -d --name pd-fork pd-warm
   nai image push puredarwin:minimal ghcr.io/nai-vm/puredarwin:minimal
   ```

## Stock kernel and disk smoke test

On Apple Silicon, build and sign `nai-vmm` and extract `EFI/BOOT/kernel` from the same minimal image. The smoke test uses disposable root disk clones. It does not require the provisioned agent, a macOS guest image or any kernel patches.

```sh
python3 images/puredarwin/smoke.py --vmm /path/to/signed/nai-vmm \
  --img /path/to/arm64-virt-minimal.img --kernel /path/to/kernel
```

The script starts three HVF guests with two vCPUs each. Each checks Darwin, ext4 and the configured memory size over UART, then powers off. The first runs headless with 1 GiB. The other two use 4 GiB to exercise RAM on both sides of the DMA32 boundary. Both check that the guest publishes a 1024×768 framebuffer and that the host can capture a frame. The last guest also enables VirtIO GPU 2D via `virtio_gpu_2d: true` on the display device.

For the VirtIO GPU test, a separate read-only disk carries [scanout.c](scanout.c) compiled with clang. The program uses the stock IOVirtIOGPU framebuffer client to draw a gradient. Swift and AppKit sample the captured PNG to catch blank or stale output. The test prints the paths of the serial log, VMM log and screenshot. The minimal OCI target continues to declare no display devices.
