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

The test boots a headless guest with 1 GiB RAM and two vCPUs, checks Darwin, ext4 and memory size over UART, then powers off.
