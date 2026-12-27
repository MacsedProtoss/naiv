# PureDarwin kernel patches

NaiVirt boots the upstream PureDarwin arm64-virt minimal kernel without any patches. The [stock-image smoke test](../../images/puredarwin/README.md) covers headless boot.

## Optional guest optimization

`0002-naios-hvc-reclaim.patch` adds free-page reporting and file-cache trimming to the guest. Build a separate kernel with this patch to use the naiOS memory reclaim protocol. Stock-kernel smoke tests do not verify HVC reclaim.

```sh
git -C /path/to/PureDarwin apply --check /path/to/nai/patches/puredarwin/0002-naios-hvc-reclaim.patch
```

## Build and verify

Tested with PureDarwin `111aea1a549e8a7df05f2bad6e38790393281016` and its corecrypto submodule. In a clean checkout with submodules initialized, apply only this patch and build the ARM64 VIRT debug collection.

```sh
git apply /path/to/nai/patches/puredarwin/0002-naios-hvc-reclaim.patch
# Include the new, untracked naios_vm_opt.h in the flake source.
nix build --no-write-lock-file "path:$PWD#kc.arm64.virt.debug"
cp result/kernel /path/to/separate-build-context/kernel
```

Use the [minimal image recipe](../../images/puredarwin/README.md) with a separate tag and append these arguments to the existing boot arguments in a copy of the Dockerfile.

```text
naios.free_masks=1 naios.free_page_report=1 naios.free_masks_lifo=1 naios.file_cache_max_mb=128
```

Cold boot with `--headless --cpus 2 --memory 1G --memory-reclaim hvc`. Look for `free_page_report=1 hvc_ready=1` on UART. Write a unique pattern across 256 MiB of anonymous guest memory and snapshot while the allocation is live. Restore in a new VM, verify the pattern and unmap it. Repeat the allocation and release after restore to exercise private CoW pages.

Compare VMM control socket `status` fields `memory_reclaim.hvc_calls` and `memory_reclaim.reclaimed_private_bytes` before and several seconds after release. Both are cumulative per VMM process. Measure physical footprint separately with `vmmap -summary <pid>`. macOS can keep reusable pages resident, so RSS may stay high.

## Incremental XNU development on Apple Silicon

Use [tools/build-kc.sh](https://github.com/nai-virt/PureDarwin/blob/feat/incremental-kernel-build/tools/build-kc.sh) from the PureDarwin fork. Keep the patched checkout and its matching Nix result together. From a clone of the fork, run the following after each edit.

```sh
git switch feat/incremental-kernel-build
pd=/path/to/patched-PureDarwin
tools/build-kc.sh "$pd" "$pd/result" "$HOME/pd-kernel-build"
```

Use `$HOME/pd-kernel-build/kernel` for the [smoke test](../../images/puredarwin/README.md). Changing `vm_resident.c` should recompile that file alone. Changing `naios_vm_opt.h` should also recompile `vm_pageout.c` once generated headers have stabilized.
