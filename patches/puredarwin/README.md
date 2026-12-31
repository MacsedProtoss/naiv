# PureDarwin kernel patches

NaiVirt boots the upstream PureDarwin arm64-virt minimal kernel without any patches. The [stock-image smoke test](../../images/puredarwin/README.md) covers headless boot.

## Optional guest optimization

`0002-naios-hvc-reclaim.patch` adds free-page reporting and file-cache trimming to the guest. Build a separate kernel with this patch to use the naiOS memory reclaim protocol. Stock-kernel smoke tests do not verify HVC reclaim.

## Origin and license

On 2026-12-21, maniacata ([ManiaciaChao](https://github.com/ManiaciaChao)) ported the naiOS VM changes to PureDarwin and enabled the optimization switches for `QEMUVIRT`. Keeping this as an optional patch lets the stock image track upstream PureDarwin independently.

The port takes only `osfmk/vm/naios_vm_opt.h`, `vm_pageout.c` and `vm_resident.c` from the changes to the [XNU 12377.121.6 baseline](https://github.com/nai-virt/xnu/commit/c703e9454503c23c1d34f470deed9db2837bd41d).

| Date | Source commit | Change |
|---|---|---|
| 2026-12-14 | [0d1bc80](https://github.com/nai-virt/xnu/commit/0d1bc808e6b645d6360f39f4303e09e39835bf92) | Limit the file cache |
| 2026-12-14 | [dd52458](https://github.com/nai-virt/xnu/commit/dd5245847d4552696bf3f1e81cc749c5deab4344) | Report free pages over HVC |
| 2026-12-19 | [6cb21bf](https://github.com/nai-virt/xnu/commit/6cb21bf7a40b7c3e8e2a2bb791355f30ec28aff4) | Add LIFO reuse and the VM optimization switch |
| 2026-12-20 | [bf92395](https://github.com/nai-virt/xnu/commit/bf92395e8506d919b0b6c6f70b89225ca14ab743) | Register the free-page bitmap |

The [patch](0002-naios-hvc-reclaim.patch) and its XNU modifications are distributed under the [Apple Public Source License 2.0](APSL-2.0.txt). Retain the upstream copyright and license notices and the dated change notices in the patched files.

## Check the patch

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
