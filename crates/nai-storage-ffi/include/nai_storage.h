#ifndef NAI_STORAGE_H
#define NAI_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Opaque thread-safe OverlayBD block storage handle.
 * Concurrent `read`/`write`/`discard`/`flush` calls across threads are safe;
 * the caller must ensure no I/O calls are in flight when calling `nai_storage_close`.
 */
typedef struct NaiStorageHandle NaiStorageHandle;

typedef struct NaiStorageConfig {
    /**
     * Ordered lower layer stack (bottom -> top).
     *
     * Accepted formats:
     * - Colon-separated local `.obd` file paths (`base.obd:delta.obd`).
     * - A single remote URI (`oci://`, `oci+http://`, `s3://`, `oss://`, `http://`, `https://`).
     * - Comma- or newline-separated mixed local + remote layer specs
     *   (`/local/base.obd,https://example.com/delta.obd`).
     *
     * For local paths or remote URIs containing commas or colons, prefer
     * `NaiStorageConfigEx::layer_specs` / `layer_count`.
     */
    const char *layers;
    /** Writable COW upper directory (ignored when `read_only != 0`). */
    const char *upper_dir;
    /** Local cache directory for in-process remote layers (optional when using `nai-storaged`). */
    const char *cache_dir;
    /** Virtual disk capacity in bytes (0 = auto-probe; ignored for remote/daemon layers). */
    uint64_t virtual_size;
    /** Non-zero to open read-only. */
    int read_only;
} NaiStorageConfig;

/**
 * Extended configuration for `nai_storage_open_ex`, adding explicit node-level
 * `nai-storaged` (`SplitDaemon`) attachment, delimiter-free `layer_specs`, and
 * `device_key` boot-storm QoS coordination.
 *
 * Prefix-length ABI versioning:
 * Callers must set `struct_size = sizeof(NaiStorageConfigEx)` (or the size of
 * an older prefix struct containing at least `struct_size` through `require_daemon`).
 * `nai_storage_open_ex` reads `struct_size` before dereferencing trailing fields
 * and only accesses optional fields covered by `struct_size`.
 */
typedef struct NaiStorageConfigEx {
    /** Must be set to `sizeof(NaiStorageConfigEx)` (or an older prefix size). */
    size_t struct_size;
    /** Base storage configuration. */
    NaiStorageConfig base;
    /**
     * Optional Unix domain socket path for a node-level `nai-storaged` daemon.
     * When NULL or empty, falls back to the `NAI_STORAGED_SOCK` environment variable.
     */
    const char *storaged_sock;
    /**
     * When non-zero (or when `NAI_STORAGED_REQUIRED=1`), fail instead of falling back
     * to in-process remote/local opening if `nai-storaged` is unavailable.
     */
    int require_daemon;
    /**
     * Optional explicit array of ordered lower layer specs (bottom -> top).
     * When `layer_count > 0`, this array takes precedence over `base.layers` and
     * performs no delimiter splitting (safe for paths/URLs containing `,` or `:`).
     */
    const char *const *layer_specs;
    /** Number of entries in `layer_specs` (0 = use `base.layers`). */
    size_t layer_count;
    /**
     * Optional VM / device key (e.g. `vm_id`) passed to `nai-storaged` so its
     * boot-storm download gate defers background prefetch until
     * `nai_storage_notify_vm_ready(storaged_sock, device_key)` is called.
     */
    const char *device_key;
} NaiStorageConfigEx;

/**
 * Open a storage handle using `NaiStorageConfig`.
 * Honors `NAI_STORAGED_SOCK` and `NAI_STORAGED_REQUIRED` environment variables for
 * automatic node-level `nai-storaged` attachment on remote layer stacks.
 */
NaiStorageHandle *nai_storage_open(const NaiStorageConfig *cfg);

/**
 * Open a storage handle with extended options (`storaged_sock`, `require_daemon`,
 * `layer_specs`/`layer_count`, `device_key`).
 */
NaiStorageHandle *nai_storage_open_ex(const NaiStorageConfigEx *cfg);

/**
 * Notify a running `nai-storaged` daemon that VM `device_key` has finished booting,
 * releasing held background layer prefetch tasks for that device.
 *
 * When `storaged_sock` is NULL or empty, falls back to `NAI_STORAGED_SOCK`.
 * Returns 0 on success, -1 on failure (with details in `nai_storage_last_error()`).
 */
int32_t nai_storage_notify_vm_ready(const char *storaged_sock, const char *device_key);

uint64_t nai_storage_capacity_bytes(const NaiStorageHandle *h);
int32_t nai_storage_read(const NaiStorageHandle *h, uint64_t offset, uint8_t *buf, size_t len);
int32_t nai_storage_write(const NaiStorageHandle *h, uint64_t offset, const uint8_t *buf, size_t len);
int32_t nai_storage_discard(const NaiStorageHandle *h, uint64_t offset, size_t len);
int32_t nai_storage_flush(const NaiStorageHandle *h);
void nai_storage_close(NaiStorageHandle *h);

/**
 * Return the last error recorded on the calling thread, or NULL if the last call succeeded.
 * The returned pointer remains valid until the next `nai_storage_*` call on the same thread.
 */
const char *nai_storage_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* NAI_STORAGE_H */
