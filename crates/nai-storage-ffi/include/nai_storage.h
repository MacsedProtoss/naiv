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
    /** Colon-separated local `.obd` layer paths, or an `oci://` / `oci+http://` reference. */
    const char *layers;
    /** Writable COW upper directory (ignored when `read_only != 0`). */
    const char *upper_dir;
    /** Local cache directory for `oci://` layers (required when `layers` is an OCI URI). */
    const char *cache_dir;
    /** Virtual disk capacity in bytes (0 = auto-probe; ignored for `oci://` layers). */
    uint64_t virtual_size;
    /** Non-zero to open read-only. */
    int read_only;
} NaiStorageConfig;

NaiStorageHandle *nai_storage_open(const NaiStorageConfig *cfg);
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
