#ifndef PYO_ANDROID_GUARD_H
#define PYO_ANDROID_GUARD_H

#include <stdint.h>
#include <stddef.h>

#define PYO_ANDROID_GUARD_DIGEST_SIZE 32u

/* One monotonic process-local generation is issued for every bound check. */
typedef struct pyo_android_guard_snapshot {
    uint32_t diagnostics;
    uint64_t generation;
} pyo_android_guard_snapshot;

enum pyo_android_guard_phase {
    PYO_ANDROID_GUARD_PHASE_OPEN = 1,
    PYO_ANDROID_GUARD_PHASE_LEASE = 2,
    PYO_ANDROID_GUARD_PHASE_SECTOR = 3,
    PYO_ANDROID_GUARD_PHASE_PRE_DISPATCH = 4,
    PYO_ANDROID_GUARD_PHASE_POST_DISPATCH = 5,
    PYO_ANDROID_GUARD_PHASE_PRE_RATCHET = 6
};

/* A bounded descriptor supplied by the authenticated build manifest. */
typedef struct pyo_android_guard_image {
    const char *path;
    const uint8_t *elf_digest;
    size_t elf_digest_size;
    uint64_t file_size;
    /* Optional identity values. Zero means "not supplied by the manifest". */
    uint64_t device;
    uint64_t inode;
    uint32_t mode;
} pyo_android_guard_image;

typedef struct pyo_android_guard_integrity_context {
    const uint8_t *manifest_digest;
    size_t manifest_digest_size;
    const pyo_android_guard_image *images;
    size_t image_count;
} pyo_android_guard_integrity_context;

typedef struct pyo_android_guard_integrity_result {
    uint32_t diagnostics;
    uint8_t digest[PYO_ANDROID_GUARD_DIGEST_SIZE];
    uint32_t images_discovered;
    uint32_t images_allowlisted;
    uint32_t executable_mappings;
    uint32_t elf_segments_checked;
    uint32_t executable_segments_checked;
    uint32_t loaded_images_checked;
} pyo_android_guard_integrity_result;

#ifdef __cplusplus
extern "C" {
#endif

/*
 * This module performs only local, process-scoped Android diagnostics.  It
 * does not contact a service, identify a device, or persist a user identity.
 */

enum pyo_android_guard_mode {
    PYO_ANDROID_GUARD_AUDIT = 0,
    PYO_ANDROID_GUARD_STRICT = 1
};

enum pyo_android_guard_diagnostic {
    PYO_ANDROID_GUARD_DIAG_NONE = 0u,
    PYO_ANDROID_GUARD_DIAG_TRACER_PID = 1u << 0,
    PYO_ANDROID_GUARD_DIAG_LD_PRELOAD = 1u << 1,
    PYO_ANDROID_GUARD_DIAG_MAPS_FRIDA = 1u << 2,
    PYO_ANDROID_GUARD_DIAG_MAPS_GUM = 1u << 3,
    PYO_ANDROID_GUARD_DIAG_MAPS_XPOSED = 1u << 4,
    PYO_ANDROID_GUARD_DIAG_MAPS_SUBSTRATE = 1u << 5,
    PYO_ANDROID_GUARD_DIAG_MAPS_ZYGISK = 1u << 6,
    PYO_ANDROID_GUARD_DIAG_MAPS_RIRU = 1u << 7,
    PYO_ANDROID_GUARD_DIAG_ELF_UNREADABLE = 1u << 8,
    PYO_ANDROID_GUARD_DIAG_EXECUTABLE_WRITABLE = 1u << 9,
    PYO_ANDROID_GUARD_DIAG_RWX_MAPPING = 1u << 10,
    PYO_ANDROID_GUARD_DIAG_UNKNOWN_IMAGE = 1u << 11,
    PYO_ANDROID_GUARD_DIAG_ENTRY_TRAMPOLINE = 1u << 12,
    PYO_ANDROID_GUARD_DIAG_DYNAMIC_LINK = 1u << 13,
    PYO_ANDROID_GUARD_DIAG_INVALID_CONTEXT = 1u << 14,
    PYO_ANDROID_GUARD_DIAG_STATUS_UNREADABLE = 1u << 28,
    PYO_ANDROID_GUARD_DIAG_MAPS_UNREADABLE = 1u << 29,
    PYO_ANDROID_GUARD_DIAG_INVALID_MODE = 1u << 30
};

/*
 * Collects all local diagnostics.  A non-zero result describes either a
 * detected condition or an inability to inspect a required procfs source.
 */
uint32_t pyo_android_guard_collect(void);

/*
 * Collects diagnostics and assigns a process-local generation.  The
 * generation is deliberately not a device or user identity; it only makes a
 * guard decision part of one authenticated runtime transaction.
 */
int pyo_android_guard_snapshot_check(
    enum pyo_android_guard_mode mode,
    pyo_android_guard_snapshot *snapshot_out);

/*
 * Applies audit/strict semantics to an already collected diagnostic mask.
 * This keeps policy evaluation independently testable and never suppresses
 * diagnostics: diagnostic_out receives the exact mask for every valid mode.
 */
int pyo_android_guard_evaluate(
    enum pyo_android_guard_mode mode,
    uint32_t diagnostics,
    uint32_t *diagnostic_out);

/*
 * Runs the guard in the selected mode and stores the full diagnostic mask in
 * diagnostic_out when it is non-NULL.
 *
 * Audit mode always returns 0 after collection so a caller can report the
 * diagnostic mask.  Strict mode returns 0 only for a clean collection and
 * returns -1 for every diagnostic, including unreadable required procfs data.
 * Invalid modes return -1 and include PYO_ANDROID_GUARD_DIAG_INVALID_MODE.
 */
int pyo_android_guard_check(
    enum pyo_android_guard_mode mode,
    uint32_t *diagnostic_out);

/* Performs bounded integrity checks for the authenticated image set.  A
 * NULL/empty context intentionally performs only generic local checks so old
 * Prefix/Sector fixtures retain their historical behavior. */
int pyo_android_guard_integrity_check(
    enum pyo_android_guard_mode mode,
    enum pyo_android_guard_phase phase,
    const pyo_android_guard_integrity_context *context,
    pyo_android_guard_integrity_result *result);

#ifdef __cplusplus
}
#endif

#endif
