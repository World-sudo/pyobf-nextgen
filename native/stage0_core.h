#ifndef PYO_STAGE0_CORE_H
#define PYO_STAGE0_CORE_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(PYO_SECTOR_BUILD_DLL)
#define PYO_STAGE0_API __declspec(dllexport)
#elif defined(__GNUC__) && defined(PYO_SECTOR_BUILD_DLL)
#define PYO_STAGE0_API __attribute__((visibility("default")))
#else
#define PYO_STAGE0_API
#endif

PYO_STAGE0_API int pyo_stage0_unlock_file(
    const char *source_path, uint64_t cipher_offset, uint64_t cipher_size,
    const char *destination_path,
    const uint8_t nonce[24], const uint8_t tag[16],
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    const uint8_t marker[16], uint32_t variant_word,
    const uint8_t expected_cipher_digest[32]);

/*
 * Prefix V5 opener.  Stage0 owns the complete V5 descriptor table and
 * header authentication; Python can request only a named payload kind.
 * Returns zero when staged, one only when optional kinds 4/5 are absent,
 * and a negative value on every malformed, authentication, or I/O failure.
 */
PYO_STAGE0_API int pyo_stage0_unlock_v5_prefix_section_file(
    const char *source_path, uint64_t prefix_offset,
    const char *destination_path, uint8_t requested_kind,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint64_t *raw_size_out);

/*
 * Prefix V6 keeps a dynamically sized, authenticated descriptor table in
 * stage0. Opening a context authenticates the complete container and every
 * ciphertext digest, but does not decrypt any non-bootstrap section.
 */
typedef struct pyo_stage0_v6_prefix_context pyo_stage0_v6_prefix_context;

typedef struct pyo_stage0_v6_section_info {
    uint8_t kind;
    uint8_t flags;
    uint8_t codec;
    uint8_t reserved;
    uint32_t ordinal;
    uint64_t raw_size;
    uint64_t packed_size;
    uint64_t cipher_size;
    uint8_t raw_digest[32];
    uint8_t packed_digest[32];
    uint8_t cipher_digest[32];
    uint8_t island_id[16];
} pyo_stage0_v6_section_info;

PYO_STAGE0_API int pyo_stage0_v6_prefix_open(
    const char *source_path, uint64_t prefix_offset,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, pyo_stage0_v6_prefix_context **context_out);
PYO_STAGE0_API uint32_t pyo_stage0_v6_prefix_section_count(
    const pyo_stage0_v6_prefix_context *context);
PYO_STAGE0_API int pyo_stage0_v6_prefix_section_info(
    const pyo_stage0_v6_prefix_context *context, uint32_t ordinal,
    pyo_stage0_v6_section_info *info_out);
PYO_STAGE0_API int pyo_stage0_v6_prefix_unlock_memory(
    const pyo_stage0_v6_prefix_context *context, uint32_t ordinal,
    uint8_t **plain_out, size_t *plain_size_out);
PYO_STAGE0_API int pyo_stage0_v6_prefix_unlock_file(
    const pyo_stage0_v6_prefix_context *context, uint32_t ordinal,
    const char *destination_path, uint64_t *raw_size_out);
PYO_STAGE0_API void pyo_stage0_v6_prefix_free_buffer(
    uint8_t *buffer, size_t size);
PYO_STAGE0_API void pyo_stage0_v6_prefix_close(
    pyo_stage0_v6_prefix_context *context);

PYO_STAGE0_API int pyo_stage0_unlock_v6_prefix_section_file(
    const char *source_path, uint64_t prefix_offset,
    const char *destination_path, uint32_t requested_ordinal,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint64_t *raw_size_out);

typedef struct pyo_stage0_gate_context pyo_stage0_gate_context;

#define PYO_STAGE0_GATE_LEASE_SIZE 64u

PYO_STAGE0_API int pyo_stage0_gate_open(
    const char *cache_root,
    const char *reader_path,
    const uint8_t reader_digest[32], uint64_t reader_size,
    const char *sector_path, uint64_t sector_offset, uint64_t sector_size,
    const uint8_t sector_digest[32],
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word,
    const char *aot_path, const uint8_t aot_digest[32],
    const uint8_t aot_manifest_digest[32], uint64_t aot_size,
    uint32_t aot_guard_mode,
    const char *cython_path, const uint8_t cython_digest[32],
    uint64_t cython_size, const char *cython_init_symbol,
    const uint8_t cython_manifest_digest[32],
    pyo_stage0_gate_context **context_out);

/*
 * Android Prefix V5 fast path.  The clear stage0 image owns parsing,
 * authentication, decrypting, staging, loading, and eventual removal of all
 * non-bootstrap payloads.  Python supplies only the single-file location and
 * authenticated release context; it never receives payload plaintext.
 */
PYO_STAGE0_API int pyo_stage0_gate_open_v5_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    const char *cython_init_symbol,
    const uint8_t aot_manifest_digest[32],
    const uint8_t cython_manifest_digest[32],
    pyo_stage0_gate_context **context_out);

/*
 * Prefix V6 gate-owned opener.  It authenticates the complete dynamic
 * descriptor table, stages only the reader and Sector graph at startup, and
 * retains the encrypted native island sections for first-use loading.
 */
PYO_STAGE0_API int pyo_stage0_gate_open_v6_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    pyo_stage0_gate_context **context_out);

PYO_STAGE0_API int pyo_stage0_gate_read(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *name, size_t name_size,
    uint8_t **plain_out, size_t *plain_size_out, uint8_t *flags_out);
PYO_STAGE0_API int pyo_stage0_gate_exists(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *name, size_t name_size, uint8_t *flags_out);
PYO_STAGE0_API int pyo_stage0_gate_children(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *prefix, size_t prefix_size,
    uint8_t **children_out, size_t *children_size_out);
PYO_STAGE0_API int pyo_stage0_gate_execute(
    pyo_stage0_gate_context *context,
    const uint8_t *route, size_t route_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out);
PYO_STAGE0_API int pyo_stage0_gate_issue_lease(
    pyo_stage0_gate_context *context, uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    uint8_t lease_out[PYO_STAGE0_GATE_LEASE_SIZE]);
PYO_STAGE0_API int pyo_stage0_gate_execute_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
    uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out);
PYO_STAGE0_API int pyo_stage0_gate_execute_aot_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out);
PYO_STAGE0_API int pyo_stage0_gate_execute_cython_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
     const uint8_t *arguments, size_t arguments_size,
     uint8_t **result_out, size_t *result_size_out);
PYO_STAGE0_API int pyo_stage0_gate_execute_vm_bound(
     pyo_stage0_gate_context *context,
     const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
     const uint8_t function_id[16],
     const uint8_t *route, size_t route_size,
     const uint8_t *module_ticket, size_t module_ticket_size,
     uint64_t transaction_epoch,
     const uint8_t *arguments, size_t arguments_size,
     uint8_t **result_out, size_t *result_size_out);
/*
 * V6 Cython loading is split across the gate and CPython's standard
 * ExtensionFileLoader.  The gate stages and authenticates the island, while
 * Python performs the PEP 489 module initialization and then asks the gate to
 * bind only the narrow transaction ABI.
 */
PYO_STAGE0_API int pyo_stage0_gate_prepare_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t function_id[16],
    char *module_name_out, size_t module_name_capacity,
    char *path_out, size_t path_capacity,
    uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE]);
PYO_STAGE0_API int pyo_stage0_gate_bind_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE],
    size_t import_lease_size);
PYO_STAGE0_API int pyo_stage0_gate_abort_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE],
    size_t import_lease_size);
PYO_STAGE0_API void pyo_stage0_gate_free(
    pyo_stage0_gate_context *context, uint8_t *buffer, size_t size);
PYO_STAGE0_API int pyo_stage0_gate_close(pyo_stage0_gate_context *context);

PYO_STAGE0_API uint32_t pyo_stage0_abi_version(void);
PYO_STAGE0_API uint32_t pyo_stage0_variant_word(void);

#endif
