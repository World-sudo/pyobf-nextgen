#ifndef PYO_SECTOR_CORE_H
#define PYO_SECTOR_CORE_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(PYO_SECTOR_BUILD_DLL)
#define PYO_SECTOR_API __declspec(dllexport)
#elif defined(__GNUC__) && defined(PYO_SECTOR_BUILD_DLL)
#define PYO_SECTOR_API __attribute__((visibility("default")))
#else
#define PYO_SECTOR_API
#endif

typedef struct pyo_sector_reader pyo_sector_reader;
typedef struct pyo_sector_function_lease pyo_sector_function_lease;

enum pyo_sector_record_kind {
    PYO_SECTOR_KIND_MODULE = 0,
    PYO_SECTOR_KIND_RESOURCE = 1,
    PYO_SECTOR_KIND_FUNCTION = 2,
    PYO_SECTOR_KIND_AOT_METADATA = 3,
    PYO_SECTOR_KIND_CYTHON_METADATA = 4
};

/*
 * pyo_sector_acquire_bound() result values.  The fine-grained negative
 * values are consumed only by the Android gate when producing an explicit
 * audit artifact.  A strict gate deliberately maps them back to its generic
 * fail-closed result before they reach Python.
 */
enum pyo_sector_bound_acquire_status {
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_STATE = -1,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_CATALOG = -2,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_RECORD = -3,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_KIND = -4,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_DECRYPT = -5,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE = -6,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_TICKET = -7,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_ROUTE = -8,
    PYO_SECTOR_BOUND_ACQUIRE_ERROR_IR = -9,
    PYO_SECTOR_BOUND_ACQUIRE_NOT_FOUND = 1
};

PYO_SECTOR_API pyo_sector_reader *pyo_sector_open_file(
    const char *path, uint64_t offset, uint64_t blob_size,
    const uint8_t project_token[32],
    uint8_t expected_target,
    uint8_t expected_profile);

PYO_SECTOR_API int pyo_sector_read_named(
    pyo_sector_reader *reader,
    uint8_t kind,
    const uint8_t *name, size_t name_size,
    uint8_t **plain_out, size_t *plain_size_out,
    uint8_t *flags_out);

PYO_SECTOR_API int pyo_sector_execute_named(
    pyo_sector_reader *reader,
    const uint8_t *name, size_t name_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out);

/*
 * Execute a native-function record that is bound to one protected module.
 *
 * New IR v2 records are carried in a small authenticated record envelope
 * containing a 32-byte module ticket.  The ticket is produced only after the
 * module seal is known, is supplied by that module's private facade bridge,
 * and is compared here before the encrypted IR is handed to the executor.
 * The original execute_named entry point remains for legacy PYOFIR1 records.
 */
PYO_SECTOR_API int pyo_sector_execute_bound(
    pyo_sector_reader *reader,
    const uint8_t *name, size_t name_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out);

/*
 * Authenticated function-record lease for an external native transaction.
 *
 * This is intentionally narrower than read_named(): acquire verifies the
 * encrypted kind-2 envelope, route, ticket, and PYOFIR2 marker, but does not
 * execute or ratchet the record.  The caller can expose only the canonical
 * IR to a linked AOT runtime, then commit exactly once after that transaction
 * succeeds.  Releasing an uncommitted lease wipes its plaintext and leaves
 * the record epoch unchanged.
 */
PYO_SECTOR_API int pyo_sector_acquire_bound(
    pyo_sector_reader *reader,
    const uint8_t *name, size_t name_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    pyo_sector_function_lease **lease_out);
PYO_SECTOR_API const uint8_t *pyo_sector_lease_program(
    const pyo_sector_function_lease *lease, size_t *program_size_out);
/* Optional PYOFNC3/PYOFNC4/PYOFNC5 module binding. */
PYO_SECTOR_API const uint8_t *pyo_sector_lease_module_binding(
    const pyo_sector_function_lease *lease, size_t *binding_size_out);
/* PYOFNC4/PYOFNC5 expose an authenticated function id. */
PYO_SECTOR_API const uint8_t *pyo_sector_lease_function_id(
    const pyo_sector_function_lease *lease);
/* Backend values are IR=2, AOT=3, Cython=4, and private VM=5. */
PYO_SECTOR_API uint8_t pyo_sector_lease_backend(
    const pyo_sector_function_lease *lease);
/* PYOFNC5-only authenticated backend binding; legacy envelopes return NULL. */
PYO_SECTOR_API const uint8_t *pyo_sector_lease_backend_binding(
    const pyo_sector_function_lease *lease);
PYO_SECTOR_API int pyo_sector_commit_bound(pyo_sector_function_lease *lease);
PYO_SECTOR_API void pyo_sector_release_bound(pyo_sector_function_lease *lease);

PYO_SECTOR_API int pyo_sector_record_exists(
    pyo_sector_reader *reader,
    uint8_t kind,
    const uint8_t *name, size_t name_size,
    uint8_t *flags_out);

/* Kinds 3 and 4 are visible only through this metadata-specific surface. */
PYO_SECTOR_API int pyo_sector_read_metadata(
    pyo_sector_reader *reader,
    uint8_t kind,
    const uint8_t *name, size_t name_size,
    uint8_t **plain_out, size_t *plain_size_out);

PYO_SECTOR_API int pyo_sector_metadata_exists(
    pyo_sector_reader *reader,
    uint8_t kind,
    const uint8_t *name, size_t name_size);

PYO_SECTOR_API int pyo_sector_children(
    pyo_sector_reader *reader,
    uint8_t kind,
    const uint8_t *prefix, size_t prefix_size,
    uint8_t **children_out, size_t *children_size_out);

PYO_SECTOR_API void pyo_sector_free_buffer(uint8_t *buffer, size_t size);
PYO_SECTOR_API void pyo_sector_close(pyo_sector_reader *reader);
PYO_SECTOR_API uint32_t pyo_sector_abi_version(void);

#endif
