#ifndef PYO_AOT_RUNTIME_H
#define PYO_AOT_RUNTIME_H

/*
 * Android AOT typed-runtime ABI.
 *
 * This header is intentionally independent from the Sector reader ABI.  The
 * generated Android AOT translation unit contains the control-flow graph for
 * every function, while this runtime owns only authenticated typed values,
 * budgets, and the public callback-backed record boundary.
 */

#include <stddef.h>
#include <stdint.h>

#include "android_guard.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__)
# define PYO_AOT_API __attribute__((visibility("default")))
# define PYO_AOT_LOCAL __attribute__((visibility("hidden")))
#else
# define PYO_AOT_API
# define PYO_AOT_LOCAL
#endif

#define PYO_ANDROID_AOT_ABI_VERSION UINT32_C(0x00010000)
#define PYO_ANDROID_AOT_API_LEVEL UINT32_C(24)
#ifndef PYO_ANDROID_AOT_VARIANT_WORD
/* A release adapter may supply its build-specific non-zero variant word. */
# define PYO_ANDROID_AOT_VARIANT_WORD UINT32_C(0)
#endif
#define PYO_ANDROID_AOT_FUNCTION_ID_SIZE 16u
#define PYO_ANDROID_AOT_TICKET_SIZE 32u
#define PYO_ANDROID_AOT_DIGEST_SIZE PYO_ANDROID_GUARD_DIGEST_SIZE

enum pyo_android_aot_status {
    PYO_ANDROID_AOT_OK = 0,
    PYO_ANDROID_AOT_ERROR_ARGUMENT = -1,
    PYO_ANDROID_AOT_ERROR_RECORD = -2,
    PYO_ANDROID_AOT_ERROR_EXECUTION = -3,
    PYO_ANDROID_AOT_ERROR_BUSY = -4,
    PYO_ANDROID_AOT_ERROR_GUARD = -5,
    /* Audit-only record checkpoints. Strict mode maps each back to -2. */
    PYO_ANDROID_AOT_AUDIT_RECORD_BINDING = -20,
    PYO_ANDROID_AOT_AUDIT_RECORD_ACQUIRE = -21,
    PYO_ANDROID_AOT_AUDIT_RECORD_METADATA = -22,
    PYO_ANDROID_AOT_AUDIT_RECORD_STRUCTURE = -23,
    PYO_ANDROID_AOT_AUDIT_RECORD_DISPATCH = -24,
    /*
     * Gate-provided acquire diagnostics. These are valid only while an
     * audit artifact is executing a metadata-bound AOT transaction.
     */
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_GATE_STATE = -25,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR = -26,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_LEASE = -27,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_FUNCTION_ID = -28,
    /* Fine-grained Sector acquire diagnostics for audit artifacts only. */
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_STATE = -29,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_NOT_FOUND = -30,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_CATALOG = -31,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_RECORD = -32,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_KIND = -33,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_DECRYPT = -34,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_ENVELOPE = -35,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_TICKET = -36,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_ROUTE = -37,
    PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_IR = -38,
    /* Audit-only execution checkpoints. Strict mode still reports -3. */
    PYO_ANDROID_AOT_AUDIT_EXECUTION_DISPATCH = -39,
    PYO_ANDROID_AOT_AUDIT_EXECUTION_RESULT = -40,
    PYO_ANDROID_AOT_AUDIT_EXECUTION_COMMIT = -41
};

#define PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND UINT32_C(0x00000001)
#define PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND UINT32_C(0x00000002)

enum pyo_android_aot_guard_event {
    PYO_ANDROID_AOT_GUARD_EVENT_OPEN = 1,
    PYO_ANDROID_AOT_GUARD_EVENT_EXECUTE = 2
};

enum pyo_aot_value_tag {
    PYO_AOT_VALUE_NONE = 0,
    PYO_AOT_VALUE_BOOL = 1,
    PYO_AOT_VALUE_INT = 2,
    PYO_AOT_VALUE_TEXT = 3,
    PYO_AOT_VALUE_BYTES = 4
};

/*
 * This is layout-compatible with the private typedef emitted by
 * packaging/android_aot.py.  Generated translation units intentionally do
 * not include this header so they cannot accidentally publish the runtime
 * helpers as part of their public surface.
 */
typedef struct pyo_aot_entry {
    const uint8_t *function_id;
    const uint8_t *route_digest;
    const uint8_t *ir_sha256;
    const uint8_t *module_binding_sha256;
    const uint8_t *argument_types;
    const uint8_t *capability_ids;
    uint32_t line;
    uint32_t max_steps;
    uint32_t max_value_bytes;
    uint16_t argument_count;
    uint16_t capability_count;
    uint8_t return_type;
} pyo_aot_entry;

typedef struct pyo_aot_context pyo_aot_context;
typedef struct pyo_aot_static_state pyo_aot_static_state;

/*
 * The record provider is the authentication boundary.  It receives an
 * unmodified route/ticket pair and must return the single authenticated AOT
 * record selected by that pair.  The runtime re-checks every field below
 * against generated metadata before using it.
 *
 * ``ir`` is the canonical standalone PYOFIR2 program.  ``module_binding``
 * may be empty (and then its pointer may be NULL).  The ticket must always
 * be exactly 32 bytes.  All returned storage remains valid until ``release``
 * is called for this record.
 */
typedef struct pyo_aot_record {
    uint8_t function_id[PYO_ANDROID_AOT_FUNCTION_ID_SIZE];
    const uint8_t *module_ticket;
    size_t module_ticket_size;
    const uint8_t *module_binding;
    size_t module_binding_size;
    const uint8_t *ir;
    size_t ir_size;
    /* Optional v2 binding metadata.  Legacy providers leave these empty. */
    const uint8_t *record_digest;
    size_t record_digest_size;
    const uint8_t *manifest_digest;
    size_t manifest_digest_size;
    const uint8_t *image_digest;
    size_t image_digest_size;
    /* Optional authenticated transaction AD supplied by a metadata provider. */
    const uint8_t *transaction_ad;
    size_t transaction_ad_size;
} pyo_aot_record;

/*
 * Binding material made available to an extended record provider.  All
 * pointed-to buffers remain owned by the runtime and are valid only for the
 * acquire callback.  The structure is additive; legacy providers continue
 * to receive the original acquire signature.
 */
typedef struct pyo_aot_binding_input {
    const uint8_t *function_id;
    const uint8_t *route;
    size_t route_size;
    const uint8_t *route_digest;
    const uint8_t *module_ticket;
    size_t module_ticket_size;
    uint64_t guard_generation;
    uint32_t guard_diagnostics;
    /* Open/execute context AD, valid only during acquire_bound. */
    const uint8_t *context_ad;
} pyo_aot_binding_input;

typedef int (*pyo_aot_record_acquire_fn)(
    void *user,
    const uint8_t function_id[PYO_ANDROID_AOT_FUNCTION_ID_SIZE],
    const uint8_t *route,
    size_t route_size,
    const uint8_t *module_ticket,
    size_t module_ticket_size,
    pyo_aot_record *record_out);

typedef int (*pyo_aot_record_acquire_bound_fn)(
    void *user,
    const pyo_aot_binding_input *binding,
    pyo_aot_record *record_out);

typedef void (*pyo_aot_record_release_fn)(void *user, pyo_aot_record *record);

/* Called only after the generated transaction has produced a valid result. */
typedef int (*pyo_aot_record_commit_fn)(void *user, pyo_aot_record *record);

/*
 * Reports every bound guard decision.  ``accepted`` is one for audit results
 * and clean strict results, and zero when strict mode rejects diagnostics.
 * The callback is observational and its return value cannot alter policy.
 */
typedef void (*pyo_aot_guard_report_fn)(
    void *user,
    uint32_t event,
    uint32_t mode,
    uint32_t diagnostics,
    int accepted);

/*
 * ``acquire`` returns zero only after it has populated one leased record;
 * any non-zero return rejects the request.  ``release`` is called exactly
 * once for each successfully acquired record, including a record which later
 * fails the runtime's independent metadata checks.
 *
 * Legacy callers may pass PYO_ANDROID_AOT_OPEN_CONFIG_V1_SIZE with zero flags.
 * Guard-aware callers pass the full structure, set only
 * PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND, select audit/strict, and provide at
 * least one observable sink.  ``guard_diagnostics_out`` must remain valid
 * until close; it and ``guard_report`` receive the open and every execute
 * decision.  Audit records diagnostics and continues.  Strict rejects any
 * non-zero diagnostics.  ``max_temporary_bytes`` is retained as authenticated
 * ABI metadata and is ignored by the V5 runtime.  Temporary storage is
 * instead bounded by checked ``size_t`` arithmetic, allocator failure, and
 * process/OS limits.  The context serializes calls; an overlapping execute or close returns
 * PYO_ANDROID_AOT_ERROR_BUSY.
 */
typedef struct pyo_android_aot_open_config {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint32_t max_temporary_bytes;
    void *user;
    pyo_aot_record_acquire_fn acquire;
    pyo_aot_record_release_fn release;
    uint32_t guard_mode;
    uint32_t *guard_diagnostics_out;
    pyo_aot_guard_report_fn guard_report;
    /* Optional expected digests used by PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND. */
    const uint8_t *module_binding_sha256;
    size_t module_binding_sha256_size;
    const uint8_t *manifest_digest;
    size_t manifest_digest_size;
    const uint8_t *image_digest;
    size_t image_digest_size;
    uint64_t *guard_generation_out;
    pyo_aot_record_acquire_bound_fn acquire_bound;
    pyo_aot_record_commit_fn commit;
} pyo_android_aot_open_config;

#define PYO_ANDROID_AOT_OPEN_CONFIG_V1_SIZE \
    ((uint32_t)offsetof(pyo_android_aot_open_config, guard_mode))
#define PYO_ANDROID_AOT_OPEN_CONFIG_LEGACY_FULL_SIZE \
    ((uint32_t)offsetof(pyo_android_aot_open_config, module_binding_sha256))
#define PYO_ANDROID_AOT_OPEN_CONFIG_V2_SIZE \
    ((uint32_t)offsetof(pyo_android_aot_open_config, commit))
#define PYO_ANDROID_AOT_OPEN_CONFIG_V3_SIZE ((uint32_t)sizeof(pyo_android_aot_open_config))

/* Only these six pyo_android_aot_* functions are public ELF ABI. */
PYO_AOT_API uint32_t pyo_android_aot_abi(void);
PYO_AOT_API int pyo_android_aot_open(
    const pyo_android_aot_open_config *config,
    pyo_aot_context **context_out);
PYO_AOT_API int pyo_android_aot_execute_bound(
    pyo_aot_context *context,
    const uint8_t function_id[PYO_ANDROID_AOT_FUNCTION_ID_SIZE],
    const uint8_t *route,
    size_t route_size,
    const uint8_t *module_ticket,
    size_t module_ticket_size,
    const uint8_t *arguments,
    size_t arguments_size,
    uint8_t **result_out,
    size_t *result_size_out);
PYO_AOT_API int pyo_android_aot_close(pyo_aot_context *context);
PYO_AOT_API uint32_t pyo_android_aot_variant(void);
/* Release an output returned by pyo_android_aot_execute_bound(). */
PYO_AOT_API void pyo_android_aot_free(uint8_t *buffer, size_t size);

/* Hidden implementation entry points used solely by aot_android.c. */
PYO_AOT_LOCAL uint32_t pyo_aot_runtime_abi(void);
PYO_AOT_LOCAL int pyo_aot_runtime_open(
    const pyo_android_aot_open_config *config,
    pyo_aot_context **context_out);
PYO_AOT_LOCAL int pyo_aot_runtime_execute_bound(
    pyo_aot_context *context,
    const uint8_t function_id[PYO_ANDROID_AOT_FUNCTION_ID_SIZE],
    const uint8_t *route,
    size_t route_size,
    const uint8_t *module_ticket,
    size_t module_ticket_size,
    const uint8_t *arguments,
    size_t arguments_size,
    uint8_t **result_out,
    size_t *result_size_out);
PYO_AOT_LOCAL int pyo_aot_runtime_close(pyo_aot_context *context);

/* Canonical binding digests for extended record providers and gate adapters. */
PYO_AOT_LOCAL int pyo_android_aot_compute_context_ad(
    const pyo_aot_binding_input *binding,
    uint8_t output[PYO_ANDROID_AOT_DIGEST_SIZE]);
PYO_AOT_LOCAL int pyo_android_aot_compute_record_digest(
    const pyo_aot_binding_input *binding,
    const pyo_aot_record *record,
    uint8_t output[PYO_ANDROID_AOT_DIGEST_SIZE]);
PYO_AOT_LOCAL int pyo_android_aot_compute_transaction_ad(
    const pyo_aot_binding_input *binding,
    const pyo_aot_record *record,
    uint8_t output[PYO_ANDROID_AOT_DIGEST_SIZE]);

/*
 * Hidden direct-C CFG helpers.  android_aot.py emits one C label per IR
 * instruction and calls these helpers; none of them accepts a PC or an IR
 * instruction stream.
 */
PYO_AOT_LOCAL int pyo_aot_runtime_ct_equal(
    const uint8_t *left, const uint8_t *right, size_t size);
PYO_AOT_LOCAL int pyo_aot_static_begin(
    pyo_aot_context *context,
    const pyo_aot_entry *entry,
    const uint8_t *arguments,
    size_t arguments_size,
    uint8_t **result_out,
    size_t *result_size_out,
    pyo_aot_static_state **state_out);
PYO_AOT_LOCAL int pyo_aot_static_step(pyo_aot_static_state *state);
PYO_AOT_LOCAL int pyo_aot_static_load_arg(pyo_aot_static_state *state, uint32_t index);
PYO_AOT_LOCAL int pyo_aot_static_load_const(pyo_aot_static_state *state, uint32_t index);
PYO_AOT_LOCAL int pyo_aot_static_load_local(pyo_aot_static_state *state, uint32_t index);
PYO_AOT_LOCAL int pyo_aot_static_store_local(pyo_aot_static_state *state, uint32_t index);
PYO_AOT_LOCAL int pyo_aot_static_pop(pyo_aot_static_state *state);
PYO_AOT_LOCAL int pyo_aot_static_unary(pyo_aot_static_state *state, uint32_t operation);
PYO_AOT_LOCAL int pyo_aot_static_binary(pyo_aot_static_state *state, uint32_t operation);
PYO_AOT_LOCAL int pyo_aot_static_compare(pyo_aot_static_state *state, uint32_t operation);
PYO_AOT_LOCAL int pyo_aot_static_call_capability(
    pyo_aot_static_state *state, uint32_t capability, uint32_t count);
PYO_AOT_LOCAL int pyo_aot_static_branch_keep_or_pop(
    pyo_aot_static_state *state, int truth_value, int *taken_out);
PYO_AOT_LOCAL int pyo_aot_static_branch_pop_false(
    pyo_aot_static_state *state, int *taken_out);
PYO_AOT_LOCAL int pyo_aot_static_return(
    pyo_aot_static_state *state, uint8_t **result_out, size_t *result_size_out);
PYO_AOT_LOCAL void pyo_aot_static_abort(pyo_aot_static_state *state);
PYO_AOT_LOCAL void pyo_aot_static_close(pyo_aot_static_state *state);

/* Defined by the generated Android AOT translation unit. */
PYO_AOT_LOCAL int pyo_aot_generated_dispatch(
    pyo_aot_context *context,
    const uint8_t function_id[PYO_ANDROID_AOT_FUNCTION_ID_SIZE],
    const uint8_t *arguments,
    size_t arguments_size,
    uint8_t **result_out,
    size_t *result_size_out);

#ifdef __cplusplus
}
#endif

#endif
