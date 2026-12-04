#include "stage0_core.h"
#include "pyo_variant.h"

#if defined(__GNUC__)
#pragma GCC visibility push(default)
#endif

int pyo_android_stage0_unlock_file(
    const char *source_path, uint64_t cipher_offset, uint64_t cipher_size,
    const char *destination_path,
    const uint8_t nonce[24], const uint8_t tag[16],
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    const uint8_t marker[16], uint32_t variant_word,
    const uint8_t expected_cipher_digest[32])
{
    return pyo_stage0_unlock_file(
        source_path, cipher_offset, cipher_size, destination_path,
        nonce, tag, project_token, target, profile, marker, variant_word,
        expected_cipher_digest
    );
}

int pyo_android_stage0_unlock_v5_prefix_section_file(
    const char *source_path, uint64_t prefix_offset,
    const char *destination_path, uint8_t requested_kind,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint64_t *raw_size_out)
{
    return pyo_stage0_unlock_v5_prefix_section_file(
        source_path, prefix_offset, destination_path, requested_kind,
        project_token, target, profile, variant_word, raw_size_out
    );
}

int pyo_android_stage0_unlock_v6_prefix_section_file(
    const char *source_path, uint64_t prefix_offset,
    const char *destination_path, uint32_t requested_ordinal,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint64_t *raw_size_out)
{
    return pyo_stage0_unlock_v6_prefix_section_file(
        source_path, prefix_offset, destination_path, requested_ordinal,
        project_token, target, profile, variant_word, raw_size_out
    );
}

int pyo_android_gate_open(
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
    pyo_stage0_gate_context **context_out)
{
    return pyo_stage0_gate_open(
        cache_root, reader_path, reader_digest, reader_size,
        sector_path, sector_offset, sector_size, sector_digest,
        project_token, target, profile,
        variant_word,
        aot_path, aot_digest, aot_manifest_digest, aot_size, aot_guard_mode,
        cython_path, cython_digest,
        cython_size, cython_init_symbol, cython_manifest_digest, context_out);
}

int pyo_android_gate_open_v5_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    const char *cython_init_symbol,
    const uint8_t aot_manifest_digest[32],
    const uint8_t cython_manifest_digest[32],
    pyo_stage0_gate_context **context_out)
{
    return pyo_stage0_gate_open_v5_prefix(
        source_path, prefix_offset, cache_root, project_token, target,
        profile, variant_word, aot_guard_mode, cython_init_symbol,
        aot_manifest_digest, cython_manifest_digest, context_out);
}

int pyo_android_gate_open_v6_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    pyo_stage0_gate_context **context_out)
{
    return pyo_stage0_gate_open_v6_prefix(
        source_path, prefix_offset, cache_root, project_token, target,
        profile, variant_word, aot_guard_mode, context_out);
}

int pyo_android_gate_execute_aot_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_stage0_gate_execute_aot_bound(
        context, lease, lease_size, function_id, route, route_size,
        module_ticket, module_ticket_size, transaction_epoch,
        arguments, arguments_size, result_out, result_size_out);
}

int pyo_android_gate_execute_cython_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_stage0_gate_execute_cython_bound(
        context, lease, lease_size, function_id, route, route_size,
        module_ticket, module_ticket_size, transaction_epoch,
        arguments, arguments_size, result_out, result_size_out);
}

int pyo_android_gate_execute_vm_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_stage0_gate_execute_vm_bound(
        context, lease, lease_size, function_id, route, route_size,
        module_ticket, module_ticket_size, transaction_epoch,
        arguments, arguments_size, result_out, result_size_out);
}

int pyo_android_gate_prepare_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t function_id[16],
    char *module_name_out, size_t module_name_capacity,
    char *path_out, size_t path_capacity,
    uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE])
{
    return pyo_stage0_gate_prepare_cython_import(
        context, function_id, module_name_out, module_name_capacity,
        path_out, path_capacity, import_lease);
}

int pyo_android_gate_bind_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE],
    size_t import_lease_size)
{
    return pyo_stage0_gate_bind_cython_import(
        context, import_lease, import_lease_size);
}

int pyo_android_gate_abort_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE],
    size_t import_lease_size)
{
    return pyo_stage0_gate_abort_cython_import(
        context, import_lease, import_lease_size);
}

int pyo_android_gate_read(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *name, size_t name_size,
    uint8_t **plain_out, size_t *plain_size_out, uint8_t *flags_out)
{
    return pyo_stage0_gate_read(
        context, kind, name, name_size, plain_out, plain_size_out, flags_out);
}

int pyo_android_gate_exists(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *name, size_t name_size, uint8_t *flags_out)
{
    return pyo_stage0_gate_exists(context, kind, name, name_size, flags_out);
}

int pyo_android_gate_children(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *prefix, size_t prefix_size,
    uint8_t **children_out, size_t *children_size_out)
{
    return pyo_stage0_gate_children(
        context, kind, prefix, prefix_size, children_out, children_size_out);
}

int pyo_android_gate_execute(
    pyo_stage0_gate_context *context,
    const uint8_t *route, size_t route_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_stage0_gate_execute(
        context, route, route_size, arguments, arguments_size,
        result_out, result_size_out);
}

int pyo_android_gate_issue_lease(
    pyo_stage0_gate_context *context, uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    uint8_t lease_out[PYO_STAGE0_GATE_LEASE_SIZE])
{
    return pyo_stage0_gate_issue_lease(
        context, payload_kind, route, route_size, module_ticket,
        module_ticket_size, transaction_epoch, lease_out);
}

int pyo_android_gate_execute_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE], size_t lease_size,
    uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_stage0_gate_execute_bound(
        context, lease, lease_size, payload_kind, route, route_size,
        module_ticket, module_ticket_size, transaction_epoch,
        arguments, arguments_size, result_out, result_size_out);
}

void pyo_android_gate_free(
    pyo_stage0_gate_context *context, uint8_t *buffer, size_t size)
{
    pyo_stage0_gate_free(context, buffer, size);
}

int pyo_android_gate_close(pyo_stage0_gate_context *context)
{
    return pyo_stage0_gate_close(context);
}

uint32_t pyo_android_stage0_abi(void)
{
    return pyo_stage0_abi_version();
}

uint32_t pyo_android_stage0_variant(void)
{
    return pyo_stage0_variant_word();
}

#if defined(__GNUC__)
#pragma GCC visibility pop
#endif
