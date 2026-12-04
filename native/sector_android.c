#include "sector_core.h"
#include "sector_ir.h"
#include "pyo_variant.h"

#ifndef PYO_VARIANT_WORD
#define PYO_VARIANT_WORD 0u
#endif

#if defined(__GNUC__)
#pragma GCC visibility push(default)
#endif

int pyo_android_sector_open_file(const char *path, uint64_t offset,
                                 uint64_t blob_size, const uint8_t token[32],
                                 uint8_t target, uint8_t profile,
                                 pyo_sector_reader **out)
{
    if (!out) return -1;
    *out = pyo_sector_open_file(path, offset, blob_size, token, target, profile);
    return *out ? 0 : -1;
}

int pyo_android_sector_read(pyo_sector_reader *reader, uint8_t kind,
                            const uint8_t *name, size_t name_size,
                            uint8_t **plain_out, size_t *plain_size_out,
                            uint8_t *flags_out)
{
    return pyo_sector_read_named(reader, kind, name, name_size,
                                 plain_out, plain_size_out, flags_out);
}

int pyo_android_sector_exists(pyo_sector_reader *reader, uint8_t kind,
                              const uint8_t *name, size_t name_size,
                              uint8_t *flags_out)
{
    return pyo_sector_record_exists(reader, kind, name, name_size, flags_out);
}

int pyo_android_sector_read_metadata(
    pyo_sector_reader *reader, uint8_t kind,
    const uint8_t *name, size_t name_size,
    uint8_t **plain_out, size_t *plain_size_out)
{
    return pyo_sector_read_metadata(
        reader, kind, name, name_size, plain_out, plain_size_out);
}

int pyo_android_sector_metadata_exists(
    pyo_sector_reader *reader, uint8_t kind,
    const uint8_t *name, size_t name_size)
{
    return pyo_sector_metadata_exists(reader, kind, name, name_size);
}

int pyo_android_sector_children(pyo_sector_reader *reader, uint8_t kind,
                                const uint8_t *prefix, size_t prefix_size,
                                uint8_t **children_out, size_t *children_size_out)
{
    return pyo_sector_children(reader, kind, prefix, prefix_size,
                               children_out, children_size_out);
}

int pyo_android_sector_execute(
    pyo_sector_reader *reader,
    const uint8_t *route, size_t route_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_sector_execute_named(
        reader, route, route_size, arguments, arguments_size,
        result_out, result_size_out);
}

int pyo_android_sector_execute_bound(
    pyo_sector_reader *reader,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_sector_execute_bound(
        reader, route, route_size, module_ticket, module_ticket_size,
        arguments, arguments_size, result_out, result_size_out);
}

int pyo_android_sector_ir_execute(
    const uint8_t *ir, size_t ir_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    return pyo_sector_ir_execute(
        ir, ir_size, arguments, arguments_size, result_out, result_size_out);
}

int pyo_android_sector_acquire_bound(
    pyo_sector_reader *reader,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    pyo_sector_function_lease **lease_out)
{
    return pyo_sector_acquire_bound(
        reader, route, route_size, module_ticket, module_ticket_size, lease_out);
}

const uint8_t *pyo_android_sector_lease_program(
    const pyo_sector_function_lease *lease, size_t *program_size_out)
{
    return pyo_sector_lease_program(lease, program_size_out);
}

const uint8_t *pyo_android_sector_lease_module_binding(
    const pyo_sector_function_lease *lease, size_t *binding_size_out)
{
    return pyo_sector_lease_module_binding(lease, binding_size_out);
}

const uint8_t *pyo_android_sector_lease_function_id(
    const pyo_sector_function_lease *lease)
{
    return pyo_sector_lease_function_id(lease);
}

uint8_t pyo_android_sector_lease_backend(
    const pyo_sector_function_lease *lease)
{
    return pyo_sector_lease_backend(lease);
}

const uint8_t *pyo_android_sector_lease_backend_binding(
    const pyo_sector_function_lease *lease)
{
    return pyo_sector_lease_backend_binding(lease);
}

int pyo_android_sector_commit_bound(pyo_sector_function_lease *lease)
{
    return pyo_sector_commit_bound(lease);
}

void pyo_android_sector_release_bound(pyo_sector_function_lease *lease)
{
    pyo_sector_release_bound(lease);
}

void pyo_android_sector_free(uint8_t *buffer, size_t size)
{
    pyo_sector_free_buffer(buffer, size);
}

void pyo_android_sector_close(pyo_sector_reader *reader)
{
    pyo_sector_close(reader);
}

uint32_t pyo_android_sector_variant(void)
{
    return (uint32_t)PYO_VARIANT_WORD;
}

uint32_t pyo_android_sector_abi(void)
{
    return pyo_sector_abi_version();
}

#if defined(__GNUC__)
#pragma GCC visibility pop
#endif
