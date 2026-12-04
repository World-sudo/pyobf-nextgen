#ifndef PYO_SECTOR_IR_H
#define PYO_SECTOR_IR_H

#include <stddef.h>
#include <stdint.h>

/*
 * The public entry point intentionally remains unchanged.  IR v1 and IR v2
 * are selected from the eight-byte program/envelope magic by the
 * implementation, so existing readers and generated capsules keep the same
 * ABI while newer records can use bounded signed-magnitude integers and
 * structured control flow.
 */
#define PYO_SECTOR_IR_ABI 0x00030002u
#define PYO_SECTOR_IR_V1_VERSION 1u
#define PYO_SECTOR_IR_V2_VERSION 2u

int pyo_sector_ir_execute(
    const uint8_t *ir, size_t ir_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out);

#endif
