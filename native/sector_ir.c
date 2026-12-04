#include "sector_ir.h"

#include "vendor/monocypher-4.0.3/monocypher.h"
#include "vendor/blake2-reference/blake2.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define PYO_IR_MAGIC "PYOFIR1\0"
#define PYO_IR_ARGUMENT_MAGIC "PYOARG1\0"
#define PYO_IR_RESULT_MAGIC "PYORES1\0"
#define PYO_IR_MAGIC_SIZE 8u
#define PYO_IR_VERSION 1u
#define PYO_IR_HEADER_SIZE 32u
#define PYO_IR_INSTRUCTION_SIZE 8u
#define PYO_IR_MAX_ARGUMENTS 32u
#define PYO_IR_MAX_CONSTANTS 4096u
#define PYO_IR_MAX_INSTRUCTIONS 65535u
#define PYO_IR_MAX_STACK 256u
#define PYO_IR_MAX_BLOB ((size_t)8u * 1024u * 1024u)
#define PYO_IR_MAX_VALUE ((size_t)1024u * 1024u)

#define PYO_VALUE_NONE 0u
#define PYO_VALUE_BOOL 1u
#define PYO_VALUE_INT64 2u
#define PYO_VALUE_TEXT 3u
#define PYO_VALUE_BYTES 4u

#define PYO_OP_LOAD_ARG 1u
#define PYO_OP_LOAD_CONST 2u
#define PYO_OP_UNARY_NOT 3u
#define PYO_OP_UNARY_POS 4u
#define PYO_OP_UNARY_NEG 5u
#define PYO_OP_UNARY_INV 6u
#define PYO_OP_BINARY_ADD 7u
#define PYO_OP_BINARY_SUB 8u
#define PYO_OP_BINARY_MUL 9u
#define PYO_OP_BINARY_FLOORDIV 10u
#define PYO_OP_BINARY_MOD 11u
#define PYO_OP_BINARY_AND 12u
#define PYO_OP_BINARY_OR 13u
#define PYO_OP_BINARY_XOR 14u
#define PYO_OP_BINARY_LSHIFT 15u
#define PYO_OP_BINARY_RSHIFT 16u
#define PYO_OP_COMPARE_EQ 17u
#define PYO_OP_COMPARE_NE 18u
#define PYO_OP_COMPARE_LT 19u
#define PYO_OP_COMPARE_LE 20u
#define PYO_OP_COMPARE_GT 21u
#define PYO_OP_COMPARE_GE 22u
#define PYO_OP_JUMP_IF_FALSE_OR_POP 23u
#define PYO_OP_JUMP_IF_TRUE_OR_POP 24u
#define PYO_OP_POP_JUMP_IF_FALSE 25u
#define PYO_OP_JUMP 26u
#define PYO_OP_RETURN 27u

/* Native IR v2 is deliberately a separate interpreter.  Keep v1's limits
 * and parser untouched: existing function records remain byte-for-byte ABI
 * compatible, while v2 gets bounded signed-magnitude integers and loops. */
#define PYO_IR_V2_MAGIC "PYOFIR2\0"
#define PYO_IR_V2_ARGUMENT_MAGIC "PYOARG2\0"
#define PYO_IR_V2_RESULT_MAGIC "PYORES2\0"
#define PYO_IR_V2_VERSION 2u
#define PYO_IR_V2_HEADER_SIZE 48u
#define PYO_IR_V2_MAX_CAPABILITIES 4u

#define PYO_V2_OP_LOAD_LOCAL 28u
#define PYO_V2_OP_STORE_LOCAL 29u
#define PYO_V2_OP_POP_TOP 30u
#define PYO_V2_OP_CALL_CAPABILITY 31u
#define PYO_V2_OP_NOP 32u
#define PYO_V2_OP_RANGE_INIT 33u
#define PYO_V2_OP_RANGE_CHECK 34u
#define PYO_V2_OP_RANGE_STEP 35u
#define PYO_V2_OP_FAIL 36u

#define PYO_V2_CAP_COMPARE_DIGEST 1u
#define PYO_V2_CAP_BLAKE2S 2u
#define PYO_V2_CAP_FROM_BYTES 3u
#define PYO_V2_CAP_TO_BYTES 4u

static int pyo_sector_ir_v2_execute(
    const uint8_t *ir, size_t ir_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out);

struct pyo_ir_value {
    uint8_t tag;
    uint8_t owns;
    int64_t integer;
    uint8_t *data;
    size_t size;
};

struct pyo_ir_program {
    uint16_t argument_count;
    uint16_t result_type;
    uint16_t max_stack;
    uint32_t constant_count;
    uint32_t instruction_count;
    const uint8_t *argument_types;
    struct pyo_ir_value *constants;
    const uint8_t *instructions;
};

static uint16_t read_u16_at(const uint8_t *data)
{
    return (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
}

static uint32_t read_u32_at(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           (uint32_t)data[3];
}

static uint64_t read_u64_at(const uint8_t *data)
{
    uint64_t value = 0u;
    unsigned int index;
    for (index = 0u; index < 8u; ++index) {
        value = (value << 8) | data[index];
    }
    return value;
}

static void put_u16(uint8_t out[2], uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void put_u32(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void put_u64(uint8_t out[8], uint64_t value)
{
    unsigned int index;
    for (index = 0u; index < 8u; ++index) {
        out[index] = (uint8_t)(value >> (56u - index * 8u));
    }
}

static int valid_tag(uint8_t tag)
{
    return tag <= PYO_VALUE_BYTES;
}

static int valid_argument_tag(uint8_t tag)
{
    return tag >= PYO_VALUE_BOOL && tag <= PYO_VALUE_BYTES;
}

static int valid_utf8(const uint8_t *data, size_t size)
{
    size_t index = 0u;
    while (index < size) {
        uint8_t first = data[index++];
        uint32_t codepoint;
        unsigned int remaining;
        uint32_t minimum;
        if (first <= 0x7fu) continue;
        if (first >= 0xc2u && first <= 0xdfu) {
            codepoint = first & 0x1fu;
            remaining = 1u;
            minimum = 0x80u;
        } else if (first >= 0xe0u && first <= 0xefu) {
            codepoint = first & 0x0fu;
            remaining = 2u;
            minimum = 0x800u;
        } else if (first >= 0xf0u && first <= 0xf4u) {
            codepoint = first & 0x07u;
            remaining = 3u;
            minimum = 0x10000u;
        } else {
            return 0;
        }
        if (remaining > size - index) return 0;
        while (remaining--) {
            uint8_t next = data[index++];
            if ((next & 0xc0u) != 0x80u) return 0;
            codepoint = (codepoint << 6) | (next & 0x3fu);
        }
        if (codepoint < minimum || codepoint > 0x10ffffu ||
            (codepoint >= 0xd800u && codepoint <= 0xdfffu)) return 0;
    }
    return 1;
}

static int decode_int64(const uint8_t data[8], int64_t *value_out)
{
    uint64_t raw = read_u64_at(data);
    if (!value_out) return 0;
    if (raw <= (uint64_t)INT64_MAX) {
        *value_out = (int64_t)raw;
    } else {
        *value_out = -1 - (int64_t)(~raw);
    }
    return 1;
}

static void clear_value(struct pyo_ir_value *value)
{
    if (!value) return;
    if (value->owns && value->data) {
        crypto_wipe(value->data, value->size);
        free(value->data);
    }
    memset(value, 0, sizeof(*value));
}

static void clear_values(struct pyo_ir_value *values, size_t count)
{
    size_t index;
    if (!values) return;
    for (index = 0u; index < count; ++index) clear_value(&values[index]);
    crypto_wipe(values, count * sizeof(*values));
    free(values);
}

static int parse_value(
    const uint8_t **cursor, const uint8_t *end,
    struct pyo_ir_value *value, int allow_none)
{
    uint8_t tag;
    uint32_t size;
    const uint8_t *payload;
    if (!cursor || !*cursor || !end || !value ||
        (size_t)(end - *cursor) < 8u) return 0;
    tag = (*cursor)[0];
    if (!valid_tag(tag) || (!allow_none && tag == PYO_VALUE_NONE) ||
        (*cursor)[1] || (*cursor)[2] || (*cursor)[3]) return 0;
    size = read_u32_at(*cursor + 4u);
    *cursor += 8u;
    if (size > PYO_IR_MAX_VALUE || (size_t)(end - *cursor) < size) return 0;
    payload = *cursor;
    *cursor += size;
    memset(value, 0, sizeof(*value));
    value->tag = tag;
    value->data = (uint8_t *)payload;
    value->size = size;
    if (tag == PYO_VALUE_NONE) {
        if (size != 0u) return 0;
    } else if (tag == PYO_VALUE_BOOL) {
        if (size != 1u || payload[0] > 1u) return 0;
        value->integer = payload[0] ? 1 : 0;
    } else if (tag == PYO_VALUE_INT64) {
        if (size != 8u || !decode_int64(payload, &value->integer)) return 0;
    } else if (tag == PYO_VALUE_TEXT) {
        if (!valid_utf8(payload, size)) return 0;
    }
    return 1;
}

static void close_program(struct pyo_ir_program *program)
{
    if (!program) return;
    clear_values(program->constants, program->constant_count);
    memset(program, 0, sizeof(*program));
}

static int parse_program(
    const uint8_t *ir, size_t ir_size, struct pyo_ir_program *program)
{
    const uint8_t *cursor;
    const uint8_t *end;
    uint16_t version;
    uint32_t constant_size;
    uint32_t flags;
    uint32_t index;
    if (!ir || !program || ir_size < PYO_IR_HEADER_SIZE ||
        ir_size > PYO_IR_MAX_BLOB ||
        memcmp(ir, PYO_IR_MAGIC, PYO_IR_MAGIC_SIZE) != 0) return 0;
    memset(program, 0, sizeof(*program));
    version = read_u16_at(ir + 8u);
    program->argument_count = read_u16_at(ir + 10u);
    program->result_type = read_u16_at(ir + 12u);
    program->max_stack = read_u16_at(ir + 14u);
    program->constant_count = read_u32_at(ir + 16u);
    program->instruction_count = read_u32_at(ir + 20u);
    constant_size = read_u32_at(ir + 24u);
    flags = read_u32_at(ir + 28u);
    if (version != PYO_IR_VERSION || flags != 0u ||
        program->argument_count > PYO_IR_MAX_ARGUMENTS ||
        !valid_tag((uint8_t)program->result_type) ||
        program->result_type > UINT8_MAX ||
        !program->max_stack || program->max_stack > PYO_IR_MAX_STACK ||
        program->constant_count > PYO_IR_MAX_CONSTANTS ||
        !program->instruction_count ||
        program->instruction_count > PYO_IR_MAX_INSTRUCTIONS ||
        constant_size > ir_size - PYO_IR_HEADER_SIZE ||
        program->argument_count > ir_size - PYO_IR_HEADER_SIZE - constant_size ||
        (uint64_t)program->instruction_count * PYO_IR_INSTRUCTION_SIZE >
            ir_size - PYO_IR_HEADER_SIZE - program->argument_count - constant_size) {
        return 0;
    }
    cursor = ir + PYO_IR_HEADER_SIZE;
    program->argument_types = cursor;
    for (index = 0u; index < program->argument_count; ++index) {
        if (!valid_argument_tag(cursor[index])) return 0;
    }
    cursor += program->argument_count;
    end = cursor + constant_size;
    program->constants = (struct pyo_ir_value *)calloc(
        program->constant_count ? program->constant_count : 1u,
        sizeof(*program->constants));
    if (!program->constants) return 0;
    for (index = 0u; index < program->constant_count; ++index) {
        if (!parse_value(&cursor, end, &program->constants[index], 1)) {
            close_program(program);
            return 0;
        }
    }
    if (cursor != end) {
        close_program(program);
        return 0;
    }
    program->instructions = cursor;
    if ((size_t)(ir + ir_size - cursor) !=
        (size_t)program->instruction_count * PYO_IR_INSTRUCTION_SIZE) {
        close_program(program);
        return 0;
    }
    return 1;
}

static int merge_state(
    uint32_t target, uint16_t depth, const uint8_t *types,
    int16_t *depths, uint8_t *state_types, uint16_t max_stack,
    uint32_t *queue, uint32_t *queue_size)
{
    uint8_t *target_types = state_types + (size_t)target * max_stack;
    uint16_t index;
    if (depths[target] < 0) {
        depths[target] = (int16_t)depth;
        memcpy(target_types, types, depth);
        queue[(*queue_size)++] = target;
        return 1;
    }
    if ((uint16_t)depths[target] != depth) return 0;
    for (index = 0u; index < depth; ++index) {
        if (target_types[index] != types[index]) return 0;
    }
    return 1;
}

static int binary_result_type(uint8_t opcode, uint8_t left, uint8_t right,
                              uint8_t *result)
{
    if (!result) return 0;
    if (opcode == PYO_OP_BINARY_ADD && left == right &&
        (left == PYO_VALUE_INT64 || left == PYO_VALUE_TEXT ||
         left == PYO_VALUE_BYTES)) {
        *result = left;
        return 1;
    }
    if (opcode == PYO_OP_BINARY_MUL &&
        (left == PYO_VALUE_TEXT || left == PYO_VALUE_BYTES) &&
        right == PYO_VALUE_INT64) {
        *result = left;
        return 1;
    }
    if (left == PYO_VALUE_INT64 && right == PYO_VALUE_INT64 &&
        opcode >= PYO_OP_BINARY_ADD && opcode <= PYO_OP_BINARY_RSHIFT) {
        *result = PYO_VALUE_INT64;
        return 1;
    }
    return 0;
}

static int validate_program(const struct pyo_ir_program *program)
{
    int16_t *depths = NULL;
    uint8_t *state_types = NULL;
    uint32_t *queue = NULL;
    uint8_t local_types[PYO_IR_MAX_STACK];
    uint32_t queue_size = 0u;
    uint32_t queue_cursor = 0u;
    uint32_t reached = 0u;
    uint32_t return_count = 0u;
    int result = 0;
    if (!program || !program->instructions || !program->instruction_count ||
        !program->max_stack) return 0;
    depths = (int16_t *)malloc(
        (size_t)program->instruction_count * sizeof(*depths));
    state_types = (uint8_t *)calloc(
        (size_t)program->instruction_count, program->max_stack);
    queue = (uint32_t *)malloc(
        (size_t)program->instruction_count * sizeof(*queue));
    if (!depths || !state_types || !queue) goto done;
    {
        uint32_t index;
        for (index = 0u; index < program->instruction_count; ++index) {
            depths[index] = -1;
        }
    }
    depths[0] = 0;
    queue[queue_size++] = 0u;
    while (queue_cursor < queue_size) {
        uint32_t index = queue[queue_cursor++];
        const uint8_t *instruction = program->instructions +
            (size_t)index * PYO_IR_INSTRUCTION_SIZE;
        uint8_t opcode = instruction[0];
        uint32_t operand = read_u32_at(instruction + 4u);
        uint16_t depth = (uint16_t)depths[index];
        uint16_t next_depth = depth;
        uint8_t binary_type = 0u;
        int has_operand = opcode == PYO_OP_LOAD_ARG ||
            opcode == PYO_OP_LOAD_CONST || opcode == PYO_OP_JUMP_IF_FALSE_OR_POP ||
            opcode == PYO_OP_JUMP_IF_TRUE_OR_POP ||
            opcode == PYO_OP_POP_JUMP_IF_FALSE || opcode == PYO_OP_JUMP;
        if (instruction[1] || instruction[2] || instruction[3] ||
            (!has_operand && operand != 0u) ||
            opcode < PYO_OP_LOAD_ARG || opcode > PYO_OP_RETURN) goto done;
        memcpy(local_types,
               state_types + (size_t)index * program->max_stack, depth);
        ++reached;
        if (opcode == PYO_OP_LOAD_ARG) {
            if (operand >= program->argument_count || depth >= program->max_stack) goto done;
            local_types[next_depth++] = program->argument_types[operand];
        } else if (opcode == PYO_OP_LOAD_CONST) {
            if (operand >= program->constant_count || depth >= program->max_stack) goto done;
            local_types[next_depth++] = program->constants[operand].tag;
        } else if (opcode == PYO_OP_UNARY_NOT) {
            if (!depth) goto done;
            local_types[depth - 1u] = PYO_VALUE_BOOL;
        } else if (opcode >= PYO_OP_UNARY_POS && opcode <= PYO_OP_UNARY_INV) {
            if (!depth || local_types[depth - 1u] != PYO_VALUE_INT64) goto done;
        } else if (opcode >= PYO_OP_BINARY_ADD && opcode <= PYO_OP_BINARY_RSHIFT) {
            if (depth < 2u || !binary_result_type(
                    opcode, local_types[depth - 2u], local_types[depth - 1u],
                    &binary_type)) goto done;
            next_depth = depth - 1u;
            local_types[next_depth - 1u] = binary_type;
        } else if (opcode >= PYO_OP_COMPARE_EQ && opcode <= PYO_OP_COMPARE_GE) {
            uint8_t left;
            uint8_t right;
            if (depth < 2u) goto done;
            left = local_types[depth - 2u];
            right = local_types[depth - 1u];
            if (left != right ||
                (opcode >= PYO_OP_COMPARE_LT &&
                 left != PYO_VALUE_INT64 && left != PYO_VALUE_TEXT &&
                 left != PYO_VALUE_BYTES)) goto done;
            next_depth = depth - 1u;
            local_types[next_depth - 1u] = PYO_VALUE_BOOL;
        } else if (opcode == PYO_OP_JUMP_IF_FALSE_OR_POP ||
                   opcode == PYO_OP_JUMP_IF_TRUE_OR_POP) {
            if (!depth || operand <= index || operand >= program->instruction_count ||
                !merge_state(operand, depth, local_types, depths, state_types,
                             program->max_stack, queue, &queue_size)) goto done;
            next_depth = depth - 1u;
        } else if (opcode == PYO_OP_POP_JUMP_IF_FALSE) {
            if (!depth || operand <= index || operand >= program->instruction_count) goto done;
            next_depth = depth - 1u;
            if (!merge_state(operand, next_depth, local_types, depths, state_types,
                             program->max_stack, queue, &queue_size)) goto done;
        } else if (opcode == PYO_OP_JUMP) {
            if (operand <= index || operand >= program->instruction_count ||
                !merge_state(operand, depth, local_types, depths, state_types,
                             program->max_stack, queue, &queue_size)) goto done;
            continue;
        } else if (opcode == PYO_OP_RETURN) {
            ++return_count;
            if (index + 1u != program->instruction_count || depth != 1u ||
                local_types[0] != (uint8_t)program->result_type) goto done;
            continue;
        }
        if (index + 1u >= program->instruction_count ||
            !merge_state(index + 1u, next_depth, local_types, depths, state_types,
                         program->max_stack, queue, &queue_size)) goto done;
    }
    if (reached != program->instruction_count || return_count != 1u) goto done;
    result = 1;

done:
    crypto_wipe(local_types, sizeof(local_types));
    if (depths) {
        crypto_wipe(depths,
                    (size_t)program->instruction_count * sizeof(*depths));
        free(depths);
    }
    if (state_types) {
        crypto_wipe(state_types,
                    (size_t)program->instruction_count * program->max_stack);
        free(state_types);
    }
    if (queue) {
        crypto_wipe(queue,
                    (size_t)program->instruction_count * sizeof(*queue));
        free(queue);
    }
    return result;
}

static int parse_arguments(
    const uint8_t *data, size_t size, const struct pyo_ir_program *program,
    struct pyo_ir_value **values_out)
{
    const uint8_t *cursor;
    const uint8_t *end;
    struct pyo_ir_value *values;
    uint16_t version;
    uint16_t count;
    uint32_t index;
    if (!data || !program || !values_out || size < 12u ||
        size > PYO_IR_MAX_BLOB ||
        memcmp(data, PYO_IR_ARGUMENT_MAGIC, PYO_IR_MAGIC_SIZE) != 0) return 0;
    version = read_u16_at(data + 8u);
    count = read_u16_at(data + 10u);
    if (version != PYO_IR_VERSION || count != program->argument_count) return 0;
    values = (struct pyo_ir_value *)calloc(count ? count : 1u, sizeof(*values));
    if (!values) return 0;
    cursor = data + 12u;
    end = data + size;
    for (index = 0u; index < count; ++index) {
        if (!parse_value(&cursor, end, &values[index], 0) ||
            values[index].tag != program->argument_types[index]) {
            clear_values(values, count);
            return 0;
        }
    }
    if (cursor != end) {
        clear_values(values, count);
        return 0;
    }
    *values_out = values;
    return 1;
}

static int truthy(const struct pyo_ir_value *value)
{
    if (value->tag == PYO_VALUE_NONE) return 0;
    if (value->tag == PYO_VALUE_BOOL || value->tag == PYO_VALUE_INT64) {
        return value->integer != 0;
    }
    return value->size != 0u;
}

static int add_int64(int64_t left, int64_t right, int64_t *out)
{
    if ((right > 0 && left > INT64_MAX - right) ||
        (right < 0 && left < INT64_MIN - right)) return 0;
    *out = left + right;
    return 1;
}

static int subtract_int64(int64_t left, int64_t right, int64_t *out)
{
    if ((right < 0 && left > INT64_MAX + right) ||
        (right > 0 && left < INT64_MIN + right)) return 0;
    *out = left - right;
    return 1;
}

static int multiply_int64(int64_t left, int64_t right, int64_t *out)
{
    if (!left || !right) {
        *out = 0;
        return 1;
    }
    if ((left == -1 && right == INT64_MIN) ||
        (right == -1 && left == INT64_MIN)) return 0;
    if (left > 0) {
        if ((right > 0 && left > INT64_MAX / right) ||
            (right < 0 && right < INT64_MIN / left)) return 0;
    } else {
        if ((right > 0 && left < INT64_MIN / right) ||
            (right < 0 && left < INT64_MAX / right)) return 0;
    }
    *out = left * right;
    return 1;
}

static int floor_divide_int64(int64_t left, int64_t right, int64_t *out)
{
    int64_t quotient;
    int64_t remainder;
    if (!right || (left == INT64_MIN && right == -1)) return 0;
    quotient = left / right;
    remainder = left % right;
    if (remainder && ((remainder < 0) != (right < 0))) --quotient;
    *out = quotient;
    return 1;
}

static int modulo_int64(int64_t left, int64_t right, int64_t *out)
{
    int64_t remainder;
    if (!right || (left == INT64_MIN && right == -1)) return 0;
    remainder = left % right;
    if (remainder && ((remainder < 0) != (right < 0))) remainder += right;
    *out = remainder;
    return 1;
}

static int compare_bytes(const struct pyo_ir_value *left,
                         const struct pyo_ir_value *right)
{
    size_t common = left->size < right->size ? left->size : right->size;
    int order = common ? memcmp(left->data, right->data, common) : 0;
    if (order) return order < 0 ? -1 : 1;
    if (left->size < right->size) return -1;
    if (left->size > right->size) return 1;
    return 0;
}

static int value_order(const struct pyo_ir_value *left,
                       const struct pyo_ir_value *right, int *order_out)
{
    if (!left || !right || !order_out || left->tag != right->tag) return 0;
    if (left->tag == PYO_VALUE_NONE) {
        *order_out = 0;
    } else if (left->tag == PYO_VALUE_BOOL || left->tag == PYO_VALUE_INT64) {
        *order_out = left->integer < right->integer ? -1 :
                     left->integer > right->integer ? 1 : 0;
    } else if (left->tag == PYO_VALUE_TEXT || left->tag == PYO_VALUE_BYTES) {
        *order_out = compare_bytes(left, right);
    } else {
        return 0;
    }
    return 1;
}

static int allocate_sequence_result(
    struct pyo_ir_value *result, uint8_t tag, size_t size)
{
    if (!result || (tag != PYO_VALUE_TEXT && tag != PYO_VALUE_BYTES) ||
        size > PYO_IR_MAX_VALUE) return 0;
    memset(result, 0, sizeof(*result));
    result->tag = tag;
    result->size = size;
    if (size) {
        result->data = (uint8_t *)malloc(size);
        if (!result->data) return 0;
        result->owns = 1u;
    }
    return 1;
}

static int binary_operation(
    uint8_t opcode, const struct pyo_ir_value *left,
    const struct pyo_ir_value *right, struct pyo_ir_value *result)
{
    int64_t value;
    memset(result, 0, sizeof(*result));
    if (opcode == PYO_OP_BINARY_ADD &&
        (left->tag == PYO_VALUE_TEXT || left->tag == PYO_VALUE_BYTES) &&
        left->tag == right->tag) {
        size_t size;
        if (left->size > PYO_IR_MAX_VALUE - right->size) return 0;
        size = left->size + right->size;
        if (!allocate_sequence_result(result, left->tag, size)) return 0;
        if (left->size) memcpy(result->data, left->data, left->size);
        if (right->size) memcpy(result->data + left->size, right->data, right->size);
        return 1;
    }
    if (opcode == PYO_OP_BINARY_MUL &&
        (left->tag == PYO_VALUE_TEXT || left->tag == PYO_VALUE_BYTES) &&
        right->tag == PYO_VALUE_INT64) {
        size_t count;
        size_t size;
        size_t index;
        if (right->integer <= 0) count = 0u;
        else if ((uint64_t)right->integer > SIZE_MAX) return 0;
        else count = (size_t)right->integer;
        if (left->size && count > PYO_IR_MAX_VALUE / left->size) return 0;
        size = left->size * count;
        if (!allocate_sequence_result(result, left->tag, size)) return 0;
        for (index = 0u; index < count; ++index) {
            memcpy(result->data + index * left->size, left->data, left->size);
        }
        return 1;
    }
    if (left->tag != PYO_VALUE_INT64 || right->tag != PYO_VALUE_INT64) return 0;
    if (opcode == PYO_OP_BINARY_ADD) {
        if (!add_int64(left->integer, right->integer, &value)) return 0;
    } else if (opcode == PYO_OP_BINARY_SUB) {
        if (!subtract_int64(left->integer, right->integer, &value)) return 0;
    } else if (opcode == PYO_OP_BINARY_MUL) {
        if (!multiply_int64(left->integer, right->integer, &value)) return 0;
    } else if (opcode == PYO_OP_BINARY_FLOORDIV) {
        if (!floor_divide_int64(left->integer, right->integer, &value)) return 0;
    } else if (opcode == PYO_OP_BINARY_MOD) {
        if (!modulo_int64(left->integer, right->integer, &value)) return 0;
    } else if (opcode == PYO_OP_BINARY_AND) {
        value = left->integer & right->integer;
    } else if (opcode == PYO_OP_BINARY_OR) {
        value = left->integer | right->integer;
    } else if (opcode == PYO_OP_BINARY_XOR) {
        value = left->integer ^ right->integer;
    } else if (opcode == PYO_OP_BINARY_LSHIFT) {
        if (right->integer < 0) return 0;
        if (right->integer >= 64) {
            if (left->integer != 0) return 0;
            value = 0;
        } else if (right->integer == 63) {
            if (left->integer == 0) value = 0;
            else if (left->integer == -1) value = INT64_MIN;
            else return 0;
        } else {
            int64_t factor = (int64_t)((uint64_t)1u << (unsigned int)right->integer);
            if (!multiply_int64(left->integer, factor, &value)) return 0;
        }
    } else if (opcode == PYO_OP_BINARY_RSHIFT) {
        if (right->integer < 0) return 0;
        if (right->integer >= 63) value = left->integer < 0 ? -1 : 0;
        else {
            int64_t divisor = (int64_t)((uint64_t)1u << (unsigned int)right->integer);
            if (!floor_divide_int64(left->integer, divisor, &value)) return 0;
        }
    } else {
        return 0;
    }
    result->tag = PYO_VALUE_INT64;
    result->integer = value;
    result->size = 8u;
    return 1;
}

static int encode_result(
    const struct pyo_ir_value *value, uint8_t **result_out,
    size_t *result_size_out)
{
    uint8_t *output;
    size_t payload_size;
    size_t total;
    if (!value || !result_out || !result_size_out || !valid_tag(value->tag)) return 0;
    if (value->tag == PYO_VALUE_NONE) payload_size = 0u;
    else if (value->tag == PYO_VALUE_BOOL) payload_size = 1u;
    else if (value->tag == PYO_VALUE_INT64) payload_size = 8u;
    else payload_size = value->size;
    if (payload_size > PYO_IR_MAX_VALUE || payload_size > SIZE_MAX - 20u) return 0;
    total = 20u + payload_size;
    output = (uint8_t *)calloc(total ? total : 1u, 1u);
    if (!output) return 0;
    memcpy(output, PYO_IR_RESULT_MAGIC, PYO_IR_MAGIC_SIZE);
    put_u16(output + 8u, PYO_IR_VERSION);
    put_u16(output + 10u, 0u);
    output[12] = value->tag;
    put_u32(output + 16u, (uint32_t)payload_size);
    if (value->tag == PYO_VALUE_BOOL) {
        output[20] = value->integer ? 1u : 0u;
    } else if (value->tag == PYO_VALUE_INT64) {
        put_u64(output + 20u, (uint64_t)value->integer);
    } else if (payload_size) {
        memcpy(output + 20u, value->data, payload_size);
    }
    *result_out = output;
    *result_size_out = total;
    return 1;
}

static int execute_program(
    const struct pyo_ir_program *program, const struct pyo_ir_value *arguments,
    uint8_t **result_out, size_t *result_size_out)
{
    struct pyo_ir_value *stack;
    uint16_t depth = 0u;
    uint32_t pc = 0u;
    uint32_t steps = 0u;
    int ok = 0;
    stack = (struct pyo_ir_value *)calloc(program->max_stack, sizeof(*stack));
    if (!stack) return 0;
    while (pc < program->instruction_count && steps++ < program->instruction_count) {
        const uint8_t *instruction = program->instructions +
            (size_t)pc * PYO_IR_INSTRUCTION_SIZE;
        uint8_t opcode = instruction[0];
        uint32_t operand = read_u32_at(instruction + 4u);
        if (opcode == PYO_OP_LOAD_ARG) {
            stack[depth++] = arguments[operand];
            ++pc;
        } else if (opcode == PYO_OP_LOAD_CONST) {
            stack[depth++] = program->constants[operand];
            ++pc;
        } else if (opcode == PYO_OP_UNARY_NOT) {
            struct pyo_ir_value *value = &stack[depth - 1u];
            int result = !truthy(value);
            clear_value(value);
            value->tag = PYO_VALUE_BOOL;
            value->integer = result;
            value->size = 1u;
            ++pc;
        } else if (opcode == PYO_OP_UNARY_POS) {
            ++pc;
        } else if (opcode == PYO_OP_UNARY_NEG) {
            struct pyo_ir_value *value = &stack[depth - 1u];
            if (value->integer == INT64_MIN) goto done;
            value->integer = -value->integer;
            ++pc;
        } else if (opcode == PYO_OP_UNARY_INV) {
            stack[depth - 1u].integer = ~stack[depth - 1u].integer;
            ++pc;
        } else if (opcode >= PYO_OP_BINARY_ADD && opcode <= PYO_OP_BINARY_RSHIFT) {
            struct pyo_ir_value result;
            struct pyo_ir_value *left = &stack[depth - 2u];
            struct pyo_ir_value *right = &stack[depth - 1u];
            if (!binary_operation(opcode, left, right, &result)) goto done;
            clear_value(left);
            clear_value(right);
            stack[depth - 2u] = result;
            --depth;
            ++pc;
        } else if (opcode >= PYO_OP_COMPARE_EQ && opcode <= PYO_OP_COMPARE_GE) {
            struct pyo_ir_value *left = &stack[depth - 2u];
            struct pyo_ir_value *right = &stack[depth - 1u];
            int order;
            int comparison;
            if (!value_order(left, right, &order)) goto done;
            if (opcode == PYO_OP_COMPARE_EQ) comparison = order == 0;
            else if (opcode == PYO_OP_COMPARE_NE) comparison = order != 0;
            else if (opcode == PYO_OP_COMPARE_LT) comparison = order < 0;
            else if (opcode == PYO_OP_COMPARE_LE) comparison = order <= 0;
            else if (opcode == PYO_OP_COMPARE_GT) comparison = order > 0;
            else comparison = order >= 0;
            clear_value(left);
            clear_value(right);
            memset(left, 0, sizeof(*left));
            left->tag = PYO_VALUE_BOOL;
            left->integer = comparison;
            left->size = 1u;
            --depth;
            ++pc;
        } else if (opcode == PYO_OP_JUMP_IF_FALSE_OR_POP) {
            if (!truthy(&stack[depth - 1u])) pc = operand;
            else {
                clear_value(&stack[--depth]);
                ++pc;
            }
        } else if (opcode == PYO_OP_JUMP_IF_TRUE_OR_POP) {
            if (truthy(&stack[depth - 1u])) pc = operand;
            else {
                clear_value(&stack[--depth]);
                ++pc;
            }
        } else if (opcode == PYO_OP_POP_JUMP_IF_FALSE) {
            int condition = truthy(&stack[depth - 1u]);
            clear_value(&stack[--depth]);
            pc = condition ? pc + 1u : operand;
        } else if (opcode == PYO_OP_JUMP) {
            pc = operand;
        } else if (opcode == PYO_OP_RETURN) {
            if (!encode_result(&stack[0], result_out, result_size_out)) goto done;
            ok = 1;
            break;
        } else {
            goto done;
        }
    }

done:
    {
        uint16_t index;
        for (index = 0u; index < program->max_stack; ++index) {
            clear_value(&stack[index]);
        }
    }
    crypto_wipe(stack, (size_t)program->max_stack * sizeof(*stack));
    free(stack);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Native Function IR v2                                                     */
/* ------------------------------------------------------------------------- */

struct pyo_v2_context {
    size_t allocated;
};

struct pyo_v2_bigint {
    int sign;                 /* -1, 0, or 1 */
    uint32_t *limbs;          /* little-endian base-2^32 magnitude */
    size_t count;
    size_t capacity;
};

struct pyo_v2_value {
    uint8_t tag;
    uint8_t owns_data;
    int boolean;
    struct pyo_v2_bigint integer;
    const uint8_t *data;
    size_t size;
};

struct pyo_v2_program {
    uint16_t argument_count;
    uint16_t result_type;
    uint16_t max_stack;
    uint16_t local_count;
    uint16_t capability_count;
    uint32_t constant_count;
    uint32_t instruction_count;
    uint32_t max_steps;
    uint32_t max_value_bytes;
    const uint8_t *argument_types;
    const uint8_t *local_types;
    struct pyo_v2_value *constants;
    size_t constant_slots;
    const uint8_t *instructions;
};

static void *pyo_v2_alloc(struct pyo_v2_context *context, size_t size)
{
    void *result;
    if (!context || !size || context->allocated > SIZE_MAX - size) return NULL;
    result = calloc(1u, size);
    if (!result) return NULL;
    context->allocated += size;
    return result;
}

static void pyo_v2_free(struct pyo_v2_context *context, void *pointer, size_t size)
{
    if (!pointer) return;
    crypto_wipe(pointer, size);
    free(pointer);
    if (context && size <= context->allocated) context->allocated -= size;
}

static int pyo_v2_tick(struct pyo_v2_context *context, uint32_t count)
{
    (void)count;
    return context != NULL;
}

static int pyo_v2_tick_bytes(
    struct pyo_v2_context *context, size_t bytes)
{
    (void)bytes;
    return context != NULL;
}

static void pyo_v2_bigint_clear(
    struct pyo_v2_context *context, struct pyo_v2_bigint *value)
{
    if (!value) return;
    if (value->limbs) {
        pyo_v2_free(context, value->limbs, value->capacity * sizeof(*value->limbs));
    }
    memset(value, 0, sizeof(*value));
}

static void pyo_v2_bigint_trim(struct pyo_v2_bigint *value)
{
    if (!value) return;
    while (value->count && value->limbs[value->count - 1u] == 0u) --value->count;
    if (!value->count) value->sign = 0;
}

static int pyo_v2_bigint_allocate(
    struct pyo_v2_context *context, struct pyo_v2_bigint *value, size_t count)
{
    if (!value ||
        (count && count > SIZE_MAX / sizeof(uint32_t))) return 0;
    memset(value, 0, sizeof(*value));
    if (!count) return 1;
    value->limbs = (uint32_t *)pyo_v2_alloc(context, count * sizeof(*value->limbs));
    if (!value->limbs) return 0;
    value->capacity = count;
    value->count = count;
    return 1;
}

static int pyo_v2_bigint_clone(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *source,
    struct pyo_v2_bigint *target)
{
    if (!source || !target ||
        (source->count && source->count > SIZE_MAX / sizeof(*source->limbs)) ||
        !pyo_v2_bigint_allocate(context, target, source->count)) return 0;
    if (source->count) {
        memcpy(target->limbs, source->limbs, source->count * sizeof(*target->limbs));
    }
    target->sign = source->sign;
    return 1;
}

static int pyo_v2_bigint_from_u32(
    struct pyo_v2_context *context, uint32_t number, struct pyo_v2_bigint *target)
{
    if (!pyo_v2_bigint_allocate(context, target, number ? 1u : 0u)) return 0;
    if (number) {
        target->limbs[0] = number;
        target->sign = 1;
    }
    return 1;
}

static int pyo_v2_bigint_from_payload(
    struct pyo_v2_context *context, const uint8_t *payload, size_t size,
    struct pyo_v2_bigint *target)
{
    size_t magnitude_size;
    size_t index;
    size_t words;
    int sign;
    if (!context || !payload || !target || !size) return 0;
    /* The emitter's canonical zero is sign=0 followed by one zero
     * magnitude byte.  Negative zero and leading-zero magnitudes are not
     * accepted. */
    if (size < 2u || payload[0] > 1u) return 0;
    if (payload[1] == 0u) {
        if (size != 2u || payload[0] != 0u) return 0;
        return pyo_v2_bigint_allocate(context, target, 0u);
    }
    sign = payload[0] ? -1 : 1;
    magnitude_size = size - 1u;
    if (magnitude_size > SIZE_MAX - 3u) return 0;
    words = (magnitude_size + 3u) / 4u;
    if (!pyo_v2_bigint_allocate(context, target, words)) return 0;
    for (index = 0u; index < magnitude_size; ++index) {
        size_t reverse = magnitude_size - 1u - index;
        target->limbs[reverse / 4u] |=
            (uint32_t)payload[1u + index] << ((reverse % 4u) * 8u);
    }
    target->sign = sign;
    pyo_v2_bigint_trim(target);
    if (!target->sign) {
        pyo_v2_bigint_clear(context, target);
        return 0; /* negative/positive zero and leading-zero magnitude */
    }
    return 1;
}

static int pyo_v2_bigint_compare_mag(
    const struct pyo_v2_bigint *left, const struct pyo_v2_bigint *right)
{
    size_t index;
    if (left->count < right->count) return -1;
    if (left->count > right->count) return 1;
    for (index = left->count; index; --index) {
        uint32_t a = left->limbs[index - 1u];
        uint32_t b = right->limbs[index - 1u];
        if (a < b) return -1;
        if (a > b) return 1;
    }
    return 0;
}

static int pyo_v2_bigint_compare(
    const struct pyo_v2_bigint *left, const struct pyo_v2_bigint *right)
{
    int magnitude;
    if (left->sign < right->sign) return -1;
    if (left->sign > right->sign) return 1;
    if (!left->sign) return 0;
    magnitude = pyo_v2_bigint_compare_mag(left, right);
    return left->sign < 0 ? -magnitude : magnitude;
}

static int pyo_v2_bigint_add_mag(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *result)
{
    size_t maximum = left->count > right->count ? left->count : right->count;
    size_t index;
    uint64_t carry = 0u;
    if (maximum == SIZE_MAX ||
        !pyo_v2_bigint_allocate(context, result, maximum + 1u)) return 0;
    for (index = 0u; index < maximum; ++index) {
        uint64_t sum = carry;
        if (!pyo_v2_tick(context, 1u)) {
            pyo_v2_bigint_clear(context, result);
            return 0;
        }
        if (index < left->count) sum += left->limbs[index];
        if (index < right->count) sum += right->limbs[index];
        result->limbs[index] = (uint32_t)sum;
        carry = sum >> 32u;
    }
    result->limbs[maximum] = (uint32_t)carry;
    result->sign = 1;
    pyo_v2_bigint_trim(result);
    return 1;
}

static int pyo_v2_bigint_sub_mag(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *result)
{
    size_t index;
    uint64_t borrow = 0u;
    if (!left || !right || pyo_v2_bigint_compare_mag(left, right) < 0 ||
        !pyo_v2_bigint_allocate(context, result, left->count)) return 0;
    for (index = 0u; index < left->count; ++index) {
        uint64_t subtrahend = borrow + (index < right->count ? right->limbs[index] : 0u);
        uint64_t minuend = left->limbs[index];
        if (!pyo_v2_tick(context, 1u)) {
            pyo_v2_bigint_clear(context, result);
            return 0;
        }
        result->limbs[index] = (uint32_t)(minuend - subtrahend);
        borrow = minuend < subtrahend ? 1u : 0u;
    }
    if (borrow) {
        pyo_v2_bigint_clear(context, result);
        return 0;
    }
    result->sign = 1;
    pyo_v2_bigint_trim(result);
    return 1;
}

static int pyo_v2_bigint_add(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *result)
{
    int comparison;
    if (!left->sign) return pyo_v2_bigint_clone(context, right, result);
    if (!right->sign) return pyo_v2_bigint_clone(context, left, result);
    if (left->sign == right->sign) {
        if (!pyo_v2_bigint_add_mag(context, left, right, result)) return 0;
        result->sign = left->sign;
        return 1;
    }
    comparison = pyo_v2_bigint_compare_mag(left, right);
    if (!comparison) return pyo_v2_bigint_allocate(context, result, 0u);
    if (comparison > 0) {
        if (!pyo_v2_bigint_sub_mag(context, left, right, result)) return 0;
        result->sign = left->sign;
    } else {
        if (!pyo_v2_bigint_sub_mag(context, right, left, result)) return 0;
        result->sign = right->sign;
    }
    return 1;
}

static int pyo_v2_bigint_subtract(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *result)
{
    struct pyo_v2_bigint inverse;
    int ok;
    memset(&inverse, 0, sizeof(inverse));
    if (!pyo_v2_bigint_clone(context, right, &inverse)) return 0;
    inverse.sign = -inverse.sign;
    ok = pyo_v2_bigint_add(context, left, &inverse, result);
    pyo_v2_bigint_clear(context, &inverse);
    return ok;
}

static int pyo_v2_bigint_multiply(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *result)
{
    size_t index;
    if (!left->sign || !right->sign) return pyo_v2_bigint_allocate(context, result, 0u);
    if (right->count == SIZE_MAX ||
        left->count > SIZE_MAX - right->count - 1u ||
        !pyo_v2_bigint_allocate(context, result, left->count + right->count + 1u)) return 0;
    for (index = 0u; index < left->count; ++index) {
        size_t offset;
        uint64_t carry = 0u;
        for (offset = 0u; offset < right->count; ++offset) {
            uint64_t product = (uint64_t)left->limbs[index] * right->limbs[offset] +
                result->limbs[index + offset] + carry;
            if (!pyo_v2_tick(context, 1u)) {
                pyo_v2_bigint_clear(context, result);
                return 0;
            }
            result->limbs[index + offset] = (uint32_t)product;
            carry = product >> 32u;
        }
        offset = index + right->count;
        while (carry) {
            uint64_t sum;
            if (offset >= result->capacity) {
                pyo_v2_bigint_clear(context, result);
                return 0;
            }
            sum = (uint64_t)result->limbs[offset] + carry;
            result->limbs[offset] = (uint32_t)sum;
            carry = sum >> 32u;
            ++offset;
        }
    }
    result->sign = left->sign == right->sign ? 1 : -1;
    pyo_v2_bigint_trim(result);
    return 1;
}

static int pyo_v2_bigint_bit_length(
    const struct pyo_v2_bigint *value, size_t *bits_out)
{
    uint32_t top;
    size_t bits = 0u;
    size_t base;
    if (!value || !bits_out) return 0;
    if (!value->count) {
        *bits_out = 0u;
        return 1;
    }
    if (value->count > SIZE_MAX / 32u) return 0;
    top = value->limbs[value->count - 1u];
    while (top) {
        ++bits;
        top >>= 1u;
    }
    base = (value->count - 1u) * 32u;
    if (base > SIZE_MAX - bits) return 0;
    *bits_out = base + bits;
    return 1;
}

static int pyo_v2_bigint_get_bit(const struct pyo_v2_bigint *value, size_t bit)
{
    size_t word = bit / 32u;
    return word < value->count && ((value->limbs[word] >> (bit % 32u)) & 1u);
}

static int pyo_v2_bigint_set_bit(struct pyo_v2_bigint *value, size_t bit)
{
    size_t word = bit / 32u;
    if (!value || word >= value->capacity) return 0;
    value->limbs[word] |= (uint32_t)1u << (bit % 32u);
    if (value->count <= word) {
        if (word == SIZE_MAX) return 0;
        value->count = word + 1u;
    }
    return 1;
}

static int pyo_v2_bigint_add_one_mag(
    struct pyo_v2_context *context, struct pyo_v2_bigint *value)
{
    size_t index;
    if (!value) return 0;
    if (!value->sign) {
        if (value->capacity) {
            value->limbs[0] = 1u;
            value->count = 1u;
            value->sign = 1;
            return 1;
        }
        return pyo_v2_bigint_from_u32(context, 1u, value);
    }
    if (value->count == value->capacity) {
        struct pyo_v2_bigint expanded;
        if (value->count == SIZE_MAX) return 0;
        if (!pyo_v2_bigint_allocate(context, &expanded, value->count + 1u)) return 0;
        memcpy(expanded.limbs, value->limbs, value->count * sizeof(*value->limbs));
        expanded.sign = value->sign;
        pyo_v2_bigint_clear(context, value);
        *value = expanded;
    }
    for (index = 0u; index < value->count; ++index) {
        if (!pyo_v2_tick(context, 1u)) return 0;
        ++value->limbs[index];
        if (value->limbs[index]) return 1;
    }
    value->limbs[value->count++] = 1u;
    return 1;
}

static int pyo_v2_bigint_lshift_one_mag(
    struct pyo_v2_context *context, struct pyo_v2_bigint *value, int bit)
{
    size_t index;
    uint64_t carry = (uint64_t)(bit != 0);
    if (!value) return 0;
    if (!value->sign) {
        if (!bit) return 1;
        if (value->capacity) {
            value->limbs[0] = 1u;
            value->count = 1u;
            value->sign = 1;
            return 1;
        }
        return pyo_v2_bigint_from_u32(context, 1u, value);
    }
    if (value->count == value->capacity) {
        struct pyo_v2_bigint expanded;
        if (value->count == SIZE_MAX) return 0;
        if (!pyo_v2_bigint_allocate(context, &expanded, value->count + 1u)) return 0;
        memcpy(expanded.limbs, value->limbs, value->count * sizeof(*value->limbs));
        expanded.sign = value->sign;
        pyo_v2_bigint_clear(context, value);
        *value = expanded;
    }
    for (index = 0u; index < value->count; ++index) {
        uint64_t next;
        if (!pyo_v2_tick(context, 1u)) return 0;
        next = ((uint64_t)value->limbs[index] << 1u) | carry;
        value->limbs[index] = (uint32_t)next;
        carry = next >> 32u;
    }
    if (carry) value->limbs[value->count++] = (uint32_t)carry;
    return 1;
}

static int pyo_v2_bigint_sub_mag_inplace(
    struct pyo_v2_context *context, struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right)
{
    size_t index;
    uint64_t borrow = 0u;
    if (!left || !right || pyo_v2_bigint_compare_mag(left, right) < 0) return 0;
    for (index = 0u; index < left->count; ++index) {
        uint64_t subtrahend = borrow + (index < right->count ? right->limbs[index] : 0u);
        uint64_t minuend = left->limbs[index];
        if (!pyo_v2_tick(context, 1u)) return 0;
        left->limbs[index] = (uint32_t)(minuend - subtrahend);
        borrow = minuend < subtrahend ? 1u : 0u;
    }
    if (borrow) return 0;
    pyo_v2_bigint_trim(left);
    return 1;
}

static int pyo_v2_bigint_divmod_mag(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *numerator,
    const struct pyo_v2_bigint *denominator, struct pyo_v2_bigint *quotient,
    struct pyo_v2_bigint *remainder)
{
    size_t bit;
    size_t bits;
    if (!numerator || !denominator || !denominator->sign || !quotient || !remainder)
        return 0;
    if (!numerator->sign) {
        return pyo_v2_bigint_allocate(context, quotient, 0u) &&
            pyo_v2_bigint_allocate(context, remainder, 0u);
    }
    if (pyo_v2_bigint_compare_mag(numerator, denominator) < 0) {
        return pyo_v2_bigint_allocate(context, quotient, 0u) &&
            pyo_v2_bigint_clone(context, numerator, remainder);
    }
    if (!pyo_v2_bigint_bit_length(numerator, &bits) ||
        bits > SIZE_MAX - 31u || denominator->count == SIZE_MAX ||
        !pyo_v2_bigint_allocate(context, quotient, (bits + 31u) / 32u) ||
        !pyo_v2_bigint_allocate(context, remainder, denominator->count + 1u)) {
        pyo_v2_bigint_clear(context, quotient);
        pyo_v2_bigint_clear(context, remainder);
        return 0;
    }
    quotient->sign = 1;
    quotient->count = 0u;
    remainder->count = 0u;
    remainder->sign = 0;
    for (bit = bits; bit; --bit) {
        if (!pyo_v2_bigint_lshift_one_mag(context, remainder,
                                           pyo_v2_bigint_get_bit(numerator, bit - 1u))) {
            pyo_v2_bigint_clear(context, quotient);
            pyo_v2_bigint_clear(context, remainder);
            return 0;
        }
        if (pyo_v2_bigint_compare_mag(remainder, denominator) >= 0) {
            if (!pyo_v2_bigint_sub_mag_inplace(context, remainder, denominator)) {
                pyo_v2_bigint_clear(context, quotient);
                pyo_v2_bigint_clear(context, remainder);
                return 0;
            }
            if (!pyo_v2_bigint_set_bit(quotient, bit - 1u)) {
                pyo_v2_bigint_clear(context, quotient);
                pyo_v2_bigint_clear(context, remainder);
                return 0;
            }
        }
    }
    pyo_v2_bigint_trim(quotient);
    pyo_v2_bigint_trim(remainder);
    return 1;
}

static int pyo_v2_bigint_floor_divmod(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *quotient,
    struct pyo_v2_bigint *remainder)
{
    int signs_differ;
    if (!right || !right->sign ||
        !pyo_v2_bigint_divmod_mag(context, left, right, quotient, remainder)) return 0;
    signs_differ = left->sign && left->sign != right->sign;
    if (signs_differ && remainder->sign) {
        struct pyo_v2_bigint adjusted;
        memset(&adjusted, 0, sizeof(adjusted));
        if (!pyo_v2_bigint_sub_mag(context, right, remainder, &adjusted) ||
            !pyo_v2_bigint_add_one_mag(context, quotient)) {
            pyo_v2_bigint_clear(context, &adjusted);
            pyo_v2_bigint_clear(context, quotient);
            pyo_v2_bigint_clear(context, remainder);
            return 0;
        }
        pyo_v2_bigint_clear(context, remainder);
        *remainder = adjusted;
        remainder->sign = right->sign;
    } else if (remainder->sign) {
        remainder->sign = right->sign;
    }
    if (quotient->sign) quotient->sign = signs_differ ? -1 : 1;
    return 1;
}

static int pyo_v2_bigint_to_shift(
    const struct pyo_v2_bigint *value, size_t *shift_out)
{
    size_t index;
    size_t number = 0u;
    if (!value || !shift_out || value->sign < 0) return 0;
#if SIZE_MAX > UINT32_MAX
    if (value->count > 2u) return 0;
    for (index = value->count; index; --index) {
        uint32_t limb = value->limbs[index - 1u];
        if (number > (SIZE_MAX - (size_t)limb) / UINT64_C(0x100000000)) return 0;
        number = number * (size_t)UINT64_C(0x100000000) + (size_t)limb;
    }
#else
    if (value->count > 1u) return 0;
    if (value->count) number = (size_t)value->limbs[0];
#endif
    *shift_out = (size_t)number;
    return 1;
}

static int pyo_v2_bigint_lshift(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *result)
{
    size_t shift;
    size_t word_shift;
    unsigned int bit_shift;
    size_t index;
    uint64_t carry = 0u;
    if (!right || right->sign < 0) return 0;
    if (!left->sign) return pyo_v2_bigint_allocate(context, result, 0u);
    if (!pyo_v2_bigint_to_shift(right, &shift)) return 0;
    word_shift = shift / 32u;
    bit_shift = (unsigned int)(shift % 32u);
    if (left->count > SIZE_MAX - word_shift ||
        left->count + word_shift == SIZE_MAX ||
        !pyo_v2_bigint_allocate(context, result, left->count + word_shift + 1u)) return 0;
    for (index = 0u; index < left->count; ++index) {
        uint64_t word;
        if (!pyo_v2_tick(context, 1u)) {
            pyo_v2_bigint_clear(context, result);
            return 0;
        }
        word = ((uint64_t)left->limbs[index] << bit_shift) | carry;
        result->limbs[index + word_shift] = (uint32_t)word;
        carry = word >> 32u;
    }
    result->limbs[left->count + word_shift] = (uint32_t)carry;
    result->sign = left->sign;
    pyo_v2_bigint_trim(result);
    return 1;
}

static int pyo_v2_bigint_rshift_mag(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    size_t shift, struct pyo_v2_bigint *result, int *lost_bits)
{
    size_t word_shift = shift / 32u;
    unsigned int bit_shift = (unsigned int)(shift % 32u);
    size_t index;
    int lost = 0;
    if (lost_bits) *lost_bits = 0;
    if (word_shift >= left->count) {
        for (index = 0u; index < left->count; ++index) lost |= left->limbs[index] != 0u;
        if (lost_bits) *lost_bits = lost;
        return pyo_v2_bigint_allocate(context, result, 0u);
    }
    for (index = 0u; index < word_shift; ++index) lost |= left->limbs[index] != 0u;
    if (!pyo_v2_bigint_allocate(context, result, left->count - word_shift)) return 0;
    for (index = word_shift; index < left->count; ++index) {
        uint64_t word = left->limbs[index];
        size_t output = index - word_shift;
        if (!pyo_v2_tick(context, 1u)) {
            pyo_v2_bigint_clear(context, result);
            return 0;
        }
        if (bit_shift) {
            if (index == word_shift) lost |= (word & (((uint32_t)1u << bit_shift) - 1u)) != 0u;
            result->limbs[output] |= (uint32_t)(word >> bit_shift);
            if (index + 1u < left->count) {
                result->limbs[output] |= left->limbs[index + 1u] << (32u - bit_shift);
            }
        } else {
            result->limbs[output] = (uint32_t)word;
        }
    }
    result->sign = 1;
    pyo_v2_bigint_trim(result);
    if (lost_bits) *lost_bits = lost;
    return 1;
}

static int pyo_v2_bigint_rshift(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *left,
    const struct pyo_v2_bigint *right, struct pyo_v2_bigint *result)
{
    size_t shift;
    int lost = 0;
    if (!right || right->sign < 0) return 0;
    if (!pyo_v2_bigint_to_shift(right, &shift)) {
        if (!left->sign || left->sign > 0) return pyo_v2_bigint_allocate(context, result, 0u);
        if (!pyo_v2_bigint_from_u32(context, 1u, result)) return 0;
        result->sign = -1;
        return 1;
    }
    if (!left->sign) return pyo_v2_bigint_allocate(context, result, 0u);
    if (!pyo_v2_bigint_rshift_mag(context, left, shift, result, &lost)) return 0;
    if (left->sign < 0) {
        if (lost && !pyo_v2_bigint_add_one_mag(context, result)) {
            pyo_v2_bigint_clear(context, result);
            return 0;
        }
        if (result->sign) result->sign = -1;
    }
    return 1;
}

static int pyo_v2_bigint_bitwise(
    struct pyo_v2_context *context, uint8_t opcode,
    const struct pyo_v2_bigint *left, const struct pyo_v2_bigint *right,
    struct pyo_v2_bigint *result)
{
    size_t bits;
    size_t right_bits;
    size_t words;
    size_t index;
    uint32_t *a = NULL;
    uint32_t *b = NULL;
    int negative;
    if (!pyo_v2_bigint_bit_length(left, &bits) ||
        !pyo_v2_bigint_bit_length(right, &right_bits)) return 0;
    if (right_bits > bits) bits = right_bits;
    if (bits > SIZE_MAX - 32u) return 0;
    words = (bits + 1u + 31u) / 32u;
    if (!words || words > SIZE_MAX / sizeof(*a)) return 0;
    a = (uint32_t *)pyo_v2_alloc(context, words * sizeof(*a));
    b = (uint32_t *)pyo_v2_alloc(context, words * sizeof(*b));
    if (!a || !b || !pyo_v2_bigint_allocate(context, result, words)) goto fail;
    for (index = 0u; index < left->count && index < words; ++index) a[index] = left->limbs[index];
    for (index = 0u; index < right->count && index < words; ++index) b[index] = right->limbs[index];
    if (left->sign < 0) {
        uint64_t carry = 1u;
        for (index = 0u; index < words; ++index) {
            uint64_t word = (uint64_t)(~a[index]) + carry;
            a[index] = (uint32_t)word;
            carry = word >> 32u;
        }
    }
    if (right->sign < 0) {
        uint64_t carry = 1u;
        for (index = 0u; index < words; ++index) {
            uint64_t word = (uint64_t)(~b[index]) + carry;
            b[index] = (uint32_t)word;
            carry = word >> 32u;
        }
    }
    for (index = 0u; index < words; ++index) {
        if (!pyo_v2_tick(context, 1u)) goto fail;
        if (opcode == PYO_OP_BINARY_AND) result->limbs[index] = a[index] & b[index];
        else if (opcode == PYO_OP_BINARY_OR) result->limbs[index] = a[index] | b[index];
        else if (opcode == PYO_OP_BINARY_XOR) result->limbs[index] = a[index] ^ b[index];
        else goto fail;
    }
    negative = (result->limbs[words - 1u] & 0x80000000u) != 0u;
    if (negative) {
        uint64_t carry = 1u;
        for (index = 0u; index < words; ++index) {
            uint64_t word = (uint64_t)(~result->limbs[index]) + carry;
            result->limbs[index] = (uint32_t)word;
            carry = word >> 32u;
        }
    }
    result->sign = negative ? -1 : 1;
    pyo_v2_bigint_trim(result);
    pyo_v2_free(context, a, words * sizeof(*a));
    pyo_v2_free(context, b, words * sizeof(*b));
    return 1;

fail:
    pyo_v2_bigint_clear(context, result);
    pyo_v2_free(context, a, words * sizeof(*a));
    pyo_v2_free(context, b, words * sizeof(*b));
    return 0;
}

static int pyo_v2_bigint_unary(
    struct pyo_v2_context *context, uint8_t opcode,
    const struct pyo_v2_bigint *source, struct pyo_v2_bigint *result)
{
    struct pyo_v2_bigint one;
    struct pyo_v2_bigint negated;
    int ok = 0;
    if (!context || !source || !result) return 0;
    memset(&one, 0, sizeof(one));
    memset(&negated, 0, sizeof(negated));
    if (opcode == PYO_OP_UNARY_POS) {
        return pyo_v2_bigint_clone(context, source, result);
    }
    if (opcode == PYO_OP_UNARY_NEG) {
        if (!pyo_v2_bigint_clone(context, source, result)) return 0;
        if (result->sign) result->sign = -result->sign;
        return 1;
    }
    if (opcode != PYO_OP_UNARY_INV ||
        !pyo_v2_bigint_clone(context, source, &negated) ||
        !pyo_v2_bigint_from_u32(context, 1u, &one)) goto done;
    if (negated.sign) negated.sign = -negated.sign;
    ok = pyo_v2_bigint_subtract(context, &negated, &one, result);

done:
    pyo_v2_bigint_clear(context, &one);
    pyo_v2_bigint_clear(context, &negated);
    return ok;
}

static void pyo_v2_value_clear(
    struct pyo_v2_context *context, struct pyo_v2_value *value)
{
    if (!value) return;
    pyo_v2_bigint_clear(context, &value->integer);
    if (value->owns_data && value->data) {
        pyo_v2_free(context, (void *)value->data, value->size);
    }
    memset(value, 0, sizeof(*value));
}

static void pyo_v2_values_clear(
    struct pyo_v2_context *context, struct pyo_v2_value *values, size_t count)
{
    size_t index;
    if (!values) return;
    for (index = 0u; index < count; ++index) pyo_v2_value_clear(context, &values[index]);
    pyo_v2_free(context, values,
                (size_t)(count ? count : 1u) * sizeof(*values));
}

static int pyo_v2_value_clone(
    struct pyo_v2_context *context, const struct pyo_v2_value *source,
    struct pyo_v2_value *target)
{
    if (!source || !target || !valid_tag(source->tag)) return 0;
    memset(target, 0, sizeof(*target));
    target->tag = source->tag;
    target->boolean = source->boolean;
    if (source->tag == PYO_VALUE_INT64) {
        if (!pyo_v2_bigint_clone(context, &source->integer, &target->integer)) return 0;
    } else if (source->tag == PYO_VALUE_TEXT || source->tag == PYO_VALUE_BYTES) {
        if (source->size) {
            uint8_t *copy = (uint8_t *)pyo_v2_alloc(context, source->size);
            if (!copy) return 0;
            memcpy(copy, source->data, source->size);
            target->data = copy;
            target->owns_data = 1u;
        }
        target->size = source->size;
    }
    return 1;
}

static int pyo_v2_truthy(const struct pyo_v2_value *value)
{
    if (!value) return 0;
    if (value->tag == PYO_VALUE_NONE) return 0;
    if (value->tag == PYO_VALUE_BOOL) return value->boolean != 0;
    if (value->tag == PYO_VALUE_INT64) return value->integer.sign != 0;
    return value->size != 0u;
}

static int pyo_v2_compare_bytes(
    struct pyo_v2_context *context,
    const struct pyo_v2_value *left, const struct pyo_v2_value *right,
    int *order_out)
{
    size_t common;
    int order;
    if (!context || !left || !right || !order_out ||
        !pyo_v2_tick_bytes(context,
            left->size > right->size ? left->size : right->size)) return 0;
    common = left->size < right->size ? left->size : right->size;
    order = common ? memcmp(left->data, right->data, common) : 0;
    if (order < 0) *order_out = -1;
    else if (order > 0) *order_out = 1;
    else if (left->size < right->size) *order_out = -1;
    else if (left->size > right->size) *order_out = 1;
    else *order_out = 0;
    return 1;
}

static int pyo_v2_value_order(
    struct pyo_v2_context *context,
    const struct pyo_v2_value *left, const struct pyo_v2_value *right,
    int *order_out)
{
    if (!left || !right || !order_out || left->tag != right->tag) return 0;
    if (left->tag == PYO_VALUE_NONE) {
        *order_out = 0;
    } else if (left->tag == PYO_VALUE_BOOL) {
        *order_out = left->boolean < right->boolean ? -1 :
            left->boolean > right->boolean ? 1 : 0;
    } else if (left->tag == PYO_VALUE_INT64) {
        *order_out = pyo_v2_bigint_compare(&left->integer, &right->integer);
    } else if (left->tag == PYO_VALUE_TEXT || left->tag == PYO_VALUE_BYTES) {
        if (!pyo_v2_compare_bytes(context, left, right, order_out)) return 0;
    } else {
        return 0;
    }
    return 1;
}

static int pyo_v2_bigint_to_size(
    const struct pyo_v2_bigint *value, size_t limit, size_t *output)
{
    const uint64_t base = UINT64_C(0x100000000);
    uint64_t limit64;
    size_t index;
    size_t number = 0u;
    if (!value || !output || value->sign < 0 || value->count > 2u) return 0;
    /* The caller only uses this helper for bounded sizes.  Convert through
     * uint64_t with an explicit base check instead of SIZE_MAX >> 32: the
     * latter is not a portable expression on 32-bit targets (the shift
     * count equals the width of size_t), and the old check also rejected
     * otherwise valid two-limb values on 64-bit targets. */
    if ((uintmax_t)limit > (uintmax_t)UINT64_MAX) return 0;
    limit64 = (uint64_t)limit;
    for (index = value->count; index; --index) {
        uint64_t limb = (uint64_t)value->limbs[index - 1u];
        if (limb > limit64 || number > (limit64 - limb) / base) return 0;
        number = number * base + limb;
    }
    if (number > limit64) return 0;
    *output = number;
    return 1;
}

static int pyo_v2_sequence_result(
    struct pyo_v2_context *context, uint8_t tag, size_t size,
    struct pyo_v2_value *result)
{
    uint8_t *data;
    if (!context || !result || (tag != PYO_VALUE_TEXT && tag != PYO_VALUE_BYTES)) return 0;
    memset(result, 0, sizeof(*result));
    result->tag = tag;
    result->size = size;
    if (!size) return 1;
    data = (uint8_t *)pyo_v2_alloc(context, size);
    if (!data) return 0;
    result->data = data;
    result->owns_data = 1u;
    return 1;
}

static int pyo_v2_binary_operation(
    struct pyo_v2_context *context, uint8_t opcode,
    const struct pyo_v2_value *left, const struct pyo_v2_value *right,
    struct pyo_v2_value *result)
{
    size_t count;
    size_t size;
    size_t index;
    if (!context || !left || !right || !result) return 0;
    memset(result, 0, sizeof(*result));
    if (opcode == PYO_OP_BINARY_ADD && left->tag == right->tag &&
        (left->tag == PYO_VALUE_TEXT || left->tag == PYO_VALUE_BYTES)) {
        if (left->size > SIZE_MAX - right->size) return 0;
        size = left->size + right->size;
        if (!pyo_v2_sequence_result(context, left->tag, size, result)) return 0;
        if (left->size) memcpy((uint8_t *)result->data, left->data, left->size);
        if (right->size) memcpy((uint8_t *)result->data + left->size, right->data, right->size);
        return 1;
    }
    if (opcode == PYO_OP_BINARY_MUL &&
        (left->tag == PYO_VALUE_TEXT || left->tag == PYO_VALUE_BYTES) &&
        right->tag == PYO_VALUE_INT64) {
        if (!left->size || right->integer.sign < 0) {
            return pyo_v2_sequence_result(context, left->tag, 0u, result);
        }
        if (!pyo_v2_bigint_to_size(&right->integer,
                                   SIZE_MAX / left->size, &count)) return 0;
        size = left->size * count;
        if (!pyo_v2_sequence_result(context, left->tag, size, result)) return 0;
        for (index = 0u; index < count; ++index) {
            memcpy((uint8_t *)result->data + index * left->size,
                   left->data, left->size);
        }
        return 1;
    }
    if (left->tag != PYO_VALUE_INT64 || right->tag != PYO_VALUE_INT64) return 0;
    result->tag = PYO_VALUE_INT64;
    if (opcode == PYO_OP_BINARY_ADD) {
        return pyo_v2_bigint_add(context, &left->integer, &right->integer,
                                 &result->integer);
    }
    if (opcode == PYO_OP_BINARY_SUB) {
        return pyo_v2_bigint_subtract(context, &left->integer, &right->integer,
                                      &result->integer);
    }
    if (opcode == PYO_OP_BINARY_MUL) {
        return pyo_v2_bigint_multiply(context, &left->integer, &right->integer,
                                      &result->integer);
    }
    if (opcode == PYO_OP_BINARY_FLOORDIV || opcode == PYO_OP_BINARY_MOD) {
        struct pyo_v2_bigint quotient;
        struct pyo_v2_bigint remainder;
        int ok;
        memset(&quotient, 0, sizeof(quotient));
        memset(&remainder, 0, sizeof(remainder));
        ok = pyo_v2_bigint_floor_divmod(context, &left->integer, &right->integer,
                                        &quotient, &remainder);
        if (ok) {
            if (opcode == PYO_OP_BINARY_FLOORDIV) result->integer = quotient;
            else result->integer = remainder;
            memset(opcode == PYO_OP_BINARY_FLOORDIV ? &quotient : &remainder,
                   0, sizeof(struct pyo_v2_bigint));
        }
        pyo_v2_bigint_clear(context, &quotient);
        pyo_v2_bigint_clear(context, &remainder);
        return ok;
    }
    if (opcode == PYO_OP_BINARY_LSHIFT) {
        return pyo_v2_bigint_lshift(context, &left->integer, &right->integer,
                                    &result->integer);
    }
    if (opcode == PYO_OP_BINARY_RSHIFT) {
        return pyo_v2_bigint_rshift(context, &left->integer, &right->integer,
                                    &result->integer);
    }
    if (opcode == PYO_OP_BINARY_AND || opcode == PYO_OP_BINARY_OR ||
        opcode == PYO_OP_BINARY_XOR) {
        return pyo_v2_bigint_bitwise(context, opcode, &left->integer,
                                     &right->integer, &result->integer);
    }
    return 0;
}

static int pyo_v2_parse_value(
    struct pyo_v2_context *context, const uint8_t **cursor, const uint8_t *end,
    struct pyo_v2_value *value, int allow_none)
{
    uint8_t tag;
    uint32_t size;
    const uint8_t *payload;
    if (!context || !cursor || !*cursor || !end || !value ||
        (size_t)(end - *cursor) < 8u) return 0;
    tag = (*cursor)[0];
    if (!valid_tag(tag) || (!allow_none && tag == PYO_VALUE_NONE) ||
        (*cursor)[1] || (*cursor)[2] || (*cursor)[3]) return 0;
    size = read_u32_at(*cursor + 4u);
    *cursor += 8u;
    if ((size_t)(end - *cursor) < size) return 0;
    payload = *cursor;
    *cursor += size;
    memset(value, 0, sizeof(*value));
    value->tag = tag;
    value->data = payload;
    value->size = size;
    if (tag == PYO_VALUE_NONE) {
        return size == 0u;
    }
    if (tag == PYO_VALUE_BOOL) {
        if (size != 1u || payload[0] > 1u) return 0;
        value->boolean = payload[0] != 0u;
        return 1;
    }
    if (tag == PYO_VALUE_INT64) {
        value->data = NULL;
        value->size = 0u;
        return pyo_v2_bigint_from_payload(context, payload, size, &value->integer);
    }
    if (tag == PYO_VALUE_TEXT && !valid_utf8(payload, size)) return 0;
    return 1;
}

static void pyo_v2_close_program(
    struct pyo_v2_context *context, struct pyo_v2_program *program)
{
    size_t index;
    if (!program) return;
    if (program->constants) {
        for (index = 0u; index < program->constant_count; ++index) {
            pyo_v2_value_clear(context, &program->constants[index]);
        }
        pyo_v2_free(context, program->constants,
                    program->constant_slots * sizeof(*program->constants));
    }
    memset(program, 0, sizeof(*program));
}

static int pyo_v2_parse_program(
    struct pyo_v2_context *context, const uint8_t *ir, size_t ir_size,
    struct pyo_v2_program *program)
{
    const uint8_t *cursor;
    const uint8_t *constant_end;
    uint16_t version;
    uint16_t reserved0;
    uint16_t reserved1;
    uint32_t constant_size;
    uint32_t flags;
    uint32_t index;
    size_t remaining;
    if (!context || !ir || !program || ir_size < PYO_IR_V2_HEADER_SIZE ||
        memcmp(ir, PYO_IR_V2_MAGIC, PYO_IR_MAGIC_SIZE) != 0) return 0;
    memset(program, 0, sizeof(*program));
    version = read_u16_at(ir + 8u);
    program->argument_count = read_u16_at(ir + 10u);
    program->result_type = read_u16_at(ir + 12u);
    program->max_stack = read_u16_at(ir + 14u);
    program->local_count = read_u16_at(ir + 16u);
    program->capability_count = read_u16_at(ir + 18u);
    reserved0 = read_u16_at(ir + 20u);
    reserved1 = read_u16_at(ir + 22u);
    program->constant_count = read_u32_at(ir + 24u);
    program->instruction_count = read_u32_at(ir + 28u);
    constant_size = read_u32_at(ir + 32u);
    program->max_steps = read_u32_at(ir + 36u);
    program->max_value_bytes = read_u32_at(ir + 40u);
    flags = read_u32_at(ir + 44u);
    if (version != PYO_IR_V2_VERSION || reserved0 || reserved1 || flags ||
        !valid_tag((uint8_t)program->result_type) || program->result_type > UINT8_MAX ||
        !program->max_stack ||
        program->capability_count > PYO_IR_V2_MAX_CAPABILITIES ||
        !program->instruction_count ||
        constant_size > ir_size - PYO_IR_V2_HEADER_SIZE) return 0;
    remaining = ir_size - PYO_IR_V2_HEADER_SIZE;
    if (program->argument_count > remaining ||
        program->local_count > remaining - program->argument_count ||
        constant_size > remaining - program->argument_count - program->local_count ||
        (uint64_t)program->instruction_count * PYO_IR_INSTRUCTION_SIZE !=
            remaining - program->argument_count - program->local_count - constant_size) return 0;
    cursor = ir + PYO_IR_V2_HEADER_SIZE;
    program->argument_types = cursor;
    for (index = 0u; index < program->argument_count; ++index) {
        if (!valid_argument_tag(cursor[index])) return 0;
    }
    cursor += program->argument_count;
    program->local_types = cursor;
    for (index = 0u; index < program->local_count; ++index) {
        if (!valid_tag(cursor[index])) return 0;
    }
    cursor += program->local_count;
    constant_end = cursor + constant_size;
    program->constant_slots = program->constant_count;
    if (program->constant_count) {
        if (program->constant_slots > SIZE_MAX / sizeof(*program->constants)) return 0;
        program->constants = (struct pyo_v2_value *)pyo_v2_alloc(
            context, program->constant_slots * sizeof(*program->constants));
        if (!program->constants) return 0;
    }
    for (index = 0u; index < program->constant_count; ++index) {
        if (!pyo_v2_parse_value(context, &cursor, constant_end,
                                &program->constants[index], 1)) {
            pyo_v2_close_program(context, program);
            return 0;
        }
    }
    if (cursor != constant_end) {
        pyo_v2_close_program(context, program);
        return 0;
    }
    program->instructions = cursor;
    return 1;
}

static int pyo_v2_binary_type(
    uint8_t opcode, uint8_t left, uint8_t right, uint8_t *result)
{
    if (!result) return 0;
    if (opcode == PYO_OP_BINARY_ADD && left == right &&
        (left == PYO_VALUE_INT64 || left == PYO_VALUE_TEXT || left == PYO_VALUE_BYTES)) {
        *result = left;
        return 1;
    }
    if (opcode == PYO_OP_BINARY_MUL &&
        (left == PYO_VALUE_TEXT || left == PYO_VALUE_BYTES) && right == PYO_VALUE_INT64) {
        *result = left;
        return 1;
    }
    if (left == PYO_VALUE_INT64 && right == PYO_VALUE_INT64 &&
        opcode >= PYO_OP_BINARY_ADD && opcode <= PYO_OP_BINARY_RSHIFT) {
        *result = PYO_VALUE_INT64;
        return 1;
    }
    return 0;
}

static int pyo_v2_capability_result(
    uint32_t operand, uint16_t depth, const uint8_t *types, uint8_t *result,
    uint32_t *capability_mask)
{
    uint32_t capability = operand >> 16u;
    uint32_t count = operand & 0xffffu;
    if (!result || !capability_mask || !count || count > depth ||
        capability < PYO_V2_CAP_COMPARE_DIGEST || capability > PYO_V2_CAP_TO_BYTES)
        return 0;
    if (capability == PYO_V2_CAP_COMPARE_DIGEST) {
        if (count != 2u || types[depth - 1u] != types[depth - 2u] ||
            (types[depth - 1u] != PYO_VALUE_TEXT && types[depth - 1u] != PYO_VALUE_BYTES))
            return 0;
        *result = PYO_VALUE_BOOL;
    } else if (capability == PYO_V2_CAP_BLAKE2S) {
        if ((count != 1u && count != 2u) || types[depth - count] != PYO_VALUE_BYTES ||
            (count == 2u && types[depth - 1u] != PYO_VALUE_BYTES)) return 0;
        *result = PYO_VALUE_BYTES;
    } else if (capability == PYO_V2_CAP_FROM_BYTES) {
        if (count != 1u || types[depth - 1u] != PYO_VALUE_BYTES) return 0;
        *result = PYO_VALUE_INT64;
    } else {
        if (count != 2u || types[depth - 2u] != PYO_VALUE_INT64 ||
            types[depth - 1u] != PYO_VALUE_INT64) return 0;
        *result = PYO_VALUE_BYTES;
    }
    *capability_mask |= (uint32_t)1u << (capability - 1u);
    return 1;
}

static unsigned int pyo_v2_popcount(uint32_t value)
{
    unsigned int count = 0u;
    while (value) {
        count += (unsigned int)(value & 1u);
        value >>= 1u;
    }
    return count;
}

/*
 * The Python IR vocabulary reserves three range opcodes, but there is no
 * stable operand/stack contract for them in the current wire format.  The
 * current Python lowering deliberately expands ``for range`` and ``while``
 * into ordinary local, arithmetic, compare, and jump instructions instead.
 * Keep the reserved values explicit and reject them in both validation and
 * execution until a versioned range contract is specified.  This is
 * fail-closed: a future emitter cannot accidentally make the native side
 * guess at range state or silently produce Python-incompatible results.
 */
static int pyo_v2_is_reserved_range_opcode(uint8_t opcode)
{
    return opcode == PYO_V2_OP_RANGE_INIT ||
           opcode == PYO_V2_OP_RANGE_CHECK ||
           opcode == PYO_V2_OP_RANGE_STEP;
}

static int pyo_v2_merge_state(
    const struct pyo_v2_program *program, uint32_t target, uint16_t depth,
    const uint8_t *types, const uint64_t *initialized, int32_t *depths,
    uint8_t *state_types, uint64_t *state_initialized, size_t local_words,
    uint32_t *queue, uint32_t *queue_tail, uint32_t *queue_count,
    uint8_t *pending, uint8_t *reachable)
{
    uint8_t *target_types;
    uint64_t *target_initialized;
    int state_changed = 0;
    if (!program || !queue || !queue_tail || !queue_count || !pending ||
        !reachable || target >= program->instruction_count) return 0;
    target_types = state_types + (size_t)target * program->max_stack;
    target_initialized = local_words
        ? state_initialized + (size_t)target * local_words
        : NULL;
    if (depths[target] < 0) {
        depths[target] = (int32_t)depth;
        if (depth) memcpy(target_types, types, depth);
        if (local_words) memcpy(target_initialized, initialized,
                                local_words * sizeof(*initialized));
        reachable[target] = 1u;
        state_changed = 1;
    }
    if ((uint32_t)depths[target] != (uint32_t)depth ||
        (depth && memcmp(target_types, types, depth) != 0)) return 0;

    /*
     * Local initialization is a definite-assignment property, not a type
     * property.  A structured loop commonly reaches its header once before
     * the loop target has been assigned and again from the back edge after
     * that assignment.  Requiring the bitmaps to be identical rejects that
     * valid shape before the body can establish the target.  Merge by
     * intersection instead: a local is considered definitely initialized at
     * a join only when every incoming path initialized it.  If the merge
     * becomes more conservative, revisit the successor so a later LOAD_LOCAL
     * is validated against the new state.  This preserves fail-closed
     * behavior for a read that is only conditionally initialized while
     * allowing ordinary for/while back edges.
     */
    if (local_words) {
        size_t word;
        for (word = 0u; word < local_words; ++word) {
            uint64_t merged = target_initialized[word] & initialized[word];
            if (merged != target_initialized[word]) {
                target_initialized[word] = merged;
                state_changed = 1;
            }
        }
    }
    if (state_changed && !pending[target]) {
        if (*queue_count >= program->instruction_count) return 0;
        queue[*queue_tail] = target;
        *queue_tail = (*queue_tail + 1u) % program->instruction_count;
        ++*queue_count;
        pending[target] = 1u;
    }
    return 1;
}

static int pyo_v2_validate_program(
    struct pyo_v2_context *context, const struct pyo_v2_program *program)
{
    int32_t *depths = NULL;
    uint8_t *state_types = NULL;
    uint64_t *state_initialized = NULL;
    uint32_t *queue = NULL;
    uint8_t *pending = NULL;
    uint8_t *reachable = NULL;
    uint8_t *local_types = NULL;
    uint64_t *initialized = NULL;
    uint32_t queue_head = 0u;
    uint32_t queue_tail = 0u;
    uint32_t queue_count = 0u;
    uint32_t return_count = 0u;
    uint32_t capability_mask = 0u;
    size_t local_words;
    size_t depths_size = 0u;
    size_t state_types_size = 0u;
    size_t state_initialized_size = 0u;
    size_t queue_size = 0u;
    int result = 0;
    if (!context || !program || !program->instructions || !program->instruction_count ||
        !program->max_stack) return 0;
    local_words = (program->local_count + 63u) / 64u;
    if ((size_t)program->instruction_count > SIZE_MAX / sizeof(*depths) ||
        (size_t)program->instruction_count > SIZE_MAX / program->max_stack ||
        (local_words && local_words > SIZE_MAX / sizeof(*state_initialized)) ||
        (local_words && (size_t)program->instruction_count >
         SIZE_MAX / (local_words * sizeof(*state_initialized)))) goto done;
    depths_size = (size_t)program->instruction_count * sizeof(*depths);
    state_types_size = (size_t)program->instruction_count * program->max_stack;
    state_initialized_size = local_words
        ? (size_t)program->instruction_count * local_words * sizeof(*state_initialized)
        : 0u;
    queue_size = (size_t)program->instruction_count * sizeof(*queue);
    depths = (int32_t *)pyo_v2_alloc(context, depths_size);
    state_types = (uint8_t *)pyo_v2_alloc(context, state_types_size);
    state_initialized = local_words ? (uint64_t *)pyo_v2_alloc(
        context, state_initialized_size) : NULL;
    queue = (uint32_t *)pyo_v2_alloc(context, queue_size);
    pending = (uint8_t *)pyo_v2_alloc(context, program->instruction_count);
    reachable = (uint8_t *)pyo_v2_alloc(context, program->instruction_count);
    local_types = (uint8_t *)pyo_v2_alloc(context, program->max_stack);
    initialized = local_words ? (uint64_t *)pyo_v2_alloc(
        context, local_words * sizeof(*initialized)) : NULL;
    if (!depths || !state_types || (local_words && !state_initialized) ||
        !queue || !pending || !reachable || !local_types ||
        (local_words && !initialized)) goto done;
    {
        uint32_t index;
        for (index = 0u; index < program->instruction_count; ++index) depths[index] = -1;
    }
    depths[0] = 0;
    queue[queue_tail] = 0u;
    queue_tail = (queue_tail + 1u) % program->instruction_count;
    queue_count = 1u;
    pending[0] = 1u;
    reachable[0] = 1u;
    while (queue_count) {
        uint32_t index = queue[queue_head];
        queue_head = (queue_head + 1u) % program->instruction_count;
        --queue_count;
        pending[index] = 0u;
        const uint8_t *instruction = program->instructions +
            (size_t)index * PYO_IR_INSTRUCTION_SIZE;
        uint8_t opcode = instruction[0];
        uint32_t operand = read_u32_at(instruction + 4u);
        uint16_t depth = (uint16_t)depths[index];
        uint16_t next_depth = depth;
        uint8_t result_type = 0u;
        int has_operand;
        int terminal = 0;
        int has_fallthrough = 1;
        if (instruction[1] || instruction[2] || instruction[3] ||
            opcode < PYO_OP_LOAD_ARG || opcode > PYO_V2_OP_FAIL) goto done;
        has_operand = opcode == PYO_OP_LOAD_ARG || opcode == PYO_OP_LOAD_CONST ||
            opcode == PYO_OP_JUMP_IF_FALSE_OR_POP || opcode == PYO_OP_JUMP_IF_TRUE_OR_POP ||
            opcode == PYO_OP_POP_JUMP_IF_FALSE || opcode == PYO_OP_JUMP ||
            opcode == PYO_V2_OP_LOAD_LOCAL || opcode == PYO_V2_OP_STORE_LOCAL ||
            opcode == PYO_V2_OP_CALL_CAPABILITY;
        if (!has_operand && operand != 0u) goto done;
        if (pyo_v2_is_reserved_range_opcode(opcode)) goto done;
        if (depth > program->max_stack) goto done;
        if (depth) memcpy(local_types,
                          state_types + (size_t)index * program->max_stack, depth);
        if (local_words) {
            memset(initialized, 0, local_words * sizeof(*initialized));
            memcpy(initialized,
                   state_initialized + (size_t)index * local_words,
                   local_words * sizeof(*initialized));
        }
        if (opcode == PYO_OP_LOAD_ARG) {
            if (operand >= program->argument_count || depth >= program->max_stack) goto done;
            local_types[next_depth++] = program->argument_types[operand];
        } else if (opcode == PYO_OP_LOAD_CONST) {
            if (operand >= program->constant_count || depth >= program->max_stack) goto done;
            local_types[next_depth++] = program->constants[operand].tag;
        } else if (opcode == PYO_V2_OP_LOAD_LOCAL) {
            if (operand >= program->local_count || depth >= program->max_stack ||
                !(initialized[operand / 64u] & ((uint64_t)1u << (operand % 64u)))) goto done;
            local_types[next_depth++] = program->local_types[operand];
        } else if (opcode == PYO_V2_OP_STORE_LOCAL) {
            if (operand >= program->local_count || !depth ||
                local_types[depth - 1u] != program->local_types[operand]) goto done;
            --next_depth;
            initialized[operand / 64u] |= (uint64_t)1u << (operand % 64u);
        } else if (opcode == PYO_V2_OP_POP_TOP) {
            if (!depth) goto done;
            --next_depth;
        } else if (opcode == PYO_OP_UNARY_NOT) {
            if (!depth) goto done;
            local_types[depth - 1u] = PYO_VALUE_BOOL;
        } else if (opcode >= PYO_OP_UNARY_POS && opcode <= PYO_OP_UNARY_INV) {
            if (!depth || local_types[depth - 1u] != PYO_VALUE_INT64) goto done;
        } else if (opcode >= PYO_OP_BINARY_ADD && opcode <= PYO_OP_BINARY_RSHIFT) {
            if (depth < 2u || !pyo_v2_binary_type(opcode, local_types[depth - 2u],
                                                  local_types[depth - 1u], &result_type)) goto done;
            next_depth = depth - 1u;
            local_types[next_depth - 1u] = result_type;
        } else if (opcode >= PYO_OP_COMPARE_EQ && opcode <= PYO_OP_COMPARE_GE) {
            if (depth < 2u || local_types[depth - 1u] != local_types[depth - 2u] ||
                (opcode >= PYO_OP_COMPARE_LT && local_types[depth - 1u] != PYO_VALUE_INT64 &&
                 local_types[depth - 1u] != PYO_VALUE_TEXT &&
                 local_types[depth - 1u] != PYO_VALUE_BYTES)) goto done;
            next_depth = depth - 1u;
            local_types[next_depth - 1u] = PYO_VALUE_BOOL;
        } else if (opcode == PYO_V2_OP_CALL_CAPABILITY) {
            uint32_t count = operand & 0xffffu;
            if (!pyo_v2_capability_result(operand, depth, local_types, &result_type,
                                          &capability_mask)) goto done;
            next_depth = (uint16_t)(depth - count + 1u);
            local_types[next_depth - 1u] = result_type;
        } else if (opcode == PYO_OP_JUMP_IF_FALSE_OR_POP ||
                   opcode == PYO_OP_JUMP_IF_TRUE_OR_POP) {
            if (!depth || operand <= index || operand >= program->instruction_count ||
                !pyo_v2_merge_state(program, operand, depth, local_types, initialized,
                                    depths, state_types, state_initialized, local_words,
                                    queue, &queue_tail, &queue_count,
                                    pending, reachable)) goto done;
            --next_depth;
        } else if (opcode == PYO_OP_POP_JUMP_IF_FALSE) {
            if (!depth || operand <= index || operand >= program->instruction_count) goto done;
            --next_depth;
            if (!pyo_v2_merge_state(program, operand, next_depth, local_types, initialized,
                                    depths, state_types, state_initialized, local_words,
                                    queue, &queue_tail, &queue_count,
                                    pending, reachable)) goto done;
        } else if (opcode == PYO_OP_JUMP) {
            if (operand >= program->instruction_count || operand == index ||
                (operand > index && operand == index + 1u) ||
                !pyo_v2_merge_state(program, operand, depth, local_types, initialized,
                                    depths, state_types, state_initialized, local_words,
                                    queue, &queue_tail, &queue_count,
                                    pending, reachable)) goto done;
            has_fallthrough = 0;
        } else if (opcode == PYO_OP_RETURN) {
            if (depth != 1u || local_types[0] != (uint8_t)program->result_type) goto done;
            ++return_count;
            terminal = 1;
            has_fallthrough = 0;
        } else if (opcode == PYO_V2_OP_FAIL) {
            terminal = 1;
            has_fallthrough = 0;
        } else if (opcode == PYO_V2_OP_NOP) {
            /* no state change */
        } else {
            goto done;
        }
        if (terminal) continue;
        if (has_fallthrough) {
            if (index + 1u >= program->instruction_count ||
                !pyo_v2_merge_state(program, index + 1u, next_depth, local_types, initialized,
                                    depths, state_types, state_initialized, local_words,
                                    queue, &queue_tail, &queue_count,
                                    pending, reachable)) goto done;
        }
    }
    {
        uint32_t index;
        for (index = 0u; index < program->instruction_count; ++index) {
            if (!reachable[index]) goto done;
        }
    }
    if (!return_count || pyo_v2_popcount(capability_mask) != program->capability_count)
        goto done;
    result = 1;

done:
    pyo_v2_free(context, local_types,
                program ? (size_t)program->max_stack : 0u);
    pyo_v2_free(context, initialized,
                local_words * sizeof(*initialized));
    pyo_v2_free(context, depths, depths_size);
    pyo_v2_free(context, state_types, state_types_size);
    pyo_v2_free(context, state_initialized, state_initialized_size);
    pyo_v2_free(context, queue, queue_size);
    pyo_v2_free(context, pending,
                (size_t)(program ? program->instruction_count : 0u));
    pyo_v2_free(context, reachable,
                (size_t)(program ? program->instruction_count : 0u));
    return result;
}

static int pyo_v2_parse_arguments(
    struct pyo_v2_context *context, const uint8_t *data, size_t size,
    const struct pyo_v2_program *program, struct pyo_v2_value **values_out)
{
    const uint8_t *cursor;
    const uint8_t *end;
    struct pyo_v2_value *values;
    uint16_t version;
    uint16_t count;
    uint32_t index;
    if (!context || !data || !program || !values_out || size < 12u ||
        memcmp(data, PYO_IR_V2_ARGUMENT_MAGIC, PYO_IR_MAGIC_SIZE) != 0) return 0;
    version = read_u16_at(data + 8u);
    count = read_u16_at(data + 10u);
    if (version != PYO_IR_V2_VERSION || count != program->argument_count) return 0;
    values = (struct pyo_v2_value *)pyo_v2_alloc(
        context, (size_t)(count ? count : 1u) * sizeof(*values));
    if (!values) return 0;
    cursor = data + 12u;
    end = data + size;
    for (index = 0u; index < count; ++index) {
        if (!pyo_v2_parse_value(context, &cursor, end, &values[index], 0) ||
            values[index].tag != program->argument_types[index]) {
            pyo_v2_values_clear(context, values, count);
            return 0;
        }
    }
    if (cursor != end) {
        pyo_v2_values_clear(context, values, count);
        return 0;
    }
    *values_out = values;
    return 1;
}

static int pyo_v2_encode_result(
    struct pyo_v2_context *context, const struct pyo_v2_value *value,
    uint8_t **result_out, size_t *result_size_out)
{
    size_t payload_size;
    size_t magnitude_size = 0u;
    size_t bits;
    size_t total;
    size_t index;
    uint8_t *output;
    if (!context || !value || !result_out || !result_size_out ||
        !valid_tag(value->tag)) return 0;
    if (value->tag == PYO_VALUE_NONE) {
        payload_size = 0u;
    } else if (value->tag == PYO_VALUE_BOOL) {
        payload_size = 1u;
    } else if (value->tag == PYO_VALUE_INT64) {
        if (!value->integer.sign) {
            magnitude_size = 1u;
        } else {
            if (!pyo_v2_bigint_bit_length(&value->integer, &bits) ||
                bits > SIZE_MAX - 7u) return 0;
            magnitude_size = (bits + 7u) / 8u;
            if (!magnitude_size) return 0;
        }
        if (magnitude_size > SIZE_MAX - 1u) return 0;
        payload_size = magnitude_size + 1u;
    } else {
        payload_size = value->size;
    }
    if (payload_size > UINT32_MAX || payload_size > SIZE_MAX - 20u) return 0;
    total = 20u + payload_size;
    output = (uint8_t *)calloc(total ? total : 1u, 1u);
    if (!output) return 0;
    memcpy(output, PYO_IR_V2_RESULT_MAGIC, PYO_IR_MAGIC_SIZE);
    put_u16(output + 8u, PYO_IR_V2_VERSION);
    put_u16(output + 10u, 0u);
    output[12] = value->tag;
    put_u32(output + 16u, (uint32_t)payload_size);
    if (value->tag == PYO_VALUE_BOOL) {
        output[20] = value->boolean ? 1u : 0u;
    } else if (value->tag == PYO_VALUE_INT64) {
        output[20] = value->integer.sign < 0 ? 1u : 0u;
        if (!value->integer.sign) {
            output[21] = 0u;
        } else {
            for (index = 0u; index < magnitude_size; ++index) {
                size_t reverse = magnitude_size - 1u - index;
                size_t word = reverse / 4u;
                unsigned int shift = (unsigned int)((reverse % 4u) * 8u);
                if (word >= value->integer.count) {
                    crypto_wipe(output, total);
                    free(output);
                    return 0;
                }
                output[21u + index] = (uint8_t)(value->integer.limbs[word] >> shift);
            }
        }
    } else if (payload_size) {
        if (!value->data || value->size != payload_size) {
            crypto_wipe(output, total);
            free(output);
            return 0;
        }
        memcpy(output + 20u, value->data, payload_size);
    }
    *result_out = output;
    *result_size_out = total;
    return 1;
}

static int pyo_v2_set_bool(
    struct pyo_v2_context *context, struct pyo_v2_value *value, int boolean)
{
    if (!context || !value) return 0;
    pyo_v2_value_clear(context, value);
    value->tag = PYO_VALUE_BOOL;
    value->boolean = boolean != 0;
    return 1;
}

static int pyo_v2_ascii_sequence(const struct pyo_v2_value *value)
{
    size_t index;
    if (!value || value->tag != PYO_VALUE_TEXT) return 0;
    for (index = 0u; index < value->size; ++index) {
        if (value->data[index] & 0x80u) return 0;
    }
    return 1;
}

static int pyo_v2_compare_digest(
    struct pyo_v2_context *context, const struct pyo_v2_value *left,
    const struct pyo_v2_value *right, struct pyo_v2_value *result)
{
    size_t index;
    size_t maximum;
    size_t difference;
    if (!context || !left || !right || !result || left->tag != right->tag ||
        (left->tag != PYO_VALUE_TEXT && left->tag != PYO_VALUE_BYTES)) return 0;
    /* CPython's str form intentionally accepts only ASCII.  Do not silently
     * change it into a UTF-8 comparison in the native subset. */
    if (left->tag == PYO_VALUE_TEXT &&
        (!pyo_v2_tick_bytes(context, left->size) ||
         !pyo_v2_ascii_sequence(left) ||
         !pyo_v2_tick_bytes(context, right->size) ||
         !pyo_v2_ascii_sequence(right))) return 0;
    maximum = left->size > right->size ? left->size : right->size;
    if (!pyo_v2_tick_bytes(context, maximum)) return 0;
    difference = left->size ^ right->size;
    /* Process a full max-length lane even when the values differ.  This is
     * deliberately not exposed as a general Python verifier API: it can be
     * reached only by authenticated function IR. */
    for (index = 0u; index < maximum; ++index) {
        uint8_t a = index < left->size ? left->data[index] : 0u;
        uint8_t b = index < right->size ? right->data[index] : 0u;
        difference |= (size_t)(a ^ b);
    }
    return pyo_v2_set_bool(context, result, difference == 0u);
}

static int pyo_v2_bigint_from_be_unsigned(
    struct pyo_v2_context *context, const uint8_t *data, size_t size,
    struct pyo_v2_bigint *result)
{
    size_t index;
    size_t words;
    if (!context || !data || !size || !result || size > 8u ||
        !pyo_v2_tick_bytes(context, size)) return 0;
    words = (size + 3u) / 4u;
    if (!pyo_v2_bigint_allocate(context, result, words)) return 0;
    for (index = 0u; index < size; ++index) {
        size_t reverse = size - 1u - index;
        result->limbs[reverse / 4u] |=
            (uint32_t)data[index] << ((reverse % 4u) * 8u);
    }
    result->sign = 1;
    pyo_v2_bigint_trim(result);
    return 1;
}

static int pyo_v2_bigint_to_be_unsigned(
    struct pyo_v2_context *context, const struct pyo_v2_bigint *value,
    size_t width, struct pyo_v2_value *result)
{
    size_t index;
    size_t bits;
    if (!context || !value || !result || (width != 2u && width != 4u && width != 8u) ||
        value->sign < 0) return 0;
    if (!pyo_v2_bigint_bit_length(value, &bits) || bits > width * 8u ||
        !pyo_v2_sequence_result(context, PYO_VALUE_BYTES, width, result))
        return 0;
    for (index = 0u; index < width; ++index) {
        size_t reverse = width - 1u - index;
        size_t word = reverse / 4u;
        unsigned int shift = (unsigned int)((reverse % 4u) * 8u);
        ((uint8_t *)result->data)[index] = word < value->count
            ? (uint8_t)(value->limbs[word] >> shift) : 0u;
    }
    return 1;
}

static int pyo_v2_capability_execute(
    struct pyo_v2_context *context, uint32_t operand,
    const struct pyo_v2_value *arguments, uint16_t count,
    struct pyo_v2_value *result)
{
    uint32_t capability = operand >> 16u;
    if (!context || !arguments || !result || !count) return 0;
    memset(result, 0, sizeof(*result));
    if (capability == PYO_V2_CAP_COMPARE_DIGEST) {
        return count == 2u && pyo_v2_compare_digest(context, &arguments[0],
                                                     &arguments[1], result);
    }
    if (capability == PYO_V2_CAP_BLAKE2S) {
        const struct pyo_v2_value *data;
        const struct pyo_v2_value *key = NULL;
        if ((count != 1u && count != 2u) || arguments[0].tag != PYO_VALUE_BYTES) return 0;
        data = &arguments[0];
        if (count == 2u) {
            key = &arguments[1];
            if (key->tag != PYO_VALUE_BYTES || key->size > BLAKE2S_KEYBYTES) return 0;
        }
        if (!pyo_v2_tick_bytes(context, data->size) ||
            (key && !pyo_v2_tick_bytes(context, key->size))) return 0;
        if (!pyo_v2_sequence_result(context, PYO_VALUE_BYTES, 32u, result)) return 0;
        if (blake2s((void *)result->data, 32u, data->data, data->size,
                    key ? key->data : NULL, key ? key->size : 0u) != 0) {
            pyo_v2_value_clear(context, result);
            return 0;
        }
        return 1;
    }
    if (capability == PYO_V2_CAP_FROM_BYTES) {
        if (count != 1u || arguments[0].tag != PYO_VALUE_BYTES ||
            (arguments[0].size != 2u && arguments[0].size != 4u &&
             arguments[0].size != 8u)) return 0;
        result->tag = PYO_VALUE_INT64;
        if (!pyo_v2_bigint_from_be_unsigned(context, arguments[0].data,
                                             arguments[0].size, &result->integer)) {
            pyo_v2_value_clear(context, result);
            return 0;
        }
        return 1;
    }
    if (capability == PYO_V2_CAP_TO_BYTES) {
        size_t width;
        if (count != 2u || arguments[0].tag != PYO_VALUE_INT64 ||
            arguments[1].tag != PYO_VALUE_INT64 ||
            !pyo_v2_bigint_to_size(&arguments[1].integer, 8u, &width)) return 0;
        return pyo_v2_bigint_to_be_unsigned(context, &arguments[0].integer,
                                             width, result);
    }
    return 0;
}

static int pyo_v2_execute_program(
    struct pyo_v2_context *context, const struct pyo_v2_program *program,
    const struct pyo_v2_value *arguments, uint8_t **result_out,
    size_t *result_size_out)
{
    struct pyo_v2_value *stack = NULL;
    struct pyo_v2_value *locals = NULL;
    uint8_t *initialized = NULL;
    uint16_t depth = 0u;
    uint32_t pc = 0u;
    uint16_t index;
    int ok = 0;
    if (!context || !program || !arguments || !result_out || !result_size_out) return 0;
    stack = (struct pyo_v2_value *)pyo_v2_alloc(
        context, (size_t)program->max_stack * sizeof(*stack));
    locals = (struct pyo_v2_value *)pyo_v2_alloc(
        context, (size_t)(program->local_count ? program->local_count : 1u) *
        sizeof(*locals));
    initialized = (uint8_t *)pyo_v2_alloc(
        context, (size_t)(program->local_count ? program->local_count : 1u));
    if (!stack || !locals || !initialized) goto done;
    while (pc < program->instruction_count) {
        const uint8_t *instruction = program->instructions +
            (size_t)pc * PYO_IR_INSTRUCTION_SIZE;
        uint8_t opcode = instruction[0];
        uint32_t operand = read_u32_at(instruction + 4u);
        if (!pyo_v2_tick(context, 1u)) goto done;
        if (pyo_v2_is_reserved_range_opcode(opcode)) goto done;
        if (opcode == PYO_OP_LOAD_ARG) {
            if (depth >= program->max_stack || operand >= program->argument_count ||
                !pyo_v2_value_clone(context, &arguments[operand], &stack[depth])) goto done;
            ++depth;
            ++pc;
        } else if (opcode == PYO_OP_LOAD_CONST) {
            if (depth >= program->max_stack || operand >= program->constant_count ||
                !pyo_v2_value_clone(context, &program->constants[operand], &stack[depth])) goto done;
            ++depth;
            ++pc;
        } else if (opcode == PYO_V2_OP_LOAD_LOCAL) {
            if (depth >= program->max_stack || operand >= program->local_count ||
                !initialized[operand] ||
                !pyo_v2_value_clone(context, &locals[operand], &stack[depth])) goto done;
            ++depth;
            ++pc;
        } else if (opcode == PYO_V2_OP_STORE_LOCAL) {
            struct pyo_v2_value local_value;
            memset(&local_value, 0, sizeof(local_value));
            if (!depth || operand >= program->local_count ||
                !pyo_v2_value_clone(context, &stack[depth - 1u], &local_value)) goto done;
            pyo_v2_value_clear(context, &locals[operand]);
            locals[operand] = local_value;
            pyo_v2_value_clear(context, &stack[depth - 1u]);
            initialized[operand] = 1u;
            --depth;
            ++pc;
        } else if (opcode == PYO_V2_OP_POP_TOP) {
            if (!depth) goto done;
            pyo_v2_value_clear(context, &stack[--depth]);
            ++pc;
        } else if (opcode == PYO_OP_UNARY_NOT) {
            if (!depth || !pyo_v2_set_bool(context, &stack[depth - 1u],
                                           !pyo_v2_truthy(&stack[depth - 1u]))) goto done;
            ++pc;
        } else if (opcode == PYO_OP_UNARY_POS || opcode == PYO_OP_UNARY_NEG ||
                   opcode == PYO_OP_UNARY_INV) {
            struct pyo_v2_bigint integer;
            if (!depth || stack[depth - 1u].tag != PYO_VALUE_INT64) goto done;
            memset(&integer, 0, sizeof(integer));
            if (!pyo_v2_bigint_unary(context, opcode, &stack[depth - 1u].integer,
                                     &integer)) goto done;
            pyo_v2_bigint_clear(context, &stack[depth - 1u].integer);
            stack[depth - 1u].integer = integer;
            ++pc;
        } else if (opcode >= PYO_OP_BINARY_ADD && opcode <= PYO_OP_BINARY_RSHIFT) {
            struct pyo_v2_value value;
            if (depth < 2u || !pyo_v2_binary_operation(
                    context, opcode, &stack[depth - 2u], &stack[depth - 1u], &value)) goto done;
            pyo_v2_value_clear(context, &stack[depth - 2u]);
            pyo_v2_value_clear(context, &stack[depth - 1u]);
            stack[depth - 2u] = value;
            memset(&stack[depth - 1u], 0, sizeof(stack[depth - 1u]));
            --depth;
            ++pc;
        } else if (opcode >= PYO_OP_COMPARE_EQ && opcode <= PYO_OP_COMPARE_GE) {
            int order;
            int comparison;
            if (depth < 2u || !pyo_v2_value_order(context, &stack[depth - 2u],
                                                   &stack[depth - 1u], &order)) goto done;
            if (opcode == PYO_OP_COMPARE_EQ) comparison = order == 0;
            else if (opcode == PYO_OP_COMPARE_NE) comparison = order != 0;
            else if (opcode == PYO_OP_COMPARE_LT) comparison = order < 0;
            else if (opcode == PYO_OP_COMPARE_LE) comparison = order <= 0;
            else if (opcode == PYO_OP_COMPARE_GT) comparison = order > 0;
            else comparison = order >= 0;
            pyo_v2_value_clear(context, &stack[depth - 1u]);
            if (!pyo_v2_set_bool(context, &stack[depth - 2u], comparison)) goto done;
            --depth;
            ++pc;
        } else if (opcode == PYO_OP_JUMP_IF_FALSE_OR_POP ||
                   opcode == PYO_OP_JUMP_IF_TRUE_OR_POP) {
            int condition;
            if (!depth || operand >= program->instruction_count) goto done;
            condition = pyo_v2_truthy(&stack[depth - 1u]);
            if ((opcode == PYO_OP_JUMP_IF_FALSE_OR_POP && !condition) ||
                (opcode == PYO_OP_JUMP_IF_TRUE_OR_POP && condition)) {
                pc = operand;
            } else {
                pyo_v2_value_clear(context, &stack[--depth]);
                ++pc;
            }
        } else if (opcode == PYO_OP_POP_JUMP_IF_FALSE) {
            int condition;
            if (!depth || operand >= program->instruction_count) goto done;
            condition = pyo_v2_truthy(&stack[depth - 1u]);
            pyo_v2_value_clear(context, &stack[--depth]);
            pc = condition ? pc + 1u : operand;
        } else if (opcode == PYO_OP_JUMP) {
            if (operand >= program->instruction_count) goto done;
            pc = operand;
        } else if (opcode == PYO_V2_OP_CALL_CAPABILITY) {
            uint16_t count = (uint16_t)(operand & 0xffffu);
            struct pyo_v2_value value;
            uint16_t start;
            uint16_t item;
            memset(&value, 0, sizeof(value));
            if (!count || count > depth ||
                !pyo_v2_capability_execute(context, operand, &stack[depth - count],
                                            count, &value)) {
                pyo_v2_value_clear(context, &value);
                goto done;
            }
            start = (uint16_t)(depth - count);
            for (item = start; item < depth; ++item) {
                pyo_v2_value_clear(context, &stack[item]);
            }
            stack[start] = value;
            if (start + 1u < depth) {
                memset(&stack[start + 1u], 0,
                       (size_t)(depth - start - 1u) * sizeof(*stack));
            }
            depth = (uint16_t)(start + 1u);
            ++pc;
        } else if (opcode == PYO_V2_OP_NOP) {
            ++pc;
        } else if (opcode == PYO_V2_OP_FAIL) {
            goto done;
        } else if (opcode == PYO_OP_RETURN) {
            if (depth != 1u || !pyo_v2_encode_result(context, &stack[0],
                                                     result_out, result_size_out)) goto done;
            ok = 1;
            break;
        } else {
            goto done;
        }
    }

done:
    if (stack) {
        for (index = 0u; index < program->max_stack; ++index) {
            pyo_v2_value_clear(context, &stack[index]);
        }
        pyo_v2_free(context, stack,
                    (size_t)program->max_stack * sizeof(*stack));
    }
    if (locals) {
        for (index = 0u; index < program->local_count; ++index) {
            pyo_v2_value_clear(context, &locals[index]);
        }
        pyo_v2_free(context, locals,
                    (size_t)(program->local_count ? program->local_count : 1u) *
                    sizeof(*locals));
    }
    pyo_v2_free(context, initialized,
                (size_t)(program->local_count ? program->local_count : 1u));
    if (!ok && *result_out) {
        crypto_wipe(*result_out, *result_size_out);
        free(*result_out);
        *result_out = NULL;
        *result_size_out = 0u;
    }
    return ok;
}

static int pyo_sector_ir_v2_execute(
    const uint8_t *ir, size_t ir_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    struct pyo_v2_context context;
    struct pyo_v2_program program;
    struct pyo_v2_value *argument_values = NULL;
    int result = -3;
    if (!result_out || !result_size_out) return -1;
    *result_out = NULL;
    *result_size_out = 0u;
    memset(&context, 0, sizeof(context));
    memset(&program, 0, sizeof(program));
    if (!pyo_v2_parse_program(&context, ir, ir_size, &program)) {
        result = -2;
        goto done;
    }
    if (!pyo_v2_validate_program(&context, &program)) goto done;
    if (!pyo_v2_parse_arguments(&context, arguments, arguments_size, &program,
                                &argument_values)) goto done;
    if (!pyo_v2_execute_program(&context, &program, argument_values,
                                result_out, result_size_out)) goto done;
    result = 0;

done:
    pyo_v2_values_clear(&context, argument_values, program.argument_count);
    pyo_v2_close_program(&context, &program);
    if (result != 0 && *result_out) {
        crypto_wipe(*result_out, *result_size_out);
        free(*result_out);
        *result_out = NULL;
        *result_size_out = 0u;
    }
    return result;
}

int pyo_sector_ir_execute(
    const uint8_t *ir, size_t ir_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    struct pyo_ir_program program;
    struct pyo_ir_value *argument_values = NULL;
    int result = -3;
    if (!result_out || !result_size_out) return -1;
    *result_out = NULL;
    *result_size_out = 0u;
    if (ir && ir_size >= PYO_IR_MAGIC_SIZE &&
        memcmp(ir, PYO_IR_V2_MAGIC, PYO_IR_MAGIC_SIZE) == 0) {
        return pyo_sector_ir_v2_execute(
            ir, ir_size, arguments, arguments_size,
            result_out, result_size_out);
    }
    if (!parse_program(ir, ir_size, &program)) return -2;
    if (!validate_program(&program)) goto done;
    if (!parse_arguments(arguments, arguments_size, &program,
                         &argument_values)) goto done;
    if (!execute_program(&program, argument_values,
                         result_out, result_size_out)) goto done;
    result = 0;

done:
    clear_values(argument_values, program.argument_count);
    close_program(&program);
    if (result != 0 && *result_out) {
        crypto_wipe(*result_out, *result_size_out);
        free(*result_out);
        *result_out = NULL;
        *result_size_out = 0u;
    }
    return result;
}
