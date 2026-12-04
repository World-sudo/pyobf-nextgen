#include "aot_runtime.h"

#include "vendor/blake2-reference/blake2.h"

#include <limits.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

/*
 * This unit deliberately has no instruction executor.  The generated AOT
 * translation unit owns all control-flow edges as C labels and direct gotos;
 * this file only provides checked typed stack operations for those edges.
 */

#define PYO_AOT_MAGIC_SIZE 8u
#define PYO_AOT_IR_HEADER_SIZE 48u
#define PYO_AOT_ARGUMENT_HEADER_SIZE 12u
#define PYO_AOT_RESULT_HEADER_SIZE 20u
#define PYO_AOT_INSTRUCTION_SIZE 8u
#define PYO_AOT_MAX_CAPABILITIES 4u

#define PYO_AOT_OP_UNARY_NOT 3u
#define PYO_AOT_OP_UNARY_POS 4u
#define PYO_AOT_OP_UNARY_NEG 5u
#define PYO_AOT_OP_UNARY_INV 6u
#define PYO_AOT_OP_BINARY_ADD 7u
#define PYO_AOT_OP_BINARY_SUB 8u
#define PYO_AOT_OP_BINARY_MUL 9u
#define PYO_AOT_OP_BINARY_FLOORDIV 10u
#define PYO_AOT_OP_BINARY_MOD 11u
#define PYO_AOT_OP_BINARY_AND 12u
#define PYO_AOT_OP_BINARY_OR 13u
#define PYO_AOT_OP_BINARY_XOR 14u
#define PYO_AOT_OP_BINARY_LSHIFT 15u
#define PYO_AOT_OP_BINARY_RSHIFT 16u
#define PYO_AOT_OP_COMPARE_EQ 17u
#define PYO_AOT_OP_COMPARE_NE 18u
#define PYO_AOT_OP_COMPARE_LT 19u
#define PYO_AOT_OP_COMPARE_LE 20u
#define PYO_AOT_OP_COMPARE_GT 21u
#define PYO_AOT_OP_COMPARE_GE 22u

#define PYO_AOT_CAP_COMPARE_DIGEST 1u
#define PYO_AOT_CAP_BLAKE2S 2u
#define PYO_AOT_CAP_FROM_BYTES 3u
#define PYO_AOT_CAP_TO_BYTES 4u

static const uint8_t pyo_aot_ir_magic[PYO_AOT_MAGIC_SIZE] = {
    'P', 'Y', 'O', 'F', 'I', 'R', '2', 0
};
static const uint8_t pyo_aot_argument_magic[PYO_AOT_MAGIC_SIZE] = {
    'P', 'Y', 'O', 'A', 'R', 'G', '2', 0
};
static const uint8_t pyo_aot_result_magic[PYO_AOT_MAGIC_SIZE] = {
    'P', 'Y', 'O', 'R', 'E', 'S', '2', 0
};
static const uint8_t pyo_aot_route_domain[] =
    "pyobfuscator-android-aot-route-v1";

PYO_AOT_LOCAL int pyo_aot_runtime_ct_equal(
    const uint8_t *left, const uint8_t *right, size_t size);

struct pyo_aot_bigint {
    int sign;
    uint32_t *limbs;
    size_t count;
    size_t capacity;
};

struct pyo_aot_value {
    uint8_t tag;
    uint8_t owns_data;
    uint8_t boolean;
    struct pyo_aot_bigint integer;
    uint8_t *data;
    size_t size;
};

struct pyo_aot_program {
    uint16_t argument_count;
    uint16_t return_type;
    uint16_t max_stack;
    uint16_t local_count;
    uint16_t capability_count;
    uint32_t constant_count;
    uint32_t instruction_count;
    uint32_t max_steps;
    uint32_t max_value_bytes;
    const uint8_t *argument_types;
    const uint8_t *local_types;
    struct pyo_aot_value *constants;
    size_t constant_slots;
};

struct pyo_aot_context {
    pyo_android_aot_open_config config;
    atomic_flag busy;
    int active;
    pyo_aot_record record;
    const uint8_t *route;
    size_t route_size;
    pyo_android_guard_snapshot guard_snapshot;
    uint8_t route_digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    uint8_t context_ad[PYO_ANDROID_AOT_DIGEST_SIZE];
    uint8_t transaction_ad[PYO_ANDROID_AOT_DIGEST_SIZE];
    uint8_t record_digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    int transaction_ad_valid;
    uint8_t function_id[PYO_ANDROID_AOT_FUNCTION_ID_SIZE];
    uint8_t expected_module_binding_sha256[PYO_ANDROID_AOT_DIGEST_SIZE];
    uint8_t expected_manifest_digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    uint8_t expected_image_digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    int metadata_bound;
};

struct pyo_aot_static_state {
    pyo_aot_context *context;
    const pyo_aot_entry *entry;
    struct pyo_aot_program program;
    struct pyo_aot_value *arguments;
    struct pyo_aot_value *stack;
    struct pyo_aot_value *locals;
    uint8_t *initialized;
    uint16_t depth;
    size_t allocated;
    int aborted;
    int returned;
};

static int pyo_aot_guard_bound(const pyo_android_aot_open_config *config)
{
    return config &&
        (config->flags & PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND) != 0u;
}

static int pyo_aot_config_has_field(
    const pyo_android_aot_open_config *config, size_t offset, size_t size)
{
    return config && config->struct_size >= offset &&
        size <= (size_t)config->struct_size - offset;
}

static int pyo_aot_guard_apply(
    const pyo_android_aot_open_config *config,
    uint32_t event,
    pyo_android_guard_snapshot *snapshot_out)
{
    pyo_android_guard_snapshot snapshot;
    uint32_t guard_mode = PYO_ANDROID_GUARD_AUDIT;
    uint32_t *diagnostics_out = NULL;
    pyo_aot_guard_report_fn report = NULL;
    void *user = NULL;
    int accepted;
    if (!pyo_aot_guard_bound(config)) {
        if (snapshot_out) memset(snapshot_out, 0, sizeof(*snapshot_out));
        return 1;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, guard_mode),
            sizeof(config->guard_mode))) {
        guard_mode = config->guard_mode;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, guard_diagnostics_out),
            sizeof(config->guard_diagnostics_out))) {
        diagnostics_out = config->guard_diagnostics_out;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, guard_report),
            sizeof(config->guard_report))) {
        report = config->guard_report;
    }
    user = config->user;
    accepted = pyo_android_guard_snapshot_check(
        (enum pyo_android_guard_mode)guard_mode, &snapshot) == 0;
    if (diagnostics_out) {
        *diagnostics_out = snapshot.diagnostics;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, guard_generation_out),
            sizeof(config->guard_generation_out)) && config->guard_generation_out) {
        *config->guard_generation_out = snapshot.generation;
    }
    if (report) {
        report(user, event, guard_mode, snapshot.diagnostics, accepted);
    }
    if (snapshot_out) *snapshot_out = snapshot;
    return accepted;
}

static int pyo_aot_open_config_valid(
    const pyo_android_aot_open_config *config)
{
    int has_guard_fields;
    int has_new_fields;
    uint32_t flags;
    uint32_t guard_mode;
    pyo_aot_record_acquire_fn acquire;
    pyo_aot_record_acquire_bound_fn acquire_bound = NULL;
    uint32_t *guard_diagnostics_out = NULL;
    pyo_aot_guard_report_fn guard_report = NULL;
    const uint8_t *module_binding_sha256 = NULL;
    const uint8_t *manifest_digest = NULL;
    const uint8_t *image_digest = NULL;
    size_t module_binding_sha256_size = 0u;
    size_t manifest_digest_size = 0u;
    size_t image_digest_size = 0u;
    uint64_t *guard_generation_out = NULL;
    if (!config ||
        (config->struct_size != PYO_ANDROID_AOT_OPEN_CONFIG_V1_SIZE &&
         config->struct_size != PYO_ANDROID_AOT_OPEN_CONFIG_LEGACY_FULL_SIZE &&
         config->struct_size != PYO_ANDROID_AOT_OPEN_CONFIG_V2_SIZE &&
         config->struct_size != PYO_ANDROID_AOT_OPEN_CONFIG_V3_SIZE) ||
        config->abi_version != PYO_ANDROID_AOT_ABI_VERSION || !config->release) return 0;
    flags = config->flags;
    acquire = config->acquire;
    has_guard_fields = pyo_aot_config_has_field(
        config, offsetof(pyo_android_aot_open_config, guard_mode),
        sizeof(config->guard_mode));
    has_new_fields = config->struct_size >= PYO_ANDROID_AOT_OPEN_CONFIG_V2_SIZE;
    if (!has_guard_fields) return flags == 0u && acquire != NULL;
    guard_mode = config->guard_mode;
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, guard_diagnostics_out),
            sizeof(config->guard_diagnostics_out))) {
        guard_diagnostics_out = config->guard_diagnostics_out;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, guard_report),
            sizeof(config->guard_report))) {
        guard_report = config->guard_report;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, module_binding_sha256),
            sizeof(config->module_binding_sha256))) {
        module_binding_sha256 = config->module_binding_sha256;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, manifest_digest),
            sizeof(config->manifest_digest))) {
        manifest_digest = config->manifest_digest;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, image_digest),
            sizeof(config->image_digest))) {
        image_digest = config->image_digest;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, module_binding_sha256_size),
            sizeof(config->module_binding_sha256_size))) {
        module_binding_sha256_size = config->module_binding_sha256_size;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, manifest_digest_size),
            sizeof(config->manifest_digest_size))) {
        manifest_digest_size = config->manifest_digest_size;
    }
    if (pyo_aot_config_has_field(
            config, offsetof(pyo_android_aot_open_config, image_digest_size),
            sizeof(config->image_digest_size))) {
        image_digest_size = config->image_digest_size;
    }
    if (has_new_fields) {
        guard_generation_out = config->guard_generation_out;
        acquire_bound = config->acquire_bound;
    }
    if (config->struct_size == PYO_ANDROID_AOT_OPEN_CONFIG_V1_SIZE && flags) return 0;
    if (flags == 0u) {
        return guard_mode == 0u && !guard_diagnostics_out && !guard_report &&
            !module_binding_sha256 && !manifest_digest && !image_digest &&
            !guard_generation_out && !acquire_bound && acquire != NULL;
    }
    if ((flags & ~(PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND |
                   PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND)) != 0u ||
        !(flags & PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND) ||
        (guard_mode != PYO_ANDROID_GUARD_AUDIT &&
         guard_mode != PYO_ANDROID_GUARD_STRICT) ||
        (!guard_diagnostics_out && !guard_report)) return 0;
    if (flags & PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND) {
        if (!has_new_fields || !acquire_bound || acquire ||
            !manifest_digest || manifest_digest_size != PYO_ANDROID_AOT_DIGEST_SIZE ||
            !image_digest || image_digest_size != PYO_ANDROID_AOT_DIGEST_SIZE) return 0;
        /* Module bindings are function-specific.  A caller may optionally
         * pin one binding, otherwise generated transaction metadata checks
         * the binding belonging to the selected function. */
        if ((module_binding_sha256 &&
             module_binding_sha256_size != PYO_ANDROID_AOT_DIGEST_SIZE) ||
            (!module_binding_sha256 && module_binding_sha256_size != 0u)) return 0;
    } else if (acquire_bound || !acquire) {
        return 0;
    }
    return 1;
}

static void pyo_aot_expected_metadata_copy(
    pyo_aot_context *context,
    const pyo_android_aot_open_config *config)
{
    if (!context || !config ||
        !(config->flags & PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND)) return;
    if (config->module_binding_sha256) {
        memcpy(context->expected_module_binding_sha256,
               config->module_binding_sha256, PYO_ANDROID_AOT_DIGEST_SIZE);
    }
    memcpy(context->expected_manifest_digest,
           config->manifest_digest, PYO_ANDROID_AOT_DIGEST_SIZE);
    memcpy(context->expected_image_digest,
           config->image_digest, PYO_ANDROID_AOT_DIGEST_SIZE);
    context->metadata_bound = config->module_binding_sha256 ? 2 : 1;
}

static void pyo_aot_wipe(void *memory, size_t size)
{
    volatile uint8_t *cursor = (volatile uint8_t *)memory;
    while (cursor && size) {
        *cursor++ = 0u;
        --size;
    }
}

static uint16_t pyo_aot_read_u16(const uint8_t data[2])
{
    return (uint16_t)(((uint16_t)data[0] << 8u) | data[1]);
}

static uint32_t pyo_aot_read_u32(const uint8_t data[4])
{
    return ((uint32_t)data[0] << 24u) |
           ((uint32_t)data[1] << 16u) |
           ((uint32_t)data[2] << 8u) |
           (uint32_t)data[3];
}

static void pyo_aot_write_u16(uint8_t data[2], uint16_t value)
{
    data[0] = (uint8_t)(value >> 8u);
    data[1] = (uint8_t)value;
}

static void pyo_aot_write_u32(uint8_t data[4], uint32_t value)
{
    data[0] = (uint8_t)(value >> 24u);
    data[1] = (uint8_t)(value >> 16u);
    data[2] = (uint8_t)(value >> 8u);
    data[3] = (uint8_t)value;
}

static int pyo_aot_valid_tag(uint8_t tag)
{
    return tag <= PYO_AOT_VALUE_BYTES;
}

static int pyo_aot_valid_argument_tag(uint8_t tag)
{
    return tag >= PYO_AOT_VALUE_BOOL && tag <= PYO_AOT_VALUE_BYTES;
}

static int pyo_aot_valid_utf8(const uint8_t *data, size_t size)
{
    size_t index = 0u;
    if (!data && size) return 0;
    while (index < size) {
        uint8_t first = data[index++];
        uint32_t codepoint;
        uint32_t minimum;
        unsigned int remaining;
        if (first <= 0x7fu) continue;
        if (first >= 0xc2u && first <= 0xdfu) {
            codepoint = first & 0x1fu;
            minimum = 0x80u;
            remaining = 1u;
        } else if (first >= 0xe0u && first <= 0xefu) {
            codepoint = first & 0x0fu;
            minimum = 0x800u;
            remaining = 2u;
        } else if (first >= 0xf0u && first <= 0xf4u) {
            codepoint = first & 0x07u;
            minimum = 0x10000u;
            remaining = 3u;
        } else {
            return 0;
        }
        if (remaining > size - index) return 0;
        while (remaining--) {
            uint8_t next = data[index++];
            if ((next & 0xc0u) != 0x80u) return 0;
            codepoint = (codepoint << 6u) | (next & 0x3fu);
        }
        if (codepoint < minimum || codepoint > 0x10ffffu ||
            (codepoint >= 0xd800u && codepoint <= 0xdfffu)) return 0;
    }
    return 1;
}

static int pyo_aot_valid_result_envelope(const uint8_t *data, size_t size)
{
    const uint8_t *payload;
    size_t payload_size;
    uint8_t tag;
    if (!data || size < PYO_AOT_RESULT_HEADER_SIZE ||
        !pyo_aot_runtime_ct_equal(
            data, pyo_aot_result_magic, PYO_AOT_MAGIC_SIZE) ||
        pyo_aot_read_u16(data + 8u) != 2u ||
        pyo_aot_read_u16(data + 10u) != 0u ||
        data[13] || data[14] || data[15]) return 0;
    tag = data[12];
    payload_size = (size_t)pyo_aot_read_u32(data + 16u);
    if (!pyo_aot_valid_tag(tag) ||
        size - PYO_AOT_RESULT_HEADER_SIZE != payload_size) return 0;
    payload = data + PYO_AOT_RESULT_HEADER_SIZE;
    if (tag == PYO_AOT_VALUE_NONE) return payload_size == 0u;
    if (tag == PYO_AOT_VALUE_BOOL) {
        return payload_size == 1u && payload[0] <= 1u;
    }
    if (tag == PYO_AOT_VALUE_INT) {
        size_t magnitude_size;
        if (payload_size < 2u || payload[0] > 1u) return 0;
        magnitude_size = payload_size - 1u;
        if (magnitude_size > 1u && payload[1] == 0u) return 0;
        if (magnitude_size == 1u && payload[1] == 0u && payload[0] != 0u) {
            return 0;
        }
        return 1;
    }
    if (tag == PYO_AOT_VALUE_TEXT) {
        return pyo_aot_valid_utf8(payload, payload_size);
    }
    return 1;
}

/* Small, self-contained SHA-256 for entry-to-record binding checks. */
struct pyo_aot_sha256 {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t block[64];
    size_t used;
};

static uint32_t pyo_aot_ror32(uint32_t value, unsigned int bits)
{
    return (value >> bits) | (value << (32u - bits));
}

static void pyo_aot_sha256_compress(struct pyo_aot_sha256 *hash, const uint8_t block[64])
{
    static const uint32_t constants[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t words[64];
    uint32_t a;
    uint32_t b;
    uint32_t c;
    uint32_t d;
    uint32_t e;
    uint32_t f;
    uint32_t g;
    uint32_t h;
    size_t index;
    for (index = 0u; index < 16u; ++index) {
        words[index] = pyo_aot_read_u32(block + index * 4u);
    }
    for (index = 16u; index < 64u; ++index) {
        uint32_t s0 = pyo_aot_ror32(words[index - 15u], 7u) ^
            pyo_aot_ror32(words[index - 15u], 18u) ^ (words[index - 15u] >> 3u);
        uint32_t s1 = pyo_aot_ror32(words[index - 2u], 17u) ^
            pyo_aot_ror32(words[index - 2u], 19u) ^ (words[index - 2u] >> 10u);
        words[index] = words[index - 16u] + s0 + words[index - 7u] + s1;
    }
    a = hash->state[0]; b = hash->state[1]; c = hash->state[2]; d = hash->state[3];
    e = hash->state[4]; f = hash->state[5]; g = hash->state[6]; h = hash->state[7];
    for (index = 0u; index < 64u; ++index) {
        uint32_t s1 = pyo_aot_ror32(e, 6u) ^ pyo_aot_ror32(e, 11u) ^ pyo_aot_ror32(e, 25u);
        uint32_t choose = (e & f) ^ ((~e) & g);
        uint32_t temporary1 = h + s1 + choose + constants[index] + words[index];
        uint32_t s0 = pyo_aot_ror32(a, 2u) ^ pyo_aot_ror32(a, 13u) ^ pyo_aot_ror32(a, 22u);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temporary2 = s0 + majority;
        h = g; g = f; f = e; e = d + temporary1;
        d = c; c = b; b = a; a = temporary1 + temporary2;
    }
    hash->state[0] += a; hash->state[1] += b; hash->state[2] += c; hash->state[3] += d;
    hash->state[4] += e; hash->state[5] += f; hash->state[6] += g; hash->state[7] += h;
    pyo_aot_wipe(words, sizeof(words));
}

static void pyo_aot_sha256_init(struct pyo_aot_sha256 *hash)
{
    static const uint32_t initial[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    memset(hash, 0, sizeof(*hash));
    memcpy(hash->state, initial, sizeof(initial));
}

static void pyo_aot_sha256_update(struct pyo_aot_sha256 *hash, const uint8_t *data, size_t size)
{
    if (!hash || (!data && size)) return;
    hash->bit_count += (uint64_t)size * 8u;
    while (size) {
        size_t part = 64u - hash->used;
        if (part > size) part = size;
        memcpy(hash->block + hash->used, data, part);
        hash->used += part;
        data += part;
        size -= part;
        if (hash->used == 64u) {
            pyo_aot_sha256_compress(hash, hash->block);
            hash->used = 0u;
        }
    }
}

static void pyo_aot_sha256_final(struct pyo_aot_sha256 *hash, uint8_t output[32])
{
    uint64_t bits;
    size_t index;
    if (!hash || !output) return;
    bits = hash->bit_count;
    hash->block[hash->used++] = 0x80u;
    if (hash->used > 56u) {
        memset(hash->block + hash->used, 0, 64u - hash->used);
        pyo_aot_sha256_compress(hash, hash->block);
        hash->used = 0u;
    }
    memset(hash->block + hash->used, 0, 56u - hash->used);
    for (index = 0u; index < 8u; ++index) {
        hash->block[63u - index] = (uint8_t)(bits >> (index * 8u));
    }
    pyo_aot_sha256_compress(hash, hash->block);
    for (index = 0u; index < 8u; ++index) pyo_aot_write_u32(output + index * 4u, hash->state[index]);
    pyo_aot_wipe(hash, sizeof(*hash));
}

static void pyo_aot_sha256_bytes(const uint8_t *data, size_t size, uint8_t output[32])
{
    struct pyo_aot_sha256 hash;
    pyo_aot_sha256_init(&hash);
    pyo_aot_sha256_update(&hash, data, size);
    pyo_aot_sha256_final(&hash, output);
}

static void pyo_aot_route_digest(const uint8_t *route, size_t route_size, uint8_t output[32])
{
    struct pyo_aot_sha256 hash;
    pyo_aot_sha256_init(&hash);
    pyo_aot_sha256_update(&hash, pyo_aot_route_domain, sizeof(pyo_aot_route_domain));
    pyo_aot_sha256_update(&hash, route, route_size);
    pyo_aot_sha256_final(&hash, output);
}

static void pyo_aot_hash_u32(struct pyo_aot_sha256 *hash, uint32_t value)
{
    uint8_t encoded[4];
    pyo_aot_write_u32(encoded, value);
    pyo_aot_sha256_update(hash, encoded, sizeof(encoded));
}

static void pyo_aot_hash_u64(struct pyo_aot_sha256 *hash, uint64_t value)
{
    uint8_t encoded[8];
    size_t index;
    for (index = 0u; index < sizeof(encoded); ++index) {
        encoded[7u - index] = (uint8_t)(value >> (index * 8u));
    }
    pyo_aot_sha256_update(hash, encoded, sizeof(encoded));
}

static int pyo_aot_hash_blob(
    struct pyo_aot_sha256 *hash, const uint8_t *data, size_t size)
{
    if (!hash || (!data && size)) return 0;
    if (size > UINT64_MAX) return 0;
    pyo_aot_hash_u64(hash, (uint64_t)size);
    pyo_aot_sha256_update(hash, data, size);
    return 1;
}

static int pyo_aot_binding_valid(const pyo_aot_binding_input *binding)
{
    uint8_t digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    int valid;
    if (!binding || !binding->function_id || !binding->route || !binding->route_size ||
        !binding->route_digest ||
        !binding->module_ticket || binding->module_ticket_size != PYO_ANDROID_AOT_TICKET_SIZE) {
        return 0;
    }
    pyo_aot_route_digest(binding->route, binding->route_size, digest);
    valid = pyo_aot_runtime_ct_equal(
        digest, binding->route_digest, PYO_ANDROID_AOT_DIGEST_SIZE);
    pyo_aot_wipe(digest, sizeof(digest));
    return valid;
}

static void pyo_aot_binding_hash_prefix(
    struct pyo_aot_sha256 *hash, const pyo_aot_binding_input *binding)
{
    pyo_aot_sha256_update(hash, binding->function_id,
                          PYO_ANDROID_AOT_FUNCTION_ID_SIZE);
    pyo_aot_sha256_update(hash, binding->route_digest,
                          PYO_ANDROID_AOT_DIGEST_SIZE);
    (void)pyo_aot_hash_blob(hash, binding->route, binding->route_size);
    (void)pyo_aot_hash_blob(hash, binding->module_ticket,
                            binding->module_ticket_size);
    pyo_aot_hash_u64(hash, binding->guard_generation);
    pyo_aot_hash_u32(hash, binding->guard_diagnostics);
}

PYO_AOT_LOCAL int pyo_android_aot_compute_context_ad(
    const pyo_aot_binding_input *binding,
    uint8_t output[PYO_ANDROID_AOT_DIGEST_SIZE])
{
    static const uint8_t domain[] = "pyobfuscator-android-aot-bound-context-v1\0";
    struct pyo_aot_sha256 hash;
    if (!output || !pyo_aot_binding_valid(binding)) return 0;
    pyo_aot_sha256_init(&hash);
    pyo_aot_sha256_update(&hash, domain, sizeof(domain));
    pyo_aot_binding_hash_prefix(&hash, binding);
    pyo_aot_sha256_final(&hash, output);
    return 1;
}

PYO_AOT_LOCAL int pyo_android_aot_compute_record_digest(
    const pyo_aot_binding_input *binding,
    const pyo_aot_record *record,
    uint8_t output[PYO_ANDROID_AOT_DIGEST_SIZE])
{
    static const uint8_t domain[] = "pyobfuscator-android-aot-record-ad-v1\0";
    struct pyo_aot_sha256 hash;
    if (!output || !pyo_aot_binding_valid(binding) || !record ||
        !record->ir || !record->ir_size ||
        (!record->module_binding && record->module_binding_size) ||
        (!record->manifest_digest && record->manifest_digest_size) ||
        (!record->image_digest && record->image_digest_size)) return 0;
    pyo_aot_sha256_init(&hash);
    pyo_aot_sha256_update(&hash, domain, sizeof(domain));
    pyo_aot_binding_hash_prefix(&hash, binding);
    if (!pyo_aot_hash_blob(&hash, record->module_binding, record->module_binding_size) ||
        !pyo_aot_hash_blob(&hash, record->manifest_digest, record->manifest_digest_size) ||
        !pyo_aot_hash_blob(&hash, record->image_digest, record->image_digest_size) ||
        !pyo_aot_hash_blob(&hash, record->ir, record->ir_size)) return 0;
    pyo_aot_sha256_final(&hash, output);
    return 1;
}

PYO_AOT_LOCAL int pyo_android_aot_compute_transaction_ad(
    const pyo_aot_binding_input *binding,
    const pyo_aot_record *record,
    uint8_t output[PYO_ANDROID_AOT_DIGEST_SIZE])
{
    static const uint8_t domain[] = "pyobfuscator-android-aot-transaction-ad-v1\0";
    struct pyo_aot_sha256 hash;
    uint8_t context_ad[PYO_ANDROID_AOT_DIGEST_SIZE];
    uint8_t record_digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    if (!output || !pyo_android_aot_compute_context_ad(binding, context_ad) ||
        !pyo_android_aot_compute_record_digest(binding, record, record_digest)) return 0;
    pyo_aot_sha256_init(&hash);
    pyo_aot_sha256_update(&hash, domain, sizeof(domain));
    pyo_aot_sha256_update(&hash, context_ad, sizeof(context_ad));
    pyo_aot_sha256_update(&hash, record_digest, sizeof(record_digest));
    pyo_aot_sha256_final(&hash, output);
    pyo_aot_wipe(context_ad, sizeof(context_ad));
    pyo_aot_wipe(record_digest, sizeof(record_digest));
    return 1;
}

static int pyo_aot_compute_transaction_ad_with_context(
    const uint8_t context_ad[PYO_ANDROID_AOT_DIGEST_SIZE],
    const pyo_aot_binding_input *binding,
    const pyo_aot_record *record,
    uint8_t output[PYO_ANDROID_AOT_DIGEST_SIZE])
{
    static const uint8_t domain[] = "pyobfuscator-android-aot-transaction-ad-v1\0";
    struct pyo_aot_sha256 hash;
    uint8_t record_digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    if (!context_ad || !output || !pyo_aot_binding_valid(binding) ||
        !pyo_android_aot_compute_record_digest(binding, record, record_digest)) return 0;
    pyo_aot_sha256_init(&hash);
    pyo_aot_sha256_update(&hash, domain, sizeof(domain));
    pyo_aot_sha256_update(&hash, context_ad, PYO_ANDROID_AOT_DIGEST_SIZE);
    pyo_aot_sha256_update(&hash, record_digest, sizeof(record_digest));
    pyo_aot_sha256_final(&hash, output);
    pyo_aot_wipe(record_digest, sizeof(record_digest));
    return 1;
}

static int pyo_aot_make_binding(
    pyo_aot_context *context,
    const uint8_t function_id[PYO_ANDROID_AOT_FUNCTION_ID_SIZE],
    const uint8_t *route,
    size_t route_size,
    const uint8_t *module_ticket,
    size_t module_ticket_size,
    pyo_aot_binding_input *binding)
{
    if (!context || !function_id || !route || !route_size || !module_ticket ||
        !binding || module_ticket_size != PYO_ANDROID_AOT_TICKET_SIZE) return 0;
    memset(binding, 0, sizeof(*binding));
    binding->function_id = function_id;
    binding->route = route;
    binding->route_size = route_size;
    pyo_aot_route_digest(route, route_size, context->route_digest);
    binding->route_digest = context->route_digest;
    binding->module_ticket = module_ticket;
    binding->module_ticket_size = module_ticket_size;
    binding->guard_generation = context->guard_snapshot.generation;
    binding->guard_diagnostics = context->guard_snapshot.diagnostics;
    if (!pyo_android_aot_compute_context_ad(binding, context->context_ad)) return 0;
    binding->context_ad = context->context_ad;
    return 1;
}

static int pyo_aot_record_metadata_valid(
    pyo_aot_context *context,
    const pyo_aot_binding_input *binding)
{
    uint8_t digest[PYO_ANDROID_AOT_DIGEST_SIZE];
    int valid = 0;
    if (!context || !binding ||
        (!context->record.module_binding && context->record.module_binding_size) ||
        !context->record.ir || !context->record.ir_size) return 0;
    if (context->record.record_digest || context->record.record_digest_size) {
        if (!context->record.record_digest ||
            context->record.record_digest_size != PYO_ANDROID_AOT_DIGEST_SIZE) return 0;
    }
    if (context->record.manifest_digest || context->record.manifest_digest_size) {
        if (!context->record.manifest_digest ||
            context->record.manifest_digest_size != PYO_ANDROID_AOT_DIGEST_SIZE) return 0;
    }
    if (context->record.image_digest || context->record.image_digest_size) {
        if (!context->record.image_digest ||
            context->record.image_digest_size != PYO_ANDROID_AOT_DIGEST_SIZE) return 0;
    }
    if (context->metadata_bound) {
        if (!context->record.module_binding ||
            context->record.manifest_digest_size != PYO_ANDROID_AOT_DIGEST_SIZE ||
            context->record.image_digest_size != PYO_ANDROID_AOT_DIGEST_SIZE ||
            !pyo_aot_runtime_ct_equal(
                context->record.manifest_digest, context->expected_manifest_digest,
                PYO_ANDROID_AOT_DIGEST_SIZE) ||
            !pyo_aot_runtime_ct_equal(
                context->record.image_digest, context->expected_image_digest,
                PYO_ANDROID_AOT_DIGEST_SIZE)) return 0;
        pyo_aot_sha256_bytes(context->record.module_binding,
                             context->record.module_binding_size, digest);
        if (context->metadata_bound == 2 && !pyo_aot_runtime_ct_equal(
                digest, context->expected_module_binding_sha256,
                PYO_ANDROID_AOT_DIGEST_SIZE)) goto done;
    }
    if (!pyo_android_aot_compute_record_digest(
            binding, &context->record, digest)) goto done;
    if (context->record.record_digest &&
        !pyo_aot_runtime_ct_equal(
            digest, context->record.record_digest, PYO_ANDROID_AOT_DIGEST_SIZE)) goto done;
    memcpy(context->record_digest, digest, sizeof(context->record_digest));
    if (context->record.transaction_ad || context->record.transaction_ad_size) {
        if (!context->record.transaction_ad ||
            context->record.transaction_ad_size != PYO_ANDROID_AOT_DIGEST_SIZE ||
            !pyo_aot_compute_transaction_ad_with_context(
                binding->context_ad, binding, &context->record, digest) ||
            !pyo_aot_runtime_ct_equal(
                digest, context->record.transaction_ad, PYO_ANDROID_AOT_DIGEST_SIZE)) goto done;
    }
    valid = 1;
done:
    pyo_aot_wipe(digest, sizeof(digest));
    return valid;
}

/*
 * Device diagnostics need to distinguish a rejected authenticated record from
 * a rejected generated transaction.  These checkpoints are deliberately
 * observable only in audit artifacts; release artifacts preserve the single
 * fail-closed record status.
 */
static int pyo_aot_record_failure_status(
    const pyo_aot_context *context, int audit_status)
{
    if (context && context->config.guard_mode == PYO_ANDROID_GUARD_AUDIT) {
        return audit_status;
    }
    return PYO_ANDROID_AOT_ERROR_RECORD;
}

static int pyo_aot_provider_failure_status(
    const pyo_aot_context *context, int provider_status)
{
    if (context && context->config.guard_mode == PYO_ANDROID_GUARD_AUDIT &&
        (provider_status == PYO_ANDROID_AOT_AUDIT_RECORD_BINDING ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_GATE_STATE ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_LEASE ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_FUNCTION_ID ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_STATE ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_NOT_FOUND ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_CATALOG ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_RECORD ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_KIND ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_DECRYPT ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_ENVELOPE ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_TICKET ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_ROUTE ||
         provider_status == PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_IR)) {
        return provider_status;
    }
    return pyo_aot_record_failure_status(
        context, PYO_ANDROID_AOT_AUDIT_RECORD_ACQUIRE);
}

PYO_AOT_LOCAL int pyo_aot_runtime_ct_equal(const uint8_t *left, const uint8_t *right, size_t size)
{
    size_t index;
    uint8_t difference = 0u;
    if ((!left || !right) && size) return 0;
    for (index = 0u; index < size; ++index) difference |= (uint8_t)(left[index] ^ right[index]);
    return difference == 0u;
}

static int pyo_aot_tick(struct pyo_aot_static_state *state, uint32_t units)
{
    (void)units;
    return state != NULL && !state->aborted;
}

static int pyo_aot_tick_bytes(struct pyo_aot_static_state *state, size_t size)
{
    (void)size;
    return state != NULL && !state->aborted;
}

static void *pyo_aot_alloc(struct pyo_aot_static_state *state, size_t size)
{
    void *memory;
    if (!state || !size || state->allocated > SIZE_MAX - size) return NULL;
    memory = calloc(1u, size);
    if (!memory) return NULL;
    state->allocated += size;
    return memory;
}

static void pyo_aot_free(struct pyo_aot_static_state *state, void *memory, size_t size)
{
    if (!memory) return;
    pyo_aot_wipe(memory, size);
    free(memory);
    if (state && size <= state->allocated) state->allocated -= size;
}

static void pyo_aot_bigint_clear(struct pyo_aot_static_state *state, struct pyo_aot_bigint *value)
{
    if (!value) return;
    if (value->limbs) pyo_aot_free(state, value->limbs, value->capacity * sizeof(*value->limbs));
    memset(value, 0, sizeof(*value));
}

static void pyo_aot_bigint_trim(struct pyo_aot_bigint *value)
{
    if (!value) return;
    while (value->count && value->limbs[value->count - 1u] == 0u) --value->count;
    if (!value->count) value->sign = 0;
}

static int pyo_aot_bigint_allocate(
    struct pyo_aot_static_state *state, struct pyo_aot_bigint *value, size_t words)
{
    if (!value ||
        (words && words > SIZE_MAX / sizeof(*value->limbs))) return 0;
    memset(value, 0, sizeof(*value));
    if (!words) return 1;
    value->limbs = (uint32_t *)pyo_aot_alloc(state, words * sizeof(*value->limbs));
    if (!value->limbs) return 0;
    value->capacity = words;
    value->count = words;
    return 1;
}

static int pyo_aot_bigint_clone(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *source,
    struct pyo_aot_bigint *target)
{
    if (!source || !target ||
        (source->count && source->count > SIZE_MAX / sizeof(*source->limbs)) ||
        !pyo_aot_bigint_allocate(state, target, source->count)) return 0;
    if (source->count) memcpy(target->limbs, source->limbs, source->count * sizeof(*target->limbs));
    target->sign = source->sign;
    return 1;
}

static int pyo_aot_bigint_from_u32(
    struct pyo_aot_static_state *state, uint32_t number, struct pyo_aot_bigint *target)
{
    if (!pyo_aot_bigint_allocate(state, target, number ? 1u : 0u)) return 0;
    if (number) {
        target->limbs[0] = number;
        target->sign = 1;
    }
    return 1;
}

static int pyo_aot_bigint_from_payload(
    struct pyo_aot_static_state *state, const uint8_t *payload, size_t size,
    struct pyo_aot_bigint *target)
{
    size_t magnitude_size;
    size_t index;
    size_t words;
    int sign;
    if (!state || !payload || !target || !size) return 0;
    if (size < 2u || payload[0] > 1u) return 0;
    if (payload[1] == 0u) {
        return size == 2u && payload[0] == 0u && pyo_aot_bigint_allocate(state, target, 0u);
    }
    sign = payload[0] ? -1 : 1;
    magnitude_size = size - 1u;
    if (magnitude_size > 1u && payload[1] == 0u) return 0;
    if (magnitude_size > SIZE_MAX - 3u) return 0;
    words = (magnitude_size + 3u) / 4u;
    if (!pyo_aot_bigint_allocate(state, target, words)) return 0;
    for (index = 0u; index < magnitude_size; ++index) {
        size_t reverse = magnitude_size - 1u - index;
        target->limbs[reverse / 4u] |=
            (uint32_t)payload[1u + index] << ((reverse % 4u) * 8u);
    }
    target->sign = sign;
    pyo_aot_bigint_trim(target);
    if (!target->sign) {
        pyo_aot_bigint_clear(state, target);
        return 0;
    }
    return 1;
}

static int pyo_aot_bigint_compare_mag(const struct pyo_aot_bigint *left, const struct pyo_aot_bigint *right)
{
    size_t index;
    if (left->count < right->count) return -1;
    if (left->count > right->count) return 1;
    for (index = left->count; index; --index) {
        if (left->limbs[index - 1u] < right->limbs[index - 1u]) return -1;
        if (left->limbs[index - 1u] > right->limbs[index - 1u]) return 1;
    }
    return 0;
}

static int pyo_aot_bigint_compare(const struct pyo_aot_bigint *left, const struct pyo_aot_bigint *right)
{
    int magnitude;
    if (left->sign < right->sign) return -1;
    if (left->sign > right->sign) return 1;
    if (!left->sign) return 0;
    magnitude = pyo_aot_bigint_compare_mag(left, right);
    return left->sign < 0 ? -magnitude : magnitude;
}

static int pyo_aot_bigint_add_mag(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *result)
{
    size_t maximum = left->count > right->count ? left->count : right->count;
    size_t index;
    uint64_t carry = 0u;
    if (maximum == SIZE_MAX ||
        !pyo_aot_bigint_allocate(state, result, maximum + 1u)) return 0;
    for (index = 0u; index < maximum; ++index) {
        uint64_t sum = carry;
        if (!pyo_aot_tick(state, 1u)) {
            pyo_aot_bigint_clear(state, result);
            return 0;
        }
        if (index < left->count) sum += left->limbs[index];
        if (index < right->count) sum += right->limbs[index];
        result->limbs[index] = (uint32_t)sum;
        carry = sum >> 32u;
    }
    result->limbs[maximum] = (uint32_t)carry;
    result->sign = 1;
    pyo_aot_bigint_trim(result);
    return 1;
}

static int pyo_aot_bigint_sub_mag(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *result)
{
    size_t index;
    uint64_t borrow = 0u;
    if (!left || !right || pyo_aot_bigint_compare_mag(left, right) < 0 ||
        !pyo_aot_bigint_allocate(state, result, left->count)) return 0;
    for (index = 0u; index < left->count; ++index) {
        uint64_t subtrahend = borrow + (index < right->count ? right->limbs[index] : 0u);
        uint64_t minuend = left->limbs[index];
        if (!pyo_aot_tick(state, 1u)) {
            pyo_aot_bigint_clear(state, result);
            return 0;
        }
        result->limbs[index] = (uint32_t)(minuend - subtrahend);
        borrow = minuend < subtrahend ? 1u : 0u;
    }
    if (borrow) {
        pyo_aot_bigint_clear(state, result);
        return 0;
    }
    result->sign = 1;
    pyo_aot_bigint_trim(result);
    return 1;
}

static int pyo_aot_bigint_add(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *result)
{
    int comparison;
    if (!left->sign) return pyo_aot_bigint_clone(state, right, result);
    if (!right->sign) return pyo_aot_bigint_clone(state, left, result);
    if (left->sign == right->sign) {
        if (!pyo_aot_bigint_add_mag(state, left, right, result)) return 0;
        result->sign = left->sign;
        return 1;
    }
    comparison = pyo_aot_bigint_compare_mag(left, right);
    if (!comparison) return pyo_aot_bigint_allocate(state, result, 0u);
    if (comparison > 0) {
        if (!pyo_aot_bigint_sub_mag(state, left, right, result)) return 0;
        result->sign = left->sign;
    } else {
        if (!pyo_aot_bigint_sub_mag(state, right, left, result)) return 0;
        result->sign = right->sign;
    }
    return 1;
}

static int pyo_aot_bigint_subtract(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *result)
{
    struct pyo_aot_bigint inverse;
    int ok;
    memset(&inverse, 0, sizeof(inverse));
    if (!pyo_aot_bigint_clone(state, right, &inverse)) return 0;
    inverse.sign = -inverse.sign;
    ok = pyo_aot_bigint_add(state, left, &inverse, result);
    pyo_aot_bigint_clear(state, &inverse);
    return ok;
}

static int pyo_aot_bigint_multiply(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *result)
{
    size_t index;
    if (!left->sign || !right->sign) return pyo_aot_bigint_allocate(state, result, 0u);
    if (right->count == SIZE_MAX ||
        left->count > SIZE_MAX - right->count - 1u ||
        !pyo_aot_bigint_allocate(state, result, left->count + right->count + 1u)) return 0;
    for (index = 0u; index < left->count; ++index) {
        size_t offset;
        uint64_t carry = 0u;
        for (offset = 0u; offset < right->count; ++offset) {
            uint64_t product = (uint64_t)left->limbs[index] * right->limbs[offset] +
                result->limbs[index + offset] + carry;
            if (!pyo_aot_tick(state, 1u)) {
                pyo_aot_bigint_clear(state, result);
                return 0;
            }
            result->limbs[index + offset] = (uint32_t)product;
            carry = product >> 32u;
        }
        offset = index + right->count;
        while (carry) {
            uint64_t sum;
            if (offset >= result->capacity) {
                pyo_aot_bigint_clear(state, result);
                return 0;
            }
            sum = (uint64_t)result->limbs[offset] + carry;
            result->limbs[offset] = (uint32_t)sum;
            carry = sum >> 32u;
            ++offset;
        }
    }
    result->sign = left->sign == right->sign ? 1 : -1;
    pyo_aot_bigint_trim(result);
    return 1;
}

static int pyo_aot_bigint_bit_length(
    const struct pyo_aot_bigint *value, size_t *bits_out)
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

static int pyo_aot_bigint_get_bit(const struct pyo_aot_bigint *value, size_t bit)
{
    size_t word = bit / 32u;
    return word < value->count && ((value->limbs[word] >> (bit % 32u)) & 1u);
}

static int pyo_aot_bigint_set_bit(struct pyo_aot_bigint *value, size_t bit)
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

static int pyo_aot_bigint_add_one_mag(struct pyo_aot_static_state *state, struct pyo_aot_bigint *value)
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
        return pyo_aot_bigint_from_u32(state, 1u, value);
    }
    if (value->count == value->capacity) {
        struct pyo_aot_bigint expanded;
        if (value->count == SIZE_MAX) return 0;
        if (!pyo_aot_bigint_allocate(state, &expanded, value->count + 1u)) return 0;
        memcpy(expanded.limbs, value->limbs, value->count * sizeof(*value->limbs));
        expanded.sign = value->sign;
        pyo_aot_bigint_clear(state, value);
        *value = expanded;
    }
    for (index = 0u; index < value->count; ++index) {
        if (!pyo_aot_tick(state, 1u)) return 0;
        ++value->limbs[index];
        if (value->limbs[index]) return 1;
    }
    value->limbs[value->count++] = 1u;
    return 1;
}

static int pyo_aot_bigint_lshift_one_mag(
    struct pyo_aot_static_state *state, struct pyo_aot_bigint *value, int bit)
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
        return pyo_aot_bigint_from_u32(state, 1u, value);
    }
    if (value->count == value->capacity) {
        struct pyo_aot_bigint expanded;
        if (value->count == SIZE_MAX) return 0;
        if (!pyo_aot_bigint_allocate(state, &expanded, value->count + 1u)) return 0;
        memcpy(expanded.limbs, value->limbs, value->count * sizeof(*value->limbs));
        expanded.sign = value->sign;
        pyo_aot_bigint_clear(state, value);
        *value = expanded;
    }
    for (index = 0u; index < value->count; ++index) {
        uint64_t next;
        if (!pyo_aot_tick(state, 1u)) return 0;
        next = ((uint64_t)value->limbs[index] << 1u) | carry;
        value->limbs[index] = (uint32_t)next;
        carry = next >> 32u;
    }
    if (carry) value->limbs[value->count++] = (uint32_t)carry;
    return 1;
}

static int pyo_aot_bigint_sub_mag_inplace(
    struct pyo_aot_static_state *state, struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right)
{
    size_t index;
    uint64_t borrow = 0u;
    if (!left || !right || pyo_aot_bigint_compare_mag(left, right) < 0) return 0;
    for (index = 0u; index < left->count; ++index) {
        uint64_t subtrahend = borrow + (index < right->count ? right->limbs[index] : 0u);
        uint64_t minuend = left->limbs[index];
        if (!pyo_aot_tick(state, 1u)) return 0;
        left->limbs[index] = (uint32_t)(minuend - subtrahend);
        borrow = minuend < subtrahend ? 1u : 0u;
    }
    if (borrow) return 0;
    pyo_aot_bigint_trim(left);
    return 1;
}

static int pyo_aot_bigint_divmod_mag(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *numerator,
    const struct pyo_aot_bigint *denominator, struct pyo_aot_bigint *quotient,
    struct pyo_aot_bigint *remainder)
{
    size_t bit;
    size_t bits;
    if (!numerator || !denominator || !denominator->sign || !quotient || !remainder) return 0;
    if (!numerator->sign) {
        return pyo_aot_bigint_allocate(state, quotient, 0u) &&
            pyo_aot_bigint_allocate(state, remainder, 0u);
    }
    if (pyo_aot_bigint_compare_mag(numerator, denominator) < 0) {
        return pyo_aot_bigint_allocate(state, quotient, 0u) &&
            pyo_aot_bigint_clone(state, numerator, remainder);
    }
    if (!pyo_aot_bigint_bit_length(numerator, &bits) ||
        bits > SIZE_MAX - 31u || denominator->count == SIZE_MAX ||
        !pyo_aot_bigint_allocate(state, quotient, (bits + 31u) / 32u) ||
        !pyo_aot_bigint_allocate(state, remainder, denominator->count + 1u)) {
        pyo_aot_bigint_clear(state, quotient);
        pyo_aot_bigint_clear(state, remainder);
        return 0;
    }
    quotient->sign = 1;
    quotient->count = 0u;
    remainder->count = 0u;
    remainder->sign = 0;
    for (bit = bits; bit; --bit) {
        if (!pyo_aot_bigint_lshift_one_mag(state, remainder,
                                            pyo_aot_bigint_get_bit(numerator, bit - 1u))) {
            pyo_aot_bigint_clear(state, quotient);
            pyo_aot_bigint_clear(state, remainder);
            return 0;
        }
        if (pyo_aot_bigint_compare_mag(remainder, denominator) >= 0) {
            if (!pyo_aot_bigint_sub_mag_inplace(state, remainder, denominator)) {
                pyo_aot_bigint_clear(state, quotient);
                pyo_aot_bigint_clear(state, remainder);
                return 0;
            }
            if (!pyo_aot_bigint_set_bit(quotient, bit - 1u)) {
                pyo_aot_bigint_clear(state, quotient);
                pyo_aot_bigint_clear(state, remainder);
                return 0;
            }
        }
    }
    pyo_aot_bigint_trim(quotient);
    pyo_aot_bigint_trim(remainder);
    return 1;
}

static int pyo_aot_bigint_floor_divmod(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *quotient,
    struct pyo_aot_bigint *remainder)
{
    int signs_differ;
    if (!right || !right->sign ||
        !pyo_aot_bigint_divmod_mag(state, left, right, quotient, remainder)) return 0;
    signs_differ = left->sign && left->sign != right->sign;
    if (signs_differ && remainder->sign) {
        struct pyo_aot_bigint adjusted;
        memset(&adjusted, 0, sizeof(adjusted));
        if (!pyo_aot_bigint_sub_mag(state, right, remainder, &adjusted) ||
            !pyo_aot_bigint_add_one_mag(state, quotient)) {
            pyo_aot_bigint_clear(state, &adjusted);
            pyo_aot_bigint_clear(state, quotient);
            pyo_aot_bigint_clear(state, remainder);
            return 0;
        }
        pyo_aot_bigint_clear(state, remainder);
        *remainder = adjusted;
        remainder->sign = right->sign;
    } else if (remainder->sign) {
        remainder->sign = right->sign;
    }
    if (quotient->sign) quotient->sign = signs_differ ? -1 : 1;
    return 1;
}

static int pyo_aot_bigint_to_shift(
    const struct pyo_aot_bigint *value, size_t *shift_out)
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
    *shift_out = number;
    return 1;
}

static int pyo_aot_bigint_lshift(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *result)
{
    size_t shift;
    size_t word_shift;
    unsigned int bit_shift;
    size_t index;
    uint64_t carry = 0u;
    if (!right || right->sign < 0 || !left) return 0;
    if (!left->sign) return pyo_aot_bigint_allocate(state, result, 0u);
    if (!pyo_aot_bigint_to_shift(right, &shift)) return 0;
    word_shift = shift / 32u;
    bit_shift = (unsigned int)(shift % 32u);
    if (left->count > SIZE_MAX - word_shift ||
        left->count + word_shift == SIZE_MAX ||
        !pyo_aot_bigint_allocate(state, result, left->count + word_shift + 1u)) return 0;
    for (index = 0u; index < left->count; ++index) {
        uint64_t word;
        if (!pyo_aot_tick(state, 1u)) {
            pyo_aot_bigint_clear(state, result);
            return 0;
        }
        word = ((uint64_t)left->limbs[index] << bit_shift) | carry;
        result->limbs[index + word_shift] = (uint32_t)word;
        carry = word >> 32u;
    }
    result->limbs[left->count + word_shift] = (uint32_t)carry;
    result->sign = left->sign;
    pyo_aot_bigint_trim(result);
    return 1;
}

static int pyo_aot_bigint_rshift_mag(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    size_t shift, struct pyo_aot_bigint *result, int *lost_bits)
{
    size_t word_shift = shift / 32u;
    unsigned int bit_shift = (unsigned int)(shift % 32u);
    size_t index;
    int lost = 0;
    if (lost_bits) *lost_bits = 0;
    if (word_shift >= left->count) {
        for (index = 0u; index < left->count; ++index) lost |= left->limbs[index] != 0u;
        if (lost_bits) *lost_bits = lost;
        return pyo_aot_bigint_allocate(state, result, 0u);
    }
    for (index = 0u; index < word_shift; ++index) lost |= left->limbs[index] != 0u;
    if (!pyo_aot_bigint_allocate(state, result, left->count - word_shift)) return 0;
    for (index = word_shift; index < left->count; ++index) {
        uint64_t word = left->limbs[index];
        size_t output = index - word_shift;
        if (!pyo_aot_tick(state, 1u)) {
            pyo_aot_bigint_clear(state, result);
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
    pyo_aot_bigint_trim(result);
    if (lost_bits) *lost_bits = lost;
    return 1;
}

static int pyo_aot_bigint_rshift(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *left,
    const struct pyo_aot_bigint *right, struct pyo_aot_bigint *result)
{
    size_t shift;
    int lost = 0;
    if (!right || right->sign < 0 || !left) return 0;
    if (!pyo_aot_bigint_to_shift(right, &shift)) {
        if (!left->sign || left->sign > 0) return pyo_aot_bigint_allocate(state, result, 0u);
        if (!pyo_aot_bigint_from_u32(state, 1u, result)) return 0;
        result->sign = -1;
        return 1;
    }
    if (!left->sign) return pyo_aot_bigint_allocate(state, result, 0u);
    if (!pyo_aot_bigint_rshift_mag(state, left, shift, result, &lost)) return 0;
    if (left->sign < 0) {
        if (lost && !pyo_aot_bigint_add_one_mag(state, result)) {
            pyo_aot_bigint_clear(state, result);
            return 0;
        }
        if (result->sign) result->sign = -1;
    }
    return 1;
}

static int pyo_aot_bigint_bitwise(
    struct pyo_aot_static_state *state, uint32_t operation,
    const struct pyo_aot_bigint *left, const struct pyo_aot_bigint *right,
    struct pyo_aot_bigint *result)
{
    size_t bits;
    size_t right_bits;
    size_t words;
    size_t index;
    uint32_t *a = NULL;
    uint32_t *b = NULL;
    int negative;
    if (!pyo_aot_bigint_bit_length(left, &bits) ||
        !pyo_aot_bigint_bit_length(right, &right_bits)) return 0;
    if (right_bits > bits) bits = right_bits;
    if (bits > SIZE_MAX - 32u) return 0;
    words = (bits + 1u + 31u) / 32u;
    if (!words || words > SIZE_MAX / sizeof(*a)) return 0;
    a = (uint32_t *)pyo_aot_alloc(state, words * sizeof(*a));
    b = (uint32_t *)pyo_aot_alloc(state, words * sizeof(*b));
    if (!a || !b || !pyo_aot_bigint_allocate(state, result, words)) goto fail;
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
        if (!pyo_aot_tick(state, 1u)) goto fail;
        if (operation == PYO_AOT_OP_BINARY_AND) result->limbs[index] = a[index] & b[index];
        else if (operation == PYO_AOT_OP_BINARY_OR) result->limbs[index] = a[index] | b[index];
        else if (operation == PYO_AOT_OP_BINARY_XOR) result->limbs[index] = a[index] ^ b[index];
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
    pyo_aot_bigint_trim(result);
    pyo_aot_free(state, a, words * sizeof(*a));
    pyo_aot_free(state, b, words * sizeof(*b));
    return 1;

fail:
    pyo_aot_bigint_clear(state, result);
    pyo_aot_free(state, a, words * sizeof(*a));
    pyo_aot_free(state, b, words * sizeof(*b));
    return 0;
}

static int pyo_aot_bigint_unary(
    struct pyo_aot_static_state *state, uint32_t operation,
    const struct pyo_aot_bigint *source, struct pyo_aot_bigint *result)
{
    struct pyo_aot_bigint one;
    struct pyo_aot_bigint negated;
    int ok = 0;
    memset(&one, 0, sizeof(one));
    memset(&negated, 0, sizeof(negated));
    if (operation == PYO_AOT_OP_UNARY_POS) return pyo_aot_bigint_clone(state, source, result);
    if (operation == PYO_AOT_OP_UNARY_NEG) {
        if (!pyo_aot_bigint_clone(state, source, result)) return 0;
        if (result->sign) result->sign = -result->sign;
        return 1;
    }
    if (operation != PYO_AOT_OP_UNARY_INV ||
        !pyo_aot_bigint_clone(state, source, &negated) ||
        !pyo_aot_bigint_from_u32(state, 1u, &one)) goto done;
    if (negated.sign) negated.sign = -negated.sign;
    ok = pyo_aot_bigint_subtract(state, &negated, &one, result);
done:
    pyo_aot_bigint_clear(state, &one);
    pyo_aot_bigint_clear(state, &negated);
    return ok;
}

static void pyo_aot_value_clear(struct pyo_aot_static_state *state, struct pyo_aot_value *value)
{
    if (!value) return;
    pyo_aot_bigint_clear(state, &value->integer);
    if (value->owns_data && value->data) pyo_aot_free(state, value->data, value->size);
    memset(value, 0, sizeof(*value));
}

static void pyo_aot_values_clear(
    struct pyo_aot_static_state *state, struct pyo_aot_value *values, size_t count)
{
    size_t index;
    if (!values) return;
    for (index = 0u; index < count; ++index) pyo_aot_value_clear(state, &values[index]);
    pyo_aot_free(state, values, (count ? count : 1u) * sizeof(*values));
}

static int pyo_aot_value_clone(
    struct pyo_aot_static_state *state, const struct pyo_aot_value *source,
    struct pyo_aot_value *target)
{
    if (!state || !source || !target || !pyo_aot_valid_tag(source->tag)) return 0;
    memset(target, 0, sizeof(*target));
    target->tag = source->tag;
    target->boolean = source->boolean;
    if (source->tag == PYO_AOT_VALUE_INT) {
        if (!pyo_aot_bigint_clone(state, &source->integer, &target->integer)) return 0;
    } else if (source->tag == PYO_AOT_VALUE_TEXT || source->tag == PYO_AOT_VALUE_BYTES) {
        if (source->size) {
            target->data = (uint8_t *)pyo_aot_alloc(state, source->size);
            if (!target->data) return 0;
            memcpy(target->data, source->data, source->size);
            target->owns_data = 1u;
        }
        target->size = source->size;
    }
    return 1;
}

static int pyo_aot_truthy(const struct pyo_aot_value *value)
{
    if (!value) return 0;
    if (value->tag == PYO_AOT_VALUE_NONE) return 0;
    if (value->tag == PYO_AOT_VALUE_BOOL) return value->boolean != 0;
    if (value->tag == PYO_AOT_VALUE_INT) return value->integer.sign != 0;
    return value->size != 0u;
}

static int pyo_aot_parse_value(
    struct pyo_aot_static_state *state, const uint8_t **cursor, const uint8_t *end,
    struct pyo_aot_value *value, int allow_none)
{
    uint8_t tag;
    uint32_t size32;
    const uint8_t *payload;
    if (!state || !cursor || !*cursor || !end || !value ||
        (size_t)(end - *cursor) < 8u) return 0;
    tag = (*cursor)[0];
    if (!pyo_aot_valid_tag(tag) || (!allow_none && tag == PYO_AOT_VALUE_NONE) ||
        (*cursor)[1] || (*cursor)[2] || (*cursor)[3]) return 0;
    size32 = pyo_aot_read_u32(*cursor + 4u);
    *cursor += 8u;
    if ((size_t)(end - *cursor) < size32) return 0;
    payload = *cursor;
    *cursor += size32;
    memset(value, 0, sizeof(*value));
    value->tag = tag;
    value->data = (uint8_t *)payload;
    value->size = size32;
    if (tag == PYO_AOT_VALUE_NONE) return size32 == 0u;
    if (tag == PYO_AOT_VALUE_BOOL) {
        if (size32 != 1u || payload[0] > 1u) return 0;
        value->boolean = payload[0] != 0u;
        value->data = NULL;
        value->size = 0u;
        return 1;
    }
    if (tag == PYO_AOT_VALUE_INT) {
        value->data = NULL;
        value->size = 0u;
        return pyo_aot_bigint_from_payload(state, payload, size32, &value->integer);
    }
    return tag != PYO_AOT_VALUE_TEXT || pyo_aot_valid_utf8(payload, size32);
}

static int pyo_aot_parse_arguments(
    struct pyo_aot_static_state *state, const uint8_t *data, size_t size,
    struct pyo_aot_value **arguments_out)
{
    const uint8_t *cursor;
    const uint8_t *end;
    struct pyo_aot_value *arguments;
    uint32_t index;
    if (!state || !data || !arguments_out || size < PYO_AOT_ARGUMENT_HEADER_SIZE ||
        !pyo_aot_runtime_ct_equal(data, pyo_aot_argument_magic, PYO_AOT_MAGIC_SIZE) ||
        pyo_aot_read_u16(data + 8u) != 2u ||
        pyo_aot_read_u16(data + 10u) != state->program.argument_count) return 0;
    if ((size_t)(state->program.argument_count ? state->program.argument_count : 1u) >
        SIZE_MAX / sizeof(*arguments)) return 0;
    arguments = (struct pyo_aot_value *)pyo_aot_alloc(
        state, (size_t)(state->program.argument_count ? state->program.argument_count : 1u) *
        sizeof(*arguments));
    if (!arguments) return 0;
    cursor = data + PYO_AOT_ARGUMENT_HEADER_SIZE;
    end = data + size;
    for (index = 0u; index < state->program.argument_count; ++index) {
        if (!pyo_aot_parse_value(state, &cursor, end, &arguments[index], 0) ||
            arguments[index].tag != state->program.argument_types[index]) {
            pyo_aot_values_clear(state, arguments, state->program.argument_count);
            return 0;
        }
    }
    if (cursor != end) {
        pyo_aot_values_clear(state, arguments, state->program.argument_count);
        return 0;
    }
    *arguments_out = arguments;
    return 1;
}

static int pyo_aot_sequence_result(
    struct pyo_aot_static_state *state, uint8_t tag, size_t size,
    struct pyo_aot_value *result)
{
    if (!state || !result || (tag != PYO_AOT_VALUE_TEXT && tag != PYO_AOT_VALUE_BYTES)) return 0;
    memset(result, 0, sizeof(*result));
    result->tag = tag;
    result->size = size;
    if (!size) return 1;
    result->data = (uint8_t *)pyo_aot_alloc(state, size);
    if (!result->data) return 0;
    result->owns_data = 1u;
    return 1;
}

static int pyo_aot_value_order(
    struct pyo_aot_static_state *state, const struct pyo_aot_value *left,
    const struct pyo_aot_value *right, int *order_out)
{
    size_t common;
    int order;
    if (!state || !left || !right || !order_out || left->tag != right->tag) return 0;
    if (left->tag == PYO_AOT_VALUE_NONE) {
        *order_out = 0;
    } else if (left->tag == PYO_AOT_VALUE_BOOL) {
        *order_out = left->boolean < right->boolean ? -1 :
            left->boolean > right->boolean ? 1 : 0;
    } else if (left->tag == PYO_AOT_VALUE_INT) {
        *order_out = pyo_aot_bigint_compare(&left->integer, &right->integer);
    } else if (left->tag == PYO_AOT_VALUE_TEXT || left->tag == PYO_AOT_VALUE_BYTES) {
        if (!pyo_aot_tick_bytes(state, left->size > right->size ? left->size : right->size)) return 0;
        common = left->size < right->size ? left->size : right->size;
        order = common ? memcmp(left->data, right->data, common) : 0;
        *order_out = order < 0 ? -1 : order > 0 ? 1 :
            left->size < right->size ? -1 : left->size > right->size ? 1 : 0;
    } else {
        return 0;
    }
    return 1;
}

static int pyo_aot_bigint_to_size(
    const struct pyo_aot_bigint *value, size_t limit, size_t *size_out)
{
    uint64_t number = 0u;
    size_t index;
    if (!value || !size_out || value->sign < 0 || value->count > 2u ||
        (uintmax_t)limit > UINT64_MAX) return 0;
    for (index = value->count; index; --index) {
        uint64_t limb = value->limbs[index - 1u];
        if (limb > (uint64_t)limit || number > ((uint64_t)limit - limb) / UINT64_C(0x100000000)) return 0;
        number = number * UINT64_C(0x100000000) + limb;
    }
    if (number > limit) return 0;
    *size_out = (size_t)number;
    return 1;
}

static int pyo_aot_binary_operation(
    struct pyo_aot_static_state *state, uint32_t operation,
    const struct pyo_aot_value *left, const struct pyo_aot_value *right,
    struct pyo_aot_value *result)
{
    size_t count;
    size_t size;
    size_t index;
    if (!state || !left || !right || !result) return 0;
    memset(result, 0, sizeof(*result));
    if (operation == PYO_AOT_OP_BINARY_ADD && left->tag == right->tag &&
        (left->tag == PYO_AOT_VALUE_TEXT || left->tag == PYO_AOT_VALUE_BYTES)) {
        if (left->size > SIZE_MAX - right->size ||
            !pyo_aot_sequence_result(state, left->tag, left->size + right->size, result)) {
            pyo_aot_value_clear(state, result);
            return 0;
        }
        if (left->size) memcpy(result->data, left->data, left->size);
        if (right->size) memcpy(result->data + left->size, right->data, right->size);
        return 1;
    }
    if (operation == PYO_AOT_OP_BINARY_MUL &&
        (left->tag == PYO_AOT_VALUE_TEXT || left->tag == PYO_AOT_VALUE_BYTES) &&
        right->tag == PYO_AOT_VALUE_INT) {
        if (!left->size || right->integer.sign < 0) {
            return pyo_aot_sequence_result(state, left->tag, 0u, result);
        }
        if (!pyo_aot_bigint_to_size(&right->integer,
                                    SIZE_MAX / left->size, &count) ||
            !pyo_aot_sequence_result(state, left->tag, left->size * count, result)) {
            pyo_aot_value_clear(state, result);
            return 0;
        }
        size = left->size * count;
        for (index = 0u; index < count; ++index) memcpy(result->data + index * left->size, left->data, left->size);
        (void)size;
        return 1;
    }
    if (left->tag != PYO_AOT_VALUE_INT || right->tag != PYO_AOT_VALUE_INT) return 0;
    result->tag = PYO_AOT_VALUE_INT;
    if (operation == PYO_AOT_OP_BINARY_ADD) {
        return pyo_aot_bigint_add(state, &left->integer, &right->integer, &result->integer);
    }
    if (operation == PYO_AOT_OP_BINARY_SUB) {
        return pyo_aot_bigint_subtract(state, &left->integer, &right->integer, &result->integer);
    }
    if (operation == PYO_AOT_OP_BINARY_MUL) {
        return pyo_aot_bigint_multiply(state, &left->integer, &right->integer, &result->integer);
    }
    if (operation == PYO_AOT_OP_BINARY_FLOORDIV || operation == PYO_AOT_OP_BINARY_MOD) {
        struct pyo_aot_bigint quotient;
        struct pyo_aot_bigint remainder;
        int ok;
        memset(&quotient, 0, sizeof(quotient));
        memset(&remainder, 0, sizeof(remainder));
        ok = pyo_aot_bigint_floor_divmod(state, &left->integer, &right->integer, &quotient, &remainder);
        if (ok) {
            if (operation == PYO_AOT_OP_BINARY_FLOORDIV) result->integer = quotient;
            else result->integer = remainder;
            memset(operation == PYO_AOT_OP_BINARY_FLOORDIV ? &quotient : &remainder, 0,
                   sizeof(struct pyo_aot_bigint));
        }
        pyo_aot_bigint_clear(state, &quotient);
        pyo_aot_bigint_clear(state, &remainder);
        return ok;
    }
    if (operation == PYO_AOT_OP_BINARY_LSHIFT) {
        return pyo_aot_bigint_lshift(state, &left->integer, &right->integer, &result->integer);
    }
    if (operation == PYO_AOT_OP_BINARY_RSHIFT) {
        return pyo_aot_bigint_rshift(state, &left->integer, &right->integer, &result->integer);
    }
    if (operation == PYO_AOT_OP_BINARY_AND || operation == PYO_AOT_OP_BINARY_OR ||
        operation == PYO_AOT_OP_BINARY_XOR) {
        return pyo_aot_bigint_bitwise(state, operation, &left->integer, &right->integer,
                                      &result->integer);
    }
    return 0;
}

static int pyo_aot_set_bool(struct pyo_aot_static_state *state, struct pyo_aot_value *value, int boolean)
{
    if (!state || !value) return 0;
    pyo_aot_value_clear(state, value);
    value->tag = PYO_AOT_VALUE_BOOL;
    value->boolean = boolean != 0;
    return 1;
}

static int pyo_aot_ascii_sequence(const struct pyo_aot_value *value)
{
    size_t index;
    if (!value || value->tag != PYO_AOT_VALUE_TEXT) return 0;
    for (index = 0u; index < value->size; ++index) if (value->data[index] & 0x80u) return 0;
    return 1;
}

static int pyo_aot_compare_digest(
    struct pyo_aot_static_state *state, const struct pyo_aot_value *left,
    const struct pyo_aot_value *right, struct pyo_aot_value *result)
{
    size_t index;
    size_t maximum;
    size_t difference;
    if (!state || !left || !right || !result || left->tag != right->tag ||
        (left->tag != PYO_AOT_VALUE_TEXT && left->tag != PYO_AOT_VALUE_BYTES)) return 0;
    if (left->tag == PYO_AOT_VALUE_TEXT &&
        (!pyo_aot_tick_bytes(state, left->size) || !pyo_aot_ascii_sequence(left) ||
         !pyo_aot_tick_bytes(state, right->size) || !pyo_aot_ascii_sequence(right))) return 0;
    maximum = left->size > right->size ? left->size : right->size;
    if (!pyo_aot_tick_bytes(state, maximum)) return 0;
    difference = left->size ^ right->size;
    for (index = 0u; index < maximum; ++index) {
        uint8_t a = index < left->size ? left->data[index] : 0u;
        uint8_t b = index < right->size ? right->data[index] : 0u;
        difference |= (size_t)(a ^ b);
    }
    return pyo_aot_set_bool(state, result, difference == 0u);
}

static int pyo_aot_bigint_from_be_unsigned(
    struct pyo_aot_static_state *state, const uint8_t *data, size_t size,
    struct pyo_aot_bigint *result)
{
    size_t index;
    size_t words;
    if (!state || !data || !size || size > 8u || !result || !pyo_aot_tick_bytes(state, size)) return 0;
    words = (size + 3u) / 4u;
    if (!pyo_aot_bigint_allocate(state, result, words)) return 0;
    for (index = 0u; index < size; ++index) {
        size_t reverse = size - 1u - index;
        result->limbs[reverse / 4u] |= (uint32_t)data[index] << ((reverse % 4u) * 8u);
    }
    result->sign = 1;
    pyo_aot_bigint_trim(result);
    return 1;
}

static int pyo_aot_bigint_to_be_unsigned(
    struct pyo_aot_static_state *state, const struct pyo_aot_bigint *value,
    size_t width, struct pyo_aot_value *result)
{
    size_t index;
    size_t bits;
    if (!state || !value || !result || (width != 2u && width != 4u && width != 8u) ||
        value->sign < 0) return 0;
    if (!pyo_aot_bigint_bit_length(value, &bits) || bits > width * 8u ||
        !pyo_aot_sequence_result(state, PYO_AOT_VALUE_BYTES, width, result)) return 0;
    for (index = 0u; index < width; ++index) {
        size_t reverse = width - 1u - index;
        size_t word = reverse / 4u;
        unsigned int shift = (unsigned int)((reverse % 4u) * 8u);
        result->data[index] = word < value->count ? (uint8_t)(value->limbs[word] >> shift) : 0u;
    }
    return 1;
}

static int pyo_aot_capability_execute(
    struct pyo_aot_static_state *state, uint32_t capability,
    const struct pyo_aot_value *arguments, uint32_t count, struct pyo_aot_value *result)
{
    if (!state || !arguments || !result || !count) return 0;
    memset(result, 0, sizeof(*result));
    if (capability == PYO_AOT_CAP_COMPARE_DIGEST) {
        return count == 2u && pyo_aot_compare_digest(state, &arguments[0], &arguments[1], result);
    }
    if (capability == PYO_AOT_CAP_BLAKE2S) {
        const struct pyo_aot_value *data;
        const struct pyo_aot_value *key = NULL;
        if ((count != 1u && count != 2u) || arguments[0].tag != PYO_AOT_VALUE_BYTES) return 0;
        data = &arguments[0];
        if (count == 2u) {
            key = &arguments[1];
            if (key->tag != PYO_AOT_VALUE_BYTES || key->size > BLAKE2S_KEYBYTES) return 0;
        }
        if (!pyo_aot_tick_bytes(state, data->size) ||
            (key && !pyo_aot_tick_bytes(state, key->size)) ||
            !pyo_aot_sequence_result(state, PYO_AOT_VALUE_BYTES, 32u, result) ||
            blake2s(result->data, 32u, data->data, data->size,
                    key ? key->data : NULL, key ? key->size : 0u) != 0) {
            pyo_aot_value_clear(state, result);
            return 0;
        }
        return 1;
    }
    if (capability == PYO_AOT_CAP_FROM_BYTES) {
        if (count != 1u || arguments[0].tag != PYO_AOT_VALUE_BYTES ||
            (arguments[0].size != 2u && arguments[0].size != 4u && arguments[0].size != 8u)) return 0;
        result->tag = PYO_AOT_VALUE_INT;
        if (!pyo_aot_bigint_from_be_unsigned(state, arguments[0].data, arguments[0].size,
                                              &result->integer)) {
            pyo_aot_value_clear(state, result);
            return 0;
        }
        return 1;
    }
    if (capability == PYO_AOT_CAP_TO_BYTES) {
        size_t width;
        if (count != 2u || arguments[0].tag != PYO_AOT_VALUE_INT ||
            arguments[1].tag != PYO_AOT_VALUE_INT ||
            !pyo_aot_bigint_to_size(&arguments[1].integer, 8u, &width)) return 0;
        return pyo_aot_bigint_to_be_unsigned(state, &arguments[0].integer, width, result);
    }
    return 0;
}

static void pyo_aot_program_close(struct pyo_aot_static_state *state, struct pyo_aot_program *program)
{
    uint32_t index;
    if (!program) return;
    if (program->constants) {
        for (index = 0u; index < program->constant_count; ++index) {
            pyo_aot_value_clear(state, &program->constants[index]);
        }
        pyo_aot_free(state, program->constants,
                     program->constant_slots * sizeof(*program->constants));
    }
    memset(program, 0, sizeof(*program));
}

static int pyo_aot_entry_capabilities_valid(const pyo_aot_entry *entry)
{
    uint16_t index;
    uint8_t previous = 0u;
    if (!entry || (entry->capability_count && !entry->capability_ids) ||
        entry->capability_count > PYO_AOT_MAX_CAPABILITIES) return 0;
    for (index = 0u; index < entry->capability_count; ++index) {
        uint8_t capability = entry->capability_ids[index];
        if (capability < PYO_AOT_CAP_COMPARE_DIGEST || capability > PYO_AOT_CAP_TO_BYTES ||
            (index && capability <= previous)) return 0;
        previous = capability;
    }
    return 1;
}

static int pyo_aot_parse_authenticated_program(
    struct pyo_aot_static_state *state, const pyo_aot_entry *entry)
{
    const uint8_t *ir;
    const uint8_t *cursor;
    const uint8_t *constant_end;
    const uint8_t *instructions;
    const uint8_t *end;
    uint8_t digest[32];
    uint16_t version;
    uint16_t reserved0;
    uint16_t reserved1;
    uint32_t constant_size;
    uint32_t flags;
    uint32_t index;
    size_t fixed_size;
    if (!state || !state->context || !state->context->active || !entry ||
        !entry->function_id || !entry->route_digest || !entry->ir_sha256 ||
        !entry->module_binding_sha256 ||
        (entry->argument_count && !entry->argument_types) || !pyo_aot_entry_capabilities_valid(entry)) return 0;
    ir = state->context->record.ir;
    if (!ir || state->context->record.ir_size < PYO_AOT_IR_HEADER_SIZE) return 0;
    if (!pyo_aot_runtime_ct_equal(entry->function_id, state->context->record.function_id,
                                  PYO_ANDROID_AOT_FUNCTION_ID_SIZE)) return 0;
    pyo_aot_route_digest(state->context->route, state->context->route_size, digest);
    if (!pyo_aot_runtime_ct_equal(digest, entry->route_digest, sizeof(digest))) {
        pyo_aot_wipe(digest, sizeof(digest));
        return 0;
    }
    pyo_aot_sha256_bytes(ir, state->context->record.ir_size, digest);
    if (!pyo_aot_runtime_ct_equal(digest, entry->ir_sha256, sizeof(digest))) {
        pyo_aot_wipe(digest, sizeof(digest));
        return 0;
    }
    pyo_aot_sha256_bytes(state->context->record.module_binding,
                         state->context->record.module_binding_size, digest);
    if (!pyo_aot_runtime_ct_equal(digest, entry->module_binding_sha256, sizeof(digest))) {
        pyo_aot_wipe(digest, sizeof(digest));
        return 0;
    }
    pyo_aot_wipe(digest, sizeof(digest));
    if (!pyo_aot_runtime_ct_equal(ir, pyo_aot_ir_magic, PYO_AOT_MAGIC_SIZE)) return 0;
    version = pyo_aot_read_u16(ir + 8u);
    state->program.argument_count = pyo_aot_read_u16(ir + 10u);
    state->program.return_type = pyo_aot_read_u16(ir + 12u);
    state->program.max_stack = pyo_aot_read_u16(ir + 14u);
    state->program.local_count = pyo_aot_read_u16(ir + 16u);
    state->program.capability_count = pyo_aot_read_u16(ir + 18u);
    reserved0 = pyo_aot_read_u16(ir + 20u);
    reserved1 = pyo_aot_read_u16(ir + 22u);
    state->program.constant_count = pyo_aot_read_u32(ir + 24u);
    state->program.instruction_count = pyo_aot_read_u32(ir + 28u);
    constant_size = pyo_aot_read_u32(ir + 32u);
    state->program.max_steps = pyo_aot_read_u32(ir + 36u);
    state->program.max_value_bytes = pyo_aot_read_u32(ir + 40u);
    flags = pyo_aot_read_u32(ir + 44u);
    if (version != 2u || reserved0 || reserved1 || flags ||
        !pyo_aot_valid_tag((uint8_t)state->program.return_type) ||
        state->program.return_type > UINT8_MAX || !state->program.max_stack ||
        state->program.capability_count > PYO_AOT_MAX_CAPABILITIES ||
        !state->program.instruction_count ||
        state->program.argument_count != entry->argument_count ||
        state->program.return_type != entry->return_type ||
        state->program.capability_count != entry->capability_count ||
        state->program.max_steps != entry->max_steps ||
        state->program.max_value_bytes != entry->max_value_bytes) return 0;
    fixed_size = PYO_AOT_IR_HEADER_SIZE + (size_t)state->program.argument_count +
        state->program.local_count;
    if (fixed_size > state->context->record.ir_size ||
        constant_size > state->context->record.ir_size - fixed_size ||
        state->program.instruction_count >
            (state->context->record.ir_size - fixed_size - constant_size) / PYO_AOT_INSTRUCTION_SIZE ||
        (size_t)state->program.instruction_count * PYO_AOT_INSTRUCTION_SIZE !=
            state->context->record.ir_size - fixed_size - constant_size) return 0;
    cursor = ir + PYO_AOT_IR_HEADER_SIZE;
    state->program.argument_types = cursor;
    for (index = 0u; index < state->program.argument_count; ++index) {
        if (!pyo_aot_valid_argument_tag(cursor[index]) || cursor[index] != entry->argument_types[index]) return 0;
    }
    cursor += state->program.argument_count;
    state->program.local_types = cursor;
    for (index = 0u; index < state->program.local_count; ++index) {
        if (!pyo_aot_valid_tag(cursor[index])) return 0;
    }
    cursor += state->program.local_count;
    constant_end = cursor + constant_size;
    state->program.constant_slots = state->program.constant_count
        ? state->program.constant_count : 1u;
    if (state->program.constant_slots > SIZE_MAX / sizeof(*state->program.constants)) return 0;
    state->program.constants = (struct pyo_aot_value *)pyo_aot_alloc(
        state, state->program.constant_slots * sizeof(*state->program.constants));
    if (!state->program.constants) return 0;
    for (index = 0u; index < state->program.constant_count; ++index) {
        if (!pyo_aot_parse_value(state, &cursor, constant_end, &state->program.constants[index], 1)) {
            pyo_aot_program_close(state, &state->program);
            return 0;
        }
    }
    if (cursor != constant_end) {
        pyo_aot_program_close(state, &state->program);
        return 0;
    }
    instructions = cursor;
    end = ir + state->context->record.ir_size;
    /* This is format validation, never a runtime dispatch: generated C owns the CFG. */
    for (index = 0u; index < state->program.instruction_count; ++index) {
        const uint8_t *instruction = instructions + (size_t)index * PYO_AOT_INSTRUCTION_SIZE;
        if (instruction + PYO_AOT_INSTRUCTION_SIZE > end || instruction[1] || instruction[2] || instruction[3]) {
            pyo_aot_program_close(state, &state->program);
            return 0;
        }
    }
    return 1;
}

static int pyo_aot_encode_result(
    struct pyo_aot_static_state *state, const struct pyo_aot_value *value,
    uint8_t **result_out, size_t *result_size_out)
{
    size_t payload_size;
    size_t magnitude_size = 0u;
    size_t bits;
    size_t total;
    size_t index;
    uint8_t *output;
    if (!state || !value || !result_out || !result_size_out || !pyo_aot_valid_tag(value->tag)) return 0;
    if (value->tag == PYO_AOT_VALUE_NONE) payload_size = 0u;
    else if (value->tag == PYO_AOT_VALUE_BOOL) payload_size = 1u;
    else if (value->tag == PYO_AOT_VALUE_INT) {
        if (!value->integer.sign) {
            magnitude_size = 1u;
        } else {
            if (!pyo_aot_bigint_bit_length(&value->integer, &bits) ||
                bits > SIZE_MAX - 7u) return 0;
            magnitude_size = (bits + 7u) / 8u;
            if (!magnitude_size) return 0;
        }
        if (!magnitude_size || magnitude_size > SIZE_MAX - 1u) return 0;
        payload_size = magnitude_size + 1u;
    } else {
        payload_size = value->size;
    }
    if (payload_size > UINT32_MAX ||
        payload_size > SIZE_MAX - PYO_AOT_RESULT_HEADER_SIZE) return 0;
    total = PYO_AOT_RESULT_HEADER_SIZE + payload_size;
    output = (uint8_t *)calloc(total ? total : 1u, 1u);
    if (!output) return 0;
    memcpy(output, pyo_aot_result_magic, PYO_AOT_MAGIC_SIZE);
    pyo_aot_write_u16(output + 8u, 2u);
    pyo_aot_write_u16(output + 10u, 0u);
    output[12] = value->tag;
    pyo_aot_write_u32(output + 16u, (uint32_t)payload_size);
    if (value->tag == PYO_AOT_VALUE_BOOL) {
        output[20] = value->boolean ? 1u : 0u;
    } else if (value->tag == PYO_AOT_VALUE_INT) {
        output[20] = value->integer.sign < 0 ? 1u : 0u;
        if (!value->integer.sign) {
            output[21] = 0u;
        } else {
            for (index = 0u; index < magnitude_size; ++index) {
                size_t reverse = magnitude_size - 1u - index;
                size_t word = reverse / 4u;
                unsigned int shift = (unsigned int)((reverse % 4u) * 8u);
                if (word >= value->integer.count) {
                    pyo_aot_wipe(output, total);
                    free(output);
                    return 0;
                }
                output[21u + index] = (uint8_t)(value->integer.limbs[word] >> shift);
            }
        }
    } else if (payload_size) {
        if (!value->data || value->size != payload_size) {
            pyo_aot_wipe(output, total);
            free(output);
            return 0;
        }
        memcpy(output + PYO_AOT_RESULT_HEADER_SIZE, value->data, payload_size);
    }
    *result_out = output;
    *result_size_out = total;
    return 1;
}

PYO_AOT_LOCAL int pyo_aot_static_begin(
    pyo_aot_context *context, const pyo_aot_entry *entry,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out,
    pyo_aot_static_state **state_out)
{
    struct pyo_aot_static_state *state;
    if (!context || !entry || !arguments || !result_out || !result_size_out || !state_out ||
        !context->active || *result_out || *result_size_out) return 1;
    *state_out = NULL;
    state = (struct pyo_aot_static_state *)calloc(1u, sizeof(*state));
    if (!state) return 1;
    state->context = context;
    state->entry = entry;
    if (!pyo_aot_parse_authenticated_program(state, entry)) {
        pyo_aot_static_close(state);
        return 1;
    }
    if (!pyo_aot_parse_arguments(state, arguments, arguments_size, &state->arguments)) {
        pyo_aot_static_close(state);
        return 1;
    }
    if ((size_t)state->program.max_stack > SIZE_MAX / sizeof(*state->stack) ||
        (size_t)(state->program.local_count ? state->program.local_count : 1u) >
            SIZE_MAX / sizeof(*state->locals)) {
        pyo_aot_static_close(state);
        return 1;
    }
    state->stack = (struct pyo_aot_value *)pyo_aot_alloc(
        state, (size_t)state->program.max_stack * sizeof(*state->stack));
    state->locals = (struct pyo_aot_value *)pyo_aot_alloc(
        state, (size_t)(state->program.local_count ? state->program.local_count : 1u) *
        sizeof(*state->locals));
    state->initialized = (uint8_t *)pyo_aot_alloc(
        state, state->program.local_count ? state->program.local_count : 1u);
    if (!state->stack || !state->locals || !state->initialized) {
        pyo_aot_static_close(state);
        return 1;
    }
    *state_out = state;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_step(pyo_aot_static_state *state)
{
    return pyo_aot_tick(state, 1u) ? 0 : 1;
}

PYO_AOT_LOCAL int pyo_aot_static_load_arg(pyo_aot_static_state *state, uint32_t index)
{
    if (!state || index >= state->program.argument_count || state->depth >= state->program.max_stack ||
        !pyo_aot_value_clone(state, &state->arguments[index], &state->stack[state->depth])) return 1;
    ++state->depth;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_load_const(pyo_aot_static_state *state, uint32_t index)
{
    if (!state || index >= state->program.constant_count || state->depth >= state->program.max_stack ||
        !pyo_aot_value_clone(state, &state->program.constants[index], &state->stack[state->depth])) return 1;
    ++state->depth;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_load_local(pyo_aot_static_state *state, uint32_t index)
{
    if (!state || index >= state->program.local_count || !state->initialized[index] ||
        state->depth >= state->program.max_stack ||
        !pyo_aot_value_clone(state, &state->locals[index], &state->stack[state->depth])) return 1;
    ++state->depth;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_store_local(pyo_aot_static_state *state, uint32_t index)
{
    struct pyo_aot_value local;
    if (!state || !state->depth || index >= state->program.local_count ||
        state->stack[state->depth - 1u].tag != state->program.local_types[index]) return 1;
    memset(&local, 0, sizeof(local));
    if (!pyo_aot_value_clone(state, &state->stack[state->depth - 1u], &local)) return 1;
    pyo_aot_value_clear(state, &state->locals[index]);
    state->locals[index] = local;
    pyo_aot_value_clear(state, &state->stack[state->depth - 1u]);
    state->initialized[index] = 1u;
    --state->depth;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_pop(pyo_aot_static_state *state)
{
    if (!state || !state->depth) return 1;
    pyo_aot_value_clear(state, &state->stack[--state->depth]);
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_unary(pyo_aot_static_state *state, uint32_t operation)
{
    struct pyo_aot_bigint result;
    if (!state || !state->depth) return 1;
    if (operation == PYO_AOT_OP_UNARY_NOT) {
        return pyo_aot_set_bool(state, &state->stack[state->depth - 1u],
                                !pyo_aot_truthy(&state->stack[state->depth - 1u])) ? 0 : 1;
    }
    if ((operation != PYO_AOT_OP_UNARY_POS && operation != PYO_AOT_OP_UNARY_NEG &&
         operation != PYO_AOT_OP_UNARY_INV) ||
        state->stack[state->depth - 1u].tag != PYO_AOT_VALUE_INT) return 1;
    memset(&result, 0, sizeof(result));
    if (!pyo_aot_bigint_unary(state, operation, &state->stack[state->depth - 1u].integer, &result)) return 1;
    pyo_aot_bigint_clear(state, &state->stack[state->depth - 1u].integer);
    state->stack[state->depth - 1u].integer = result;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_binary(pyo_aot_static_state *state, uint32_t operation)
{
    struct pyo_aot_value value;
    if (!state || state->depth < 2u) return 1;
    memset(&value, 0, sizeof(value));
    if (!pyo_aot_binary_operation(state, operation, &state->stack[state->depth - 2u],
                                  &state->stack[state->depth - 1u], &value)) return 1;
    pyo_aot_value_clear(state, &state->stack[state->depth - 2u]);
    pyo_aot_value_clear(state, &state->stack[state->depth - 1u]);
    state->stack[state->depth - 2u] = value;
    --state->depth;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_compare(pyo_aot_static_state *state, uint32_t operation)
{
    int order;
    int comparison;
    if (!state || state->depth < 2u ||
        (operation < PYO_AOT_OP_COMPARE_EQ || operation > PYO_AOT_OP_COMPARE_GE) ||
        !pyo_aot_value_order(state, &state->stack[state->depth - 2u],
                             &state->stack[state->depth - 1u], &order)) return 1;
    if (operation >= PYO_AOT_OP_COMPARE_LT &&
        state->stack[state->depth - 1u].tag != PYO_AOT_VALUE_INT &&
        state->stack[state->depth - 1u].tag != PYO_AOT_VALUE_TEXT &&
        state->stack[state->depth - 1u].tag != PYO_AOT_VALUE_BYTES) return 1;
    if (operation == PYO_AOT_OP_COMPARE_EQ) comparison = order == 0;
    else if (operation == PYO_AOT_OP_COMPARE_NE) comparison = order != 0;
    else if (operation == PYO_AOT_OP_COMPARE_LT) comparison = order < 0;
    else if (operation == PYO_AOT_OP_COMPARE_LE) comparison = order <= 0;
    else if (operation == PYO_AOT_OP_COMPARE_GT) comparison = order > 0;
    else comparison = order >= 0;
    pyo_aot_value_clear(state, &state->stack[state->depth - 1u]);
    if (!pyo_aot_set_bool(state, &state->stack[state->depth - 2u], comparison)) return 1;
    --state->depth;
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_call_capability(
    pyo_aot_static_state *state, uint32_t capability, uint32_t count)
{
    struct pyo_aot_value value;
    uint16_t start;
    uint16_t index;
    if (!state || !count || count > state->depth || capability < PYO_AOT_CAP_COMPARE_DIGEST ||
        capability > PYO_AOT_CAP_TO_BYTES) return 1;
    memset(&value, 0, sizeof(value));
    if (!pyo_aot_capability_execute(state, capability, &state->stack[state->depth - count], count, &value)) {
        pyo_aot_value_clear(state, &value);
        return 1;
    }
    start = (uint16_t)(state->depth - count);
    for (index = start; index < state->depth; ++index) pyo_aot_value_clear(state, &state->stack[index]);
    state->stack[start] = value;
    state->depth = (uint16_t)(start + 1u);
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_branch_keep_or_pop(
    pyo_aot_static_state *state, int truth_value, int *taken_out)
{
    int truth;
    if (!state || !taken_out || !state->depth) return 1;
    truth = pyo_aot_truthy(&state->stack[state->depth - 1u]);
    *taken_out = truth == (truth_value != 0);
    if (!*taken_out) pyo_aot_value_clear(state, &state->stack[--state->depth]);
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_branch_pop_false(pyo_aot_static_state *state, int *taken_out)
{
    if (!state || !taken_out || !state->depth) return 1;
    *taken_out = !pyo_aot_truthy(&state->stack[state->depth - 1u]);
    pyo_aot_value_clear(state, &state->stack[--state->depth]);
    return 0;
}

PYO_AOT_LOCAL int pyo_aot_static_return(
    pyo_aot_static_state *state, uint8_t **result_out, size_t *result_size_out)
{
    if (!state || !result_out || !result_size_out || state->returned || state->depth != 1u ||
        state->stack[0].tag != state->program.return_type ||
        !pyo_aot_encode_result(state, &state->stack[0], result_out, result_size_out)) return 1;
    state->returned = 1;
    return 0;
}

PYO_AOT_LOCAL void pyo_aot_static_abort(pyo_aot_static_state *state)
{
    if (state) state->aborted = 1;
}

PYO_AOT_LOCAL void pyo_aot_static_close(pyo_aot_static_state *state)
{
    uint16_t index;
    if (!state) return;
    if (state->stack) {
        for (index = 0u; index < state->program.max_stack; ++index) pyo_aot_value_clear(state, &state->stack[index]);
        pyo_aot_free(state, state->stack, (size_t)state->program.max_stack * sizeof(*state->stack));
    }
    if (state->locals) {
        for (index = 0u; index < state->program.local_count; ++index) pyo_aot_value_clear(state, &state->locals[index]);
        pyo_aot_free(state, state->locals,
                     (state->program.local_count ? state->program.local_count : 1u) * sizeof(*state->locals));
    }
    pyo_aot_free(state, state->initialized, state->program.local_count ? state->program.local_count : 1u);
    pyo_aot_values_clear(state, state->arguments, state->program.argument_count);
    pyo_aot_program_close(state, &state->program);
    pyo_aot_wipe(state, sizeof(*state));
    free(state);
}

PYO_AOT_LOCAL uint32_t pyo_aot_runtime_abi(void)
{
    return PYO_ANDROID_AOT_ABI_VERSION;
}

PYO_AOT_LOCAL int pyo_aot_runtime_open(
    const pyo_android_aot_open_config *config,
    pyo_aot_context **context_out)
{
    pyo_aot_context *context;
    pyo_android_guard_snapshot guard_snapshot;
    if (!context_out) return PYO_ANDROID_AOT_ERROR_ARGUMENT;
    *context_out = NULL;
    if (!pyo_aot_open_config_valid(config)) {
        return PYO_ANDROID_AOT_ERROR_ARGUMENT;
    }
    if (!pyo_aot_guard_apply(
            config, PYO_ANDROID_AOT_GUARD_EVENT_OPEN, &guard_snapshot)) {
        return PYO_ANDROID_AOT_ERROR_GUARD;
    }
    context = (pyo_aot_context *)calloc(1u, sizeof(*context));
    if (!context) return PYO_ANDROID_AOT_ERROR_EXECUTION;
    memcpy(&context->config, config, config->struct_size);
    context->guard_snapshot = guard_snapshot;
    atomic_flag_clear(&context->busy);
    pyo_aot_expected_metadata_copy(context, config);
    context->active = 1;
    *context_out = context;
    return PYO_ANDROID_AOT_OK;
}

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
    size_t *result_size_out)
{
    int acquired = 0;
    int dispatch_status;
    int status = PYO_ANDROID_AOT_ERROR_ARGUMENT;
    if (!context || !function_id || !route || !route_size || !module_ticket ||
        module_ticket_size != PYO_ANDROID_AOT_TICKET_SIZE || !arguments ||
        !arguments_size ||
        !result_out || !result_size_out || *result_out || *result_size_out) {
        return PYO_ANDROID_AOT_ERROR_ARGUMENT;
    }
    if (atomic_flag_test_and_set(&context->busy)) {
        return PYO_ANDROID_AOT_ERROR_BUSY;
    }
    if (!context->active) goto done;
    if (!pyo_aot_guard_apply(
            &context->config, PYO_ANDROID_AOT_GUARD_EVENT_EXECUTE,
            &context->guard_snapshot)) {
        status = PYO_ANDROID_AOT_ERROR_GUARD;
        goto done;
    }
    memset(&context->record, 0, sizeof(context->record));
    {
        pyo_aot_binding_input binding;
        int provider_result;
        if (!pyo_aot_make_binding(
                context, function_id, route, route_size, module_ticket,
                module_ticket_size, &binding)) {
            status = pyo_aot_record_failure_status(
                context, PYO_ANDROID_AOT_AUDIT_RECORD_BINDING);
            goto done;
        }
        if (context->metadata_bound) {
            provider_result = context->config.acquire_bound(
                context->config.user, &binding, &context->record);
        } else {
            provider_result = context->config.acquire(
                context->config.user, function_id, route, route_size,
                module_ticket, module_ticket_size, &context->record);
        }
        if (provider_result != 0) {
            status = pyo_aot_provider_failure_status(context, provider_result);
            goto done;
        }
        acquired = 1;
        if (!pyo_aot_record_metadata_valid(context, &binding)) {
            status = pyo_aot_record_failure_status(
                context, PYO_ANDROID_AOT_AUDIT_RECORD_METADATA);
            goto done;
        }
    }
    if (!pyo_aot_runtime_ct_equal(
            function_id, context->record.function_id,
            PYO_ANDROID_AOT_FUNCTION_ID_SIZE) ||
        !context->record.module_ticket ||
        context->record.module_ticket_size != PYO_ANDROID_AOT_TICKET_SIZE ||
        !pyo_aot_runtime_ct_equal(
            module_ticket, context->record.module_ticket,
            PYO_ANDROID_AOT_TICKET_SIZE) ||
        (!context->record.module_binding && context->record.module_binding_size) ||
        !context->record.ir || !context->record.ir_size) {
        status = pyo_aot_record_failure_status(
            context, PYO_ANDROID_AOT_AUDIT_RECORD_STRUCTURE);
        goto done;
    }
    context->route = route;
    context->route_size = route_size;
    dispatch_status = pyo_aot_generated_dispatch(
        context, function_id, arguments, arguments_size,
        result_out, result_size_out);
    if (dispatch_status == PYO_ANDROID_AOT_OK) {
        if (!pyo_aot_valid_result_envelope(*result_out, *result_size_out)) {
            status = pyo_aot_record_failure_status(
                context, PYO_ANDROID_AOT_AUDIT_EXECUTION_RESULT);
        } else if (pyo_aot_config_has_field(
                &context->config, offsetof(pyo_android_aot_open_config, commit),
                sizeof(context->config.commit)) && context->config.commit &&
            context->config.commit(context->config.user, &context->record) != 0) {
            status = pyo_aot_record_failure_status(
                context, PYO_ANDROID_AOT_AUDIT_EXECUTION_COMMIT);
        } else {
            status = PYO_ANDROID_AOT_OK;
        }
    } else if (dispatch_status == PYO_ANDROID_AOT_ERROR_RECORD) {
        status = pyo_aot_record_failure_status(
            context, PYO_ANDROID_AOT_AUDIT_RECORD_DISPATCH);
    } else {
        status = pyo_aot_record_failure_status(
            context, PYO_ANDROID_AOT_AUDIT_EXECUTION_DISPATCH);
    }

done:
    context->route = NULL;
    context->route_size = 0u;
    if (acquired) context->config.release(context->config.user, &context->record);
    pyo_aot_wipe(&context->record, sizeof(context->record));
    if (status != PYO_ANDROID_AOT_OK && *result_out) {
        pyo_aot_wipe(*result_out, *result_size_out);
        free(*result_out);
        *result_out = NULL;
        *result_size_out = 0u;
    }
    atomic_flag_clear(&context->busy);
    return status;
}

PYO_AOT_LOCAL int pyo_aot_runtime_close(pyo_aot_context *context)
{
    if (!context) return PYO_ANDROID_AOT_ERROR_ARGUMENT;
    if (atomic_flag_test_and_set(&context->busy)) {
        return PYO_ANDROID_AOT_ERROR_BUSY;
    }
    if (!context->active) {
        atomic_flag_clear(&context->busy);
        return PYO_ANDROID_AOT_ERROR_ARGUMENT;
    }
    context->active = 0;
    pyo_aot_wipe(context, sizeof(*context));
    free(context);
    return PYO_ANDROID_AOT_OK;
}

/*
 * The generated Android adapter exports only this narrow ABI.  Keeping the
 * implementation entry points hidden prevents generated CFG helpers from
 * becoming part of the stable shared-object surface.
 */
PYO_AOT_API uint32_t pyo_android_aot_abi(void)
{
    return pyo_aot_runtime_abi();
}

PYO_AOT_API int pyo_android_aot_open(
    const pyo_android_aot_open_config *config,
    pyo_aot_context **context_out)
{
    return pyo_aot_runtime_open(config, context_out);
}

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
    size_t *result_size_out)
{
    return pyo_aot_runtime_execute_bound(
        context, function_id, route, route_size, module_ticket,
        module_ticket_size, arguments, arguments_size, result_out,
        result_size_out);
}

PYO_AOT_API int pyo_android_aot_close(pyo_aot_context *context)
{
    return pyo_aot_runtime_close(context);
}

PYO_AOT_API uint32_t pyo_android_aot_variant(void)
{
    return PYO_ANDROID_AOT_VARIANT_WORD;
}

PYO_AOT_API void pyo_android_aot_free(uint8_t *buffer, size_t size)
{
    if (!buffer) return;
    pyo_aot_wipe(buffer, size);
    free(buffer);
}
