#include "sector_core.h"
#include "sector_ir.h"
#include "pyo_sha256.h"
#include "pyo_variant.h"

#include "vendor/blake2-reference/blake2.h"
#include "vendor/monocypher-4.0.3/monocypher.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#else
#include <pthread.h>
#include <sys/types.h>
#endif

#if defined(__ANDROID__)
#include <zlib.h>
#include "xz_config.h"
#include <pthread.h>
#endif

#define PYO_SGR3_MAGIC "PYOSECT3"
#define PYO_SGR4_MAGIC "PYOSECT4"
#define PYO_SGR_MAGIC_SIZE 8u
#define PYO_SGR3_VERSION 3u
#define PYO_SGR4_VERSION 4u
#define PYO_SGR_HEADER_SIZE 96u
#define PYO_SGR_ROOT_OFFSET 64u
#define PYO_SGR_CATALOG_SHARD_DESCRIPTOR_SIZE 96u
#define PYO_SGR3_RECORD_HEADER_SIZE 74u
#define PYO_SGR4_RECORD_HEADER_SIZE 116u
#define PYO_SGR_MAX_CATALOG_SHARDS 8u
#define PYO_SGR_MAX_RECORDS 1048576u
#define PYO_SGR_MAX_BLOB ((size_t)1024u * 1024u * 1024u)
#define PYO_SGR_CODEC_STORE 0u
#define PYO_SGR_CODEC_DEFLATE_RAW 1u
#define PYO_SGR_CODEC_LZMA 2u
#define PYO_SGR4_RECORD_AD_SIZE 93u
#define PYO_FUNCTION_BACKEND_IR 2u
#define PYO_FUNCTION_BACKEND_AOT 3u
#define PYO_FUNCTION_BACKEND_CYTHON 4u
#define PYO_FUNCTION_BACKEND_VM 5u

#if defined(__ANDROID__)
static pthread_once_t pyo_xz_crc_once = PTHREAD_ONCE_INIT;

static void pyo_xz_crc_init(void)
{
    xz_crc32_init();
    xz_crc64_init();
}
#endif

struct pyo_sector_record {
    uint8_t kind;
    uint8_t flags;
    uint8_t codec;
    uint64_t epoch;
    uint8_t route[16];
    uint8_t nonce[24];
    const uint8_t *cipher;
    uint64_t cipher_size;
    uint64_t raw_size;
    uint64_t cipher_offset;
    uint8_t raw_sha256[32];
    uint8_t tag[16];
    uint8_t owns_cipher;
};

struct pyo_sector_catalog_entry {
    uint8_t kind;
    uint8_t flags;
    uint8_t route[16];
    uint32_t record_index;
    const uint8_t *name;
    uint32_t name_size;
};

struct pyo_sector_catalog_shard {
    uint32_t index;
    uint32_t entry_count;
    uint64_t cipher_offset;
    uint64_t cipher_size;
    uint8_t nonce[24];
    uint8_t tag[16];
    uint8_t commitment[32];
};

struct pyo_sector_catalog_view {
    uint8_t *plain;
    size_t plain_size;
    struct pyo_sector_catalog_entry *entries;
    uint32_t count;
};

struct pyo_sector_child {
    uint8_t *name;
    size_t name_size;
    uint8_t flags;
};

struct pyo_sector_reader {
    uint8_t master[32];
    uint8_t marker[16];
    uint8_t catalog_route_salt[16];
    uint8_t target;
    uint8_t profile;
    uint8_t graph_version;
    uint32_t count;
    uint32_t shard_count;
    struct pyo_sector_record *records;
    struct pyo_sector_catalog_shard *catalog_shards;
    FILE *file_handle;
    uint64_t file_offset;
    uint64_t file_graph_size;
    uint8_t file_backed;
#if defined(_WIN32)
    CRITICAL_SECTION lock;
#else
    pthread_mutex_t lock;
#endif
    uint8_t lock_ready;
};

struct pyo_sector_function_lease {
    pyo_sector_reader *reader;
    uint32_t record_index;
    uint64_t epoch;
    uint8_t *packed_plain;
    size_t packed_plain_size;
    uint8_t *decoded_plain;
    size_t decoded_plain_size;
    const uint8_t *program;
    size_t program_size;
    const uint8_t *module_binding;
    size_t module_binding_size;
    uint8_t function_id[16];
    uint8_t has_function_id;
    uint8_t backend;
    uint8_t backend_binding[32];
    uint8_t has_backend_binding;
    uint8_t committed;
};

static int reader_lock_init(pyo_sector_reader *reader)
{
    if (!reader) return 0;
#if defined(_WIN32)
    InitializeCriticalSection(&reader->lock);
    reader->lock_ready = 1u;
    return 1;
#else
    if (pthread_mutex_init(&reader->lock, NULL) != 0) return 0;
    reader->lock_ready = 1u;
    return 1;
#endif
}

static int reader_lock(pyo_sector_reader *reader)
{
    if (!reader || !reader->lock_ready) return 0;
#if defined(_WIN32)
    EnterCriticalSection(&reader->lock);
    return 1;
#else
    return pthread_mutex_lock(&reader->lock) == 0;
#endif
}

static void reader_unlock(pyo_sector_reader *reader)
{
    if (!reader || !reader->lock_ready) return;
#if defined(_WIN32)
    LeaveCriticalSection(&reader->lock);
#else
    (void)pthread_mutex_unlock(&reader->lock);
#endif
}

static void reader_lock_destroy(pyo_sector_reader *reader)
{
    if (!reader || !reader->lock_ready) return;
#if defined(_WIN32)
    DeleteCriticalSection(&reader->lock);
#else
    (void)pthread_mutex_destroy(&reader->lock);
#endif
    reader->lock_ready = 0u;
}

static int valid_kind_flags(uint8_t kind, uint8_t flags)
{
    if (kind == PYO_SECTOR_KIND_MODULE ||
        kind == PYO_SECTOR_KIND_RESOURCE) {
        return (flags & ~3u) == 0u;
    }
    if (kind == PYO_SECTOR_KIND_FUNCTION ||
        kind == PYO_SECTOR_KIND_AOT_METADATA ||
        kind == PYO_SECTOR_KIND_CYTHON_METADATA) {
        return flags == 0u;
    }
    return 0;
}

static int is_metadata_kind(uint8_t kind)
{
    return kind == PYO_SECTOR_KIND_AOT_METADATA ||
           kind == PYO_SECTOR_KIND_CYTHON_METADATA;
}

static uint32_t read_u32(const uint8_t **cursor, const uint8_t *end, int *ok)
{
    uint32_t value;
    if (!*ok || (size_t)(end - *cursor) < 4u) {
        *ok = 0;
        return 0;
    }
    value = ((uint32_t)(*cursor)[0] << 24) |
            ((uint32_t)(*cursor)[1] << 16) |
            ((uint32_t)(*cursor)[2] << 8) |
            (uint32_t)(*cursor)[3];
    *cursor += 4;
    return value;
}

static uint64_t read_u64(const uint8_t **cursor, const uint8_t *end, int *ok)
{
    uint64_t value = 0;
    unsigned int index;
    if (!*ok || (size_t)(end - *cursor) < 8u) {
        *ok = 0;
        return 0;
    }
    for (index = 0; index < 8u; ++index) {
        value = (value << 8) | (*cursor)[index];
    }
    *cursor += 8;
    return value;
}

static void put_u64(uint8_t out[8], uint64_t value)
{
    unsigned int index;
    for (index = 0; index < 8u; ++index) {
        out[index] = (uint8_t)(value >> (56u - index * 8u));
    }
}

static void put_u32(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t route_salt(const uint8_t route[16], uint64_t epoch,
                           uint32_t domain)
{
    return domain ^ (uint32_t)epoch ^
           ((uint32_t)route[0] << 24) ^ ((uint32_t)route[5] << 16) ^
           ((uint32_t)route[10] << 8) ^ (uint32_t)route[15];
}

static void variant_witness(uint8_t out[4], uint32_t salt)
{
    put_u32(out, pyo_variant_witness((uint32_t)PYO_VARIANT_WORD, salt));
}

static int take(const uint8_t **cursor, const uint8_t *end,
                size_t size, const uint8_t **out)
{
    if ((size_t)(end - *cursor) < size) {
        return 0;
    }
    *out = *cursor;
    *cursor += size;
    return 1;
}

static int blake2s_keyed(uint8_t out[32], const uint8_t *key, size_t key_size,
                          const uint8_t *part1, size_t part1_size,
                          const uint8_t *part2, size_t part2_size,
                          const uint8_t *part3, size_t part3_size)
{
    blake2s_state state;
    if (blake2s_init_key(&state, 32u, key, key_size) != 0 ||
        blake2s_update(&state, part1, part1_size) != 0 ||
        (part2_size && blake2s_update(&state, part2, part2_size) != 0) ||
        (part3_size && blake2s_update(&state, part3, part3_size) != 0) ||
        blake2s_final(&state, out, 32u) != 0) {
        crypto_wipe(&state, sizeof(state));
        return 0;
    }
    crypto_wipe(&state, sizeof(state));
    return 1;
}

static int derive_master(uint8_t out[32], const uint8_t token[32],
                         uint8_t target, uint8_t profile,
                         const uint8_t marker[16])
{
    static const uint8_t label[] = "pyobfuscator-sgr3-master";
    uint8_t target_profile[2] = {target, profile};
    uint8_t witness[4];
    int ok;
    variant_witness(witness, 0x53475232u ^ ((uint32_t)target << 8) ^ profile);
    {
        blake2s_state state;
        ok = blake2s_init_key(&state, 32u, token, 32u) == 0 &&
             blake2s_update(&state, label, sizeof(label)) == 0;
#if PYO_VARIANT_KEY_DIALECT == 0
        ok = ok && blake2s_update(&state, target_profile, sizeof(target_profile)) == 0 &&
             blake2s_update(&state, marker, 16u) == 0 &&
             blake2s_update(&state, witness, sizeof(witness)) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 1
        ok = ok && blake2s_update(&state, witness, sizeof(witness)) == 0 &&
             blake2s_update(&state, target_profile, sizeof(target_profile)) == 0 &&
             blake2s_update(&state, marker, 16u) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 2
        ok = ok && blake2s_update(&state, marker, 16u) == 0 &&
             blake2s_update(&state, witness, sizeof(witness)) == 0 &&
             blake2s_update(&state, target_profile, sizeof(target_profile)) == 0;
#else
        ok = ok && blake2s_update(&state, target_profile, sizeof(target_profile)) == 0 &&
             blake2s_update(&state, witness, sizeof(witness)) == 0 &&
             blake2s_update(&state, marker, 16u) == 0;
#endif
        ok = ok && blake2s_final(&state, out, 32u) == 0;
        crypto_wipe(&state, sizeof(state));
    }
    crypto_wipe(witness, sizeof(witness));
    return ok;
}

static int derive_route(uint8_t out[16], const uint8_t master[32],
                        uint8_t kind, const uint8_t *name, size_t name_size)
{
    static const uint8_t label[] = "route";
    uint8_t witness[4];
    blake2s_state state;
    int ok;
    if (!name || name_size > UINT32_MAX) return 0;
    variant_witness(witness, 0x52545545u ^ (uint32_t)kind);
    ok = blake2s_init_key(&state, 16u, master, 32u) == 0 &&
         blake2s_update(&state, label, sizeof(label)) == 0;
#if PYO_VARIANT_KEY_DIALECT == 0
    ok = ok && blake2s_update(&state, &kind, 1u) == 0 &&
         blake2s_update(&state, name, name_size) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 1
    ok = ok && blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, &kind, 1u) == 0 &&
         blake2s_update(&state, name, name_size) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 2
    ok = ok && blake2s_update(&state, name, name_size) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, &kind, 1u) == 0;
#else
    ok = ok && blake2s_update(&state, &kind, 1u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, name, name_size) == 0;
#endif
    ok = ok && blake2s_final(&state, out, 16u) == 0;
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(witness, sizeof(witness));
    return ok;
}

static int derive_record_key(uint8_t out[32], const uint8_t master[32],
                             const uint8_t route[16], uint64_t epoch)
{
    static const uint8_t label[] = "record";
    uint8_t epoch_bytes[8];
    uint8_t witness[4];
    blake2s_state state;
    int ok;
    put_u64(epoch_bytes, epoch);
    variant_witness(witness, route_salt(route, epoch, 0x524B4559u));
    ok = blake2s_init_key(&state, 32u, master, 32u) == 0 &&
         blake2s_update(&state, label, sizeof(label)) == 0;
#if PYO_VARIANT_KEY_DIALECT == 0
    ok = ok && blake2s_update(&state, route, 16u) == 0 &&
         blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 1
    ok = ok && blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, route, 16u) == 0 &&
         blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 2
    ok = ok && blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, route, 16u) == 0;
#else
    ok = ok && blake2s_update(&state, route, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0;
#endif
    ok = ok && blake2s_final(&state, out, 32u) == 0;
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(witness, sizeof(witness));
    crypto_wipe(epoch_bytes, sizeof(epoch_bytes));
    return ok;
}

static int record_ad(uint8_t out[40], uint8_t kind, uint8_t flags,
                     const uint8_t route[16], uint64_t epoch)
{
    static const uint8_t label[] = "record-ad";
    uint8_t epoch_bytes[8];
    uint8_t witness[4];
    uint8_t *cursor = out;
    if (sizeof(label) != 10u) return 0;
    put_u64(epoch_bytes, epoch);
    variant_witness(witness, route_salt(route, epoch,
                                        0x52414430u ^ kind ^ ((uint32_t)flags << 8)));
    memcpy(cursor, label, sizeof(label));
    cursor += sizeof(label);
#if PYO_VARIANT_KEY_DIALECT == 0
    *cursor++ = kind; *cursor++ = flags;
    memcpy(cursor, route, 16u); cursor += 16u;
    memcpy(cursor, epoch_bytes, sizeof(epoch_bytes)); cursor += sizeof(epoch_bytes);
    memcpy(cursor, witness, sizeof(witness)); cursor += sizeof(witness);
#elif PYO_VARIANT_KEY_DIALECT == 1
    memcpy(cursor, witness, sizeof(witness)); cursor += sizeof(witness);
    *cursor++ = kind; *cursor++ = flags;
    memcpy(cursor, route, 16u); cursor += 16u;
    memcpy(cursor, epoch_bytes, sizeof(epoch_bytes)); cursor += sizeof(epoch_bytes);
#elif PYO_VARIANT_KEY_DIALECT == 2
    memcpy(cursor, epoch_bytes, sizeof(epoch_bytes)); cursor += sizeof(epoch_bytes);
    memcpy(cursor, witness, sizeof(witness)); cursor += sizeof(witness);
    *cursor++ = kind; *cursor++ = flags;
    memcpy(cursor, route, 16u); cursor += 16u;
#else
    *cursor++ = kind; *cursor++ = flags;
    memcpy(cursor, route, 16u); cursor += 16u;
    memcpy(cursor, witness, sizeof(witness)); cursor += sizeof(witness);
    memcpy(cursor, epoch_bytes, sizeof(epoch_bytes)); cursor += sizeof(epoch_bytes);
#endif
    crypto_wipe(epoch_bytes, sizeof(epoch_bytes));
    crypto_wipe(witness, sizeof(witness));
    return cursor == out + 40u;
}

static int record_ad_v4(
    uint8_t out[PYO_SGR4_RECORD_AD_SIZE],
    uint8_t kind, uint8_t flags, uint8_t codec,
    const uint8_t route[16], uint64_t epoch,
    uint64_t raw_size, uint64_t packed_size,
    const uint8_t raw_sha256[32])
{
    static const uint8_t label[] = "record-ad-v4";
    uint8_t witness[4];
    uint8_t *cursor = out;
    if (!route || !raw_sha256 || sizeof(label) != 13u) return 0;
    variant_witness(
        witness,
        route_salt(
            route, epoch,
            0x52414434u ^ kind ^ ((uint32_t)flags << 8) ^
                ((uint32_t)codec << 16)));
    memcpy(cursor, label, sizeof(label)); cursor += sizeof(label);
    *cursor++ = kind;
    *cursor++ = flags;
    *cursor++ = codec;
    *cursor++ = 0u;
    memcpy(cursor, route, 16u); cursor += 16u;
    put_u64(cursor, epoch); cursor += 8u;
    put_u64(cursor, raw_size); cursor += 8u;
    put_u64(cursor, packed_size); cursor += 8u;
    memcpy(cursor, raw_sha256, 32u); cursor += 32u;
    memcpy(cursor, witness, sizeof(witness)); cursor += sizeof(witness);
    crypto_wipe(witness, sizeof(witness));
    return cursor == out + PYO_SGR4_RECORD_AD_SIZE;
}

static int record_authenticated_data(
    uint8_t out[PYO_SGR4_RECORD_AD_SIZE], size_t *size_out,
    const pyo_sector_reader *reader,
    const struct pyo_sector_record *record, uint64_t epoch)
{
    if (!out || !size_out || !reader || !record) return 0;
    if (reader->graph_version == PYO_SGR3_VERSION) {
        if (!record_ad(out, record->kind, record->flags,
                       record->route, epoch)) return 0;
        *size_out = 40u;
        return 1;
    }
    if (reader->graph_version == PYO_SGR4_VERSION &&
        record_ad_v4(
            out, record->kind, record->flags, record->codec,
            record->route, epoch, record->raw_size, record->cipher_size,
            record->raw_sha256)) {
        *size_out = PYO_SGR4_RECORD_AD_SIZE;
        return 1;
    }
    return 0;
}

static uint32_t catalog_shard_index(const pyo_sector_reader *reader,
                                    const uint8_t route[16])
{
    static const uint8_t label[] = "catalog-route";
    uint8_t digest[4];
    uint8_t witness[4];
    blake2s_state state;
    uint32_t value;
    int ok;
    if (!reader || !reader->shard_count) return UINT32_MAX;
    variant_witness(witness, 0x43525445u ^ reader->shard_count);
    ok = blake2s_init_key(&state, sizeof(digest), reader->master, 32u) == 0 &&
         blake2s_update(&state, label, sizeof(label)) == 0;
#if PYO_VARIANT_KEY_DIALECT == 0
    ok = ok && blake2s_update(&state, reader->catalog_route_salt, 16u) == 0 &&
         blake2s_update(&state, route, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 1
    ok = ok && blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, reader->catalog_route_salt, 16u) == 0 &&
         blake2s_update(&state, route, 16u) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 2
    ok = ok && blake2s_update(&state, route, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, reader->catalog_route_salt, 16u) == 0;
#else
    ok = ok && blake2s_update(&state, reader->catalog_route_salt, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, route, 16u) == 0;
#endif
    ok = ok && blake2s_final(&state, digest, sizeof(digest)) == 0;
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(witness, sizeof(witness));
    if (!ok) {
        crypto_wipe(digest, sizeof(digest));
        return UINT32_MAX;
    }
    value = ((uint32_t)digest[0] << 24) | ((uint32_t)digest[1] << 16) |
            ((uint32_t)digest[2] << 8) | digest[3];
    crypto_wipe(digest, sizeof(digest));
    return value % reader->shard_count;
}

static int derive_catalog_shard_key(uint8_t out[32],
                                    const pyo_sector_reader *reader,
                                    uint32_t shard_index)
{
    static const uint8_t label[] = "catalog-shard-key";
    uint8_t index_bytes[4];
    uint8_t witness[4];
    blake2s_state state;
    int ok;
    if (!reader || shard_index >= reader->shard_count) return 0;
    put_u32(index_bytes, shard_index);
    variant_witness(witness, 0x434B4559u ^ shard_index);
    ok = blake2s_init_key(&state, 32u, reader->master, 32u) == 0 &&
         blake2s_update(&state, label, sizeof(label)) == 0;
#if PYO_VARIANT_KEY_DIALECT == 0
    ok = ok && blake2s_update(&state, index_bytes, sizeof(index_bytes)) == 0 &&
         blake2s_update(&state, reader->catalog_route_salt, 16u) == 0 &&
         blake2s_update(&state, reader->marker, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 1
    ok = ok && blake2s_update(&state, reader->marker, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, index_bytes, sizeof(index_bytes)) == 0 &&
         blake2s_update(&state, reader->catalog_route_salt, 16u) == 0;
#elif PYO_VARIANT_KEY_DIALECT == 2
    ok = ok && blake2s_update(&state, reader->catalog_route_salt, 16u) == 0 &&
         blake2s_update(&state, reader->marker, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, index_bytes, sizeof(index_bytes)) == 0;
#else
    ok = ok && blake2s_update(&state, index_bytes, sizeof(index_bytes)) == 0 &&
         blake2s_update(&state, reader->marker, 16u) == 0 &&
         blake2s_update(&state, witness, sizeof(witness)) == 0 &&
         blake2s_update(&state, reader->catalog_route_salt, 16u) == 0;
#endif
    ok = ok && blake2s_final(&state, out, 32u) == 0;
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(index_bytes, sizeof(index_bytes));
    crypto_wipe(witness, sizeof(witness));
    return ok;
}

static int catalog_shard_ad(uint8_t out[79], const pyo_sector_reader *reader,
                            const struct pyo_sector_catalog_shard *shard)
{
    static const uint8_t label[] = "catalog-shard-ad";
    uint8_t first[6];
    uint8_t second[20];
    uint8_t third[36];
    uint8_t *cursor = out;
    if (!reader || !shard || sizeof(label) != 17u) return 0;
    first[0] = reader->target;
    first[1] = reader->profile;
    put_u32(first + 2u, shard->index);
    put_u32(second, shard->entry_count);
    put_u64(second + 4u, shard->cipher_offset);
    put_u64(second + 12u, shard->cipher_size);
    memcpy(third, reader->marker, 16u);
    memcpy(third + 16u, reader->catalog_route_salt, 16u);
    variant_witness(third + 32u,
                    0x43414433u ^ shard->index ^ shard->entry_count);
    memcpy(cursor, label, sizeof(label)); cursor += sizeof(label);
#if PYO_VARIANT_KEY_DIALECT == 0
    memcpy(cursor, first, sizeof(first)); cursor += sizeof(first);
    memcpy(cursor, second, sizeof(second)); cursor += sizeof(second);
    memcpy(cursor, third, sizeof(third)); cursor += sizeof(third);
#elif PYO_VARIANT_KEY_DIALECT == 1
    memcpy(cursor, third, sizeof(third)); cursor += sizeof(third);
    memcpy(cursor, first, sizeof(first)); cursor += sizeof(first);
    memcpy(cursor, second, sizeof(second)); cursor += sizeof(second);
#elif PYO_VARIANT_KEY_DIALECT == 2
    memcpy(cursor, second, sizeof(second)); cursor += sizeof(second);
    memcpy(cursor, third, sizeof(third)); cursor += sizeof(third);
    memcpy(cursor, first, sizeof(first)); cursor += sizeof(first);
#else
    memcpy(cursor, first, sizeof(first)); cursor += sizeof(first);
    memcpy(cursor, third, sizeof(third)); cursor += sizeof(third);
    memcpy(cursor, second, sizeof(second)); cursor += sizeof(second);
#endif
    crypto_wipe(first, sizeof(first));
    crypto_wipe(second, sizeof(second));
    crypto_wipe(third, sizeof(third));
    return cursor == out + 79u;
}

static int file_seek_relative(FILE *handle, uint64_t base, uint64_t offset)
{
    if (!handle || base > UINT64_MAX - offset) return 0;
#if defined(_WIN32)
    if (base + offset > (uint64_t)_I64_MAX ||
        _fseeki64(handle, (__int64)(base + offset), SEEK_SET) != 0) {
        return 0;
    }
#else
    if (base + offset > (uint64_t)LLONG_MAX ||
        fseeko(handle, (off_t)(base + offset), SEEK_SET) != 0) {
        return 0;
    }
#endif
    return 1;
}

static int file_read_relative(FILE *handle, uint64_t base, uint64_t offset,
                              void *buffer, size_t size)
{
    if (!file_seek_relative(handle, base, offset) ||
        (size && fread(buffer, 1u, size, handle) != size) || ferror(handle)) {
        return 0;
    }
    return 1;
}

static int root_commitment_file(uint8_t out[32], const uint8_t master[32],
                                FILE *handle, uint64_t base, uint64_t size,
                                uint8_t graph_version)
{
    static const uint8_t label_v3[] = "pyobfuscator-sgr3-root";
    static const uint8_t label_v4[] = "pyobfuscator-sgr4-root";
    const uint8_t *label;
    size_t label_size;
    uint8_t buffer[65536];
    uint64_t cursor;
    blake2s_state state;
    int ok;
    if (graph_version == PYO_SGR3_VERSION) {
        label = label_v3;
        label_size = sizeof(label_v3);
    } else if (graph_version == PYO_SGR4_VERSION) {
        label = label_v4;
        label_size = sizeof(label_v4);
    } else {
        return 0;
    }
    if (!handle || size < PYO_SGR_HEADER_SIZE ||
        blake2s_init_key(&state, 32u, master, 32u) != 0 ||
        blake2s_update(&state, label, label_size) != 0) {
        return 0;
    }
    ok = file_seek_relative(handle, base, 0u);
    cursor = 0u;
    while (ok && cursor < size && cursor < PYO_SGR_ROOT_OFFSET) {
        size_t part = (size - cursor > sizeof(buffer)) ? sizeof(buffer) :
                     (size_t)(size - cursor);
        if (cursor + part > PYO_SGR_ROOT_OFFSET) {
            part = (size_t)(PYO_SGR_ROOT_OFFSET - cursor);
        }
        ok = fread(buffer, 1u, part, handle) == part &&
             blake2s_update(&state, buffer, part) == 0;
        cursor += part;
    }
    if (ok && !file_seek_relative(handle, base, PYO_SGR_ROOT_OFFSET + 32u)) {
        ok = 0;
    }
    cursor = PYO_SGR_ROOT_OFFSET + 32u;
    while (ok && cursor < size) {
        size_t part = (size - cursor > sizeof(buffer)) ? sizeof(buffer) :
                     (size_t)(size - cursor);
        ok = fread(buffer, 1u, part, handle) == part &&
             blake2s_update(&state, buffer, part) == 0;
        cursor += part;
    }
    if (ok && blake2s_final(&state, out, 32u) != 0) ok = 0;
    crypto_wipe(buffer, sizeof(buffer));
    crypto_wipe(&state, sizeof(state));
    return ok;
}

static int catalog_entry_matches(const struct pyo_sector_catalog_entry *left,
                                 const struct pyo_sector_catalog_entry *right)
{
    return left->kind == right->kind && left->name_size == right->name_size &&
           memcmp(left->name, right->name, left->name_size) == 0;
}

static void close_catalog_view(struct pyo_sector_catalog_view *view)
{
    if (!view) return;
    if (view->plain) {
        crypto_wipe(view->plain, view->plain_size);
        free(view->plain);
    }
    if (view->entries) {
        crypto_wipe(view->entries,
                    (size_t)view->count * sizeof(*view->entries));
        free(view->entries);
    }
    memset(view, 0, sizeof(*view));
}

static int verify_catalog_shard_commitment(
    const pyo_sector_reader *reader,
    const struct pyo_sector_catalog_shard *shard)
{
    static const uint8_t label[] = "catalog-shard-commit";
    uint8_t buffer[65536];
    uint8_t calculated[32];
    uint8_t fields[26];
    uint64_t cursor = 0u;
    blake2s_state state;
    int ok;
    if (!reader || !shard || shard->cipher_size > SIZE_MAX ||
        shard->cipher_offset > reader->file_graph_size ||
        shard->cipher_size > reader->file_graph_size - shard->cipher_offset) {
        return 0;
    }
    fields[0] = reader->target;
    fields[1] = reader->profile;
    put_u32(fields + 2u, shard->index);
    put_u32(fields + 6u, shard->entry_count);
    put_u64(fields + 10u, shard->cipher_offset);
    put_u64(fields + 18u, shard->cipher_size);
    ok = blake2s_init_key(&state, 32u, reader->master, 32u) == 0 &&
         blake2s_update(&state, label, sizeof(label)) == 0 &&
         blake2s_update(&state, fields, 2u) == 0 &&
         blake2s_update(&state, reader->marker, 16u) == 0 &&
         blake2s_update(&state, reader->catalog_route_salt, 16u) == 0 &&
         blake2s_update(&state, fields + 2u, 24u) == 0 &&
         blake2s_update(&state, shard->nonce, sizeof(shard->nonce)) == 0 &&
         blake2s_update(&state, shard->tag, sizeof(shard->tag)) == 0 &&
         file_seek_relative(reader->file_handle, reader->file_offset,
                            shard->cipher_offset);
    while (ok && cursor < shard->cipher_size) {
        size_t part = (shard->cipher_size - cursor > sizeof(buffer)) ?
                      sizeof(buffer) : (size_t)(shard->cipher_size - cursor);
        ok = fread(buffer, 1u, part, reader->file_handle) == part &&
             blake2s_update(&state, buffer, part) == 0;
        cursor += part;
    }
    if (ok && blake2s_final(&state, calculated, sizeof(calculated)) != 0) ok = 0;
    if (ok && crypto_verify32(calculated, shard->commitment) != 0) ok = 0;
    crypto_wipe(buffer, sizeof(buffer));
    crypto_wipe(calculated, sizeof(calculated));
    crypto_wipe(fields, sizeof(fields));
    crypto_wipe(&state, sizeof(state));
    return ok;
}

static int validate_catalog_view(
    const pyo_sector_reader *reader,
    const struct pyo_sector_catalog_shard *shard,
    struct pyo_sector_catalog_view *view)
{
    const uint8_t *cursor = view->plain;
    const uint8_t *end = cursor + view->plain_size;
    uint32_t plain_index;
    uint32_t count;
    const uint8_t *plain_witness;
    uint8_t expected_witness[4];
    uint32_t index;
    int ok = 1;
    if (!reader || !shard || !view || view->plain_size < 12u) return 0;
    plain_index = read_u32(&cursor, end, &ok);
    count = read_u32(&cursor, end, &ok);
    variant_witness(expected_witness,
                    0x43504C33u ^ shard->index ^ shard->entry_count);
    if (!ok || plain_index != shard->index || count != shard->entry_count ||
        !take(&cursor, end, sizeof(expected_witness), &plain_witness)) {
        crypto_wipe(expected_witness, sizeof(expected_witness));
        return 0;
    }
    if (memcmp(plain_witness, expected_witness, sizeof(expected_witness)) != 0) {
        crypto_wipe(expected_witness, sizeof(expected_witness));
        return 0;
    }
    crypto_wipe(expected_witness, sizeof(expected_witness));
    view->count = count;
    view->entries = (struct pyo_sector_catalog_entry *)calloc(
        count ? count : 1u, sizeof(*view->entries));
    if (!view->entries) {
        return 0;
    }
    for (index = 0; index < count; ++index) {
        struct pyo_sector_catalog_entry *entry = &view->entries[index];
        const uint8_t *route;
        const uint8_t *name;
        uint32_t record_index;
        uint32_t name_size;
        uint8_t recomputed_route[16];
        if ((size_t)(end - cursor) < 26u) {
            return 0;
        }
#if PYO_VARIANT_CATALOG_LAYOUT == 0
        entry->kind = *cursor++;
        entry->flags = *cursor++;
        if (!take(&cursor, end, 16u, &route)) {
            return 0;
        }
        record_index = read_u32(&cursor, end, &ok);
        name_size = read_u32(&cursor, end, &ok);
#elif PYO_VARIANT_CATALOG_LAYOUT == 1
        record_index = read_u32(&cursor, end, &ok);
        if (!ok) {
            return 0;
        }
        entry->kind = *cursor++;
        entry->flags = *cursor++;
        name_size = read_u32(&cursor, end, &ok);
        if (!ok || !name_size || !take(&cursor, end, name_size, &name) ||
            !take(&cursor, end, 16u, &route)) {
            return 0;
        }
#elif PYO_VARIANT_CATALOG_LAYOUT == 2
        name_size = read_u32(&cursor, end, &ok);
        if (!ok || !name_size || !take(&cursor, end, name_size, &name) ||
            !take(&cursor, end, 16u, &route) ||
            (size_t)(end - cursor) < 2u) {
            return 0;
        }
        entry->kind = *cursor++;
        entry->flags = *cursor++;
        record_index = read_u32(&cursor, end, &ok);
#else
        if (!take(&cursor, end, 16u, &route)) {
            return 0;
        }
        record_index = read_u32(&cursor, end, &ok);
        if (!ok || (size_t)(end - cursor) < 2u) {
            return 0;
        }
        entry->kind = *cursor++;
        entry->flags = *cursor++;
        name_size = read_u32(&cursor, end, &ok);
#endif
#if PYO_VARIANT_CATALOG_LAYOUT == 0 || PYO_VARIANT_CATALOG_LAYOUT == 3
        if (!ok || !name_size || !take(&cursor, end, name_size, &name) ||
            record_index >= reader->count) {
            return 0;
        }
#else
        if (!ok || record_index >= reader->count) {
            return 0;
        }
#endif
        if (!valid_kind_flags(entry->kind, entry->flags) ||
            name_size > 65535u) return 0;
        entry->record_index = record_index;
        entry->name = name;
        entry->name_size = name_size;
        memcpy(entry->route, route, 16u);
        if (!derive_route(recomputed_route, reader->master, entry->kind, name, name_size) ||
            crypto_verify16(recomputed_route, entry->route) != 0 ||
            catalog_shard_index(reader, entry->route) != shard->index) {
            crypto_wipe(recomputed_route, sizeof(recomputed_route));
            return 0;
        }
        crypto_wipe(recomputed_route, sizeof(recomputed_route));
        if (reader->records[record_index].kind != entry->kind ||
            reader->records[record_index].flags != entry->flags ||
            crypto_verify16(reader->records[record_index].route, entry->route) != 0) {
            return 0;
        }
        {
            uint32_t earlier;
            for (earlier = 0; earlier < index; ++earlier) {
                if (view->entries[earlier].record_index == record_index ||
                    crypto_verify16(view->entries[earlier].route, entry->route) == 0 ||
                    catalog_entry_matches(&view->entries[earlier], entry)) {
                    return 0;
                }
            }
        }
    }
    return cursor == end;
}

static int load_catalog_shard(const pyo_sector_reader *reader,
                              uint32_t shard_index,
                              struct pyo_sector_catalog_view *view)
{
    const struct pyo_sector_catalog_shard *shard;
    uint8_t *cipher = NULL;
    uint8_t key[32];
    uint8_t ad[79];
    int ok = 0;
    if (!reader || !view || shard_index >= reader->shard_count) return 0;
    memset(view, 0, sizeof(*view));
    shard = &reader->catalog_shards[shard_index];
    if (shard->index != shard_index || shard->cipher_size > SIZE_MAX ||
        !verify_catalog_shard_commitment(reader, shard)) goto done;
    cipher = (uint8_t *)malloc((size_t)(shard->cipher_size ?
                                        shard->cipher_size : 1u));
    view->plain = (uint8_t *)malloc((size_t)(shard->cipher_size ?
                                             shard->cipher_size : 1u));
    if (!cipher || !view->plain || !file_read_relative(
            reader->file_handle, reader->file_offset, shard->cipher_offset,
            cipher, (size_t)shard->cipher_size) ||
        !derive_catalog_shard_key(key, reader, shard_index) ||
        !catalog_shard_ad(ad, reader, shard) ||
        crypto_aead_unlock(view->plain, shard->tag, key, shard->nonce,
                           ad, sizeof(ad), cipher,
                           (size_t)shard->cipher_size) != 0) goto done;
    view->plain_size = (size_t)shard->cipher_size;
    if (!validate_catalog_view(reader, shard, view)) goto done;
    ok = 1;

done:
    crypto_wipe(key, sizeof(key));
    crypto_wipe(ad, sizeof(ad));
    if (cipher) {
        crypto_wipe(cipher, (size_t)shard->cipher_size);
        free(cipher);
    }
    if (!ok) close_catalog_view(view);
    return ok;
}

static uint32_t gcd_u32(uint32_t left, uint32_t right)
{
    while (right) {
        uint32_t next = left % right;
        left = right;
        right = next;
    }
    return left;
}

static uint32_t lookup_index(const uint8_t route[16], uint32_t count,
                             uint32_t offset)
{
    uint32_t start;
    if (!count) return 0;
    start = ((uint32_t)route[0] << 8 | route[15]) % count;
#if PYO_VARIANT_LOOKUP_DIALECT == 0
    (void)route;
    return offset;
#elif PYO_VARIANT_LOOKUP_DIALECT == 1
    return (start + offset) % count;
#elif PYO_VARIANT_LOOKUP_DIALECT == 2
    return (start + count - (offset % count)) % count;
#else
    uint32_t step = (((uint32_t)route[5] << 8) | route[10]) % count;
    if (!step) step = 1u;
    while (gcd_u32(step, count) != 1u) {
        step = (step + 1u) % count;
        if (!step) step = 1u;
    }
    return (start + (uint64_t)offset * step % count) % count;
#endif
}

static int find_named(
    const pyo_sector_reader *reader, uint8_t kind,
    const uint8_t *name, size_t name_size,
    struct pyo_sector_catalog_entry *entry_out)
{
    struct pyo_sector_catalog_view view;
    uint32_t shard_index;
    uint32_t index;
    uint8_t route[16];
    int result = 0;
    if (!reader || !name || !name_size || !entry_out ||
        !derive_route(route, reader->master, kind, name, name_size)) {
        return -1;
    }
    shard_index = catalog_shard_index(reader, route);
    if (shard_index >= reader->shard_count ||
        !load_catalog_shard(reader, shard_index, &view)) {
        crypto_wipe(route, sizeof(route));
        return -1;
    }
    for (index = 0; index < view.count; ++index) {
        struct pyo_sector_catalog_entry *entry = &view.entries[
            lookup_index(route, view.count, index)
        ];
        if (crypto_verify16(entry->route, route) == 0) {
            if (entry->kind != kind || entry->name_size != name_size ||
                memcmp(entry->name, name, name_size) != 0) {
                result = -1;
            } else {
                *entry_out = *entry;
                entry_out->name = NULL;
                entry_out->name_size = 0u;
                result = 1;
            }
            break;
        }
    }
    crypto_wipe(route, sizeof(route));
    close_catalog_view(&view);
    return result;
}

static int ratchet_record(pyo_sector_reader *reader,
                          struct pyo_sector_record *record,
                          const uint8_t *packed_plain)
{
    static const uint8_t label[] = "ratchet";
    uint8_t next_nonce[24];
    uint8_t next_key[32];
    uint8_t ad[PYO_SGR4_RECORD_AD_SIZE];
    size_t ad_size = 0u;
    uint8_t epoch_bytes[8];
    uint8_t witness[4];
    uint8_t *next_cipher;
    uint64_t next_epoch;
    if (!reader || !record || !packed_plain ||
        record->epoch == UINT64_MAX || record->cipher_size > SIZE_MAX) {
        return 0;
    }
    next_epoch = record->epoch + 1u;
    put_u64(epoch_bytes, next_epoch);
    variant_witness(witness, route_salt(record->route, next_epoch, 0x52415443u));
    {
        blake2s_state state;
        int ok = blake2s_init_key(&state, 24u, reader->master, 32u) == 0 &&
                 blake2s_update(&state, label, sizeof(label)) == 0;
#if PYO_VARIANT_RATCHET_DIALECT == 0
        ok = ok && blake2s_update(&state, record->nonce, sizeof(record->nonce)) == 0 &&
             blake2s_update(&state, record->route, sizeof(record->route)) == 0 &&
             blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0 &&
             blake2s_update(&state, witness, sizeof(witness)) == 0;
#elif PYO_VARIANT_RATCHET_DIALECT == 1
        ok = ok && blake2s_update(&state, witness, sizeof(witness)) == 0 &&
             blake2s_update(&state, record->route, sizeof(record->route)) == 0 &&
             blake2s_update(&state, record->nonce, sizeof(record->nonce)) == 0 &&
             blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0;
#elif PYO_VARIANT_RATCHET_DIALECT == 2
        ok = ok && blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0 &&
             blake2s_update(&state, witness, sizeof(witness)) == 0 &&
             blake2s_update(&state, record->nonce, sizeof(record->nonce)) == 0 &&
             blake2s_update(&state, record->route, sizeof(record->route)) == 0;
#else
        ok = ok && blake2s_update(&state, record->route, sizeof(record->route)) == 0 &&
             blake2s_update(&state, epoch_bytes, sizeof(epoch_bytes)) == 0 &&
             blake2s_update(&state, witness, sizeof(witness)) == 0 &&
             blake2s_update(&state, record->nonce, sizeof(record->nonce)) == 0;
#endif
        if (!ok || blake2s_final(&state, next_nonce, sizeof(next_nonce)) != 0) {
            crypto_wipe(&state, sizeof(state));
            crypto_wipe(witness, sizeof(witness));
            return 0;
        }
        crypto_wipe(&state, sizeof(state));
    }
    crypto_wipe(witness, sizeof(witness));
    if (!derive_record_key(next_key, reader->master, record->route, next_epoch) ||
        !record_authenticated_data(ad, &ad_size, reader, record, next_epoch)) {
        crypto_wipe(next_nonce, sizeof(next_nonce));
        crypto_wipe(next_key, sizeof(next_key));
        return 0;
    }
    next_cipher = (uint8_t *)malloc((size_t)(record->cipher_size ? record->cipher_size : 1u));
    if (!next_cipher) {
        crypto_wipe(next_nonce, sizeof(next_nonce));
        crypto_wipe(next_key, sizeof(next_key));
        crypto_wipe(ad, sizeof(ad));
        return 0;
    }
    crypto_aead_lock(next_cipher, record->tag, next_key, next_nonce, ad, ad_size,
                     packed_plain, (size_t)record->cipher_size);
    if (record->owns_cipher) {
        crypto_wipe((void *)record->cipher, (size_t)record->cipher_size);
        free((void *)record->cipher);
    }
    record->cipher = next_cipher;
    record->owns_cipher = 1u;
    record->epoch = next_epoch;
    memcpy(record->nonce, next_nonce, sizeof(next_nonce));
    crypto_wipe(next_nonce, sizeof(next_nonce));
    crypto_wipe(next_key, sizeof(next_key));
    crypto_wipe(ad, sizeof(ad));
    return 1;
}

static int ensure_record_cipher(pyo_sector_reader *reader,
                                struct pyo_sector_record *record)
{
    uint8_t *cipher;
    if (!reader || !record) return 0;
    if (record->cipher) return 1;
    if (!reader->file_backed || !reader->file_handle ||
        record->cipher_size > SIZE_MAX ||
        record->cipher_offset > reader->file_graph_size ||
        record->cipher_size > reader->file_graph_size - record->cipher_offset) {
        return 0;
    }
    cipher = (uint8_t *)malloc((size_t)(record->cipher_size ?
                                        record->cipher_size : 1u));
    if (!cipher) return 0;
    if (!file_read_relative(reader->file_handle, reader->file_offset,
                            record->cipher_offset, cipher,
                            (size_t)record->cipher_size)) {
        crypto_wipe(cipher, (size_t)record->cipher_size);
        free(cipher);
        return 0;
    }
    record->cipher = cipher;
    record->owns_cipher = 1u;
    return 1;
}

uint32_t pyo_sector_abi_version(void)
{
    return 0x00030003u;
}

static int parse_record_header_v3(
    const uint8_t header[PYO_SGR3_RECORD_HEADER_SIZE],
    struct pyo_sector_record *record)
{
    const uint8_t *cursor = header;
    const uint8_t *end = header + PYO_SGR3_RECORD_HEADER_SIZE;
    const uint8_t *route;
    const uint8_t *nonce;
    const uint8_t *tag;
    uint64_t cipher_size;
    int ok = 1;
    if (!record) return 0;
#if PYO_VARIANT_RECORD_LAYOUT == 0
    record->kind = *cursor++;
    record->flags = *cursor++;
    record->epoch = read_u64(&cursor, end, &ok);
    if (!ok || !take(&cursor, end, 16u, &route) ||
        !take(&cursor, end, 24u, &nonce)) return 0;
    cipher_size = read_u64(&cursor, end, &ok);
    if (!ok || !take(&cursor, end, 16u, &tag)) return 0;
#elif PYO_VARIANT_RECORD_LAYOUT == 1
    if (!take(&cursor, end, 16u, &route)) return 0;
    record->epoch = read_u64(&cursor, end, &ok);
    if (!ok || (size_t)(end - cursor) < 2u) return 0;
    record->kind = *cursor++;
    record->flags = *cursor++;
    if (!take(&cursor, end, 24u, &nonce) ||
        !take(&cursor, end, 16u, &tag)) return 0;
    cipher_size = read_u64(&cursor, end, &ok);
#elif PYO_VARIANT_RECORD_LAYOUT == 2
    if (!take(&cursor, end, 24u, &nonce) ||
        (size_t)(end - cursor) < 2u) return 0;
    record->kind = *cursor++;
    record->flags = *cursor++;
    if (!take(&cursor, end, 16u, &route)) return 0;
    cipher_size = read_u64(&cursor, end, &ok);
    record->epoch = read_u64(&cursor, end, &ok);
    if (!ok || !take(&cursor, end, 16u, &tag)) return 0;
#else
    record->kind = *cursor++;
    record->flags = *cursor++;
    if (!take(&cursor, end, 16u, &route) ||
        !take(&cursor, end, 16u, &tag)) return 0;
    cipher_size = read_u64(&cursor, end, &ok);
    if (!ok || !take(&cursor, end, 24u, &nonce)) return 0;
    record->epoch = read_u64(&cursor, end, &ok);
#endif
    if (!ok || cursor != end || cipher_size > SIZE_MAX) return 0;
    memcpy(record->route, route, sizeof(record->route));
    memcpy(record->nonce, nonce, sizeof(record->nonce));
    memcpy(record->tag, tag, sizeof(record->tag));
    record->cipher = NULL;
    record->cipher_size = cipher_size;
    record->codec = PYO_SGR_CODEC_STORE;
    record->raw_size = cipher_size;
    memset(record->raw_sha256, 0, sizeof(record->raw_sha256));
    record->owns_cipher = 0u;
    return 1;
}

static int parse_record_header_v4(
    const uint8_t header[PYO_SGR4_RECORD_HEADER_SIZE],
    struct pyo_sector_record *record)
{
    const uint8_t *cursor = header;
    const uint8_t *end = header + PYO_SGR4_RECORD_HEADER_SIZE;
    const uint8_t *route;
    const uint8_t *nonce;
    const uint8_t *raw_sha256;
    const uint8_t *tag;
    uint8_t reserved;
    int ok = 1;
    if (!record || (size_t)(end - cursor) < 4u) return 0;
    record->kind = *cursor++;
    record->flags = *cursor++;
    record->codec = *cursor++;
    reserved = *cursor++;
    record->epoch = read_u64(&cursor, end, &ok);
    if (!ok || reserved != 0u ||
        (record->codec != PYO_SGR_CODEC_STORE &&
         record->codec != PYO_SGR_CODEC_DEFLATE_RAW &&
         record->codec != PYO_SGR_CODEC_LZMA) ||
        !take(&cursor, end, 16u, &route) ||
        !take(&cursor, end, 24u, &nonce)) return 0;
    record->raw_size = read_u64(&cursor, end, &ok);
    record->cipher_size = read_u64(&cursor, end, &ok);
    if (!ok || record->raw_size > PYO_SGR_MAX_BLOB ||
        !record->cipher_size || record->cipher_size > PYO_SGR_MAX_BLOB ||
        (record->codec == PYO_SGR_CODEC_STORE &&
         record->raw_size != record->cipher_size) ||
        !take(&cursor, end, 32u, &raw_sha256) ||
        !take(&cursor, end, 16u, &tag) || cursor != end) return 0;
    memcpy(record->route, route, sizeof(record->route));
    memcpy(record->nonce, nonce, sizeof(record->nonce));
    memcpy(record->raw_sha256, raw_sha256, sizeof(record->raw_sha256));
    memcpy(record->tag, tag, sizeof(record->tag));
    record->cipher = NULL;
    record->owns_cipher = 0u;
    return 1;
}

pyo_sector_reader *pyo_sector_open_file(const char *path, uint64_t offset,
                                        uint64_t blob_size,
                                        const uint8_t project_token[32],
                                        uint8_t expected_target,
                                        uint8_t expected_profile)
{
    uint8_t header[PYO_SGR_HEADER_SIZE];
    uint8_t descriptor[PYO_SGR_CATALOG_SHARD_DESCRIPTOR_SIZE];
    uint8_t calculated_root[32] = {0};
    uint8_t shard_seen[PYO_SGR_MAX_CATALOG_SHARDS] = {0};
    const uint8_t *cursor;
    const uint8_t *end;
    const uint8_t *marker;
    const uint8_t *route_salt;
    const uint8_t *root;
    uint32_t count;
    uint32_t shard_count;
    uint32_t descriptor_size;
    uint32_t index;
    uint64_t catalog_region_size;
    uint64_t catalog_region_start;
    uint64_t catalog_region_end;
    uint64_t catalog_cipher_total = 0u;
    uint64_t catalog_entry_total = 0u;
    uint64_t position;
    uint8_t target;
    uint8_t profile;
    uint8_t layout_tag;
    uint8_t graph_version;
    size_t record_header_size;
    int ok = 1;
    pyo_sector_reader *reader;
    if (!path || !project_token || !expected_target || !expected_profile ||
        blob_size < PYO_SGR_HEADER_SIZE || blob_size > PYO_SGR_MAX_BLOB ||
        offset > UINT64_MAX - blob_size) return NULL;
    reader = (pyo_sector_reader *)calloc(1, sizeof(*reader));
    if (!reader) return NULL;
    if (!reader_lock_init(reader)) goto fail;
    reader->file_handle = fopen(path, "rb");
    reader->file_offset = offset;
    reader->file_graph_size = blob_size;
    reader->file_backed = 1u;
    if (!reader->file_handle ||
        !file_read_relative(reader->file_handle, offset, 0u,
                            header, sizeof(header))) goto fail;
    cursor = header;
    end = header + sizeof(header);
    if (memcmp(cursor, PYO_SGR3_MAGIC, PYO_SGR_MAGIC_SIZE) == 0) {
        graph_version = PYO_SGR3_VERSION;
        record_header_size = PYO_SGR3_RECORD_HEADER_SIZE;
    } else if (memcmp(cursor, PYO_SGR4_MAGIC, PYO_SGR_MAGIC_SIZE) == 0) {
        graph_version = PYO_SGR4_VERSION;
        record_header_size = PYO_SGR4_RECORD_HEADER_SIZE;
    } else {
        goto fail;
    }
#if !defined(__ANDROID__)
    if (graph_version == PYO_SGR4_VERSION) goto fail;
#endif
    cursor += PYO_SGR_MAGIC_SIZE;
    if (*cursor++ != graph_version) goto fail;
    target = *cursor++;
    profile = *cursor++;
    layout_tag = *cursor++;
    if (layout_tag != (uint8_t)PYO_VARIANT_LAYOUT_TAG ||
        target != expected_target || profile != expected_profile ||
        !take(&cursor, end, 16u, &marker)) goto fail;
    count = read_u32(&cursor, end, &ok);
    shard_count = read_u32(&cursor, end, &ok);
    if (!ok || !count || count > PYO_SGR_MAX_RECORDS ||
        !shard_count || shard_count > PYO_SGR_MAX_CATALOG_SHARDS ||
        shard_count > count || !take(&cursor, end, 16u, &route_salt)) goto fail;
    catalog_region_size = read_u64(&cursor, end, &ok);
    descriptor_size = read_u32(&cursor, end, &ok);
    if (!ok || descriptor_size !=
            shard_count * PYO_SGR_CATALOG_SHARD_DESCRIPTOR_SIZE ||
        !take(&cursor, end, 32u, &root) || cursor != end ||
        descriptor_size > blob_size - PYO_SGR_HEADER_SIZE ||
        catalog_region_size > blob_size - PYO_SGR_HEADER_SIZE - descriptor_size) {
        goto fail;
    }
    catalog_region_start = PYO_SGR_HEADER_SIZE + (uint64_t)descriptor_size;
    catalog_region_end = catalog_region_start + catalog_region_size;
    reader->target = target;
    reader->profile = profile;
    reader->graph_version = graph_version;
    reader->count = count;
    reader->shard_count = shard_count;
    memcpy(reader->marker, marker, sizeof(reader->marker));
    memcpy(reader->catalog_route_salt, route_salt,
           sizeof(reader->catalog_route_salt));
    if (!derive_master(reader->master, project_token, target, profile, marker) ||
        !root_commitment_file(calculated_root, reader->master,
                              reader->file_handle, offset, blob_size,
                              graph_version) ||
        crypto_verify32(calculated_root, root) != 0) goto fail;
    crypto_wipe(calculated_root, sizeof(calculated_root));
    reader->catalog_shards = (struct pyo_sector_catalog_shard *)calloc(
        shard_count, sizeof(*reader->catalog_shards));
    reader->records = (struct pyo_sector_record *)calloc(
        count, sizeof(*reader->records));
    if (!reader->catalog_shards || !reader->records) goto fail;
    for (index = 0; index < shard_count; ++index) {
        struct pyo_sector_catalog_shard parsed;
        const uint8_t *nonce;
        const uint8_t *tag;
        const uint8_t *commitment;
        memset(&parsed, 0, sizeof(parsed));
        if (!file_read_relative(
                reader->file_handle, offset,
                PYO_SGR_HEADER_SIZE +
                    (uint64_t)index * PYO_SGR_CATALOG_SHARD_DESCRIPTOR_SIZE,
                descriptor, sizeof(descriptor))) goto fail;
        cursor = descriptor;
        end = descriptor + sizeof(descriptor);
        parsed.index = read_u32(&cursor, end, &ok);
        parsed.entry_count = read_u32(&cursor, end, &ok);
        parsed.cipher_offset = read_u64(&cursor, end, &ok);
        parsed.cipher_size = read_u64(&cursor, end, &ok);
        if (!ok || parsed.index != index || shard_seen[parsed.index] ||
            !parsed.entry_count || parsed.entry_count > count ||
            parsed.cipher_size < 12u || parsed.cipher_size > SIZE_MAX ||
            parsed.cipher_offset < catalog_region_start ||
            parsed.cipher_offset > catalog_region_end ||
            parsed.cipher_size > catalog_region_end - parsed.cipher_offset ||
            !take(&cursor, end, 24u, &nonce) ||
            !take(&cursor, end, 16u, &tag) ||
            !take(&cursor, end, 32u, &commitment) || cursor != end ||
            catalog_entry_total > UINT64_MAX - parsed.entry_count ||
            catalog_cipher_total > UINT64_MAX - parsed.cipher_size) goto fail;
        shard_seen[parsed.index] = 1u;
        catalog_entry_total += parsed.entry_count;
        catalog_cipher_total += parsed.cipher_size;
        memcpy(parsed.nonce, nonce, sizeof(parsed.nonce));
        memcpy(parsed.tag, tag, sizeof(parsed.tag));
        memcpy(parsed.commitment, commitment, sizeof(parsed.commitment));
        reader->catalog_shards[parsed.index] = parsed;
    }
    crypto_wipe(descriptor, sizeof(descriptor));
    if (catalog_entry_total != count ||
        catalog_cipher_total != catalog_region_size) goto fail;
    for (index = 0; index < shard_count; ++index) {
        uint32_t other;
        const struct pyo_sector_catalog_shard *left =
            &reader->catalog_shards[index];
        if (!shard_seen[index] ||
            !verify_catalog_shard_commitment(reader, left)) goto fail;
        for (other = index + 1u; other < shard_count; ++other) {
            const struct pyo_sector_catalog_shard *right =
                &reader->catalog_shards[other];
            uint64_t left_end = left->cipher_offset + left->cipher_size;
            uint64_t right_end = right->cipher_offset + right->cipher_size;
            if (left->cipher_offset < right_end &&
                right->cipher_offset < left_end) goto fail;
        }
    }
    position = catalog_region_end;
    for (index = 0; index < count; ++index) {
        uint8_t record_header[PYO_SGR4_RECORD_HEADER_SIZE];
        struct pyo_sector_record *record = &reader->records[index];
        int parsed;
        if (position > blob_size || blob_size - position < record_header_size ||
            !file_read_relative(reader->file_handle, offset, position,
                                record_header, record_header_size)) {
            crypto_wipe(record_header, sizeof(record_header));
            goto fail;
        }
        parsed = graph_version == PYO_SGR3_VERSION
            ? parse_record_header_v3(record_header, record)
            : parse_record_header_v4(record_header, record);
        if (!parsed ||
            !valid_kind_flags(record->kind, record->flags) ||
            record->cipher_size > blob_size - position - record_header_size) {
            crypto_wipe(record_header, sizeof(record_header));
            goto fail;
        }
        record->cipher_offset = position + record_header_size;
        position += record_header_size + record->cipher_size;
        crypto_wipe(record_header, sizeof(record_header));
    }
    if (position != blob_size) goto fail;
    return reader;

fail:
    crypto_wipe(calculated_root, sizeof(calculated_root));
    crypto_wipe(descriptor, sizeof(descriptor));
    crypto_wipe(shard_seen, sizeof(shard_seen));
    pyo_sector_close(reader);
    return NULL;
}

int pyo_sector_record_exists(pyo_sector_reader *reader,
                             uint8_t kind, const uint8_t *name, size_t name_size,
                             uint8_t *flags_out)
{
    struct pyo_sector_catalog_entry entry;
    int result;
    if (!reader || kind > 1u || !reader_lock(reader)) return -1;
    result = find_named(reader, kind, name, name_size, &entry);
    if (result == 1 && flags_out) *flags_out = entry.flags;
    reader_unlock(reader);
    return result;
}

int pyo_sector_metadata_exists(pyo_sector_reader *reader,
                               uint8_t kind,
                               const uint8_t *name, size_t name_size)
{
    struct pyo_sector_catalog_entry entry;
    int result;
    if (!reader || !is_metadata_kind(kind) || !reader_lock(reader)) return -1;
    result = find_named(reader, kind, name, name_size, &entry);
    reader_unlock(reader);
    return result;
}

static int child_prefix_match(const uint8_t *name, size_t name_size,
                              const uint8_t *prefix, size_t prefix_size,
                              const uint8_t **child_out, size_t *child_size_out)
{
    const uint8_t *tail;
    size_t tail_size;
    size_t child_size;
    if (!name || !prefix || prefix_size > name_size ||
        memcmp(name, prefix, prefix_size) != 0) {
        return 0;
    }
    tail = name + prefix_size;
    tail_size = name_size - prefix_size;
    if (tail_size && tail[0] == '/') {
        ++tail;
        --tail_size;
    }
    if (!tail_size) return 0;
    child_size = 0;
    while (child_size < tail_size && tail[child_size] != '/') {
        ++child_size;
    }
    if (!child_size) return 0;
    *child_out = tail;
    *child_size_out = child_size;
    return 1;
}

static void free_children(struct pyo_sector_child *children, uint32_t count)
{
    uint32_t index;
    if (!children) return;
    for (index = 0; index < count; ++index) {
        if (children[index].name) {
            crypto_wipe(children[index].name, children[index].name_size);
            free(children[index].name);
        }
    }
    crypto_wipe(children, (size_t)count * sizeof(*children));
    free(children);
}

static uint8_t child_entry_flags(
    const struct pyo_sector_catalog_entry *entry,
    const uint8_t *prefix, size_t prefix_size, size_t child_size)
{
    const uint8_t *tail = entry->name + prefix_size;
    size_t tail_size = entry->name_size - prefix_size;
    if (tail_size && tail[0] == '/') {
        ++tail;
        --tail_size;
    }
    if (tail_size == child_size) {
        return entry->kind == 1u ? 1u : entry->flags;
    }
    if (tail_size > child_size && tail[child_size] == '/') return 2u;
    return 0u;
}

static int append_child(struct pyo_sector_child **children,
                        uint32_t *count, uint32_t *capacity,
                        const uint8_t *name, size_t name_size,
                        uint8_t flags)
{
    struct pyo_sector_child *grown;
    uint32_t index;
    uint32_t next_capacity;
    uint8_t *copy;
    if (!children || !count || !capacity || !name || !name_size) return 0;
    for (index = 0; index < *count; ++index) {
        if ((*children)[index].name_size == name_size &&
            memcmp((*children)[index].name, name, name_size) == 0) {
            (*children)[index].flags |= flags;
            return 1;
        }
    }
    if (*count == *capacity) {
        if (*capacity >= UINT32_MAX / 2u) return 0;
        next_capacity = *capacity ? *capacity * 2u : 8u;
        grown = (struct pyo_sector_child *)realloc(
            *children, (size_t)next_capacity * sizeof(**children));
        if (!grown) return 0;
        memset(grown + *capacity, 0,
               (size_t)(next_capacity - *capacity) * sizeof(*grown));
        *children = grown;
        *capacity = next_capacity;
    }
    copy = (uint8_t *)malloc(name_size);
    if (!copy) return 0;
    memcpy(copy, name, name_size);
    (*children)[*count].name = copy;
    (*children)[*count].name_size = name_size;
    (*children)[*count].flags = flags;
    ++*count;
    return 1;
}

static int compare_children(const void *left_value, const void *right_value)
{
    const struct pyo_sector_child *left =
        (const struct pyo_sector_child *)left_value;
    const struct pyo_sector_child *right =
        (const struct pyo_sector_child *)right_value;
    size_t common = left->name_size < right->name_size ?
                    left->name_size : right->name_size;
    int order = memcmp(left->name, right->name, common);
    if (order) return order;
    if (left->name_size < right->name_size) return -1;
    if (left->name_size > right->name_size) return 1;
    return 0;
}

static int sector_children_unlocked(
    const pyo_sector_reader *reader, uint8_t kind,
    const uint8_t *prefix, size_t prefix_size,
    uint8_t **children_out, size_t *children_size_out)
{
    struct pyo_sector_child *children = NULL;
    uint32_t capacity = 0;
    uint32_t count = 0;
    uint32_t shard_index;
    size_t size = 4u;
    uint8_t *output = NULL;
    uint8_t *cursor;
    if (!reader || !prefix || !children_out || !children_size_out ||
        prefix_size > UINT32_MAX || kind > 1u) {
        return -1;
    }
    *children_out = NULL;
    *children_size_out = 0u;
    for (shard_index = 0; shard_index < reader->shard_count; ++shard_index) {
        struct pyo_sector_catalog_view view;
        uint32_t index;
        if (!load_catalog_shard(reader, shard_index, &view)) {
            free_children(children, count);
            return -2;
        }
        for (index = 0; index < view.count; ++index) {
            const struct pyo_sector_catalog_entry *entry = &view.entries[index];
            const uint8_t *child;
            size_t child_size;
            uint8_t flags;
            if (entry->kind != kind || !child_prefix_match(
                    entry->name, entry->name_size, prefix, prefix_size,
                    &child, &child_size)) {
                continue;
            }
            flags = child_entry_flags(
                entry, prefix, prefix_size, child_size);
            if (!append_child(&children, &count, &capacity,
                              child, child_size, flags)) {
                close_catalog_view(&view);
                free_children(children, count);
                return -3;
            }
        }
        close_catalog_view(&view);
    }
    if (count > 1u) {
        qsort(children, count, sizeof(*children), compare_children);
    }
    {
        uint32_t index;
        for (index = 0; index < count; ++index) {
            if (children[index].name_size > UINT32_MAX ||
                size > SIZE_MAX - 5u - children[index].name_size) {
                free_children(children, count);
                return -4;
            }
            size += 5u + children[index].name_size;
        }
    }
    output = (uint8_t *)calloc(size ? size : 1u, 1u);
    if (!output) {
        free_children(children, count);
        return -5;
    }
    put_u32(output, count);
    cursor = output + 4u;
    {
        uint32_t index;
        for (index = 0; index < count; ++index) {
            *cursor++ = children[index].flags;
            put_u32(cursor, (uint32_t)children[index].name_size);
            cursor += 4u;
            memcpy(cursor, children[index].name, children[index].name_size);
            cursor += children[index].name_size;
        }
    }
    free_children(children, count);
    if ((size_t)(cursor - output) != size) {
        crypto_wipe(output, size);
        free(output);
        return -6;
    }
    *children_out = output;
    *children_size_out = size;
    return 0;
}

int pyo_sector_children(pyo_sector_reader *reader, uint8_t kind,
                        const uint8_t *prefix, size_t prefix_size,
                        uint8_t **children_out, size_t *children_size_out)
{
    int result;
    if (!reader || kind > 1u || !prefix || !children_out ||
        !children_size_out || !reader_lock(reader)) return -1;
    result = sector_children_unlocked(
        reader, kind, prefix, prefix_size, children_out, children_size_out);
    reader_unlock(reader);
    return result;
}

static int decrypt_record(
    pyo_sector_reader *reader, struct pyo_sector_record *record,
    uint8_t **packed_plain_out)
{
    uint8_t key[32];
    uint8_t ad[PYO_SGR4_RECORD_AD_SIZE];
    size_t ad_size = 0u;
    uint8_t *packed_plain = NULL;
    int result = -1;
    if (!reader || !record || !packed_plain_out) return -1;
    *packed_plain_out = NULL;
    if (!ensure_record_cipher(reader, record) || record->cipher_size > SIZE_MAX ||
        !derive_record_key(
            key, reader->master, record->route, record->epoch) ||
        !record_authenticated_data(
            ad, &ad_size, reader, record, record->epoch)) {
        goto done;
    }
    packed_plain = (uint8_t *)malloc(
        (size_t)(record->cipher_size ? record->cipher_size : 1u));
    if (!packed_plain) goto done;
    if (crypto_aead_unlock(packed_plain, record->tag, key, record->nonce,
                           ad, ad_size,
                           record->cipher, (size_t)record->cipher_size) != 0) {
        crypto_wipe(packed_plain, (size_t)record->cipher_size);
        free(packed_plain);
        packed_plain = NULL;
        goto done;
    }
    *packed_plain_out = packed_plain;
    result = 0;

done:
    crypto_wipe(key, sizeof(key));
    crypto_wipe(ad, sizeof(ad));
    return result;
}

static int decode_record_plain(
    const pyo_sector_reader *reader,
    const struct pyo_sector_record *record,
    const uint8_t *packed_plain,
    uint8_t **decoded_plain_out,
    size_t *decoded_size_out)
{
    uint8_t digest[32];
    uint8_t *decoded_plain = NULL;
    int ok = 0;
    if (!reader || !record || !packed_plain || !decoded_plain_out ||
        !decoded_size_out || record->cipher_size > SIZE_MAX ||
        record->raw_size > SIZE_MAX) return 0;
    *decoded_plain_out = NULL;
    *decoded_size_out = 0u;
    decoded_plain = (uint8_t *)malloc(
        (size_t)(record->raw_size ? record->raw_size : 1u));
    if (!decoded_plain) return 0;
    if (record->codec == PYO_SGR_CODEC_STORE) {
        if (record->raw_size != record->cipher_size) goto done;
        if (record->raw_size) {
            memcpy(decoded_plain, packed_plain, (size_t)record->raw_size);
        }
    } else if (record->codec == PYO_SGR_CODEC_DEFLATE_RAW) {
#if defined(__ANDROID__)
        z_stream stream;
        int status;
        memset(&stream, 0, sizeof(stream));
        stream.next_in = (Bytef *)packed_plain;
        stream.avail_in = (uInt)record->cipher_size;
        stream.next_out = decoded_plain;
        stream.avail_out = (uInt)(record->raw_size ? record->raw_size : 1u);
        if ((uint64_t)stream.avail_in != record->cipher_size ||
            (uint64_t)(record->raw_size ? stream.avail_out : 0u) !=
                record->raw_size) goto done;
        status = inflateInit2(&stream, -15);
        if (status != Z_OK) goto done;
        status = inflate(&stream, Z_FINISH);
        if (status != Z_STREAM_END || stream.avail_in != 0u ||
            stream.total_in != record->cipher_size ||
            stream.total_out != record->raw_size) {
            inflateEnd(&stream);
            goto done;
        }
        if (inflateEnd(&stream) != Z_OK) goto done;
#else
        goto done;
#endif
    } else if (record->codec == PYO_SGR_CODEC_LZMA) {
#if defined(__ANDROID__)
        struct xz_buf stream;
        struct xz_dec *decoder = NULL;
        enum xz_ret status = XZ_DATA_ERROR;
        /* The XZ tables are process-global; initialize them once before any
         * concurrent native transaction can enter the decoder. */
        if (pthread_once(&pyo_xz_crc_once, pyo_xz_crc_init) != 0) goto done;
        decoder = xz_dec_init(XZ_DYNALLOC, 8u * 1024u * 1024u);
        if (!decoder) goto done;
        memset(&stream, 0, sizeof(stream));
        stream.in = packed_plain;
        stream.in_size = (size_t)record->cipher_size;
        stream.out = decoded_plain;
        stream.out_size = (size_t)record->raw_size;
        do {
            size_t in_before = stream.in_pos;
            size_t out_before = stream.out_pos;
            status = xz_dec_run(decoder, &stream);
            if (status == XZ_STREAM_END) break;
            if (status != XZ_OK ||
                (stream.in_pos == in_before && stream.out_pos == out_before)) {
                status = XZ_DATA_ERROR;
                break;
            }
        } while (stream.out_pos < stream.out_size ||
                 stream.in_pos < stream.in_size);
        xz_dec_end(decoder);
        if (status != XZ_STREAM_END || stream.in_pos != stream.in_size ||
            stream.out_pos != stream.out_size) goto done;
#else
        goto done;
#endif
    } else {
        goto done;
    }
    if (reader->graph_version == PYO_SGR4_VERSION) {
        pyo_sha256_bytes(decoded_plain, (size_t)record->raw_size, digest);
        if (crypto_verify32(digest, record->raw_sha256) != 0) goto done;
    }
    *decoded_plain_out = decoded_plain;
    *decoded_size_out = (size_t)record->raw_size;
    decoded_plain = NULL;
    ok = 1;

done:
    crypto_wipe(digest, sizeof(digest));
    if (decoded_plain) {
        crypto_wipe(decoded_plain, (size_t)record->raw_size);
        free(decoded_plain);
    }
    return ok;
}

static int sector_read_named(pyo_sector_reader *reader, uint8_t kind,
                             const uint8_t *name, size_t name_size,
                             uint8_t **plain_out, size_t *plain_size_out,
                             uint8_t *flags_out)
{
    struct pyo_sector_catalog_entry entry;
    struct pyo_sector_record *record;
    uint8_t *packed_plain = NULL;
    uint8_t *decoded_plain = NULL;
    size_t decoded_size = 0u;
    int result = -1;
    int found;
    if (!reader || !plain_out || !plain_size_out || !name || !name_size) return -1;
    *plain_out = NULL;
    *plain_size_out = 0u;
    if (!reader_lock(reader)) return -1;
    found = find_named(reader, kind, name, name_size, &entry);
    if (found == 0) {
        result = 1;
        goto done;
    }
    if (found < 0) {
        result = -2;
        goto done;
    }
    record = &reader->records[entry.record_index];
    if (!valid_kind_flags(record->kind, record->flags) ||
        decrypt_record(reader, record, &packed_plain) != 0 ||
        !decode_record_plain(
            reader, record, packed_plain, &decoded_plain, &decoded_size) ||
        !ratchet_record(reader, record, packed_plain)) {
        result = -3;
        goto done;
    }
    *plain_out = decoded_plain;
    *plain_size_out = decoded_size;
    if (flags_out) *flags_out = record->flags;
    decoded_plain = NULL;
    result = 0;

done:
    if (packed_plain) {
        crypto_wipe(packed_plain, (size_t)record->cipher_size);
        free(packed_plain);
    }
    if (decoded_plain) {
        crypto_wipe(decoded_plain, decoded_size);
        free(decoded_plain);
    }
    reader_unlock(reader);
    return result;
}

int pyo_sector_read_named(pyo_sector_reader *reader, uint8_t kind,
                          const uint8_t *name, size_t name_size,
                          uint8_t **plain_out, size_t *plain_size_out,
                          uint8_t *flags_out)
{
    if (kind > PYO_SECTOR_KIND_RESOURCE) return -1;
    return sector_read_named(reader, kind, name, name_size,
                             plain_out, plain_size_out, flags_out);
}

int pyo_sector_read_metadata(pyo_sector_reader *reader, uint8_t kind,
                             const uint8_t *name, size_t name_size,
                             uint8_t **plain_out, size_t *plain_size_out)
{
    if (!is_metadata_kind(kind)) return -1;
    return sector_read_named(reader, kind, name, name_size,
                             plain_out, plain_size_out, NULL);
}

static int pyo_ticket_equal32(const uint8_t *left, const uint8_t *right)
{
    size_t index;
    uint8_t difference = 0u;
    if (!left || !right) return 0;
    for (index = 0u; index < 32u; ++index) {
        difference |= (uint8_t)(left[index] ^ right[index]);
    }
    return difference == 0u;
}

static int validate_bound_function_plain(
    const uint8_t *plain, size_t plain_size,
    const uint8_t *name, size_t name_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    const uint8_t **program_out, size_t *program_size_out,
    const uint8_t **module_binding_out, size_t *module_binding_size_out,
    const uint8_t **function_id_out, uint8_t *backend_out,
    const uint8_t **backend_binding_out)
{
    size_t stored_route_size;
    size_t stored_binding_size = 0u;
    size_t envelope_size;
    size_t route_offset;
    size_t binding_offset = 0u;
    int v3;
    int v4;
    int v5;
    if (!plain || !plain_size || !name || !name_size ||
        !module_ticket || module_ticket_size != 32u ||
        !program_out || !program_size_out || !module_binding_out ||
        !module_binding_size_out || !function_id_out || !backend_out ||
        !backend_binding_out) {
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
    }
    v5 = plain_size >= 8u && memcmp(plain, "PYOFNC5\0", 8u) == 0;
    v4 = plain_size >= 8u && memcmp(plain, "PYOFNC4\0", 8u) == 0;
    v3 = plain_size >= 8u && memcmp(plain, "PYOFNC3\0", 8u) == 0;
    if (!v5 && !v4 && !v3 &&
        (plain_size < 50u || memcmp(plain, "PYOFNC2\0", 8u) != 0)) {
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
    }
    if (v5) {
        if (plain_size < 93u ||
            plain[8u] < PYO_FUNCTION_BACKEND_IR ||
            plain[8u] > PYO_FUNCTION_BACKEND_VM) {
            return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
        }
        stored_binding_size = ((size_t)plain[89u] << 8) | (size_t)plain[90u];
        stored_route_size = ((size_t)plain[91u] << 8) | (size_t)plain[92u];
        binding_offset = 93u;
        if (stored_binding_size > plain_size - binding_offset) {
            return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
        }
        route_offset = binding_offset + stored_binding_size;
    } else if (v4) {
        if (plain_size < 60u) return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
        stored_binding_size = ((size_t)plain[56u] << 8) | (size_t)plain[57u];
        stored_route_size = ((size_t)plain[58u] << 8) | (size_t)plain[59u];
        binding_offset = 60u;
        if (stored_binding_size > plain_size - binding_offset) {
            return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
        }
        route_offset = binding_offset + stored_binding_size;
    } else if (v3) {
        if (plain_size < 52u) return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
        stored_binding_size = ((size_t)plain[40u] << 8) | (size_t)plain[41u];
        stored_route_size = ((size_t)plain[42u] << 8) | (size_t)plain[43u];
        binding_offset = 44u;
        if (stored_binding_size > plain_size - binding_offset) {
            return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
        }
        route_offset = binding_offset + stored_binding_size;
    } else {
        stored_route_size = ((size_t)plain[40u] << 8) | (size_t)plain[41u];
        route_offset = 42u;
    }
    if (!stored_route_size || stored_route_size != name_size ||
        route_offset > plain_size || stored_route_size > plain_size - route_offset) {
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
    }
    if (!pyo_ticket_equal32(plain + (v5 ? 9u : 8u), module_ticket)) {
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_TICKET;
    }
    if (memcmp(plain + route_offset, name, stored_route_size) != 0) {
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_ROUTE;
    }
    envelope_size = route_offset + stored_route_size;
    *backend_out = v5 ? plain[8u]
        : (v4 ? PYO_FUNCTION_BACKEND_AOT : PYO_FUNCTION_BACKEND_IR);
    if (*backend_out == PYO_FUNCTION_BACKEND_CYTHON ||
        *backend_out == PYO_FUNCTION_BACKEND_VM) {
        if (!v5 || plain_size != envelope_size) {
            return PYO_SECTOR_BOUND_ACQUIRE_ERROR_IR;
        }
    } else if (plain_size - envelope_size <= 8u ||
               memcmp(plain + envelope_size, "PYOFIR2\0", 8u) != 0) {
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_IR;
    }
    *program_out = plain_size == envelope_size ? NULL : plain + envelope_size;
    *program_size_out = plain_size - envelope_size;
    *module_binding_out = (v3 || v4 || v5) && stored_binding_size
        ? plain + binding_offset : NULL;
    *module_binding_size_out = stored_binding_size;
    *function_id_out = v5 ? plain + 41u : (v4 ? plain + 40u : NULL);
    *backend_binding_out = v5 ? plain + 57u : NULL;
    return 0;
}

int pyo_sector_acquire_bound(
    pyo_sector_reader *reader,
    const uint8_t *name, size_t name_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    pyo_sector_function_lease **lease_out)
{
    struct pyo_sector_catalog_entry entry;
    struct pyo_sector_record *record;
    pyo_sector_function_lease *lease = NULL;
    const uint8_t *program = NULL;
    size_t program_size = 0u;
    const uint8_t *module_binding = NULL;
    size_t module_binding_size = 0u;
    const uint8_t *function_id = NULL;
    const uint8_t *backend_binding = NULL;
    uint8_t backend = 0u;
    int validation_result;
    int found;
    if (!reader || !name || !name_size || name_size > UINT16_MAX ||
        !module_ticket || module_ticket_size != 32u || !lease_out) {
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_STATE;
    }
    *lease_out = NULL;
    lease = (pyo_sector_function_lease *)calloc(1u, sizeof(*lease));
    if (!lease || !reader_lock(reader)) {
        free(lease);
        return PYO_SECTOR_BOUND_ACQUIRE_ERROR_STATE;
    }
    found = find_named(reader, PYO_SECTOR_KIND_FUNCTION,
                       name, name_size, &entry);
    if (found <= 0) {
        reader_unlock(reader);
        free(lease);
        return found == 0 ? PYO_SECTOR_BOUND_ACQUIRE_NOT_FOUND
            : PYO_SECTOR_BOUND_ACQUIRE_ERROR_CATALOG;
    }
    record = &reader->records[entry.record_index];
    if (record->kind != PYO_SECTOR_KIND_FUNCTION || record->flags != 0u) {
        validation_result = PYO_SECTOR_BOUND_ACQUIRE_ERROR_KIND;
    } else if (record->cipher_size > SIZE_MAX || record->raw_size > SIZE_MAX) {
        validation_result = PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
    } else if (decrypt_record(reader, record, &lease->packed_plain) != 0) {
        validation_result = PYO_SECTOR_BOUND_ACQUIRE_ERROR_DECRYPT;
    } else if (!decode_record_plain(
            reader, record, lease->packed_plain,
            &lease->decoded_plain, &lease->decoded_plain_size)) {
        validation_result = PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE;
    } else {
        validation_result = validate_bound_function_plain(
            lease->decoded_plain, lease->decoded_plain_size, name, name_size,
            module_ticket, module_ticket_size, &program, &program_size,
            &module_binding, &module_binding_size, &function_id, &backend,
            &backend_binding);
    }
    if (validation_result != 0) {
        if (lease->packed_plain) {
            crypto_wipe(lease->packed_plain, (size_t)record->cipher_size);
            free(lease->packed_plain);
        }
        if (lease->decoded_plain) {
            crypto_wipe(lease->decoded_plain, lease->decoded_plain_size);
            free(lease->decoded_plain);
        }
        reader_unlock(reader);
        free(lease);
        return validation_result;
    }
    lease->reader = reader;
    lease->record_index = entry.record_index;
    lease->epoch = record->epoch;
    lease->packed_plain_size = (size_t)record->cipher_size;
    lease->program = program;
    lease->program_size = program_size;
    lease->module_binding = module_binding;
    lease->module_binding_size = module_binding_size;
    lease->backend = backend;
    if (function_id) {
        memcpy(lease->function_id, function_id, sizeof(lease->function_id));
        lease->has_function_id = 1u;
    }
    if (backend_binding) {
        memcpy(lease->backend_binding, backend_binding,
               sizeof(lease->backend_binding));
        lease->has_backend_binding = 1u;
    }
    reader_unlock(reader);
    *lease_out = lease;
    return 0;
}

const uint8_t *pyo_sector_lease_program(
    const pyo_sector_function_lease *lease, size_t *program_size_out)
{
    if (!lease || !lease->reader || !lease->decoded_plain || lease->committed ||
        !program_size_out) return NULL;
    *program_size_out = lease->program_size;
    return lease->program;
}

const uint8_t *pyo_sector_lease_module_binding(
    const pyo_sector_function_lease *lease, size_t *binding_size_out)
{
    if (!lease || !lease->reader || !lease->decoded_plain || lease->committed ||
        !binding_size_out) return NULL;
    *binding_size_out = lease->module_binding_size;
    return lease->module_binding;
}

const uint8_t *pyo_sector_lease_function_id(
    const pyo_sector_function_lease *lease)
{
    if (!lease || !lease->reader || !lease->decoded_plain || lease->committed ||
        !lease->has_function_id) return NULL;
    return lease->function_id;
}

uint8_t pyo_sector_lease_backend(const pyo_sector_function_lease *lease)
{
    if (!lease || !lease->reader || !lease->decoded_plain || lease->committed) return 0u;
    return lease->backend;
}

const uint8_t *pyo_sector_lease_backend_binding(
    const pyo_sector_function_lease *lease)
{
    if (!lease || !lease->reader || !lease->decoded_plain || lease->committed ||
        !lease->has_backend_binding) return NULL;
    return lease->backend_binding;
}

int pyo_sector_commit_bound(pyo_sector_function_lease *lease)
{
    struct pyo_sector_record *record;
    int result = -1;
    if (!lease || !lease->reader || !lease->packed_plain ||
        !lease->decoded_plain || lease->committed) return -1;
    if (!reader_lock(lease->reader)) return -1;
    if (lease->record_index >= lease->reader->count) goto done;
    record = &lease->reader->records[lease->record_index];
    if (record->epoch != lease->epoch ||
        !ratchet_record(lease->reader, record, lease->packed_plain)) goto done;
    lease->committed = 1u;
    result = 0;
done:
    reader_unlock(lease->reader);
    return result;
}

void pyo_sector_release_bound(pyo_sector_function_lease *lease)
{
    if (!lease) return;
    if (lease->packed_plain) {
        crypto_wipe(lease->packed_plain, lease->packed_plain_size);
        free(lease->packed_plain);
    }
    if (lease->decoded_plain) {
        crypto_wipe(lease->decoded_plain, lease->decoded_plain_size);
        free(lease->decoded_plain);
    }
    crypto_wipe(lease, sizeof(*lease));
    free(lease);
}

int pyo_sector_execute_bound(
    pyo_sector_reader *reader,
    const uint8_t *name, size_t name_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    pyo_sector_function_lease *lease = NULL;
    const uint8_t *program;
    size_t program_size = 0u;
    int result = -1;
    if (!reader || !name || !name_size || !arguments ||
        !result_out || !result_size_out) return -1;
    *result_out = NULL;
    *result_size_out = 0u;
    result = pyo_sector_acquire_bound(
        reader, name, name_size, module_ticket, module_ticket_size, &lease);
    if (result != 0) return result;
    if (pyo_sector_lease_backend(lease) != PYO_FUNCTION_BACKEND_IR) {
        result = PYO_SECTOR_BOUND_ACQUIRE_ERROR_KIND;
        goto done;
    }
    program = pyo_sector_lease_program(lease, &program_size);
    if (!program || pyo_sector_ir_execute(
            program, program_size, arguments, arguments_size,
            result_out, result_size_out) != 0 ||
        pyo_sector_commit_bound(lease) != 0) {
        result = -3;
    } else {
        result = 0;
    }
done:
    if (result != 0 && *result_out) {
        crypto_wipe(*result_out, *result_size_out);
        free(*result_out);
        *result_out = NULL;
        *result_size_out = 0u;
    }
    pyo_sector_release_bound(lease);
    return result;
}

int pyo_sector_execute_named(
    pyo_sector_reader *reader,
    const uint8_t *name, size_t name_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    struct pyo_sector_catalog_entry entry;
    struct pyo_sector_record *record = NULL;
    uint8_t *packed_plain = NULL;
    uint8_t *decoded_plain = NULL;
    size_t decoded_size = 0u;
    int found;
    int result = -1;
    if (!reader || !name || !name_size || !arguments ||
        !result_out || !result_size_out) return -1;
    *result_out = NULL;
    *result_size_out = 0u;
    if (!reader_lock(reader)) return -1;
    found = find_named(reader, PYO_SECTOR_KIND_FUNCTION,
                       name, name_size, &entry);
    if (found == 0) {
        result = 1;
        goto done;
    }
    if (found < 0) {
        result = -2;
        goto done;
    }
    record = &reader->records[entry.record_index];
    if (record->kind != PYO_SECTOR_KIND_FUNCTION || record->flags != 0u ||
        decrypt_record(reader, record, &packed_plain) != 0 ||
        !decode_record_plain(
            reader, record, packed_plain, &decoded_plain, &decoded_size) ||
        !decoded_plain || pyo_sector_ir_execute(
            decoded_plain, decoded_size, arguments, arguments_size,
            result_out, result_size_out) != 0 ||
        !ratchet_record(reader, record, packed_plain)) {
        result = -3;
        goto done;
    }
    result = 0;
done:
    if (packed_plain) {
        crypto_wipe(packed_plain, (size_t)(record ? record->cipher_size : 0u));
        free(packed_plain);
    }
    if (decoded_plain) {
        crypto_wipe(decoded_plain, decoded_size);
        free(decoded_plain);
    }
    if (result != 0 && *result_out) {
        crypto_wipe(*result_out, *result_size_out);
        free(*result_out);
        *result_out = NULL;
        *result_size_out = 0u;
    }
    reader_unlock(reader);
    return result;
}

void pyo_sector_free_buffer(uint8_t *buffer, size_t size)
{
    if (buffer) {
        crypto_wipe(buffer, size);
        free(buffer);
    }
}

void pyo_sector_close(pyo_sector_reader *reader)
{
    uint32_t index;
    if (!reader) return;
    if (reader->records) {
        for (index = 0; index < reader->count; ++index) {
            if (reader->records[index].owns_cipher) {
                crypto_wipe((void *)reader->records[index].cipher,
                            (size_t)reader->records[index].cipher_size);
                free((void *)reader->records[index].cipher);
            }
        }
        crypto_wipe(reader->records,
                    (size_t)reader->count * sizeof(*reader->records));
        free(reader->records);
    }
    if (reader->catalog_shards) {
        crypto_wipe(reader->catalog_shards,
                    (size_t)reader->shard_count * sizeof(*reader->catalog_shards));
        free(reader->catalog_shards);
    }
    if (reader->file_handle) {
        fclose(reader->file_handle);
    }
    reader_lock_destroy(reader);
    crypto_wipe(reader, sizeof(*reader));
    free(reader);
}
