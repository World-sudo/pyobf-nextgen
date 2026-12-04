#include "stage0_core.h"
#include "pyo_sha256.h"
#include "pyo_variant.h"

#include "vendor/blake2-reference/blake2.h"
#include "vendor/monocypher-4.0.3/monocypher.h"
#if !defined(_WIN32)
#include "sector_core.h"
#include "aot_runtime.h"
#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

#if defined(__ANDROID__)
#include "android_guard.h"
#include <zlib.h>
#include "xz_config.h"
#include <pthread.h>
#endif

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <io.h>
#else
#include <unistd.h>
#endif

#define PYO_STAGE0_MAX_READER ((size_t)512u * 1024u * 1024u)
/* Keep streaming buffers small enough for Android's constrained native stacks. */
#define PYO_STAGE0_IO_CHUNK ((size_t)64u * 1024u)
#define PYO_STAGE0_MAX_RESULT_VALUE ((size_t)1024u * 1024u)
#define PYO_STAGE0_GATE_CONTEXT_TAG "PYO-GATE-CTX-1"
#define PYO_STAGE0_V5_MAGIC_SIZE 14u
#define PYO_STAGE0_V5_FIXED_SIZE 40u
#define PYO_STAGE0_V5_DESCRIPTOR_SIZE 176u
#define PYO_STAGE0_V5_MAX_SECTIONS 5u
#define PYO_STAGE0_V5_HEADER_MAX \
    (PYO_STAGE0_V5_MAGIC_SIZE + PYO_STAGE0_V5_FIXED_SIZE + \
     PYO_STAGE0_V5_MAX_SECTIONS * PYO_STAGE0_V5_DESCRIPTOR_SIZE)
#define PYO_STAGE0_V6_MAGIC_SIZE 14u
#define PYO_STAGE0_V6_FIXED_SIZE 40u
#define PYO_STAGE0_V6_DESCRIPTOR_SIZE 192u
#define PYO_STAGE0_V6_MAX_SECTIONS 1024u
#define PYO_STAGE0_V6_REQUIRED_SECTIONS 4u
#define PYO_STAGE0_V6_CATALOG_HEADER_SIZE 40u
#define PYO_STAGE0_V6_CATALOG_ENTRY_SIZE 96u
#define PYO_STAGE0_V6_FUNCTION_ID_SIZE 16u
#define PYO_STAGE0_V6_MAX_FUNCTIONS (1024u * 1024u)
#define PYO_STAGE0_V6_BACKEND_AOT 1u
#define PYO_STAGE0_V6_BACKEND_CYTHON 2u
#define PYO_STAGE0_V6_BACKEND_VM 3u
#define PYO_STAGE0_V6_ABI_NONE 0u
#define PYO_STAGE0_V6_ABI_CP39 1u
#define PYO_STAGE0_V6_ABI_CP313 2u
#define PYO_STAGE0_V6_AOT_SECTION_KIND 5u
#define PYO_STAGE0_V6_CYTHON_SECTION_KIND 6u
#define PYO_STAGE0_V6_VM_SECTION_KIND 7u

#if defined(__ANDROID__)
static pthread_once_t pyo_stage0_xz_crc_once = PTHREAD_ONCE_INIT;

static void pyo_stage0_xz_crc_init(void)
{
    xz_crc32_init();
    xz_crc64_init();
}
#endif

#if !defined(_WIN32)
typedef int (*pyo_sector_open_file_fn)(
    const char *, uint64_t, uint64_t, const uint8_t[32], uint8_t, uint8_t,
    pyo_sector_reader **);
typedef int (*pyo_sector_read_fn)(
    pyo_sector_reader *, uint8_t, const uint8_t *, size_t,
    uint8_t **, size_t *, uint8_t *);
typedef int (*pyo_sector_exists_fn)(
    pyo_sector_reader *, uint8_t, const uint8_t *, size_t, uint8_t *);
typedef int (*pyo_sector_children_fn)(
    pyo_sector_reader *, uint8_t, const uint8_t *, size_t,
    uint8_t **, size_t *);
typedef int (*pyo_sector_execute_fn)(
    pyo_sector_reader *, const uint8_t *, size_t, const uint8_t *, size_t,
    uint8_t **, size_t *);
typedef int (*pyo_sector_ir_execute_fn)(
    const uint8_t *, size_t, const uint8_t *, size_t,
    uint8_t **, size_t *);
typedef int (*pyo_sector_acquire_bound_fn)(
    pyo_sector_reader *, const uint8_t *, size_t, const uint8_t *, size_t,
    pyo_sector_function_lease **);
typedef const uint8_t *(*pyo_sector_lease_bytes_fn)(
    const pyo_sector_function_lease *, size_t *);
typedef const uint8_t *(*pyo_sector_lease_function_id_fn)(
    const pyo_sector_function_lease *);
typedef uint8_t (*pyo_sector_lease_backend_fn)(
    const pyo_sector_function_lease *);
typedef const uint8_t *(*pyo_sector_lease_backend_binding_fn)(
    const pyo_sector_function_lease *);
typedef int (*pyo_sector_commit_bound_fn)(pyo_sector_function_lease *);
typedef void (*pyo_sector_release_bound_fn)(pyo_sector_function_lease *);
typedef void (*pyo_sector_free_fn)(uint8_t *, size_t);
typedef void (*pyo_sector_close_fn)(pyo_sector_reader *);
typedef uint32_t (*pyo_u32_fn)(void);
typedef int (*pyo_aot_open_fn)(
    const pyo_android_aot_open_config *, pyo_aot_context **);
typedef int (*pyo_aot_execute_bound_fn)(
    pyo_aot_context *, const uint8_t[16], const uint8_t *, size_t,
    const uint8_t *, size_t, const uint8_t *, size_t, uint8_t **, size_t *);
typedef int (*pyo_aot_close_fn)(pyo_aot_context *);
typedef void (*pyo_aot_free_fn)(uint8_t *, size_t);
typedef void *(*pyo_cython_init_fn)(void);
typedef int (*pyo_cython_open_fn)(const uint8_t *, size_t);
typedef int (*pyo_cython_execute_bound_fn)(
    const uint8_t[16], const uint8_t *, size_t, uint8_t **, size_t *);
typedef void (*pyo_cython_free_fn)(uint8_t *, size_t);
typedef int (*pyo_cython_close_fn)(void);
typedef int (*pyo_vm_execute_fn)(
    const uint8_t *, size_t, uint8_t *, size_t);
typedef void (*pyo_python_decref_fn)(void *);

enum pyo_gate_guard_stage {
    PYO_GATE_GUARD_STAGE_OPEN = 1,
    PYO_GATE_GUARD_STAGE_LEASE_ISSUE = 2,
    PYO_GATE_GUARD_STAGE_POST_SECTOR_ACQUIRE = 3,
    PYO_GATE_GUARD_STAGE_PRE_DISPATCH = 4,
    PYO_GATE_GUARD_STAGE_POST_DISPATCH = 5,
    PYO_GATE_GUARD_STAGE_PRE_RATCHET_COMMIT = 6
};

#define PYO_GATE_GUARD_COMPLETE_MASK ((uint8_t)0x3fu)
#define PYO_GATE_GUARD_LEASE_MASK ((uint8_t)0x03u)

typedef struct pyo_stage0_v6_island_runtime {
    uint8_t backend;
    uint8_t python_abi;
    uint8_t loaded;
    uint8_t owns_path;
    uint32_t section_ordinal;
    uint32_t function_start;
    uint32_t function_count;
    uint8_t island_id[16];
    uint8_t manifest_digest[32];
    uint8_t image_digest[32];
    char *path;
    void *handle;
    pyo_aot_context *aot_context;
    pyo_aot_execute_bound_fn aot_execute_bound;
    pyo_aot_close_fn aot_close;
    pyo_aot_free_fn aot_free;
    pyo_cython_open_fn cython_open;
    pyo_cython_execute_bound_fn cython_execute_bound;
    pyo_cython_free_fn cython_free;
    pyo_cython_close_fn cython_close;
    pyo_vm_execute_fn vm_execute;
    uint8_t cython_opened;
    uint32_t guard_diagnostics;
    uint64_t guard_generation;
} pyo_stage0_v6_island_runtime;

typedef struct pyo_stage0_v6_function_runtime {
    uint8_t function_id[PYO_STAGE0_V6_FUNCTION_ID_SIZE];
    uint32_t island_index;
} pyo_stage0_v6_function_runtime;

struct pyo_stage0_gate_context {
    void *sector_handle;
    void *aot_handle;
    void *cython_handle;
    pyo_sector_reader *sector_reader;
    pyo_sector_read_fn sector_read;
    pyo_sector_exists_fn sector_exists;
    pyo_sector_children_fn sector_children;
    pyo_sector_execute_fn sector_execute;
    pyo_sector_ir_execute_fn sector_ir_execute;
    pyo_sector_acquire_bound_fn sector_acquire_bound;
    pyo_sector_lease_bytes_fn sector_lease_program;
    pyo_sector_lease_bytes_fn sector_lease_module_binding;
    pyo_sector_lease_function_id_fn sector_lease_function_id;
    pyo_sector_lease_backend_fn sector_lease_backend;
    pyo_sector_lease_backend_binding_fn sector_lease_backend_binding;
    pyo_sector_commit_bound_fn sector_commit_bound;
    pyo_sector_release_bound_fn sector_release_bound;
    pyo_sector_free_fn sector_free;
    pyo_sector_close_fn sector_close;
    pyo_aot_context *aot_context;
    pyo_aot_execute_bound_fn aot_execute_bound;
    pyo_aot_close_fn aot_close;
    pyo_aot_free_fn aot_free;
    pyo_cython_open_fn cython_open;
    pyo_cython_execute_bound_fn cython_execute_bound;
    pyo_cython_free_fn cython_free;
    pyo_cython_close_fn cython_close;
    pyo_python_decref_fn python_decref;
    void *cython_module;
    pyo_sector_function_lease *active_aot_lease;
    pyo_sector_function_lease *active_cython_lease;
    pyo_sector_function_lease *active_vm_lease;
    uint8_t *aot_result;
    size_t aot_result_size;
    uint8_t *cython_result;
    size_t cython_result_size;
    uint8_t *vm_result;
    size_t vm_result_size;
    uint8_t token[32];
    uint8_t context_digest[32];
    uint8_t reader_digest[32];
    uint8_t sector_digest[32];
    uint8_t aot_file_digest[32];
    uint8_t aot_image_digest[32];
    uint8_t aot_manifest_digest[32];
    uint8_t cython_file_digest[32];
    uint8_t cython_image_digest[32];
    uint8_t cython_manifest_digest[32];
    uint8_t v6_catalog_digest[32];
    uint64_t reader_size;
    uint64_t sector_size;
    uint64_t aot_size;
    uint64_t cython_size;
    uint32_t variant_word;
    uint8_t target;
    uint8_t profile;
    uint8_t closed;
    uint8_t lease_live;
    uint8_t cython_opened;
    uint8_t lease[PYO_STAGE0_GATE_LEASE_SIZE];
    uint8_t gate_open_guard_digest[32];
    uint8_t guard_chain_digest[32];
    uint8_t lease_guard_digest[32];
    uint8_t guard_transaction_digest[32];
    uint8_t guard_stage_mask;
    uint8_t lease_guard_stage_mask;
    uint8_t guard_payload_kind;
    uint8_t guard_opened;
    uint8_t guard_active;
    uint8_t v6_mode;
    uint64_t guard_last_generation;
    uint32_t guard_diagnostics;
    uint32_t aot_guard_diagnostics;
    uint32_t aot_guard_mode;
    uint64_t aot_guard_generation;
    char *reader_path;
    char *sector_path;
    char *aot_path;
    char *cython_path;
    char *cache_root;
    pyo_stage0_v6_prefix_context *v6_prefix;
    pyo_stage0_v6_island_runtime *v6_islands;
    pyo_stage0_v6_function_runtime *v6_functions;
    uint32_t v6_island_count;
    uint32_t v6_function_count;
    uint32_t active_aot_island;
    uint32_t result_aot_island;
    uint32_t result_cython_island;
    uint32_t result_vm_island;
    uint8_t cython_import_lease[PYO_STAGE0_GATE_LEASE_SIZE];
    uint8_t cython_import_lease_live;
    uint32_t cython_import_island;
    uint8_t cython_import_module_digest[32];
    struct stat cython_import_identity;
    uint8_t owns_reader_path;
    uint8_t owns_sector_path;
    uint8_t owns_aot_path;
    uint8_t owns_cython_path;
#if defined(__ANDROID__)
    pyo_android_guard_integrity_context guard_integrity_context;
    pyo_android_guard_image guard_images[2];
#endif
};
#endif

static void put_u32(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void put_u64(uint8_t out[8], uint64_t value)
{
    out[0] = (uint8_t)(value >> 56);
    out[1] = (uint8_t)(value >> 48);
    out[2] = (uint8_t)(value >> 40);
    out[3] = (uint8_t)(value >> 32);
    out[4] = (uint8_t)(value >> 24);
    out[5] = (uint8_t)(value >> 16);
    out[6] = (uint8_t)(value >> 8);
    out[7] = (uint8_t)value;
}

static void put_u16(uint8_t out[2], size_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t get_u16(const uint8_t value[2])
{
    return (uint16_t)(((uint16_t)value[0] << 8) | (uint16_t)value[1]);
}

static uint32_t get_u32(const uint8_t value[4])
{
    return ((uint32_t)value[0] << 24) | ((uint32_t)value[1] << 16) |
           ((uint32_t)value[2] << 8) | (uint32_t)value[3];
}

static uint64_t get_u64(const uint8_t value[8])
{
    return ((uint64_t)value[0] << 56) | ((uint64_t)value[1] << 48) |
           ((uint64_t)value[2] << 40) | ((uint64_t)value[3] << 32) |
           ((uint64_t)value[4] << 24) | ((uint64_t)value[5] << 16) |
           ((uint64_t)value[6] << 8) | (uint64_t)value[7];
}

static int derive_main_key(uint8_t out[32], const uint8_t token[32],
                           uint8_t target, uint8_t profile,
                           const uint8_t marker[16], uint32_t variant_word)
{
    static const uint8_t label[] = "pyobfuscator-stage0-main";
    uint8_t target_profile[2] = {target, profile};
    uint8_t variant[4];
    uint8_t witness[4];
    blake2s_state state;
    put_u32(variant, variant_word);
    put_u32(witness, pyo_variant_witness(
        variant_word,
        0x53544730u ^ ((uint32_t)target << 8) ^ (uint32_t)profile
    ));
    if (blake2s_init_key(&state, 32u, token, 32u) != 0 ||
        blake2s_update(&state, label, sizeof(label)) != 0 ||
        (PYO_VARIANT_STAGE0_DIALECT & 1u ?
            (blake2s_update(&state, witness, sizeof(witness)) != 0 ||
             blake2s_update(&state, target_profile, sizeof(target_profile)) != 0 ||
             blake2s_update(&state, marker, 16u) != 0) :
            (blake2s_update(&state, target_profile, sizeof(target_profile)) != 0 ||
             blake2s_update(&state, marker, 16u) != 0 ||
             blake2s_update(&state, witness, sizeof(witness)) != 0)) ||
        blake2s_update(&state, variant, sizeof(variant)) != 0 ||
        blake2s_final(&state, out, 32u) != 0) {
        crypto_wipe(&state, sizeof(state));
        crypto_wipe(variant, sizeof(variant));
        crypto_wipe(witness, sizeof(witness));
        return 0;
    }
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(variant, sizeof(variant));
    crypto_wipe(witness, sizeof(witness));
    return 1;
}

static int main_ad(uint8_t out[50], uint8_t target, uint8_t profile,
                   const uint8_t marker[16], uint32_t variant_word)
{
    static const uint8_t label[] = "pyobfuscator-stage0-main-ad";
    uint8_t variant[4];
    uint8_t witness[4];
    if (sizeof(label) != 28u) return 0;
    memcpy(out, label, sizeof(label));
    out[28] = target;
    out[29] = profile;
    memcpy(out + 30, marker, 16u);
    put_u32(variant, variant_word);
    memcpy(out + 46, variant, sizeof(variant));
    put_u32(witness, pyo_variant_witness(
        variant_word,
        0x41443030u ^ ((uint32_t)target << 8) ^ (uint32_t)profile
    ));
    if (PYO_VARIANT_STAGE0_DIALECT & 2u) {
        out[46] ^= witness[0];
        out[47] ^= witness[1];
        out[48] ^= witness[2];
        out[49] ^= witness[3];
    } else {
        out[28] ^= witness[0];
        out[29] ^= witness[1];
        out[30] ^= witness[2];
        out[45] ^= witness[3];
    }
    crypto_wipe(variant, sizeof(variant));
    crypto_wipe(witness, sizeof(witness));
    return 1;
}

static int seek_input(FILE *handle, uint64_t offset)
{
#if defined(_WIN32)
    if (offset > (uint64_t)INT64_MAX) return 0;
    return _fseeki64(handle, (__int64)offset, SEEK_SET) == 0;
#else
    if (offset > (uint64_t)INT64_MAX) return 0;
    return fseeko(handle, (off_t)offset, SEEK_SET) == 0;
#endif
}

static int input_size(FILE *handle, uint64_t *size_out)
{
#if defined(_WIN32)
    __int64 size;
    if (!handle || !size_out || _fseeki64(handle, 0, SEEK_END) != 0) return 0;
    size = _ftelli64(handle);
    if (size < 0) return 0;
    *size_out = (uint64_t)size;
#else
    off_t size;
    if (!handle || !size_out || fseeko(handle, 0, SEEK_END) != 0) return 0;
    size = ftello(handle);
    if (size < (off_t)0) return 0;
    *size_out = (uint64_t)size;
#endif
    return 1;
}

static int read_exact(FILE *handle, uint8_t *buffer, size_t size,
                      blake2s_state *digest)
{
    size_t offset = 0;
    while (offset < size) {
        size_t want = size - offset;
        size_t got;
        if (want > PYO_STAGE0_IO_CHUNK) want = PYO_STAGE0_IO_CHUNK;
        got = fread(buffer + offset, 1u, want, handle);
        if (got != want) return 0;
        if (digest && blake2s_update(digest, buffer + offset, got) != 0) {
            return 0;
        }
        offset += got;
    }
    return 1;
}

static int flush_output(FILE *handle)
{
    if (fflush(handle) != 0) return 0;
#if defined(_WIN32)
    return _commit(_fileno(handle)) == 0;
#else
    return fsync(fileno(handle)) == 0;
#endif
}

static int atomic_replace(const char *temporary_path, const char *destination_path)
{
#if defined(_WIN32)
    return MoveFileExA(temporary_path, destination_path,
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
    return rename(temporary_path, destination_path) == 0;
#endif
}

int pyo_stage0_unlock_file(
    const char *source_path, uint64_t cipher_offset, uint64_t cipher_size,
    const char *destination_path,
    const uint8_t nonce[24], const uint8_t tag[16],
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    const uint8_t marker[16], uint32_t variant_word,
    const uint8_t expected_cipher_digest[32])
{
    FILE *source = NULL;
    FILE *output = NULL;
    uint8_t *cipher = NULL;
    uint8_t *plain = NULL;
    uint8_t key[32] = {0};
    uint8_t ad[50] = {0};
    uint8_t digest_value[32] = {0};
    blake2s_state digest = {0};
    char *temporary_path = NULL;
    size_t cipher_size_native;
    size_t destination_size;
    int digest_ready = 0;
    int result = -1;

    if (!source_path || !destination_path || !nonce || !tag ||
        !project_token || !marker || !expected_cipher_digest || !target ||
        !profile || variant_word != (uint32_t)PYO_VARIANT_WORD ||
        cipher_size > (uint64_t)SIZE_MAX || cipher_size > PYO_STAGE0_MAX_READER ||
        cipher_offset > UINT64_MAX - cipher_size) {
        return -1;
    }
    cipher_size_native = (size_t)cipher_size;
    destination_size = strlen(destination_path);
    if (!destination_size || destination_size > SIZE_MAX - 5u) return -1;
    temporary_path = (char *)malloc(destination_size + 5u);
    if (!temporary_path) return -1;
    memcpy(temporary_path, destination_path, destination_size);
    memcpy(temporary_path + destination_size, ".tmp", 5u);

    source = fopen(source_path, "rb");
    if (!source || !seek_input(source, cipher_offset)) goto cleanup;
    cipher = (uint8_t *)malloc(cipher_size_native ? cipher_size_native : 1u);
    if (!cipher) goto cleanup;
    if (blake2s_init(&digest, 32u) != 0) goto cleanup;
    digest_ready = 1;
    if (!read_exact(source, cipher, cipher_size_native, &digest) ||
        blake2s_final(&digest, digest_value, 32u) != 0) {
        goto cleanup;
    }
    if (crypto_verify32(digest_value, expected_cipher_digest) != 0) goto cleanup;
    if (!derive_main_key(key, project_token, target, profile, marker, variant_word) ||
        !main_ad(ad, target, profile, marker, variant_word)) {
        goto cleanup;
    }
    plain = (uint8_t *)malloc(cipher_size_native ? cipher_size_native : 1u);
    if (!plain || crypto_aead_unlock(plain, tag, key, nonce, ad, sizeof(ad),
                                     cipher, cipher_size_native) != 0) {
        goto cleanup;
    }
    output = fopen(temporary_path, "wb");
    if (!output || (cipher_size_native &&
                    fwrite(plain, 1u, cipher_size_native, output) != cipher_size_native) ||
        !flush_output(output)) {
        if (output) fclose(output);
        output = NULL;
        goto cleanup;
    }
    if (fclose(output) != 0) {
        output = NULL;
        goto cleanup;
    }
    output = NULL;
    if (!atomic_replace(temporary_path, destination_path)) goto cleanup;
    result = 0;

cleanup:
    if (digest_ready) crypto_wipe(&digest, sizeof(digest));
    if (source) fclose(source);
    if (output) fclose(output);
    if (result != 0 && temporary_path) remove(temporary_path);
    if (cipher) {
        crypto_wipe(cipher, cipher_size_native);
        free(cipher);
    }
    if (plain) {
        crypto_wipe(plain, cipher_size_native);
        free(plain);
    }
    crypto_wipe(key, sizeof(key));
    crypto_wipe(ad, sizeof(ad));
    crypto_wipe(digest_value, sizeof(digest_value));
    if (temporary_path) free(temporary_path);
    return result;
}

static int derive_v5_section_key(
    uint8_t out[32], const uint8_t token[32], uint8_t kind, uint32_t ordinal,
    uint8_t target, uint8_t profile, uint32_t variant_word,
    const uint8_t marker[16])
{
    static const uint8_t label[] = "pyobfuscator-native-prefix-v5-section-key";
    uint8_t ordinal_bytes[4];
    uint8_t variant_bytes[4];
    uint8_t target_profile[2] = {target, profile};
    blake2s_state state;
    int ok = 0;
    put_u32(ordinal_bytes, ordinal);
    put_u32(variant_bytes, variant_word);
    if (blake2s_init_key(&state, 32u, token, 32u) == 0 &&
        blake2s_update(&state, label, sizeof(label)) == 0 &&
        blake2s_update(&state, &kind, 1u) == 0 &&
        blake2s_update(&state, ordinal_bytes, sizeof(ordinal_bytes)) == 0 &&
        blake2s_update(&state, target_profile, sizeof(target_profile)) == 0 &&
        blake2s_update(&state, variant_bytes, sizeof(variant_bytes)) == 0 &&
        blake2s_update(&state, marker, 16u) == 0 &&
        blake2s_final(&state, out, 32u) == 0) {
        ok = 1;
    }
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(ordinal_bytes, sizeof(ordinal_bytes));
    crypto_wipe(variant_bytes, sizeof(variant_bytes));
    crypto_wipe(target_profile, sizeof(target_profile));
    return ok;
}

static int derive_v5_header_key(
    uint8_t out[32], const uint8_t token[32], uint8_t target,
    uint8_t profile, uint32_t variant_word, const uint8_t marker[16])
{
    static const uint8_t label[] = "pyobfuscator-native-prefix-v5-header-key";
    uint8_t target_profile[2] = {target, profile};
    uint8_t variant_bytes[4];
    blake2s_state state;
    int ok = 0;
    put_u32(variant_bytes, variant_word);
    if (blake2s_init_key(&state, 32u, token, 32u) == 0 &&
        blake2s_update(&state, label, sizeof(label)) == 0 &&
        blake2s_update(&state, target_profile, sizeof(target_profile)) == 0 &&
        blake2s_update(&state, variant_bytes, sizeof(variant_bytes)) == 0 &&
        blake2s_update(&state, marker, 16u) == 0 &&
        blake2s_final(&state, out, 32u) == 0) {
        ok = 1;
    }
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(target_profile, sizeof(target_profile));
    crypto_wipe(variant_bytes, sizeof(variant_bytes));
    return ok;
}

static int v5_section_ad(
    uint8_t *out, size_t out_size, size_t *used_out,
    uint8_t kind, uint8_t flags, uint8_t codec, uint32_t ordinal,
    uint64_t raw_size, uint64_t packed_size,
    const uint8_t raw_digest[32], const uint8_t packed_digest[32],
    uint8_t target, uint8_t profile, uint32_t variant_word,
    const uint8_t marker[16])
{
    static const uint8_t label[] = "pyobfuscator-native-prefix-v5-section-ad";
    uint8_t ordinal_bytes[4];
    uint8_t raw_bytes[8];
    uint8_t packed_bytes[8];
    uint8_t variant_bytes[4];
    size_t at = 0u;
    if (!out || !used_out || !raw_digest || !packed_digest || !marker ||
        out_size < sizeof(label) + 3u + 4u + 8u + 8u + 32u + 32u +
                   2u + 4u + 16u) return 0;
    put_u32(ordinal_bytes, ordinal);
    put_u64(raw_bytes, raw_size);
    put_u64(packed_bytes, packed_size);
    put_u32(variant_bytes, variant_word);
    memcpy(out + at, label, sizeof(label)); at += sizeof(label);
    out[at++] = kind;
    out[at++] = flags;
    out[at++] = codec;
    memcpy(out + at, ordinal_bytes, sizeof(ordinal_bytes)); at += sizeof(ordinal_bytes);
    memcpy(out + at, raw_bytes, sizeof(raw_bytes)); at += sizeof(raw_bytes);
    memcpy(out + at, packed_bytes, sizeof(packed_bytes)); at += sizeof(packed_bytes);
    memcpy(out + at, raw_digest, 32u); at += 32u;
    memcpy(out + at, packed_digest, 32u); at += 32u;
    out[at++] = target;
    out[at++] = profile;
    memcpy(out + at, variant_bytes, sizeof(variant_bytes)); at += sizeof(variant_bytes);
    memcpy(out + at, marker, 16u); at += 16u;
    crypto_wipe(ordinal_bytes, sizeof(ordinal_bytes));
    crypto_wipe(raw_bytes, sizeof(raw_bytes));
    crypto_wipe(packed_bytes, sizeof(packed_bytes));
    crypto_wipe(variant_bytes, sizeof(variant_bytes));
    *used_out = at;
    return 1;
}

static int derive_v6_section_key(
    uint8_t out[32], const uint8_t token[32], uint8_t kind, uint32_t ordinal,
    const uint8_t island_id[16], uint8_t target, uint8_t profile,
    uint32_t variant_word, const uint8_t marker[16])
{
    static const uint8_t label[] =
        "pyobfuscator-native-prefix-v6-section-key";
    uint8_t ordinal_bytes[4];
    uint8_t variant_bytes[4];
    uint8_t target_profile[2] = {target, profile};
    blake2s_state state;
    int ok = 0;
    if (!out || !token || !island_id || !marker) return 0;
    put_u32(ordinal_bytes, ordinal);
    put_u32(variant_bytes, variant_word);
    if (blake2s_init_key(&state, 32u, token, 32u) == 0 &&
        blake2s_update(&state, label, sizeof(label)) == 0 &&
        blake2s_update(&state, &kind, 1u) == 0 &&
        blake2s_update(&state, ordinal_bytes, sizeof(ordinal_bytes)) == 0 &&
        blake2s_update(&state, island_id, 16u) == 0 &&
        blake2s_update(&state, target_profile, sizeof(target_profile)) == 0 &&
        blake2s_update(&state, variant_bytes, sizeof(variant_bytes)) == 0 &&
        blake2s_update(&state, marker, 16u) == 0 &&
        blake2s_final(&state, out, 32u) == 0) {
        ok = 1;
    }
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(ordinal_bytes, sizeof(ordinal_bytes));
    crypto_wipe(variant_bytes, sizeof(variant_bytes));
    crypto_wipe(target_profile, sizeof(target_profile));
    return ok;
}

static int derive_v6_header_key(
    uint8_t out[32], const uint8_t token[32], uint8_t target,
    uint8_t profile, uint32_t variant_word, const uint8_t marker[16])
{
    static const uint8_t label[] =
        "pyobfuscator-native-prefix-v6-header-key";
    uint8_t target_profile[2] = {target, profile};
    uint8_t variant_bytes[4];
    blake2s_state state;
    int ok = 0;
    if (!out || !token || !marker) return 0;
    put_u32(variant_bytes, variant_word);
    if (blake2s_init_key(&state, 32u, token, 32u) == 0 &&
        blake2s_update(&state, label, sizeof(label)) == 0 &&
        blake2s_update(&state, target_profile, sizeof(target_profile)) == 0 &&
        blake2s_update(&state, variant_bytes, sizeof(variant_bytes)) == 0 &&
        blake2s_update(&state, marker, 16u) == 0 &&
        blake2s_final(&state, out, 32u) == 0) {
        ok = 1;
    }
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(target_profile, sizeof(target_profile));
    crypto_wipe(variant_bytes, sizeof(variant_bytes));
    return ok;
}

static int v6_section_ad(
    uint8_t *out, size_t out_size, size_t *used_out,
    uint8_t kind, uint8_t flags, uint8_t codec, uint32_t ordinal,
    const uint8_t island_id[16], uint64_t raw_size, uint64_t packed_size,
    const uint8_t raw_digest[32], const uint8_t packed_digest[32],
    uint8_t target, uint8_t profile, uint32_t variant_word,
    const uint8_t marker[16])
{
    static const uint8_t label[] =
        "pyobfuscator-native-prefix-v6-section-ad";
    uint8_t ordinal_bytes[4];
    uint8_t raw_bytes[8];
    uint8_t packed_bytes[8];
    uint8_t variant_bytes[4];
    size_t at = 0u;
    if (!out || !used_out || !island_id || !raw_digest || !packed_digest ||
        !marker || out_size < sizeof(label) + 3u + 4u + 16u + 8u + 8u +
                                  32u + 32u + 2u + 4u + 16u) {
        return 0;
    }
    put_u32(ordinal_bytes, ordinal);
    put_u64(raw_bytes, raw_size);
    put_u64(packed_bytes, packed_size);
    put_u32(variant_bytes, variant_word);
    memcpy(out + at, label, sizeof(label)); at += sizeof(label);
    out[at++] = kind;
    out[at++] = flags;
    out[at++] = codec;
    memcpy(out + at, ordinal_bytes, sizeof(ordinal_bytes)); at += sizeof(ordinal_bytes);
    memcpy(out + at, island_id, 16u); at += 16u;
    memcpy(out + at, raw_bytes, sizeof(raw_bytes)); at += sizeof(raw_bytes);
    memcpy(out + at, packed_bytes, sizeof(packed_bytes)); at += sizeof(packed_bytes);
    memcpy(out + at, raw_digest, 32u); at += 32u;
    memcpy(out + at, packed_digest, 32u); at += 32u;
    out[at++] = target;
    out[at++] = profile;
    memcpy(out + at, variant_bytes, sizeof(variant_bytes)); at += sizeof(variant_bytes);
    memcpy(out + at, marker, 16u); at += 16u;
    crypto_wipe(ordinal_bytes, sizeof(ordinal_bytes));
    crypto_wipe(raw_bytes, sizeof(raw_bytes));
    crypto_wipe(packed_bytes, sizeof(packed_bytes));
    crypto_wipe(variant_bytes, sizeof(variant_bytes));
    *used_out = at;
    return 1;
}

static int digest_bytes(const uint8_t *data, size_t size, uint8_t out[32])
{
    blake2s_state state;
    int ok = 0;
    if ((!data && size) || !out) return 0;
    if (blake2s_init(&state, 32u) == 0 &&
        (!size || blake2s_update(&state, data, size) == 0) &&
        blake2s_final(&state, out, 32u) == 0) {
        ok = 1;
    }
    crypto_wipe(&state, sizeof(state));
    return ok;
}

static int decode_v5_section(
    uint8_t codec, const uint8_t *packed, size_t packed_size,
    uint8_t *plain, size_t raw_size)
{
    if ((!packed && packed_size) || (!plain && raw_size)) return 0;
    if (codec == 0u) {
        if (raw_size != packed_size) return 0;
        if (raw_size) memcpy(plain, packed, raw_size);
        return 1;
    }
    if (codec == 2u) {
#if defined(__ANDROID__)
        struct xz_buf stream;
        struct xz_dec *decoder = NULL;
        enum xz_ret status = XZ_DATA_ERROR;
        int ok = 0;
        if (pthread_once(&pyo_stage0_xz_crc_once, pyo_stage0_xz_crc_init) != 0) {
            return 0;
        }
        decoder = xz_dec_init(XZ_DYNALLOC, 8u * 1024u * 1024u);
        if (!decoder) return 0;
        memset(&stream, 0, sizeof(stream));
        stream.in = packed;
        stream.in_size = packed_size;
        stream.out = plain;
        stream.out_size = raw_size;
        do {
            size_t in_before = stream.in_pos;
            size_t out_before = stream.out_pos;
            status = xz_dec_run(decoder, &stream);
            if (status == XZ_STREAM_END) {
                ok = stream.in_pos == stream.in_size &&
                     stream.out_pos == stream.out_size;
                break;
            }
            if (status != XZ_OK ||
                (stream.in_pos == in_before && stream.out_pos == out_before)) {
                break;
            }
        } while (stream.in_pos < stream.in_size ||
                 stream.out_pos < stream.out_size);
        xz_dec_end(decoder);
        return ok;
#else
        return 0;
#endif
    }
    if (codec != 1u) return 0;
#if defined(__ANDROID__)
    {
        z_stream stream;
        int status;
        int end_status;
        int ok = 0;
        if (packed_size > (size_t)UINT_MAX || raw_size > (size_t)UINT_MAX) {
            return 0;
        }
        memset(&stream, 0, sizeof(stream));
        stream.next_in = (Bytef *)packed;
        stream.avail_in = (uInt)packed_size;
        stream.next_out = plain;
        stream.avail_out = (uInt)raw_size;
        status = inflateInit2(&stream, -15);
        if (status != Z_OK) return 0;
        status = inflate(&stream, Z_FINISH);
        if (status == Z_STREAM_END && stream.avail_in == 0u &&
            stream.total_in == packed_size && stream.total_out == raw_size) {
            ok = 1;
        }
        end_status = inflateEnd(&stream);
        memset(&stream, 0, sizeof(stream));
        return ok && end_status == Z_OK;
    }
#else
    return 0;
#endif
}

static int unlock_v5_section_descriptor_file(
    const char *source_path, uint64_t cipher_offset, uint64_t cipher_size,
    const char *destination_path,
    uint8_t kind, uint8_t flags, uint8_t codec, uint32_t ordinal,
    uint64_t raw_size, uint64_t packed_size,
    const uint8_t raw_digest[32], const uint8_t packed_digest[32],
    const uint8_t cipher_digest[32], const uint8_t nonce[24],
    const uint8_t tag[16], const uint8_t project_token[32],
    uint8_t target, uint8_t profile, const uint8_t marker[16],
    uint32_t variant_word)
{
    FILE *source = NULL;
    FILE *output = NULL;
    uint8_t *cipher = NULL;
    uint8_t *packed = NULL;
    uint8_t *plain = NULL;
    uint8_t key[32] = {0};
    uint8_t ad[160] = {0};
    uint8_t digest_value[32] = {0};
    blake2s_state cipher_state = {0};
    char *temporary_path = NULL;
    size_t cipher_size_native;
    size_t packed_size_native;
    size_t raw_size_native;
    size_t destination_size;
    size_t ad_size = 0u;
    int cipher_state_ready = 0;
    int result = -1;
    uint8_t expected_flags;

    expected_flags = (kind == 2u || kind == 3u) ? 1u : 0u;
    if (!source_path || !destination_path || !raw_digest || !packed_digest ||
        !cipher_digest || !nonce || !tag || !project_token || !marker ||
        kind < 2u || kind > 5u || flags != expected_flags ||
        ordinal > 4u || codec > 2u || !target || !profile ||
        variant_word != (uint32_t)PYO_VARIANT_WORD || !raw_size || !packed_size ||
        cipher_size != packed_size || cipher_size > (uint64_t)SIZE_MAX ||
        packed_size > (uint64_t)SIZE_MAX || raw_size > (uint64_t)SIZE_MAX ||
        cipher_size > PYO_STAGE0_MAX_READER || raw_size > PYO_STAGE0_MAX_READER ||
        cipher_offset > UINT64_MAX - cipher_size) {
        return -1;
    }
    cipher_size_native = (size_t)cipher_size;
    packed_size_native = (size_t)packed_size;
    raw_size_native = (size_t)raw_size;
    destination_size = strlen(destination_path);
    if (!destination_size || destination_size > SIZE_MAX - 5u) return -1;
    temporary_path = (char *)malloc(destination_size + 5u);
    if (!temporary_path) return -1;
    memcpy(temporary_path, destination_path, destination_size);
    memcpy(temporary_path + destination_size, ".tmp", 5u);

    source = fopen(source_path, "rb");
    if (!source || !seek_input(source, cipher_offset)) goto cleanup;
    cipher = (uint8_t *)malloc(cipher_size_native);
    packed = (uint8_t *)malloc(packed_size_native);
    plain = (uint8_t *)malloc(raw_size_native);
    if (!cipher || !packed || !plain || blake2s_init(&cipher_state, 32u) != 0) {
        goto cleanup;
    }
    cipher_state_ready = 1;
    if (!read_exact(source, cipher, cipher_size_native, &cipher_state) ||
        blake2s_final(&cipher_state, digest_value, 32u) != 0 ||
        crypto_verify32(digest_value, cipher_digest) != 0 ||
        !derive_v5_section_key(
            key, project_token, kind, ordinal, target, profile, variant_word,
            marker) ||
        !v5_section_ad(
            ad, sizeof(ad), &ad_size, kind, flags, codec, ordinal, raw_size,
            packed_size, raw_digest, packed_digest, target, profile,
            variant_word, marker) ||
        crypto_aead_unlock(packed, tag, key, nonce, ad, ad_size,
                           cipher, cipher_size_native) != 0 ||
        !digest_bytes(packed, packed_size_native, digest_value) ||
        crypto_verify32(digest_value, packed_digest) != 0 ||
        !decode_v5_section(codec, packed, packed_size_native, plain, raw_size_native) ||
        !digest_bytes(plain, raw_size_native, digest_value) ||
        crypto_verify32(digest_value, raw_digest) != 0) {
        goto cleanup;
    }
    output = fopen(temporary_path, "wb");
    if (!output || fwrite(plain, 1u, raw_size_native, output) != raw_size_native ||
        !flush_output(output)) {
        if (output) fclose(output);
        output = NULL;
        goto cleanup;
    }
    if (fclose(output) != 0) {
        output = NULL;
        goto cleanup;
    }
    output = NULL;
#if !defined(_WIN32)
    if (chmod(
            temporary_path,
            kind == 3u ? S_IRUSR : (S_IRUSR | S_IXUSR)) != 0) {
        goto cleanup;
    }
#endif
    if (!atomic_replace(temporary_path, destination_path)) goto cleanup;
    result = 0;

cleanup:
    if (cipher_state_ready) crypto_wipe(&cipher_state, sizeof(cipher_state));
    if (source) fclose(source);
    if (output) fclose(output);
    if (result != 0 && temporary_path) remove(temporary_path);
    if (cipher) {
        crypto_wipe(cipher, cipher_size_native);
        free(cipher);
    }
    if (packed) {
        crypto_wipe(packed, packed_size_native);
        free(packed);
    }
    if (plain) {
        crypto_wipe(plain, raw_size_native);
        free(plain);
    }
    crypto_wipe(key, sizeof(key));
    crypto_wipe(ad, sizeof(ad));
    crypto_wipe(digest_value, sizeof(digest_value));
    if (temporary_path) free(temporary_path);
    return result;
}

typedef struct pyo_stage0_v5_section {
    uint8_t kind;
    uint8_t flags;
    uint8_t codec;
    uint32_t ordinal;
    uint64_t offset;
    uint64_t raw_size;
    uint64_t packed_size;
    uint64_t cipher_size;
    uint8_t raw_digest[32];
    uint8_t packed_digest[32];
    uint8_t cipher_digest[32];
    uint8_t nonce[24];
    uint8_t tag[16];
} pyo_stage0_v5_section;

typedef struct pyo_stage0_v5_prefix {
    uint8_t marker[16];
    uint16_t section_count;
    pyo_stage0_v5_section sections[PYO_STAGE0_V5_MAX_SECTIONS];
} pyo_stage0_v5_prefix;

static int v5_digest_stream(
    FILE *source, uint64_t offset, uint64_t size,
    uint8_t digest_value[32])
{
    uint8_t buffer[PYO_STAGE0_IO_CHUNK];
    blake2s_state state;
    uint64_t remaining = size;
    int ok = 0;
    if (!source || !digest_value || !seek_input(source, offset) ||
        blake2s_init(&state, 32u) != 0) {
        return 0;
    }
    while (remaining) {
        size_t want = remaining > (uint64_t)sizeof(buffer)
            ? sizeof(buffer) : (size_t)remaining;
        if (!read_exact(source, buffer, want, &state)) goto cleanup;
        remaining -= want;
    }
    if (blake2s_final(&state, digest_value, 32u) == 0) ok = 1;

cleanup:
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(buffer, sizeof(buffer));
    return ok;
}

static int v5_parse_prefix(
    const char *source_path, uint64_t prefix_offset,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, pyo_stage0_v5_prefix *prefix_out)
{
    static const uint8_t magic[PYO_STAGE0_V5_MAGIC_SIZE] = {
        'P', 'Y', 'O', '_', 'N', 'A', 'T', 'I', 'V', 'E', '_', 'V', '5', 0
    };
    static const uint8_t header_label[] =
        "pyobfuscator-native-prefix-v5-header-tag";
    uint8_t header[PYO_STAGE0_V5_HEADER_MAX];
    uint8_t header_tag[16] = {0};
    uint8_t calculated_header_tag[16] = {0};
    uint8_t header_key[32] = {0};
    uint8_t digest_value[32] = {0};
    uint8_t zero_nonce[24] = {0};
    uint8_t zero_tag[16] = {0};
    FILE *source = NULL;
    blake2s_state header_state;
    uint64_t source_size = 0u;
    uint64_t total_size;
    uint64_t expected_offset;
    uint64_t payload_size;
    uint64_t remaining;
    uint64_t descriptor_end;
    uint64_t header_size;
    uint32_t declared_variant;
    uint16_t section_count;
    uint16_t descriptor_size;
    uint8_t *fixed;
    uint8_t *marker;
    uint8_t *descriptor;
    uint8_t previous_kind = 0u;
    size_t index;
    int header_state_ready = 0;
    int result = 0;

    if (!source_path || !project_token || !prefix_out || target != 2u || !profile ||
        variant_word != (uint32_t)PYO_VARIANT_WORD) {
        return 0;
    }
    memset(prefix_out, 0, sizeof(*prefix_out));
    source = fopen(source_path, "rb");
    if (!source || !input_size(source, &source_size) ||
        prefix_offset > source_size ||
        source_size - prefix_offset < PYO_STAGE0_V5_MAGIC_SIZE +
                                      PYO_STAGE0_V5_FIXED_SIZE ||
        !seek_input(source, prefix_offset) ||
        !read_exact(source, header,
                    PYO_STAGE0_V5_MAGIC_SIZE + PYO_STAGE0_V5_FIXED_SIZE,
                    NULL) ||
        memcmp(header, magic, sizeof(magic)) != 0) {
        goto cleanup;
    }
    fixed = header + PYO_STAGE0_V5_MAGIC_SIZE;
    section_count = get_u16(fixed + 24u);
    descriptor_size = get_u16(fixed + 26u);
    header_size = (uint64_t)get_u32(fixed + 28u);
    total_size = get_u64(fixed + 32u);
    declared_variant = get_u32(fixed + 4u);
    marker = fixed + 8u;
    descriptor_end = PYO_STAGE0_V5_MAGIC_SIZE + PYO_STAGE0_V5_FIXED_SIZE +
                     (uint64_t)section_count * PYO_STAGE0_V5_DESCRIPTOR_SIZE;
    if (fixed[0] != 5u || fixed[1] != target || fixed[2] != profile ||
        fixed[3] != 0u || declared_variant != variant_word ||
        section_count < 3u || section_count > PYO_STAGE0_V5_MAX_SECTIONS ||
        descriptor_size != PYO_STAGE0_V5_DESCRIPTOR_SIZE ||
        header_size != descriptor_end + 16u || total_size < header_size ||
        total_size > source_size - prefix_offset ||
        descriptor_end > sizeof(header) ||
        !seek_input(source, prefix_offset) ||
        !read_exact(source, header, (size_t)descriptor_end, NULL) ||
        !read_exact(source, header_tag, sizeof(header_tag), NULL)) {
        goto cleanup;
    }

    expected_offset = header_size;
    for (index = 0u; index < section_count; ++index) {
        pyo_stage0_v5_section *section = &prefix_out->sections[index];
        uint8_t expected_flags;
        descriptor = header + PYO_STAGE0_V5_MAGIC_SIZE +
                     PYO_STAGE0_V5_FIXED_SIZE +
                     index * PYO_STAGE0_V5_DESCRIPTOR_SIZE;
        section->kind = descriptor[0];
        section->flags = descriptor[1];
        section->codec = descriptor[2];
        section->ordinal = get_u32(descriptor + 4u);
        section->offset = get_u64(descriptor + 8u);
        section->raw_size = get_u64(descriptor + 16u);
        section->packed_size = get_u64(descriptor + 24u);
        section->cipher_size = get_u64(descriptor + 32u);
        memcpy(section->raw_digest, descriptor + 40u, sizeof(section->raw_digest));
        memcpy(section->packed_digest, descriptor + 72u, sizeof(section->packed_digest));
        memcpy(section->cipher_digest, descriptor + 104u, sizeof(section->cipher_digest));
        memcpy(section->nonce, descriptor + 136u, sizeof(section->nonce));
        memcpy(section->tag, descriptor + 160u, sizeof(section->tag));
        expected_flags = section->kind <= 3u ? 1u : 0u;
        if (section->kind == 1u) expected_flags |= 2u;
        if (section->kind < 1u || section->kind > 5u ||
            section->kind <= previous_kind ||
            (index < 3u && section->kind != (uint8_t)(index + 1u)) ||
            section->flags != expected_flags || section->codec > 2u ||
            descriptor[3] != 0u || section->ordinal != (uint32_t)index ||
            section->offset != expected_offset || !section->raw_size ||
            !section->packed_size || !section->cipher_size ||
            section->raw_size > PYO_STAGE0_MAX_READER ||
            section->packed_size > PYO_STAGE0_MAX_READER ||
            section->cipher_size > PYO_STAGE0_MAX_READER ||
            section->offset > total_size ||
            section->cipher_size > total_size - section->offset) {
            goto cleanup;
        }
        if (section->kind == 1u) {
            if (section->codec != 0u ||
                section->raw_size != section->packed_size ||
                section->packed_size != section->cipher_size ||
                crypto_verify32(section->raw_digest, section->packed_digest) != 0 ||
                crypto_verify32(section->packed_digest, section->cipher_digest) != 0 ||
                crypto_verify32(section->nonce, zero_nonce) != 0 ||
                crypto_verify16(section->tag, zero_tag) != 0) {
                goto cleanup;
            }
        } else if (section->cipher_size != section->packed_size) {
            goto cleanup;
        }
        if (section->cipher_size > UINT64_MAX - expected_offset) goto cleanup;
        expected_offset += section->cipher_size;
        previous_kind = section->kind;
    }
    if (prefix_out->sections[0].kind != 1u ||
        prefix_out->sections[1].kind != 2u ||
        prefix_out->sections[2].kind != 3u || expected_offset != total_size) {
        goto cleanup;
    }

    if (!derive_v5_header_key(
            header_key, project_token, target, profile, variant_word, marker) ||
        blake2s_init_key(&header_state, 16u, header_key, sizeof(header_key)) != 0 ||
        blake2s_update(&header_state, header_label, sizeof(header_label)) != 0 ||
        blake2s_update(&header_state, header, (size_t)descriptor_end) != 0) {
        goto cleanup;
    }
    header_state_ready = 1;
    payload_size = total_size - header_size;
    remaining = payload_size;
    if (!seek_input(source, prefix_offset + header_size)) goto cleanup;
    while (remaining) {
        uint8_t buffer[PYO_STAGE0_IO_CHUNK];
        size_t want = remaining > (uint64_t)sizeof(buffer)
            ? sizeof(buffer) : (size_t)remaining;
        if (!read_exact(source, buffer, want, &header_state)) {
            crypto_wipe(buffer, sizeof(buffer));
            goto cleanup;
        }
        crypto_wipe(buffer, sizeof(buffer));
        remaining -= want;
    }
    if (blake2s_final(&header_state, calculated_header_tag, 16u) != 0 ||
        crypto_verify16(header_tag, calculated_header_tag) != 0) {
        goto cleanup;
    }
    crypto_wipe(&header_state, sizeof(header_state));
    header_state_ready = 0;

    for (index = 0u; index < section_count; ++index) {
        pyo_stage0_v5_section *section = &prefix_out->sections[index];
        if (section->offset > UINT64_MAX - prefix_offset ||
            !v5_digest_stream(source, prefix_offset + section->offset,
                              section->cipher_size, digest_value) ||
            crypto_verify32(digest_value, section->cipher_digest) != 0) {
            goto cleanup;
        }
    }
    memcpy(prefix_out->marker, marker, sizeof(prefix_out->marker));
    prefix_out->section_count = section_count;
    result = 1;

cleanup:
    if (header_state_ready) crypto_wipe(&header_state, sizeof(header_state));
    if (source) fclose(source);
    crypto_wipe(header, sizeof(header));
    crypto_wipe(header_tag, sizeof(header_tag));
    crypto_wipe(calculated_header_tag, sizeof(calculated_header_tag));
    crypto_wipe(header_key, sizeof(header_key));
    crypto_wipe(digest_value, sizeof(digest_value));
    crypto_wipe(zero_nonce, sizeof(zero_nonce));
    crypto_wipe(zero_tag, sizeof(zero_tag));
    if (!result) crypto_wipe(prefix_out, sizeof(*prefix_out));
    return result;
}

static const pyo_stage0_v5_section *v5_find_section(
    const pyo_stage0_v5_prefix *prefix, uint8_t kind)
{
    size_t index;
    if (!prefix || kind < 1u || kind > 5u) return NULL;
    for (index = 0u; index < prefix->section_count; ++index) {
        if (prefix->sections[index].kind == kind) return &prefix->sections[index];
    }
    return NULL;
}

PYO_STAGE0_API int pyo_stage0_unlock_v5_prefix_section_file(
    const char *source_path, uint64_t prefix_offset,
    const char *destination_path, uint8_t requested_kind,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint64_t *raw_size_out)
{
    pyo_stage0_v5_prefix prefix;
    const pyo_stage0_v5_section *requested;
    int result = -1;

    if (raw_size_out) *raw_size_out = 0u;
    if (!source_path || !destination_path || !project_token || !raw_size_out ||
        requested_kind < 2u || requested_kind > 5u ||
        !v5_parse_prefix(
            source_path, prefix_offset, project_token, target, profile,
            variant_word, &prefix)) {
        return -1;
    }
    requested = v5_find_section(&prefix, requested_kind);
    if (!requested) {
        result = (requested_kind == 4u || requested_kind == 5u) ? 1 : -1;
        goto cleanup;
    }
    if (requested->offset > UINT64_MAX - prefix_offset ||
        unlock_v5_section_descriptor_file(
            source_path, prefix_offset + requested->offset,
            requested->cipher_size, destination_path, requested->kind,
            requested->flags, requested->codec, requested->ordinal,
            requested->raw_size, requested->packed_size, requested->raw_digest,
            requested->packed_digest, requested->cipher_digest,
            requested->nonce, requested->tag, project_token, target, profile,
            prefix.marker, variant_word) != 0) {
        goto cleanup;
    }
    *raw_size_out = requested->raw_size;
    result = 0;

cleanup:
    crypto_wipe(&prefix, sizeof(prefix));
    return result;
}

typedef struct pyo_stage0_v6_section {
    uint8_t kind;
    uint8_t flags;
    uint8_t codec;
    uint32_t ordinal;
    uint64_t offset;
    uint64_t raw_size;
    uint64_t packed_size;
    uint64_t cipher_size;
    uint8_t raw_digest[32];
    uint8_t packed_digest[32];
    uint8_t cipher_digest[32];
    uint8_t nonce[24];
    uint8_t tag[16];
    uint8_t island_id[16];
} pyo_stage0_v6_section;

struct pyo_stage0_v6_prefix_context {
    char *source_path;
    uint64_t prefix_offset;
    uint64_t total_size;
    uint8_t token[32];
    uint8_t marker[16];
    uint32_t variant_word;
    uint32_t section_count;
    uint8_t target;
    uint8_t profile;
    pyo_stage0_v6_section *sections;
};

static int v6_is_zero(const uint8_t *value, size_t size)
{
    uint8_t difference = 0u;
    size_t index;
    if (!value) return 0;
    for (index = 0u; index < size; ++index) difference |= value[index];
    return difference == 0u;
}

static int v6_parse_prefix(
    const char *source_path, uint64_t prefix_offset,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, pyo_stage0_v6_prefix_context **context_out)
{
    static const uint8_t magic[PYO_STAGE0_V6_MAGIC_SIZE] = {
        'P', 'Y', 'O', '_', 'N', 'A', 'T', 'I', 'V', 'E', '_', 'V', '6', 0
    };
    static const uint8_t header_label[] =
        "pyobfuscator-native-prefix-v6-header-tag";
    pyo_stage0_v6_prefix_context *context = NULL;
    FILE *source = NULL;
    uint8_t fixed_header[PYO_STAGE0_V6_MAGIC_SIZE + PYO_STAGE0_V6_FIXED_SIZE];
    uint8_t *authenticated_header = NULL;
    uint8_t header_tag[16] = {0};
    uint8_t calculated_header_tag[16] = {0};
    uint8_t header_key[32] = {0};
    uint8_t digest_value[32] = {0};
    uint8_t *fixed;
    uint8_t *descriptor;
    blake2s_state header_state;
    uint64_t source_size = 0u;
    uint64_t header_size;
    uint64_t total_size;
    uint64_t descriptor_end;
    uint64_t expected_offset;
    uint64_t remaining;
    uint16_t section_count;
    uint16_t descriptor_size;
    uint32_t declared_variant;
    size_t index;
    int header_state_ready = 0;
    int result = 0;

    if (context_out) *context_out = NULL;
    if (!source_path || !project_token || !context_out ||
        (target != 2u && target != 3u) ||
        (profile != 1u && profile != 2u) ||
        variant_word != (uint32_t)PYO_VARIANT_WORD) {
        return 0;
    }
    source = fopen(source_path, "rb");
    if (!source || !input_size(source, &source_size) ||
        prefix_offset > source_size ||
        source_size - prefix_offset < sizeof(fixed_header) ||
        !seek_input(source, prefix_offset) ||
        !read_exact(source, fixed_header, sizeof(fixed_header), NULL) ||
        memcmp(fixed_header, magic, sizeof(magic)) != 0) {
        goto cleanup;
    }
    fixed = fixed_header + PYO_STAGE0_V6_MAGIC_SIZE;
    declared_variant = get_u32(fixed + 4u);
    section_count = get_u16(fixed + 24u);
    descriptor_size = get_u16(fixed + 26u);
    header_size = (uint64_t)get_u32(fixed + 28u);
    total_size = get_u64(fixed + 32u);
    descriptor_end = PYO_STAGE0_V6_MAGIC_SIZE + PYO_STAGE0_V6_FIXED_SIZE +
                     (uint64_t)section_count * PYO_STAGE0_V6_DESCRIPTOR_SIZE;
    if (fixed[0] != 6u || fixed[1] != target || fixed[2] != profile ||
        fixed[3] != 0u || declared_variant != variant_word ||
        section_count < PYO_STAGE0_V6_REQUIRED_SECTIONS ||
        section_count > PYO_STAGE0_V6_MAX_SECTIONS ||
        descriptor_size != PYO_STAGE0_V6_DESCRIPTOR_SIZE ||
        descriptor_end > (uint64_t)SIZE_MAX ||
        header_size != descriptor_end + 16u || total_size < header_size ||
        total_size > source_size - prefix_offset) {
        goto cleanup;
    }
    authenticated_header = (uint8_t *)malloc((size_t)descriptor_end);
    context = (pyo_stage0_v6_prefix_context *)calloc(1u, sizeof(*context));
    if (!authenticated_header || !context ||
        section_count > SIZE_MAX / sizeof(*context->sections)) {
        goto cleanup;
    }
    context->sections = (pyo_stage0_v6_section *)calloc(
        section_count, sizeof(*context->sections));
    if (!context->sections || !seek_input(source, prefix_offset) ||
        !read_exact(source, authenticated_header, (size_t)descriptor_end, NULL) ||
        !read_exact(source, header_tag, sizeof(header_tag), NULL)) {
        goto cleanup;
    }

    expected_offset = header_size;
    for (index = 0u; index < (size_t)section_count; ++index) {
        pyo_stage0_v6_section *section = &context->sections[index];
        uint8_t required = index < PYO_STAGE0_V6_REQUIRED_SECTIONS;
        uint8_t expected_flags = required ? 1u : 0u;
        size_t previous;
        descriptor = authenticated_header + PYO_STAGE0_V6_MAGIC_SIZE +
                     PYO_STAGE0_V6_FIXED_SIZE +
                     index * PYO_STAGE0_V6_DESCRIPTOR_SIZE;
        section->kind = descriptor[0];
        section->flags = descriptor[1];
        section->codec = descriptor[2];
        section->ordinal = get_u32(descriptor + 4u);
        section->offset = get_u64(descriptor + 8u);
        section->raw_size = get_u64(descriptor + 16u);
        section->packed_size = get_u64(descriptor + 24u);
        section->cipher_size = get_u64(descriptor + 32u);
        memcpy(section->raw_digest, descriptor + 40u, 32u);
        memcpy(section->packed_digest, descriptor + 72u, 32u);
        memcpy(section->cipher_digest, descriptor + 104u, 32u);
        memcpy(section->nonce, descriptor + 136u, 24u);
        memcpy(section->tag, descriptor + 160u, 16u);
        memcpy(section->island_id, descriptor + 176u, 16u);
        if (index == 0u) expected_flags |= 2u;
        if (descriptor[3] != 0u || section->ordinal != (uint32_t)index ||
            section->flags != expected_flags || section->codec > 2u ||
            section->offset != expected_offset || !section->raw_size ||
            !section->packed_size || !section->cipher_size ||
            section->raw_size > PYO_STAGE0_MAX_READER ||
            section->packed_size > PYO_STAGE0_MAX_READER ||
            section->cipher_size > PYO_STAGE0_MAX_READER ||
            section->offset > total_size ||
            section->cipher_size > total_size - section->offset ||
            (required && section->kind != (uint8_t)(index + 1u)) ||
            (!required && section->kind != PYO_STAGE0_V6_AOT_SECTION_KIND &&
             section->kind != PYO_STAGE0_V6_CYTHON_SECTION_KIND &&
             section->kind != PYO_STAGE0_V6_VM_SECTION_KIND) ||
            (required && !v6_is_zero(section->island_id, 16u)) ||
            (!required && v6_is_zero(section->island_id, 16u))) {
            goto cleanup;
        }
        if (!required) {
            for (previous = PYO_STAGE0_V6_REQUIRED_SECTIONS;
                 previous < index; ++previous) {
                if (crypto_verify16(
                        section->island_id,
                        context->sections[previous].island_id) == 0) {
                    goto cleanup;
                }
            }
        }
        if (index == 0u) {
            if (section->codec != 0u ||
                section->raw_size != section->packed_size ||
                section->packed_size != section->cipher_size ||
                crypto_verify32(section->raw_digest,
                                section->packed_digest) != 0 ||
                crypto_verify32(section->packed_digest,
                                section->cipher_digest) != 0 ||
                !v6_is_zero(section->nonce, sizeof(section->nonce)) ||
                !v6_is_zero(section->tag, sizeof(section->tag))) {
                goto cleanup;
            }
        } else if (section->cipher_size != section->packed_size) {
            goto cleanup;
        }
        if (section->cipher_size > UINT64_MAX - expected_offset) goto cleanup;
        expected_offset += section->cipher_size;
    }
    if (expected_offset != total_size) goto cleanup;

    if (!derive_v6_header_key(
            header_key, project_token, target, profile, variant_word,
            fixed + 8u) ||
        blake2s_init_key(&header_state, 16u, header_key,
                         sizeof(header_key)) != 0 ||
        blake2s_update(&header_state, header_label, sizeof(header_label)) != 0 ||
        blake2s_update(&header_state, authenticated_header,
                       (size_t)descriptor_end) != 0) {
        goto cleanup;
    }
    header_state_ready = 1;
    remaining = total_size - header_size;
    if (!seek_input(source, prefix_offset + header_size)) goto cleanup;
    while (remaining) {
        uint8_t buffer[PYO_STAGE0_IO_CHUNK];
        size_t want = remaining > (uint64_t)sizeof(buffer)
            ? sizeof(buffer) : (size_t)remaining;
        if (!read_exact(source, buffer, want, &header_state)) {
            crypto_wipe(buffer, sizeof(buffer));
            goto cleanup;
        }
        crypto_wipe(buffer, sizeof(buffer));
        remaining -= want;
    }
    if (blake2s_final(&header_state, calculated_header_tag, 16u) != 0 ||
        crypto_verify16(header_tag, calculated_header_tag) != 0) {
        goto cleanup;
    }
    crypto_wipe(&header_state, sizeof(header_state));
    header_state_ready = 0;
    for (index = 0u; index < (size_t)section_count; ++index) {
        pyo_stage0_v6_section *section = &context->sections[index];
        if (section->offset > UINT64_MAX - prefix_offset ||
            !v5_digest_stream(source, prefix_offset + section->offset,
                              section->cipher_size, digest_value) ||
            crypto_verify32(digest_value, section->cipher_digest) != 0) {
            goto cleanup;
        }
    }

    {
        size_t source_path_size = strlen(source_path);
        if (!source_path_size || source_path_size == SIZE_MAX) goto cleanup;
        context->source_path = (char *)malloc(source_path_size + 1u);
        if (!context->source_path) goto cleanup;
        memcpy(context->source_path, source_path, source_path_size + 1u);
    }
    context->prefix_offset = prefix_offset;
    context->total_size = total_size;
    memcpy(context->token, project_token, sizeof(context->token));
    memcpy(context->marker, fixed + 8u, sizeof(context->marker));
    context->variant_word = variant_word;
    context->section_count = section_count;
    context->target = target;
    context->profile = profile;
    *context_out = context;
    context = NULL;
    result = 1;

cleanup:
    if (header_state_ready) crypto_wipe(&header_state, sizeof(header_state));
    if (source) fclose(source);
    if (authenticated_header) {
        crypto_wipe(authenticated_header, (size_t)descriptor_end);
        free(authenticated_header);
    }
    if (context) {
        if (context->sections) {
            crypto_wipe(context->sections,
                        section_count * sizeof(*context->sections));
            free(context->sections);
        }
        if (context->source_path) {
            crypto_wipe(context->source_path, strlen(context->source_path));
            free(context->source_path);
        }
        crypto_wipe(context, sizeof(*context));
        free(context);
    }
    crypto_wipe(fixed_header, sizeof(fixed_header));
    crypto_wipe(header_tag, sizeof(header_tag));
    crypto_wipe(calculated_header_tag, sizeof(calculated_header_tag));
    crypto_wipe(header_key, sizeof(header_key));
    crypto_wipe(digest_value, sizeof(digest_value));
    return result;
}

PYO_STAGE0_API int pyo_stage0_v6_prefix_open(
    const char *source_path, uint64_t prefix_offset,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, pyo_stage0_v6_prefix_context **context_out)
{
    return v6_parse_prefix(
        source_path, prefix_offset, project_token, target, profile,
        variant_word, context_out) ? 0 : -1;
}

PYO_STAGE0_API uint32_t pyo_stage0_v6_prefix_section_count(
    const pyo_stage0_v6_prefix_context *context)
{
    return context ? context->section_count : 0u;
}

PYO_STAGE0_API int pyo_stage0_v6_prefix_section_info(
    const pyo_stage0_v6_prefix_context *context, uint32_t ordinal,
    pyo_stage0_v6_section_info *info_out)
{
    const pyo_stage0_v6_section *section;
    if (!context || !info_out || ordinal >= context->section_count) return -1;
    section = &context->sections[ordinal];
    memset(info_out, 0, sizeof(*info_out));
    info_out->kind = section->kind;
    info_out->flags = section->flags;
    info_out->codec = section->codec;
    info_out->ordinal = section->ordinal;
    info_out->raw_size = section->raw_size;
    info_out->packed_size = section->packed_size;
    info_out->cipher_size = section->cipher_size;
    memcpy(info_out->raw_digest, section->raw_digest, 32u);
    memcpy(info_out->packed_digest, section->packed_digest, 32u);
    memcpy(info_out->cipher_digest, section->cipher_digest, 32u);
    memcpy(info_out->island_id, section->island_id, 16u);
    return 0;
}

PYO_STAGE0_API int pyo_stage0_v6_prefix_unlock_memory(
    const pyo_stage0_v6_prefix_context *context, uint32_t ordinal,
    uint8_t **plain_out, size_t *plain_size_out)
{
    const pyo_stage0_v6_section *section;
    FILE *source = NULL;
    uint8_t *cipher = NULL;
    uint8_t *packed = NULL;
    uint8_t *plain = NULL;
    uint8_t key[32] = {0};
    uint8_t ad[176] = {0};
    uint8_t digest_value[32] = {0};
    blake2s_state cipher_state;
    size_t cipher_size;
    size_t packed_size;
    size_t raw_size;
    size_t ad_size = 0u;
    int cipher_state_ready = 0;
    int result = -1;

    if (plain_out) *plain_out = NULL;
    if (plain_size_out) *plain_size_out = 0u;
    if (!context || !plain_out || !plain_size_out ||
        ordinal >= context->section_count) {
        return -1;
    }
    section = &context->sections[ordinal];
    if (section->cipher_size > (uint64_t)SIZE_MAX ||
        section->packed_size > (uint64_t)SIZE_MAX ||
        section->raw_size > (uint64_t)SIZE_MAX ||
        section->offset > UINT64_MAX - context->prefix_offset) {
        return -1;
    }
    cipher_size = (size_t)section->cipher_size;
    packed_size = (size_t)section->packed_size;
    raw_size = (size_t)section->raw_size;
    source = fopen(context->source_path, "rb");
    cipher = (uint8_t *)malloc(cipher_size);
    packed = (uint8_t *)malloc(packed_size);
    plain = (uint8_t *)malloc(raw_size);
    if (!source || !cipher || !packed || !plain ||
        !seek_input(source, context->prefix_offset + section->offset) ||
        blake2s_init(&cipher_state, 32u) != 0) {
        goto cleanup;
    }
    cipher_state_ready = 1;
    if (!read_exact(source, cipher, cipher_size, &cipher_state) ||
        blake2s_final(&cipher_state, digest_value, 32u) != 0 ||
        crypto_verify32(digest_value, section->cipher_digest) != 0) {
        goto cleanup;
    }
    crypto_wipe(&cipher_state, sizeof(cipher_state));
    cipher_state_ready = 0;
    if (ordinal == 0u) {
        memcpy(packed, cipher, packed_size);
    } else if (!derive_v6_section_key(
                   key, context->token, section->kind, section->ordinal,
                   section->island_id, context->target, context->profile,
                   context->variant_word, context->marker) ||
               !v6_section_ad(
                   ad, sizeof(ad), &ad_size, section->kind, section->flags,
                   section->codec, section->ordinal, section->island_id,
                   section->raw_size, section->packed_size,
                   section->raw_digest, section->packed_digest,
                   context->target, context->profile, context->variant_word,
                   context->marker) ||
               crypto_aead_unlock(
                   packed, section->tag, key, section->nonce, ad, ad_size,
                   cipher, cipher_size) != 0) {
        goto cleanup;
    }
    if (!digest_bytes(packed, packed_size, digest_value) ||
        crypto_verify32(digest_value, section->packed_digest) != 0 ||
        !decode_v5_section(section->codec, packed, packed_size, plain, raw_size) ||
        !digest_bytes(plain, raw_size, digest_value) ||
        crypto_verify32(digest_value, section->raw_digest) != 0) {
        goto cleanup;
    }
    *plain_out = plain;
    *plain_size_out = raw_size;
    plain = NULL;
    result = 0;

cleanup:
    if (cipher_state_ready) crypto_wipe(&cipher_state, sizeof(cipher_state));
    if (source) fclose(source);
    if (cipher) {
        crypto_wipe(cipher, cipher_size);
        free(cipher);
    }
    if (packed) {
        crypto_wipe(packed, packed_size);
        free(packed);
    }
    if (plain) {
        crypto_wipe(plain, raw_size);
        free(plain);
    }
    crypto_wipe(key, sizeof(key));
    crypto_wipe(ad, sizeof(ad));
    crypto_wipe(digest_value, sizeof(digest_value));
    return result;
}

PYO_STAGE0_API int pyo_stage0_v6_prefix_unlock_file(
    const pyo_stage0_v6_prefix_context *context, uint32_t ordinal,
    const char *destination_path, uint64_t *raw_size_out)
{
    uint8_t *plain = NULL;
    size_t plain_size = 0u;
    size_t destination_size;
    char *temporary_path = NULL;
    FILE *output = NULL;
    uint8_t kind;
    int result = -1;

    if (raw_size_out) *raw_size_out = 0u;
    if (!context || !destination_path || !raw_size_out ||
        ordinal >= context->section_count) {
        return -1;
    }
    destination_size = strlen(destination_path);
    if (!destination_size || destination_size > SIZE_MAX - 5u) return -1;
    temporary_path = (char *)malloc(destination_size + 5u);
    if (!temporary_path) return -1;
    memcpy(temporary_path, destination_path, destination_size);
    memcpy(temporary_path + destination_size, ".tmp", 5u);
    if (pyo_stage0_v6_prefix_unlock_memory(
            context, ordinal, &plain, &plain_size) != 0) {
        goto cleanup;
    }
    output = fopen(temporary_path, "wb");
    if (!output || fwrite(plain, 1u, plain_size, output) != plain_size ||
        !flush_output(output)) {
        goto cleanup;
    }
    if (fclose(output) != 0) {
        output = NULL;
        goto cleanup;
    }
    output = NULL;
    kind = context->sections[ordinal].kind;
#if !defined(_WIN32)
    if (chmod(
            temporary_path,
            (kind == 3u || kind == 4u) ? S_IRUSR : (S_IRUSR | S_IXUSR)) != 0) {
        goto cleanup;
    }
#else
    (void)kind;
#endif
    if (!atomic_replace(temporary_path, destination_path)) goto cleanup;
    *raw_size_out = (uint64_t)plain_size;
    result = 0;

cleanup:
    if (output) fclose(output);
    if (result != 0 && temporary_path) (void)remove(temporary_path);
    if (plain) {
        crypto_wipe(plain, plain_size);
        free(plain);
    }
    if (temporary_path) free(temporary_path);
    return result;
}

PYO_STAGE0_API void pyo_stage0_v6_prefix_free_buffer(
    uint8_t *buffer, size_t size)
{
    if (!buffer) return;
    crypto_wipe(buffer, size);
    free(buffer);
}

PYO_STAGE0_API void pyo_stage0_v6_prefix_close(
    pyo_stage0_v6_prefix_context *context)
{
    if (!context) return;
    if (context->sections) {
        crypto_wipe(context->sections,
                    context->section_count * sizeof(*context->sections));
        free(context->sections);
    }
    if (context->source_path) {
        crypto_wipe(context->source_path, strlen(context->source_path));
        free(context->source_path);
    }
    crypto_wipe(context, sizeof(*context));
    free(context);
}

PYO_STAGE0_API int pyo_stage0_unlock_v6_prefix_section_file(
    const char *source_path, uint64_t prefix_offset,
    const char *destination_path, uint32_t requested_ordinal,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint64_t *raw_size_out)
{
    pyo_stage0_v6_prefix_context *context = NULL;
    int result = -1;
    if (raw_size_out) *raw_size_out = 0u;
    if (!source_path || !destination_path || !project_token || !raw_size_out ||
        pyo_stage0_v6_prefix_open(
            source_path, prefix_offset, project_token, target, profile,
            variant_word, &context) != 0 || !context) {
        goto cleanup;
    }
    result = pyo_stage0_v6_prefix_unlock_file(
        context, requested_ordinal, destination_path, raw_size_out);

cleanup:
    pyo_stage0_v6_prefix_close(context);
    return result;
}

uint32_t pyo_stage0_abi_version(void)
{
#if defined(__ANDROID__)
    return 0x0001000Au;
#else
    return 0x00010004u;
#endif
}

uint32_t pyo_stage0_variant_word(void)
{
    return (uint32_t)PYO_VARIANT_WORD;
}

#if !defined(_WIN32)
static char *gate_strdup(const char *value)
{
    size_t size;
    char *copy;
    if (!value) return NULL;
    size = strlen(value);
    if (!size || size > SIZE_MAX - 1u) return NULL;
    copy = (char *)malloc(size + 1u);
    if (!copy) return NULL;
    memcpy(copy, value, size + 1u);
    return copy;
}

static void gate_free_path(char **value)
{
    if (value && *value) {
        crypto_wipe(*value, strlen(*value));
        free(*value);
        *value = NULL;
    }
}

static void gate_release_path(char **value, uint8_t *owned)
{
    if (value && *value && owned && *owned) {
        (void)remove(*value);
        *owned = 0u;
    }
    gate_free_path(value);
}

static int gate_private_cache_root(const char *path)
{
    struct stat status;
    if (!path || !*path || stat(path, &status) != 0 ||
        !S_ISDIR(status.st_mode) || (status.st_mode & 0077) != 0) {
        return 0;
    }
    return 1;
}

static char *gate_cache_path(const char *root, const char *leaf)
{
    size_t root_size;
    size_t leaf_size;
    size_t separator;
    char *path;
    if (!root || !leaf || !*root || !*leaf) return NULL;
    root_size = strlen(root);
    leaf_size = strlen(leaf);
    separator = root[root_size - 1u] == '/' ? 0u : 1u;
    if (root_size > SIZE_MAX - leaf_size - separator - 1u) return NULL;
    path = (char *)malloc(root_size + separator + leaf_size + 1u);
    if (!path) return NULL;
    memcpy(path, root, root_size);
    if (separator) path[root_size++] = '/';
    memcpy(path + root_size, leaf, leaf_size + 1u);
    return path;
}

static int gate_v6_function_compare(const void *left, const void *right)
{
    const pyo_stage0_v6_function_runtime *left_function =
        (const pyo_stage0_v6_function_runtime *)left;
    const pyo_stage0_v6_function_runtime *right_function =
        (const pyo_stage0_v6_function_runtime *)right;
    return memcmp(left_function->function_id, right_function->function_id,
                  PYO_STAGE0_V6_FUNCTION_ID_SIZE);
}

static int gate_v6_parse_catalog(
    const pyo_stage0_v6_prefix_context *prefix,
    const uint8_t *catalog, size_t catalog_size,
    pyo_stage0_v6_island_runtime **islands_out, uint32_t *island_count_out,
    pyo_stage0_v6_function_runtime **functions_out,
    uint32_t *function_count_out)
{
    static const uint8_t magic[8] = {
        'P', 'Y', 'O', 'I', 'S', 'L', '1', 0
    };
    pyo_stage0_v6_island_runtime *islands = NULL;
    pyo_stage0_v6_function_runtime *functions = NULL;
    uint32_t island_count;
    uint32_t function_count;
    uint32_t entries_offset;
    uint32_t functions_offset;
    uint32_t total_size;
    uint32_t expected_function_start = 0u;
    uint64_t expected_functions_offset;
    uint64_t expected_total_size;
    uint32_t island_index;
    int result = 0;

    if (islands_out) *islands_out = NULL;
    if (island_count_out) *island_count_out = 0u;
    if (functions_out) *functions_out = NULL;
    if (function_count_out) *function_count_out = 0u;
    if (!prefix || !catalog || !islands_out || !island_count_out ||
        !functions_out || !function_count_out ||
        catalog_size < PYO_STAGE0_V6_CATALOG_HEADER_SIZE ||
        memcmp(catalog, magic, sizeof(magic)) != 0 ||
        get_u16(catalog + 8u) != 1u ||
        get_u16(catalog + 10u) != PYO_STAGE0_V6_CATALOG_HEADER_SIZE ||
        get_u16(catalog + 12u) != PYO_STAGE0_V6_CATALOG_ENTRY_SIZE ||
        get_u16(catalog + 14u) != PYO_STAGE0_V6_FUNCTION_ID_SIZE) {
        return 0;
    }
    island_count = get_u32(catalog + 16u);
    function_count = get_u32(catalog + 20u);
    entries_offset = get_u32(catalog + 24u);
    functions_offset = get_u32(catalog + 28u);
    total_size = get_u32(catalog + 32u);
    expected_functions_offset = PYO_STAGE0_V6_CATALOG_HEADER_SIZE +
        (uint64_t)island_count * PYO_STAGE0_V6_CATALOG_ENTRY_SIZE;
    expected_total_size = expected_functions_offset +
        (uint64_t)function_count * PYO_STAGE0_V6_FUNCTION_ID_SIZE;
    if (!island_count || !function_count ||
        island_count > PYO_STAGE0_V6_MAX_SECTIONS -
                       PYO_STAGE0_V6_REQUIRED_SECTIONS ||
        function_count > PYO_STAGE0_V6_MAX_FUNCTIONS ||
        entries_offset != PYO_STAGE0_V6_CATALOG_HEADER_SIZE ||
        expected_functions_offset > UINT32_MAX ||
        functions_offset != (uint32_t)expected_functions_offset ||
        expected_total_size > UINT32_MAX ||
        total_size != (uint32_t)expected_total_size ||
        total_size != catalog_size || get_u32(catalog + 36u) != 0u ||
        prefix->section_count != island_count +
                                 PYO_STAGE0_V6_REQUIRED_SECTIONS ||
        island_count > SIZE_MAX / sizeof(*islands) ||
        function_count > SIZE_MAX / sizeof(*functions)) {
        return 0;
    }
    islands = (pyo_stage0_v6_island_runtime *)calloc(
        island_count, sizeof(*islands));
    functions = (pyo_stage0_v6_function_runtime *)calloc(
        function_count, sizeof(*functions));
    if (!islands || !functions) goto cleanup;

    for (island_index = 0u; island_index < island_count; ++island_index) {
        const uint8_t *entry = catalog + entries_offset +
            (size_t)island_index * PYO_STAGE0_V6_CATALOG_ENTRY_SIZE;
        pyo_stage0_v6_island_runtime *island = &islands[island_index];
        const pyo_stage0_v6_section *section;
        uint32_t function_start = get_u32(entry + 8u);
        uint32_t entry_function_count = get_u32(entry + 12u);
        uint32_t function_index;
        uint8_t expected_kind;
        if (entry[0] != PYO_STAGE0_V6_BACKEND_AOT &&
            entry[0] != PYO_STAGE0_V6_BACKEND_CYTHON &&
            entry[0] != PYO_STAGE0_V6_BACKEND_VM) goto cleanup;
        if ((entry[0] == PYO_STAGE0_V6_BACKEND_AOT &&
             entry[1] != PYO_STAGE0_V6_ABI_NONE) ||
            (entry[0] == PYO_STAGE0_V6_BACKEND_CYTHON &&
             entry[1] != PYO_STAGE0_V6_ABI_CP39 &&
             entry[1] != PYO_STAGE0_V6_ABI_CP313) ||
            (entry[0] == PYO_STAGE0_V6_BACKEND_VM &&
             (entry[1] != PYO_STAGE0_V6_ABI_NONE ||
              entry_function_count != 1u)) ||
            get_u16(entry + 2u) != 0u ||
            get_u32(entry + 4u) != island_index +
                                     PYO_STAGE0_V6_REQUIRED_SECTIONS ||
            !entry_function_count ||
            function_start != expected_function_start ||
            function_start > function_count ||
            entry_function_count > function_count - function_start ||
            v6_is_zero(entry + 16u, 16u)) goto cleanup;
        expected_kind = entry[0] == PYO_STAGE0_V6_BACKEND_AOT
            ? PYO_STAGE0_V6_AOT_SECTION_KIND
            : (entry[0] == PYO_STAGE0_V6_BACKEND_CYTHON
                ? PYO_STAGE0_V6_CYTHON_SECTION_KIND
                : PYO_STAGE0_V6_VM_SECTION_KIND);
        section = &prefix->sections[island_index +
                                    PYO_STAGE0_V6_REQUIRED_SECTIONS];
        if (section->kind != expected_kind ||
            section->ordinal != island_index +
                                PYO_STAGE0_V6_REQUIRED_SECTIONS ||
            crypto_verify16(section->island_id, entry + 16u) != 0 ||
            (island_index &&
             (islands[island_index - 1u].backend > entry[0] ||
              (islands[island_index - 1u].backend == entry[0] &&
               memcmp(islands[island_index - 1u].island_id,
                      entry + 16u, 16u) >= 0)))) goto cleanup;
        island->backend = entry[0];
        island->python_abi = entry[1];
        island->section_ordinal = section->ordinal;
        island->function_start = function_start;
        island->function_count = entry_function_count;
        memcpy(island->island_id, entry + 16u, 16u);
        memcpy(island->manifest_digest, entry + 32u, 32u);
        memcpy(island->image_digest, entry + 64u, 32u);
        for (function_index = 0u; function_index < entry_function_count;
             ++function_index) {
            uint32_t absolute_index = function_start + function_index;
            const uint8_t *function_id = catalog + functions_offset +
                (size_t)absolute_index * PYO_STAGE0_V6_FUNCTION_ID_SIZE;
            pyo_stage0_v6_function_runtime *function =
                &functions[absolute_index];
            if (function_index && memcmp(
                    function_id - PYO_STAGE0_V6_FUNCTION_ID_SIZE,
                    function_id, PYO_STAGE0_V6_FUNCTION_ID_SIZE) >= 0) {
                goto cleanup;
            }
            memcpy(function->function_id, function_id,
                   PYO_STAGE0_V6_FUNCTION_ID_SIZE);
            function->island_index = island_index;
        }
        expected_function_start += entry_function_count;
    }
    if (expected_function_start != function_count) goto cleanup;
    qsort(functions, function_count, sizeof(*functions),
          gate_v6_function_compare);
    for (island_index = 1u; island_index < function_count; ++island_index) {
        if (memcmp(functions[island_index - 1u].function_id,
                   functions[island_index].function_id,
                   PYO_STAGE0_V6_FUNCTION_ID_SIZE) == 0) goto cleanup;
    }
    *islands_out = islands;
    *island_count_out = island_count;
    *functions_out = functions;
    *function_count_out = function_count;
    islands = NULL;
    functions = NULL;
    result = 1;

cleanup:
    if (islands) {
        crypto_wipe(islands, island_count * sizeof(*islands));
        free(islands);
    }
    if (functions) {
        crypto_wipe(functions, function_count * sizeof(*functions));
        free(functions);
    }
    return result;
}

static pyo_stage0_v6_function_runtime *gate_v6_find_function(
    pyo_stage0_gate_context *context, const uint8_t function_id[16])
{
    uint32_t low = 0u;
    uint32_t high;
    if (!context || !context->v6_mode || !function_id ||
        !context->v6_functions) return NULL;
    high = context->v6_function_count;
    while (low < high) {
        uint32_t middle = low + (high - low) / 2u;
        int comparison = memcmp(
            function_id, context->v6_functions[middle].function_id, 16u);
        if (comparison < 0) high = middle;
        else if (comparison > 0) low = middle + 1u;
        else return &context->v6_functions[middle];
    }
    return NULL;
}

static int gate_valid_cython_init_symbol(const char *symbol)
{
    size_t index;
    if (!symbol || strncmp(symbol, "PyInit_", 7u) != 0 || !symbol[7]) {
        return 0;
    }
    for (index = 7u; symbol[index]; ++index) {
        unsigned char value = (unsigned char)symbol[index];
        if (index > 127u || !((value >= 'A' && value <= 'Z') ||
                              (value >= 'a' && value <= 'z') ||
                              (value >= '0' && value <= '9') ||
                              value == '_')) {
            return 0;
        }
    }
    return 1;
}

static uint32_t gate_read_u32(const uint8_t data[4])
{
    return ((uint32_t)data[0] << 24u) |
           ((uint32_t)data[1] << 16u) |
           ((uint32_t)data[2] << 8u) |
           (uint32_t)data[3];
}

static int gate_valid_utf8(const uint8_t *data, size_t size)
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

static int gate_valid_result_envelope(const uint8_t *data, size_t size)
{
    const uint8_t *payload;
    size_t payload_size;
    uint8_t tag;
    if (!data || size < 20u || memcmp(data, "PYORES2\0", 8u) != 0 ||
        data[8] != 0u || data[9] != 2u || data[10] || data[11] ||
        data[13] || data[14] || data[15]) return 0;
    tag = data[12];
    payload_size = (size_t)gate_read_u32(data + 16u);
    if (tag > 4u || payload_size > PYO_STAGE0_MAX_RESULT_VALUE ||
        size - 20u != payload_size) return 0;
    payload = data + 20u;
    if (tag == 0u) return payload_size == 0u;
    if (tag == 1u) {
        return payload_size == 1u && payload[0] <= 1u;
    }
    if (tag == 2u) {
        size_t magnitude_size;
        if (payload_size < 2u || payload[0] > 1u) return 0;
        magnitude_size = payload_size - 1u;
        if (magnitude_size > 1u && payload[1] == 0u) return 0;
        if (magnitude_size == 1u && payload[1] == 0u && payload[0] != 0u) {
            return 0;
        }
        return 1;
    }
    if (tag == 3u) return gate_valid_utf8(payload, payload_size);
    return 1;
}

static int gate_stat_regular(const char *path, uint64_t expected_size,
                             struct stat *before)
{
    struct stat current;
    if (!path || !before || stat(path, before) != 0 ||
        !S_ISREG(before->st_mode) || (before->st_mode & 0022) != 0 ||
        (uint64_t)before->st_size != expected_size ||
        expected_size > (uint64_t)SIZE_MAX) {
        return 0;
    }
    if (stat(path, &current) != 0 || current.st_dev != before->st_dev ||
        current.st_ino != before->st_ino || current.st_size != before->st_size) {
        return 0;
    }
    return 1;
}

static int gate_file_digests(const char *path, uint64_t expected_size,
                             const uint8_t expected_digest[32],
                             uint8_t image_digest_out[32],
                             struct stat *identity_out)
{
    FILE *file = NULL;
    struct stat before;
    struct stat after;
    blake2s_state state;
    pyo_sha256_state image_state = {0};
    uint8_t digest[32] = {0};
    uint8_t image_digest[32] = {0};
    uint8_t buffer[PYO_STAGE0_IO_CHUNK];
    uint64_t remaining;
    int ok = 0;
    if (!expected_digest || !gate_stat_regular(path, expected_size, &before)) {
        return 0;
    }
    file = fopen(path, "rb");
    if (!file || blake2s_init(&state, 32u) != 0) goto cleanup;
    if (image_digest_out) pyo_sha256_init(&image_state);
    remaining = expected_size;
    while (remaining) {
        size_t want = remaining > sizeof(buffer) ? sizeof(buffer) : (size_t)remaining;
        size_t got = fread(buffer, 1u, want, file);
        if (got != want || blake2s_update(&state, buffer, got) != 0) goto cleanup;
        if (image_digest_out) pyo_sha256_update(&image_state, buffer, got);
        remaining -= (uint64_t)got;
    }
    if (image_digest_out) pyo_sha256_final(&image_state, image_digest);
    if (blake2s_final(&state, digest, 32u) != 0 ||
        crypto_verify32(digest, expected_digest) != 0 ||
        fstat(fileno(file), &after) != 0 || after.st_dev != before.st_dev ||
        after.st_ino != before.st_ino || after.st_size != before.st_size) {
        goto cleanup;
    }
    if (identity_out) *identity_out = before;
    if (image_digest_out) memcpy(image_digest_out, image_digest, 32u);
    ok = 1;
cleanup:
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(&image_state, sizeof(image_state));
    crypto_wipe(buffer, sizeof(buffer));
    crypto_wipe(digest, sizeof(digest));
    crypto_wipe(image_digest, sizeof(image_digest));
    if (file) fclose(file);
    return ok;
}

static int gate_file_digest(const char *path, uint64_t expected_size,
                            const uint8_t expected_digest[32],
                            struct stat *identity_out)
{
    return gate_file_digests(
        path, expected_size, expected_digest, NULL, identity_out);
}

static int gate_file_range_digest(
    const char *path, uint64_t offset, uint64_t expected_size,
    const uint8_t expected_digest[32], struct stat *identity_out)
{
    FILE *file = NULL;
    struct stat before;
    struct stat after;
    blake2s_state state;
    uint8_t digest[32] = {0};
    uint8_t buffer[PYO_STAGE0_IO_CHUNK];
    uint64_t remaining;
    int ok = 0;
    if (!path || !expected_digest || expected_size > (uint64_t)SIZE_MAX ||
        offset > UINT64_MAX - expected_size || stat(path, &before) != 0 ||
        !S_ISREG(before.st_mode) || (before.st_mode & 0022) != 0 ||
        (uint64_t)before.st_size < offset + expected_size) {
        return 0;
    }
    file = fopen(path, "rb");
    if (!file || !seek_input(file, offset) || blake2s_init(&state, 32u) != 0) {
        goto cleanup;
    }
    remaining = expected_size;
    while (remaining) {
        size_t want = remaining > sizeof(buffer) ? sizeof(buffer) : (size_t)remaining;
        size_t got = fread(buffer, 1u, want, file);
        if (got != want || blake2s_update(&state, buffer, got) != 0) goto cleanup;
        remaining -= (uint64_t)got;
    }
    if (blake2s_final(&state, digest, 32u) != 0 ||
        crypto_verify32(digest, expected_digest) != 0 ||
        fstat(fileno(file), &after) != 0 || after.st_dev != before.st_dev ||
        after.st_ino != before.st_ino || after.st_size != before.st_size) {
        goto cleanup;
    }
    if (identity_out) *identity_out = before;
    ok = 1;
cleanup:
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(buffer, sizeof(buffer));
    crypto_wipe(digest, sizeof(digest));
    if (file) fclose(file);
    return ok;
}

static void *gate_symbol(void *handle, const char *name)
{
    return handle && name ? dlsym(handle, name) : NULL;
}

static int gate_hash_context(pyo_stage0_gate_context *context)
{
    static const uint8_t label[] = PYO_STAGE0_GATE_CONTEXT_TAG;
    blake2s_state state;
    uint8_t sizes[36];
    if (!context || blake2s_init_key(&state, 32u, context->token, 32u) != 0 ||
        blake2s_update(&state, label, sizeof(label) - 1u) != 0 ||
        blake2s_update(&state, &context->target, 1u) != 0 ||
        blake2s_update(&state, &context->profile, 1u) != 0) {
        crypto_wipe(&state, sizeof(state));
        return 0;
    }
    put_u32(sizes, context->variant_word);
    memcpy(sizes + 4, &context->reader_size, sizeof(context->reader_size));
    memcpy(sizes + 12, &context->sector_size, sizeof(context->sector_size));
    memcpy(sizes + 20, &context->aot_size, sizeof(context->aot_size));
    memcpy(sizes + 28, &context->cython_size, sizeof(context->cython_size));
    if (blake2s_update(&state, sizes, sizeof(sizes)) != 0 ||
        blake2s_update(&state, context->reader_digest, 32u) != 0 ||
        blake2s_update(&state, context->sector_digest, 32u) != 0 ||
        blake2s_update(&state, context->aot_file_digest, 32u) != 0 ||
        blake2s_update(&state, context->aot_image_digest, 32u) != 0 ||
        blake2s_update(&state, context->aot_manifest_digest, 32u) != 0 ||
        blake2s_update(&state, &context->aot_guard_mode,
                       sizeof(context->aot_guard_mode)) != 0 ||
        blake2s_update(&state, context->cython_file_digest, 32u) != 0 ||
        blake2s_update(&state, context->cython_image_digest, 32u) != 0 ||
        blake2s_update(&state, context->cython_manifest_digest, 32u) != 0 ||
        blake2s_update(&state, &context->v6_mode, 1u) != 0 ||
        (context->v6_mode &&
         (blake2s_update(&state, context->v6_catalog_digest, 32u) != 0 ||
          blake2s_update(&state, &context->v6_island_count,
                         sizeof(context->v6_island_count)) != 0 ||
          blake2s_update(&state, &context->v6_function_count,
                         sizeof(context->v6_function_count)) != 0)) ||
        blake2s_final(&state, context->context_digest, 32u) != 0) {
        crypto_wipe(&state, sizeof(state));
        crypto_wipe(sizes, sizeof(sizes));
        return 0;
    }
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(sizes, sizeof(sizes));
    return 1;
}

static const uint8_t *gate_payload_digest(
    const pyo_stage0_gate_context *context, uint8_t payload_kind)
{
    if (!context) return NULL;
    if (payload_kind == 2u) return context->sector_digest;
    if (context->v6_mode &&
        (payload_kind == 3u || payload_kind == 4u || payload_kind == 5u)) {
        return context->v6_catalog_digest;
    }
    if (payload_kind == 3u) return context->aot_image_digest;
    if (payload_kind == 4u) return context->cython_image_digest;
    return NULL;
}

static void gate_guard_reset_transaction(pyo_stage0_gate_context *context)
{
    if (!context) return;
    crypto_wipe(context->guard_chain_digest,
                sizeof(context->guard_chain_digest));
    crypto_wipe(context->lease_guard_digest,
                sizeof(context->lease_guard_digest));
    crypto_wipe(context->guard_transaction_digest,
                sizeof(context->guard_transaction_digest));
    context->guard_stage_mask = 0u;
    context->lease_guard_stage_mask = 0u;
    context->guard_payload_kind = 0u;
    context->guard_active = 0u;
}

static int gate_guard_hash_step(
    pyo_stage0_gate_context *context, const uint8_t previous[32],
    uint8_t stage, uint8_t payload_kind,
    const pyo_android_guard_snapshot *snapshot,
    const uint8_t *evidence, size_t evidence_size,
    uint8_t output[32])
{
    static const uint8_t label[] =
        "pyobfuscator-android-gate-guard-chain-v1\0";
    blake2s_state state;
    uint8_t generation[8];
    uint8_t diagnostics[4];
    uint8_t encoded_evidence_size[8];
    int initialized = 0;
    int ok = 0;
    if (!context || !previous || !stage || stage > 6u || !snapshot ||
        (!evidence && evidence_size) || !output) return 0;
    put_u64(generation, snapshot->generation);
    put_u32(diagnostics, snapshot->diagnostics);
    put_u64(encoded_evidence_size, (uint64_t)evidence_size);
    if (blake2s_init_key(&state, 32u, context->token, 32u) != 0) goto cleanup;
    initialized = 1;
    if (blake2s_update(&state, label, sizeof(label) - 1u) != 0 ||
        blake2s_update(&state, context->context_digest, 32u) != 0 ||
        blake2s_update(&state, previous, 32u) != 0 ||
        blake2s_update(&state, context->guard_transaction_digest, 32u) != 0 ||
        blake2s_update(&state, &stage, 1u) != 0 ||
        blake2s_update(&state, &payload_kind, 1u) != 0 ||
        blake2s_update(&state, generation, sizeof(generation)) != 0 ||
        blake2s_update(&state, diagnostics, sizeof(diagnostics)) != 0 ||
        blake2s_update(&state, encoded_evidence_size,
                       sizeof(encoded_evidence_size)) != 0 ||
        (evidence_size && blake2s_update(
            &state, evidence, evidence_size) != 0) ||
        blake2s_final(&state, output, 32u) != 0) goto cleanup;
    ok = 1;
cleanup:
    if (initialized) crypto_wipe(&state, sizeof(state));
    crypto_wipe(generation, sizeof(generation));
    crypto_wipe(diagnostics, sizeof(diagnostics));
    crypto_wipe(encoded_evidence_size, sizeof(encoded_evidence_size));
    if (!ok) crypto_wipe(output, 32u);
    return ok;
}

static int gate_guard_transaction_digest(
    pyo_stage0_gate_context *context, uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch, uint8_t output[32])
{
    static const uint8_t label[] =
        "pyobfuscator-android-gate-guard-transaction-v1\0";
    const uint8_t *payload_digest = gate_payload_digest(context, payload_kind);
    blake2s_state state;
    uint8_t route_length[2];
    uint8_t epoch[8];
    int initialized = 0;
    int ok = 0;
    if (!context || payload_kind < 2u || payload_kind > 5u ||
        !route || !route_size || route_size > UINT16_MAX ||
        !module_ticket || module_ticket_size != 32u || !transaction_epoch ||
        !payload_digest || !output) return 0;
    put_u16(route_length, route_size);
    put_u64(epoch, transaction_epoch);
    if (blake2s_init_key(&state, 32u, context->token, 32u) != 0) goto cleanup;
    initialized = 1;
    if (blake2s_update(&state, label, sizeof(label) - 1u) != 0 ||
        blake2s_update(&state, context->context_digest, 32u) != 0 ||
        blake2s_update(&state, &payload_kind, 1u) != 0 ||
        blake2s_update(&state, route_length, sizeof(route_length)) != 0 ||
        blake2s_update(&state, route, route_size) != 0 ||
        blake2s_update(&state, module_ticket, module_ticket_size) != 0 ||
        blake2s_update(&state, epoch, sizeof(epoch)) != 0 ||
        blake2s_update(&state, payload_digest, 32u) != 0 ||
        blake2s_final(&state, output, 32u) != 0) goto cleanup;
    ok = 1;
cleanup:
    if (initialized) crypto_wipe(&state, sizeof(state));
    crypto_wipe(route_length, sizeof(route_length));
    crypto_wipe(epoch, sizeof(epoch));
    if (!ok) crypto_wipe(output, 32u);
    return ok;
}

static int gate_guard_open(pyo_stage0_gate_context *context)
{
    uint8_t zero[32] = {0};
    uint8_t digest[32] = {0};
#if defined(__ANDROID__)
    uint8_t evidence[64] = {0};
    pyo_android_guard_integrity_result integrity;
#endif
    pyo_android_guard_snapshot snapshot;
    int accepted;
    if (!context || context->guard_opened) return 0;
    memset(&snapshot, 0, sizeof(snapshot));
#if defined(__ANDROID__)
    memset(&integrity, 0, sizeof(integrity));
    if (pyo_android_guard_integrity_check(
            (enum pyo_android_guard_mode)context->aot_guard_mode,
            PYO_ANDROID_GUARD_PHASE_OPEN,
            &context->guard_integrity_context, &integrity) != 0) {
        context->guard_diagnostics |= integrity.diagnostics;
        crypto_wipe(&integrity, sizeof(integrity));
        return 0;
    }
    context->guard_diagnostics |= integrity.diagnostics;
    memcpy(evidence, context->context_digest, 32u);
    memcpy(evidence + 32u, integrity.digest, 32u);
    crypto_wipe(&integrity, sizeof(integrity));
#endif
    accepted = pyo_android_guard_snapshot_check(
        (enum pyo_android_guard_mode)context->aot_guard_mode, &snapshot) == 0;
    context->guard_diagnostics |= snapshot.diagnostics;
    if (!accepted || !snapshot.generation || !gate_guard_hash_step(
            context, zero, PYO_GATE_GUARD_STAGE_OPEN, 0u,
            &snapshot,
#if defined(__ANDROID__)
            evidence, sizeof(evidence), digest)) {
#else
            context->context_digest, sizeof(context->context_digest), digest)) {
#endif
        crypto_wipe(digest, sizeof(digest));
#if defined(__ANDROID__)
        crypto_wipe(evidence, sizeof(evidence));
#endif
        return 0;
    }
    memcpy(context->gate_open_guard_digest, digest, sizeof(digest));
    context->guard_last_generation = snapshot.generation;
    context->guard_opened = 1u;
    crypto_wipe(digest, sizeof(digest));
#if defined(__ANDROID__)
    crypto_wipe(evidence, sizeof(evidence));
#endif
    return 1;
}

static int gate_guard_advance(
    pyo_stage0_gate_context *context, uint8_t stage,
    const uint8_t *evidence, size_t evidence_size)
{
    pyo_android_guard_snapshot snapshot;
    uint8_t next[32] = {0};
#if defined(__ANDROID__)
    uint8_t integrity_digest[32] = {0};
    uint8_t evidence_digest[32] = {0};
    uint8_t bound_evidence[64] = {0};
    pyo_android_guard_integrity_result integrity;
#endif
    uint8_t expected_mask;
    int accepted;
    if (!context || !context->guard_active || stage < 2u || stage > 6u ||
        (!evidence && evidence_size)) return 0;
    expected_mask = (uint8_t)((1u << (stage - 1u)) - 1u);
    if (context->guard_stage_mask != expected_mask) return 0;
    memset(&snapshot, 0, sizeof(snapshot));
#if defined(__ANDROID__)
    memset(&integrity, 0, sizeof(integrity));
    if (pyo_android_guard_integrity_check(
            (enum pyo_android_guard_mode)context->aot_guard_mode,
            (enum pyo_android_guard_phase)stage,
            &context->guard_integrity_context, &integrity) != 0) {
        context->guard_diagnostics |= integrity.diagnostics;
        crypto_wipe(&integrity, sizeof(integrity));
        return 0;
    }
    context->guard_diagnostics |= integrity.diagnostics;
    memcpy(integrity_digest, integrity.digest, sizeof(integrity_digest));
    crypto_wipe(&integrity, sizeof(integrity));
    if (evidence_size) {
        pyo_sha256_bytes(evidence, evidence_size, evidence_digest);
    }
    memcpy(bound_evidence, evidence_digest, 32u);
    memcpy(bound_evidence + 32u, integrity_digest, 32u);
#endif
    accepted = pyo_android_guard_snapshot_check(
        (enum pyo_android_guard_mode)context->aot_guard_mode, &snapshot) == 0;
    context->guard_diagnostics |= snapshot.diagnostics;
    if (!accepted || !snapshot.generation ||
        snapshot.generation <= context->guard_last_generation ||
        !gate_guard_hash_step(
            context, context->guard_chain_digest, stage,
            context->guard_payload_kind, &snapshot,
#if defined(__ANDROID__)
            bound_evidence, sizeof(bound_evidence), next)) {
#else
            evidence, evidence_size, next)) {
#endif
        crypto_wipe(next, sizeof(next));
#if defined(__ANDROID__)
        crypto_wipe(integrity_digest, sizeof(integrity_digest));
        crypto_wipe(evidence_digest, sizeof(evidence_digest));
        crypto_wipe(bound_evidence, sizeof(bound_evidence));
#endif
        return 0;
    }
    memcpy(context->guard_chain_digest, next, sizeof(next));
    context->guard_stage_mask |= (uint8_t)(1u << (stage - 1u));
    context->guard_last_generation = snapshot.generation;
    crypto_wipe(next, sizeof(next));
#if defined(__ANDROID__)
    crypto_wipe(integrity_digest, sizeof(integrity_digest));
    crypto_wipe(evidence_digest, sizeof(evidence_digest));
    crypto_wipe(bound_evidence, sizeof(bound_evidence));
#endif
    return 1;
}

static int gate_guard_begin(
    pyo_stage0_gate_context *context, uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch)
{
    if (!context || !context->guard_opened || context->guard_active ||
        context->active_aot_lease || context->active_cython_lease ||
        context->active_vm_lease ||
        !gate_guard_transaction_digest(
            context, payload_kind, route, route_size, module_ticket,
            module_ticket_size, transaction_epoch,
            context->guard_transaction_digest)) return 0;
    memcpy(context->guard_chain_digest, context->gate_open_guard_digest, 32u);
    context->guard_stage_mask = 1u;
    context->guard_payload_kind = payload_kind;
    context->guard_active = 1u;
    if (!gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_LEASE_ISSUE,
            context->guard_transaction_digest,
            sizeof(context->guard_transaction_digest))) {
        gate_guard_reset_transaction(context);
        return 0;
    }
    memcpy(context->lease_guard_digest, context->guard_chain_digest, 32u);
    context->lease_guard_stage_mask = context->guard_stage_mask;
    return context->lease_guard_stage_mask == PYO_GATE_GUARD_LEASE_MASK;
}

static int gate_guard_complete(const pyo_stage0_gate_context *context)
{
    return context && context->guard_active &&
        context->guard_stage_mask == PYO_GATE_GUARD_COMPLETE_MASK &&
        context->guard_payload_kind >= 2u &&
        context->guard_payload_kind <= 5u;
}

static void gate_guard_commit_success(pyo_stage0_gate_context *context)
{
    if (!gate_guard_complete(context)) return;
    memcpy(context->gate_open_guard_digest, context->guard_chain_digest, 32u);
    gate_guard_reset_transaction(context);
}

static int gate_make_lease(
    pyo_stage0_gate_context *context, uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch, uint8_t output[64])
{
    blake2s_state state;
    const uint8_t *payload_digest = gate_payload_digest(context, payload_kind);
    uint8_t epoch[8];
    uint8_t kind = payload_kind;
    if (!context || !route || !route_size || route_size > 65535u ||
        !module_ticket || module_ticket_size != 32u || !transaction_epoch ||
        !payload_digest || !output || !context->guard_active ||
        context->guard_payload_kind != payload_kind ||
        context->lease_guard_stage_mask != PYO_GATE_GUARD_LEASE_MASK) return 0;
    memcpy(epoch, &transaction_epoch, sizeof(epoch));
    if (blake2s_init_key(&state, 32u, context->token, 32u) != 0 ||
        blake2s_update(&state, context->context_digest, 32u) != 0 ||
        blake2s_update(&state, &kind, 1u) != 0 ||
        blake2s_update(&state, route, route_size) != 0 ||
        blake2s_update(&state, module_ticket, module_ticket_size) != 0 ||
        blake2s_update(&state, epoch, sizeof(epoch)) != 0 ||
        blake2s_update(&state, payload_digest, 32u) != 0 ||
        blake2s_update(&state, context->lease_guard_digest, 32u) != 0 ||
        blake2s_update(&state, &context->lease_guard_stage_mask, 1u) != 0 ||
        blake2s_final(&state, output, 32u) != 0) {
        crypto_wipe(&state, sizeof(state));
        crypto_wipe(epoch, sizeof(epoch));
        return 0;
    }
    if (blake2s_init_key(&state, 32u, context->token, 32u) != 0 ||
        blake2s_update(&state, output, 32u) != 0 ||
        blake2s_update(&state, context->context_digest, 32u) != 0 ||
        blake2s_update(&state, payload_digest, 32u) != 0 ||
        blake2s_final(&state, output + 32u, 32u) != 0) {
        crypto_wipe(&state, sizeof(state));
        crypto_wipe(epoch, sizeof(epoch));
        return 0;
    }
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(epoch, sizeof(epoch));
    return 1;
}

static int gate_check_lease(
    pyo_stage0_gate_context *context, const uint8_t lease[64],
    uint8_t payload_kind, const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch)
{
    uint8_t expected[64];
    int ok;
    if (!context || !lease || !gate_make_lease(
            context, payload_kind, route, route_size, module_ticket,
            module_ticket_size, transaction_epoch, expected)) return 0;
    ok = crypto_verify64(lease, expected) == 0;
    crypto_wipe(expected, sizeof(expected));
    return ok;
}

/* A gate lease is deliberately single-use, including failed attempts. */
static void gate_consume_live_lease(pyo_stage0_gate_context *context)
{
    if (!context || !context->lease_live) return;
    crypto_wipe(context->lease, sizeof(context->lease));
    context->lease_live = 0u;
}

static void gate_abort_transaction(pyo_stage0_gate_context *context)
{
    if (!context) return;
    gate_consume_live_lease(context);
    if (context->active_vm_lease && context->sector_release_bound) {
        context->sector_release_bound(context->active_vm_lease);
        context->active_vm_lease = NULL;
    }
    gate_guard_reset_transaction(context);
}

static int gate_equal16(const uint8_t left[16], const uint8_t right[16])
{
    size_t index;
    uint8_t difference = 0u;
    if (!left || !right) return 0;
    for (index = 0u; index < 16u; ++index) {
        difference |= (uint8_t)(left[index] ^ right[index]);
    }
    return difference == 0u;
}

static int gate_backend_binding(
    uint8_t output[32], uint8_t backend, const uint8_t function_id[16],
    const uint8_t module_ticket[32], const uint8_t *module_binding,
    size_t module_binding_size, const uint8_t manifest_digest[32],
    const uint8_t image_digest[32], const uint8_t *route, size_t route_size)
{
    static const uint8_t label[] =
        "pyobfuscator-native-backend-binding-v1\0";
    blake2s_state state;
    uint8_t binding_size[2];
    uint8_t encoded_route_size[2];
    int initialized = 0;
    int ok = 0;
    if (!output || backend < 2u || backend > 5u || !function_id ||
        !module_ticket || (!module_binding && module_binding_size) ||
        module_binding_size > UINT16_MAX || !manifest_digest || !image_digest ||
        !route || !route_size || route_size > UINT16_MAX) {
        return 0;
    }
    put_u16(binding_size, module_binding_size);
    put_u16(encoded_route_size, route_size);
    if (blake2s_init(&state, 32u) != 0) goto cleanup;
    initialized = 1;
    if (blake2s_update(&state, label, sizeof(label) - 1u) != 0 ||
        blake2s_update(&state, &backend, 1u) != 0 ||
        blake2s_update(&state, function_id, 16u) != 0 ||
        blake2s_update(&state, module_ticket, 32u) != 0 ||
        blake2s_update(&state, binding_size, sizeof(binding_size)) != 0 ||
        (module_binding_size && blake2s_update(
            &state, module_binding, module_binding_size) != 0) ||
        blake2s_update(&state, manifest_digest, 32u) != 0 ||
        blake2s_update(&state, image_digest, 32u) != 0 ||
        blake2s_update(&state, encoded_route_size,
                       sizeof(encoded_route_size)) != 0 ||
        blake2s_update(&state, route, route_size) != 0 ||
        blake2s_final(&state, output, 32u) != 0) {
        goto cleanup;
    }
    ok = 1;
cleanup:
    if (initialized) crypto_wipe(&state, sizeof(state));
    crypto_wipe(binding_size, sizeof(binding_size));
    crypto_wipe(encoded_route_size, sizeof(encoded_route_size));
    if (!ok) crypto_wipe(output, 32u);
    return ok;
}

static void gate_close_handle(void **handle)
{
    if (handle && *handle) {
        dlclose(*handle);
        *handle = NULL;
    }
}

static int gate_aot_acquire_bound(
    void *user, const pyo_aot_binding_input *binding,
    pyo_aot_record *record_out);
static int gate_aot_commit(void *user, pyo_aot_record *record);
static void gate_aot_release(void *user, pyo_aot_record *record);

static char *gate_v6_island_path(
    const char *cache_root, const uint8_t island_id[16])
{
    static const char digits[] = "0123456789abcdef";
    char leaf[38];
    size_t index;
    if (!cache_root || !island_id) return NULL;
    leaf[0] = 'i';
    leaf[1] = '-';
    for (index = 0u; index < 16u; ++index) {
        leaf[2u + index * 2u] = digits[island_id[index] >> 4u];
        leaf[3u + index * 2u] = digits[island_id[index] & 0x0fu];
    }
    memcpy(leaf + 34u, ".so", 4u);
    return gate_cache_path(cache_root, leaf);
}

static void gate_v6_close_island(pyo_stage0_v6_island_runtime *island)
{
    if (!island) return;
    if (island->cython_opened && island->cython_close) {
        (void)island->cython_close();
        island->cython_opened = 0u;
    }
    if (island->aot_context && island->aot_close) {
        (void)island->aot_close(island->aot_context);
        island->aot_context = NULL;
    }
    gate_close_handle(&island->handle);
    gate_release_path(&island->path, &island->owns_path);
    island->aot_execute_bound = NULL;
    island->aot_close = NULL;
    island->aot_free = NULL;
    island->cython_open = NULL;
    island->cython_execute_bound = NULL;
    island->cython_free = NULL;
    island->cython_close = NULL;
    island->vm_execute = NULL;
    island->cython_opened = 0u;
    island->loaded = 0u;
}

static int gate_v6_load_aot_island(
    pyo_stage0_gate_context *context, uint32_t island_index)
{
    pyo_stage0_v6_island_runtime *island;
    const pyo_stage0_v6_section *section;
    pyo_u32_fn aot_abi;
    pyo_u32_fn aot_variant;
    pyo_aot_open_fn aot_open;
    pyo_android_aot_open_config aot_config;
    uint8_t image_digest[32] = {0};
    uint64_t raw_size = 0u;
    int result = 0;
    if (!context || !context->v6_mode || !context->v6_prefix ||
        !context->cache_root || island_index >= context->v6_island_count) {
        return 0;
    }
    island = &context->v6_islands[island_index];
    if (island->backend != PYO_STAGE0_V6_BACKEND_AOT ||
        island->python_abi != PYO_STAGE0_V6_ABI_NONE ||
        island->section_ordinal >= context->v6_prefix->section_count) {
        return 0;
    }
    if (island->loaded) {
        return island->handle && island->aot_context &&
            island->aot_execute_bound && island->aot_close && island->aot_free;
    }
    section = &context->v6_prefix->sections[island->section_ordinal];
    if (section->kind != PYO_STAGE0_V6_AOT_SECTION_KIND ||
        crypto_verify16(section->island_id, island->island_id) != 0) {
        return 0;
    }
    island->path = gate_v6_island_path(context->cache_root, island->island_id);
    if (!island->path || pyo_stage0_v6_prefix_unlock_file(
            context->v6_prefix, island->section_ordinal, island->path,
            &raw_size) != 0 || raw_size != section->raw_size) {
        goto cleanup;
    }
    island->owns_path = 1u;
    if (!gate_file_digests(
            island->path, raw_size, section->raw_digest, image_digest, NULL) ||
        crypto_verify32(image_digest, island->image_digest) != 0) {
        goto cleanup;
    }
    island->handle = dlopen(island->path, RTLD_NOW | RTLD_LOCAL);
    if (!island->handle) goto cleanup;
    aot_abi = (pyo_u32_fn)gate_symbol(
        island->handle, "pyo_android_aot_abi");
    aot_variant = (pyo_u32_fn)gate_symbol(
        island->handle, "pyo_android_aot_variant");
    aot_open = (pyo_aot_open_fn)gate_symbol(
        island->handle, "pyo_android_aot_open");
    island->aot_execute_bound = (pyo_aot_execute_bound_fn)gate_symbol(
        island->handle, "pyo_android_aot_execute_bound");
    island->aot_close = (pyo_aot_close_fn)gate_symbol(
        island->handle, "pyo_android_aot_close");
    island->aot_free = (pyo_aot_free_fn)gate_symbol(
        island->handle, "pyo_android_aot_free");
    if (!aot_abi || !aot_variant || !aot_open ||
        !island->aot_execute_bound || !island->aot_close ||
        !island->aot_free || aot_abi() != PYO_ANDROID_AOT_ABI_VERSION ||
        aot_variant() != context->variant_word) goto cleanup;
    memset(&aot_config, 0, sizeof(aot_config));
    aot_config.struct_size = PYO_ANDROID_AOT_OPEN_CONFIG_V3_SIZE;
    aot_config.abi_version = PYO_ANDROID_AOT_ABI_VERSION;
    aot_config.flags = PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND |
                       PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND;
    aot_config.user = context;
    aot_config.release = gate_aot_release;
    aot_config.guard_mode = context->aot_guard_mode;
    aot_config.guard_diagnostics_out = &island->guard_diagnostics;
    aot_config.manifest_digest = island->manifest_digest;
    aot_config.manifest_digest_size = sizeof(island->manifest_digest);
    aot_config.image_digest = island->image_digest;
    aot_config.image_digest_size = sizeof(island->image_digest);
    aot_config.guard_generation_out = &island->guard_generation;
    aot_config.acquire_bound = gate_aot_acquire_bound;
    aot_config.commit = gate_aot_commit;
    if (aot_open(&aot_config, &island->aot_context) != 0 ||
        !island->aot_context) goto cleanup;
    island->loaded = 1u;
    result = 1;

cleanup:
    crypto_wipe(image_digest, sizeof(image_digest));
    if (!result) gate_v6_close_island(island);
    return result;
}

static int gate_v6_vm_entry_name(
    const uint8_t function_id[16], char *output, size_t capacity)
{
    static const char digits[] = "0123456789abcdef";
    static const char prefix[] = "_pyo_vm_entry_";
    size_t index;
    if (!function_id || !output ||
        capacity < sizeof(prefix) - 1u + 32u + 1u) return 0;
    memcpy(output, prefix, sizeof(prefix) - 1u);
    for (index = 0u; index < 16u; ++index) {
        output[sizeof(prefix) - 1u + index * 2u] =
            digits[function_id[index] >> 4u];
        output[sizeof(prefix) - 1u + index * 2u + 1u] =
            digits[function_id[index] & 0x0fu];
    }
    output[sizeof(prefix) - 1u + 32u] = '\0';
    return 1;
}

static int gate_v6_load_vm_island(
    pyo_stage0_gate_context *context, uint32_t island_index)
{
    pyo_stage0_v6_island_runtime *island;
    const pyo_stage0_v6_section *section;
    uint8_t image_digest[32] = {0};
    uint64_t raw_size = 0u;
    char entry_name[64];
    const uint8_t *function_id;
    int result = 0;

    if (!context || !context->v6_mode || !context->v6_prefix ||
        !context->cache_root || island_index >= context->v6_island_count ||
        !context->v6_functions) return 0;
    island = &context->v6_islands[island_index];
    if (island->backend != PYO_STAGE0_V6_BACKEND_VM ||
        island->python_abi != PYO_STAGE0_V6_ABI_NONE ||
        island->function_count != 1u ||
        island->function_start >= context->v6_function_count ||
        island->section_ordinal >= context->v6_prefix->section_count) {
        return 0;
    }
    if (island->loaded) {
        return island->handle && island->vm_execute;
    }
    section = &context->v6_prefix->sections[island->section_ordinal];
    if (section->kind != PYO_STAGE0_V6_VM_SECTION_KIND ||
        crypto_verify16(section->island_id, island->island_id) != 0) {
        return 0;
    }
    function_id = context->v6_functions[island->function_start].function_id;
    if (!gate_v6_vm_entry_name(function_id, entry_name, sizeof(entry_name))) {
        return 0;
    }
    island->path = gate_v6_island_path(context->cache_root, island->island_id);
    if (!island->path || pyo_stage0_v6_prefix_unlock_file(
            context->v6_prefix, island->section_ordinal, island->path,
            &raw_size) != 0 || raw_size != section->raw_size) {
        goto cleanup;
    }
    island->owns_path = 1u;
    if (!gate_file_digests(
            island->path, raw_size, section->raw_digest, image_digest, NULL) ||
        crypto_verify32(image_digest, island->image_digest) != 0) {
        goto cleanup;
    }
    island->handle = dlopen(island->path, RTLD_NOW | RTLD_LOCAL);
    if (!island->handle) goto cleanup;
    island->vm_execute = (pyo_vm_execute_fn)gate_symbol(
        island->handle, entry_name);
    if (!island->vm_execute) goto cleanup;
    island->loaded = 1u;
    result = 1;
cleanup:
    crypto_wipe(image_digest, sizeof(image_digest));
    crypto_wipe(entry_name, sizeof(entry_name));
    if (!result) gate_v6_close_island(island);
    return result;
}

static int gate_valid_vm_result(const uint8_t *data, size_t size)
{
    if (!data || size != 18u || memcmp(data, "PYOI64V1", 8u) != 0 ||
        data[8] != 0u) {
        return 0;
    }
    return data[9] <= 1u;
}

static int gate_stat_identity_equal(
    const struct stat *left, const struct stat *right)
{
    return left && right && left->st_dev == right->st_dev &&
        left->st_ino == right->st_ino && left->st_size == right->st_size;
}

static int gate_make_cython_import_lease(
    pyo_stage0_gate_context *context,
    const pyo_stage0_v6_island_runtime *island,
    const uint8_t module_digest[32], const struct stat *identity,
    uint8_t output[PYO_STAGE0_GATE_LEASE_SIZE])
{
    static const uint8_t label[] = "pyobfuscator-v6-cython-import-v1\0";
    blake2s_state state;
    uint8_t index_bytes[4];
    uint8_t identity_bytes[24];
    uint8_t first[32];
    int ok = 0;
    if (!context || !island || !module_digest || !identity || !output ||
        !context->v6_mode) return 0;
    put_u32(index_bytes, island->section_ordinal);
    put_u64(identity_bytes, (uint64_t)identity->st_dev);
    put_u64(identity_bytes + 8u, (uint64_t)identity->st_ino);
    put_u64(identity_bytes + 16u, (uint64_t)identity->st_size);
    if (blake2s_init_key(&state, 32u, context->token, 32u) != 0 ||
        blake2s_update(&state, label, sizeof(label) - 1u) != 0 ||
        blake2s_update(&state, context->context_digest, 32u) != 0 ||
        blake2s_update(&state, index_bytes, sizeof(index_bytes)) != 0 ||
        blake2s_update(&state, island->island_id, sizeof(island->island_id)) != 0 ||
        blake2s_update(&state, module_digest, 32u) != 0 ||
        blake2s_update(&state, island->image_digest, 32u) != 0 ||
        blake2s_update(&state, identity_bytes, sizeof(identity_bytes)) != 0 ||
        blake2s_final(&state, first, sizeof(first)) != 0) goto cleanup;
    crypto_wipe(&state, sizeof(state));
    if (blake2s_init_key(&state, 32u, context->token, 32u) != 0 ||
        blake2s_update(&state, label, sizeof(label) - 1u) != 0 ||
        blake2s_update(&state, first, sizeof(first)) != 0 ||
        blake2s_update(&state, context->context_digest, 32u) != 0 ||
        blake2s_update(&state, island->manifest_digest, 32u) != 0 ||
        blake2s_update(&state, island->image_digest, 32u) != 0 ||
        blake2s_final(&state, output + 32u, 32u) != 0) goto cleanup;
    memcpy(output, first, sizeof(first));
    ok = 1;
cleanup:
    crypto_wipe(&state, sizeof(state));
    crypto_wipe(index_bytes, sizeof(index_bytes));
    crypto_wipe(identity_bytes, sizeof(identity_bytes));
    crypto_wipe(first, sizeof(first));
    if (!ok) crypto_wipe(output, PYO_STAGE0_GATE_LEASE_SIZE);
    return ok;
}

static int gate_v6_cython_module_name(
    const uint8_t island_id[16], char *output, size_t capacity)
{
    static const char prefix[] = "_pyo_island_";
    static const char digits[] = "0123456789abcdef";
    size_t index;
    if (!island_id || !output || capacity < sizeof(prefix) + 32u) return 0;
    memcpy(output, prefix, sizeof(prefix) - 1u);
    for (index = 0u; index < 16u; ++index) {
        output[sizeof(prefix) - 1u + index * 2u] =
            digits[island_id[index] >> 4u];
        output[sizeof(prefix) - 1u + index * 2u + 1u] =
            digits[island_id[index] & 0x0fu];
    }
    output[sizeof(prefix) - 1u + 32u] = '\0';
    return 1;
}

int pyo_stage0_gate_prepare_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t function_id[16],
    char *module_name_out, size_t module_name_capacity,
    char *path_out, size_t path_capacity,
    uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE])
{
    pyo_stage0_v6_function_runtime *function;
    pyo_stage0_v6_island_runtime *island;
    const pyo_stage0_v6_section *section;
    uint8_t module_digest[32] = {0};
    uint8_t image_digest[32] = {0};
    struct stat identity;
    uint64_t raw_size = 0u;
    size_t path_size;
    int staged_here = 0;
    int result = -1;

    memset(&identity, 0, sizeof(identity));
    if (import_lease) crypto_wipe(import_lease, PYO_STAGE0_GATE_LEASE_SIZE);
    if (!context || context->closed || !context->v6_mode ||
        !context->v6_prefix || !context->cache_root || !function_id ||
        !module_name_out || !path_out || !import_lease ||
        context->cython_import_lease_live ||
        module_name_capacity < sizeof("_pyo_island_") + 32u ||
        path_capacity < 2u) return -1;
    function = gate_v6_find_function(context, function_id);
    if (!function || function->island_index >= context->v6_island_count) return -1;
    island = &context->v6_islands[function->island_index];
    if (island->backend != PYO_STAGE0_V6_BACKEND_CYTHON ||
        (island->python_abi != PYO_STAGE0_V6_ABI_CP39 &&
         island->python_abi != PYO_STAGE0_V6_ABI_CP313) ||
        island->section_ordinal >= context->v6_prefix->section_count) return -1;
    section = &context->v6_prefix->sections[island->section_ordinal];
    if (section->kind != PYO_STAGE0_V6_CYTHON_SECTION_KIND ||
        crypto_verify16(section->island_id, island->island_id) != 0) return -1;
    if (!gate_v6_cython_module_name(
            island->island_id, module_name_out, module_name_capacity)) return -1;
    if (!digest_bytes(
            (const uint8_t *)module_name_out, strlen(module_name_out), module_digest)) {
        goto cleanup;
    }
    if (island->loaded) {
        if (!island->path || !island->handle || !island->cython_opened ||
            !island->cython_execute_bound || !island->cython_free ||
            !island->cython_close) goto cleanup;
        path_size = strlen(island->path) + 1u;
        if (path_size > path_capacity) goto cleanup;
        memcpy(path_out, island->path, path_size);
        result = 0;
        goto cleanup;
    }
    if (island->path || island->handle) goto cleanup;
    island->path = gate_v6_island_path(context->cache_root, island->island_id);
    if (island->path) staged_here = 1;
    if (!island->path || pyo_stage0_v6_prefix_unlock_file(
            context->v6_prefix, island->section_ordinal, island->path,
            &raw_size) != 0 || raw_size != section->raw_size) goto cleanup;
    island->owns_path = 1u;
    if (!gate_file_digests(
            island->path, raw_size, section->raw_digest, image_digest,
            &identity) || crypto_verify32(image_digest, island->image_digest) != 0 ||
        !gate_make_cython_import_lease(
            context, island, module_digest, &identity, import_lease)) goto cleanup;
    path_size = strlen(island->path) + 1u;
    if (path_size > path_capacity) goto cleanup;
    memcpy(path_out, island->path, path_size);
    memcpy(context->cython_import_lease, import_lease,
           PYO_STAGE0_GATE_LEASE_SIZE);
    context->cython_import_lease_live = 1u;
    context->cython_import_island = function->island_index;
    memcpy(context->cython_import_module_digest, module_digest, sizeof(module_digest));
    context->cython_import_identity = identity;
    result = 0;

cleanup:
    crypto_wipe(module_digest, sizeof(module_digest));
    crypto_wipe(image_digest, sizeof(image_digest));
    crypto_wipe(&identity, sizeof(identity));
    if (result != 0) {
        crypto_wipe(context->cython_import_lease,
                    sizeof(context->cython_import_lease));
        context->cython_import_lease_live = 0u;
        context->cython_import_island = UINT32_MAX;
        if (staged_here) gate_v6_close_island(island);
        if (module_name_out && module_name_capacity) module_name_out[0] = '\0';
        if (path_out && path_capacity) path_out[0] = '\0';
    }
    return result;
}

int pyo_stage0_gate_bind_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE],
    size_t import_lease_size)
{
    pyo_stage0_v6_island_runtime *island;
    pyo_u32_fn cython_abi;
    pyo_u32_fn cython_variant;
    uint8_t image_digest[32] = {0};
    uint8_t expected_lease[PYO_STAGE0_GATE_LEASE_SIZE] = {0};
    struct stat identity;
    const pyo_stage0_v6_section *section = NULL;
    int result = -1;
    memset(&identity, 0, sizeof(identity));
    if (!context || context->closed || !context->v6_mode ||
        !import_lease || import_lease_size != PYO_STAGE0_GATE_LEASE_SIZE ||
        !context->cython_import_lease_live ||
        context->cython_import_island >= context->v6_island_count ||
        crypto_verify64(import_lease, context->cython_import_lease) != 0) return -1;
    island = &context->v6_islands[context->cython_import_island];
    if (!context->v6_prefix || island->section_ordinal >=
            context->v6_prefix->section_count || !island->path || island->loaded ||
        (section = &context->v6_prefix->sections[island->section_ordinal]) == NULL ||
        section->kind != PYO_STAGE0_V6_CYTHON_SECTION_KIND ||
        crypto_verify16(section->island_id, island->island_id) != 0 ||
        !gate_file_digests(
            island->path, section->raw_size, section->raw_digest,
            image_digest, &identity) ||
        !gate_stat_identity_equal(&identity, &context->cython_import_identity) ||
        crypto_verify32(image_digest, island->image_digest) != 0 ||
        !gate_make_cython_import_lease(
            context, island, context->cython_import_module_digest,
            &identity, expected_lease) ||
        crypto_verify64(expected_lease, import_lease) != 0) goto cleanup;
    island->handle = dlopen(island->path, RTLD_NOW | RTLD_LOCAL);
    if (!island->handle) goto cleanup;
    cython_abi = (pyo_u32_fn)gate_symbol(island->handle, "pyo_cython_abi");
    cython_variant = (pyo_u32_fn)gate_symbol(
        island->handle, "pyo_cython_variant");
    island->cython_open = (pyo_cython_open_fn)gate_symbol(
        island->handle, "pyo_cython_open");
    island->cython_execute_bound = (pyo_cython_execute_bound_fn)gate_symbol(
        island->handle, "pyo_cython_execute_bound");
    island->cython_free = (pyo_cython_free_fn)gate_symbol(
        island->handle, "pyo_cython_free");
    island->cython_close = (pyo_cython_close_fn)gate_symbol(
        island->handle, "pyo_cython_close");
    if (!cython_abi || !cython_variant || !island->cython_open ||
        !island->cython_execute_bound || !island->cython_free ||
        !island->cython_close || cython_abi() != 0x00010000u ||
        cython_variant() != context->variant_word ||
        island->cython_open(
            island->manifest_digest, sizeof(island->manifest_digest)) != 0) goto cleanup;
    island->cython_opened = 1u;
    island->loaded = 1u;
    crypto_wipe(context->cython_import_lease,
                sizeof(context->cython_import_lease));
    context->cython_import_lease_live = 0u;
    context->cython_import_island = UINT32_MAX;
    crypto_wipe(context->cython_import_module_digest,
                sizeof(context->cython_import_module_digest));
    crypto_wipe(&context->cython_import_identity,
                sizeof(context->cython_import_identity));
    result = 0;
cleanup:
    crypto_wipe(image_digest, sizeof(image_digest));
    crypto_wipe(expected_lease, sizeof(expected_lease));
    crypto_wipe(&identity, sizeof(identity));
    if (result != 0) {
        gate_v6_close_island(island);
        crypto_wipe(context->cython_import_lease,
                    sizeof(context->cython_import_lease));
        context->cython_import_lease_live = 0u;
        context->cython_import_island = UINT32_MAX;
        crypto_wipe(context->cython_import_module_digest,
                    sizeof(context->cython_import_module_digest));
        crypto_wipe(&context->cython_import_identity,
                    sizeof(context->cython_import_identity));
    }
    return result;
}

int pyo_stage0_gate_abort_cython_import(
    pyo_stage0_gate_context *context,
    const uint8_t import_lease[PYO_STAGE0_GATE_LEASE_SIZE],
    size_t import_lease_size)
{
    uint32_t island_index;
    if (!context || context->closed || !context->v6_mode || !import_lease ||
        import_lease_size != PYO_STAGE0_GATE_LEASE_SIZE ||
        !context->cython_import_lease_live ||
        crypto_verify64(import_lease, context->cython_import_lease) != 0 ||
        context->cython_import_island >= context->v6_island_count) return -1;
    island_index = context->cython_import_island;
    gate_v6_close_island(&context->v6_islands[island_index]);
    crypto_wipe(context->cython_import_lease,
                sizeof(context->cython_import_lease));
    context->cython_import_lease_live = 0u;
    context->cython_import_island = UINT32_MAX;
    crypto_wipe(context->cython_import_module_digest,
                sizeof(context->cython_import_module_digest));
    crypto_wipe(&context->cython_import_identity,
                sizeof(context->cython_import_identity));
    return 0;
}

static int gate_aot_acquire_bound(
    void *user, const pyo_aot_binding_input *binding,
    pyo_aot_record *record_out)
{
    pyo_stage0_gate_context *context = (pyo_stage0_gate_context *)user;
    pyo_sector_function_lease *lease = NULL;
    const uint8_t *program;
    const uint8_t *module_binding;
    const uint8_t *function_id;
    const uint8_t *backend_binding;
    uint8_t expected_backend_binding[32] = {0};
    size_t program_size = 0u;
    size_t module_binding_size = 0u;
    uint8_t backend;
    const uint8_t *manifest_digest;
    const uint8_t *image_digest;
    int sector_result;
    if (!context || context->closed || context->active_aot_lease || !binding ||
        !context->guard_active || context->guard_payload_kind != 3u ||
        context->guard_stage_mask != PYO_GATE_GUARD_LEASE_MASK ||
        !binding->function_id || !binding->route || !binding->route_size ||
        !binding->module_ticket || binding->module_ticket_size != 32u ||
        !record_out || !context->sector_acquire_bound ||
        !context->sector_lease_program || !context->sector_lease_module_binding ||
        !context->sector_lease_function_id || !context->sector_lease_backend ||
        !context->sector_lease_backend_binding ||
        !context->sector_release_bound) {
        return context && context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
            ? PYO_ANDROID_AOT_AUDIT_ACQUIRE_GATE_STATE : -1;
    }
    memset(record_out, 0, sizeof(*record_out));
    manifest_digest = context->aot_manifest_digest;
    image_digest = context->aot_image_digest;
    if (context->v6_mode) {
        pyo_stage0_v6_function_runtime *function;
        pyo_stage0_v6_island_runtime *island;
        if (context->active_aot_island >= context->v6_island_count ||
            !(function = gate_v6_find_function(
                  context, binding->function_id)) ||
            function->island_index != context->active_aot_island) {
            return context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
                ? PYO_ANDROID_AOT_AUDIT_ACQUIRE_FUNCTION_ID : -1;
        }
        island = &context->v6_islands[context->active_aot_island];
        if (!island->loaded ||
            island->backend != PYO_STAGE0_V6_BACKEND_AOT) {
            return context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
                ? PYO_ANDROID_AOT_AUDIT_ACQUIRE_GATE_STATE : -1;
        }
        manifest_digest = island->manifest_digest;
        image_digest = island->image_digest;
    }
    sector_result = context->sector_acquire_bound(
        context->sector_reader, binding->route, binding->route_size,
        binding->module_ticket, binding->module_ticket_size, &lease);
    if (sector_result != 0 || !lease) {
        if (lease) context->sector_release_bound(lease);
        if (context->aot_guard_mode != PYO_ANDROID_GUARD_AUDIT) return -1;
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_STATE) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_STATE;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_NOT_FOUND) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_NOT_FOUND;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_CATALOG) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_CATALOG;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_RECORD) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_RECORD;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_KIND) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_KIND;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_DECRYPT) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_DECRYPT;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_ENVELOPE) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_ENVELOPE;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_TICKET) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_TICKET;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_ROUTE) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_ROUTE;
        }
        if (sector_result == PYO_SECTOR_BOUND_ACQUIRE_ERROR_IR) {
            return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR_IR;
        }
        return PYO_ANDROID_AOT_AUDIT_ACQUIRE_SECTOR;
    }
    if (!gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_SECTOR_ACQUIRE,
            context->guard_transaction_digest,
            sizeof(context->guard_transaction_digest))) {
        context->sector_release_bound(lease);
        gate_guard_reset_transaction(context);
        return context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
            ? PYO_ANDROID_AOT_AUDIT_ACQUIRE_GATE_STATE : -1;
    }
    program = context->sector_lease_program(lease, &program_size);
    module_binding = context->sector_lease_module_binding(
        lease, &module_binding_size);
    function_id = context->sector_lease_function_id(lease);
    backend = context->sector_lease_backend(lease);
    backend_binding = context->sector_lease_backend_binding(lease);
    if (!program || !program_size || (!module_binding && module_binding_size) ||
        !function_id || backend != 3u || !backend_binding) {
        context->sector_release_bound(lease);
        gate_guard_reset_transaction(context);
        return context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
            ? PYO_ANDROID_AOT_AUDIT_ACQUIRE_LEASE : -1;
    }
    if (!gate_equal16(function_id, binding->function_id)) {
        context->sector_release_bound(lease);
        gate_guard_reset_transaction(context);
        return context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
            ? PYO_ANDROID_AOT_AUDIT_ACQUIRE_FUNCTION_ID : -1;
    }
    if (!gate_backend_binding(
            expected_backend_binding, 3u, function_id,
            binding->module_ticket, module_binding, module_binding_size,
            manifest_digest, image_digest,
            binding->route, binding->route_size) ||
        crypto_verify32(expected_backend_binding, backend_binding) != 0) {
        crypto_wipe(expected_backend_binding, sizeof(expected_backend_binding));
        context->sector_release_bound(lease);
        gate_guard_reset_transaction(context);
        return context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
            ? PYO_ANDROID_AOT_AUDIT_RECORD_BINDING : -1;
    }
    if (!gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_DISPATCH,
            backend_binding, 32u)) {
        crypto_wipe(expected_backend_binding, sizeof(expected_backend_binding));
        context->sector_release_bound(lease);
        gate_guard_reset_transaction(context);
        return context->aot_guard_mode == PYO_ANDROID_GUARD_AUDIT
            ? PYO_ANDROID_AOT_AUDIT_ACQUIRE_GATE_STATE : -1;
    }
    crypto_wipe(expected_backend_binding, sizeof(expected_backend_binding));
    context->active_aot_lease = lease;
    memcpy(record_out->function_id, function_id, 16u);
    record_out->module_ticket = binding->module_ticket;
    record_out->module_ticket_size = binding->module_ticket_size;
    record_out->module_binding = module_binding;
    record_out->module_binding_size = module_binding_size;
    record_out->ir = program;
    record_out->ir_size = program_size;
    record_out->manifest_digest = manifest_digest;
    record_out->manifest_digest_size = 32u;
    record_out->image_digest = image_digest;
    record_out->image_digest_size = 32u;
    return 0;
}

static int gate_aot_commit(void *user, pyo_aot_record *record)
{
    pyo_stage0_gate_context *context = (pyo_stage0_gate_context *)user;
    const uint8_t *backend_binding;
    if (!context || context->closed || !context->active_aot_lease ||
        !record || !context->sector_commit_bound ||
        !context->sector_lease_backend_binding ||
        !context->guard_active || context->guard_payload_kind != 3u) return -1;
    backend_binding = context->sector_lease_backend_binding(
        context->active_aot_lease);
    if (!backend_binding || !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_DISPATCH,
            record->function_id, sizeof(record->function_id)) ||
        !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_RATCHET_COMMIT,
            backend_binding, 32u) || !gate_guard_complete(context) ||
        context->sector_commit_bound(context->active_aot_lease) != 0) {
        gate_guard_reset_transaction(context);
        return -1;
    }
    gate_guard_commit_success(context);
    return 0;
}

static void gate_aot_release(void *user, pyo_aot_record *record)
{
    pyo_stage0_gate_context *context = (pyo_stage0_gate_context *)user;
    (void)record;
    if (!context || !context->active_aot_lease) return;
    if (context->sector_release_bound) {
        context->sector_release_bound(context->active_aot_lease);
    }
    context->active_aot_lease = NULL;
    if (context->guard_active && context->guard_payload_kind == 3u) {
        gate_guard_reset_transaction(context);
    }
}

static int gate_open_internal(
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
    int finalize_context,
    pyo_stage0_gate_context **context_out)
{
    pyo_stage0_gate_context *context = NULL;
    pyo_sector_open_file_fn sector_open;
    pyo_u32_fn sector_abi;
    pyo_u32_fn sector_variant;
    pyo_u32_fn aot_abi;
    pyo_u32_fn aot_variant;
    pyo_aot_open_fn aot_open;
    pyo_u32_fn cython_abi;
    pyo_u32_fn cython_variant;
    pyo_cython_init_fn cython_init;
    pyo_android_aot_open_config aot_config;
    uint8_t zero_digest[32] = {0};
    (void)cache_root;
    if (!context_out || !reader_path || !reader_digest || !sector_path || !sector_digest ||
        !project_token || !target || !profile || variant_word != (uint32_t)PYO_VARIANT_WORD ||
        !reader_size || reader_size > PYO_STAGE0_MAX_READER ||
        !sector_size || sector_offset > UINT64_MAX - sector_size ||
        (!!aot_path != !!aot_digest) || (!!aot_path != !!aot_manifest_digest) ||
        (!!cython_path != !!cython_digest) ||
        (!!cython_path != !!cython_manifest_digest) ||
        (aot_path && !aot_size) ||
        (aot_guard_mode != PYO_ANDROID_GUARD_AUDIT &&
         aot_guard_mode != PYO_ANDROID_GUARD_STRICT) ||
        (cython_path && (!cython_size || !cython_init_symbol || !*cython_init_symbol)) ||
        (!aot_path && aot_size) || (!cython_path && cython_size)) return -1;
    *context_out = NULL;
    context = (pyo_stage0_gate_context *)calloc(1u, sizeof(*context));
    if (!context) return -1;
    context->reader_size = reader_size;
    context->sector_size = sector_size;
    context->aot_size = aot_size;
    context->cython_size = cython_size;
    context->variant_word = variant_word;
    context->target = target;
    context->profile = profile;
    context->aot_guard_mode = aot_guard_mode;
    context->active_aot_island = UINT32_MAX;
    context->result_aot_island = UINT32_MAX;
    context->result_cython_island = UINT32_MAX;
    context->result_vm_island = UINT32_MAX;
    context->cython_import_island = UINT32_MAX;
    memcpy(context->token, project_token, 32u);
    memcpy(context->reader_digest, reader_digest, 32u);
    memcpy(context->sector_digest, sector_digest, 32u);
    if (aot_digest) memcpy(context->aot_file_digest, aot_digest, 32u);
    else memcpy(context->aot_file_digest, zero_digest, 32u);
    if (aot_manifest_digest) {
        memcpy(context->aot_manifest_digest, aot_manifest_digest, 32u);
    } else {
        memcpy(context->aot_manifest_digest, zero_digest, 32u);
    }
    if (cython_digest) memcpy(context->cython_file_digest, cython_digest, 32u);
    else memcpy(context->cython_file_digest, zero_digest, 32u);
    if (cython_manifest_digest) {
        memcpy(context->cython_manifest_digest, cython_manifest_digest, 32u);
    } else {
        memcpy(context->cython_manifest_digest, zero_digest, 32u);
    }
    if (!gate_file_digest(reader_path, reader_size, reader_digest, NULL)) goto fail;
    if (!gate_file_range_digest(
            sector_path, sector_offset, sector_size, sector_digest, NULL)) goto fail;
    context->reader_path = gate_strdup(reader_path);
    context->sector_path = gate_strdup(sector_path);
    if (!context->reader_path || !context->sector_path) goto fail;
    context->sector_handle = dlopen(reader_path, RTLD_NOW | RTLD_LOCAL);
    if (!context->sector_handle) goto fail;
    sector_open = (pyo_sector_open_file_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_open_file");
    context->sector_read = (pyo_sector_read_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_read");
    context->sector_exists = (pyo_sector_exists_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_exists");
    context->sector_children = (pyo_sector_children_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_children");
    context->sector_execute = (pyo_sector_execute_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_execute");
    context->sector_ir_execute = (pyo_sector_ir_execute_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_ir_execute");
    context->sector_acquire_bound = (pyo_sector_acquire_bound_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_acquire_bound");
    context->sector_lease_program = (pyo_sector_lease_bytes_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_lease_program");
    context->sector_lease_module_binding = (pyo_sector_lease_bytes_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_lease_module_binding");
    context->sector_lease_function_id = (pyo_sector_lease_function_id_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_lease_function_id");
    context->sector_lease_backend = (pyo_sector_lease_backend_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_lease_backend");
    context->sector_lease_backend_binding =
        (pyo_sector_lease_backend_binding_fn)gate_symbol(
            context->sector_handle, "pyo_android_sector_lease_backend_binding");
    context->sector_commit_bound = (pyo_sector_commit_bound_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_commit_bound");
    context->sector_release_bound = (pyo_sector_release_bound_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_release_bound");
    context->sector_free = (pyo_sector_free_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_free");
    context->sector_close = (pyo_sector_close_fn)gate_symbol(
        context->sector_handle, "pyo_android_sector_close");
    sector_abi = (pyo_u32_fn)gate_symbol(context->sector_handle, "pyo_android_sector_abi");
    sector_variant = (pyo_u32_fn)gate_symbol(context->sector_handle, "pyo_android_sector_variant");
    if (!sector_open || !context->sector_read || !context->sector_exists ||
        !context->sector_children || !context->sector_execute ||
        !context->sector_ir_execute || !context->sector_acquire_bound ||
        !context->sector_lease_program ||
        !context->sector_lease_module_binding ||
        !context->sector_lease_function_id ||
        !context->sector_lease_backend ||
        !context->sector_lease_backend_binding ||
        !context->sector_commit_bound || !context->sector_release_bound ||
        !context->sector_free || !context->sector_close || !sector_abi || !sector_variant ||
        sector_abi() != 0x00030003u || sector_variant() != variant_word) goto fail;
    if (sector_open(
            sector_path, sector_offset, sector_size, project_token, target,
            profile, &context->sector_reader) != 0 || !context->sector_reader) goto fail;
    if (aot_path) {
        if (!gate_file_digests(
                aot_path, aot_size, aot_digest, context->aot_image_digest,
                NULL)) goto fail;
        context->aot_path = gate_strdup(aot_path);
        context->aot_handle = dlopen(aot_path, RTLD_NOW | RTLD_LOCAL);
        if (!context->aot_path || !context->aot_handle) goto fail;
        aot_abi = (pyo_u32_fn)gate_symbol(context->aot_handle, "pyo_android_aot_abi");
        aot_variant = (pyo_u32_fn)gate_symbol(context->aot_handle, "pyo_android_aot_variant");
        aot_open = (pyo_aot_open_fn)gate_symbol(
            context->aot_handle, "pyo_android_aot_open");
        context->aot_execute_bound = (pyo_aot_execute_bound_fn)gate_symbol(
            context->aot_handle, "pyo_android_aot_execute_bound");
        context->aot_close = (pyo_aot_close_fn)gate_symbol(
            context->aot_handle, "pyo_android_aot_close");
        context->aot_free = (pyo_aot_free_fn)gate_symbol(
            context->aot_handle, "pyo_android_aot_free");
        if (!aot_abi || !aot_variant || !aot_open ||
            !context->aot_execute_bound || !context->aot_close || !context->aot_free ||
            !context->sector_acquire_bound || !context->sector_lease_program ||
            !context->sector_lease_module_binding || !context->sector_lease_function_id ||
            !context->sector_commit_bound ||
            !context->sector_release_bound || aot_abi() != 0x00010000u ||
            aot_variant() != variant_word) goto fail;
        memset(&aot_config, 0, sizeof(aot_config));
        aot_config.struct_size = PYO_ANDROID_AOT_OPEN_CONFIG_V3_SIZE;
        aot_config.abi_version = PYO_ANDROID_AOT_ABI_VERSION;
        aot_config.flags = PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND |
                           PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND;
        aot_config.user = context;
        aot_config.release = gate_aot_release;
        aot_config.guard_mode = aot_guard_mode;
        aot_config.guard_diagnostics_out = &context->aot_guard_diagnostics;
        aot_config.manifest_digest = context->aot_manifest_digest;
        aot_config.manifest_digest_size = sizeof(context->aot_manifest_digest);
        aot_config.image_digest = context->aot_image_digest;
        aot_config.image_digest_size = sizeof(context->aot_image_digest);
        aot_config.guard_generation_out = &context->aot_guard_generation;
        aot_config.acquire_bound = gate_aot_acquire_bound;
        aot_config.commit = gate_aot_commit;
        if (aot_open(&aot_config, &context->aot_context) != 0 ||
            !context->aot_context) goto fail;
    }
    if (cython_path) {
        if (!gate_file_digests(
                cython_path, cython_size, cython_digest,
                context->cython_image_digest, NULL)) goto fail;
        context->cython_path = gate_strdup(cython_path);
        context->cython_handle = dlopen(cython_path, RTLD_NOW | RTLD_LOCAL);
        if (!context->cython_path || !context->cython_handle) goto fail;
        cython_init = (pyo_cython_init_fn)gate_symbol(
            context->cython_handle, cython_init_symbol);
        cython_abi = (pyo_u32_fn)gate_symbol(
            context->cython_handle, "pyo_cython_abi");
        cython_variant = (pyo_u32_fn)gate_symbol(
            context->cython_handle, "pyo_cython_variant");
        context->cython_open = (pyo_cython_open_fn)gate_symbol(
            context->cython_handle, "pyo_cython_open");
        context->cython_execute_bound = (pyo_cython_execute_bound_fn)gate_symbol(
            context->cython_handle, "pyo_cython_execute_bound");
        context->cython_free = (pyo_cython_free_fn)gate_symbol(
            context->cython_handle, "pyo_cython_free");
        context->cython_close = (pyo_cython_close_fn)gate_symbol(
            context->cython_handle, "pyo_cython_close");
        context->python_decref = (pyo_python_decref_fn)dlsym(
            RTLD_DEFAULT, "Py_DecRef");
        if (!cython_init || !cython_abi || !cython_variant ||
            !context->cython_open || !context->cython_execute_bound ||
            !context->cython_free || !context->cython_close ||
            !context->python_decref || cython_abi() != 0x00010000u ||
            cython_variant() != variant_word ||
            !context->sector_acquire_bound ||
            !context->sector_lease_module_binding ||
            !context->sector_lease_function_id ||
            !context->sector_lease_backend ||
            !context->sector_lease_backend_binding ||
            !context->sector_commit_bound || !context->sector_release_bound) {
            goto fail;
        }
        context->cython_module = cython_init();
        if (!context->cython_module || context->cython_open(
                context->cython_manifest_digest,
                sizeof(context->cython_manifest_digest)) != 0) {
            goto fail;
        }
        context->cython_opened = 1u;
    }
#if defined(__ANDROID__)
    memset(&context->guard_integrity_context, 0,
           sizeof(context->guard_integrity_context));
    memset(context->guard_images, 0, sizeof(context->guard_images));
    context->guard_integrity_context.manifest_digest = context->context_digest;
    context->guard_integrity_context.manifest_digest_size =
        sizeof(context->context_digest);
    if (context->aot_path) {
        context->guard_images[context->guard_integrity_context.image_count].path =
            context->aot_path;
        context->guard_images[context->guard_integrity_context.image_count].elf_digest =
            context->aot_image_digest;
        context->guard_images[context->guard_integrity_context.image_count].elf_digest_size =
            sizeof(context->aot_image_digest);
        context->guard_images[context->guard_integrity_context.image_count].file_size =
            context->aot_size;
        context->guard_integrity_context.image_count += 1u;
    }
    if (context->cython_path &&
        context->guard_integrity_context.image_count <
            sizeof(context->guard_images) / sizeof(context->guard_images[0])) {
        context->guard_images[context->guard_integrity_context.image_count].path =
            context->cython_path;
        context->guard_images[context->guard_integrity_context.image_count].elf_digest =
            context->cython_image_digest;
        context->guard_images[context->guard_integrity_context.image_count].elf_digest_size =
            sizeof(context->cython_image_digest);
        context->guard_images[context->guard_integrity_context.image_count].file_size =
            context->cython_size;
        context->guard_integrity_context.image_count += 1u;
    }
#endif
    if (finalize_context && !gate_hash_context(context)) goto fail;
    if (finalize_context && !gate_guard_open(context)) goto fail;
    return (*context_out = context), 0;
fail:
    if (context) {
        gate_guard_reset_transaction(context);
        if (context->active_aot_lease && context->sector_release_bound) {
            context->sector_release_bound(context->active_aot_lease);
            context->active_aot_lease = NULL;
        }
        if (context->active_cython_lease && context->sector_release_bound) {
            context->sector_release_bound(context->active_cython_lease);
            context->active_cython_lease = NULL;
        }
        if (context->cython_opened && context->cython_close) {
            context->cython_close();
            context->cython_opened = 0u;
        }
        if (context->cython_module && context->python_decref) {
            context->python_decref(context->cython_module);
            context->cython_module = NULL;
        }
        if (context->aot_context && context->aot_close) {
            context->aot_close(context->aot_context);
            context->aot_context = NULL;
        }
        if (context->sector_reader && context->sector_close) context->sector_close(context->sector_reader);
        gate_close_handle(&context->cython_handle);
        gate_close_handle(&context->aot_handle);
        gate_close_handle(&context->sector_handle);
        gate_release_path(&context->reader_path, &context->owns_reader_path);
        gate_release_path(&context->sector_path, &context->owns_sector_path);
        gate_release_path(&context->aot_path, &context->owns_aot_path);
        gate_release_path(&context->cython_path, &context->owns_cython_path);
        crypto_wipe(context, sizeof(*context));
        free(context);
    }
    return -1;
}

int pyo_stage0_gate_open(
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
    return gate_open_internal(
        cache_root, reader_path, reader_digest, reader_size,
        sector_path, sector_offset, sector_size, sector_digest,
        project_token, target, profile, variant_word,
        aot_path, aot_digest, aot_manifest_digest, aot_size, aot_guard_mode,
        cython_path, cython_digest, cython_size, cython_init_symbol,
        cython_manifest_digest, 1, context_out);
}

int pyo_stage0_gate_open_v5_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    const char *cython_init_symbol,
    const uint8_t aot_manifest_digest[32],
    const uint8_t cython_manifest_digest[32],
    pyo_stage0_gate_context **context_out)
{
    pyo_stage0_v5_prefix prefix;
    const pyo_stage0_v5_section *reader;
    const pyo_stage0_v5_section *sector;
    const pyo_stage0_v5_section *aot;
    const pyo_stage0_v5_section *cython;
    char *reader_path = NULL;
    char *sector_path = NULL;
    char *aot_path = NULL;
    char *cython_path = NULL;
    pyo_stage0_gate_context *context = NULL;
    int result = -1;

    memset(&prefix, 0, sizeof(prefix));
    if (context_out) *context_out = NULL;
    if (!source_path || !cache_root || !project_token || !context_out ||
        (target != 2u && target != 3u) ||
        variant_word != (uint32_t)PYO_VARIANT_WORD ||
        (aot_guard_mode != PYO_ANDROID_GUARD_AUDIT &&
         aot_guard_mode != PYO_ANDROID_GUARD_STRICT) ||
        !gate_private_cache_root(cache_root) ||
        !v5_parse_prefix(
            source_path, prefix_offset, project_token, target, profile,
            variant_word, &prefix)) {
        goto cleanup;
    }

    reader = v5_find_section(&prefix, 2u);
    sector = v5_find_section(&prefix, 3u);
    aot = v5_find_section(&prefix, 4u);
    cython = v5_find_section(&prefix, 5u);
    if (!reader || !sector ||
        (aot && !aot_manifest_digest) ||
        (cython && (!cython_manifest_digest ||
                    !gate_valid_cython_init_symbol(cython_init_symbol)))) {
        goto cleanup;
    }

    reader_path = gate_cache_path(cache_root, "pyo-reader.so");
    sector_path = gate_cache_path(cache_root, "pyo-sector-graph.bin");
    if (!reader_path || !sector_path ||
        (aot && !(aot_path = gate_cache_path(cache_root, "pyo-aot.so"))) ||
        (cython && !(cython_path = gate_cache_path(cache_root, "pyo-cython.so")))) {
        goto cleanup;
    }

    if (reader->offset > UINT64_MAX - prefix_offset ||
        unlock_v5_section_descriptor_file(
            source_path, prefix_offset + reader->offset, reader->cipher_size,
            reader_path, reader->kind, reader->flags, reader->codec,
            reader->ordinal, reader->raw_size, reader->packed_size,
            reader->raw_digest, reader->packed_digest, reader->cipher_digest,
            reader->nonce, reader->tag, project_token, target, profile,
            prefix.marker, variant_word) != 0 ||
        sector->offset > UINT64_MAX - prefix_offset ||
        unlock_v5_section_descriptor_file(
            source_path, prefix_offset + sector->offset, sector->cipher_size,
            sector_path, sector->kind, sector->flags, sector->codec,
            sector->ordinal, sector->raw_size, sector->packed_size,
            sector->raw_digest, sector->packed_digest, sector->cipher_digest,
            sector->nonce, sector->tag, project_token, target, profile,
            prefix.marker, variant_word) != 0 ||
        (aot && (aot->offset > UINT64_MAX - prefix_offset ||
                 unlock_v5_section_descriptor_file(
                     source_path, prefix_offset + aot->offset, aot->cipher_size,
                     aot_path, aot->kind, aot->flags, aot->codec,
                     aot->ordinal, aot->raw_size, aot->packed_size,
                     aot->raw_digest, aot->packed_digest, aot->cipher_digest,
                     aot->nonce, aot->tag, project_token, target, profile,
                     prefix.marker, variant_word) != 0)) ||
        (cython && (cython->offset > UINT64_MAX - prefix_offset ||
                    unlock_v5_section_descriptor_file(
                        source_path, prefix_offset + cython->offset,
                        cython->cipher_size, cython_path, cython->kind,
                        cython->flags, cython->codec, cython->ordinal,
                        cython->raw_size, cython->packed_size,
                        cython->raw_digest, cython->packed_digest,
                        cython->cipher_digest, cython->nonce, cython->tag,
                        project_token, target, profile, prefix.marker,
                        variant_word) != 0))) {
        goto cleanup;
    }

    if (pyo_stage0_gate_open(
            cache_root, reader_path, reader->raw_digest, reader->raw_size,
            sector_path, 0u, sector->raw_size, sector->raw_digest,
            project_token, target, profile, variant_word,
            aot_path, aot ? aot->raw_digest : NULL,
            aot ? aot_manifest_digest : NULL, aot ? aot->raw_size : 0u,
            aot_guard_mode,
            cython_path, cython ? cython->raw_digest : NULL,
            cython ? cython->raw_size : 0u,
            cython ? cython_init_symbol : NULL,
            cython ? cython_manifest_digest : NULL, &context) != 0 ||
        !context) {
        goto cleanup;
    }

    context->owns_reader_path = 1u;
    context->owns_sector_path = 1u;
    if (aot) context->owns_aot_path = 1u;
    if (cython) context->owns_cython_path = 1u;
    *context_out = context;
    context = NULL;
    result = 0;

cleanup:
    if (context) pyo_stage0_gate_close(context);
    if (result != 0) {
        if (reader_path) (void)remove(reader_path);
        if (sector_path) (void)remove(sector_path);
        if (aot_path) (void)remove(aot_path);
        if (cython_path) (void)remove(cython_path);
    }
    gate_free_path(&reader_path);
    gate_free_path(&sector_path);
    gate_free_path(&aot_path);
    gate_free_path(&cython_path);
    crypto_wipe(&prefix, sizeof(prefix));
    return result;
}

int pyo_stage0_gate_open_v6_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    pyo_stage0_gate_context **context_out)
{
    pyo_stage0_v6_prefix_context *prefix = NULL;
    const pyo_stage0_v6_section *reader;
    const pyo_stage0_v6_section *sector;
    const pyo_stage0_v6_section *catalog_section;
    uint8_t *catalog = NULL;
    size_t catalog_size = 0u;
    char *reader_path = NULL;
    char *sector_path = NULL;
    pyo_stage0_gate_context *context = NULL;
    int result = -1;

    if (context_out) *context_out = NULL;
    if (!source_path || !cache_root || !project_token || !context_out ||
        target != 2u || variant_word != (uint32_t)PYO_VARIANT_WORD ||
        (aot_guard_mode != PYO_ANDROID_GUARD_AUDIT &&
         aot_guard_mode != PYO_ANDROID_GUARD_STRICT) ||
        !gate_private_cache_root(cache_root) ||
        pyo_stage0_v6_prefix_open(
            source_path, prefix_offset, project_token, target, profile,
            variant_word, &prefix) != 0 || !prefix ||
        prefix->section_count < PYO_STAGE0_V6_REQUIRED_SECTIONS) {
        goto cleanup;
    }
    reader = &prefix->sections[1u];
    sector = &prefix->sections[2u];
    catalog_section = &prefix->sections[3u];
    if (reader->kind != 2u || sector->kind != 3u ||
        catalog_section->kind != 4u) goto cleanup;
    reader_path = gate_cache_path(cache_root, "r-0000000000000000.so");
    sector_path = gate_cache_path(cache_root, "s-0000000000000000.bin");
    {
        uint64_t reader_size = 0u;
        uint64_t sector_size = 0u;
        if (!reader_path || !sector_path ||
            pyo_stage0_v6_prefix_unlock_file(
                prefix, reader->ordinal, reader_path, &reader_size) != 0 ||
            reader_size != reader->raw_size ||
            pyo_stage0_v6_prefix_unlock_file(
                prefix, sector->ordinal, sector_path, &sector_size) != 0 ||
            sector_size != sector->raw_size ||
            pyo_stage0_v6_prefix_unlock_memory(
                prefix, catalog_section->ordinal, &catalog,
                &catalog_size) != 0 || catalog_size != catalog_section->raw_size ||
            gate_open_internal(
                cache_root, reader_path, reader->raw_digest, reader_size,
                sector_path, 0u, sector_size, sector->raw_digest,
                project_token, target, profile, variant_word,
                NULL, NULL, NULL, 0u, aot_guard_mode,
                NULL, NULL, 0u, NULL, NULL, 0, &context) != 0 || !context) {
            goto cleanup;
        }
    }
    if (!gate_v6_parse_catalog(
            prefix, catalog, catalog_size, &context->v6_islands,
            &context->v6_island_count, &context->v6_functions,
            &context->v6_function_count)) goto cleanup;
    context->cache_root = gate_strdup(cache_root);
    if (!context->cache_root) goto cleanup;
    context->v6_prefix = prefix;
    prefix = NULL;
    context->v6_mode = 1u;
    memcpy(context->v6_catalog_digest, catalog_section->raw_digest, 32u);
    context->owns_reader_path = 1u;
    context->owns_sector_path = 1u;
    if (!gate_hash_context(context) || !gate_guard_open(context)) goto cleanup;
    *context_out = context;
    context = NULL;
    result = 0;

cleanup:
    if (catalog) {
        pyo_stage0_v6_prefix_free_buffer(catalog, catalog_size);
    }
    if (context) pyo_stage0_gate_close(context);
    if (result != 0) {
        if (reader_path) (void)remove(reader_path);
        if (sector_path) (void)remove(sector_path);
    }
    gate_free_path(&reader_path);
    gate_free_path(&sector_path);
    pyo_stage0_v6_prefix_close(prefix);
    return result;
}

int pyo_stage0_gate_read(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *name, size_t name_size,
    uint8_t **plain_out, size_t *plain_size_out, uint8_t *flags_out)
{
    if (!context || context->closed || !context->sector_read || kind >= 3u) return -1;
    return context->sector_read(context->sector_reader, kind, name, name_size,
                                plain_out, plain_size_out, flags_out);
}

int pyo_stage0_gate_exists(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *name, size_t name_size, uint8_t *flags_out)
{
    if (!context || context->closed || !context->sector_exists || kind >= 3u) return -1;
    return context->sector_exists(context->sector_reader, kind, name, name_size, flags_out);
}

int pyo_stage0_gate_children(
    pyo_stage0_gate_context *context, uint8_t kind,
    const uint8_t *prefix, size_t prefix_size,
    uint8_t **children_out, size_t *children_size_out)
{
    if (!context || context->closed || !context->sector_children || kind >= 3u) return -1;
    return context->sector_children(context->sector_reader, kind, prefix, prefix_size,
                                    children_out, children_size_out);
}

int pyo_stage0_gate_execute(
    pyo_stage0_gate_context *context, const uint8_t *route, size_t route_size,
    const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    if (!context || context->closed || !context->sector_execute) return -1;
    return context->sector_execute(context->sector_reader, route, route_size,
                                   arguments, arguments_size, result_out, result_size_out);
}

int pyo_stage0_gate_issue_lease(
    pyo_stage0_gate_context *context, uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch, uint8_t lease_out[64])
{
    if (!context || context->closed || context->lease_live || !lease_out ||
        !gate_guard_begin(
            context, payload_kind, route, route_size, module_ticket,
            module_ticket_size, transaction_epoch) ||
        !gate_make_lease(context, payload_kind, route, route_size, module_ticket,
                         module_ticket_size, transaction_epoch, lease_out)) {
        if (context) gate_guard_reset_transaction(context);
        return -1;
    }
    memcpy(context->lease, lease_out, 64u);
    context->lease_live = 1u;
    return 0;
}

int pyo_stage0_gate_execute_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[64], size_t lease_size, uint8_t payload_kind,
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch, const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    static const uint8_t zero_digest[32] = {0};
    pyo_sector_function_lease *sector_lease = NULL;
    const uint8_t *program = NULL;
    const uint8_t *module_binding = NULL;
    const uint8_t *function_id = NULL;
    const uint8_t *backend_binding = NULL;
    uint8_t expected_backend_binding[32] = {0};
    size_t program_size = 0u;
    size_t module_binding_size = 0u;
    int result = -1;

    if (result_out) *result_out = NULL;
    if (result_size_out) *result_size_out = 0u;
    if (!context || context->closed || !context->lease_live) return -1;
    if (lease_size != 64u || !lease || payload_kind != 2u || !route ||
        !route_size || !module_ticket || module_ticket_size != 32u ||
        !arguments || !arguments_size || !result_out || !result_size_out ||
        !context->sector_acquire_bound || !context->sector_lease_program ||
        !context->sector_lease_module_binding ||
        !context->sector_lease_function_id || !context->sector_lease_backend ||
        !context->sector_lease_backend_binding || !context->sector_ir_execute ||
        !context->sector_commit_bound || !context->sector_release_bound ||
        context->active_aot_lease || context->active_cython_lease ||
        context->active_vm_lease ||
        context->aot_result || context->cython_result ||
        !gate_check_lease(context, lease, payload_kind, route, route_size,
                          module_ticket, module_ticket_size, transaction_epoch) ||
        crypto_verify64(lease, context->lease) != 0) {
        gate_abort_transaction(context);
        return -1;
    }
    gate_consume_live_lease(context);
    result = context->sector_acquire_bound(
        context->sector_reader, route, route_size, module_ticket,
        module_ticket_size, &sector_lease);
    if (result != 0 || !sector_lease || !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_SECTOR_ACQUIRE,
            context->guard_transaction_digest,
            sizeof(context->guard_transaction_digest))) goto cleanup;

    program = context->sector_lease_program(sector_lease, &program_size);
    module_binding = context->sector_lease_module_binding(
        sector_lease, &module_binding_size);
    function_id = context->sector_lease_function_id(sector_lease);
    backend_binding = context->sector_lease_backend_binding(sector_lease);
    if (!program || !program_size || (!module_binding && module_binding_size) ||
        !function_id || context->sector_lease_backend(sector_lease) != 2u ||
        !backend_binding || !gate_backend_binding(
            expected_backend_binding, 2u, function_id, module_ticket,
            module_binding, module_binding_size, zero_digest, zero_digest,
            route, route_size) ||
        crypto_verify32(expected_backend_binding, backend_binding) != 0 ||
        !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_DISPATCH,
            backend_binding, 32u)) goto cleanup;

    result = context->sector_ir_execute(
        program, program_size, arguments, arguments_size,
        result_out, result_size_out);
    if (result != 0 || !gate_valid_result_envelope(
            *result_out, *result_size_out) || !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_DISPATCH,
            *result_out, *result_size_out) || !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_RATCHET_COMMIT,
            backend_binding, 32u) || !gate_guard_complete(context) ||
        context->sector_commit_bound(sector_lease) != 0) {
        result = -1;
        goto cleanup;
    }
    gate_guard_commit_success(context);
    result = 0;

cleanup:
    crypto_wipe(expected_backend_binding, sizeof(expected_backend_binding));
    if (result != 0) {
        if (result_out && *result_out && context->sector_free) {
            context->sector_free(*result_out, *result_size_out);
            *result_out = NULL;
            *result_size_out = 0u;
        }
        gate_guard_reset_transaction(context);
    }
    if (sector_lease && context->sector_release_bound) {
        context->sector_release_bound(sector_lease);
    }
    return result;
}

int pyo_stage0_gate_execute_aot_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[64], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch, const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    pyo_stage0_v6_function_runtime *v6_function = NULL;
    pyo_stage0_v6_island_runtime *v6_island = NULL;
    pyo_aot_context *aot_context;
    pyo_aot_execute_bound_fn aot_execute_bound;
    pyo_aot_free_fn aot_free;
    uint32_t island_index = UINT32_MAX;
    int result;
    if (result_out) *result_out = NULL;
    if (result_size_out) *result_size_out = 0u;
    if (!context || context->closed || !context->lease_live) return -1;
    if (lease_size != 64u ||
        !function_id || !route || !route_size || !module_ticket ||
        module_ticket_size != 32u || !arguments || !arguments_size ||
        !result_out || !result_size_out || context->aot_result ||
        context->cython_result || !gate_check_lease(
            context, lease, 3u, route, route_size, module_ticket,
            module_ticket_size, transaction_epoch) ||
        crypto_verify64(lease, context->lease) != 0) {
        gate_abort_transaction(context);
        return -1;
    }
    gate_consume_live_lease(context);
    if (context->v6_mode) {
        v6_function = gate_v6_find_function(context, function_id);
        if (!v6_function ||
            v6_function->island_index >= context->v6_island_count) {
            gate_abort_transaction(context);
            return -1;
        }
        island_index = v6_function->island_index;
        v6_island = &context->v6_islands[island_index];
        if (v6_island->backend != PYO_STAGE0_V6_BACKEND_AOT) {
            context->active_aot_island = UINT32_MAX;
            gate_abort_transaction(context);
            return -1;
        }
        /* The AOT open callback acquires the Sector lease. Publish the
         * resolved island before opening it so that the callback can
         * authenticate the function against the exact V6 image. */
        context->active_aot_island = island_index;
        if (!gate_v6_load_aot_island(context, island_index)) {
            context->active_aot_island = UINT32_MAX;
            gate_abort_transaction(context);
            return -1;
        }
        aot_context = v6_island->aot_context;
        aot_execute_bound = v6_island->aot_execute_bound;
        aot_free = v6_island->aot_free;
    } else {
        if (!context->aot_context || !context->aot_execute_bound ||
            !context->aot_free) {
            gate_abort_transaction(context);
            return -1;
        }
        aot_context = context->aot_context;
        aot_execute_bound = context->aot_execute_bound;
        aot_free = context->aot_free;
    }
    /* Keep the island binding live through acquire and execute.  In V6 the
     * acquire callback runs from aot_open(), before this function reaches
     * the execute call. */
    context->active_aot_island = island_index;
    result = aot_execute_bound(
        aot_context, function_id, route, route_size,
        module_ticket, module_ticket_size, arguments, arguments_size,
        result_out, result_size_out);
    context->active_aot_island = UINT32_MAX;
    if (result != 0) {
        if (*result_out) {
            aot_free(*result_out, *result_size_out);
        }
        *result_out = NULL;
        *result_size_out = 0u;
        if (context->guard_active && context->guard_payload_kind == 3u) {
            gate_guard_reset_transaction(context);
        }
    } else {
        if (context->guard_active) {
            if (*result_out) aot_free(*result_out, *result_size_out);
            *result_out = NULL;
            *result_size_out = 0u;
            gate_guard_reset_transaction(context);
            return -1;
        }
        context->aot_result = *result_out;
        context->aot_result_size = *result_size_out;
        context->result_aot_island = island_index;
    }
    return result;
}

int pyo_stage0_gate_execute_vm_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[64], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch, const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    pyo_stage0_v6_function_runtime *v6_function = NULL;
    pyo_stage0_v6_island_runtime *v6_island = NULL;
    pyo_sector_function_lease *sector_lease = NULL;
    const uint8_t *stored_function_id;
    const uint8_t *module_binding;
    const uint8_t *backend_binding;
    uint8_t expected_backend_binding[32] = {0};
    size_t module_binding_size = 0u;
    size_t frame_size;
    uint8_t *frame = NULL;
    uint8_t *result = NULL;
    uint32_t island_index = UINT32_MAX;
    int status = -1;

    if (result_out) *result_out = NULL;
    if (result_size_out) *result_size_out = 0u;
    if (!context || context->closed || !context->v6_mode ||
        !context->lease_live || lease_size != 64u || !lease ||
        !function_id || !route || !route_size || !module_ticket ||
        module_ticket_size != 32u || !arguments || !arguments_size ||
        arguments_size % 8u != 0u || arguments_size / 8u > 255u ||
        !result_out || !result_size_out || context->aot_result ||
        context->cython_result || context->vm_result ||
        context->active_aot_lease || context->active_cython_lease ||
        context->active_vm_lease ||
        !context->sector_acquire_bound ||
        !context->sector_lease_module_binding ||
        !context->sector_lease_function_id ||
        !context->sector_lease_backend ||
        !context->sector_lease_backend_binding ||
        !context->sector_commit_bound ||
        !context->sector_release_bound ||
        !gate_check_lease(context, lease, 5u, route, route_size,
                          module_ticket, module_ticket_size,
                          transaction_epoch) ||
        crypto_verify64(lease, context->lease) != 0) {
        gate_abort_transaction(context);
        return -1;
    }

    v6_function = gate_v6_find_function(context, function_id);
    if (!v6_function || v6_function->island_index >= context->v6_island_count) {
        gate_abort_transaction(context);
        return -1;
    }
    island_index = v6_function->island_index;
    v6_island = &context->v6_islands[island_index];
    if (v6_island->backend != PYO_STAGE0_V6_BACKEND_VM ||
        !gate_v6_load_vm_island(context, island_index) ||
        !v6_island->vm_execute) {
        gate_abort_transaction(context);
        return -1;
    }
    gate_consume_live_lease(context);
    status = context->sector_acquire_bound(
        context->sector_reader, route, route_size, module_ticket,
        module_ticket_size, &sector_lease);
    if (status != 0 || !sector_lease ||
        !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_SECTOR_ACQUIRE,
            context->guard_transaction_digest,
            sizeof(context->guard_transaction_digest))) {
        goto cleanup;
    }
    context->active_vm_lease = sector_lease;
    sector_lease = NULL;
    stored_function_id = context->sector_lease_function_id(
        context->active_vm_lease);
    module_binding = context->sector_lease_module_binding(
        context->active_vm_lease, &module_binding_size);
    backend_binding = context->sector_lease_backend_binding(
        context->active_vm_lease);
    if (!stored_function_id ||
        !gate_equal16(stored_function_id, function_id) ||
        (!module_binding && module_binding_size) ||
        context->sector_lease_backend(context->active_vm_lease) != 5u ||
        !backend_binding ||
        !gate_backend_binding(
            expected_backend_binding, 5u, stored_function_id, module_ticket,
            module_binding, module_binding_size, v6_island->manifest_digest,
            v6_island->image_digest, route, route_size) ||
        crypto_verify32(expected_backend_binding, backend_binding) != 0 ||
        !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_DISPATCH,
            backend_binding, 32u)) {
        goto cleanup;
    }
    if (arguments_size > SIZE_MAX - 90u) goto cleanup;
    frame_size = 90u + arguments_size;
    frame = (uint8_t *)malloc(frame_size);
    result = (uint8_t *)malloc(18u);
    if (!frame || !result) goto cleanup;
    memcpy(frame, "PYOI64V1", 8u);
    frame[8] = (uint8_t)(arguments_size / 8u);
    frame[9] = 0u;
    memcpy(frame + 10u, function_id, 16u);
    memcpy(frame + 26u, v6_island->manifest_digest, 32u);
    memcpy(frame + 58u, lease, 32u);
    memcpy(frame + 90u, arguments, arguments_size);
    status = v6_island->vm_execute(frame, frame_size, result, 18u);
    if (status != 0 || !gate_valid_vm_result(result, 18u) ||
        !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_DISPATCH, result, 18u) ||
        !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_RATCHET_COMMIT,
            backend_binding, 32u) ||
        !gate_guard_complete(context) ||
        context->sector_commit_bound(context->active_vm_lease) != 0) {
        status = -1;
        goto cleanup;
    }
    gate_guard_commit_success(context);
    context->vm_result = result;
    context->vm_result_size = 18u;
    context->result_vm_island = island_index;
    result = NULL;
    context->sector_release_bound(context->active_vm_lease);
    context->active_vm_lease = NULL;
    *result_out = context->vm_result;
    *result_size_out = context->vm_result_size;
    status = 0;

cleanup:
    crypto_wipe(expected_backend_binding, sizeof(expected_backend_binding));
    if (frame) {
        crypto_wipe(frame, frame_size);
        free(frame);
    }
    if (result) {
        crypto_wipe(result, 18u);
        free(result);
    }
    if (status != 0) {
        if (context->active_vm_lease && context->sector_release_bound) {
            context->sector_release_bound(context->active_vm_lease);
            context->active_vm_lease = NULL;
        }
        gate_guard_reset_transaction(context);
    }
    if (sector_lease && context->sector_release_bound) {
        context->sector_release_bound(sector_lease);
    }
    return status;
}

int pyo_stage0_gate_execute_cython_bound(
    pyo_stage0_gate_context *context,
    const uint8_t lease[64], size_t lease_size,
    const uint8_t function_id[16],
    const uint8_t *route, size_t route_size,
    const uint8_t *module_ticket, size_t module_ticket_size,
    uint64_t transaction_epoch, const uint8_t *arguments, size_t arguments_size,
    uint8_t **result_out, size_t *result_size_out)
{
    pyo_stage0_v6_function_runtime *v6_function = NULL;
    pyo_stage0_v6_island_runtime *v6_island = NULL;
    pyo_cython_execute_bound_fn cython_execute_bound = NULL;
    pyo_cython_free_fn cython_free = NULL;
    const uint8_t *cython_manifest_digest = NULL;
    const uint8_t *cython_image_digest = NULL;
    uint32_t island_index = UINT32_MAX;
    pyo_sector_function_lease *sector_lease = NULL;
    const uint8_t *stored_function_id = NULL;
    const uint8_t *module_binding = NULL;
    const uint8_t *backend_binding = NULL;
    uint8_t expected_backend_binding[32] = {0};
    size_t module_binding_size = 0u;
    uint8_t backend;
    int result = -1;

    if (result_out) *result_out = NULL;
    if (result_size_out) *result_size_out = 0u;
    if (!context || context->closed || !context->lease_live) return -1;

    if (lease_size != 64u || !lease || !function_id || !route || !route_size ||
        !module_ticket || module_ticket_size != 32u || !arguments ||
        !arguments_size || !result_out || !result_size_out ||
        (!context->v6_mode && (!context->cython_opened ||
                               !context->cython_execute_bound ||
                               !context->cython_free)) ||
        !context->sector_acquire_bound ||
        !context->sector_lease_module_binding ||
        !context->sector_lease_function_id || !context->sector_lease_backend ||
        !context->sector_lease_backend_binding || !context->sector_commit_bound ||
        !context->sector_release_bound || context->active_aot_lease ||
        context->active_cython_lease || context->aot_result ||
        context->cython_result || !gate_check_lease(
            context, lease, 4u, route, route_size, module_ticket,
            module_ticket_size, transaction_epoch) ||
        crypto_verify64(lease, context->lease) != 0) {
        /* A malformed bound Cython call consumes both the lease and its
         * guard transaction so a later valid call can start fresh. */
        gate_abort_transaction(context);
        return -1;
    }

    /* The outer lease must never survive a Sector acquisition attempt. */
    gate_consume_live_lease(context);
    if (context->v6_mode) {
        v6_function = gate_v6_find_function(context, function_id);
        if (!v6_function || v6_function->island_index >= context->v6_island_count) {
            goto cleanup;
        }
        island_index = v6_function->island_index;
        v6_island = &context->v6_islands[island_index];
        if (v6_island->backend != PYO_STAGE0_V6_BACKEND_CYTHON ||
            !v6_island->loaded || !v6_island->handle ||
            !v6_island->cython_opened ||
            !v6_island->cython_execute_bound || !v6_island->cython_free ||
            !v6_island->cython_close) {
            goto cleanup;
        }
        cython_execute_bound = v6_island->cython_execute_bound;
        cython_free = v6_island->cython_free;
        cython_manifest_digest = v6_island->manifest_digest;
        cython_image_digest = v6_island->image_digest;
    } else {
        cython_execute_bound = context->cython_execute_bound;
        cython_free = context->cython_free;
        cython_manifest_digest = context->cython_manifest_digest;
        cython_image_digest = context->cython_image_digest;
    }
    if (!cython_execute_bound || !cython_free ||
        !cython_manifest_digest || !cython_image_digest) {
        goto cleanup;
    }
    result = context->sector_acquire_bound(
        context->sector_reader, route, route_size, module_ticket,
        module_ticket_size, &sector_lease);
    if (result != 0 || !sector_lease) {
        if (sector_lease) context->sector_release_bound(sector_lease);
        gate_guard_reset_transaction(context);
        return -1;
    }
    context->active_cython_lease = sector_lease;
    sector_lease = NULL;
    if (!gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_SECTOR_ACQUIRE,
            context->guard_transaction_digest,
            sizeof(context->guard_transaction_digest))) {
        goto cleanup;
    }

    stored_function_id = context->sector_lease_function_id(
        context->active_cython_lease);
    module_binding = context->sector_lease_module_binding(
        context->active_cython_lease, &module_binding_size);
    backend = context->sector_lease_backend(context->active_cython_lease);
    backend_binding = context->sector_lease_backend_binding(
        context->active_cython_lease);
    if (!stored_function_id || (!module_binding && module_binding_size) ||
        backend != 4u || !backend_binding ||
        !gate_equal16(stored_function_id, function_id) ||
        !gate_backend_binding(
            expected_backend_binding, 4u, stored_function_id,
            module_ticket, module_binding, module_binding_size,
            cython_manifest_digest, cython_image_digest,
            route, route_size) ||
        crypto_verify32(expected_backend_binding, backend_binding) != 0 ||
        !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_DISPATCH,
            backend_binding, 32u)) {
        goto cleanup;
    }

    /* PyDLL preserves a Cython exception raised by this transaction. */
    result = cython_execute_bound(
        stored_function_id, arguments, arguments_size, result_out,
        result_size_out);
    if (result != 0 || !gate_valid_result_envelope(
            *result_out, *result_size_out) || !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_POST_DISPATCH,
            *result_out, *result_size_out) || !gate_guard_advance(
            context, PYO_GATE_GUARD_STAGE_PRE_RATCHET_COMMIT,
            backend_binding, 32u) || !gate_guard_complete(context) ||
        context->sector_commit_bound(context->active_cython_lease) != 0) {
        result = -1;
        goto cleanup;
    }
    gate_guard_commit_success(context);
    context->cython_result = *result_out;
    context->cython_result_size = *result_size_out;
    context->result_cython_island = island_index;
    /* The committed record no longer needs its packed/decoded lease buffers.
     * Leaving it live would make every later Cython transaction fail the
     * single-active-lease invariant even though the first call succeeded. */
    context->sector_release_bound(context->active_cython_lease);
    context->active_cython_lease = NULL;
    result = 0;

cleanup:
    crypto_wipe(expected_backend_binding, sizeof(expected_backend_binding));
    if (result != 0 && result_out && *result_out) {
        if (cython_free) cython_free(*result_out, *result_size_out);
        *result_out = NULL;
        *result_size_out = 0u;
    }
    if (result != 0) gate_guard_reset_transaction(context);
    if (context->active_cython_lease) {
        context->sector_release_bound(context->active_cython_lease);
        context->active_cython_lease = NULL;
    }
    return result;
}

void pyo_stage0_gate_free(
    pyo_stage0_gate_context *context, uint8_t *buffer, size_t size)
{
    if (!context || !buffer) return;
    if (buffer == context->cython_result) {
        if (context->v6_mode &&
            context->result_cython_island < context->v6_island_count &&
            context->v6_islands[context->result_cython_island].cython_free) {
            context->v6_islands[context->result_cython_island].cython_free(
                buffer, context->cython_result_size);
        } else if (context->cython_free) {
            context->cython_free(buffer, context->cython_result_size);
        }
        context->cython_result = NULL;
        context->cython_result_size = 0u;
        context->result_cython_island = UINT32_MAX;
    } else if (buffer == context->aot_result) {
        if (context->v6_mode &&
            context->result_aot_island < context->v6_island_count &&
            context->v6_islands[context->result_aot_island].aot_free) {
            context->v6_islands[context->result_aot_island].aot_free(
                buffer, context->aot_result_size);
        } else if (context->aot_free) {
            context->aot_free(buffer, context->aot_result_size);
        }
        context->aot_result = NULL;
        context->aot_result_size = 0u;
        context->result_aot_island = UINT32_MAX;
    } else if (buffer == context->vm_result) {
        crypto_wipe(buffer, context->vm_result_size);
        free(buffer);
        context->vm_result = NULL;
        context->vm_result_size = 0u;
        context->result_vm_island = UINT32_MAX;
    } else if (context->sector_free) {
        context->sector_free(buffer, size);
    }
}

int pyo_stage0_gate_close(pyo_stage0_gate_context *context)
{
    uint32_t island_index;
    int result = 0;
    if (!context) return -1;
    if (context->closed) return -1;
    context->closed = 1u;
    if (context->cython_result && context->v6_mode &&
        context->result_cython_island < context->v6_island_count &&
        context->v6_islands[context->result_cython_island].cython_free) {
        context->v6_islands[context->result_cython_island].cython_free(
            context->cython_result, context->cython_result_size);
        context->cython_result = NULL;
        context->cython_result_size = 0u;
    } else if (context->cython_result && context->cython_free) {
        context->cython_free(context->cython_result, context->cython_result_size);
        context->cython_result = NULL;
        context->cython_result_size = 0u;
    }
    context->result_cython_island = UINT32_MAX;
    if (context->aot_result && context->v6_mode &&
        context->result_aot_island < context->v6_island_count &&
        context->v6_islands[context->result_aot_island].aot_free) {
        context->v6_islands[context->result_aot_island].aot_free(
            context->aot_result, context->aot_result_size);
        context->aot_result = NULL;
        context->aot_result_size = 0u;
    } else if (context->aot_result && context->aot_free) {
        context->aot_free(context->aot_result, context->aot_result_size);
        context->aot_result = NULL;
        context->aot_result_size = 0u;
    }
    context->result_aot_island = UINT32_MAX;
    if (context->vm_result) {
        crypto_wipe(context->vm_result, context->vm_result_size);
        free(context->vm_result);
        context->vm_result = NULL;
        context->vm_result_size = 0u;
    }
    context->result_vm_island = UINT32_MAX;
    gate_consume_live_lease(context);
    if (context->active_cython_lease && context->sector_release_bound) {
        context->sector_release_bound(context->active_cython_lease);
        context->active_cython_lease = NULL;
    }
    if (context->active_aot_lease && context->sector_release_bound) {
        context->sector_release_bound(context->active_aot_lease);
        context->active_aot_lease = NULL;
    }
    if (context->active_vm_lease && context->sector_release_bound) {
        context->sector_release_bound(context->active_vm_lease);
        context->active_vm_lease = NULL;
    }
    crypto_wipe(context->cython_import_lease,
                sizeof(context->cython_import_lease));
    context->cython_import_lease_live = 0u;
    context->cython_import_island = UINT32_MAX;
    crypto_wipe(context->cython_import_module_digest,
                sizeof(context->cython_import_module_digest));
    crypto_wipe(&context->cython_import_identity,
                sizeof(context->cython_import_identity));
    if (context->cython_opened && context->cython_close &&
        context->cython_close() != 0) {
        result = -1;
    }
    context->cython_opened = 0u;
    if (context->cython_module && context->python_decref) {
        context->python_decref(context->cython_module);
        context->cython_module = NULL;
    }
    if (context->aot_context && context->aot_close &&
        context->aot_close(context->aot_context) != 0) {
        result = -1;
    }
    context->aot_context = NULL;
    for (island_index = 0u; island_index < context->v6_island_count;
         ++island_index) {
        gate_v6_close_island(&context->v6_islands[island_index]);
    }
    if (context->sector_reader && context->sector_close) context->sector_close(context->sector_reader);
    gate_close_handle(&context->cython_handle);
    gate_close_handle(&context->aot_handle);
    gate_close_handle(&context->sector_handle);
    if (context->v6_islands) {
        crypto_wipe(context->v6_islands,
                    context->v6_island_count * sizeof(*context->v6_islands));
        free(context->v6_islands);
        context->v6_islands = NULL;
    }
    if (context->v6_functions) {
        crypto_wipe(context->v6_functions,
                    context->v6_function_count * sizeof(*context->v6_functions));
        free(context->v6_functions);
        context->v6_functions = NULL;
    }
    pyo_stage0_v6_prefix_close(context->v6_prefix);
    context->v6_prefix = NULL;
    gate_release_path(&context->reader_path, &context->owns_reader_path);
    gate_release_path(&context->sector_path, &context->owns_sector_path);
    gate_release_path(&context->aot_path, &context->owns_aot_path);
    gate_release_path(&context->cython_path, &context->owns_cython_path);
    gate_free_path(&context->cache_root);
    crypto_wipe(context, sizeof(*context));
    free(context);
    return result;
}
#else
int pyo_stage0_gate_open(
    const char *cache_root, const char *reader_path, const uint8_t reader_digest[32], uint64_t reader_size,
    const char *sector_path, uint64_t sector_offset, uint64_t sector_size,
    const uint8_t sector_digest[32],
    const uint8_t project_token[32], uint8_t target, uint8_t profile, uint32_t variant_word,
    const char *aot_path, const uint8_t aot_digest[32],
    const uint8_t aot_manifest_digest[32], uint64_t aot_size,
    uint32_t aot_guard_mode,
    const char *cython_path, const uint8_t cython_digest[32], uint64_t cython_size,
    const char *cython_init_symbol, const uint8_t cython_manifest_digest[32],
    pyo_stage0_gate_context **context_out)
{
    (void)cache_root; (void)reader_path; (void)reader_digest; (void)reader_size;
    (void)sector_path; (void)sector_offset; (void)sector_size; (void)sector_digest; (void)project_token;
    (void)target; (void)profile; (void)variant_word; (void)aot_path; (void)aot_digest;
    (void)aot_manifest_digest; (void)aot_size; (void)aot_guard_mode;
    (void)cython_path; (void)cython_digest; (void)cython_size;
    (void)cython_init_symbol; (void)cython_manifest_digest;
    if (context_out) *context_out = NULL;
    return -1;
}
int pyo_stage0_gate_open_v5_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    const char *cython_init_symbol,
    const uint8_t aot_manifest_digest[32],
    const uint8_t cython_manifest_digest[32],
    pyo_stage0_gate_context **context_out)
{
    (void)source_path; (void)prefix_offset; (void)cache_root;
    (void)project_token; (void)target; (void)profile; (void)variant_word;
    (void)aot_guard_mode; (void)cython_init_symbol;
    (void)aot_manifest_digest; (void)cython_manifest_digest;
    if (context_out) *context_out = NULL;
    return -1;
}
int pyo_stage0_gate_open_v6_prefix(
    const char *source_path, uint64_t prefix_offset,
    const char *cache_root,
    const uint8_t project_token[32], uint8_t target, uint8_t profile,
    uint32_t variant_word, uint32_t aot_guard_mode,
    pyo_stage0_gate_context **context_out)
{
    (void)source_path; (void)prefix_offset; (void)cache_root;
    (void)project_token; (void)target; (void)profile; (void)variant_word;
    (void)aot_guard_mode;
    if (context_out) *context_out = NULL;
    return -1;
}
int pyo_stage0_gate_read(pyo_stage0_gate_context *c, uint8_t k, const uint8_t *n, size_t ns, uint8_t **o, size_t *os, uint8_t *f) { (void)c;(void)k;(void)n;(void)ns;(void)o;(void)os;(void)f; return -1; }
int pyo_stage0_gate_exists(pyo_stage0_gate_context *c, uint8_t k, const uint8_t *n, size_t ns, uint8_t *f) { (void)c;(void)k;(void)n;(void)ns;(void)f; return -1; }
int pyo_stage0_gate_children(pyo_stage0_gate_context *c, uint8_t k, const uint8_t *p, size_t ps, uint8_t **o, size_t *os) { (void)c;(void)k;(void)p;(void)ps;(void)o;(void)os; return -1; }
int pyo_stage0_gate_execute(pyo_stage0_gate_context *c, const uint8_t *r, size_t rs, const uint8_t *a, size_t as, uint8_t **o, size_t *os) { (void)c;(void)r;(void)rs;(void)a;(void)as;(void)o;(void)os; return -1; }
int pyo_stage0_gate_issue_lease(pyo_stage0_gate_context *c, uint8_t k, const uint8_t *r, size_t rs, const uint8_t *t, size_t ts, uint64_t e, uint8_t l[64]) { (void)c;(void)k;(void)r;(void)rs;(void)t;(void)ts;(void)e;(void)l; return -1; }
int pyo_stage0_gate_execute_bound(pyo_stage0_gate_context *c, const uint8_t l[64], size_t ls, uint8_t k, const uint8_t *r, size_t rs, const uint8_t *t, size_t ts, uint64_t e, const uint8_t *a, size_t as, uint8_t **o, size_t *os) { (void)c;(void)l;(void)ls;(void)k;(void)r;(void)rs;(void)t;(void)ts;(void)e;(void)a;(void)as;(void)o;(void)os; return -1; }
int pyo_stage0_gate_execute_aot_bound(pyo_stage0_gate_context *c, const uint8_t l[64], size_t ls, const uint8_t f[16], const uint8_t *r, size_t rs, const uint8_t *t, size_t ts, uint64_t e, const uint8_t *a, size_t as, uint8_t **o, size_t *os) { (void)c;(void)l;(void)ls;(void)f;(void)r;(void)rs;(void)t;(void)ts;(void)e;(void)a;(void)as; if(o)*o=NULL;if(os)*os=0; return -1; }
int pyo_stage0_gate_execute_cython_bound(pyo_stage0_gate_context *c, const uint8_t l[64], size_t ls, const uint8_t f[16], const uint8_t *r, size_t rs, const uint8_t *t, size_t ts, uint64_t e, const uint8_t *a, size_t as, uint8_t **o, size_t *os) { (void)c;(void)l;(void)ls;(void)f;(void)r;(void)rs;(void)t;(void)ts;(void)e;(void)a;(void)as; if(o)*o=NULL;if(os)*os=0; return -1; }
int pyo_stage0_gate_execute_vm_bound(pyo_stage0_gate_context *c, const uint8_t l[64], size_t ls, const uint8_t f[16], const uint8_t *r, size_t rs, const uint8_t *t, size_t ts, uint64_t e, const uint8_t *a, size_t as, uint8_t **o, size_t *os) { (void)c;(void)l;(void)ls;(void)f;(void)r;(void)rs;(void)t;(void)ts;(void)e;(void)a;(void)as; if(o)*o=NULL;if(os)*os=0; return -1; }
int pyo_stage0_gate_prepare_cython_import(pyo_stage0_gate_context *c, const uint8_t f[16], char *m, size_t ms, char *p, size_t ps, uint8_t l[64]) { (void)c;(void)f;(void)m;(void)ms;(void)p;(void)ps; if(l) memset(l, 0, 64); return -1; }
int pyo_stage0_gate_bind_cython_import(pyo_stage0_gate_context *c, const uint8_t l[64], size_t ls) { (void)c;(void)l;(void)ls; return -1; }
int pyo_stage0_gate_abort_cython_import(pyo_stage0_gate_context *c, const uint8_t l[64], size_t ls) { (void)c;(void)l;(void)ls; return -1; }
void pyo_stage0_gate_free(pyo_stage0_gate_context *c, uint8_t *b, size_t s) { (void)c;(void)b;(void)s; }
int pyo_stage0_gate_close(pyo_stage0_gate_context *c) { (void)c; return -1; }
#endif
