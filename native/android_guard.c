#if !defined(_GNU_SOURCE) && !defined(_WIN32)
#define _GNU_SOURCE 1
#endif

#include "android_guard.h"
#include "pyo_sha256.h"

#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#if !defined(_WIN32)
#include <elf.h>
#include <link.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static atomic_uint_fast64_t pyo_android_guard_generation = ATOMIC_VAR_INIT(0u);

static void pyo_android_guard_zero(void *data, size_t size)
{
    volatile unsigned char *cursor = (volatile unsigned char *)data;
    while (size--) *cursor++ = 0u;
}

static int pyo_android_guard_hash_file(
    const char *path, uint8_t digest[32], uint64_t *size_out)
{
    FILE *file;
    unsigned char buffer[16384];
    size_t count;
    uint64_t total = 0u;
    pyo_sha256_state state;

    if (!path || !path[0] || !digest || !size_out) return 0;
    file = fopen(path, "rb");
    if (!file) return 0;
    pyo_sha256_init(&state);
    while ((count = fread(buffer, 1u, sizeof(buffer), file)) != 0u) {
        pyo_sha256_update(&state, buffer, count);
        total += (uint64_t)count;
    }
    if (ferror(file) || fclose(file) != 0) {
        pyo_android_guard_zero(&state, sizeof(state));
        pyo_android_guard_zero(buffer, sizeof(buffer));
        return 0;
    }
    pyo_sha256_final(&state, digest);
    *size_out = total;
    pyo_android_guard_zero(&state, sizeof(state));
    pyo_android_guard_zero(buffer, sizeof(buffer));
    return 1;
}

#if !defined(_WIN32)
static int pyo_android_guard_seek_u64(FILE *file, uint64_t offset)
{
    if (!file || offset > (uint64_t)LONG_MAX) return 0;
    return fseek(file, (long)offset, SEEK_SET) == 0;
}

/*
 * Validate the bounded ELF structure and hash PT_LOAD contents.  The
 * manifest already authenticates the complete file; this second digest is
 * deliberately over the loadable image layout so a file with a valid outer
 * digest cannot be substituted after loading without changing the guard
 * evidence.  No dynamic linker state is inferred here.
 */
static int pyo_android_guard_check_elf_segments(
    const pyo_android_guard_image *image,
    pyo_android_guard_integrity_result *result,
    pyo_sha256_state *digest_state)
{
    FILE *file = NULL;
    Elf64_Ehdr header;
    Elf64_Phdr program;
    unsigned char buffer[16384];
    uint16_t index;
    int ok = 0;

    if (!image || !image->path || !image->path[0] || !result || !digest_state) {
        return 0;
    }
    file = fopen(image->path, "rb");
    if (!file || fread(&header, 1u, sizeof(header), file) != sizeof(header)) {
        if (file) fclose(file);
        result->diagnostics |= PYO_ANDROID_GUARD_DIAG_ELF_UNREADABLE;
        return 0;
    }
    if (memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
        header.e_ident[EI_CLASS] != ELFCLASS64 ||
        header.e_ident[EI_DATA] != ELFDATA2LSB ||
        header.e_type != ET_DYN || header.e_machine != EM_AARCH64 ||
        header.e_phentsize != sizeof(Elf64_Phdr) ||
        header.e_phnum == 0u || header.e_phnum > 128u) {
        fclose(file);
        result->diagnostics |= PYO_ANDROID_GUARD_DIAG_DYNAMIC_LINK;
        return 0;
    }
    if ((uint64_t)header.e_phoff > UINT64_MAX -
            (uint64_t)header.e_phnum * sizeof(Elf64_Phdr)) {
        fclose(file);
        result->diagnostics |= PYO_ANDROID_GUARD_DIAG_ELF_UNREADABLE;
        return 0;
    }
    for (index = 0u; index < header.e_phnum; ++index) {
        uint64_t remaining;
        if (!pyo_android_guard_seek_u64(
                file, (uint64_t)header.e_phoff +
                (uint64_t)index * sizeof(Elf64_Phdr)) ||
            fread(&program, 1u, sizeof(program), file) != sizeof(program)) {
            result->diagnostics |= PYO_ANDROID_GUARD_DIAG_ELF_UNREADABLE;
            goto cleanup;
        }
        if (program.p_type != PT_LOAD) continue;
        if (program.p_filesz > program.p_memsz ||
            program.p_offset > UINT64_MAX - program.p_filesz ||
            !pyo_android_guard_seek_u64(file, program.p_offset)) {
            result->diagnostics |= PYO_ANDROID_GUARD_DIAG_DYNAMIC_LINK;
            goto cleanup;
        }
        result->elf_segments_checked += 1u;
        if (program.p_flags & PF_X) result->executable_segments_checked += 1u;
        pyo_sha256_update(digest_state, (const uint8_t *)&program,
                          sizeof(program));
        remaining = program.p_filesz;
        while (remaining) {
            size_t count = remaining > sizeof(buffer)
                ? sizeof(buffer) : (size_t)remaining;
            if (fread(buffer, 1u, count, file) != count) {
                result->diagnostics |= PYO_ANDROID_GUARD_DIAG_ELF_UNREADABLE;
                goto cleanup;
            }
            pyo_sha256_update(digest_state, buffer, count);
            remaining -= count;
        }
    }
    ok = 1;

cleanup:
    if (file) fclose(file);
    pyo_android_guard_zero(buffer, sizeof(buffer));
    return ok;
}

struct pyo_android_guard_phdr_scan {
    const pyo_android_guard_integrity_context *context;
    pyo_android_guard_integrity_result *result;
    unsigned char *matched;
};

static int pyo_android_guard_phdr_callback(
    struct dl_phdr_info *info, size_t size, void *opaque)
{
    struct pyo_android_guard_phdr_scan *scan =
        (struct pyo_android_guard_phdr_scan *)opaque;
    size_t index;
    (void)size;
    if (!scan || !scan->context || !scan->result ||
        !scan->context->images || !info || !info->dlpi_name ||
        !info->dlpi_name[0]) return 0;
    for (index = 0u; index < scan->context->image_count; ++index) {
        const char *expected = scan->context->images[index].path;
        if (expected && expected[0] &&
            (strstr(info->dlpi_name, expected) != NULL ||
             strstr(expected, info->dlpi_name) != NULL)) {
            if (!scan->matched || !scan->matched[index]) {
                scan->result->loaded_images_checked += 1u;
                if (scan->matched) scan->matched[index] = 1u;
            }
            break;
        }
    }
    return 0;
}

static void pyo_android_guard_check_loaded_images(
    const pyo_android_guard_integrity_context *context,
    pyo_android_guard_integrity_result *result)
{
    unsigned char *matched;
    struct pyo_android_guard_phdr_scan scan;
    if (!context || !result || !context->image_count || !context->images) return;
    matched = (unsigned char *)calloc(context->image_count, 1u);
    scan.context = context;
    scan.result = result;
    scan.matched = matched;
    (void)dl_iterate_phdr(pyo_android_guard_phdr_callback, &scan);
    if (matched) free(matched);
    if (result->loaded_images_checked < context->image_count) {
        result->diagnostics |= PYO_ANDROID_GUARD_DIAG_UNKNOWN_IMAGE;
    }
}
#endif

static uint32_t pyo_android_guard_collect_exec_maps(
    const pyo_android_guard_integrity_context *context,
    pyo_android_guard_integrity_result *result,
    pyo_sha256_state *digest_state)
{
#if defined(_WIN32)
    (void)context;
    (void)result;
    (void)digest_state;
    return PYO_ANDROID_GUARD_DIAG_NONE;
#else
    char line[4096];
    FILE *maps = fopen("/proc/self/maps", "r");
    uint32_t diagnostics = PYO_ANDROID_GUARD_DIAG_NONE;
    if (!maps) return PYO_ANDROID_GUARD_DIAG_MAPS_UNREADABLE;
    {
        unsigned char *matched = NULL;
        if (context && context->image_count) {
            matched = (unsigned char *)calloc(context->image_count, 1u);
        }
        while (fgets(line, sizeof(line), maps) != NULL) {
        char perms[5] = {0};
        unsigned long start = 0ul;
        unsigned long end = 0ul;
        char *path = NULL;
        char *newline;
        size_t index;
        if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3) continue;
        if (perms[2] != 'x') continue;
        result->executable_mappings += 1u;
        if (perms[1] == 'w' || (perms[1] == 'r' && perms[2] == 'x' && perms[3] == 'w')) {
            diagnostics |= PYO_ANDROID_GUARD_DIAG_EXECUTABLE_WRITABLE;
        }
        if (perms[1] == 'w' && perms[2] == 'x') {
            diagnostics |= PYO_ANDROID_GUARD_DIAG_RWX_MAPPING;
        }
        path = strchr(line, '/');
        if (!path) path = strchr(line, '[');
        if (path) {
            newline = strchr(path, '\n');
            if (newline) *newline = '\0';
        }
        pyo_sha256_update(digest_state, (const uint8_t *)line, strlen(line));
        pyo_sha256_update(digest_state, (const uint8_t *)"\0", 1u);
        if (!context || !context->images || !path) continue;
        for (index = 0u; index < context->image_count; ++index) {
            const char *expected = context->images[index].path;
            if (expected && expected[0] && strstr(path, expected) != NULL) {
                if (!matched || !matched[index]) {
                    result->images_allowlisted += 1u;
                    if (matched) matched[index] = 1u;
                }
                break;
            }
        }
        }
        if (matched) free(matched);
    }
    if (context && context->image_count &&
        result->images_allowlisted < context->image_count) {
        diagnostics |= PYO_ANDROID_GUARD_DIAG_UNKNOWN_IMAGE;
    }
    if (ferror(maps) || fclose(maps) != 0) {
        diagnostics |= PYO_ANDROID_GUARD_DIAG_MAPS_UNREADABLE;
    }
    return diagnostics;
#endif
}

static int pyo_android_guard_check_manifest_image(
    const pyo_android_guard_image *image,
    pyo_android_guard_integrity_result *result,
    pyo_sha256_state *digest_state)
{
    uint8_t actual[32];
    uint64_t actual_size = 0u;
    size_t digest_size;
    if (!image || !image->path || !image->path[0]) return 0;
    result->images_discovered += 1u;
    pyo_sha256_update(digest_state, (const uint8_t *)image->path,
                      strlen(image->path));
    pyo_sha256_update(digest_state, (const uint8_t *)"\0", 1u);
    if (!pyo_android_guard_hash_file(image->path, actual, &actual_size)) {
        result->diagnostics |= PYO_ANDROID_GUARD_DIAG_ELF_UNREADABLE;
        return 0;
    }
    pyo_sha256_update(digest_state, actual, sizeof(actual));
    pyo_sha256_update(digest_state, (const uint8_t *)&actual_size,
                      sizeof(actual_size));
    digest_size = image->elf_digest_size;
    if ((digest_size && (!image->elf_digest || digest_size > sizeof(actual))) ||
        (digest_size && memcmp(actual, image->elf_digest, digest_size) != 0) ||
        (image->file_size && image->file_size != actual_size)) {
        result->diagnostics |= PYO_ANDROID_GUARD_DIAG_DYNAMIC_LINK;
        return 0;
    }
#if !defined(_WIN32)
    {
        struct stat identity;
        if (stat(image->path, &identity) != 0 ||
            (image->device && (uint64_t)identity.st_dev != image->device) ||
            (image->inode && (uint64_t)identity.st_ino != image->inode) ||
            (image->mode && ((uint32_t)identity.st_mode & 07777u) !=
                (image->mode & 07777u))) {
            result->diagnostics |= PYO_ANDROID_GUARD_DIAG_DYNAMIC_LINK;
            return 0;
        }
    }
    if (!pyo_android_guard_check_elf_segments(image, result, digest_state)) {
        return 0;
    }
#endif
    return 1;
}

int pyo_android_guard_evaluate(
    enum pyo_android_guard_mode mode,
    uint32_t diagnostics,
    uint32_t *diagnostic_out);

struct pyo_android_guard_keyword {
    const char *text;
    uint32_t diagnostic;
};

static int pyo_android_guard_contains_ascii_folded(
    const char *line,
    const char *needle)
{
    size_t line_size;
    size_t needle_size;
    size_t offset;

    if (!line || !needle) return 0;
    line_size = strlen(line);
    needle_size = strlen(needle);
    if (!needle_size || needle_size > line_size) return 0;
    for (offset = 0; offset <= line_size - needle_size; ++offset) {
        size_t index;
        for (index = 0; index < needle_size; ++index) {
            unsigned char left = (unsigned char)line[offset + index];
            unsigned char right = (unsigned char)needle[index];
            if (left >= 'A' && left <= 'Z') left = (unsigned char)(left + ('a' - 'A'));
            if (right >= 'A' && right <= 'Z') right = (unsigned char)(right + ('a' - 'A'));
            if (left != right) break;
        }
        if (index == needle_size) return 1;
    }
    return 0;
}

int pyo_android_guard_integrity_check(
    enum pyo_android_guard_mode mode,
    enum pyo_android_guard_phase phase,
    const pyo_android_guard_integrity_context *context,
    pyo_android_guard_integrity_result *result)
{
    pyo_sha256_state digest_state;
    uint8_t phase_bytes[4];
    uint32_t diagnostics;
    size_t index;
    int status;

    if (!result || phase < PYO_ANDROID_GUARD_PHASE_OPEN ||
        phase > PYO_ANDROID_GUARD_PHASE_PRE_RATCHET) {
        if (result) {
            memset(result, 0, sizeof(*result));
            result->diagnostics = PYO_ANDROID_GUARD_DIAG_INVALID_CONTEXT;
        }
        return -1;
    }
    memset(result, 0, sizeof(*result));
    pyo_sha256_init(&digest_state);
    phase_bytes[0] = (uint8_t)(phase >> 24);
    phase_bytes[1] = (uint8_t)(phase >> 16);
    phase_bytes[2] = (uint8_t)(phase >> 8);
    phase_bytes[3] = (uint8_t)phase;
    {
        static const uint8_t label[] = "pyo-android-integrity-v1\0";
        pyo_sha256_update(&digest_state, label, sizeof(label) - 1u);
    }
    pyo_sha256_update(&digest_state, phase_bytes, sizeof(phase_bytes));

    diagnostics = pyo_android_guard_collect_exec_maps(
        context, result, &digest_state);
    result->diagnostics |= diagnostics;
    if (context) {
        if ((context->manifest_digest_size && !context->manifest_digest) ||
            (context->image_count && !context->images)) {
            result->diagnostics |= PYO_ANDROID_GUARD_DIAG_INVALID_CONTEXT;
        } else {
            if (context->manifest_digest && context->manifest_digest_size) {
                pyo_sha256_update(&digest_state, context->manifest_digest,
                                  context->manifest_digest_size);
            }
            for (index = 0u; index < context->image_count; ++index) {
                (void)pyo_android_guard_check_manifest_image(
                    &context->images[index], result, &digest_state);
            }
#if !defined(_WIN32)
            pyo_android_guard_check_loaded_images(context, result);
#endif
        }
    }
    pyo_sha256_final(&digest_state, result->digest);
    status = pyo_android_guard_evaluate(mode, result->diagnostics, NULL);
    pyo_android_guard_zero(&digest_state, sizeof(digest_state));
    pyo_android_guard_zero(phase_bytes, sizeof(phase_bytes));
    return status;
}

static uint32_t pyo_android_guard_collect_tracer_pid(void)
{
    char line[512];
    FILE *status = fopen("/proc/self/status", "r");
    int found = 0;
    uint32_t diagnostics = PYO_ANDROID_GUARD_DIAG_NONE;

    if (!status) return PYO_ANDROID_GUARD_DIAG_STATUS_UNREADABLE;
    while (fgets(line, sizeof(line), status) != NULL) {
        char *cursor;
        char *end;
        unsigned long tracer_pid;
        if (strncmp(line, "TracerPid:", 10) != 0) continue;
        found = 1;
        cursor = line + 10;
        tracer_pid = strtoul(cursor, &end, 10);
        if (end == cursor) {
            diagnostics |= PYO_ANDROID_GUARD_DIAG_STATUS_UNREADABLE;
        } else if (tracer_pid != 0ul) {
            diagnostics |= PYO_ANDROID_GUARD_DIAG_TRACER_PID;
        }
        break;
    }
    if (ferror(status) || fclose(status) != 0 || !found) {
        diagnostics |= PYO_ANDROID_GUARD_DIAG_STATUS_UNREADABLE;
    }
    return diagnostics;
}

static uint32_t pyo_android_guard_collect_preload(void)
{
    const char *preload = getenv("LD_PRELOAD");
    return preload && preload[0]
        ? PYO_ANDROID_GUARD_DIAG_LD_PRELOAD
        : PYO_ANDROID_GUARD_DIAG_NONE;
}

static uint32_t pyo_android_guard_collect_maps(void)
{
    static const struct pyo_android_guard_keyword keywords[] = {
        {"frida", PYO_ANDROID_GUARD_DIAG_MAPS_FRIDA},
        {"libgum", PYO_ANDROID_GUARD_DIAG_MAPS_GUM},
        {"gum-js-loop", PYO_ANDROID_GUARD_DIAG_MAPS_GUM},
        {"xposed", PYO_ANDROID_GUARD_DIAG_MAPS_XPOSED},
        {"lsposed", PYO_ANDROID_GUARD_DIAG_MAPS_XPOSED},
        {"edxp", PYO_ANDROID_GUARD_DIAG_MAPS_XPOSED},
        {"substrate", PYO_ANDROID_GUARD_DIAG_MAPS_SUBSTRATE},
        {"cydia", PYO_ANDROID_GUARD_DIAG_MAPS_SUBSTRATE},
        {"zygisk", PYO_ANDROID_GUARD_DIAG_MAPS_ZYGISK},
        {"riru", PYO_ANDROID_GUARD_DIAG_MAPS_RIRU},
    };
    char line[4096];
    FILE *maps = fopen("/proc/self/maps", "r");
    uint32_t diagnostics = PYO_ANDROID_GUARD_DIAG_NONE;
    size_t index;

    if (!maps) return PYO_ANDROID_GUARD_DIAG_MAPS_UNREADABLE;
    while (fgets(line, sizeof(line), maps) != NULL) {
        for (index = 0; index < sizeof(keywords) / sizeof(keywords[0]); ++index) {
            if (pyo_android_guard_contains_ascii_folded(line, keywords[index].text)) {
                diagnostics |= keywords[index].diagnostic;
            }
        }
    }
    if (ferror(maps) || fclose(maps) != 0) {
        diagnostics |= PYO_ANDROID_GUARD_DIAG_MAPS_UNREADABLE;
    }
    return diagnostics;
}

uint32_t pyo_android_guard_collect(void)
{
    return pyo_android_guard_collect_tracer_pid() |
           pyo_android_guard_collect_preload() |
           pyo_android_guard_collect_maps();
}

int pyo_android_guard_snapshot_check(
    enum pyo_android_guard_mode mode,
    pyo_android_guard_snapshot *snapshot_out)
{
    uint32_t diagnostics;
    uint64_t generation;
    int status;
    if (!snapshot_out) return -1;
    diagnostics = pyo_android_guard_collect();
    status = pyo_android_guard_evaluate(mode, diagnostics, &diagnostics);
    generation = atomic_fetch_add(&pyo_android_guard_generation, 1u) + 1u;
    /* Keep zero reserved for an uninitialized binding context. */
    if (!generation) {
        atomic_store(&pyo_android_guard_generation, 1u);
        generation = 1u;
    }
    snapshot_out->diagnostics = diagnostics;
    snapshot_out->generation = generation;
    return status;
}

int pyo_android_guard_check(
    enum pyo_android_guard_mode mode,
    uint32_t *diagnostic_out)
{
    pyo_android_guard_snapshot snapshot;
    int status = pyo_android_guard_snapshot_check(mode, &snapshot);
    if (diagnostic_out) *diagnostic_out = snapshot.diagnostics;
    return status;
}

int pyo_android_guard_evaluate(
    enum pyo_android_guard_mode mode,
    uint32_t diagnostics,
    uint32_t *diagnostic_out)
{
    if (mode != PYO_ANDROID_GUARD_AUDIT && mode != PYO_ANDROID_GUARD_STRICT) {
        diagnostics |= PYO_ANDROID_GUARD_DIAG_INVALID_MODE;
        if (diagnostic_out) *diagnostic_out = diagnostics;
        return -1;
    }
    if (diagnostic_out) *diagnostic_out = diagnostics;
    if (mode == PYO_ANDROID_GUARD_STRICT && diagnostics != PYO_ANDROID_GUARD_DIAG_NONE) {
        return -1;
    }
    return 0;
}
