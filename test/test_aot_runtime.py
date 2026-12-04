#!/usr/bin/env python3

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from pyobfuscator.packaging.android_aot import generate_android_aot_source
from pyobfuscator.packaging.native_function_ir import (
    encode_argument_envelope_v2,
    lower_native_functions,
)

ROOT = Path(__file__).resolve().parents[1]

def _native_compiler():
    compiler = shutil.which('clang')
    if compiler:
        return Path(compiler)
    llvm_home = os.environ.get('LLVM_HOME')
    if llvm_home:
        candidate = Path(llvm_home) / 'bin' / ('clang.exe' if os.name == 'nt' else 'clang')
        if candidate.is_file():
            return candidate
    return None

def _c_initializer(data):
    return ', '.join('0x{:02x}'.format(value) for value in data)

class TestAotRuntimeAbi(unittest.TestCase):
    def test_audit_preserves_gate_backend_binding_diagnostic(self):
        source = (ROOT / 'native' / 'aot_runtime.c').read_text(encoding='utf-8')
        start = source.index('static int pyo_aot_provider_failure_status(')
        end = source.index('\nPYO_AOT_LOCAL ', start)
        body = source[start:end]
        self.assertIn(
            'provider_status == PYO_ANDROID_AOT_AUDIT_RECORD_BINDING',
            body,
        )

    def test_public_abi_forwards_to_runtime_and_links_guard(self):
        compiler = _native_compiler()
        if compiler is None:
            self.skipTest('Clang is unavailable')

        harness = r'''#include "aot_runtime.h"

#include <stdint.h>
#include <string.h>

static uint8_t g_function_id[16] = {1};
static uint8_t g_ticket[32] = {2};
static uint8_t g_ir[8] = {3};
static unsigned int g_releases;
static unsigned int g_guard_events;

static int acquire_record(
    void *user, const uint8_t function_id[16], const uint8_t *route,
    size_t route_size, const uint8_t *ticket, size_t ticket_size,
    pyo_aot_record *record_out)
{
    (void)user;
    if (!function_id || !route || route_size != 1u || !ticket || ticket_size != 32u) return -1;
    memcpy(record_out->function_id, g_function_id, sizeof(g_function_id));
    record_out->module_ticket = g_ticket;
    record_out->module_ticket_size = sizeof(g_ticket);
    record_out->module_binding = 0;
    record_out->module_binding_size = 0u;
    record_out->ir = g_ir;
    record_out->ir_size = sizeof(g_ir);
    return 0;
}

static void release_record(void *user, pyo_aot_record *record)
{
    (void)user;
    (void)record;
    ++g_releases;
}

static void report_guard(
    void *user, uint32_t event, uint32_t mode, uint32_t diagnostics,
    int accepted)
{
    (void)user;
    (void)diagnostics;
    if (mode == PYO_ANDROID_GUARD_AUDIT && accepted &&
        (event == PYO_ANDROID_AOT_GUARD_EVENT_OPEN ||
         event == PYO_ANDROID_AOT_GUARD_EVENT_EXECUTE)) ++g_guard_events;
}

int pyo_aot_generated_dispatch(
    pyo_aot_context *context, const uint8_t function_id[16],
    const uint8_t *arguments, size_t arguments_size, uint8_t **result_out,
    size_t *result_size_out)
{
    (void)context;
    (void)function_id;
    (void)arguments;
    (void)arguments_size;
    (void)result_out;
    (void)result_size_out;
    return PYO_ANDROID_AOT_ERROR_RECORD;
}

int main(void)
{
    pyo_android_aot_open_config config;
    pyo_aot_context *context = 0;
    uint32_t diagnostics = 0u;
    uint8_t arguments[] = {1};
    uint8_t route[] = {9};
    uint8_t *result = 0;
    size_t result_size = 0u;

    if (pyo_android_aot_abi() != PYO_ANDROID_AOT_ABI_VERSION ||
        pyo_android_aot_variant() != PYO_ANDROID_AOT_VARIANT_WORD) return 1;
    if (pyo_android_guard_evaluate(PYO_ANDROID_GUARD_AUDIT, 1u, &diagnostics) != 0 ||
        diagnostics != 1u) return 2;
    if (pyo_android_guard_evaluate(PYO_ANDROID_GUARD_STRICT, 1u, &diagnostics) == 0 ||
        diagnostics != 1u) return 3;
    if (pyo_android_guard_evaluate((enum pyo_android_guard_mode)77, 0u, &diagnostics) == 0 ||
        !(diagnostics & PYO_ANDROID_GUARD_DIAG_INVALID_MODE)) return 4;

    memset(&config, 0, sizeof(config));
    config.struct_size = sizeof(config);
    config.abi_version = PYO_ANDROID_AOT_ABI_VERSION;
    config.flags = PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND;
    config.acquire = acquire_record;
    config.release = release_record;
    config.guard_mode = PYO_ANDROID_GUARD_AUDIT;
    config.guard_diagnostics_out = &diagnostics;
    config.guard_report = report_guard;
    if (pyo_android_aot_open(&config, &context) != PYO_ANDROID_AOT_OK || !context ||
        g_guard_events != 1u) return 5;
    if (pyo_android_aot_execute_bound(
            context, g_function_id, route, sizeof(route), g_ticket,
            sizeof(g_ticket), arguments, sizeof(arguments), &result,
            &result_size) != PYO_ANDROID_AOT_AUDIT_RECORD_DISPATCH) return 6;
    if (result || result_size || g_releases != 1u || g_guard_events != 2u) return 7;
    if (pyo_android_aot_close(context) != PYO_ANDROID_AOT_OK) return 8;
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'aot_runtime_harness.c'
            executable = root / ('aot_runtime_harness.exe' if os.name == 'nt' else 'aot_runtime_harness')
            source.write_text(harness, encoding='ascii', newline='\n')
            command = [
                str(compiler), '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-Wno-unused-const-variable',
                '-I', str(ROOT / 'native'),
            ]
            if os.name == 'nt':
                command.append('-D_CRT_SECURE_NO_WARNINGS')
            command.extend((
                str(source),
                str(ROOT / 'native' / 'aot_runtime.c'),
                str(ROOT / 'native' / 'android_guard.c'),
                str(ROOT / 'native' / 'pyo_sha256.c'),
                str(ROOT / 'native' / 'vendor' / 'blake2-reference' / 'blake2s-ref.c'),
                '-o', str(executable),
            ))
            compiled = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace',
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            completed = subprocess.run(
                [str(executable)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace',
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_malformed_result_envelopes_never_commit_the_record(self):
        compiler = _native_compiler()
        if compiler is None:
            self.skipTest('Clang is unavailable')

        harness = r'''#include "aot_runtime.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint8_t g_function_id[16] = {1};
static uint8_t g_ticket[32] = {2};
static uint8_t g_ir[8] = {3};
static unsigned int g_case;
static unsigned int g_commits;
static unsigned int g_releases;

static int acquire_record(
    void *user, const uint8_t function_id[16], const uint8_t *route,
    size_t route_size, const uint8_t *ticket, size_t ticket_size,
    pyo_aot_record *record_out)
{
    (void)user;
    if (!function_id || !route || route_size != 1u || !ticket ||
        ticket_size != sizeof(g_ticket) || !record_out) return -1;
    memcpy(record_out->function_id, g_function_id, sizeof(g_function_id));
    record_out->module_ticket = g_ticket;
    record_out->module_ticket_size = sizeof(g_ticket);
    record_out->ir = g_ir;
    record_out->ir_size = sizeof(g_ir);
    return 0;
}

static void release_record(void *user, pyo_aot_record *record)
{
    (void)user;
    (void)record;
    ++g_releases;
}

static int commit_record(void *user, pyo_aot_record *record)
{
    (void)user;
    (void)record;
    ++g_commits;
    return 0;
}

int pyo_aot_generated_dispatch(
    pyo_aot_context *context, const uint8_t function_id[16],
    const uint8_t *arguments, size_t arguments_size, uint8_t **result_out,
    size_t *result_size_out)
{
    static const uint8_t invalid[][23] = {
        { 'X','Y','O','R','E','S','2',0, 0,2,0,0, 0,0,0,0, 0,0,0,0 },
        { 'P','Y','O','R','E','S','2',0, 0,2,0,0, 0,0,0,0, 0,0,0,0, 0x7f },
        { 'P','Y','O','R','E','S','2',0, 0,2,0,0, 2,0,0,0, 0,0,0,2, 1,0 },
        { 'P','Y','O','R','E','S','2',0, 0,2,0,0, 3,0,0,0, 0,0,0,1, 0xff },
        { 'P','Y','O','R','E','S','2',0, 0,2,0,0, 1,0,0,0, 0,0,0,1, 2 },
    };
    static const size_t sizes[] = {20u, 21u, 22u, 21u, 21u};
    uint8_t *result;
    (void)context;
    (void)function_id;
    (void)arguments;
    (void)arguments_size;
    result = (uint8_t *)malloc(sizes[g_case]);
    if (!result) return PYO_ANDROID_AOT_ERROR_EXECUTION;
    memcpy(result, invalid[g_case], sizes[g_case]);
    *result_out = result;
    *result_size_out = sizes[g_case];
    return PYO_ANDROID_AOT_OK;
}

int main(void)
{
    pyo_android_aot_open_config config;
    pyo_aot_context *context = 0;
    uint32_t diagnostics = 0u;
    uint8_t arguments[] = {1};
    uint8_t route[] = {9};

    memset(&config, 0, sizeof(config));
    config.struct_size = sizeof(config);
    config.abi_version = PYO_ANDROID_AOT_ABI_VERSION;
    config.flags = PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND;
    config.acquire = acquire_record;
    config.release = release_record;
    config.commit = commit_record;
    config.guard_mode = PYO_ANDROID_GUARD_AUDIT;
    config.guard_diagnostics_out = &diagnostics;
    if (pyo_android_aot_open(&config, &context) != PYO_ANDROID_AOT_OK || !context) return 1;
    for (g_case = 0u; g_case < 5u; ++g_case) {
        uint8_t *result = 0;
        size_t result_size = 0u;
        int status = pyo_android_aot_execute_bound(
            context, g_function_id, route, sizeof(route), g_ticket,
            sizeof(g_ticket), arguments, sizeof(arguments), &result, &result_size);
        if (status != PYO_ANDROID_AOT_ERROR_EXECUTION || result || result_size ||
            g_commits != 0u || g_releases != g_case + 1u) return 2 + (int)g_case;
    }
    if (pyo_android_aot_close(context) != PYO_ANDROID_AOT_OK) return 8;
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'malformed_result_harness.c'
            executable = root / (
                'malformed_result_harness.exe'
                if os.name == 'nt' else 'malformed_result_harness'
            )
            source.write_text(harness, encoding='ascii', newline='\n')
            command = [
                str(compiler), '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-Wno-unused-const-variable', '-I', str(ROOT / 'native'),
            ]
            if os.name == 'nt':
                command.append('-D_CRT_SECURE_NO_WARNINGS')
            command.extend((
                str(source),
                str(ROOT / 'native' / 'aot_runtime.c'),
                str(ROOT / 'native' / 'android_guard.c'),
                str(ROOT / 'native' / 'pyo_sha256.c'),
                str(ROOT / 'native' / 'vendor' / 'blake2-reference' / 'blake2s-ref.c'),
                '-o', str(executable),
            ))
            compiled = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace',
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            completed = subprocess.run(
                [str(executable)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace',
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_generated_cfg_executes_binary_and_comparison_stack_transitions(self):
        """Exercise generated C rather than a dispatch stub.

        A binary operation and a comparison each consume two values and leave
        one.  This test runs both through an authenticated AOT transaction so
        the generated CFG and the typed runtime agree about stack depth.
        """

        compiler = _native_compiler()
        if compiler is None:
            self.skipTest('Clang is unavailable')

        lowering = lower_native_functions(
            '''
def guarded_total(left: int, right: int) -> int:
    total = left + right
    if total > 10:
        total -= 1
    return total
''',
            filename=Path('generated_cfg_fixture.py'),
            module_name='generated.cfg.fixture',
            seed=42,
            variant_id='generated-cfg-test',
        )
        self.assertEqual(len(lowering.records), 1)
        record = lowering.records[0]
        self.assertEqual(record.max_steps, 0)
        self.assertEqual(record.max_value_bytes, 0)
        generated = generate_android_aot_source(
            lowering.records,
            seed=42,
            variant_id='generated-cfg-test',
            profile='maximum',
        )
        self.assertEqual(len(generated.functions), 1)
        metadata = generated.functions[0]
        image_digest = hashlib.sha256(b'generated-cfg-test-image').digest()
        arguments = encode_argument_envelope_v2((7, 8))

        harness = r'''#include "aot_runtime.h"

#include <stdint.h>
#include <string.h>

static const uint8_t g_function_id[16] = {%(function_id)s};
static const uint8_t g_route[] = {%(route)s};
static const uint8_t g_ticket[32] = {%(ticket)s};
static const uint8_t g_binding[32] = {%(binding)s};
static const uint8_t g_ir[] = {%(ir)s};
static const uint8_t g_manifest[32] = {%(manifest)s};
static const uint8_t g_image[32] = {%(image)s};
static const uint8_t g_arguments[] = {%(arguments)s};
static unsigned int g_releases;

static int acquire_bound(
    void *user, const pyo_aot_binding_input *binding,
    pyo_aot_record *record_out)
{
    (void)user;
    if (!binding || !record_out || !binding->function_id || !binding->route ||
        !binding->module_ticket || binding->route_size != sizeof(g_route) ||
        binding->module_ticket_size != sizeof(g_ticket) ||
        memcmp(binding->function_id, g_function_id, sizeof(g_function_id)) != 0 ||
        memcmp(binding->route, g_route, sizeof(g_route)) != 0 ||
        memcmp(binding->module_ticket, g_ticket, sizeof(g_ticket)) != 0) return -1;
    memcpy(record_out->function_id, g_function_id, sizeof(g_function_id));
    record_out->module_ticket = g_ticket;
    record_out->module_ticket_size = sizeof(g_ticket);
    record_out->module_binding = g_binding;
    record_out->module_binding_size = sizeof(g_binding);
    record_out->ir = g_ir;
    record_out->ir_size = sizeof(g_ir);
    record_out->manifest_digest = g_manifest;
    record_out->manifest_digest_size = sizeof(g_manifest);
    record_out->image_digest = g_image;
    record_out->image_digest_size = sizeof(g_image);
    return 0;
}

static void release_record(void *user, pyo_aot_record *record)
{
    (void)user;
    (void)record;
    ++g_releases;
}

int main(void)
{
    pyo_android_aot_open_config config;
    pyo_aot_context *context = 0;
    uint32_t diagnostics = 0u;
    uint8_t *result = 0;
    size_t result_size = 0u;
    int status;

    memset(&config, 0, sizeof(config));
    config.struct_size = PYO_ANDROID_AOT_OPEN_CONFIG_V3_SIZE;
    config.abi_version = PYO_ANDROID_AOT_ABI_VERSION;
    config.flags = PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND |
        PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND;
    config.release = release_record;
    config.guard_mode = PYO_ANDROID_GUARD_AUDIT;
    config.guard_diagnostics_out = &diagnostics;
    config.manifest_digest = g_manifest;
    config.manifest_digest_size = sizeof(g_manifest);
    config.image_digest = g_image;
    config.image_digest_size = sizeof(g_image);
    config.acquire_bound = acquire_bound;
    if (pyo_android_aot_open(&config, &context) != PYO_ANDROID_AOT_OK || !context) return 1;
    status = pyo_android_aot_execute_bound(
        context, g_function_id, g_route, sizeof(g_route), g_ticket,
        sizeof(g_ticket), g_arguments, sizeof(g_arguments), &result, &result_size);
    if (status != PYO_ANDROID_AOT_OK || !result || result_size != 22u ||
        memcmp(result, "PYORES2\0", 8u) != 0 || result[8] != 0u ||
        result[9] != 2u || result[10] || result[11] || result[12] != 2u ||
        result[16] || result[17] || result[18] || result[19] != 2u ||
        result[20] || result[21] != 14u) return 2;
    pyo_android_aot_free(result, result_size);
    if (pyo_android_aot_close(context) != PYO_ANDROID_AOT_OK || g_releases != 1u) return 3;
    return 0;
}
''' % {
            'function_id': _c_initializer(metadata.function_id),
            'route': _c_initializer(record.route_name),
            'ticket': _c_initializer(bytes(range(1, 33))),
            'binding': _c_initializer(record.module_binding),
            'ir': _c_initializer(record.ir),
            'manifest': _c_initializer(generated.manifest_digest),
            'image': _c_initializer(image_digest),
            'arguments': _c_initializer(arguments),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generated_source = root / 'generated_cfg.c'
            harness_source = root / 'generated_cfg_harness.c'
            executable = root / (
                'generated_cfg_harness.exe' if os.name == 'nt' else 'generated_cfg_harness'
            )
            generated_source.write_text(generated.source, encoding='ascii', newline='\n')
            harness_source.write_text(harness, encoding='ascii', newline='\n')
            command = [
                str(compiler), '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-Wno-unused-const-variable',
                '-I', str(ROOT / 'native'),
            ]
            if os.name == 'nt':
                command.append('-D_CRT_SECURE_NO_WARNINGS')
            command.extend((
                str(harness_source),
                str(generated_source),
                str(ROOT / 'native' / 'aot_runtime.c'),
                str(ROOT / 'native' / 'android_guard.c'),
                str(ROOT / 'native' / 'pyo_sha256.c'),
                str(ROOT / 'native' / 'vendor' / 'blake2-reference' / 'blake2s-ref.c'),
                '-o', str(executable),
            ))
            compiled = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace',
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            completed = subprocess.run(
                [str(executable)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace',
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_explicit_aot_resource_metadata_does_not_limit_execution(self):
        """Authenticated legacy limit fields do not impose V5 execution policy."""

        compiler = _native_compiler()
        if compiler is None:
            self.skipTest('Clang is unavailable')

        lowering = lower_native_functions(
            '''
def guarded_total(left: int, right: int) -> int:
    return left + right
''',
            filename=Path('generated_limit_fixture.py'),
            module_name='generated.limit.fixture',
            seed=42,
            variant_id='generated-limit-test',
        )
        self.assertEqual(len(lowering.records), 1)
        base_record = lowering.records[0]
        arguments = encode_argument_envelope_v2((7, 8))
        image_digest = hashlib.sha256(b'generated-limit-test-image').digest()

        def limited_record(*, max_steps=None, max_value_bytes=None):
            ir = bytearray(base_record.ir)
            selected_steps = base_record.max_steps if max_steps is None else max_steps
            selected_value_bytes = (
                base_record.max_value_bytes
                if max_value_bytes is None else max_value_bytes
            )
            ir[36:40] = int(selected_steps).to_bytes(4, 'big')
            ir[40:44] = int(selected_value_bytes).to_bytes(4, 'big')
            return replace(
                base_record,
                ir=bytes(ir),
                max_steps=selected_steps,
                max_value_bytes=selected_value_bytes,
            )

        cases = (
            ('step', limited_record(max_steps=1), 0),
            ('value', limited_record(max_value_bytes=1), 0),
            ('temporary', base_record, 1),
        )
        for label, record, temporary_limit in cases:
            with self.subTest(limit=label):
                generated = generate_android_aot_source(
                    (record,),
                    seed=42,
                    variant_id='generated-limit-test',
                    profile='maximum',
                )
                metadata = generated.functions[0]
                harness = r'''#include "aot_runtime.h"

#include <stdint.h>
#include <string.h>

static const uint8_t g_function_id[16] = {%(function_id)s};
static const uint8_t g_route[] = {%(route)s};
static const uint8_t g_ticket[32] = {%(ticket)s};
static const uint8_t g_binding[32] = {%(binding)s};
static const uint8_t g_ir[] = {%(ir)s};
static const uint8_t g_manifest[32] = {%(manifest)s};
static const uint8_t g_image[32] = {%(image)s};
static const uint8_t g_arguments[] = {%(arguments)s};
static unsigned int g_releases;
static unsigned int g_commits;

static int acquire_bound(
    void *user, const pyo_aot_binding_input *binding,
    pyo_aot_record *record_out)
{
    (void)user;
    if (!binding || !record_out || !binding->function_id || !binding->route ||
        !binding->module_ticket || binding->route_size != sizeof(g_route) ||
        binding->module_ticket_size != sizeof(g_ticket) ||
        memcmp(binding->function_id, g_function_id, sizeof(g_function_id)) != 0 ||
        memcmp(binding->route, g_route, sizeof(g_route)) != 0 ||
        memcmp(binding->module_ticket, g_ticket, sizeof(g_ticket)) != 0) return -1;
    memcpy(record_out->function_id, g_function_id, sizeof(g_function_id));
    record_out->module_ticket = g_ticket;
    record_out->module_ticket_size = sizeof(g_ticket);
    record_out->module_binding = g_binding;
    record_out->module_binding_size = sizeof(g_binding);
    record_out->ir = g_ir;
    record_out->ir_size = sizeof(g_ir);
    record_out->manifest_digest = g_manifest;
    record_out->manifest_digest_size = sizeof(g_manifest);
    record_out->image_digest = g_image;
    record_out->image_digest_size = sizeof(g_image);
    return 0;
}

static void release_record(void *user, pyo_aot_record *record)
{
    (void)user;
    (void)record;
    ++g_releases;
}

static int commit_record(void *user, pyo_aot_record *record)
{
    (void)user;
    (void)record;
    ++g_commits;
    return 0;
}

int main(void)
{
    pyo_android_aot_open_config config;
    pyo_aot_context *context = 0;
    uint32_t diagnostics = 0u;
    uint8_t *result = 0;
    size_t result_size = 0u;
    int status;

    memset(&config, 0, sizeof(config));
    config.struct_size = PYO_ANDROID_AOT_OPEN_CONFIG_V3_SIZE;
    config.abi_version = PYO_ANDROID_AOT_ABI_VERSION;
    config.flags = PYO_ANDROID_AOT_OPEN_FLAG_GUARD_BOUND |
        PYO_ANDROID_AOT_OPEN_FLAG_METADATA_BOUND;
    config.max_temporary_bytes = UINT32_C(%(temporary_limit)s);
    config.release = release_record;
    config.commit = commit_record;
    config.guard_mode = PYO_ANDROID_GUARD_AUDIT;
    config.guard_diagnostics_out = &diagnostics;
    config.manifest_digest = g_manifest;
    config.manifest_digest_size = sizeof(g_manifest);
    config.image_digest = g_image;
    config.image_digest_size = sizeof(g_image);
    config.acquire_bound = acquire_bound;
    if (pyo_android_aot_open(&config, &context) != PYO_ANDROID_AOT_OK || !context) return 1;
    status = pyo_android_aot_execute_bound(
        context, g_function_id, g_route, sizeof(g_route), g_ticket,
        sizeof(g_ticket), g_arguments, sizeof(g_arguments), &result, &result_size);
    if (status != PYO_ANDROID_AOT_OK || !result || result_size != 22u ||
        memcmp(result, "PYORES2\0", 8u) != 0 || result[8] != 0u ||
        result[9] != 2u || result[10] || result[11] || result[12] != 2u ||
        result[16] || result[17] || result[18] || result[19] != 2u ||
        result[20] || result[21] != 15u || g_commits != 1u ||
        g_releases != 1u) return 2;
    pyo_android_aot_free(result, result_size);
    if (pyo_android_aot_close(context) != PYO_ANDROID_AOT_OK) return 3;
    return 0;
}
''' % {
                    'function_id': _c_initializer(metadata.function_id),
                    'route': _c_initializer(record.route_name),
                    'ticket': _c_initializer(bytes(range(1, 33))),
                    'binding': _c_initializer(record.module_binding),
                    'ir': _c_initializer(record.ir),
                    'manifest': _c_initializer(generated.manifest_digest),
                    'image': _c_initializer(image_digest),
                    'arguments': _c_initializer(arguments),
                    'temporary_limit': temporary_limit,
                }
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    generated_source = root / 'generated_limit.c'
                    harness_source = root / 'generated_limit_harness.c'
                    executable = root / (
                        'generated_limit_harness.exe'
                        if os.name == 'nt' else 'generated_limit_harness'
                    )
                    generated_source.write_text(
                        generated.source, encoding='ascii', newline='\n',
                    )
                    harness_source.write_text(
                        harness, encoding='ascii', newline='\n',
                    )
                    command = [
                        str(compiler), '-std=c11', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-const-variable',
                        '-I', str(ROOT / 'native'),
                    ]
                    if os.name == 'nt':
                        command.append('-D_CRT_SECURE_NO_WARNINGS')
                    command.extend((
                        str(harness_source),
                        str(generated_source),
                        str(ROOT / 'native' / 'aot_runtime.c'),
                        str(ROOT / 'native' / 'android_guard.c'),
                        str(ROOT / 'native' / 'pyo_sha256.c'),
                        str(ROOT / 'native' / 'vendor' / 'blake2-reference' / 'blake2s-ref.c'),
                        '-o', str(executable),
                    ))
                    compiled = subprocess.run(
                        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, encoding='utf-8', errors='replace',
                    )
                    self.assertEqual(compiled.returncode, 0, compiled.stderr)
                    completed = subprocess.run(
                        [str(executable)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, encoding='utf-8', errors='replace',
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)

if __name__ == '__main__':
    unittest.main()
