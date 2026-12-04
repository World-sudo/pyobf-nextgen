#!/usr/bin/env python3

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE0_CORE = (ROOT / 'native' / 'stage0_core.c').read_text(encoding='utf-8')
NATIVE_SECTOR = (
    ROOT / 'pyobfuscator' / 'packaging' / 'native_sector.py'
).read_text(encoding='utf-8')

def _c_function(source, name):
    match = re.search(
        r'(?m)^(?:(?:static|PYO_STAGE0_API)\s+)*(?:int|void)\s+' + re.escape(name) +
        r'\s*\([^;]*?\)\s*\{',
        source,
    )
    if match is None:
        raise AssertionError('missing C function {}'.format(name))
    opening = source.find('{', match.start())
    depth = 0
    for index in range(opening, len(source)):
        character = source[index]
        if character == '{':
            depth += 1
        elif character == '}':
            depth -= 1
            if depth == 0:
                return source[match.start():index + 1]
    raise AssertionError('unterminated C function {}'.format(name))

def _assert_commit_is_guarded(testcase, body, commit_expression):
    post = body.find('PYO_GATE_GUARD_STAGE_POST_DISPATCH')
    pre_commit = body.find('PYO_GATE_GUARD_STAGE_PRE_RATCHET_COMMIT')
    complete = body.find('gate_guard_complete(context)')
    commit = body.find(commit_expression)
    testcase.assertGreaterEqual(post, 0)
    testcase.assertGreater(pre_commit, post)
    testcase.assertGreater(complete, pre_commit)
    testcase.assertGreater(commit, complete)
    guarded_region = body[post:commit]
    testcase.assertNotIn(';', guarded_region)
    testcase.assertIn('||', guarded_region)

class TestStage0GuardChain(unittest.TestCase):
    def test_guard_stage_numbers_and_masks_are_exact(self):
        expected = (
            ('OPEN', 1),
            ('LEASE_ISSUE', 2),
            ('POST_SECTOR_ACQUIRE', 3),
            ('PRE_DISPATCH', 4),
            ('POST_DISPATCH', 5),
            ('PRE_RATCHET_COMMIT', 6),
        )
        enum_match = re.search(
            r'enum pyo_gate_guard_stage\s*\{(?P<body>.*?)\};',
            STAGE0_CORE,
            re.DOTALL,
        )
        self.assertIsNotNone(enum_match)
        actual = tuple(
            (name, int(value))
            for name, value in re.findall(
                r'PYO_GATE_GUARD_STAGE_([A-Z_]+)\s*=\s*(\d+)',
                enum_match.group('body'),
            )
        )
        self.assertEqual(actual, expected)
        self.assertIn(
            '#define PYO_GATE_GUARD_COMPLETE_MASK ((uint8_t)0x3fu)',
            STAGE0_CORE,
        )
        self.assertIn(
            '#define PYO_GATE_GUARD_LEASE_MASK ((uint8_t)0x03u)',
            STAGE0_CORE,
        )

    def test_ir_gate_uses_acquire_execute_commit_not_legacy_bound_execute(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_execute_bound')
        self.assertIn('context->sector_acquire_bound(', body)
        self.assertIn('context->sector_ir_execute(', body)
        self.assertIn('context->sector_commit_bound(sector_lease)', body)
        self.assertNotIn('sector_execute_bound', body)
        _assert_commit_is_guarded(
            self, body, 'context->sector_commit_bound(sector_lease)',
        )

    def test_aot_commit_requires_complete_guard_chain(self):
        body = _c_function(STAGE0_CORE, 'gate_aot_commit')
        _assert_commit_is_guarded(
            self,
            body,
            'context->sector_commit_bound(context->active_aot_lease)',
        )
        self.assertIn('gate_guard_commit_success(context)', body)

    def test_cython_commit_requires_complete_guard_chain(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_execute_cython_bound')
        _assert_commit_is_guarded(
            self,
            body,
            'context->sector_commit_bound(context->active_cython_lease)',
        )
        self.assertIn('gate_guard_commit_success(context)', body)

    def test_aot_release_aborts_an_uncommitted_guard_transaction(self):
        body = _c_function(STAGE0_CORE, 'gate_aot_release')
        release = body.find(
            'context->sector_release_bound(context->active_aot_lease)'
        )
        reset = body.find('gate_guard_reset_transaction(context)')
        self.assertGreaterEqual(release, 0)
        self.assertGreater(reset, release)
        self.assertIn(
            'context->guard_active && context->guard_payload_kind == 3u',
            body,
        )

    def test_failed_guard_stage_cannot_reach_ratchet_commit(self):
        for name, commit_expression in (
            (
                'pyo_stage0_gate_execute_bound',
                'context->sector_commit_bound(sector_lease)',
            ),
            (
                'gate_aot_commit',
                'context->sector_commit_bound(context->active_aot_lease)',
            ),
            (
                'pyo_stage0_gate_execute_cython_bound',
                'context->sector_commit_bound(context->active_cython_lease)',
            ),
        ):
            with self.subTest(path=name):
                body = _c_function(STAGE0_CORE, name)
                _assert_commit_is_guarded(self, body, commit_expression)

    def test_cython_dispatch_is_fixed_to_authenticated_function_id(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_execute_cython_bound')
        equality = body.find('gate_equal16(stored_function_id, function_id)')
        dispatch = body.find(
            'cython_execute_bound(\n'
            '        stored_function_id, arguments, arguments_size, result_out,'
        )
        self.assertGreaterEqual(equality, 0)
        self.assertGreater(dispatch, equality)
        self.assertIn('gate_v6_find_function(context, function_id)', body)
        self.assertIn(
            'v6_island->backend != PYO_STAGE0_V6_BACKEND_CYTHON', body,
        )
        self.assertIn('v6_island->loaded', body)
        self.assertIn('v6_island->cython_opened', body)
        self.assertIn('v6_island->cython_execute_bound', body)
        self.assertIn('cython_execute_bound = context->cython_execute_bound;', body)
        self.assertNotIn('callable_object', body)
        self.assertNotIn('PyObject_Call', body)

    def test_cython_invalid_bound_call_aborts_the_guard_transaction(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_execute_cython_bound')
        validation_start = body.index('if (lease_size != 64u')
        validation_end = body.index(
            '    /* The outer lease must never survive a Sector acquisition attempt. */',
            validation_start,
        )
        validation = body[validation_start:validation_end]

        # A bad post-lease call must not leave ``guard_active`` set.  Merely
        # consuming the outer lease would make every later transaction fail.
        self.assertIn('gate_abort_transaction(context);', validation)
        self.assertNotIn('gate_consume_live_lease(context);', validation)

    def test_cython_failure_cleanup_releases_without_reaching_commit(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_execute_cython_bound')
        cleanup = body[body.index('cleanup:'):]
        commit = body.index('context->sector_commit_bound(context->active_cython_lease)')
        self.assertIn('if (cython_free) cython_free(*result_out, *result_size_out);', cleanup)
        self.assertIn('gate_guard_reset_transaction(context);', cleanup)
        self.assertIn(
            'context->sector_release_bound(context->active_cython_lease);',
            cleanup,
        )
        self.assertLess(commit, body.index('cleanup:'))

    def test_cython_success_releases_committed_lease_before_returning(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_execute_cython_bound')
        commit = body.index(
            'context->sector_commit_bound(context->active_cython_lease)'
        )
        release = body.index(
            'context->sector_release_bound(context->active_cython_lease);',
            commit,
        )
        clear = body.index('context->active_cython_lease = NULL;', release)
        success = body.index('result = 0;', clear)
        self.assertGreater(release, commit)
        self.assertGreater(clear, release)
        self.assertGreater(success, clear)

    def test_android_stage0_links_guard_but_windows_does_not(self):
        guarded_append = (
            "if target.platform == 'android':\n"
            "        stage0_sources.append(native / 'android_guard.c')"
        )
        self.assertIn(guarded_append, NATIVE_SECTOR)
        stage0_definition = re.search(
            r"stage0_sources\s*=\s*\[(?P<body>.*?)\]\n"
            r"\s*if target\.platform == 'android':",
            NATIVE_SECTOR,
            re.DOTALL,
        )
        self.assertIsNotNone(stage0_definition)
        self.assertNotIn('android_guard.c', stage0_definition.group('body'))

    def test_stage0_links_streaming_sha256_for_android_payload_binding(self):
        stage0_definition = re.search(
            r"stage0_sources\s*=\s*\[(?P<body>.*?)\]\n"
            r"\s*if target\.platform == 'android':",
            NATIVE_SECTOR,
            re.DOTALL,
        )
        self.assertIsNotNone(stage0_definition)
        self.assertIn("native / 'pyo_sha256.c'", stage0_definition.group('body'))
        self.assertIn('#include "pyo_sha256.h"', STAGE0_CORE)

    def test_stage0_keeps_prefix_and_backend_digest_domains_separate(self):
        self.assertIn('uint8_t aot_file_digest[32];', STAGE0_CORE)
        self.assertIn('uint8_t aot_image_digest[32];', STAGE0_CORE)
        self.assertIn('uint8_t cython_file_digest[32];', STAGE0_CORE)
        self.assertIn('uint8_t cython_image_digest[32];', STAGE0_CORE)

        file_check = _c_function(STAGE0_CORE, 'gate_file_digests')
        self.assertIn('blake2s_update(&state, buffer, got)', file_check)
        self.assertIn('pyo_sha256_update(&image_state, buffer, got)', file_check)
        self.assertIn('crypto_verify32(digest, expected_digest)', file_check)
        self.assertIn('pyo_sha256_final(&image_state, image_digest)', file_check)

        acquire = _c_function(STAGE0_CORE, 'gate_aot_acquire_bound')
        self.assertIn('manifest_digest = context->aot_manifest_digest', acquire)
        self.assertIn('image_digest = context->aot_image_digest', acquire)
        self.assertIn('manifest_digest = island->manifest_digest', acquire)
        self.assertIn('image_digest = island->image_digest', acquire)
        self.assertNotIn('context->aot_file_digest,', acquire)

        cython = _c_function(STAGE0_CORE, 'pyo_stage0_gate_execute_cython_bound')
        self.assertIn('cython_manifest_digest = v6_island->manifest_digest;', cython)
        self.assertIn('cython_image_digest = v6_island->image_digest;', cython)
        self.assertIn('cython_manifest_digest = context->cython_manifest_digest;', cython)
        self.assertIn('cython_image_digest = context->cython_image_digest;', cython)
        self.assertIn(
            'cython_manifest_digest, cython_image_digest', cython,
        )
        self.assertNotIn('context->cython_file_digest,', cython)

        open_body = _c_function(STAGE0_CORE, 'gate_open_internal')
        self.assertIn(
            'aot_path, aot_size, aot_digest, context->aot_image_digest',
            open_body,
        )
        self.assertIn(
            'cython_path, cython_size, cython_digest,\n'
            '                context->cython_image_digest',
            open_body,
        )
        self.assertGreater(
            open_body.index(
                'if (finalize_context && !gate_hash_context(context)) goto fail;'
            ),
            open_body.index('context->cython_image_digest'),
        )

    def test_v6_cython_import_prepare_enforces_authenticated_section_and_abi(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_prepare_cython_import')
        self.assertIn('PYO_STAGE0_V6_BACKEND_CYTHON', body)
        self.assertIn('PYO_STAGE0_V6_CYTHON_SECTION_KIND', body)
        self.assertIn('PYO_STAGE0_V6_ABI_CP39', body)
        self.assertIn('PYO_STAGE0_V6_ABI_CP313', body)
        self.assertIn('pyo_stage0_v6_prefix_unlock_file(', body)
        self.assertIn('island->section_ordinal', body)
        self.assertIn('island->image_digest', body)
        self.assertNotIn('PYO_ANDROID_AOT_ABI_VERSION', body)
        self.assertNotIn('dlopen(', body)
        self.assertNotIn('dlsym(', body)
        self.assertNotIn('PyInit_', body)

    def test_v6_cython_import_bind_resolves_only_the_narrow_abi(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_bind_cython_import')
        for symbol in (
            'pyo_cython_abi',
            'pyo_cython_variant',
            'pyo_cython_open',
            'pyo_cython_execute_bound',
            'pyo_cython_free',
            'pyo_cython_close',
        ):
            self.assertIn(symbol, body)
        self.assertIn('context->cython_import_lease_live', body)
        self.assertIn('gate_stat_identity_equal', body)
        self.assertIn('gate_file_digests(', body)
        self.assertIn('island->manifest_digest', body)
        self.assertNotIn('PyInit_', body)

    def test_v6_cython_import_abort_closes_only_the_pending_island(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_abort_cython_import')
        self.assertIn('crypto_verify64(import_lease, context->cython_import_lease)', body)
        self.assertIn('context->cython_import_island', body)
        self.assertIn('gate_v6_close_island(&context->v6_islands[island_index])', body)
        self.assertNotIn('dlopen(', body)

    def test_v6_cython_result_uses_island_local_free_and_sentinel(self):
        free_body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_free')
        close_body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_close')
        for body in (free_body, close_body):
            self.assertIn('result_cython_island < context->v6_island_count', body)
            self.assertIn('.cython_free(', body)
            self.assertIn('context->result_cython_island = UINT32_MAX;', body)
        close_island = _c_function(STAGE0_CORE, 'gate_v6_close_island')
        self.assertLess(
            close_island.index('island->cython_close()'),
            close_island.index('gate_close_handle(&island->handle)'),
        )
        self.assertNotIn('python_decref', close_island)
        self.assertNotIn('cython_module', close_island)

    def test_v5_stage0_accepts_canonical_ordinals_for_optional_payloads(self):
        body = _c_function(
            STAGE0_CORE, 'v5_parse_prefix',
        )

        # Prefix V5 has canonical section kind order, but either optional
        # payload may be absent.  A Cython-only Prefix consequently stores
        # kind 5 at ordinal 3, which must not be rejected as ``kind - 1``.
        self.assertIn('section->ordinal != (uint32_t)index', body)
        self.assertNotIn('ordinal != (uint32_t)(kind - 1u)', body)

    def test_v5_gate_open_owns_payload_decryption_and_cleanup(self):
        body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_open_v5_prefix')

        for marker in (
            'v5_parse_prefix',
            'unlock_v5_section_descriptor_file',
            'pyo_stage0_gate_open(',
            'pyo-reader.so',
            'pyo-sector-graph.bin',
            'pyo-aot.so',
            'pyo-cython.so',
        ):
            self.assertIn(marker, body)

        close_body = _c_function(STAGE0_CORE, 'pyo_stage0_gate_close')
        self.assertIn('gate_release_path(&context->reader_path', close_body)
        self.assertIn('gate_release_path(&context->sector_path', close_body)

if __name__ == '__main__':
    unittest.main()
