#!/usr/bin/env python3

import hashlib
import inspect
import json
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from pyobfuscator.packaging.android_cython import (
    CYTHON_CANDIDATE_FIXED_BRIDGE,
    CYTHON_CANDIDATE_UNSUPPORTED,
    build_android_cython_metadata_payload,
    classify_android_cython_candidates,
    generate_android_cython_source,
    select_android_cython_candidates,
)
from pyobfuscator.packaging.android_hybrid import (
    ANDROID_PUBLICATION_BACKEND_AOT,
    ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
    ANDROID_PUBLICATION_BACKEND_PYTHON,
    ANDROID_CYTHON_DIRECT_INIT_FALLBACK_REASON,
    ANDROID_PUBLICATION_LIFECYCLE,
    AndroidNativePublicationPlan,
    AndroidHybridError,
    _parse_omvll_diagnostics,
    _build_cython_omvll_compiler_args,
    plan_android_native_publication,
)
from pyobfuscator.packaging.native_function_ir import (
    NativeFunctionFacade,
    analyze_native_functions,
    rewrite_native_function_facades,
)
from pyobfuscator.packaging.native_sector import (
    NATIVE_PREFIX_V4_SECTION_AOT,
    NATIVE_PREFIX_V4_SECTION_CYTHON,
    NATIVE_PREFIX_V4_SECTION_MAIN_READER,
    NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
    NATIVE_PREFIX_V4_SECTION_STAGE0,
    NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
    NativeReaderBuild,
    SECTOR_KIND_CYTHON_METADATA,
    build_native_prefix_v4,
    derive_native_variant,
    parse_native_prefix_v4,
    parse_native_sector_structure,
    resolve_native_target,
    seal_sector_graph,
)
from pyobfuscator.packaging.project import build_layered_output

ROOT = Path(__file__).resolve().parents[1]
ANDROID_TARGET = 'android-arm64-api24'

HYBRID_SOURCE = '''
def fixed_bridge(value):
    return str(value)

def dynamic_edge(value):
    return external(value)
'''

HYBRID_VISIBILITY_SOURCE = '''
def aot_total(value: int) -> int:
    return value * 3 + 1

def cython_render(value):
    return str(value)

def python_fallback(value):
    return external(value)
'''

def _prefix_fixture(cython_payload):
    target = resolve_native_target(ANDROID_TARGET)
    variant = derive_native_variant(target, 'maximum', 73, 'hybrid-v4')
    sector = seal_sector_graph(
        (
            (0, 2, b'hybrid', b'protected-module'),
            (
                SECTOR_KIND_CYTHON_METADATA,
                0,
                b'cython-metadata',
                cython_payload,
            ),
        ),
        b'T' * 32,
        target,
        'maximum',
        73,
        variant,
    )
    reader = NativeReaderBuild(
        stage0=b'stage0-image',
        main_reader=b'main-reader-image',
        variant_word=variant.word,
        variant=variant,
        target=target,
        profile='maximum',
    )
    prefix = build_native_prefix_v4(
        reader,
        sector,
        b'T' * 32,
        73,
        cython_bytes=cython_payload,
    )
    parsed = parse_native_prefix_v4(
        prefix,
        b'T' * 32,
        expected_target=ANDROID_TARGET,
        expected_profile='maximum',
        expected_variant_word=variant.word,
    )
    return prefix, parsed, sector, target, variant

def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def _write_omvll_manifest(root):
    plugin = root / 'omvll-plugin.bin'
    plugin.write_bytes(b'placeholder pass plugin')
    manifest = root / 'omvll.json'
    manifest.write_text(
        json.dumps(
            {
                'backend': 'omvll',
                'clang': str(Path(sys.executable).resolve()),
                'clang_sha256': _sha256(Path(sys.executable)),
                'clang_version_substring': 'Python',
                'pass_plugin': str(plugin.resolve()),
                'pass_plugin_sha256': _sha256(plugin),
                'android_target': 'aarch64-linux-android24',
                'android_api': 24,
                'transform_profile': ['-mllvm', '-fla'],
                'seed_args': ['-mllvm', '-seed={seed}'],
            },
            sort_keys=True,
        ),
        encoding='utf-8',
    )
    return manifest

class TestAndroidHybridIntegration(unittest.TestCase):
    @staticmethod
    def _custom_pass_diagnostics(*, digest='a' * 64, eligible=True, hit=True,
                                 skip_reason=None):
        return json.dumps({
            'schema_version': 1,
            'pass': 'PYOAuthenticatedBusinessDispatch',
            'functions': [{
                'symbol_digest': digest,
                'eligible': eligible,
                'hit': hit,
                'skip_reason': skip_reason,
                'basic_blocks_before': 4,
                'basic_blocks_after': 8,
            }],
        }, sort_keys=True).encode('utf-8')

    def test_custom_pass_diagnostics_accepts_anonymous_complete_hit(self):
        result = _parse_omvll_diagnostics(
            self._custom_pass_diagnostics(),
            expected_pass='PYOAuthenticatedBusinessDispatch',
            expected_schema=1,
            expected_symbols=('a' * 64,),
            required=True,
        )
        self.assertEqual(result['forced_pass_hit_count'], 1)
        self.assertEqual(result['functions'][0]['symbol_digest'], 'a' * 64)

    def test_custom_pass_diagnostics_rejects_incomplete_or_leaking_evidence(self):
        cases = (
            self._custom_pass_diagnostics(eligible=False),
            self._custom_pass_diagnostics(hit=False),
            self._custom_pass_diagnostics(skip_reason='unsupported'),
            self._custom_pass_diagnostics() + b'\n',
        )
        for raw in cases[:3]:
            with self.subTest(raw=raw):
                with self.assertRaises(AndroidHybridError):
                    _parse_omvll_diagnostics(
                        raw,
                        expected_pass='PYOAuthenticatedBusinessDispatch',
                        expected_schema=1,
                        expected_symbols=('a' * 64,),
                        required=True,
                    )

        leaking = json.dumps({
            'schema_version': 1,
            'pass': 'PYOAuthenticatedBusinessDispatch',
            'functions': [{
                'symbol_digest': 'a' * 64,
                'symbol': 'pyo_aot_tx_secret',
                'eligible': True,
                'hit': True,
                'skip_reason': None,
                'basic_blocks_before': 4,
                'basic_blocks_after': 8,
            }],
        }).encode('utf-8')
        with self.assertRaises(AndroidHybridError):
            _parse_omvll_diagnostics(
                leaking,
                expected_pass='PYOAuthenticatedBusinessDispatch',
                expected_schema=1,
                expected_symbols=('a' * 64,),
                required=True,
            )

    def test_custom_pass_diagnostics_rejects_duplicate_and_missing_function_digests(self):
        duplicate = json.loads(self._custom_pass_diagnostics())
        duplicate['functions'].append(dict(duplicate['functions'][0]))
        for payload, expected in (
            (duplicate, ('a' * 64,)),
            (json.loads(self._custom_pass_diagnostics()), ('b' * 64,)),
        ):
            with self.subTest(expected=expected):
                with self.assertRaises(AndroidHybridError):
                    _parse_omvll_diagnostics(
                        json.dumps(payload).encode('utf-8'),
                        expected_pass='PYOAuthenticatedBusinessDispatch',
                        expected_schema=1,
                        expected_symbols=expected,
                        required=True,
                    )

    def test_cython_omvll_compiler_arguments_scrub_generated_build_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            build_directory = Path(directory) / 'generated-cython-build'
            toolchains = SimpleNamespace(sdk=SimpleNamespace(
                python_include=Path(directory) / 'include',
                compile_args=('-DTEST_CYTHON_BUILD=1',),
            ))

            arguments = _build_cython_omvll_compiler_args(
                build_directory,
                toolchains,
            )
            resolved = build_directory.resolve()
            self.assertIn(
                '-ffile-prefix-map={}={}'.format(resolved, '.'),
                arguments,
            )
            self.assertIn(
                '-fdebug-prefix-map={}={}'.format(resolved, '.'),
                arguments,
            )
            self.assertIn('-I{}'.format(toolchains.sdk.python_include), arguments)
            self.assertIn('-DTEST_CYTHON_BUILD=1', arguments)

    def test_release_selection_publishes_only_static_fixed_bridges(self):
        report = classify_android_cython_candidates(
            HYBRID_SOURCE,
            module_name='release.hybrid',
        )
        self.assertEqual(
            tuple(item.classification for item in report.candidates),
            (CYTHON_CANDIDATE_FIXED_BRIDGE, CYTHON_CANDIDATE_UNSUPPORTED),
        )

        selection = select_android_cython_candidates(
            report.candidates,
            profile='maximum',
        )
        self.assertEqual(
            tuple(item.candidate.function for item in selection.selected),
            ('fixed_bridge',),
        )
        dynamic_decision = next(
            item for item in selection.candidates
            if item.candidate.function == 'dynamic_edge'
        )
        self.assertFalse(dynamic_decision.selected)
        self.assertEqual(
            dynamic_decision.reason,
            'function requires a dynamic or unsupported Python call edge',
        )

        metadata = build_android_cython_metadata_payload(
            report,
            selection,
            python_abi='cp313',
            extension_module='_release_hybrid',
        )
        metadata_dict = json.loads(metadata.decode('ascii'))
        self.assertEqual(
            tuple(item['classification'] for item in metadata_dict['selected_candidates']),
            (CYTHON_CANDIDATE_FIXED_BRIDGE,),
        )

        generated = generate_android_cython_source(
            HYBRID_SOURCE,
            module_name='release.hybrid',
            python_abi='cp313',
            profile='maximum',
            extension_module_name='_release_hybrid',
        )
        self.assertEqual(
            tuple(item.function for item in generated.emitted_candidates),
            ('fixed_bridge',),
        )
        self.assertIn('identifier == ', generated.source)
        self.assertIn(repr(generated.functions[0].function_id), generated.source)
        self.assertIn('cdef object _pyo_cy_business_', generated.source)
        self.assertNotIn('callable_object', generated.source)
        self.assertNotIn('PyObject_Call', generated.source)
        self.assertNotIn('dynamic_edge', generated.source)

    def test_publication_lifecycle_routes_fixed_bridge_and_keeps_python_route_empty(self):
        plan = plan_android_native_publication(
            HYBRID_SOURCE,
            module_name='release.hybrid',
            records=(),
            seed=73,
            variant_id='hybrid-publication-test',
        )
        bridge = next(
            item for item in plan.entries if item.function == 'fixed_bridge'
        )
        fallback = next(
            item for item in plan.entries if item.function == 'dynamic_edge'
        )
        self.assertEqual(
            bridge.backend,
            ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
        )
        self.assertTrue(bridge.route_name)
        self.assertEqual(fallback.backend, ANDROID_PUBLICATION_BACKEND_PYTHON)
        self.assertEqual(fallback.route_name, b'')
        self.assertFalse(fallback.selected)

        published = replace(
            bridge,
            compiled=True,
            validated=True,
            published=True,
            function_id=b'F' * 16,
            image_digest='11' * 32,
            manifest_digest='22' * 32,
            python_abi='cp313',
        )
        published_plan = AndroidNativePublicationPlan(
            entries=(published, fallback),
            cython_report=plan.cython_report,
            digest=plan.digest,
        )
        published_plan.validate_release_state(require_routed=False)

        rewritten = rewrite_native_function_facades(
            HYBRID_SOURCE,
            filename=Path('release_hybrid.py'),
            module_name='release.hybrid',
            bridge_name='_opaque_native_bridge',
            facades=(NativeFunctionFacade(
                module=published.module,
                function=published.function,
                line=published.line,
                route_name=published.route_name,
            ),),
        )
        self.assertNotIn('return str(value)', rewritten)
        self.assertIn('_opaque_native_bridge', rewritten)
        routed_plan = replace(
            published_plan,
            entries=(replace(published, routed=True), fallback),
        )
        routed_plan.validate_release_state(require_routed=True)

    def test_schema_v2_strong_cython_evidence_requires_complete_anonymous_helper_proof(self):
        expected_digest = '11' * 32
        region_digest = '22' * 32
        glue_digest = '33' * 32

        def payload(**overrides):
            row = {
                'symbol_digest': expected_digest,
                'business_region_digest': region_digest,
                'eligible': True,
                'hit': True,
                'pass_hits': {
                    'BreakControlFlow': True,
                    'AntiHook': True,
                },
                'glue_excluded': True,
                'glue_exclusion_digest': glue_digest,
                'cfg_before': '44' * 32,
                'cfg_after': '55' * 32,
            }
            row.update(overrides)
            return {
                'schema_version': 2,
                'pass': 'O-MVLL-CythonBusinessProfile',
                'functions': [row],
            }

        kwargs = {
            'expected_pass': 'O-MVLL-CythonBusinessProfile',
            'expected_schema': 2,
            'expected_symbols': (),
            'required': False,
            'required_passes': ('BreakControlFlow', 'AntiHook'),
            'expected_business_regions': {expected_digest: region_digest},
        }
        evidence = _parse_omvll_diagnostics(
            json.dumps(payload()).encode('utf-8'), **kwargs,
        )
        self.assertTrue(evidence['strong_cython'])
        self.assertEqual(evidence['forced_pass_hit_count'], 2)

        cases = (
            {'pass_hits': {'BreakControlFlow': False, 'AntiHook': True}},
            {'pass_hits': {'BreakControlFlow': True}},
            {'glue_excluded': False},
            {'glue_exclusion_digest': 'not-a-digest'},
            {'business_region_digest': '66' * 32},
            {'symbol_digest': '77' * 32},
            {'cfg_after': 'not-a-digest'},
        )
        for mutation in cases:
            with self.subTest(mutation=mutation):
                with self.assertRaises(AndroidHybridError):
                    _parse_omvll_diagnostics(
                        json.dumps(payload(**mutation)).encode('utf-8'), **kwargs,
                    )

    def test_schema_v2_strong_cython_evidence_rejects_duplicate_or_extra_helpers(self):
        expected_digest = '11' * 32
        region_digest = '22' * 32
        base = {
            'symbol_digest': expected_digest,
            'business_region_digest': region_digest,
            'eligible': True,
            'hit': True,
            'pass_hits': {'BreakControlFlow': True, 'AntiHook': True},
            'glue_excluded': True,
            'glue_exclusion_digest': '33' * 32,
            'cfg_before': '44' * 32,
            'cfg_after': '55' * 32,
        }
        extra = dict(base, symbol_digest='66' * 32, business_region_digest='77' * 32)
        raw = json.dumps({
            'schema_version': 2,
            'pass': 'O-MVLL-CythonBusinessProfile',
            'functions': [base, extra],
        }).encode('utf-8')
        with self.assertRaises(AndroidHybridError):
            _parse_omvll_diagnostics(
                raw,
                expected_pass='O-MVLL-CythonBusinessProfile',
                expected_schema=2,
                expected_symbols=(),
                required=False,
                required_passes=('BreakControlFlow', 'AntiHook'),
                expected_business_regions={expected_digest: region_digest},
            )

        duplicate = json.dumps({
            'schema_version': 2,
            'pass': 'O-MVLL-CythonBusinessProfile',
            'functions': [base, dict(base)],
        }).encode('utf-8')
        with self.assertRaises(AndroidHybridError):
            _parse_omvll_diagnostics(
                duplicate,
                expected_pass='O-MVLL-CythonBusinessProfile',
                expected_schema=2,
                expected_symbols=(),
                required=False,
                required_passes=('BreakControlFlow', 'AntiHook'),
                expected_business_regions={expected_digest: region_digest},
            )

    def test_legacy_cython_diagnostics_are_baseline_only(self):
        raw = json.dumps({
            'schema_version': 1,
            'pass': 'O-MVLL-CythonBusinessProfile',
            'functions': [],
        }).encode('utf-8')
        evidence = _parse_omvll_diagnostics(
            raw,
            expected_pass='O-MVLL-CythonBusinessProfile',
            expected_schema=2,
            expected_symbols=(),
            required=False,
            required_passes=('BreakControlFlow', 'AntiHook'),
            expected_business_regions={'11' * 32: '22' * 32},
        )
        self.assertFalse(evidence['strong_cython'])
        self.assertEqual(evidence['custom_pass'], 'unavailable')

    def test_publication_report_counts_only_the_final_unique_lifecycle(self):
        analysis = analyze_native_functions(
            HYBRID_VISIBILITY_SOURCE,
            filename=Path('hybrid_visibility.py'),
            module_name='release.visibility',
            seed=73,
            variant_id='hybrid-report-test',
        )
        plan = plan_android_native_publication(
            HYBRID_VISIBILITY_SOURCE,
            module_name='release.visibility',
            records=analysis.records,
            seed=73,
            variant_id='hybrid-report-test',
        )
        self.assertEqual(
            {item.backend for item in plan.entries},
            {
                ANDROID_PUBLICATION_BACKEND_AOT,
                ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
                ANDROID_PUBLICATION_BACKEND_PYTHON,
            },
        )
        finalized = []
        for index, entry in enumerate(plan.entries, start=1):
            if entry.backend == ANDROID_PUBLICATION_BACKEND_PYTHON:
                finalized.append(entry)
                continue
            finalized.append(replace(
                entry,
                compiled=True,
                validated=True,
                published=True,
                routed=True,
                function_id=index.to_bytes(16, 'big'),
                image_digest=('{:064x}'.format(index)),
                manifest_digest=('{:064x}'.format(index + 100)),
                python_abi='cp39',
            ))
        finalized_plan = AndroidNativePublicationPlan(
            entries=tuple(finalized),
            cython_report=plan.cython_report,
            digest=plan.digest,
        )
        finalized_plan.validate_release_state(require_routed=True)
        report = finalized_plan.as_dict()

        self.assertEqual(
            set(report['lifecycle_counts']),
            set(ANDROID_PUBLICATION_LIFECYCLE),
        )
        for state in ANDROID_PUBLICATION_LIFECYCLE:
            self.assertEqual(
                report['lifecycle_counts'][state],
                sum(1 for entry in finalized if getattr(entry, state)),
            )
        self.assertEqual(report['lifecycle_counts']['routed'], 2)
        self.assertEqual(report['backend_counts'][ANDROID_PUBLICATION_BACKEND_AOT], 1)
        self.assertEqual(
            report['backend_counts'][ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE],
            1,
        )
        self.assertEqual(report['backend_counts'][ANDROID_PUBLICATION_BACKEND_PYTHON], 1)
        self.assertNotIn('route_name', json.dumps(report, sort_keys=True))

    def test_cp313_publishes_function_level_cython_candidates(self):
        analysis = analyze_native_functions(
            HYBRID_VISIBILITY_SOURCE,
            filename=Path('hybrid_visibility.py'),
            module_name='release.visibility',
            seed=73,
            variant_id='hybrid-cp313-fallback-test',
        )
        plan = plan_android_native_publication(
            HYBRID_VISIBILITY_SOURCE,
            module_name='release.visibility',
            records=analysis.records,
            seed=73,
            variant_id='hybrid-cp313-fallback-test',
            python_abi='cp313',
        )
        aot = next(item for item in plan.entries if item.function == 'aot_total')
        cython = next(item for item in plan.entries if item.function == 'cython_render')
        fallback = next(item for item in plan.entries if item.function == 'python_fallback')

        self.assertEqual(aot.backend, ANDROID_PUBLICATION_BACKEND_AOT)
        self.assertTrue(aot.selected)
        self.assertEqual(cython.backend, ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE)
        self.assertTrue(cython.selected)
        self.assertTrue(cython.route_name)
        self.assertEqual(fallback.backend, ANDROID_PUBLICATION_BACKEND_PYTHON)

    def test_cp313_cython_only_input_has_a_function_level_native_winner(self):
        plan = plan_android_native_publication(
            HYBRID_SOURCE,
            module_name='release.hybrid',
            records=(),
            seed=73,
            variant_id='hybrid-cp313-cython-only-test',
            python_abi='cp313',
        )
        self.assertEqual(
            {item.backend for item in plan.entries},
            {ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE, ANDROID_PUBLICATION_BACKEND_PYTHON},
        )
        self.assertEqual(len(plan.selected), 1)
        bridge = next(item for item in plan.entries if item.function == 'fixed_bridge')
        dynamic = next(item for item in plan.entries if item.function == 'dynamic_edge')
        self.assertTrue(bridge.selected)
        self.assertTrue(bridge.route_name)
        self.assertEqual(dynamic.backend, ANDROID_PUBLICATION_BACKEND_PYTHON)

    def test_compile_observes_only_selected_aot_and_cython_facades(self):
        analysis = analyze_native_functions(
            HYBRID_VISIBILITY_SOURCE,
            filename=Path('hybrid_visibility.py'),
            module_name='release.visibility',
            seed=73,
            variant_id='hybrid-visibility-test',
        )
        plan = plan_android_native_publication(
            HYBRID_VISIBILITY_SOURCE,
            module_name='release.visibility',
            records=analysis.records,
            seed=73,
            variant_id='hybrid-visibility-test',
        )
        selected = tuple(
            NativeFunctionFacade(
                module=entry.module,
                function=entry.function,
                line=entry.line,
                route_name=entry.route_name,
            )
            for entry in plan.selected
        )
        captured = []
        original_compile = compile

        def capture_compile(source, filename, mode, *args, **kwargs):
            if filename == 'hybrid_visibility.py' and mode == 'exec':
                captured.append(
                    source.decode('utf-8', 'replace')
                    if isinstance(source, (bytes, bytearray)) else str(source),
                )
            return original_compile(source, filename, mode, *args, **kwargs)

        with mock.patch('builtins.compile', side_effect=capture_compile):
            rewritten = rewrite_native_function_facades(
                HYBRID_VISIBILITY_SOURCE,
                filename=Path('hybrid_visibility.py'),
                module_name='release.visibility',
                bridge_name=analysis.bridge_name,
                facades=selected,
            )

        self.assertGreaterEqual(len(captured), 2)
        compiled_facade = captured[-1]
        self.assertEqual(compiled_facade, rewritten)
        self.assertNotIn('value * 3 + 1', compiled_facade)
        self.assertNotIn('return str(value)', compiled_facade)
        self.assertIn('return external(value)', compiled_facade)
        self.assertEqual(compiled_facade.count(analysis.bridge_name), 2)

    def test_prefix_v4_carries_cython_metadata_and_structural_fingerprint(self):
        generated = generate_android_cython_source(
            HYBRID_SOURCE,
            module_name='release.hybrid',
            python_abi='cp313',
            profile='maximum',
            typed_only=True,
            extension_module_name='_release_hybrid',
        )
        prefix, parsed, sector, target, variant = _prefix_fixture(
            generated.metadata_payload,
        )

        self.assertEqual(parsed.target_name, ANDROID_TARGET)
        self.assertEqual(parsed.profile, 'maximum')
        self.assertEqual(
            parsed.section_kinds,
            (
                NATIVE_PREFIX_V4_SECTION_STAGE0,
                NATIVE_PREFIX_V4_SECTION_MAIN_READER,
                NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
                NATIVE_PREFIX_V4_SECTION_CYTHON,
            ),
        )
        self.assertEqual(parsed.optional_section_kinds, (NATIVE_PREFIX_V4_SECTION_CYTHON,))
        self.assertIsNone(parsed.section(NATIVE_PREFIX_V4_SECTION_AOT))
        self.assertEqual(
            parsed.section(NATIVE_PREFIX_V4_SECTION_CYTHON).data,
            generated.metadata_payload,
        )
        self.assertEqual(
            parsed.section(NATIVE_PREFIX_V4_SECTION_STAGE0).flags,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
        )
        self.assertEqual(
            parsed.section(NATIVE_PREFIX_V4_SECTION_CYTHON).raw_digest,
            hashlib.blake2s(generated.metadata_payload).digest(),
        )

        fields = parsed.as_fingerprint_fields()
        self.assertEqual(fields['native_prefix_version'], 4)
        self.assertEqual(fields['native_prefix_v4_section_kinds'], parsed.section_kinds)
        self.assertEqual(
            fields['native_prefix_v4_optional_section_kinds'],
            parsed.optional_section_kinds,
        )
        self.assertEqual(fields['native_prefix_v4_section_digest'], parsed.section_digest)
        self.assertEqual(fields['native_prefix_v4_sections'][3]['name'], 'native-cython')

        sector_fingerprint = parse_native_sector_structure(sector)
        self.assertEqual(sector_fingerprint.cython_metadata_records, 1)
        self.assertIsNotNone(sector_fingerprint.cython_metadata_digest)
        self.assertEqual(parsed.variant_word, variant.word)
        self.assertTrue(prefix.startswith(b'PYO_NATIVE_V4\0'))

    def test_prefix_v4_rejects_cython_payload_and_descriptor_mutations(self):
        generated = generate_android_cython_source(
            HYBRID_SOURCE,
            module_name='release.hybrid',
            python_abi='cp313',
            profile='maximum',
            typed_only=True,
            extension_module_name='_release_hybrid',
        )
        prefix, parsed, _, _, _ = _prefix_fixture(generated.metadata_payload)
        cython_section = parsed.section(NATIVE_PREFIX_V4_SECTION_CYTHON)

        payload_mutation = bytearray(prefix)
        payload_mutation[cython_section.offset] ^= 0x5A
        with self.assertRaisesRegex(ValueError, 'Prefix V4'):
            parse_native_prefix_v4(bytes(payload_mutation), b'T' * 32)

        descriptor_mutation = bytearray(prefix)
        descriptor_mutation[descriptor_mutation.index(cython_section.raw_digest)] ^= 0x5A
        with self.assertRaisesRegex(ValueError, 'Prefix V4'):
            parse_native_prefix_v4(bytes(descriptor_mutation), b'T' * 32)

    def test_real_layered_builder_exposes_hybrid_keyword_contract(self):
        expected_parameters = {
            'android_python_abi',
            'android_python_sdk',
            'cython_toolchain',
            'native_cython_report',
        }
        actual_parameters = set(inspect.signature(build_layered_output).parameters)
        self.assertTrue(
            expected_parameters.issubset(actual_parameters),
            'real build_layered_output is missing hybrid parameters: {}'.format(
                sorted(expected_parameters - actual_parameters),
            ),
        )

    def test_real_builder_hard_fails_without_native_toolchain_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'input.py'
            output = root / 'release.py'
            entry.write_text(
                'def typed_total(left: int, right: int) -> int:\n'
                '    return left + right\n',
                encoding='utf-8',
            )
            with self.assertRaisesRegex(ValueError, 'omvll-toolchain'):
                build_layered_output(
                    entry,
                    ('zip',),
                    seed=73,
                    profile='maximum',
                    native_target=ANDROID_TARGET,
                    native_obfuscation_backend='omvll',
                )
            self.assertFalse(output.exists())

    def test_cli_hybrid_release_with_invalid_omvll_toolchain_writes_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'input.py'
            output = root / 'release.py'
            entry.write_text('print("hybrid")\n', encoding='utf-8')
            omvll = _write_omvll_manifest(root)
            missing_cython = root / 'missing-cython.json'
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / 'obfuscator.py'),
                    str(entry),
                    '-o',
                    str(output),
                    '-z',
                    '--native-target',
                    ANDROID_TARGET,
                    '--profile',
                    'maximum',
                    '--omvll-toolchain',
                    str(omvll),
                    '--android-python-abi',
                    'cp313',
                    '--android-python-sdk',
                    str(root / 'missing-sdk.json'),
                    '--cython-toolchain',
                    str(missing_cython),
                ],
                cwd=str(ROOT),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn('invalid Android AOT toolchain', completed.stderr)
            self.assertIn('O-MVLL toolchain manifest has unsupported or missing fields', completed.stderr)
            self.assertFalse(output.exists())

if __name__ == '__main__':
    unittest.main()
