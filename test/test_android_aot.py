#!/usr/bin/env python3

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pyobfuscator.packaging.android_aot import (
    ANDROID_AOT_ABI_EXPORTS,
    ANDROID_AOT_API,
    ANDROID_AOT_CLANG_TARGET,
    ANDROID_AOT_NOTE_MAGIC,
    AndroidAotCandidateMetadata,
    AndroidAotBackendProfile,
    AndroidAotBuildError,
    AndroidAotGenerationError,
    AndroidAotNdkError,
    AndroidElfInspectionError,
    AndroidAotTransformError,
    OMVLLToolchainError,
    TigressToolchainError,
    analyze_android_aot_candidates,
    build_android_aot_compile_commands,
    build_android_aot_shared_object,
    build_android_aot_transform_command,
    execute_android_aot_transform,
    emit_android_aot_cfg,
    generate_android_aot_source,
    inspect_android_aot_elf,
    android_aot_backend_profile_digest,
    parse_native_ir_v2,
    select_android_aot_candidates,
    validate_android_aot_ndk,
    validate_android_aot_record,
    validate_omvll_toolchain,
    validate_tigress_toolchain,
)
from pyobfuscator.packaging.native_function_ir import lower_native_functions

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

def _compile_native(compiler, output, sources, *, include_native=True, extra=()):
    command = [
        str(compiler), '-std=c11', '-Wall', '-Wextra', '-Werror',
    ]
    if os.name == 'nt':
        command.append('-D_CRT_SECURE_NO_WARNINGS')
    if include_native:
        command.extend(('-I', str(ROOT / 'native')))
    command.extend(extra)
    command.extend(map(str, sources))
    command.extend(('-o', str(output)))
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def _align(value, amount=8):
    return (value + amount - 1) & -amount

def _build_android_elf(
    path,
    manifest_digest,
    *,
    extra_export=None,
    api=ANDROID_AOT_API,
    compiler_comment=False,
):
    """Create a minimum static-inspection fixture; it is not executable code."""

    names = [
        '', '.shstrtab', '.dynstr', '.dynsym', '.dynamic',
        '.note.pyobf.aot', '.text',
    ]
    if compiler_comment:
        names.append('.comment')
    shstr = bytearray()
    name_offsets = {}
    for name in names:
        name_offsets[name] = len(shstr)
        shstr.extend(name.encode('ascii') + b'\0')

    exports = list(ANDROID_AOT_ABI_EXPORTS)
    if extra_export:
        exports.append(extra_export)
    dynstr = bytearray(b'\0')
    dyn_offsets = {}
    for name in exports + ['libc.so']:
        dyn_offsets[name] = len(dynstr)
        dynstr.extend(name.encode('ascii') + b'\0')
    dynsym = bytearray(24)
    for name in exports:
        dynsym.extend(struct.pack(
            '<IBBHQQ', dyn_offsets[name], (1 << 4) | 2, 0, 6, 0, 0,
        ))
    dynamic = (
        struct.pack('<qQ', 1, dyn_offsets['libc.so']) +
        struct.pack('<qQ', 30, 0x8) +
        struct.pack('<qQ', 0, 0)
    )
    note = ANDROID_AOT_NOTE_MAGIC + struct.pack('>H', api) + manifest_digest
    sections_data = [
        b'', bytes(shstr), bytes(dynstr), bytes(dynsym), dynamic, note, b'\xc0\x03\x5f\xd6',
    ]
    section_types = [0, 3, 3, 11, 6, 1, 1]
    section_links = [0, 0, 0, 2, 2, 0, 0]
    section_entry_sizes = [0, 0, 0, 24, 16, 0, 0]
    if compiler_comment:
        sections_data.append(b'Android clang test compiler identity\0')
        section_types.append(1)
        section_links.append(0)
        section_entry_sizes.append(0)

    data = bytearray(64 + 2 * 56)
    offsets = []
    for blob in sections_data:
        if not blob:
            offsets.append(0)
            continue
        start = _align(len(data))
        data.extend(b'\0' * (start - len(data)))
        offsets.append(start)
        data.extend(blob)
    section_offset = _align(len(data))
    data.extend(b'\0' * (section_offset - len(data)))
    for index, blob in enumerate(sections_data):
        data.extend(struct.pack(
            '<IIQQQQIIQQ',
            name_offsets[names[index]], section_types[index], 0, 0,
            offsets[index], len(blob), section_links[index], 0, 8,
            section_entry_sizes[index],
        ))
    header = struct.pack(
        '<16sHHIQQQIHHHHHH',
        b'\x7fELF' + bytes((2, 1, 1)) + b'\0' * 9,
        3, 183, 1, 0, 64, section_offset, 0,
        64, 56, 2, 64, len(sections_data), 1,
    )
    data[:64] = header
    data[64:120] = struct.pack('<IIQQQQQQ', 0x6474E551, 0x6, 0, 0, 0, 0, 0, 0)
    data[120:176] = struct.pack('<IIQQQQQQ', 0x6474E552, 0x4, 0, 0, 0, 0, 0, 0)
    path.write_bytes(data)

class TestAndroidAotToolchain(unittest.TestCase):
    def _manifest(self, root):
        executable = Path(sys.executable).resolve()
        return {
            'executable': str(executable),
            'executable_sha256': hashlib.sha256(executable.read_bytes()).hexdigest(),
            'version_substring': 'Tigress 3.0 test fixture',
            'license_accepted': True,
            'android_target': ANDROID_AOT_CLANG_TARGET,
            'android_api': 24,
            'transform_profile': ['--Transform=Flatten', '--Functions=pyo_aot_*'],
            'seed_args': ['--Seed={seed}'],
        }

    def test_pinned_tigress_manifest_is_validated_and_seed_is_rendered(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest_path = Path(directory) / 'tigress.json'
            manifest_path.write_text(json.dumps(self._manifest(Path(directory))), encoding='utf-8')
            completed = SimpleNamespace(
                returncode=0,
                stdout=b'Tigress 3.0 test fixture\n',
                stderr=b'',
            )
            with patch('pyobfuscator.packaging.android_aot.subprocess.run', return_value=completed) as run:
                toolchain = validate_tigress_toolchain(manifest_path)
            self.assertEqual(toolchain.android_api, 24)
            self.assertEqual(toolchain.render_transform_args(73), (
                '--Transform=Flatten', '--Functions=pyo_aot_*', '--Seed=73',
            ))
            self.assertEqual(run.call_args.args[0][1], '--version')
            self.assertEqual(len(toolchain.fingerprint), 64)

    def test_tigress_manifest_rejects_unaccepted_license_and_unpinned_seed(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest_path = Path(directory) / 'tigress.json'
            payload = self._manifest(Path(directory))
            payload['license_accepted'] = False
            manifest_path.write_text(json.dumps(payload), encoding='utf-8')
            with self.assertRaises(TigressToolchainError):
                validate_tigress_toolchain(manifest_path)
            payload = self._manifest(Path(directory))
            payload['seed_args'] = ['--Seed=42']
            manifest_path.write_text(json.dumps(payload), encoding='utf-8')
            with self.assertRaises(TigressToolchainError):
                validate_tigress_toolchain(manifest_path)

    def test_tigress_manifest_rejects_duplicate_key(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest_path = Path(directory) / 'tigress.json'
            payload = json.dumps(self._manifest(Path(directory)))
            manifest_path.write_text(payload[:-1] + ', "license_accepted": false}', encoding='utf-8')
            with self.assertRaises(TigressToolchainError):
                validate_tigress_toolchain(manifest_path)

    def test_omvll_manifest_rejects_duplicate_key(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(sys.executable).resolve()
            plugin = Path(directory) / 'plugin.so'
            plugin.write_bytes(b'plugin')
            manifest_path = Path(directory) / 'omvll.json'
            manifest_path.write_text(
                json.dumps({
                    'backend': 'omvll',
                    'clang': str(executable),
                    'clang_sha256': hashlib.sha256(executable.read_bytes()).hexdigest(),
                    'version_substring': 'Python',
                    'pass_plugin': str(plugin),
                    'pass_plugin_sha256': hashlib.sha256(plugin.read_bytes()).hexdigest(),
                    'android_target': ANDROID_AOT_CLANG_TARGET,
                    'android_api': 24,
                    'transform_profile': [],
                    'seed_args': [],
                })[:-1] + ', "backend": "tigress"}',
                encoding='utf-8',
            )
            with self.assertRaises(OMVLLToolchainError):
                validate_omvll_toolchain(manifest_path)

    def test_omvll_custom_aot_pass_requires_the_complete_pinned_triplet(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = self._omvll_manifest(root)
            manifest_path = root / 'omvll.json'
            expected_output = b'test-only deterministic transformed object\n'

            def test_runner(argv, **kwargs):
                if tuple(argv[1:2]) == ('--version',):
                    return SimpleNamespace(
                        returncode=0,
                        stdout=b'Python test clang version\n',
                        stderr=b'',
                    )
                output = Path(argv[argv.index('-o') + 1])
                output.write_bytes(expected_output)
                return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

            for fields in (
                {'custom_pass_name': 'PYOAuthenticatedBusinessDispatch'},
                {'custom_pass_diagnostics_schema': 1},
                {'custom_pass_required_for_aot': True},
                {
                    'custom_pass_name': 'wrong',
                    'custom_pass_diagnostics_schema': 1,
                    'custom_pass_required_for_aot': True,
                },
            ):
                candidate = dict(payload)
                candidate.update(fields)
                manifest_path.write_text(
                    json.dumps(candidate, sort_keys=True), encoding='utf-8',
                )
                with self.subTest(fields=fields):
                    with patch(
                        'pyobfuscator.packaging.android_aot.subprocess.run',
                        side_effect=test_runner,
                    ):
                        with self.assertRaisesRegex(
                            OMVLLToolchainError,
                            'custom AOT pass declaration',
                        ):
                            validate_omvll_toolchain(manifest_path)

            complete = dict(payload)
            complete.update({
                'custom_pass_name': 'PYOAuthenticatedBusinessDispatch',
                'custom_pass_diagnostics_schema': 1,
                'custom_pass_required_for_aot': True,
            })
            manifest_path.write_text(
                json.dumps(complete, sort_keys=True), encoding='utf-8',
            )
            with patch(
                'pyobfuscator.packaging.android_aot.subprocess.run',
                side_effect=test_runner,
            ):
                toolchain = validate_omvll_toolchain(manifest_path)
            self.assertEqual(
                toolchain.custom_pass_name,
                'PYOAuthenticatedBusinessDispatch',
            )
            self.assertEqual(toolchain.custom_pass_diagnostics_schema, 1)
            self.assertTrue(toolchain.custom_pass_required_for_aot)

    @staticmethod
    def _omvll_manifest(root):
        clang = Path(sys.executable).resolve()
        plugin = root / 'plugin.bin'
        config = root / 'config.py'
        pythonpath = root / 'pythonpath'
        sysroot = root / 'sysroot'
        probe_source = root / 'probe.c'
        plugin.write_bytes(b'test-only pass-plugin fixture')
        config.write_text('class Config: pass\n', encoding='utf-8')
        pythonpath.mkdir()
        sysroot.mkdir()
        (sysroot / 'stdlib.h').write_text('/* test sysroot */\n', encoding='utf-8')
        (pythonpath / 'omvll.py').write_text('TEST_ONLY = True\n', encoding='utf-8')
        probe_source.write_text(
            'int pyo_omvll_probe(int value) { return value + 7; }\n',
            encoding='utf-8',
        )
        probe_output = b'test-only deterministic transformed object\n'
        return {
            'backend': 'omvll',
            'clang': str(clang),
            'clang_sha256': hashlib.sha256(clang.read_bytes()).hexdigest(),
            'clang_version_substring': 'Python',
            'sysroot': str(sysroot.resolve()),
            'sysroot_sha256': hashlib.sha256(
                b'\x00\x00\x00\x08stdlib.h' +
                hashlib.sha256((sysroot / 'stdlib.h').read_bytes()).digest(),
            ).hexdigest(),
            'pass_plugin': str(plugin.resolve()),
            'pass_plugin_sha256': hashlib.sha256(plugin.read_bytes()).hexdigest(),
            'omvll_config': str(config.resolve()),
            'omvll_config_sha256': hashlib.sha256(config.read_bytes()).hexdigest(),
            'omvll_pythonpath': str(pythonpath.resolve()),
            'probe_source': str(probe_source.resolve()),
            'probe_source_sha256': hashlib.sha256(probe_source.read_bytes()).hexdigest(),
            'probe_output_sha256': hashlib.sha256(probe_output).hexdigest(),
            'android_target': ANDROID_AOT_CLANG_TARGET,
            'android_api': 24,
            'transform_profile': ['-mllvm', '-pyo-test-pass'],
            'seed_args': ['-mllvm', '-pyo-test-seed={seed}'],
        }

    def test_omvll_manifest_runs_two_pinned_probes_and_cleans_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path = root / 'omvll.json'
            payload = self._omvll_manifest(root)
            manifest_path.write_text(json.dumps(payload, sort_keys=True), encoding='utf-8')
            expected_output = b'test-only deterministic transformed object\n'
            calls = []

            def test_runner(argv, **kwargs):
                calls.append((tuple(argv), kwargs))
                if tuple(argv[1:2]) == ('--version',):
                    return SimpleNamespace(
                        returncode=0,
                        stdout=b'Python test clang version\n',
                        stderr=b'',
                    )
                self.assertEqual(kwargs['env']['OMVLL_CONFIG'], payload['omvll_config'])
                self.assertEqual(kwargs['env']['OMVLL_PYTHONPATH'], payload['omvll_pythonpath'])
                self.assertIn('-target', argv)
                self.assertIn(ANDROID_AOT_CLANG_TARGET, argv)
                self.assertTrue(any(
                    item == '-fpass-plugin={}'.format(payload['pass_plugin'])
                    for item in argv
                ))
                output = Path(argv[argv.index('-o') + 1])
                output.write_bytes(expected_output)
                self.assertTrue(output.parent.name.startswith('pyobfuscator-omvll-probe-'))
                return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

            with patch('pyobfuscator.packaging.android_aot.subprocess.run', side_effect=test_runner):
                toolchain = validate_omvll_toolchain(manifest_path)

            self.assertEqual(len(calls), 3)
            self.assertEqual(toolchain.probe_output_sha256, payload['probe_output_sha256'])
            self.assertEqual(toolchain.environment, (
                ('OMVLL_CONFIG', payload['omvll_config']),
                ('OMVLL_PYTHONPATH', payload['omvll_pythonpath']),
            ))
            self.assertFalse(any(
                path.name == 'probe.o'
                for path in root.rglob('probe.o')
            ))

    def test_omvll_profile_digest_binds_probe_and_python_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path = root / 'omvll.json'
            payload = self._omvll_manifest(root)
            manifest_path.write_text(json.dumps(payload, sort_keys=True), encoding='utf-8')
            expected_output = b'test-only deterministic transformed object\n'

            def test_runner(argv, **kwargs):
                if tuple(argv[1:2]) == ('--version',):
                    return SimpleNamespace(returncode=0, stdout=b'Python test clang version\n', stderr=b'')
                output = Path(argv[argv.index('-o') + 1])
                output.write_bytes(expected_output)
                return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

            with patch('pyobfuscator.packaging.android_aot.subprocess.run', side_effect=test_runner):
                first = validate_omvll_toolchain(manifest_path)
            first_digest = android_aot_backend_profile_digest(first)

            (root / 'config.py').write_text('class Config: changed = True\n', encoding='utf-8')
            payload['omvll_config_sha256'] = hashlib.sha256((root / 'config.py').read_bytes()).hexdigest()
            manifest_path.write_text(json.dumps(payload, sort_keys=True), encoding='utf-8')
            with patch('pyobfuscator.packaging.android_aot.subprocess.run', side_effect=test_runner):
                second = validate_omvll_toolchain(manifest_path)
            self.assertNotEqual(first_digest, android_aot_backend_profile_digest(second))

    def test_omvll_manifest_rejects_probe_output_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            payload = self._omvll_manifest(root)
            payload['probe_output_sha256'] = '0' * 64
            manifest_path = root / 'omvll.json'
            manifest_path.write_text(json.dumps(payload, sort_keys=True), encoding='utf-8')

            def test_runner(argv, **kwargs):
                if tuple(argv[1:2]) == ('--version',):
                    return SimpleNamespace(returncode=0, stdout=b'Python test clang version\n', stderr=b'')
                output = Path(argv[argv.index('-o') + 1])
                output.write_bytes(b'test-only deterministic transformed object\n')
                return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

            with patch('pyobfuscator.packaging.android_aot.subprocess.run', side_effect=test_runner):
                with self.assertRaisesRegex(OMVLLToolchainError, 'probe output hash'):
                    validate_omvll_toolchain(manifest_path)

    def test_omvll_transform_reuses_pinned_environment_and_rechecks_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_path = root / 'omvll.json'
            payload = self._omvll_manifest(root)
            manifest_path.write_text(json.dumps(payload, sort_keys=True), encoding='utf-8')
            expected_output = b'test-only deterministic transformed object\n'

            def validation_runner(argv, **kwargs):
                if tuple(argv[1:2]) == ('--version',):
                    return SimpleNamespace(
                        returncode=0,
                        stdout=b'Python test clang version\n',
                        stderr=b'',
                    )
                output = Path(argv[argv.index('-o') + 1])
                output.write_bytes(expected_output)
                return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

            with patch(
                'pyobfuscator.packaging.android_aot.subprocess.run',
                side_effect=validation_runner,
            ):
                toolchain = validate_omvll_toolchain(manifest_path)

            records = lower_native_functions(
                'def aot_transform_fixture(value: int) -> int:\n'
                '    return value + 1\n',
                filename=Path('transform_fixture.py'),
                module_name='transform.fixture',
                seed=73,
                variant_id='transform-test',
            ).records
            source = generate_android_aot_source(
                records, seed=73, variant_id='transform-test',
            )
            source_path = root / 'generated.c'
            output_path = root / 'generated.o'
            source_path.write_text(source.source, encoding='utf-8', newline='')
            profile = AndroidAotBackendProfile(
                backend='omvll',
                toolchain=toolchain,
                profile_digest=android_aot_backend_profile_digest(toolchain),
            )
            observed = {}

            def transform_runner(argv, **kwargs):
                observed['argv'] = tuple(argv)
                observed['env'] = kwargs['env']
                Path(kwargs['cwd']).joinpath(
                    argv[argv.index('-o') + 1],
                ).write_bytes(expected_output)
                return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

            with patch.dict(
                os.environ,
                {
                    'OMVLL_CONFIG': 'caller-controlled-value',
                    'OMVLL_PYTHONPATH': 'caller-controlled-path',
                },
            ):
                command = build_android_aot_transform_command(
                    source, profile, source_path, output_path,
                )
                with patch(
                    'pyobfuscator.packaging.android_aot.subprocess.run',
                    side_effect=transform_runner,
                ):
                    result = execute_android_aot_transform(command)

            self.assertEqual(result.output_sha256, hashlib.sha256(expected_output).hexdigest())
            self.assertIn(
                '-fpass-plugin={}'.format(payload['pass_plugin']),
                observed['argv'],
            )
            self.assertEqual(observed['env']['OMVLL_CONFIG'], payload['omvll_config'])
            self.assertEqual(observed['env']['OMVLL_PYTHONPATH'], payload['omvll_pythonpath'])
            self.assertEqual(observed['env']['OMVLL_CONFIG'], command.environment[0][1])

            Path(payload['pass_plugin']).write_bytes(b'replaced plugin')
            output_path.unlink()
            with self.assertRaisesRegex(AndroidAotTransformError, 'pass_plugin input digest changed'):
                build_android_aot_transform_command(
                    source, profile, source_path, output_path,
                )

class TestAndroidAotSource(unittest.TestCase):
    @staticmethod
    def _records():
        lowered = lower_native_functions(
            '''
def private_business_name(value: int, threshold: int) -> int:
    return value + 19 if value > threshold else value - 7

def hidden_digest_name(raw: bytes) -> bytes:
    return hashlib.blake2s(raw, digest_size=32).digest()
''',
            filename=Path('aot_sample.py'),
            module_name='private.module.name',
            seed=42,
            variant_id='release-42',
        )
        return lowered.records

    def test_aot_source_and_metadata_are_deterministic_and_opaque(self):
        records = self._records()
        first = generate_android_aot_source(
            records, seed=42, variant_id='release-42',
        )
        reordered = generate_android_aot_source(
            tuple(reversed(records)), seed=42, variant_id='release-42',
        )
        self.assertEqual(first, reordered)
        self.assertEqual(len(first.functions), 2)
        self.assertEqual(first.metadata_note[:8], ANDROID_AOT_NOTE_MAGIC)
        self.assertEqual(first.metadata_note[-32:], first.manifest_digest)
        self.assertNotIn('private_business_name', first.source)
        self.assertNotIn('hidden_digest_name', first.source)
        self.assertNotIn('private.module.name', first.source)
        self.assertNotIn('value + 19', first.source)
        self.assertIn('pyo_aot_generated_dispatch', first.source)
        self.assertEqual(first.source_sha256, hashlib.sha256(
            first.source.encode('utf-8'),
        ).hexdigest())
        self.assertEqual(first.report.manifest_sha256, first.manifest_sha256)
        self.assertEqual(first.report.source_sha256, first.source_sha256)

    def test_candidate_metadata_and_selection_are_order_independent(self):
        records = self._records()
        candidates = analyze_android_aot_candidates(records)
        reordered = analyze_android_aot_candidates(tuple(reversed(records)))
        self.assertEqual(candidates, reordered)
        self.assertEqual(len(candidates), 2)
        self.assertTrue(all(
            isinstance(item, AndroidAotCandidateMetadata) and item.eligible
            for item in candidates
        ))
        first = select_android_aot_candidates(
            candidates,
            profile='adaptive',
            maximum_candidates=1,
            maximum_cost=10_000,
        )
        second = select_android_aot_candidates(
            tuple(reversed(candidates)),
            profile='adaptive',
            maximum_candidates=1,
            maximum_cost=10_000,
        )
        self.assertEqual(first, second)
        self.assertEqual(len(first.selected), 1)
        self.assertEqual(len(first.excluded), 1)
        self.assertEqual(first.excluded[0].reason, 'candidate-limit')

    def test_adaptive_obeys_cost_limit_and_maximum_selects_every_candidate(self):
        records = self._records()
        candidates = analyze_android_aot_candidates(records)
        cheapest = min(item.estimated_cost for item in candidates)
        adaptive = generate_android_aot_source(
            records,
            seed=42,
            variant_id='release-42',
            profile='adaptive',
            maximum_candidates=32,
            maximum_cost=cheapest,
        )
        maximum = generate_android_aot_source(
            tuple(reversed(records)),
            seed=42,
            variant_id='release-42',
            profile='maximum',
            maximum_candidates=0,
            maximum_cost=0,
        )
        self.assertEqual(len(adaptive.functions), 1)
        self.assertEqual(adaptive.selection.selected_cost, cheapest)
        self.assertEqual(adaptive.selection.excluded[0].reason, 'cost-limit')
        self.assertEqual(len(maximum.functions), len(records))
        self.assertEqual(len(maximum.selection.selected), len(records))
        self.assertTrue(all(
            item.reason == 'maximum-profile' for item in maximum.selection.selected
        ))

    def test_candidate_report_is_json_safe_and_contains_no_source_names_or_routes(self):
        records = self._records()
        generated = generate_android_aot_source(
            records,
            seed=42,
            variant_id='release-42',
            profile='adaptive',
            maximum_candidates=1,
            maximum_cost=10_000,
        )
        report = generated.report_dict
        encoded = json.dumps(report, sort_keys=True)
        self.assertEqual(report['schema_version'], 1)
        self.assertEqual(report['selected_count'], 1)
        self.assertEqual(report['excluded_count'], 1)
        for forbidden in (
            'private_business_name',
            'hidden_digest_name',
            'private.module.name',
            *(record.route_name.hex() for record in records),
        ):
            self.assertNotIn(forbidden, encoded)

    def test_maximum_source_digest_does_not_depend_on_adaptive_limits(self):
        records = self._records()
        first = generate_android_aot_source(
            records, seed=42, variant_id='release-42', profile='maximum',
        )
        limited = generate_android_aot_source(
            records,
            seed=42,
            variant_id='release-42',
            profile='maximum',
            maximum_candidates=0,
            maximum_cost=0,
        )
        self.assertEqual(first.source_sha256, limited.source_sha256)
        self.assertEqual(first.manifest_digest, limited.manifest_digest)
        self.assertEqual(first.functions, limited.functions)

    def test_aot_source_rejects_non_v2_records(self):
        record = self._records()[0]
        legacy = type(record)(
            module=record.module,
            function=record.function,
            line=record.line,
            route_name=record.route_name,
            ir=b'PYOFIR1\0broken',
            argument_types=record.argument_types,
            return_type=record.return_type,
            ir_version=1,
        )
        with self.assertRaises(AndroidAotGenerationError):
            generate_android_aot_source((legacy,), seed=42)

    def test_pyofir2_parser_validates_cfg_and_rejects_instruction_padding(self):
        record = self._records()[0]
        program = validate_android_aot_record(record)
        self.assertEqual(parse_native_ir_v2(record.ir), program)
        self.assertEqual(program.argument_types, record.argument_types)
        self.assertEqual(program.return_type, record.return_type)
        self.assertEqual(len(program.instructions), len(program.entry_stack_depths))
        self.assertGreaterEqual(program.observed_max_stack, 1)

        _, argument_count, _, _, local_count, _, _, _, _, _, constant_size, _, _, _ = (
            struct.unpack('>HHHHHHHHIIIIII', record.ir[8:48])
        )
        first_instruction = 48 + argument_count + local_count + constant_size
        malformed = bytearray(record.ir)
        malformed[first_instruction + 1] = 1
        with self.assertRaises(AndroidAotGenerationError):
            parse_native_ir_v2(bytes(malformed))

    def test_static_cfg_source_has_labels_and_no_generic_runtime_interpreter(self):
        records = self._records()
        program = validate_android_aot_record(records[0])
        fragment = emit_android_aot_cfg(program, 'pyo_aot_test_cfg')
        self.assertIn('pyo_aot_l_0000:', fragment)
        self.assertIn('goto pyo_aot_l_', fragment)
        self.assertIn('pyo_aot_static_branch_', fragment)
        forbidden_runtime_names = (
            'pyo_aot_' + 'runtime_execute',
            'pyo_sector_' + 'ir_execute',
        )
        for forbidden in forbidden_runtime_names:
            self.assertNotIn(forbidden, fragment)
        self.assertNotIn('switch ', fragment)

        source = generate_android_aot_source(records, seed=42, variant_id='release-42').source
        self.assertIn('pyo_aot_l_0000:', source)
        self.assertIn('pyo_aot_static_branch_', source)
        self.assertEqual(source.count('pyo_aot_l_0000:'), len(records))
        self.assertEqual(sum(
            1 for line in source.splitlines()
            if line.startswith('pyo_aot_l_') and line.endswith(':')
        ), sum(len(validate_android_aot_record(record).instructions) for record in records))
        for forbidden in forbidden_runtime_names:
            self.assertNotIn(forbidden, source)
        self.assertNotIn('switch ', source)

class TestAndroidAotElfInspection(unittest.TestCase):
    def test_android_aot_elf_static_contract_is_checked(self):
        digest = hashlib.sha256(b'aot-manifest').digest()
        with tempfile.TemporaryDirectory() as directory:
            elf = Path(directory) / 'libpyo_aot.so'
            _build_android_elf(elf, digest)
            inspection = inspect_android_aot_elf(
                elf,
                expected_manifest_digest=digest,
            )
        self.assertEqual(inspection.api_level, 24)
        self.assertEqual(inspection.exports, tuple(sorted(ANDROID_AOT_ABI_EXPORTS)))
        self.assertEqual(inspection.needed_libraries, ('libc.so',))
        self.assertTrue(inspection.has_relro)
        self.assertTrue(inspection.bind_now)
        self.assertTrue(inspection.non_executable_stack)

    def test_android_aot_elf_rejects_extra_export_and_wrong_api_binding(self):
        digest = hashlib.sha256(b'aot-manifest').digest()
        with tempfile.TemporaryDirectory() as directory:
            extra = Path(directory) / 'extra.so'
            _build_android_elf(extra, digest, extra_export='private_business_name')
            with self.assertRaises(AndroidElfInspectionError):
                inspect_android_aot_elf(extra, expected_manifest_digest=digest)
            wrong_api = Path(directory) / 'wrong-api.so'
            _build_android_elf(wrong_api, digest, api=23)
            with self.assertRaises(AndroidElfInspectionError):
                inspect_android_aot_elf(wrong_api, expected_manifest_digest=digest)

    def test_android_aot_elf_rejects_compiler_identification_section(self):
        digest = hashlib.sha256(b'aot-manifest').digest()
        with tempfile.TemporaryDirectory() as directory:
            commented = Path(directory) / 'commented.so'
            _build_android_elf(commented, digest, compiler_comment=True)
            with self.assertRaisesRegex(
                AndroidElfInspectionError,
                'compiler-identification',
            ):
                inspect_android_aot_elf(commented, expected_manifest_digest=digest)

    def test_android_aot_elf_rejects_final_plaintext_and_windows_paths(self):
        digest = hashlib.sha256(b'aot-manifest').digest()
        with tempfile.TemporaryDirectory() as directory:
            literal = Path(directory) / 'literal.so'
            _build_android_elf(literal, digest)
            literal.write_bytes(literal.read_bytes() + b'fixture-sensitive-literal')
            with self.assertRaisesRegex(
                AndroidElfInspectionError,
                'plaintext policy rejected a prohibited value',
            ):
                inspect_android_aot_elf(
                    literal,
                    expected_manifest_digest=digest,
                    forbidden_plaintexts=(b'fixture-sensitive-literal',),
                )

            path = Path(directory) / 'path.so'
            _build_android_elf(path, digest)
            path.write_bytes(path.read_bytes() + b'E:\\build\\generated_android_aot.c')
            with self.assertRaisesRegex(
                AndroidElfInspectionError,
                'plaintext policy rejected a Windows absolute path',
            ):
                inspect_android_aot_elf(path, expected_manifest_digest=digest)

    def test_android_aot_elf_ignores_path_like_machine_code_bytes(self):
        """A path policy must inspect text, not arbitrary instruction bytes."""

        digest = hashlib.sha256(b'aot-manifest').digest()
        with tempfile.TemporaryDirectory() as directory:
            elf = Path(directory) / 'machine-code-lookalike.so'
            _build_android_elf(elf, digest)
            # A non-printable byte immediately after the drive root makes
            # this an instruction-byte lookalike, not a plaintext path.
            lookalike = bytes((2, ord('E'), ord(':'), ord('\\'), 3))
            elf.write_bytes(elf.read_bytes() + lookalike)
            inspection = inspect_android_aot_elf(
                elf, expected_manifest_digest=digest,
            )
        self.assertEqual(inspection.api_level, 24)

    def test_android_aot_elf_rejects_malformed_plaintext_policy(self):
        digest = hashlib.sha256(b'aot-manifest').digest()
        malformed = (
            None,
            b'not-an-entry-list',
            'not-an-entry-list',
            (b'',),
            (17,),
            (b'x' * 4097,),
        )
        with tempfile.TemporaryDirectory() as directory:
            elf = Path(directory) / 'policy.so'
            _build_android_elf(elf, digest)
            for policy in malformed:
                with self.subTest(policy_type=type(policy).__name__):
                    with self.assertRaisesRegex(
                        AndroidElfInspectionError,
                        'forbidden Android ELF plaintext values are invalid',
                    ):
                        inspect_android_aot_elf(
                            elf,
                            expected_manifest_digest=digest,
                            forbidden_plaintexts=policy,
                        )

class TestAndroidAotRealBuild(unittest.TestCase):
    @staticmethod
    def _source():
        lowered = lower_native_functions(
            '''
def aot_build_function(value: int) -> int:
    return value + 1
''',
            filename=Path('aot_build_test.py'),
            module_name='aot.build.test',
            seed=73,
            variant_id='real-build',
        )
        return generate_android_aot_source(
            lowered.records, seed=73, variant_id='real-build',
        )

    @staticmethod
    def _ndk():
        explicit = os.environ.get('ANDROID_NDK_HOME') or os.environ.get('ANDROID_NDK_ROOT')
        candidates = [Path(explicit).expanduser()] if explicit else []
        sdk_root = os.environ.get('ANDROID_SDK_ROOT') or os.environ.get('ANDROID_HOME')
        if sdk_root:
            sdk_path = Path(sdk_root).expanduser()
            ndk_dir = sdk_path / 'ndk'
            if ndk_dir.is_dir():
                candidates.extend(sorted(
                    (item for item in ndk_dir.iterdir() if item.is_dir()),
                    key=lambda item: item.name, reverse=True,
                ))
            bundled = sdk_path / 'ndk-bundle'
            if bundled.is_dir():
                candidates.append(bundled)
        for candidate in candidates:
            if candidate.is_dir():
                try:
                    return validate_android_aot_ndk(candidate)
                except AndroidAotNdkError:
                    continue
                except Exception:
                    continue
        return None

    def test_missing_ndk_is_hard_failure_and_does_not_create_so(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'libmissing.so'
            with self.assertRaises(AndroidAotNdkError):
                build_android_aot_shared_object(
                    self._source(),
                    Path(directory) / 'missing-ndk',
                    output,
                    variant_word=1,
                )
            self.assertFalse(output.exists())

    def test_real_ndk_build_is_elf_and_byte_deterministic(self):
        toolchain = self._ndk()
        if toolchain is None:
            self.skipTest('usable Android NDK is unavailable')
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'libpyo_aot.so'
            result = build_android_aot_shared_object(
                self._source(), toolchain.ndk_root, output,
                variant_word=0x12345678,
            )
            self.assertTrue(result.deterministic)
            self.assertEqual(result.output_sha256, result.first_sha256)
            self.assertEqual(result.first_sha256, result.second_sha256)
            self.assertGreater(output.stat().st_size, 0)
            self.assertEqual(output.read_bytes()[:4], b'\x7fELF')
            self.assertEqual(result.inspection.exports, tuple(sorted(ANDROID_AOT_ABI_EXPORTS)))
            self.assertEqual(result.inspection.api_level, ANDROID_AOT_API)
            self.assertEqual(result.inspection.manifest_digest, self._source().manifest_digest)

    def test_compile_command_failure_removes_partial_output(self):
        toolchain = self._ndk()
        if toolchain is None:
            self.skipTest('usable Android NDK is unavailable')
        with tempfile.TemporaryDirectory() as directory:
            commands = build_android_aot_compile_commands(
                self._source(), toolchain, variant_word=1,
                build_dir=Path(directory) / 'build',
            )
            for command in commands.commands:
                self.assertIn('-fstack-protector-strong', command.argv)
                self.assertIn('-D_FORTIFY_SOURCE=2', command.argv)
                self.assertIn('-fno-ident', command.argv)
            output = commands.commands[0].output_path

            def failed_runner(*args, **kwargs):
                output.write_bytes(b'partial')
                return SimpleNamespace(returncode=1, stdout=b'', stderr=b'compile failed')

            with self.assertRaises(AndroidAotBuildError):
                from pyobfuscator.packaging.android_aot import execute_android_aot_build_command
                execute_android_aot_build_command(
                    commands.commands[0], runner=failed_runner,
                )
            self.assertFalse(output.exists())

if __name__ == '__main__':
    unittest.main()
