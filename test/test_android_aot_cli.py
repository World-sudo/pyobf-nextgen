#!/usr/bin/env python3

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import obfuscator

ANDROID_TARGET = 'android-arm64-api24'

class TestAndroidAotCli(unittest.TestCase):
    def _run(self, *arguments):
        with (
            patch.object(sys, 'argv', ['obfuscator.py', *map(str, arguments)]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            obfuscator.main()

    def _run_with_stdout(self, *arguments):
        stdout = io.StringIO()
        with (
            patch.object(sys, 'argv', ['obfuscator.py', *map(str, arguments)]),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            obfuscator.main()
        return stdout.getvalue()

    @staticmethod
    def _android_maximum_arguments(source, output, manifest, backend=None):
        selected_backend = backend or 'omvll'
        option = (
            '--tigress-toolchain'
            if selected_backend == 'tigress'
            else '--omvll-toolchain'
        )
        arguments = (
            source,
            '-o', output,
            '-z',
            '--native-target', ANDROID_TARGET,
            '--profile', 'maximum',
        )
        if backend is not None:
            arguments += ('--native-obfuscation-backend', backend)
        return arguments + (option, manifest)

    def _assert_manifest_failure_before_output(self, manifest_writer=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            manifest = root / 'omvll.json'
            source.write_text("print('input')\n", encoding='utf-8')
            if manifest_writer is not None:
                manifest_writer(manifest)

            with (
                patch('obfuscator.build_layered_output') as build,
                patch('obfuscator._atomic_write_text') as write,
            ):
                with self.assertRaises(SystemExit) as raised:
                    self._run(*self._android_maximum_arguments(
                        source, output, manifest,
                    ))

            self.assertEqual(raised.exception.code, 2)
            build.assert_not_called()
            write.assert_not_called()
            self.assertFalse(output.exists())

    def test_missing_default_omvll_manifest_hard_fails_before_output(self):
        self._assert_manifest_failure_before_output()

    def test_malformed_default_omvll_manifest_hard_fails_before_output(self):
        self._assert_manifest_failure_before_output(
            lambda path: path.write_text('{not JSON', encoding='utf-8'),
        )

    def test_android_release_requires_omvll_manifest_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            source.write_text("print('input')\n", encoding='utf-8')

            with (
                patch('obfuscator.build_layered_output') as build,
                patch('obfuscator._atomic_write_text') as write,
            ):
                with self.assertRaises(SystemExit) as raised:
                    self._run(
                        source, '-o', output, '-z',
                        '--native-target', ANDROID_TARGET,
                        '--profile', 'maximum',
                    )

            self.assertEqual(raised.exception.code, 2)
            build.assert_not_called()
            write.assert_not_called()
            self.assertFalse(output.exists())

    def test_adaptive_rejects_non_hybrid_aot_specific_options(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            source.write_text("print('input')\n", encoding='utf-8')

            options = (
                ('--tigress-toolchain', root / 'tigress.json'),
                ('--omvll-toolchain', root / 'omvll.json'),
                ('--native-analysis-guard', 'strict'),
                ('--native-analysis-report', root / 'analysis.json'),
                ('--native-aot-report', root / 'aot.json'),
                ('--native-island-report', root / 'islands.json'),
                ('--native-top-level-report', root / 'top-level.json'),
            )
            for option, value in options:
                with self.subTest(option=option):
                    with (
                        patch('obfuscator.build_layered_output') as build,
                        patch('obfuscator._atomic_write_text') as write,
                    ):
                        with self.assertRaises(SystemExit) as raised:
                            self._run(
                                source, '-o', output, '-z',
                                '--native-target', ANDROID_TARGET,
                                '--profile', 'adaptive', option, value,
                            )

                    self.assertEqual(raised.exception.code, 2)
                    build.assert_not_called()
                    write.assert_not_called()
                    self.assertFalse(output.exists())

    def test_android_release_rejects_tigress_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            manifest = root / 'tigress.json'
            source.write_text("print('input')\n", encoding='utf-8')

            with (
                patch('obfuscator.build_layered_output') as build,
                patch('obfuscator._atomic_write_text') as write,
            ):
                with self.assertRaises(SystemExit) as raised:
                    self._run(
                        *self._android_maximum_arguments(
                            source, output, manifest, 'tigress',
                        ),
                    )

            self.assertEqual(raised.exception.code, 2)
            build.assert_not_called()
            write.assert_not_called()
            self.assertFalse(output.exists())

    def test_non_android_native_target_rejects_android_aot_guard_options(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            source.write_text("print('input')\n", encoding='utf-8')

            options = (
                ('--tigress-toolchain', root / 'tigress.json'),
                ('--omvll-toolchain', root / 'omvll.json'),
                ('--native-obfuscation-backend', 'omvll'),
                ('--native-analysis-guard', 'strict'),
                ('--native-analysis-report', root / 'analysis.json'),
                ('--native-aot-report', root / 'aot.json'),
                ('--android-python-abi', 'cp39'),
                ('--android-python-sdk', root / 'android-python.json'),
                ('--cython-toolchain', root / 'cython.json'),
                ('--native-cython-report', root / 'native-cython.json'),
                ('--native-island-report', root / 'islands.json'),
                ('--native-top-level-report', root / 'top-level.json'),
            )
            for option, value in options:
                with self.subTest(option=option):
                    with (
                        patch('obfuscator.build_layered_output') as build,
                        patch('obfuscator._atomic_write_text') as write,
                    ):
                        with self.assertRaises(SystemExit) as raised:
                            self._run(
                                source, '-o', output, '-z',
                                '--native-target', 'win-x64-abi3',
                                '--profile', 'maximum', option, value,
                            )

                    self.assertEqual(raised.exception.code, 2)
                    build.assert_not_called()
                    write.assert_not_called()
                    self.assertFalse(output.exists())

    def test_no_target_behavior_does_not_use_android_or_layered_builders(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            source.write_text("print('input')\n", encoding='utf-8')

            with (
                patch('obfuscator.obfuscate', return_value='# generated\n') as obfuscate,
                patch('obfuscator.build_layered_output') as build,
                patch('obfuscator.validate_android_aot_backend') as validate_aot,
                patch(
                    'obfuscator.validate_android_cython_toolchains',
                ) as validate_hybrid,
            ):
                self._run(source, '-o', output, '--profile', 'adaptive')

            obfuscate.assert_called_once()
            build.assert_not_called()
            validate_aot.assert_not_called()
            validate_hybrid.assert_not_called()
            self.assertEqual(output.read_text(encoding='utf-8'), '# generated\n')

    def test_non_android_builder_receives_no_android_hybrid_options(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            source.write_text("print('input')\n", encoding='utf-8')
            package_result = SimpleNamespace(
                source='# generated\n',
                layers=('zip',),
                modules=1,
                resources=0,
                protection_fingerprint=None,
                native_target='win-x64-abi3',
                native_stage0_bytes=0,
                native_reader_bytes=0,
                native_sector_bytes=0,
                native_backend='internal',
                native_variant_word=None,
                native_toolchain_fingerprint=None,
                native_aot_backend='omvll',
                native_aot_profile_digest='profile-digest',
                native_aot_manifest_digest='manifest-digest',
                native_aot_image_digest='image-digest',
                native_aot_ndk_fingerprint='ndk-fingerprint',
                native_guard_mode='audit',
                native_aot_report={
                    'backend': 'omvll',
                    'selected_candidate_count': 2,
                    'so_sha256': 'image-digest',
                },
                native_prefix_v4_sector_linkage={
                    'aot_manifest_digest': 'manifest-digest',
                    'aot_image_digest': 'image-digest',
                },
                protection_fingerprint_digest='protection-digest',
                version_bound=False,
            )

            with patch(
                'obfuscator.build_layered_output', return_value=package_result,
            ) as build:
                self._run(
                    source, '-o', output, '-z',
                    '--native-target', 'win-x64-abi3',
                    '--profile', 'maximum',
                )

            options = build.call_args.kwargs
            for option in (
                'android_python_abi',
                'android_python_sdk',
                'cython_toolchain',
                'native_cython_report',
                'native_obfuscation_backend',
                'omvll_toolchain',
                'tigress_toolchain',
            ):
                with self.subTest(option=option):
                    self.assertNotIn(option, options)
            self.assertEqual(output.read_text(encoding='utf-8'), '# generated\n')

    def test_valid_android_maximum_values_reach_layered_builder(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            manifest = root / 'omvll.json'
            analysis_report = root / 'analysis.json'
            aot_report = root / 'aot.json'
            source.write_text("print('input')\n", encoding='utf-8')
            package_result = SimpleNamespace(
                source="# generated\n",
                layers=('zip',),
                modules=1,
                resources=0,
                protection_fingerprint=None,
                native_target=ANDROID_TARGET,
                native_stage0_bytes=0,
                native_reader_bytes=0,
                native_sector_bytes=0,
                native_backend='internal',
                native_variant_word=None,
                native_toolchain_fingerprint=None,
                native_aot_backend='omvll',
                native_aot_profile_digest='profile-digest',
                native_aot_manifest_digest='manifest-digest',
                native_aot_image_digest='image-digest',
                native_aot_ndk_fingerprint='ndk-fingerprint',
                native_guard_mode='audit',
                native_aot_report={
                    'backend': 'omvll',
                    'selected_candidate_count': 2,
                    'so_sha256': 'image-digest',
                },
                native_prefix_v4_sector_linkage={
                    'aot_manifest_digest': 'manifest-digest',
                    'aot_image_digest': 'image-digest',
                },
                protection_fingerprint_digest='protection-digest',
                version_bound=False,
            )

            with (
                patch(
                    'obfuscator.validate_android_aot_backend',
                    return_value=SimpleNamespace(),
                ) as validate,
                patch(
                    'obfuscator.build_layered_output',
                    return_value=package_result,
                ) as build,
            ):
                self._run(
                    *self._android_maximum_arguments(source, output, manifest),
                    '--native-analysis-guard', 'audit',
                    '--native-analysis-report', analysis_report,
                    '--native-aot-report', aot_report,
                )

            validate.assert_called_once_with(
                str(manifest), backend='omvll', target=ANDROID_TARGET,
            )
            self.assertEqual(output.read_text(encoding='utf-8'), '# generated\n')
            build.assert_called_once()
            options = build.call_args.kwargs
            self.assertEqual(options['native_obfuscation_backend'], 'omvll')
            self.assertEqual(options['omvll_toolchain'], str(manifest))
            self.assertEqual(options['native_analysis_guard'], 'audit')
            self.assertEqual(options['native_analysis_report'], str(analysis_report))
            self.assertEqual(options['native_aot_report'], str(aot_report))
            self.assertEqual(
                json.loads(aot_report.read_text(encoding='utf-8')),
                {
                    'aot': {
                        'backend': 'omvll',
                        'selected_candidate_count': 2,
                        'so_sha256': 'image-digest',
                    },
                    'backend': 'omvll',
                    'image_digest': 'image-digest',
                    'linkage': {
                        'aot_image_digest': 'image-digest',
                        'aot_manifest_digest': 'manifest-digest',
                    },
                    'manifest_digest': 'manifest-digest',
                    'ndk_fingerprint': 'ndk-fingerprint',
                    'output': str(output.resolve()),
                    'profile': 'maximum',
                    'profile_digest': 'profile-digest',
                    'protection_fingerprint': 'protection-digest',
                    'schema_version': 1,
                    'target': ANDROID_TARGET,
                    'variant_id': None,
                },
            )
            self.assertEqual(
                json.loads(analysis_report.read_text(encoding='utf-8')),
                {
                    'backend': 'omvll',
                    'guard_mode': 'audit',
                    'image_digest': 'image-digest',
                    'linkage': {
                        'aot_image_digest': 'image-digest',
                        'aot_manifest_digest': 'manifest-digest',
                    },
                    'manifest_digest': 'manifest-digest',
                    'non_release': True,
                    'output': str(output.resolve()),
                    'profile': 'maximum',
                    'protection_fingerprint': 'protection-digest',
                    'schema_version': 1,
                    'target': ANDROID_TARGET,
                    'variant_id': None,
                },
            )

    def test_android_console_distinguishes_reader_and_hybrid_backends(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            manifest = root / 'omvll.json'
            source.write_text("print('input')\n", encoding='utf-8')
            package_result = SimpleNamespace(
                source='# generated\n',
                layers=('zip',),
                modules=1,
                resources=0,
                capsule_stats=(),
                protection_fingerprint=None,
                protection_fingerprint_digest=None,
                native_target=ANDROID_TARGET,
                native_stage0_bytes=1,
                native_reader_bytes=2,
                native_sector_bytes=3,
                native_backend='internal',
                native_variant_word=None,
                native_toolchain_fingerprint=None,
                native_aot_backend='omvll',
                native_guard_mode='strict',
                native_aot_image_digest='a' * 64,
                native_cython_image_digest='c' * 64,
                native_publication_report={
                    'backend_counts': {
                        'aot': 1,
                        'cython-typed': 0,
                        'cython-fixed-bridge': 1,
                        'python': 2,
                    },
                    'lifecycle_counts': {
                        'eligible': 2,
                        'compiled': 2,
                        'validated': 2,
                        'published': 2,
                        'routed': 2,
                    },
                },
                version_bound=False,
                project_stats=None,
                native_function_records=2,
                native_function_fallbacks=2,
                compression_metrics=(),
            )
            with (
                patch('obfuscator.validate_android_aot_backend', return_value=SimpleNamespace()),
                patch('obfuscator.build_layered_output', return_value=package_result),
            ):
                stdout = self._run_with_stdout(
                    *self._android_maximum_arguments(source, output, manifest),
                )

            self.assertIn('Sector reader backend: internal', stdout)
            self.assertIn('Android hybrid backend: omvll', stdout)
            self.assertIn('Android guard: strict', stdout)
            self.assertIn('AOT/Cython publication: AOT=1, Cython typed=0, Cython bridge=1, Python fallback=2', stdout)
            self.assertIn('Native lifecycle: eligible=2, compiled=2, validated=2, published=2, routed=2', stdout)
            self.assertIn('AOT image: authenticated', stdout)
            self.assertIn('Cython image: authenticated', stdout)
            self.assertNotIn('  Native backend: internal', stdout)

    def test_android_hybrid_accepts_adaptive_and_maximum_with_omvll(self):
        for profile, abi in (
            ('adaptive', 'cp39'),
            ('adaptive', 'cp313'),
            ('maximum', 'cp39'),
            ('maximum', 'cp313'),
        ):
            with (
                self.subTest(profile=profile, abi=abi),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                source = root / 'input.py'
                output = root / 'output.py'
                omvll = root / 'omvll.json'
                sdk = root / 'android-python.json'
                cython = root / 'cython.json'
                report = root / 'native-cython.json'
                source.write_text(
                    'def typed_total(left: int, right: int) -> int:\n'
                    '    return left + right\n',
                    encoding='utf-8',
                )
                package_result = SimpleNamespace(
                    source='# generated\n',
                    layers=('zip',),
                    modules=1,
                    resources=0,
                    protection_fingerprint=None,
                    native_target=ANDROID_TARGET,
                    native_stage0_bytes=0,
                    native_reader_bytes=0,
                    native_sector_bytes=0,
                    native_backend='internal',
                    native_variant_word=None,
                    native_toolchain_fingerprint=None,
                    version_bound=False,
                )
                hybrid_toolchains = SimpleNamespace(
                    python_abi=abi,
                    fingerprint='hybrid-fingerprint',
                )

                with (
                    patch(
                        'obfuscator.validate_android_aot_backend',
                        return_value=SimpleNamespace(),
                    ) as validate_aot,
                    patch(
                        'obfuscator.validate_android_cython_toolchains',
                        return_value=hybrid_toolchains,
                    ) as validate_hybrid,
                    patch(
                        'obfuscator.build_layered_output',
                        return_value=package_result,
                    ) as build,
                ):
                    self._run(
                        source, '-o', output, '-z',
                        '--native-target', ANDROID_TARGET,
                        '--profile', profile,
                        '--omvll-toolchain', omvll,
                        '--android-python-abi', abi,
                        '--android-python-sdk', sdk,
                        '--cython-toolchain', cython,
                        '--native-cython-report', report,
                    )

                validate_aot.assert_called_once_with(
                    str(omvll), backend='omvll', target=ANDROID_TARGET,
                )
                validate_hybrid.assert_called_once_with(
                    str(cython), str(sdk), python_abi=abi, target=ANDROID_TARGET,
                )
                build.assert_called_once()
                options = build.call_args.kwargs
                self.assertEqual(options['profile'], profile)
                self.assertEqual(options['native_obfuscation_backend'], 'omvll')
                self.assertEqual(options['omvll_toolchain'], str(omvll))
                self.assertEqual(options['android_python_abi'], abi)
                self.assertEqual(options['android_python_sdk'], str(sdk))
                self.assertEqual(options['cython_toolchain'], str(cython))
                self.assertEqual(options['native_cython_report'], str(report))

    def test_android_hybrid_requires_all_requisite_manifests_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            omvll = root / 'omvll.json'
            source.write_text("print('input')\n", encoding='utf-8')
            complete = (
                '--android-python-abi', 'cp39',
                '--android-python-sdk', root / 'android-python.json',
                '--cython-toolchain', root / 'cython.json',
            )
            missing_cases = (
                ('abi', complete[2:]),
                ('sdk', complete[:2] + complete[4:]),
                ('cython', complete[:4]),
            )

            for missing, hybrid_arguments in missing_cases:
                with self.subTest(missing=missing):
                    with (
                        patch(
                            'obfuscator.validate_android_aot_backend',
                            return_value=SimpleNamespace(),
                        ),
                        patch(
                            'obfuscator.validate_android_cython_toolchains',
                        ) as validate_hybrid,
                        patch('obfuscator.build_layered_output') as build,
                        patch('obfuscator._atomic_write_text') as write,
                    ):
                        with self.assertRaises(SystemExit) as raised:
                            self._run(
                                source, '-o', output, '-z',
                                '--native-target', ANDROID_TARGET,
                                '--profile', 'adaptive',
                                '--omvll-toolchain', omvll,
                                *hybrid_arguments,
                            )

                    self.assertEqual(raised.exception.code, 2)
                    validate_hybrid.assert_not_called()
                    build.assert_not_called()
                    write.assert_not_called()
                    self.assertFalse(output.exists())

    def test_explicit_omvll_backend_reaches_layered_builder(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            manifest = root / 'omvll.json'
            source.write_text("print('input')\n", encoding='utf-8')
            package_result = SimpleNamespace(
                source="# generated\n",
                layers=('zip',),
                modules=1,
                resources=0,
                protection_fingerprint=None,
                native_target=ANDROID_TARGET,
                native_stage0_bytes=0,
                native_reader_bytes=0,
                native_sector_bytes=0,
                native_backend='internal',
                native_variant_word=None,
                native_toolchain_fingerprint=None,
                version_bound=False,
            )

            with (
                patch(
                    'obfuscator.validate_android_aot_backend',
                    return_value=SimpleNamespace(),
                ) as validate,
                patch(
                    'obfuscator.build_layered_output',
                    return_value=package_result,
                ) as build,
            ):
                self._run(
                    *self._android_maximum_arguments(
                        source, output, manifest, 'omvll',
                    ),
                )

            validate.assert_called_once_with(
                str(manifest), backend='omvll', target=ANDROID_TARGET,
            )
            build.assert_called_once()
            self.assertEqual(
                build.call_args.kwargs['omvll_toolchain'], str(manifest),
            )

    def test_hybrid_manifest_mismatch_hard_fails_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            source.write_text("print('input')\n", encoding='utf-8')

            with (
                patch(
                    'obfuscator.validate_android_aot_backend',
                    return_value=SimpleNamespace(),
                ),
                patch(
                    'obfuscator.validate_android_cython_toolchains',
                    side_effect=ValueError('SDK ABI does not match cp313'),
                ) as validate_hybrid,
                patch('obfuscator.build_layered_output') as build,
                patch('obfuscator._atomic_write_text') as write,
            ):
                with self.assertRaises(SystemExit) as raised:
                    self._run(
                        source, '-o', output, '-z',
                        '--native-target', ANDROID_TARGET,
                        '--profile', 'adaptive',
                        '--omvll-toolchain', root / 'omvll.json',
                        '--android-python-abi', 'cp313',
                        '--android-python-sdk', root / 'android-python.json',
                        '--cython-toolchain', root / 'cython.json',
                    )

            self.assertEqual(raised.exception.code, 2)
            validate_hybrid.assert_called_once_with(
                str(root / 'cython.json'),
                str(root / 'android-python.json'),
                python_abi='cp313', target=ANDROID_TARGET,
            )
            build.assert_not_called()
            write.assert_not_called()
            self.assertFalse(output.exists())

    def test_android_v6_reports_are_maximum_hybrid_only_and_anonymous(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            omvll = root / 'omvll.json'
            sdk = root / 'android-python.json'
            cython = root / 'cython.json'
            island_report = root / 'islands.json'
            top_level_report = root / 'top-level.json'
            source.write_text(
                'def typed_total(left: int, right: int) -> int:\n'
                '    return left + right\n',
                encoding='utf-8',
            )
            package_result = SimpleNamespace(
                source='# generated\n',
                layers=('zip',),
                modules=1,
                resources=0,
                capsule_stats=(),
                compression_metrics=(),
                protection_fingerprint=None,
                protection_fingerprint_digest='f' * 64,
                native_target=ANDROID_TARGET,
                native_stage0_bytes=1,
                native_reader_bytes=2,
                native_sector_bytes=3,
                native_backend='internal',
                native_variant_word=None,
                native_toolchain_fingerprint=None,
                native_aot_backend='omvll',
                native_guard_mode='strict',
                native_aot_image_digest='a' * 64,
                native_cython_image_digest=None,
                native_publication_report={},
                native_island_report={
                    'schema': 'pyobfuscator-android-native-v6-islands-v1',
                    'runtime_status': 'planning-only',
                    'decisions': [{'candidate_id': 'd' * 64}],
                },
                native_top_level_report={
                    'schema': 'pyobfuscator-android-native-v6-top-level-v1',
                    'publication_status': 'analysis-only',
                    'segments': [{'source_sha256': 's' * 64}],
                },
                project_stats=None,
                version_bound=False,
            )

            with (
                patch(
                    'obfuscator.validate_android_aot_backend',
                    return_value=SimpleNamespace(),
                ),
                patch(
                    'obfuscator.validate_android_cython_toolchains',
                    return_value=SimpleNamespace(
                        python_abi='cp313', fingerprint='hybrid-fingerprint',
                    ),
                ),
                patch(
                    'obfuscator.build_layered_output',
                    return_value=package_result,
                ) as build,
            ):
                self._run(
                    source, '-o', output, '-z',
                    '--native-target', ANDROID_TARGET,
                    '--profile', 'maximum',
                    '--omvll-toolchain', omvll,
                    '--android-python-abi', 'cp313',
                    '--android-python-sdk', sdk,
                    '--cython-toolchain', cython,
                    '--native-island-report', island_report,
                    '--native-top-level-report', top_level_report,
                )

            options = build.call_args.kwargs
            self.assertEqual(options['native_island_report'], str(island_report))
            self.assertEqual(options['native_top_level_report'], str(top_level_report))
            written_islands = json.loads(island_report.read_text(encoding='utf-8'))
            written_top_level = json.loads(top_level_report.read_text(encoding='utf-8'))
            self.assertNotIn('output', written_islands)
            self.assertNotIn('output', written_top_level)
            self.assertNotIn('typed_total', island_report.read_text(encoding='utf-8'))
            self.assertNotIn(str(output.resolve()), island_report.read_text(encoding='utf-8'))
            self.assertEqual(written_islands, package_result.native_island_report)
            self.assertEqual(written_top_level, package_result.native_top_level_report)

    def test_two_android_backend_manifests_fail_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'input.py'
            output = root / 'output.py'
            tigress = root / 'tigress.json'
            omvll = root / 'omvll.json'
            source.write_text("print('input')\n", encoding='utf-8')
            with (
                patch('obfuscator.build_layered_output') as build,
                patch('obfuscator._atomic_write_text') as write,
            ):
                with self.assertRaises(SystemExit) as raised:
                    self._run(
                        source, '-o', output, '-z',
                        '--native-target', ANDROID_TARGET,
                        '--profile', 'maximum',
                        '--tigress-toolchain', tigress,
                        '--omvll-toolchain', omvll,
                    )

            self.assertEqual(raised.exception.code, 2)
            build.assert_not_called()
            write.assert_not_called()
            self.assertFalse(output.exists())

if __name__ == '__main__':
    unittest.main()
