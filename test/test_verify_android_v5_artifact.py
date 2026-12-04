"""Regression coverage for the non-executing Android Prefix V5 verifier."""

import importlib.util
import unittest
from pathlib import Path

from pyobfuscator.packaging.native_sector import (
    NATIVE_PREFIX_V5_FIXED_HEADER_SIZE,
    NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE,
    NativeReaderBuild,
    build_native_prefix_v5,
    derive_native_variant,
    resolve_native_target,
    seal_sector_graph,
)

ROOT = Path(__file__).resolve().parents[1]
TOOL_PATH = ROOT / 'tools' / 'verify_android_v5_artifact.py'
TOOL_SPEC = importlib.util.spec_from_file_location(
    'verify_android_v5_artifact_test_module', TOOL_PATH,
)
if TOOL_SPEC is None or TOOL_SPEC.loader is None:
    raise RuntimeError('cannot load Android V5 artifact verifier')
VERIFIER = importlib.util.module_from_spec(TOOL_SPEC)
TOOL_SPEC.loader.exec_module(VERIFIER)

TOKEN = b'T' * 32
SEED = 73

def _prefix_fixture(*, aot_payload=b'aot-payload', cython_payload=b'cython-payload'):
    target = resolve_native_target('android-arm64-api24')
    variant = derive_native_variant(target, 'maximum', SEED, 'verifier-fixture')
    sector = seal_sector_graph(
        ((0, 0, b'module', b'protected-module'),),
        TOKEN,
        target,
        'maximum',
        SEED,
        variant,
    )
    reader = NativeReaderBuild(
        stage0=b'clear-stage0',
        main_reader=b'main-reader',
        variant_word=variant.word,
        variant=variant,
        target=target,
        profile='maximum',
    )
    prefix = build_native_prefix_v5(
        reader,
        sector,
        TOKEN,
        SEED,
        aot_bytes=aot_payload,
        cython_bytes=cython_payload,
    )
    return prefix, variant.word

class TestVerifyAndroidV5Artifact(unittest.TestCase):
    def test_argument_parser_accepts_cp313_runtime_contract(self):
        arguments = VERIFIER._parse_arguments((
            '--artifact', 'artifact.py',
            '--source', 'source.py',
            '--seed', '73',
            '--variant-id', 'cp313-fixture',
            '--publication-report', 'publication.json',
            '--aot-report', 'aot.json',
            '--cython-report', 'cython.json',
            '--python-abi', 'cp313',
        ))

        self.assertEqual(arguments.python_abi, 'cp313')

    def test_finds_and_prechecks_a_single_authenticated_v5_prefix(self):
        prefix, variant_word = _prefix_fixture()
        artifact = b'zip-facade' + prefix + b'zip-tail'

        start, extracted, extracted_variant = VERIFIER._find_v5_prefix(artifact)

        self.assertEqual(start, len(b'zip-facade'))
        self.assertEqual(extracted, prefix)
        self.assertEqual(extracted_variant, variant_word)
        VERIFIER._precheck_v5_layout(extracted)

    def test_precheck_accepts_an_authenticated_aot_only_v5_prefix(self):
        prefix, _ = _prefix_fixture(cython_payload=None)

        VERIFIER._precheck_v5_layout(prefix)

        self.assertEqual(
            VERIFIER._expected_prefix_kinds(has_aot=True, has_cython=False),
            (1, 2, 3, 4),
        )

    def test_precheck_rejects_ciphertext_and_descriptor_mutations(self):
        prefix, _ = _prefix_fixture()
        descriptor_start = NATIVE_PREFIX_V5_FIXED_HEADER_SIZE
        first_payload = (
            NATIVE_PREFIX_V5_FIXED_HEADER_SIZE +
            5 * NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE +
            16
        )
        mutations = {
            'encrypted-ciphertext': first_payload + len(b'clear-stage0'),
            'section-kind': descriptor_start + NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE,
            'section-codec': (
                descriptor_start + NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE + 2
            ),
        }
        for name, offset in mutations.items():
            with self.subTest(field=name):
                mutated = bytearray(prefix)
                mutated[offset] ^= 0x5A
                with self.assertRaises(VERIFIER.VerificationError):
                    VERIFIER._precheck_v5_layout(bytes(mutated))

    def test_rejects_artifacts_with_multiple_v5_magic_sequences(self):
        prefix, _ = _prefix_fixture()
        artifact = prefix + b'padding' + prefix

        with self.assertRaises(VERIFIER.VerificationError):
            VERIFIER._find_v5_prefix(artifact)

    def test_report_verifier_rejects_canonical_v5_layout_mismatch(self):
        publication = {
            'backend': 'omvll',
            'guard_mode': 'strict',
            'target': 'android-arm64-api24',
            'profile': 'maximum',
            'variant_id': 'fixture',
            'linkage': {
                'native_prefix_version': 5,
                'native_prefix_section_kinds': [1, 2, 3, 4, 5],
                'native_prefix_v4_section_kinds': [1, 2, 3, 4, 5],
                'native_prefix_section_digest': 'canonical',
                'native_prefix_v4_section_digest': 'legacy',
                'native_prefix_sections': [],
                'native_prefix_v4_sections': [],
            },
        }
        with self.assertRaisesRegex(
            VERIFIER.VerificationError,
            'section digests diverge',
        ):
            VERIFIER._verify_reports(
                publication,
                {
                    'target': 'android-arm64-api24',
                    'profile': 'maximum',
                    'variant_id': 'fixture',
                },
                {
                    'target': 'android-arm64-api24',
                    'profile': 'maximum',
                    'variant_id': 'fixture',
                },
                target='android-arm64-api24',
                profile='maximum',
                variant_id='fixture',
                python_abi='cp39',
                parsed=None,
                prefix_sha256='prefix',
                has_aot=True,
                has_cython=True,
                aot_sha256='aot',
                cython_sha256='cython',
                stage0_sha256='stage0',
                main_reader_sha256='reader',
                sector_sha256='sector',
            )

if __name__ == '__main__':
    unittest.main()
