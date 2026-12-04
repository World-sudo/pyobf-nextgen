import ast
import hashlib
import hmac
import os
import struct
import tempfile
import unittest

from pyobfuscator.packaging import _native_project_loader
import pyobfuscator.packaging.project as project_module
from pyobfuscator.packaging.native_sector import (
    NATIVE_PREFIX_MAGIC_V4,
    NATIVE_PREFIX_MAGIC_V5,
    NATIVE_PREFIX_V5_FIXED_HEADER_SIZE,
    NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE,
    NATIVE_PREFIX_V4_SECTION_AOT,
    NATIVE_PREFIX_V4_SECTION_CYTHON,
    NATIVE_PREFIX_V4_SECTION_MAIN_READER,
    NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
    NATIVE_PREFIX_V4_SECTION_STAGE0,
    NativeReaderBuild,
    build_native_prefix_v4,
    build_native_prefix_v5,
    derive_native_variant,
    parse_native_prefix_v4,
    parse_native_prefix_v5,
    resolve_native_target,
    seal_sector_graph,
)

TOKEN = b'T' * 32
TARGET_NAME = 'android-arm64-api24'
SEED = 73

def _fixture(*, aot_bytes=b'aot-v5-payload', cython_bytes=b'cython-v5-payload'):
    target = resolve_native_target(TARGET_NAME)
    variant = derive_native_variant(target, 'maximum', SEED, 'prefix-v5-fixture')
    sector = seal_sector_graph(
        ((0, 0, b'main', b'protected-module-v5'),),
        TOKEN,
        target,
        'maximum',
        SEED,
        variant,
    )
    reader = NativeReaderBuild(
        stage0=b'clear-stage0-v5',
        main_reader=b'main-reader-v5-payload',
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
        aot_bytes=aot_bytes,
        cython_bytes=cython_bytes,
    )
    parsed = parse_native_prefix_v5(
        prefix,
        TOKEN,
        expected_target=target,
        expected_profile='maximum',
        expected_variant_word=variant.word,
    )
    return prefix, parsed, reader, sector, target, variant

def _descriptor_offset(ordinal):
    return NATIVE_PREFIX_V5_FIXED_HEADER_SIZE + (
        ordinal * NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE
    )

class TestNativePrefixV5(unittest.TestCase):
    def test_v5_round_trip_is_deterministic_and_encrypts_payload_sections(self):
        prefix, parsed, reader, sector, _, _ = _fixture()
        repeated, repeated_parsed, _, _, _, _ = _fixture()

        self.assertEqual(prefix, repeated)
        self.assertEqual(parsed.section_kinds, (1, 2, 3, 4, 5))
        self.assertEqual(parsed.section_kinds, repeated_parsed.section_kinds)
        self.assertEqual(parsed.section(NATIVE_PREFIX_V4_SECTION_STAGE0).data, reader.stage0)
        self.assertEqual(
            parsed.section(NATIVE_PREFIX_V4_SECTION_MAIN_READER).data,
            reader.main_reader,
        )
        self.assertEqual(
            parsed.section(NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH).data,
            sector,
        )
        self.assertEqual(
            parsed.section(NATIVE_PREFIX_V4_SECTION_AOT).data,
            b'aot-v5-payload',
        )
        self.assertEqual(
            parsed.section(NATIVE_PREFIX_V4_SECTION_CYTHON).data,
            b'cython-v5-payload',
        )

        self.assertTrue(prefix.startswith(NATIVE_PREFIX_MAGIC_V5))
        fields = parsed.as_fingerprint_fields()
        self.assertEqual(fields['native_prefix_version'], 5)
        self.assertEqual(fields['native_prefix_section_kinds'], (1, 2, 3, 4, 5))
        self.assertEqual(fields['native_prefix_sections'][3]['name'], 'native-aot')
        self.assertTrue(fields['native_prefix_sections'][3]['section_aead'])
        self.assertEqual(
            fields['native_prefix_sections'],
            fields['native_prefix_v4_sections'],
        )
        self.assertIn(reader.stage0, prefix)
        for payload in (
            reader.main_reader,
            sector,
            b'aot-v5-payload',
            b'cython-v5-payload',
        ):
            self.assertNotIn(payload, prefix)
        for kind in (2, 3, 4, 5):
            section = parsed.section(kind)
            self.assertTrue(section.encrypted)
            self.assertNotEqual(section.cipher_data, section.packed_data)
            self.assertNotEqual(section.nonce, b'\0' * 24)
            self.assertNotEqual(section.tag, b'\0' * 16)

    def test_v5_aot_only_omits_the_cython_section(self):
        prefix, parsed, _, _, _, _ = _fixture(cython_bytes=None)

        self.assertTrue(prefix.startswith(NATIVE_PREFIX_MAGIC_V5))
        self.assertEqual(parsed.section_kinds, (1, 2, 3, 4))
        self.assertEqual(parsed.aot_bytes, b'aot-v5-payload')
        self.assertIsNone(parsed.cython_bytes)
        self.assertIsNone(parsed.section(NATIVE_PREFIX_V4_SECTION_CYTHON))

    def test_v5_cython_only_omits_the_aot_section(self):
        prefix, parsed, _, _, _, _ = _fixture(aot_bytes=None)

        self.assertTrue(prefix.startswith(NATIVE_PREFIX_MAGIC_V5))
        self.assertEqual(parsed.section_kinds, (1, 2, 3, 5))
        self.assertIsNone(parsed.aot_bytes)
        self.assertEqual(parsed.cython_bytes, b'cython-v5-payload')
        self.assertIsNone(parsed.section(NATIVE_PREFIX_V4_SECTION_AOT))

    def test_v5_rejects_descriptor_context_and_ciphertext_mutations(self):
        prefix, parsed, _, _, _, _ = _fixture()
        aot = parsed.section(NATIVE_PREFIX_V4_SECTION_AOT)
        aot_descriptor = _descriptor_offset(3)
        fixed_start = len(NATIVE_PREFIX_MAGIC_V5)
        mutations = {
            'ciphertext': aot.offset,
            'kind': aot_descriptor,
            'codec': aot_descriptor + 2,
            'ordinal': aot_descriptor + 4,
            'offset': aot_descriptor + 8,
            'raw-size': aot_descriptor + 16,
            'packed-size': aot_descriptor + 24,
            'cipher-size': aot_descriptor + 32,
            'raw-digest': aot_descriptor + 40,
            'packed-digest': aot_descriptor + 72,
            'cipher-digest': aot_descriptor + 104,
            'nonce': aot_descriptor + 136,
            'tag': aot_descriptor + 160,
            'target': fixed_start + 1,
            'profile': fixed_start + 2,
            'variant': fixed_start + 4,
        }
        for name, offset in mutations.items():
            with self.subTest(field=name):
                mutated = bytearray(prefix)
                mutated[offset] ^= 0x5A
                with self.assertRaises(ValueError):
                    parse_native_prefix_v5(bytes(mutated), TOKEN)

    def test_v4_build_time_parser_remains_compatible(self):
        _, _, reader, sector, target, variant = _fixture()
        prefix = build_native_prefix_v4(reader, sector, TOKEN, SEED)
        parsed = parse_native_prefix_v4(
            prefix,
            TOKEN,
            expected_target=target,
            expected_profile='maximum',
            expected_variant_word=variant.word,
        )

        self.assertTrue(prefix.startswith(NATIVE_PREFIX_MAGIC_V4))
        self.assertEqual(parsed.section_kinds, (1, 2, 3))

    def test_generated_android_loader_discovers_v5_and_delegates_payloads_to_gate(self):
        original = project_module._randomize_runtime_source
        project_module._randomize_runtime_source = lambda source, seed, domain: source
        try:
            source = _native_project_loader(
                target=resolve_native_target(TARGET_NAME),
                profile='maximum',
                variant_word=0x12345678,
                entry_name='prefix_v5_runtime', entry_flags=0,
                project_token=TOKEN, required_handoff_slot='_prefix_token',
                bind_seal=False, seed=SEED, domain=0x4E4154495645,
            )
        finally:
            project_module._randomize_runtime_source = original

        ast.parse(source)
        self.assertIn(repr(NATIVE_PREFIX_MAGIC_V5), source)
        self.assertIn('pyo_android_gate_open_v5_prefix', source)
        self.assertIn('_pz_v5_prefix_offset', source)
        self.assertIn(
            "_pz_gate_abi not in (0x00010007, 0x00010008, 0x00010009) if _pz_v5_prefix_offset is not None",
            source,
        )
        self.assertIn("_pz_gate_abi not in (0x00010004, 0x00010005)", source)
        self.assertEqual(source.count('_pz_ctypes.CDLL('), 1)
        self.assertNotIn('importlib.abc', source)
        self.assertNotIn('_pz_abc.', source)
        self.assertNotIn('_pz_v5_stage', source)
        self.assertNotIn('pyo_android_stage0_unlock_v5_prefix_section_file', source)
        self.assertNotIn('_pz_validate_staged_payload', source)
        self.assertNotIn('_pz_staged_file_digest(_pz_reader_path)', source)

        v5_start = source.index("if _pz_version == 5 and _pz_magic == b'PYO_NATIVE_V5\\0':")
        v5_end = source.index("if _pz_version != 3 or _pz_magic != b'PYO_NATIVE_V3\\0':", v5_start)
        v5_parser = source[v5_start:v5_end]
        self.assertNotIn('_pz_header_key', v5_parser)
        self.assertNotIn('_pz_header_state', v5_parser)
        self.assertNotIn('_pz_v5_sections', v5_parser)
        self.assertNotIn('_pz_section_nonce', v5_parser)
        self.assertNotIn('_pz_section_tag', v5_parser)
        self.assertNotIn('_pz_unpack(', v5_parser)
        self.assertNotIn('_pz_plain =', v5_parser)

    def test_generated_loader_v5_parser_returns_metadata_without_payload_plaintext(self):
        prefix, parsed, reader, sector, target, variant = _fixture()
        original = project_module._randomize_runtime_source
        project_module._randomize_runtime_source = lambda source, seed, domain: source
        try:
            source = _native_project_loader(
                target=target,
                profile='maximum',
                variant_word=variant.word,
                entry_name='prefix_v5_runtime_parse', entry_flags=0,
                project_token=TOKEN, required_handoff_slot='_prefix_token',
                bind_seal=False, seed=SEED, domain=0x4E4154495645,
            )
        finally:
            project_module._randomize_runtime_source = original

        tree = ast.parse(source)
        functions = {
            node.name: node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in {
                '_pz_read_range', '_pz_unpack', '_pz_find_magic', '_pz_prefix',
            }
        }
        self.assertEqual(
            set(functions),
            {'_pz_read_range', '_pz_unpack', '_pz_find_magic', '_pz_prefix'},
        )
        namespace = {
            '_pz_target': target.code,
            '_pz_profile': 2,
            '_pz_variant': variant.word,
            '_pz_magic_values': (
                NATIVE_PREFIX_MAGIC_V4,
                NATIVE_PREFIX_MAGIC_V5,
            ),
            '_pz_token': TOKEN,
            '_pz_target_branch': 'android',
            '_pz_struct': struct,
            '_pz_hashlib': hashlib,
            '_pz_hmac': hmac,
            '_pz_os': os,
            '_pz_zlib': __import__('zlib'),
            '_pz_lzma': __import__('lzma'),
        }

        def fail(_reason=None):
            raise RuntimeError(_reason or 'runtime Prefix V5 parse failed')

        namespace['_pz_fail'] = fail
        module = ast.Module(
            body=[functions[name] for name in (
                '_pz_read_range', '_pz_unpack', '_pz_find_magic', '_pz_prefix',
            )],
            type_ignores=[],
        )
        ast.fix_missing_locations(module)
        exec(compile(module, '<runtime-prefix-v5-test>', 'exec'), namespace, namespace)
        with tempfile.TemporaryDirectory() as directory:
            archive = os.path.join(directory, 'release.bin')
            with open(archive, 'wb') as handle:
                handle.write(b'archive-prefix' + prefix + b'archive-tail')
            runtime = namespace['_pz_prefix'](archive)

        self.assertEqual(len(runtime), 19)
        self.assertEqual(runtime[1], reader.stage0)
        self.assertIsNone(runtime[11])
        self.assertIsNone(runtime[12])
        self.assertIsNone(runtime[14])
        self.assertIsNone(runtime[15])
        self.assertIsNone(runtime[16])
        self.assertIsNone(runtime[17])
        self.assertIsInstance(runtime[18], int)
        self.assertGreaterEqual(runtime[18], 0)

if __name__ == '__main__':
    unittest.main()
