#!/usr/bin/env python3

import ast
import io
import hashlib
import json
import os
import subprocess
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from pyobfuscator.native_sector import (
    NATIVE_PREFIX_MAGIC_V4,
    NATIVE_PREFIX_MAGIC_V2,
    NATIVE_PREFIX_MAGIC_V3,
    NATIVE_PREFIX_V4_FIXED_HEADER_SIZE,
    NATIVE_PREFIX_V4_SECTION_AOT,
    NATIVE_PREFIX_V4_SECTION_CYTHON,
    NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
    NATIVE_PREFIX_V4_SECTION_MAIN_READER,
    NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
    NATIVE_PREFIX_V4_SECTION_STAGE0,
    NATIVE_PROFILES,
    NativeReaderBuild,
    NATIVE_METADATA_NOTE_AOT_MAGIC,
    NATIVE_METADATA_NOTE_CYTHON_MAGIC,
    NATIVE_METADATA_NOTE_SIZE,
    SECTOR_KIND_AOT_METADATA,
    SECTOR_KIND_CYTHON_METADATA,
    SGR_CATALOG_SHARD_DESCRIPTOR_SIZE,
    SGR_HEADER_SIZE,
    SGR_MAGIC,
    SGR3_VERSION,
    SGR4_MAGIC,
    SGR4_RECORD_HEADER_SIZE,
    SGR4_VERSION,
    SGR_ROOT_OFFSET,
    SGR_VERSION,
    _blake,
    _catalog_shard_index,
    _master,
    _rotl_word,
    _route,
    _variant_witness,
    build_native_prefix,
    build_native_prefix_v4,
    build_native_reader,
    derive_native_variant,
    parse_native_prefix_v4,
    parse_native_metadata_note,
    parse_native_sector_structure,
    resolve_native_target,
    seal_sector_graph,
    validate_llvm_toolchain,
    validate_native_prefix_v4_sector_linkage,
    build_native_metadata_note,
    xchacha20_poly1305_seal,
)
from pyobfuscator.packaging import _native_project_loader, build_layered_output
import pyobfuscator.packaging.project as _project_module
import pyobfuscator.packaging.native_sector as _native_sector_module
from pyobfuscator.packaging.native_function_ir import (
    OP_POP_JUMP_IF_FALSE,
    lower_native_functions,
)
from pyobfuscator.packaging.zip_container import (
    build_native_zip_facade,
    prepare_native_zip_facade,
)
from pyobfuscator.packaging.lossless_codec import unpack_lossless
from pyobfuscator.packaging.lossless_codec import (
    CODEC_DEFLATE_RAW,
    CODEC_LZMA,
    CODEC_STORE,
)
from pyobfuscator.utils.log import get_logger

_ROOT = Path(__file__).resolve().parents[1]
_INPUT = _ROOT / 'test' / 'native_sector_smoke_input.py'
_PYTHON = Path(sys.executable)

def _native_sections(release):
    magic = next(
        value for value in (NATIVE_PREFIX_MAGIC_V3, NATIVE_PREFIX_MAGIC_V2)
        if value in release
    )
    offset = release.index(magic)
    cursor = offset + len(magic)
    version, target, profile, flags = release[cursor:cursor + 4]
    cursor += 4
    variant = int.from_bytes(release[cursor:cursor + 4], 'big')
    cursor += 4
    marker = release[cursor:cursor + 16]
    cursor += 16
    if magic == NATIVE_PREFIX_MAGIC_V3:
        sections = []
        for _ in range(3):
            field_start = cursor
            codec = release[cursor]
            cursor += 1
            codec_range = (field_start, cursor)
            plain_size_range = (cursor, cursor + 8)
            plain_size = int.from_bytes(release[cursor:cursor + 8], 'big')
            cursor += 8
            packed_size_range = (cursor, cursor + 8)
            packed_size = int.from_bytes(release[cursor:cursor + 8], 'big')
            cursor += 8
            raw_digest = (cursor, cursor + 32)
            cursor += 32
            packed_digest = (cursor, cursor + 32)
            cursor += 32
            sections.append({
                'codec': codec,
                'codec_range': codec_range,
                'plain_size_range': plain_size_range,
                'packed_size_range': packed_size_range,
                'plain_size': plain_size,
                'packed_size': packed_size,
                'raw_digest': raw_digest,
                'packed_digest': packed_digest,
            })
        nonce_range = (cursor, cursor + 24)
        cursor += 24
        tag_range = (cursor, cursor + 16)
        cursor += 16
        header_tag_range = (cursor, cursor + 16)
        cursor += 16
        starts = []
        for section in sections:
            starts.append((cursor, cursor + section['packed_size']))
            cursor += section['packed_size']
        if version != 3 or flags != 0 or not target or not profile or not variant:
            raise AssertionError('invalid native prefix fixture')
        return {
            'offset': offset,
            'version': version,
            'target': target,
            'profile': profile,
            'variant': variant,
            'marker': marker,
            'sizes': tuple(section['plain_size'] for section in sections),
            'packed_sizes': tuple(section['packed_size'] for section in sections),
            'sections': tuple(sections),
            'nonce': nonce_range,
            'tag': tag_range,
            'header_tag': header_tag_range,
            'stage0': starts[0],
            'main_reader': starts[1],
            'sector': starts[2],
        }
    sizes = tuple(
        int.from_bytes(release[cursor + index * 8:cursor + (index + 1) * 8], 'big')
        for index in range(3)
    )
    cursor += 24
    nonce_range = (cursor, cursor + 24)
    cursor += 24
    tag_range = (cursor, cursor + 16)
    cursor += 16
    digest_ranges = tuple((cursor + index * 32, cursor + (index + 1) * 32) for index in range(3))
    cursor += 96
    starts = []
    for size in sizes:
        starts.append((cursor, cursor + size))
        cursor += size
    if (
        version != 2 or flags != 0 or not target or not profile or not variant or
        len(marker) != 16 or any(end > len(release) or start >= end for start, end in starts)
    ):
        raise AssertionError('invalid native prefix fixture')
    return {
        'offset': offset,
        'version': version,
        'target': target,
        'profile': profile,
        'variant': variant,
        'marker': marker,
        'sizes': sizes,
        'nonce': nonce_range,
        'tag': tag_range,
        'digests': digest_ranges,
        'stage0': starts[0],
        'main_reader': starts[1],
        'sector': starts[2],
    }

def _flipped(release, offset):
    mutated = bytearray(release)
    mutated[offset] ^= 0x5A
    return bytes(mutated)

def _run_release(path):
    return subprocess.run(
        [str(_PYTHON), str(path)],
        cwd=str(_ROOT),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=90,
    )

def _sgr3_sections(graph):
    if len(graph) < SGR_HEADER_SIZE or graph[:8] != SGR_MAGIC:
        raise AssertionError('invalid SGR3 fixture')
    version, target, profile, layout = graph[8:12]
    marker = graph[12:28]
    count = int.from_bytes(graph[28:32], 'big')
    shard_count = int.from_bytes(graph[32:36], 'big')
    route_salt = graph[36:52]
    catalog_size = int.from_bytes(graph[52:60], 'big')
    descriptor_size = int.from_bytes(graph[60:64], 'big')
    if (
        version != SGR_VERSION or not target or not profile or
        descriptor_size != shard_count * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE
    ):
        raise AssertionError('invalid SGR3 header')
    descriptors = []
    for slot in range(shard_count):
        start = SGR_HEADER_SIZE + slot * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE
        descriptor = graph[start:start + SGR_CATALOG_SHARD_DESCRIPTOR_SIZE]
        if len(descriptor) != SGR_CATALOG_SHARD_DESCRIPTOR_SIZE:
            raise AssertionError('truncated SGR3 descriptor')
        descriptors.append({
            'slot': slot,
            'start': start,
            'index': int.from_bytes(descriptor[:4], 'big'),
            'entry_count': int.from_bytes(descriptor[4:8], 'big'),
            'cipher_offset': int.from_bytes(descriptor[8:16], 'big'),
            'cipher_size': int.from_bytes(descriptor[16:24], 'big'),
            'nonce': descriptor[24:48],
            'tag': descriptor[48:64],
            'commitment': descriptor[64:96],
        })
    return {
        'version': version,
        'target': target,
        'profile': profile,
        'layout': layout,
        'marker': marker,
        'count': count,
        'shard_count': shard_count,
        'route_salt': route_salt,
        'catalog_size': catalog_size,
        'descriptor_size': descriptor_size,
        'descriptors': descriptors,
    }

def _sgr3_reseal_root(graph, token, variant):
    sections = _sgr3_sections(graph)
    master = _master(
        token, sections['target'], sections['profile'],
        sections['marker'], variant,
    )
    mutated = bytearray(graph)
    material = bytes(
        mutated[:SGR_ROOT_OFFSET] + mutated[SGR_ROOT_OFFSET + 32:]
    )
    mutated[SGR_ROOT_OFFSET:SGR_ROOT_OFFSET + 32] = _blake(
        b'pyobfuscator-sgr3-root\0' + material, key=master,
    )
    return bytes(mutated)

def _sgr3_record_sections(graph, variant):
    sections = _sgr3_sections(graph)
    cursor = SGR_HEADER_SIZE + sections['descriptor_size'] + sections['catalog_size']
    records = []
    for index in range(sections['count']):
        start = cursor
        header = graph[start:start + 74]
        if len(header) != 74:
            raise AssertionError('truncated SGR3 record header')
        if variant.record_layout == 0:
            kind_offset, flags_offset = 0, 1
            epoch_offset, route_offset, size_offset, tag_offset = 2, 10, 50, 58
        elif variant.record_layout == 1:
            kind_offset, flags_offset = 24, 25
            epoch_offset, route_offset, size_offset, tag_offset = 16, 0, 66, 50
        elif variant.record_layout == 2:
            kind_offset, flags_offset = 24, 25
            epoch_offset, route_offset, size_offset, tag_offset = 50, 26, 42, 58
        else:
            kind_offset, flags_offset = 0, 1
            epoch_offset, route_offset, size_offset, tag_offset = 66, 2, 34, 18
        cipher_size = int.from_bytes(header[size_offset:size_offset + 8], 'big')
        cipher_offset = start + 74
        cipher_end = cipher_offset + cipher_size
        if cipher_end > len(graph):
            raise AssertionError('truncated SGR3 record ciphertext')
        records.append({
            'index': index,
            'start': start,
            'kind': header[kind_offset],
            'kind_offset': start + kind_offset,
            'flags_offset': start + flags_offset,
            'epoch_offset': start + epoch_offset,
            'route_offset': start + route_offset,
            'tag_offset': start + tag_offset,
            'size_offset': start + size_offset,
            'cipher_offset': cipher_offset,
            'cipher_size': cipher_size,
        })
        cursor = cipher_end
    if cursor != len(graph):
        raise AssertionError('unexpected SGR3 trailing data')
    return records

def _sgr4_record_sections(graph):
    if len(graph) < SGR_HEADER_SIZE or graph[:8] != SGR4_MAGIC:
        raise AssertionError('invalid SGR4 fixture')
    version = graph[8]
    count = int.from_bytes(graph[28:32], 'big')
    shard_count = int.from_bytes(graph[32:36], 'big')
    catalog_size = int.from_bytes(graph[52:60], 'big')
    descriptor_size = int.from_bytes(graph[60:64], 'big')
    if (
        version != SGR4_VERSION or
        descriptor_size != shard_count * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE
    ):
        raise AssertionError('invalid SGR4 header')
    cursor = SGR_HEADER_SIZE + descriptor_size + catalog_size
    records = []
    for index in range(count):
        start = cursor
        header = graph[start:start + SGR4_RECORD_HEADER_SIZE]
        if len(header) != SGR4_RECORD_HEADER_SIZE:
            raise AssertionError('truncated SGR4 record header')
        packed_size = int.from_bytes(header[60:68], 'big')
        cipher_offset = start + SGR4_RECORD_HEADER_SIZE
        cipher_end = cipher_offset + packed_size
        if cipher_end > len(graph):
            raise AssertionError('truncated SGR4 record ciphertext')
        records.append({
            'index': index,
            'start': start,
            'kind': header[0],
            'flags': header[1],
            'codec': header[2],
            'reserved': header[3],
            'epoch': int.from_bytes(header[4:12], 'big'),
            'route': header[12:28],
            'nonce': header[28:52],
            'raw_size': int.from_bytes(header[52:60], 'big'),
            'packed_size': packed_size,
            'raw_sha256': header[68:100],
            'tag': header[100:116],
            'codec_offset': start + 2,
            'reserved_offset': start + 3,
            'raw_size_offset': start + 52,
            'packed_size_offset': start + 60,
            'raw_sha256_offset': start + 68,
            'cipher_offset': cipher_offset,
        })
        cursor = cipher_end
    if cursor != len(graph):
        raise AssertionError('unexpected SGR4 trailing data')
    return records

def _instruction_offset(ir):
    argument_count = int.from_bytes(ir[10:12], 'big')
    constant_size = int.from_bytes(ir[24:28], 'big')
    return 32 + argument_count + constant_size

def _pyofnc2_envelope(module_ticket, route, program):
    if len(module_ticket) != 32 or not route or not program.startswith(b'PYOFIR2\0'):
        raise AssertionError('invalid PYOFNC2 test fixture')
    return (
        b'PYOFNC2\0' + module_ticket +
        struct.pack('>H', len(route)) + route + program
    )

def _native_loader_bridge_functions():
    """Extract the unrandomized template bridge functions for protocol tests."""
    original = _project_module._randomize_runtime_source
    _project_module._randomize_runtime_source = lambda source, seed, domain: source
    try:
        source = _native_project_loader(
            target=resolve_native_target('win-x64-abi3'),
            profile='maximum',
            variant_word=0x42C0FFEE,
            entry_name='native_sector_smoke_input',
            entry_flags=2,
            project_token=b'Z' * 32,
            required_handoff_slot='_native_test_token',
            bind_seal=True,
            seed=42,
            domain=0x4E4154495645,
        )
    finally:
        _project_module._randomize_runtime_source = original
    tree = ast.parse(source)
    needed = {
        node.name: node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in {
            '_pz_encode_arguments', '_pz_decode_native_result',
        }
    }
    if set(needed) != {'_pz_encode_arguments', '_pz_decode_native_result'}:
        raise AssertionError('native loader bridge template functions missing')
    namespace = {
        '_pz_struct': struct,
        '_pz_ir_value_limit': 1024 * 1024,
        '_pz_ir_blob_limit': 8 * 1024 * 1024,
    }

    def _fail(_reason=None):
        raise RuntimeError(_reason)

    namespace['_pz_fail'] = _fail
    module = ast.Module(
        body=[needed['_pz_encode_arguments'], needed['_pz_decode_native_result']],
        type_ignores=[],
    )
    ast.fix_missing_locations(module)
    exec(compile(module, '<native-loader-bridge>', 'exec'), namespace, namespace)
    return namespace['_pz_encode_arguments'], namespace['_pz_decode_native_result']

def _structural_graph_fixture(records=None, *, seed=73, variant_id='metadata'):
    target = resolve_native_target('win-x64-abi3')
    variant = derive_native_variant(target, 'maximum', seed, variant_id)
    if records is None:
        records = (
            (0, 0, b'main', b'module'),
            (1, 0, b'pkg\0resource', b'resource'),
            (2, 0, b'function-route', b'function-ir'),
            (SECTOR_KIND_AOT_METADATA, 0, b'aot-meta', b'aot-metadata'),
            (SECTOR_KIND_CYTHON_METADATA, 0, b'cython-meta', b'cython-metadata'),
        )
    sector = seal_sector_graph(
        tuple(records), b'S' * 32, target, 'maximum', seed, variant,
    )
    reader = NativeReaderBuild(
        stage0=b'stage0-image',
        main_reader=b'main-reader-image',
        variant_word=variant.word,
        variant=variant,
        target=target,
        profile='maximum',
    )
    return target, variant, reader, sector

def _prefix_v4_fixture(*, aot_bytes=None, cython_bytes=None):
    target, variant, reader, sector = _structural_graph_fixture()
    prefix = build_native_prefix_v4(
        reader, sector, b'T' * 32, 73,
        aot_bytes=aot_bytes,
        cython_bytes=cython_bytes,
    )
    parsed = parse_native_prefix_v4(
        prefix, b'T' * 32,
        expected_target=target,
        expected_profile='maximum',
        expected_variant_word=variant.word,
    )
    return prefix, parsed

def _v4_descriptor_offset(prefix, ordinal=0):
    return NATIVE_PREFIX_V4_FIXED_HEADER_SIZE + ordinal * 96

class TestNativeV4AndStructuralMetadata(unittest.TestCase):
    def test_sector_record_kind_numbering_is_stable(self):
        self.assertEqual(
            (
                0,
                1,
                2,
                SECTOR_KIND_AOT_METADATA,
                SECTOR_KIND_CYTHON_METADATA,
            ),
            (0, 1, 2, 3, 4),
        )

    def test_prefix_v4_round_trips_all_optional_section_shapes(self):
        cases = (
            (None, None, (1, 2, 3), ()),
            (b'aot payload', None, (1, 2, 3, 4), (4,)),
            (None, b'cython payload', (1, 2, 3, 5), (5,)),
            (b'aot payload', b'cython payload', (1, 2, 3, 4, 5), (4, 5)),
        )
        for aot_bytes, cython_bytes, expected_kinds, expected_optional in cases:
            with self.subTest(aot=aot_bytes is not None, cython=cython_bytes is not None):
                prefix, parsed = _prefix_v4_fixture(
                    aot_bytes=aot_bytes,
                    cython_bytes=cython_bytes,
                )
                self.assertTrue(prefix.startswith(NATIVE_PREFIX_MAGIC_V4))
                self.assertEqual(parsed.section_kinds, expected_kinds)
                self.assertEqual(parsed.optional_section_kinds, expected_optional)
                self.assertEqual(parsed.section(1).data, b'stage0-image')
                self.assertEqual(len(parsed.section(2).data), len(b'main-reader-image'))
                self.assertNotEqual(parsed.section(2).data, b'main-reader-image')
                self.assertTrue(parsed.section(3).data.startswith(SGR_MAGIC))
                if aot_bytes is not None:
                    self.assertEqual(parsed.section(NATIVE_PREFIX_V4_SECTION_AOT).data, aot_bytes)
                if cython_bytes is not None:
                    self.assertEqual(
                        parsed.section(NATIVE_PREFIX_V4_SECTION_CYTHON).data,
                        cython_bytes,
                    )
                self.assertEqual(
                    parsed.as_fingerprint_fields()['native_prefix_v4_section_kinds'],
                    expected_kinds,
                )
                self.assertEqual(
                    parsed.metadata_payloads,
                    tuple(
                        (section_kind, payload)
                        for section_kind, payload in (
                            (NATIVE_PREFIX_V4_SECTION_AOT, aot_bytes),
                            (NATIVE_PREFIX_V4_SECTION_CYTHON, cython_bytes),
                        )
                        if payload is not None
                    ),
                )

    def test_prefix_v4_rejects_authenticated_payload_and_descriptor_tampering(self):
        prefix, parsed = _prefix_v4_fixture(
            aot_bytes=b'aot payload', cython_bytes=b'cython payload',
        )
        mutations = {
            'payload': parsed.section(4).offset,
            'kind': _v4_descriptor_offset(prefix) + 0,
            'order': _v4_descriptor_offset(prefix, 3) + 0,
            'offset': _v4_descriptor_offset(prefix) + 8,
            'raw-size': _v4_descriptor_offset(prefix) + 16,
            'packed-size': _v4_descriptor_offset(prefix) + 24,
            'raw-digest': _v4_descriptor_offset(prefix) + 32,
            'packed-digest': _v4_descriptor_offset(prefix) + 64,
            'flags': _v4_descriptor_offset(prefix) + 1,
        }
        for name, offset in mutations.items():
            with self.subTest(field=name):
                mutated = bytearray(prefix)
                mutated[offset] ^= 0x5A
                with self.assertRaises(ValueError):
                    parse_native_prefix_v4(bytes(mutated), b'T' * 32)

    def test_prefix_v4_expected_context_is_authenticated(self):
        prefix, parsed = _prefix_v4_fixture()
        with self.assertRaisesRegex(ValueError, 'target mismatch'):
            parse_native_prefix_v4(prefix, b'T' * 32, expected_target='android-arm64-api24')
        with self.assertRaisesRegex(ValueError, 'profile mismatch'):
            parse_native_prefix_v4(prefix, b'T' * 32, expected_profile='adaptive')
        with self.assertRaisesRegex(ValueError, 'variant mismatch'):
            parse_native_prefix_v4(
                prefix, b'T' * 32,
                expected_variant_word=parsed.variant_word ^ 1,
            )

    def test_native_metadata_notes_parse_canonical_and_legacy_cython(self):
        aot_digest = bytes(range(32))
        cython_digest = bytes(reversed(range(32)))
        aot = build_native_metadata_note('aot', 24, aot_digest)
        cython = build_native_metadata_note('cython', 24, cython_digest)
        self.assertEqual(len(aot), NATIVE_METADATA_NOTE_SIZE)
        self.assertEqual(len(cython), len(NATIVE_METADATA_NOTE_CYTHON_MAGIC) + 34)
        self.assertEqual(aot[:8], NATIVE_METADATA_NOTE_AOT_MAGIC)
        self.assertEqual(cython[:7], NATIVE_METADATA_NOTE_CYTHON_MAGIC)

        parsed_aot = parse_native_metadata_note(
            aot, expected_kind=SECTOR_KIND_AOT_METADATA,
            expected_api=24, expected_manifest_digest=aot_digest,
        )
        parsed_cython = parse_native_metadata_note(
            cython, expected_kind=SECTOR_KIND_CYTHON_METADATA,
            expected_api=24, expected_manifest_digest=cython_digest.hex(),
        )
        self.assertEqual(parsed_aot.kind, 'aot')
        self.assertFalse(parsed_aot.legacy)
        self.assertEqual(parsed_cython.kind, 'cython')
        self.assertFalse(parsed_cython.legacy)

        legacy = parse_native_metadata_note(
            aot, expected_kind='cython', expected_api=24,
        )
        self.assertTrue(legacy.legacy)
        with self.assertRaisesRegex(ValueError, 'kind mismatch'):
            parse_native_metadata_note(aot, expected_kind='cython', allow_legacy_cython=False)
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            parse_native_metadata_note(aot, expected_manifest_digest=b'X' * 32)

    def test_prefix_v4_sector_linkage_validates_notes_and_counts(self):
        aot_digest = b'A' * 32
        cython_digest = b'C' * 32
        aot = build_native_metadata_note('aot', 24, aot_digest)
        cython = build_native_metadata_note('cython', 24, cython_digest)
        prefix, parsed = _prefix_v4_fixture(aot_bytes=aot, cython_bytes=cython)
        _, variant, _, sector = _structural_graph_fixture()

        linkage = validate_native_prefix_v4_sector_linkage(
            parsed,
            sector,
            expected_target='win-x64-abi3',
            expected_profile='maximum',
            expected_variant_word=variant.word,
            expected_variant=variant,
            expected_layout_tag=variant.layout_tag,
            expected_api=24,
            expected_aot_manifest_digest=aot_digest,
            expected_cython_manifest_digest=cython_digest,
        )
        self.assertEqual(linkage.sector.aot_metadata_records, 1)
        self.assertEqual(linkage.sector.cython_metadata_records, 1)
        self.assertEqual(linkage.aot_metadata.manifest_digest, aot_digest)
        self.assertEqual(linkage.cython_metadata.manifest_digest, cython_digest)
        self.assertEqual(tuple(kind for kind, _ in linkage.metadata_notes), ('aot', 'cython'))

        parsed_from_bytes = validate_native_prefix_v4_sector_linkage(
            prefix, sector, b'T' * 32,
            expected_target='win-x64-abi3', expected_profile='maximum',
        )
        self.assertEqual(parsed_from_bytes.prefix.section_kinds, parsed.section_kinds)

    def test_prefix_v4_sector_linkage_keeps_legacy_low_level_payloads_opt_in(self):
        prefix, parsed = _prefix_v4_fixture(
            aot_bytes=b'aot payload', cython_bytes=b'cython payload',
        )
        _, _, _, sector = _structural_graph_fixture()
        with self.assertRaisesRegex(ValueError, 'invalid native metadata note'):
            validate_native_prefix_v4_sector_linkage(parsed, sector)
        linkage = validate_native_prefix_v4_sector_linkage(
            parsed, sector, allow_legacy_payloads=True,
        )
        self.assertIsNone(linkage.aot_metadata)
        self.assertIsNone(linkage.cython_metadata)

    def test_prefix_v4_sector_linkage_rejects_missing_optional_section(self):
        _, parsed = _prefix_v4_fixture()
        _, _, _, sector = _structural_graph_fixture()
        with self.assertRaisesRegex(ValueError, 'requires a Prefix V4 section'):
            validate_native_prefix_v4_sector_linkage(parsed, sector)

    def test_sgr3_metadata_kinds_have_counts_and_digest_sensitivity(self):
        _, _, _, sector = _structural_graph_fixture()
        fingerprint = parse_native_sector_structure(sector)
        self.assertEqual(fingerprint.version, 3)
        self.assertEqual(fingerprint.record_count, 5)
        self.assertEqual(fingerprint.kind_counts, ((0, 1), (1, 1), (2, 1), (3, 1), (4, 1)))
        self.assertEqual(fingerprint.metadata_records, 2)
        self.assertIsNotNone(fingerprint.aot_metadata_digest)
        self.assertIsNotNone(fingerprint.cython_metadata_digest)
        self.assertEqual(fingerprint.as_fingerprint_fields()['native_sector_version'], 3)

        _, _, _, changed_aot = _structural_graph_fixture(
            records=(
                (0, 0, b'main', b'module'),
                (1, 0, b'pkg\0resource', b'resource'),
                (2, 0, b'function-route', b'function-ir'),
                (3, 0, b'aot-meta', b'changed-aot-metadata'),
                (4, 0, b'cython-meta', b'cython-metadata'),
            ),
        )
        changed = parse_native_sector_structure(changed_aot)
        self.assertNotEqual(fingerprint.aot_metadata_digest, changed.aot_metadata_digest)
        self.assertNotEqual(fingerprint.record_digest, changed.record_digest)
        self.assertEqual(fingerprint.cython_metadata_digest, changed.cython_metadata_digest)

    def test_sgr3_metadata_flags_are_strict_in_builder_and_parser(self):
        target = resolve_native_target('win-x64-abi3')
        variant = derive_native_variant(target, 'adaptive', 42, 'metadata-flags')
        for kind in (SECTOR_KIND_AOT_METADATA, SECTOR_KIND_CYTHON_METADATA):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(ValueError, 'zero flags'):
                    seal_sector_graph(
                        ((kind, 1, b'metadata', b'payload'),),
                        b'F' * 32, target, 'adaptive', 42, variant,
                    )
        _, _, _, sector = _structural_graph_fixture()
        _, variant, _, _ = _structural_graph_fixture()
        record = next(
            item for item in _sgr3_record_sections(sector, variant)
            if item['kind'] == SECTOR_KIND_AOT_METADATA
        )
        mutated = bytearray(sector)
        mutated[record['flags_offset']] = 1
        with self.assertRaisesRegex(ValueError, 'invalid native Sector Graph record'):
            parse_native_sector_structure(bytes(mutated))

    def test_sgr3_structural_parser_rejects_trailing_and_zero_length_records(self):
        _, variant, _, sector = _structural_graph_fixture()
        with self.assertRaisesRegex(ValueError, 'trailing data'):
            parse_native_sector_structure(sector + b'x')
        record = _sgr3_record_sections(sector, variant)[0]
        mutated = bytearray(sector)
        size_offset = record['size_offset']
        mutated[size_offset:size_offset + 8] = (0).to_bytes(8, 'big')
        with self.assertRaisesRegex(ValueError, 'invalid native Sector Graph record'):
            parse_native_sector_structure(bytes(mutated))

    def test_sgr3_remains_the_default_and_matches_explicit_version(self):
        target = resolve_native_target('android-arm64-api24')
        variant = derive_native_variant(target, 'maximum', 83, 'sgr-default')
        records = ((0, 0, b'main', b'legacy-compatible-record'),)
        implicit = seal_sector_graph(
            records, b'V' * 32, target, 'maximum', 83, variant,
        )
        explicit = seal_sector_graph(
            records, b'V' * 32, target, 'maximum', 83, variant,
            graph_version=SGR3_VERSION,
        )
        self.assertEqual(implicit, explicit)
        self.assertTrue(implicit.startswith(SGR_MAGIC))
        self.assertEqual(parse_native_sector_structure(implicit).version, 3)

    def test_sgr4_is_deterministic_and_selects_smallest_record_codec(self):
        target = resolve_native_target('android-arm64-api24')
        variant = derive_native_variant(target, 'maximum', 84, 'sgr4-codecs')
        repetitive = b'native-record-' * 2048
        high_entropy = b''.join(
            hashlib.sha256(index.to_bytes(4, 'big')).digest()
            for index in range(128)
        )
        records = (
            (0, 0, b'repetitive', repetitive),
            (1, 0, b'high-entropy', high_entropy),
        )
        first = seal_sector_graph(
            records, b'W' * 32, target, 'maximum', 84, variant,
            graph_version=SGR4_VERSION,
        )
        repeated = seal_sector_graph(
            records, b'W' * 32, target, 'maximum', 84, variant,
            graph_version=SGR4_VERSION,
        )
        self.assertEqual(first, repeated)
        self.assertTrue(first.startswith(SGR4_MAGIC))
        fingerprint = parse_native_sector_structure(first)
        self.assertEqual(fingerprint.version, 4)
        self.assertEqual(fingerprint.record_count, 2)
        physical = _sgr4_record_sections(first)
        self.assertEqual(
            tuple(record['codec'] for record in physical),
            (CODEC_DEFLATE_RAW, CODEC_STORE),
        )
        self.assertLess(physical[0]['packed_size'], physical[0]['raw_size'])
        self.assertEqual(physical[1]['packed_size'], physical[1]['raw_size'])
        for record, plain in zip(physical, (repetitive, high_entropy)):
            self.assertEqual(record['reserved'], 0)
            self.assertEqual(record['raw_size'], len(plain))
            self.assertEqual(record['raw_sha256'], hashlib.sha256(plain).digest())

    def test_sgr4_selects_lzma_for_repetitive_structured_records(self):
        target = resolve_native_target('android-arm64-api24')
        variant = derive_native_variant(target, 'maximum', 86, 'sgr4-lzma')
        plain = b'route-only-record\0' * 10_000
        sector = seal_sector_graph(
            ((0, 0, b'main', plain),),
            b'L' * 32, target, 'maximum', 86, variant,
            graph_version=SGR4_VERSION,
        )
        record = _sgr4_record_sections(sector)[0]
        self.assertEqual(record['codec'], CODEC_LZMA)
        self.assertLess(record['packed_size'], record['raw_size'])
        self.assertEqual(record['raw_sha256'], hashlib.sha256(plain).digest())

    def test_sgr4_parser_rejects_invalid_codec_and_size_metadata(self):
        target = resolve_native_target('android-arm64-api24')
        variant = derive_native_variant(target, 'adaptive', 85, 'sgr4-invalid')
        sector = seal_sector_graph(
            ((0, 0, b'main', b'X' * 4096),),
            b'X' * 32, target, 'adaptive', 85, variant,
            graph_version=SGR4_VERSION,
        )
        record = _sgr4_record_sections(sector)[0]

        invalid_codec = bytearray(sector)
        invalid_codec[record['codec_offset']] = 0xFF
        with self.assertRaisesRegex(ValueError, 'v4 record metadata'):
            parse_native_sector_structure(bytes(invalid_codec))

        invalid_reserved = bytearray(sector)
        invalid_reserved[record['reserved_offset']] = 1
        with self.assertRaisesRegex(ValueError, 'v4 record metadata'):
            parse_native_sector_structure(bytes(invalid_reserved))

        invalid_packed_size = bytearray(sector)
        invalid_packed_size[record['packed_size_offset']:
                            record['packed_size_offset'] + 8] = (0).to_bytes(8, 'big')
        with self.assertRaisesRegex(ValueError, 'native Sector Graph record'):
            parse_native_sector_structure(bytes(invalid_packed_size))

        changed_sha = bytearray(sector)
        changed_sha[record['raw_sha256_offset']] ^= 0x5A
        self.assertNotEqual(
            parse_native_sector_structure(sector).record_digest,
            parse_native_sector_structure(bytes(changed_sha)).record_digest,
        )

    def test_android_reader_build_links_raw_deflate_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ndk = root / 'ndk'
            clang = (
                ndk / 'toolchains' / 'llvm' / 'prebuilt' /
                'windows-x86_64' / 'bin' / 'clang.exe'
            )
            clang.parent.mkdir(parents=True)
            clang.write_bytes(b'clang fixture')
            (clang.parent / 'llvm-strip.exe').write_bytes(b'strip fixture')
            output = root / 'reader.so'
            sources = (root / 'reader.c', root / 'sha.c')
            for source in sources:
                source.write_text('int value;\n', encoding='ascii')
            with mock.patch.dict(
                os.environ,
                {'ANDROID_NDK_HOME': str(ndk), 'ANDROID_NDK_ROOT': ''},
            ), mock.patch.object(_native_sector_module, '_run') as run, \
                 mock.patch.object(
                     _native_sector_module,
                     '_audit_android_runtime_elf',
                     return_value=mock.sentinel.inspection,
                 ) as audit:
                result = _native_sector_module._build_android_so(
                    output, sources, root, root, root, root,
                    family='sector',
                )
            self.assertIs(result, mock.sentinel.inspection)
            self.assertEqual(audit.call_args.args[1], _native_sector_module.ANDROID_SECTOR_ABI_EXPORTS)
            command = run.call_args_list[0].args[0]
            self.assertEqual(command[-1], '-lz')
            self.assertLess(command.index(str(sources[-1])), command.index('-lz'))
            self.assertIn('-fvisibility=hidden', command)
            self.assertIn('-fstack-protector-strong', command)
            self.assertIn('-D_FORTIFY_SOURCE=2', command)
            self.assertIn('-fno-ident', command)
            self.assertIn('-Wl,-z,relro', command)
            self.assertIn('-Wl,-z,now', command)
            self.assertIn('-Wl,-z,noexecstack', command)
            self.assertIn('-Wl,--gc-sections', command)
            self.assertIn('-Wl,--strip-all', command)
            version_argument = next(
                (
                    item for item in command
                    if item.startswith('-Wl,--version-script=')
                ),
            )
            version_script = Path(version_argument.split('=', 1)[1])
            version_text = version_script.read_text(encoding='ascii')
            self.assertIn('  local:\n    *;', version_text)
            self.assertEqual(
                {
                    line.strip().rstrip(';')
                    for line in version_text.splitlines()
                    if line.startswith('    pyo_android_')
                },
                set(_native_sector_module.ANDROID_SECTOR_ABI_EXPORTS),
            )
            self.assertEqual(
                tuple(run.call_args_list[1].args[0][1:3]),
                ('--strip-all', '--remove-section=.comment'),
            )

    def test_android_gate_version_script_exposes_only_gate_abi(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ndk = root / 'ndk'
            clang = (
                ndk / 'toolchains' / 'llvm' / 'prebuilt' /
                'windows-x86_64' / 'bin' / 'clang.exe'
            )
            clang.parent.mkdir(parents=True)
            clang.write_bytes(b'clang fixture')
            (clang.parent / 'llvm-strip.exe').write_bytes(b'strip fixture')
            output = root / 'gate.so'
            source = root / 'fixture.c'
            source.write_text('int value;\n', encoding='ascii')
            with mock.patch.dict(
                os.environ,
                {'ANDROID_NDK_HOME': str(ndk), 'ANDROID_NDK_ROOT': ''},
            ), mock.patch.object(_native_sector_module, '_run') as run, \
                 mock.patch.object(
                     _native_sector_module,
                     '_audit_android_runtime_elf',
                     return_value=mock.sentinel.inspection,
                 ) as audit:
                _native_sector_module._build_android_so(
                    output, (source,), root, root, root, root,
                    family='stage0',
                )
            self.assertEqual(audit.call_args.args[1], _native_sector_module.ANDROID_STAGE0_ABI_EXPORTS)
            command = run.call_args_list[0].args[0]
            version_argument = next(
                (
                    item for item in command
                    if item.startswith('-Wl,--version-script=')
                ),
            )
            version_text = Path(
                version_argument.split('=', 1)[1],
            ).read_text(encoding='ascii')
            self.assertEqual(
                {
                    line.strip().rstrip(';')
                    for line in version_text.splitlines()
                    if line.startswith('    pyo_android_')
                },
                set(_native_sector_module.ANDROID_STAGE0_ABI_EXPORTS),
            )

    def test_android_runtime_elf_audit_report_is_bound_and_path_free(self):
        target = resolve_native_target('android-arm64-api24')
        variant = derive_native_variant(target, 'maximum', 87, 'runtime-audit')
        stage0 = b'android-stage0-audit-image'
        sector = b'android-sector-audit-image'

        def audit(image, exports):
            return _native_sector_module.NativeAndroidElfAudit(
                sha256=hashlib.sha256(image).hexdigest(),
                size=len(image),
                elf_type=3,
                machine=183,
                needed_libraries=('libc.so',),
                exports=exports,
                sections=('', '.dynsym', '.text'),
                debug_sections=(),
                has_relro=True,
                bind_now=True,
                non_executable_stack=True,
                api_level=None,
            )

        reader = NativeReaderBuild(
            stage0=stage0,
            main_reader=sector,
            variant_word=variant.word,
            variant=variant,
            target=target,
            profile='maximum',
            stage0_elf_audit=audit(
                stage0, _native_sector_module.ANDROID_STAGE0_ABI_EXPORTS,
            ),
            main_reader_elf_audit=audit(
                sector, _native_sector_module.ANDROID_SECTOR_ABI_EXPORTS,
            ),
        )
        report = _project_module._native_runtime_images_report(reader)
        self.assertEqual(set(report), {'stage0', 'sector'})
        self.assertEqual(
            report['stage0']['sha256'], hashlib.sha256(stage0).hexdigest(),
        )
        self.assertEqual(report['stage0']['size'], len(stage0))
        self.assertEqual(
            report['sector']['exports'],
            list(_native_sector_module.ANDROID_SECTOR_ABI_EXPORTS),
        )
        self.assertTrue(report['sector']['has_relro'])
        self.assertNotIn('path', report['stage0'])
        json.dumps(report, sort_keys=True)

        replaced = _native_sector_module.NativeReaderBuild(
            **{
                **reader.__dict__,
                'stage0': b'changed-stage0-image',
            },
        )
        with self.assertRaisesRegex(RuntimeError, 'stage0 ELF audit'):
            _project_module._native_runtime_images_report(replaced)

    def test_non_android_runtime_elf_report_is_empty(self):
        target, variant, reader, _ = _structural_graph_fixture()
        self.assertEqual(target.name, 'win-x64-abi3')
        self.assertEqual(variant.word, reader.variant_word)
        self.assertEqual(_project_module._native_runtime_images_report(reader), {})

    def test_v2_and_v3_prefix_paths_remain_available(self):
        target, variant, reader, sector = _structural_graph_fixture(
            records=((0, 0, b'main', b'module'),), seed=42, variant_id='legacy-prefix',
        )
        prefix_v3 = build_native_prefix(reader, sector, b'T' * 32, 42)
        self.assertTrue(prefix_v3.startswith(NATIVE_PREFIX_MAGIC_V3))
        loader_source = _native_project_loader(
            target=target,
            profile='maximum',
            variant_word=variant.word,
            entry_name='legacy_prefix',
            entry_flags=0,
            project_token=b'T' * 32,
            required_handoff_slot='_legacy_token',
            bind_seal=False,
            seed=42,
            domain=0x4E4154495645,
        )
        self.assertIn(repr(b'PYO_NATIVE_V2\0'), loader_source)
        self.assertIn(repr(b'PYO_NATIVE_V3\0'), loader_source)

    def test_runtime_prefix_v4_parses_and_returns_optional_elf_sections(self):
        target = resolve_native_target('android-arm64-api24')
        variant = derive_native_variant(target, 'maximum', 73, 'runtime-v4')
        sector = seal_sector_graph(
            ((0, 0, b'main', b'module'),),
            b'T' * 32, target, 'maximum', 73, variant,
        )
        reader = NativeReaderBuild(
            stage0=b'stage0-image',
            main_reader=b'main-reader-image',
            variant_word=variant.word,
            variant=variant,
            target=target,
            profile='maximum',
        )
        elf = (
            b'\x7fELF' + bytes((2, 1, 1, 0)) +
            (3).to_bytes(2, 'little') + (183).to_bytes(2, 'little') +
            b'android-aot-runtime-fixture'
        )
        prefix = build_native_prefix_v4(
            reader, sector, b'T' * 32, 73,
            aot_bytes=elf, cython_bytes=elf,
        )
        original_randomizer = _project_module._randomize_runtime_source
        _project_module._randomize_runtime_source = lambda source, seed, domain: source
        try:
            source = _native_project_loader(
                target=target,
                profile='maximum',
                variant_word=variant.word,
                entry_name='runtime_v4',
                entry_flags=0,
                project_token=b'T' * 32,
                required_handoff_slot='_runtime_token',
                bind_seal=False,
                seed=73,
                domain=0x4E4154495645,
            )
        finally:
            _project_module._randomize_runtime_source = original_randomizer
        self.assertIn('_pz_aot_path', source)
        self.assertIn('_pz_cython_path', source)
        self.assertIn('_pz_atexit.register(_pz_cleanup)', source)
        self.assertIn('_pz_ctypes.CDLL(_pz_stage0_path)', source)
        self.assertNotIn('_pz_ctypes.CDLL(_pz_reader_path)', source)
        self.assertNotIn('_pz_ctypes.CDLL(_pz_aot_path)', source)
        self.assertNotIn('_pz_ctypes.CDLL(_pz_cython_path)', source)
        self.assertIn('pyo_android_gate_open', source)
        tree = ast.parse(source)
        wanted = {'_pz_read_range', '_pz_unpack', '_pz_find_magic', '_pz_prefix'}
        functions = {
            node.name: node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        }
        self.assertEqual(set(functions), wanted)
        namespace = {
            '_pz_target': target.code,
            '_pz_profile': NATIVE_PROFILES['maximum'],
            '_pz_variant': variant.word,
            '_pz_magic_values': (
                NATIVE_PREFIX_MAGIC_V2, NATIVE_PREFIX_MAGIC_V3, NATIVE_PREFIX_MAGIC_V4,
            ),
            '_pz_token': b'T' * 32,
            '_pz_target_branch': 'android',
            '_pz_struct': struct,
            '_pz_hashlib': hashlib,
            '_pz_hmac': __import__('hmac'),
            '_pz_os': os,
            '_pz_zlib': __import__('zlib'),
            '_pz_lzma': __import__('lzma'),
        }
        def fail(_reason=None):
            raise RuntimeError(_reason or 'runtime Prefix V4 parse failed')
        namespace['_pz_fail'] = fail
        module = ast.Module(
            body=[functions[name] for name in (
                '_pz_read_range', '_pz_unpack', '_pz_find_magic', '_pz_prefix',
            )],
            type_ignores=[],
        )
        ast.fix_missing_locations(module)
        exec(compile(module, '<runtime-prefix-v4-test>', 'exec'), namespace, namespace)
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'release.bin'
            archive.write_bytes(b'archive-prefix' + prefix + b'archive-tail')
            parsed = namespace['_pz_prefix'](str(archive))
        # The shared loader tuple gained the final V5 metadata slot. Legacy
        # V4 parsing leaves that slot empty while preserving its payload shape.
        self.assertEqual(len(parsed), 19)
        self.assertEqual(parsed[1], reader.stage0)
        self.assertTrue(parsed[11])
        self.assertEqual(parsed[12], sector)
        self.assertEqual(parsed[14], elf)
        self.assertEqual(parsed[15], elf)
        self.assertEqual(parsed[16], hashlib.blake2s(elf, digest_size=32).digest())
        self.assertEqual(parsed[17], parsed[16])
        self.assertIsNone(parsed[18])

class TestNativeTargetCli(unittest.TestCase):
    def test_native_target_rejects_unsupported_non_zip_outer_shape_before_building(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'release.py'
            cases = (
                ((), 'requires -z, --layers zip,...'),
                (('--layers', 'marshal,zip,zip'), 'outermost layer'),
            )
            for arguments, expected_error in cases:
                with self.subTest(arguments=arguments):
                    completed = subprocess.run(
                        [
                            str(_PYTHON), str(_ROOT / 'obfuscator.py'), str(_INPUT),
                            '-o', str(output), '--native-target', 'win-x64-abi3',
                            '--no-secret-audit', *arguments,
                        ],
                        cwd=str(_ROOT),
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=30,
                    )
                    self.assertEqual(completed.returncode, 2)
                    self.assertIn(expected_error, completed.stderr)
                    self.assertFalse(output.exists())

class TestNativeCryptoVector(unittest.TestCase):
    def test_xchacha20_poly1305_vector_matches_monocypher(self):
        key = bytes(range(32))
        nonce = bytes(range(24))
        ad = b'ad-check\0data'
        plain = b'authenticated native interop payload' * 3
        cipher, tag = xchacha20_poly1305_seal(key, nonce, ad, plain)
        self.assertEqual(
            cipher.hex(),
            'ffb77b17f5bcf9c7502552abaf72c6893f2e5ec0ddbf739f1a6850c61ddd9420'
            '3269d78020127d0cb0fbda30ac402707159a8c38331d8d7c27f2fd49ea952b84'
            '92509eca64f605e14d2a52a93e0b7dcb3a6168ffd72553f822f94b1291781d380'
            'b761a3c376011b289625cb3',
        )
        self.assertEqual(tag.hex(), '98718489f87efadb82342a134cb837fa')

class TestNativeVariants(unittest.TestCase):
    def test_native_function_record_flags_are_strict(self):
        target = resolve_native_target('win-x64-abi3')
        variant = derive_native_variant(target, 'adaptive', 42, 'kind2-flags')
        with self.assertRaisesRegex(ValueError, 'zero flags'):
            seal_sector_graph(
                ((2, 1, b'function-route', b'ir'),),
                b'F' * 32,
                target,
                'adaptive',
                42,
                variant,
            )

    def test_variant_witness_uses_uint32_rotation_before_wraparound(self):
        target = resolve_native_target('win-x64-abi3')
        variant = derive_native_variant(
            target, 'maximum', 73, 'sgr3-direct-reader',
        )
        self.assertEqual(variant.witness_family, 2)
        self.assertEqual(
            _variant_witness(
                variant, variant.word,
                0x43414433 ^ 7 ^ 1,
            ),
            0x29651A1E,
        )

    def test_native_bootstrap_hides_entry_route_and_defers_catalog_listings(self):

        source = _native_project_loader(
            target=resolve_native_target('win-x64-abi3'),
            profile='maximum',
            variant_word=0x42C0FFEE,
            entry_name='native_sector_smoke_input',
            entry_flags=2,
            project_token=b'K' * 32,
            required_handoff_slot='_native_test_token',
            bind_seal=True,
            seed=42,
            domain=0x4E4154495645,
        )
        self.assertNotIn('native_sector_smoke_input', source)
        tree = ast.parse(source)
        top_level_listing_calls = []
        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            top_level_listing_calls.extend(
                node for node in ast.walk(statement)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == 'listing'
            )
        self.assertFalse(top_level_listing_calls)

    def test_native_loader_bridge_uses_canonical_v2_bigint_zero(self):
        encode_arguments, decode_result = _native_loader_bridge_functions()
        encoded = encode_arguments((0,), 2)
        self.assertEqual(encoded[:12], b'PYOARG2\0\0\x02\0\x01')
        self.assertEqual(encoded[12:20], b'\x02\0\0\0\0\0\0\x02')
        self.assertEqual(encoded[20:], b'\0\0')

        def result(payload):
            return (
                b'PYORES2\0' + struct.pack('>HH', 2, 0) +
                b'\x02\0\0\0' + struct.pack('>I', len(payload)) + payload
            )

        self.assertEqual(decode_result(result(b'\0\0')), 0)
        for value, payload in (
            (1, b'\0\1'),
            (-1, b'\1\1'),
            (256, b'\0\1\0'),
            (-257, b'\1\1\1'),
        ):
            with self.subTest(value=value):
                self.assertEqual(encode_arguments((value,), 2)[20:], payload)
                self.assertEqual(decode_result(result(payload)), value)
        for value in (0, -7, (1 << 63) - 1, -(1 << 63)):
            with self.subTest(v1_value=value):
                v1 = encode_arguments((value,), 1)
                self.assertEqual(v1[:12], b'PYOARG1\0\0\x01\0\x01')
                self.assertEqual(v1[12:16], b'\x02\0\0\0')
                self.assertEqual(v1[16:20], b'\0\0\0\x08')
                self.assertEqual(v1[20:], struct.pack('>q', value))
                v1_result = (
                    b'PYORES1\0' + struct.pack('>HH', 1, 0) +
                    b'\x02\0\0\0' + struct.pack('>I', 8) +
                    struct.pack('>q', value)
                )
                self.assertEqual(decode_result(v1_result), value)
        for malformed in (
            b'\0', b'\1\0', b'\0\0\1', b'\1\0\1', b'\0\0\0', b'\1\0\0',
        ):
            with self.subTest(payload=malformed):
                with self.assertRaises(RuntimeError):
                    decode_result(result(malformed))

    def test_variant_is_reproducible_and_changes_real_graph_bytes(self):
        target = resolve_native_target('win-x64-abi3')
        first = derive_native_variant(target, 'maximum', 42, 'release-42')
        repeated = derive_native_variant(target, 'maximum', 42, 'release-42')
        changed_seed = derive_native_variant(target, 'maximum', 43, 'release-42')
        changed_id = derive_native_variant(target, 'maximum', 42, 'release-43')
        self.assertEqual(first, repeated)
        self.assertNotEqual(first, changed_seed)
        self.assertNotEqual(first, changed_id)
        records = ((0, 0, b'main', b'real payload'),)
        sealed_first = seal_sector_graph(
            records, b'K' * 32, target, 'maximum', 42, first,
        )
        sealed_repeated = seal_sector_graph(
            records, b'K' * 32, target, 'maximum', 42, repeated,
        )
        sealed_changed = seal_sector_graph(
            records, b'K' * 32, target, 'maximum', 42, changed_id,
        )
        self.assertEqual(sealed_first, sealed_repeated)
        self.assertNotEqual(sealed_first, sealed_changed)
        self.assertNotEqual(first.word, changed_id.word)

    def test_sgr3_catalog_is_nonempty_route_sharded_and_deterministic(self):
        target = resolve_native_target('win-x64-abi3')
        token = b'S' * 32
        variant = derive_native_variant(target, 'maximum', 73, 'sgr3-layout')
        records = tuple(
            (
                index & 1,
                1 if index & 1 else (2 if index == 0 else 0),
                ('record-{:02d}'.format(index)).encode('ascii'),
                ('payload-{:02d}'.format(index)).encode('ascii'),
            )
            for index in range(12)
        )
        first = seal_sector_graph(
            records, token, target, 'maximum', 73, variant,
        )
        repeated = seal_sector_graph(
            records, token, target, 'maximum', 73, variant,
        )
        self.assertEqual(first, repeated)
        sections = _sgr3_sections(first)
        self.assertEqual(sections['version'], 3)
        self.assertEqual(sections['count'], len(records))
        self.assertGreaterEqual(sections['shard_count'], 4)
        self.assertLessEqual(sections['shard_count'], 8)
        self.assertEqual(
            [descriptor['index'] for descriptor in sections['descriptors']],
            list(range(sections['shard_count'])),
        )
        self.assertTrue(all(
            descriptor['entry_count'] > 0
            for descriptor in sections['descriptors']
        ))
        self.assertEqual(
            sum(descriptor['entry_count'] for descriptor in sections['descriptors']),
            len(records),
        )
        self.assertEqual(
            sum(descriptor['cipher_size'] for descriptor in sections['descriptors']),
            sections['catalog_size'],
        )
        physical = sorted(
            sections['descriptors'], key=lambda descriptor: descriptor['cipher_offset'],
        )
        cursor = SGR_HEADER_SIZE + sections['descriptor_size']
        for descriptor in physical:
            self.assertEqual(descriptor['cipher_offset'], cursor)
            cursor += descriptor['cipher_size']
        master = _master(
            token, sections['target'], sections['profile'],
            sections['marker'], variant,
        )
        routed_counts = [0] * sections['shard_count']
        for kind, _, name, _ in records:
            route = _route(master, kind, name, variant)
            shard_index = _catalog_shard_index(
                master, sections['route_salt'], route,
                sections['shard_count'], variant,
            )
            routed_counts[shard_index] += 1
            self.assertNotIn(name, first)
        self.assertEqual(
            routed_counts,
            [descriptor['entry_count'] for descriptor in sections['descriptors']],
        )

    def test_llvm_manifest_is_pinned_and_rejects_source_selection(self):
        target = resolve_native_target('win-x64-abi3')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            compiler = Path(sys.executable).resolve()
            compiler_hash = hashlib.sha256(compiler.read_bytes()).hexdigest()
            manifest = root / 'toolchain.json'
            manifest.write_text(json.dumps({
                'compiler': str(compiler),
                'compiler_sha256': compiler_hash,
                'version_text': sys.version.split()[0],
                'targets': ['win-x64-abi3'],
                'target_flags': ['-O2'],
                'pass_flags': ['-mllvm', '-fla'],
            }), encoding='utf-8')

            with self.assertRaises(RuntimeError):
                validate_llvm_toolchain(manifest, target)
            manifest.write_text(json.dumps({
                'compiler': str(compiler),
                'compiler_sha256': compiler_hash,
                'version_text': sys.version.split()[0],
                'targets': ['win-x64-abi3'],
                'target_flags': ['-O2'],
                'pass_flags': ['-mllvm', '-fla'],
                'sources': ['sector_core.c'],
            }), encoding='utf-8')
            with self.assertRaises(RuntimeError):
                validate_llvm_toolchain(manifest, target)

    def test_llvm_backend_requires_an_explicit_manifest(self):
        with self.assertRaisesRegex(RuntimeError, 'requires --llvm-toolchain'):
            build_native_reader(
                resolve_native_target('win-x64-abi3'), 'adaptive', 42,
                backend='llvm',
            )

    def test_family_zero_witness_uses_uint32_addition_before_rotation(self):

        target = resolve_native_target('win-x64-abi3')
        variant = next(
            derive_native_variant(target, 'maximum', seed, 'release-42')
            for seed in range(1, 256)
            if derive_native_variant(target, 'maximum', seed, 'release-42').witness_family == 0
        )
        salt = 0x43415543
        summed = (
            (variant.word ^ variant.witness_a) + (salt ^ variant.witness_b)
        ) & 0xFFFFFFFF
        expected = _rotl_word(summed, (variant.witness_c ^ salt) & 31) ^ variant.witness_d
        self.assertEqual(
            _variant_witness(variant, variant.word, salt),
            expected & 0xFFFFFFFF,
        )

class TestNativeZipFacade(unittest.TestCase):
    @staticmethod
    def _fixture(bind_seal=True):
        layers = ('zip', 'marshal', 'zip')
        slots = ('_outer_handoff', '_marshal_handoff', '_project_handoff')
        plan = prepare_native_zip_facade(
            layers=layers,
            handoff_slots=slots,
            seed=42,
            profile='maximum',
            domain=0x4E41544956454641,
            target_code=1,
            profile_code=2,
            variant_word=0x42C0FFEE,
            zip_dialects={
                0: ('cursor-chain', 'sequential'),
                2: ('keyed-bucket', 'shuffled-tlv'),
            },
        )
        loader = (
            "assert globals().pop('_project_handoff') == {!r}\n"
            "print('native-facade:ok')\n"
        ).format(plan.project_token)
        release, stats = build_native_zip_facade(
            plan,
            b'authenticated-native-prefix-fixture',
            loader,
            bind_seal=bind_seal,
            seed=42,
        )
        return plan, release, stats

    def test_facade_is_deterministic_and_has_no_complete_child_archive(self):
        first_plan, first, stats = self._fixture()
        second_plan, second, _ = self._fixture()
        self.assertEqual(first_plan, second_plan)
        self.assertEqual(first, second)
        self.assertEqual(stats.raw_ledger_layout, 'native-handoff-chain')
        self.assertEqual(stats.raw_ledger_records, 3)
        self.assertEqual(stats.decoy_records, 0)
        self.assertNotIn(b'__PYOBF_ARCHIVE__', first)
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(first)))
        with zipfile.ZipFile(io.BytesIO(first), 'r') as archive:
            names = archive.namelist()
            self.assertEqual(names[0], '__main__.py')
            self.assertEqual(len(names), 1 + stats.facade_anchors)
            bootstrap = archive.read('__main__.py')
            compile(bootstrap.decode('utf-8'), '<native-zip-bootstrap>', 'exec')
            self.assertNotIn(b'__PYOBF_ARCHIVE__', bootstrap)
            self.assertNotIn(b'marshal.loads', bootstrap)
            tree = ast.parse(bootstrap.decode('utf-8'))
            embedded_archives = [
                node.value for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, bytes)
                and node.value.startswith(b'PK\x03\x04')
            ]
            self.assertFalse(embedded_archives)
            for name in names[1:]:
                self.assertFalse(archive.read(name).startswith(b'PK\x03\x04'))

    def test_facade_executes_and_tampering_fails_before_business_output(self):
        plan, release, _ = self._fixture(bind_seal=False)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / 'native-facade.py'
            original.write_bytes(release)
            completed = _run_release(original)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout, 'native-facade:ok\n')

            with zipfile.ZipFile(io.BytesIO(release), 'r') as archive:
                anchor = archive.getinfo(archive.namelist()[1])
                anchor_data = (
                    anchor.header_offset + 30 + len(anchor.filename.encode('utf-8')) +
                    len(anchor.extra)
                )
            capsule = release.index(plan.capsule_marker)
            raw_prefix = capsule + 16 + 20 + 16 + 32 + 32 + len(plan.descriptor_blob) + 16
            mutations = {
                'anchor': anchor_data + 24,
                'capsule': capsule + 40,
                'raw-prefix': raw_prefix + 4,
            }
            for name, offset in mutations.items():
                with self.subTest(section=name):
                    path = root / '{}.py'.format(name)
                    path.write_bytes(_flipped(release, offset))
                    failed = _run_release(path)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertEqual(failed.stdout, '')
                    self.assertEqual(failed.stderr.rstrip().splitlines()[-1], 'RuntimeError')

@unittest.skipUnless(sys.platform == 'win32', 'Windows native target needs Windows')
class TestNativeSectorWindows(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        logger = get_logger(verbose=False)
        common = dict(
            entry_path=_INPUT,
            layers=('zip',),
            seed=42,
            profile='adaptive',
            logger=logger,
            native_target='win-x64-abi3',
        )
        try:
            cls.bound_first = build_layered_output(**common)
            cls.bound_second = build_layered_output(**common)
            cls.unbound = build_layered_output(**common, bind_seal=False)
            maximum_common = dict(common)
            maximum_common['profile'] = 'maximum'
            cls.maximum = build_layered_output(
                **maximum_common,
                variant_id='native-maximum-regression',
            )
            cls.direct_token = b'R' * 32
            cls.direct_reader = build_native_reader(
                resolve_native_target('win-x64-abi3'), 'maximum', 73,
                variant_id='sgr3-direct-reader',
            )
            cls.direct_graph = seal_sector_graph(
                (
                    (0, 2, b'main', b'module-main'),
                    (0, 1, b'pkg', b'module-package'),
                    (1, 0, b'pkg\0alpha.txt', b'alpha'),
                    (1, 0, b'pkg\0dir/one.txt', b'one'),
                    (1, 0, b'pkg\0dir/two.txt', b'two'),
                    (1, 0, b'pkg\0both', b'both-file'),
                    (1, 0, b'pkg\0both/child.txt', b'both-child'),
                    (1, 0, b'pkg\0zeta.bin', b'zeta'),
                ),
                cls.direct_token,
                resolve_native_target('win-x64-abi3'),
                'maximum',
                73,
                cls.direct_reader.variant,
            )
            cls.direct_metadata_graph = seal_sector_graph(
                (
                    (0, 0, b'main', b'module-main'),
                    (1, 0, b'pkg\0resource', b'resource'),
                    (2, 0, b'function-route', b'function-ir'),
                    (SECTOR_KIND_AOT_METADATA, 0, b'aot-meta', b'aot-payload'),
                    (SECTOR_KIND_CYTHON_METADATA, 0, b'cython-meta', b'cython-payload'),
                ),
                cls.direct_token,
                resolve_native_target('win-x64-abi3'),
                'maximum',
                73,
                cls.direct_reader.variant,
            )
            cls.ir_lowering = lower_native_functions(
                '''
import hashlib
import hmac

def zero() -> str:
    return "zero"

def boolean(left: bool, right: bool) -> bool:
    return left and not right

def integer(left: int, right: int) -> int:
    return left * 3 + right // 2

def text(left: str, right: str) -> str:
    return left or right

def raw(left: bytes, right: bytes) -> bytes:
    return left and left + right

def conditional(flag: bool, left: str, right: str) -> str:
    return left if flag else right

def overflow(value: int) -> int:
    return value + 1

def shift(value: int, count: int) -> int:
    return value << count

def repeat_text(value: str, count: int) -> str:
    return value * count

def repeat_bytes(value: bytes, count: int) -> bytes:
    return value * count

def zero_shift(count: int) -> int:
    return 0 << count

def ranges(limit: int) -> int:
    total = 0
    for item in range(limit, -3, -1):
        if item == 2:
            continue
        if item == 0:
            break
        total += item
    else:
        total += 100
    return total

def sum_range(limit: int) -> int:
    total = 0
    for item in range(limit):
        total += item
    return total

def countdown(limit: int) -> int:
    total = 0
    while limit > 0:
        total += limit
        limit -= 1
    else:
        total += 1
    return total

def nested(limit: int) -> int:
    total = 0
    for outer in range(limit):
        inner = 0
        while inner < limit:
            if inner == outer:
                inner += 1
                continue
            total += outer + inner
            inner += 1
        else:
            total += 1
    return total

def digest(raw: bytes) -> bytes:
    return hashlib.blake2s(raw, digest_size=32).digest()

def digest_keyed(raw: bytes, key: bytes) -> bytes:
    return hashlib.blake2s(raw, key=key, digest_size=32).digest()

def compare(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)

def decode(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=False)

def encode(value: int) -> bytes:
    return value.to_bytes(4, "big", signed=False)
''',
                filename=Path('native_ir_direct.py'),
                module_name='native_ir_direct',
                seed=73,
                variant_id='sgr3-direct-reader',
            )
            cls.ir_routes = {
                record.function: record.route_name
                for record in cls.ir_lowering.records
            }
            cls.ir_graph = seal_sector_graph(
                tuple(
                    (2, 0, record.route_name, record.ir)
                    for record in cls.ir_lowering.records
                ),
                cls.direct_token,
                resolve_native_target('win-x64-abi3'),
                'maximum',
                73,
                cls.direct_reader.variant,
            )
            cls.module_ticket = b'P' * 32
            cls.bound_ir_graph = seal_sector_graph(
                tuple(
                    (
                        2,
                        0,
                        record.route_name,
                        _pyofnc2_envelope(
                            cls.module_ticket, record.route_name, record.ir,
                        ),
                    )
                    for record in cls.ir_lowering.records
                ),
                cls.direct_token,
                resolve_native_target('win-x64-abi3'),
                'maximum',
                73,
                cls.direct_reader.variant,
            )
            cls.bound_route_mismatch_graph = seal_sector_graph(
                tuple(
                    (
                        2,
                        0,
                        record.route_name,
                        _pyofnc2_envelope(
                            cls.module_ticket,
                            cls.ir_routes['boolean'] if record.function == 'zero'
                            else record.route_name,
                            record.ir,
                        ),
                    )
                    for record in cls.ir_lowering.records
                ),
                cls.direct_token,
                resolve_native_target('win-x64-abi3'),
                'maximum',
                73,
                cls.direct_reader.variant,
            )
            compare_ir = next(
                record.ir for record in cls.ir_lowering.records
                if record.function == 'compare'
            )
            legacy_step_metadata_ir = bytearray(compare_ir)
            # The v2 header's max_steps field starts at byte 36.  It remains
            # authenticated compatibility metadata, but no longer selects a
            # runtime work limit in V5.
            legacy_step_metadata_ir[36:40] = (10).to_bytes(4, 'big')
            cls.bound_legacy_step_metadata_graph = seal_sector_graph(
                ((
                    2, 0, cls.ir_routes['compare'],
                    _pyofnc2_envelope(
                        cls.module_ticket, cls.ir_routes['compare'], bytes(legacy_step_metadata_ir),
                    ),
                ),),
                cls.direct_token,
                resolve_native_target('win-x64-abi3'),
                'maximum',
                73,
                cls.direct_reader.variant,
            )
            zero_ir = next(
                record.ir for record in cls.ir_lowering.records
                if record.function == 'zero'
            )
            conditional_ir = next(
                record.ir for record in cls.ir_lowering.records
                if record.function == 'conditional'
            )
            instruction = _instruction_offset(zero_ir)
            jump_instruction = _instruction_offset(conditional_ir)
            while conditional_ir[jump_instruction] != OP_POP_JUMP_IF_FALSE:
                jump_instruction += 8
            malformed = {}
            mutation = bytearray(zero_ir)
            mutation[0] ^= 0x20
            malformed['magic'] = bytes(mutation)
            mutation = bytearray(zero_ir)
            mutation[9] ^= 0x01
            malformed['version'] = bytes(mutation)
            mutation = bytearray(zero_ir)
            mutation[instruction] = 0xff
            malformed['opcode'] = bytes(mutation)
            mutation = bytearray(zero_ir)
            mutation[instruction + 1] = 1
            malformed['instruction-reserved'] = bytes(mutation)
            mutation = bytearray(zero_ir)
            mutation[instruction + 4:instruction + 8] = (0xffffffff).to_bytes(4, 'big')
            malformed['operand'] = bytes(mutation)
            mutation = bytearray(conditional_ir)
            mutation[jump_instruction + 4:jump_instruction + 8] = (
                (jump_instruction - _instruction_offset(conditional_ir)) // 8
            ).to_bytes(4, 'big')
            malformed['jump'] = bytes(mutation)
            malformed['trailing'] = zero_ir + b'\0'
            cls.malformed_routes = {
                name: hashlib.blake2s(
                    b'native-ir-malformed\0' + name.encode('ascii'),
                    digest_size=24,
                ).digest()
                for name in malformed
            }
            cls.malformed_graph = seal_sector_graph(
                tuple(
                    (2, 0, cls.malformed_routes[name], ir)
                    for name, ir in malformed.items()
                ),
                cls.direct_token,
                resolve_native_target('win-x64-abi3'),
                'maximum',
                73,
                cls.direct_reader.variant,
            )
        except RuntimeError as exc:
            raise unittest.SkipTest('Windows native toolchain unavailable: {}'.format(exc))

    @classmethod
    def _run_direct_graph(cls, graph, operation, payload=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'pyo_sector.pyd').write_bytes(cls.direct_reader.main_reader)
            graph_path = root / 'graph.bin'
            graph_path.write_bytes(graph)
            code = {
                'open': (
                    "import pyo_sector,sys;"
                    "pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2)"
                ),
                'reject': (
                    "import pyo_sector,sys;"
                    "\ntry:\n pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2)\n"
                    "except RuntimeError:\n raise SystemExit(0)\n"
                    "raise SystemExit(9)"
                ),
                'exercise': (
                    "import pyo_sector,sys;"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2);"
                    "assert pyo_sector.abi()==0x00030002;"
                    "assert pyo_sector.exists(r,0,b'main')==2;"
                    "assert pyo_sector.exists(r,0,b'absent') is None;"
                    "assert pyo_sector.read(r,0,b'main')==(b'module-main',2);"
                    "assert pyo_sector.read(r,0,b'main')==(b'module-main',2);"
                    "d=pyo_sector.children(r,1,b'pkg\\0');"
                    "n=int.from_bytes(d[:4],'big');c=4;o=[];"
                    "\nfor _ in range(n):\n"
                    " f=d[c];s=int.from_bytes(d[c+1:c+5],'big');c+=5;"
                    " o.append((d[c:c+s],f));c+=s\n"
                    "assert c==len(d);"
                    "assert o==[(b'alpha.txt',1),(b'both',3),(b'dir',2),(b'zeta.bin',1)]"
                ),
                'metadata-c-api': (
                    "import ctypes,pyo_sector,sys\n"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),\n"
                    "    bytes.fromhex(sys.argv[3]),1,2)\n"
                    "capsule=ctypes.pythonapi.PyCapsule_GetPointer\n"
                    "capsule.argtypes=[ctypes.py_object,ctypes.c_char_p]\n"
                    "capsule.restype=ctypes.c_void_p\n"
                    "reader=capsule(r,b'pyo.sector.reader.v3')\n"
                    "assert reader\n"
                    "library=ctypes.CDLL(pyo_sector.__file__)\n"
                    "metadata_exists=library.pyo_sector_metadata_exists\n"
                    "metadata_exists.argtypes=[ctypes.c_void_p,ctypes.c_ubyte,\n"
                    "    ctypes.c_void_p,ctypes.c_size_t]\n"
                    "metadata_exists.restype=ctypes.c_int\n"
                    "metadata_read=library.pyo_sector_read_metadata\n"
                    "metadata_read.argtypes=[ctypes.c_void_p,ctypes.c_ubyte,\n"
                    "    ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_void_p),\n"
                    "    ctypes.POINTER(ctypes.c_size_t)]\n"
                    "metadata_read.restype=ctypes.c_int\n"
                    "named_read=library.pyo_sector_read_named\n"
                    "named_read.argtypes=[ctypes.c_void_p,ctypes.c_ubyte,ctypes.c_void_p,\n"
                    "    ctypes.c_size_t,ctypes.POINTER(ctypes.c_void_p),\n"
                    "    ctypes.POINTER(ctypes.c_size_t),ctypes.POINTER(ctypes.c_ubyte)]\n"
                    "named_read.restype=ctypes.c_int\n"
                    "record_exists=library.pyo_sector_record_exists\n"
                    "record_exists.argtypes=[ctypes.c_void_p,ctypes.c_ubyte,ctypes.c_void_p,\n"
                    "    ctypes.c_size_t,ctypes.POINTER(ctypes.c_ubyte)]\n"
                    "record_exists.restype=ctypes.c_int\n"
                    "children=library.pyo_sector_children\n"
                    "children.argtypes=[ctypes.c_void_p,ctypes.c_ubyte,ctypes.c_void_p,\n"
                    "    ctypes.c_size_t,ctypes.POINTER(ctypes.c_void_p),\n"
                    "    ctypes.POINTER(ctypes.c_size_t)]\n"
                    "children.restype=ctypes.c_int\n"
                    "free_buffer=library.pyo_sector_free_buffer\n"
                    "free_buffer.argtypes=[ctypes.c_void_p,ctypes.c_size_t]\n"
                    "free_buffer.restype=None\n"
                    "def name_buf(name):\n"
                    "    return ctypes.create_string_buffer(name)\n"
                    "def metadata_exists_call(kind,name):\n"
                    "    b=name_buf(name)\n"
                    "    return metadata_exists(reader,kind,b,len(name))\n"
                    "def metadata_read_call(kind,name):\n"
                    "    b=name_buf(name)\n"
                    "    out=ctypes.c_void_p()\n"
                    "    size=ctypes.c_size_t()\n"
                    "    code=metadata_read(reader,kind,b,len(name),ctypes.byref(out),ctypes.byref(size))\n"
                    "    data=None if not out.value else ctypes.string_at(out,size.value)\n"
                    "    free_buffer(out,size.value)\n"
                    "    return code,data,size.value\n"
                    "def named_read_call(kind,name):\n"
                    "    b=name_buf(name)\n"
                    "    out=ctypes.c_void_p()\n"
                    "    size=ctypes.c_size_t()\n"
                    "    flags=ctypes.c_ubyte()\n"
                    "    code=named_read(reader,kind,b,len(name),ctypes.byref(out),ctypes.byref(size),ctypes.byref(flags))\n"
                    "    data=None if not out.value else ctypes.string_at(out,size.value)\n"
                    "    free_buffer(out,size.value)\n"
                    "    return code,data,size.value,flags.value\n"
                    "def record_exists_call(kind,name):\n"
                    "    b=name_buf(name)\n"
                    "    flags=ctypes.c_ubyte()\n"
                    "    return record_exists(reader,kind,b,len(name),ctypes.byref(flags))\n"
                    "def children_call(kind,prefix):\n"
                    "    b=name_buf(prefix)\n"
                    "    out=ctypes.c_void_p()\n"
                    "    size=ctypes.c_size_t()\n"
                    "    code=children(reader,kind,b,len(prefix),ctypes.byref(out),ctypes.byref(size))\n"
                    "    free_buffer(out,size.value)\n"
                    "    return code\n"
                    "def reject_python_api(call):\n"
                    "    try:\n"
                    "        call()\n"
                    "    except RuntimeError as exc:\n"
                    "        assert exc.args==()\n"
                    "    else:\n"
                    "        raise AssertionError('ordinary Python sector API accepted metadata kind')\n"
                    "assert named_read_call(0,b'main')==(0,b'module-main',len(b'module-main'),0)\n"
                    "assert named_read_call(0,b'absent')==(1,None,0,0)\n"
                    "assert named_read_call(1,b'pkg\\0resource')==(0,b'resource',len(b'resource'),0)\n"
                    "assert named_read_call(1,b'pkg\\0absent')==(1,None,0,0)\n"
                    "assert named_read_call(2,b'function-route')==(-1,None,0,0)\n"
                    "for kind,name,payload in ((3,b'aot-meta',b'aot-payload'),(4,b'cython-meta',b'cython-payload')):\n"
                    "    assert metadata_exists_call(kind,name)==1\n"
                    "    assert metadata_exists_call(kind,b'absent')==0\n"
                    "    assert metadata_read_call(kind,name)==(0,payload,len(payload))\n"
                    "    assert metadata_read_call(kind,name)==(0,payload,len(payload))\n"
                    "    assert metadata_read_call(kind,b'absent')==(1,None,0)\n"
                    "    assert record_exists_call(kind,name)==-1\n"
                    "    assert named_read_call(kind,name)==(-1,None,0,0)\n"
                    "    assert children_call(kind,b'')==-1\n"
                    "    reject_python_api(lambda:pyo_sector.read(r,kind,name))\n"
                    "    reject_python_api(lambda:pyo_sector.exists(r,kind,name))\n"
                    "    reject_python_api(lambda:pyo_sector.children(r,kind,b''))\n"
                    "for kind in (0,1,2):\n"
                    "    assert metadata_exists_call(kind,b'main')==-1\n"
                    "    assert metadata_read_call(kind,b'main')==(-1,None,0)\n"
                ),
                'ir': (
                    "import ctypes,json,pyo_sector,sys;"
                    "routes={k:bytes.fromhex(v) for k,v in json.loads(sys.argv[4]).items()};"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2);"
                    "assert pyo_sector.execute(r,routes['zero'],())=='zero';"
                    "assert pyo_sector.execute(r,routes['zero'],())=='zero';"
                    "assert pyo_sector.execute(r,routes['boolean'],(True,False)) is True;"
                    "assert pyo_sector.execute(r,routes['boolean'],(True,True)) is False;"
                    "assert pyo_sector.execute(r,routes['integer'],(7,5))==23;"
                    "assert pyo_sector.execute(r,routes['text'],('', 'fallback'))=='fallback';"
                    "assert pyo_sector.execute(r,routes['text'],('chosen','fallback'))=='chosen';"
                    "assert pyo_sector.execute(r,routes['raw'],(b'',b'x'))==b'';"
                    "assert pyo_sector.execute(r,routes['raw'],(b'a',b'b'))==b'ab';"
                    "assert pyo_sector.execute(r,routes['conditional'],(True,'a','b'))=='a';"
                    "assert pyo_sector.execute(r,routes['conditional'],(False,'a','b'))=='b';"
                    "\ndef reject(call):\n"
                    " try:\n  call()\n"
                    " except RuntimeError as exc:\n  assert exc.args==();return\n"
                    " raise AssertionError('native call did not fail')\n"
                    "reject(lambda:pyo_sector.execute(r,routes['overflow'],((1<<63)-1,)));"
                    "assert pyo_sector.execute(r,routes['overflow'],(5,))==6;"
                    "reject(lambda:pyo_sector.execute(r,routes['shift'],(1,-1)));"
                    "reject(lambda:pyo_sector.execute(r,routes['shift'],(1,64)));"
                    "assert pyo_sector.execute(r,routes['shift'],(3,4))==48;"
                    "reject(lambda:pyo_sector.execute(r,b'absent-route',()));"
                    "reject(lambda:pyo_sector.read(r,2,routes['zero']));"
                    "reject(lambda:pyo_sector.exists(r,2,routes['zero']));"
                    "capsule=ctypes.pythonapi.PyCapsule_GetPointer;"
                    "capsule.argtypes=[ctypes.py_object,ctypes.c_char_p];capsule.restype=ctypes.c_void_p;"
                    "reader=capsule(r,b'pyo.sector.reader.v3');assert reader;"
                    "library=ctypes.CDLL(pyo_sector.__file__);"
                    "native=library.pyo_sector_execute_named;"
                    "native.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_size_t)];"
                    "native.restype=ctypes.c_int;"
                    "route=ctypes.create_string_buffer(routes['zero']);"
                    "\nfor bad in (b'BADARG1\\0'+b'\\0'*4,b'PYOARG1\\0\\0\\1\\0\\1',b'PYOARG1\\0\\0\\1\\0\\0x'):\n"
                    " data=ctypes.create_string_buffer(bad);out=ctypes.c_void_p();size=ctypes.c_size_t();"
                    " code=native(reader,route,len(routes['zero']),data,len(bad),ctypes.byref(out),ctypes.byref(size));"
                    " assert code!=0 and not out.value and size.value==0\n"
                    "assert pyo_sector.execute(r,routes['zero'],())=='zero'"
                ),
                'bound-ir': (
                    "import json,pyo_sector,sys;"
                    "fixture=json.loads(sys.argv[4]);"
                    "routes={k:bytes.fromhex(v) for k,v in fixture['routes'].items()};"
                    "ticket=bytes.fromhex(fixture['ticket']);wrong=bytes(32);"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2);"
                    "\ndef reject(call):\n"
                    " try:\n  call()\n"
                    " except RuntimeError as exc:\n  assert exc.args==();return\n"
                    " raise AssertionError('native call did not fail')\n"
                    "reject(lambda:pyo_sector.execute(r,routes['zero'],()));"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['zero'],wrong,()));"
                    "assert pyo_sector.execute_bound(r,routes['zero'],ticket,())=='zero';"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['zero'],wrong,()));"
                    "assert pyo_sector.execute_bound(r,routes['zero'],ticket,())=='zero';"
                    "assert pyo_sector.execute_bound(r,routes['boolean'],ticket,(True,False)) is True;"
                    "assert pyo_sector.execute_bound(r,routes['boolean'],ticket,(True,True)) is False;"
                    "assert pyo_sector.execute_bound(r,routes['integer'],ticket,(7,5))==23;"
                    "assert pyo_sector.execute_bound(r,routes['text'],ticket,('', 'fallback'))=='fallback';"
                    "assert pyo_sector.execute_bound(r,routes['text'],ticket,('chosen','fallback'))=='chosen';"
                    "assert pyo_sector.execute_bound(r,routes['raw'],ticket,(b'',b'x'))==b'';"
                    "assert pyo_sector.execute_bound(r,routes['raw'],ticket,(b'a',b'b'))==b'ab';"
                    "assert pyo_sector.execute_bound(r,routes['conditional'],ticket,(True,'a','b'))=='a';"
                    "assert pyo_sector.execute_bound(r,routes['conditional'],ticket,(False,'a','b'))=='b';"
                    "assert pyo_sector.execute_bound(r,routes['overflow'],ticket,(0,))==1;"
                    "assert pyo_sector.execute_bound(r,routes['overflow'],ticket,(5,))==6;"
                    "assert pyo_sector.execute_bound(r,routes['overflow'],ticket,((1<<63)-1,))==(1<<63);"
                    "_wide=(1<<100)+12345;"
                    "assert pyo_sector.execute_bound(r,routes['overflow'],ticket,(_wide,))==_wide+1;"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['shift'],ticket,(1,-1)));"
                    "assert pyo_sector.execute_bound(r,routes['shift'],ticket,(3,4))==48;"
                    "assert pyo_sector.execute_bound(r,routes['repeat_text'],ticket,('x',-1))=='';"
                    "assert pyo_sector.execute_bound(r,routes['repeat_bytes'],ticket,(b'x',-1))==b'';"
                    "assert pyo_sector.execute_bound(r,routes['zero_shift'],ticket,((1<<100)+7,))==0;"
                ),
                'bound-capabilities': (
                    "import hashlib,json,pyo_sector,sys;"
                    "fixture=json.loads(sys.argv[4]);"
                    "routes={k:bytes.fromhex(v) for k,v in fixture['routes'].items()};"
                    "ticket=bytes.fromhex(fixture['ticket']);"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2);"
                    "\ndef reject(call):\n"
                    " try:\n  call()\n"
                    " except RuntimeError as exc:\n  assert exc.args==();return\n"
                    " raise AssertionError('native call did not fail')\n"
                    "_digest=hashlib.blake2s(b'abc',digest_size=32).digest();"
                    "assert pyo_sector.execute_bound(r,routes['digest'],ticket,(b'abc',))==_digest;"
                    "assert pyo_sector.execute_bound(r,routes['digest'],ticket,(b'abc',))==_digest;"
                    "_keyed=hashlib.blake2s(b'abc',key=b'key',digest_size=32).digest();"
                    "assert pyo_sector.execute_bound(r,routes['digest_keyed'],ticket,(b'abc',b'key'))==_keyed;"
                    "assert pyo_sector.execute_bound(r,routes['compare'],ticket,(b'same',b'same')) is True;"
                    "assert pyo_sector.execute_bound(r,routes['compare'],ticket,(b'same',b'diff')) is False;"
                    "assert pyo_sector.execute_bound(r,routes['decode'],ticket,((0x01020304).to_bytes(4,'big'),))==0x01020304;"
                    "assert pyo_sector.execute_bound(r,routes['decode'],ticket,(b'\\0'*8,))==0;"
                    "assert pyo_sector.execute_bound(r,routes['encode'],ticket,(0x01020304,))==b'\\x01\\x02\\x03\\x04';"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['decode'],ticket,(b'',)));"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['decode'],ticket,(b'abc',)));"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['decode'],ticket,(b'123456789',)));"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['encode'],ticket,(-1,)));"
                    "reject(lambda:pyo_sector.execute_bound(r,routes['encode'],ticket,(1<<40,)));"
                ),
                'bound-loop-reject': (
                    "import json,pyo_sector,sys;"
                    "fixture=json.loads(sys.argv[4]);"
                    "routes={k:bytes.fromhex(v) for k,v in fixture['routes'].items()};"
                    "ticket=bytes.fromhex(fixture['ticket']);"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2);"
                    "assert pyo_sector.execute_bound(r,routes['ranges'],ticket,(5,))==13;"
                    "assert pyo_sector.execute_bound(r,routes['ranges'],ticket,(0,))==0;"
                    "assert pyo_sector.execute_bound(r,routes['sum_range'],ticket,(5,))==10;"
                    "assert pyo_sector.execute_bound(r,routes['sum_range'],ticket,(0,))==0;"
                    "assert pyo_sector.execute_bound(r,routes['countdown'],ticket,(4,))==11;"
                    "assert pyo_sector.execute_bound(r,routes['countdown'],ticket,(0,))==1;"
                    "assert pyo_sector.execute_bound(r,routes['nested'],ticket,(3,))==15;"
                ),
                'bound-legacy-step-metadata': (
                    "import json,pyo_sector,sys;"
                    "fixture=json.loads(sys.argv[4]);"
                    "route=bytes.fromhex(fixture['routes']['compare']);"
                    "ticket=bytes.fromhex(fixture['ticket']);"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2);"
                    "assert pyo_sector.execute_bound(r,route,ticket,(b'x'*4096,b'x'*4096)) is True;"
                    "assert pyo_sector.execute_bound(r,route,ticket,(b'a',b'a')) is True"
                ),
                'bound-route-reject': (
                    "import json,pyo_sector,sys;"
                    "fixture=json.loads(sys.argv[4]);"
                    "route=bytes.fromhex(fixture['routes']['zero']);"
                    "ticket=bytes.fromhex(fixture['ticket']);"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2)\n"
                    "try:\n"
                    "    pyo_sector.execute_bound(r,route,ticket,())\n"
                    "except RuntimeError as exc:\n"
                    "    assert exc.args == ()\n"
                    "    raise SystemExit(0)\n"
                    "raise SystemExit(9)\n"
                ),
                'ir-reject': (
                    "import json,pyo_sector,sys;"
                    "routes={k:bytes.fromhex(v) for k,v in json.loads(sys.argv[4]).items()};"
                    "r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),"
                    "bytes.fromhex(sys.argv[3]),1,2);"
                    "\nfor route in routes.values():\n"
                    " try:\n  pyo_sector.execute(r,route,())\n"
                    " except RuntimeError as exc:\n  assert exc.args==()\n"
                    " else:\n  raise SystemExit(9)"
                ),
                'reject-any': (
                    "import pyo_sector,sys;"
                    "\ntry:\n"
                    " r=pyo_sector.open_file(sys.argv[1],0,int(sys.argv[2]),bytes.fromhex(sys.argv[3]),1,2);"
                    " pyo_sector.execute(r,bytes.fromhex(sys.argv[4]),())\n"
                    "except RuntimeError as exc:\n assert exc.args==();raise SystemExit(0)\n"
                    "raise SystemExit(9)"
                ),
            }[operation]
            arguments = [
                str(_PYTHON), '-c', code, str(graph_path), str(len(graph)),
                cls.direct_token.hex(),
            ]
            if payload is not None:
                arguments.append(payload)
            return subprocess.run(
                arguments,
                cwd=str(root),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=90,
            )

    def test_release_is_deterministic_and_hides_business_payload(self):
        self.assertEqual(self.bound_first.source, self.bound_second.source)
        self.assertEqual(self.bound_first.native_target, 'win-x64-abi3')
        self.assertGreater(self.bound_first.native_stage0_bytes, 0)
        self.assertGreater(self.bound_first.native_reader_bytes, 0)
        self.assertGreater(self.bound_first.native_sector_bytes, 0)
        self.assertNotIn(b'native-sector:', self.bound_first.source)
        self.assertNotIn(b'native_sector_smoke_input', self.bound_first.source)
        sections = _native_sections(self.bound_first.source)
        self.assertEqual(sections['target'], 1)
        self.assertEqual(sections['profile'], 1)
        sector_start, sector_end = sections['sector']
        self.assertEqual(self.bound_first.source[sector_start:sector_start + 8], b'PYOSECT3')
        self.assertLess(sector_end, len(self.bound_first.source))
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(self.bound_first.source)))
        with zipfile.ZipFile(io.BytesIO(self.bound_first.source), 'r') as archive:
            self.assertIn('__main__.py', archive.namelist())
            self.assertNotIn('native_sector_smoke_input.py', archive.namelist())
            self.assertFalse(any('native_sector_smoke_input' in name for name in archive.namelist()))

    def test_bound_release_executes_on_windows_cpython(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / 'release.py'
            release.write_bytes(self.bound_first.source)
            completed = _run_release(release)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'native-sector:22\n')

    def test_maximum_release_executes_on_windows_cpython(self):
        self.assertEqual(self.maximum.native_target, 'win-x64-abi3')
        self.assertEqual(self.maximum.native_backend, 'internal')
        self.assertGreater(self.maximum.native_sector_bytes, self.bound_first.native_sector_bytes)
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / 'maximum-release.py'
            release.write_bytes(self.maximum.source)
            completed = _run_release(release)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'native-sector:22\n')

    def test_native_prefix_failures_are_not_delegated_to_the_optional_zip_binder(self):
        sections = _native_sections(self.unbound.source)
        mutations = {
            'stage0': (sections['stage0'][0] + sections['stage0'][1]) // 2,
            'main-reader': (sections['main_reader'][0] + sections['main_reader'][1]) // 2,
            'sector-graph': (sections['sector'][0] + sections['sector'][1]) // 2,
            'stage0-tag': sections['tag'][0],
        }
        if sections['version'] == 3:
            first = sections['sections'][0]
            mutations.update({
                'codec': first['codec_range'][0],
                'plain-size': first['plain_size_range'][0],
                'packed-size': first['packed_size_range'][0],
                'raw-digest': first['raw_digest'][0],
                'packed-digest': first['packed_digest'][0],
                'header-tag': sections['header_tag'][0],
                'packed-payload': sections['stage0'][0],
            })
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / 'unbound.py'
            original.write_bytes(self.unbound.source)
            successful = _run_release(original)
            self.assertEqual(successful.returncode, 0, successful.stderr)
            self.assertEqual(successful.stdout, 'native-sector:22\n')
            for name, offset in mutations.items():
                with self.subTest(section=name):
                    path = root / '{}.py'.format(name)
                    path.write_bytes(_flipped(self.unbound.source, offset))
                    completed = _run_release(path)
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertEqual(completed.stdout, '')
                    self.assertNotIn('native-sector:22', completed.stderr)

                    self.assertEqual(completed.stderr.rstrip().splitlines()[-1], 'RuntimeError')

    def test_direct_reader_queries_one_route_shard_and_ratchets_records(self):
        completed = self._run_direct_graph(self.direct_graph, 'exercise')
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_direct_reader_metadata_records_use_the_metadata_c_api(self):
        completed = self._run_direct_graph(self.direct_metadata_graph, 'metadata-c-api')
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_native_function_ir_executes_typed_values_and_ratchets_after_success_only(self):
        payload = json.dumps({
            'routes': {
                name: route.hex() for name, route in self.ir_routes.items()
            },
            'ticket': self.module_ticket.hex(),
        })
        completed = self._run_direct_graph(
            self.bound_ir_graph, 'bound-ir', payload,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_native_function_v2_rejects_route_mismatch_before_execution(self):
        payload = json.dumps({
            'routes': {
                name: route.hex() for name, route in self.ir_routes.items()
            },
            'ticket': self.module_ticket.hex(),
        })
        completed = self._run_direct_graph(
            self.bound_route_mismatch_graph, 'bound-route-reject', payload,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_native_function_v2_bound_loop_semantics_and_zero_case(self):
        payload = json.dumps({
            'routes': {
                name: route.hex() for name, route in self.ir_routes.items()
            },
            'ticket': self.module_ticket.hex(),
        })
        completed = self._run_direct_graph(
            self.bound_ir_graph, 'bound-loop-reject', payload,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_native_function_v2_capabilities_execute_bound_and_ratchet(self):
        payload = json.dumps({
            'routes': {
                name: route.hex() for name, route in self.ir_routes.items()
            },
            'ticket': self.module_ticket.hex(),
        })
        completed = self._run_direct_graph(
            self.bound_ir_graph, 'bound-capabilities', payload,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_native_function_v2_legacy_step_metadata_does_not_limit_execution(self):
        payload = json.dumps({
            'routes': {
                name: route.hex() for name, route in self.ir_routes.items()
            },
            'ticket': self.module_ticket.hex(),
        })
        completed = self._run_direct_graph(
            self.bound_legacy_step_metadata_graph, 'bound-legacy-step-metadata', payload,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_native_function_ir_rejects_malformed_programs(self):
        payload = json.dumps({
            name: route.hex() for name, route in self.malformed_routes.items()
        })
        completed = self._run_direct_graph(
            self.malformed_graph, 'ir-reject', payload,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '')

    def test_native_function_record_tampering_is_rejected_before_execution(self):
        records = _sgr3_record_sections(self.ir_graph, self.direct_reader.variant)
        function_record = next(record for record in records if record['kind'] == 2)
        mutations = {}
        for name, offset in (
            ('route', function_record['route_offset']),
            ('epoch', function_record['epoch_offset'] + 7),
            ('tag', function_record['tag_offset']),
            ('ciphertext', function_record['cipher_offset'] + function_record['cipher_size'] // 2),
            ('flags', function_record['flags_offset']),
        ):
            mutated = bytearray(self.ir_graph)
            mutated[offset] ^= 0x01
            mutations[name] = _sgr3_reseal_root(
                bytes(mutated), self.direct_token, self.direct_reader.variant,
            )
        route = self.ir_routes['zero'].hex()
        for name, graph in mutations.items():
            with self.subTest(name=name):
                completed = self._run_direct_graph(graph, 'reject-any', route)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout, '')

    def test_runtime_compile_capture_contains_facade_not_lowered_function_body(self):
        self.assertGreaterEqual(self.bound_first.native_function_records, 2)
        self.assertGreaterEqual(self.bound_first.native_function_fallbacks, 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / 'release.py'
            release.write_bytes(self.bound_first.source)
            probe = root / 'probe.py'
            probe.write_text(
                'import builtins,json,runpy,sys\n'
                '_original=builtins.compile\n'
                '_seen=[]\n'
                'def _probe(source,filename,mode,*args,**kwargs):\n'
                "    if isinstance(filename,str) and filename.startswith('native:/'):\n"
                "        text=source.decode('utf-8','replace') if isinstance(source,(bytes,bytearray)) else str(source)\n"
                '        _seen.append({"filename":filename,"product":("native-sector" in text),"body":("value * 3 + 1" in text),"facade":("def " in text)})\n'
                '    return _original(source,filename,mode,*args,**kwargs)\n'
                'builtins.compile=_probe\n'
                'runpy.run_path(sys.argv[1],run_name="__main__")\n'
                'print("compile-capture="+json.dumps(_seen,sort_keys=True))\n',
                encoding='utf-8',
            )
            completed = subprocess.run(
                [str(_PYTHON), str(probe), str(release)],
                cwd=str(_ROOT),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        lines = completed.stdout.splitlines()
        self.assertEqual(lines[0], 'native-sector:22')
        captured = json.loads(lines[-1].split('=', 1)[1])
        self.assertTrue(captured)
        self.assertTrue(any(item['facade'] for item in captured))
        self.assertFalse(any(item['product'] or item['body'] for item in captured))

    def test_descriptor_and_unqueried_shard_tampering_survive_root_reseal_but_are_rejected(self):
        sections = _sgr3_sections(self.direct_graph)
        self.assertGreaterEqual(sections['shard_count'], 2)
        descriptor_size = SGR_CATALOG_SHARD_DESCRIPTOR_SIZE
        first_start = SGR_HEADER_SIZE
        second_start = first_start + descriptor_size
        swapped = bytearray(self.direct_graph)
        first = bytes(swapped[first_start:first_start + descriptor_size])
        second = bytes(swapped[second_start:second_start + descriptor_size])
        swapped[first_start:first_start + descriptor_size] = second
        swapped[second_start:second_start + descriptor_size] = first
        unqueried = bytearray(self.direct_graph)
        last = sections['descriptors'][-1]
        unqueried[last['cipher_offset'] + last['cipher_size'] // 2] ^= 0x5A
        mutations = {
            'descriptor-swap': _sgr3_reseal_root(
                bytes(swapped), self.direct_token, self.direct_reader.variant,
            ),
            'unqueried-shard-ciphertext': _sgr3_reseal_root(
                bytes(unqueried), self.direct_token, self.direct_reader.variant,
            ),
        }
        for name, graph in mutations.items():
            with self.subTest(name=name):
                completed = self._run_direct_graph(graph, 'reject')
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout, '')

@unittest.skipUnless(sys.platform == 'win32', 'Android cross build is configured on Windows')
class TestNativeSectorAndroid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logger = get_logger(verbose=False)
        common = dict(
            entry_path=_INPUT,
            layers=('zip',),
            seed=42,
            profile='adaptive',
            logger=logger,
            native_target='android-arm64-api24',
        )
        try:
            cls.first = build_layered_output(**common)
            cls.second = build_layered_output(**common)
            cls.reader = build_native_reader(
                resolve_native_target('android-arm64-api24'), 'adaptive', 42,
            )
        except RuntimeError as exc:
            raise unittest.SkipTest('Android NDK toolchain unavailable: {}'.format(exc))

    def test_cross_target_release_is_deterministic_arm64_and_has_expected_abi_exports(self):
        self.assertEqual(self.first.source, self.second.source)
        self.assertEqual(self.first.native_target, 'android-arm64-api24')
        sections = _native_sections(self.first.source)
        self.assertEqual(sections['target'], 2)
        self.assertEqual(sections['profile'], 1)
        stage0_start, stage0_end = sections['stage0']
        reader_start, reader_end = sections['main_reader']
        stage0_packed = self.first.source[stage0_start:stage0_end]
        stage0 = unpack_lossless(
            sections['sections'][0]['codec'],
            stage0_packed,
            sections['sections'][0]['plain_size'],
        )
        encrypted_reader = self.first.source[reader_start:reader_end]
        self.assertEqual(stage0, self.reader.stage0)
        self.assertLessEqual(len(stage0_packed), len(stage0))
        self.assertNotEqual(encrypted_reader[:4], b'\x7fELF')
        self.assertNotEqual(encrypted_reader, self.reader.main_reader)
        for binary in (self.reader.stage0, self.reader.main_reader):
            self.assertEqual(binary[:4], b'\x7fELF')
            self.assertEqual(binary[4], 2)
            self.assertEqual(binary[5], 1)
            self.assertEqual(int.from_bytes(binary[18:20], 'little'), 183)
            self.assertIn(b'libc.so', binary)
            self.assertIn(b'libdl.so', binary)
        for symbol in (
            b'pyo_android_stage0_unlock_file',
            b'pyo_android_stage0_abi',
            b'pyo_android_stage0_variant',
        ):
            self.assertIn(symbol, stage0)
        for symbol in (
            b'pyo_android_sector_open_file',
            b'pyo_android_sector_read',
            b'pyo_android_sector_exists',
            b'pyo_android_sector_read_metadata',
            b'pyo_android_sector_metadata_exists',
            b'pyo_android_sector_execute',
            b'pyo_android_sector_free',
            b'pyo_android_sector_abi',
            b'pyo_android_sector_variant',
        ):
            self.assertIn(symbol, self.reader.main_reader)
        self.assertNotIn(b'pyo_android_sector_open\x00', self.reader.main_reader)
        self.assertNotIn(b'pyo_sector_open\x00', self.reader.main_reader)

    def test_android_release_has_no_python_sector_fallback_on_windows(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / 'android-release.py'
            release.write_bytes(self.first.source)
            completed = _run_release(release)
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, '')
        # Release failures intentionally expose only a stable generic error;
        # platform and validation details belong in build/audit diagnostics.
        self.assertIn('RuntimeError', completed.stderr)
        self.assertNotIn('native target requires Android arm64 CPython 3.9+', completed.stderr)

if __name__ == '__main__':
    unittest.main()
