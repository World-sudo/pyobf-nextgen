#!/usr/bin/env python3

import hashlib
import struct
import unittest

from pyobfuscator.packaging.native_sector import (
    NATIVE_PREFIX_V4_SECTION_AOT,
    NATIVE_PREFIX_V4_SECTION_CYTHON,
    NATIVE_METADATA_NOTE_AOT_MAGIC,
    NATIVE_METADATA_NOTE_CYTHON_MAGIC,
    NativeReaderBuild,
    SECTOR_KIND_AOT_METADATA,
    SECTOR_KIND_CYTHON_METADATA,
    build_native_prefix_v4,
    derive_native_variant,
    parse_native_prefix_v4,
    parse_native_sector_structure,
    resolve_native_target,
    seal_sector_graph,
    validate_native_prefix_v4_sector_linkage,
)

TOKEN = b'T' * 32
TARGET = 'win-x64-abi3'
PROFILE = 'maximum'
SEED = 73
AOT_MANIFEST_DIGEST = hashlib.sha256(b'aot-manifest').digest()
CYTHON_MANIFEST_DIGEST = hashlib.sha256(b'cython-manifest').digest()

def _metadata_note(magic, manifest_digest, api=24):
    return magic + struct.pack('>H', api) + manifest_digest

AOT_NOTE = _metadata_note(NATIVE_METADATA_NOTE_AOT_MAGIC, AOT_MANIFEST_DIGEST)
CYTHON_NOTE = _metadata_note(
    # Existing Cython producers use the AOT magic and are accepted through
    # the explicit legacy-Cython compatibility path.
    NATIVE_METADATA_NOTE_AOT_MAGIC,
    CYTHON_MANIFEST_DIGEST,
)
CANONICAL_CYTHON_NOTE = _metadata_note(
    NATIVE_METADATA_NOTE_CYTHON_MAGIC,
    CYTHON_MANIFEST_DIGEST,
)

def _fixture(
    *,
    aot_sector=True,
    cython_sector=True,
    aot_section=True,
    cython_section=True,
    aot_payload=AOT_NOTE,
    cython_payload=CYTHON_NOTE,
    aot_count=1,
    target_name=TARGET,
    profile=PROFILE,
):
    target = resolve_native_target(target_name)
    variant = derive_native_variant(target, profile, SEED, 'payload-linkage')
    records = [(0, 0, b'main', b'module')]
    if aot_sector:
        records.extend(
            (
                SECTOR_KIND_AOT_METADATA,
                0,
                ('aot-meta-{}'.format(index)).encode('ascii'),
                aot_payload,
            )
            for index in range(aot_count)
        )
    if cython_sector:
        records.append(
            (SECTOR_KIND_CYTHON_METADATA, 0, b'cython-meta', cython_payload)
        )
    sector = seal_sector_graph(
        tuple(records), TOKEN, target, profile, SEED, variant,
    )
    reader = NativeReaderBuild(
        stage0=b'stage0-image',
        main_reader=b'main-reader-image',
        variant_word=variant.word,
        variant=variant,
        target=target,
        profile=profile,
    )
    prefix = build_native_prefix_v4(
        reader,
        sector,
        TOKEN,
        SEED,
        aot_bytes=aot_payload if aot_section else None,
        cython_bytes=cython_payload if cython_section else None,
    )
    parsed = parse_native_prefix_v4(
        prefix,
        TOKEN,
        expected_target=target,
        expected_profile=profile,
        expected_variant_word=variant.word,
    )
    return target, variant, prefix, parsed, sector

class TestNativePayloadLinkage(unittest.TestCase):
    def test_valid_prefix_sector_linkage_maps_kind_three_and_four(self):
        target, variant, _, prefix, sector = _fixture()

        linkage = validate_native_prefix_v4_sector_linkage(
            prefix,
            expected_target=target,
            expected_profile=PROFILE,
            expected_variant_word=variant.word,
            expected_layout_tag=variant.layout_tag,
            expected_api=24,
            expected_aot_manifest_digest=AOT_MANIFEST_DIGEST,
            expected_cython_manifest_digest=CYTHON_MANIFEST_DIGEST,
        )

        self.assertEqual(linkage.prefix.section_kinds, (1, 2, 3, 4, 5))
        self.assertEqual(linkage.sector.aot_metadata_records, 1)
        self.assertEqual(linkage.sector.cython_metadata_records, 1)
        self.assertEqual(linkage.aot_metadata.kind, 'aot')
        self.assertEqual(linkage.cython_metadata.kind, 'cython')
        self.assertEqual(
            tuple(kind for kind, _ in linkage.metadata_notes),
            ('aot', 'cython'),
        )
        fields = linkage.as_fingerprint_fields()
        self.assertEqual(fields['native_aot_metadata_records'], 1)
        self.assertEqual(fields['native_cython_metadata_records'], 1)
        self.assertEqual(
            parse_native_sector_structure(sector).kind_counts,
            ((0, 1), (1, 0), (2, 0), (3, 1), (4, 1)),
        )

    def test_prefix_section_without_matching_sector_metadata_is_orphaned(self):
        _, _, _, prefix, _ = _fixture(aot_sector=False)

        with self.assertRaisesRegex(ValueError, 'AOT metadata linkage'):
            validate_native_prefix_v4_sector_linkage(prefix)

    def test_sector_metadata_without_matching_prefix_section_is_orphaned(self):
        _, _, _, prefix, _ = _fixture(aot_section=False)

        with self.assertRaisesRegex(ValueError, 'AOT metadata linkage'):
            validate_native_prefix_v4_sector_linkage(prefix)

    def test_metadata_linkage_requires_one_record_per_optional_section(self):
        _, _, _, prefix, _ = _fixture(aot_count=2)

        with self.assertRaisesRegex(ValueError, 'exactly one Sector record'):
            validate_native_prefix_v4_sector_linkage(prefix)

    def test_metadata_manifest_digest_mismatch_is_rejected(self):
        _, _, _, prefix, _ = _fixture()

        with self.assertRaisesRegex(ValueError, 'metadata note digest mismatch'):
            validate_native_prefix_v4_sector_linkage(
                prefix,
                expected_aot_manifest_digest=hashlib.sha256(
                    b'wrong-aot-manifest'
                ).digest(),
            )

    def test_cython_metadata_manifest_digest_mismatch_is_rejected(self):
        _, _, _, prefix, _ = _fixture()

        with self.assertRaisesRegex(ValueError, 'metadata note digest mismatch'):
            validate_native_prefix_v4_sector_linkage(
                prefix,
                expected_cython_manifest_digest=hashlib.sha256(
                    b'wrong-cython-manifest'
                ).digest(),
            )

    def test_malformed_kind_three_and_kind_four_notes_are_rejected(self):
        cases = (
            (
                'kind-3 invalid magic',
                dict(aot_payload=b'BADMAGIC' + struct.pack('>H', 24) + AOT_MANIFEST_DIGEST),
                {},
                'invalid native metadata note magic',
            ),
            (
                'kind-4 invalid magic',
                dict(cython_payload=b'BADMAGIC' + struct.pack('>H', 24) + CYTHON_MANIFEST_DIGEST),
                {},
                'invalid native metadata note magic',
            ),
            (
                'kind-3 invalid size',
                dict(aot_payload=AOT_NOTE[:-1]),
                {},
                'invalid native metadata note size',
            ),
            (
                'kind-4 invalid size',
                dict(cython_payload=CANONICAL_CYTHON_NOTE[:-1]),
                {},
                'invalid native metadata note size',
            ),
            (
                'kind-3 API mismatch',
                dict(aot_payload=_metadata_note(
                    NATIVE_METADATA_NOTE_AOT_MAGIC,
                    AOT_MANIFEST_DIGEST,
                    api=25,
                )),
                {},
                'native metadata note API mismatch',
            ),
            (
                'kind-4 API mismatch',
                dict(cython_payload=_metadata_note(
                    NATIVE_METADATA_NOTE_CYTHON_MAGIC,
                    CYTHON_MANIFEST_DIGEST,
                    api=25,
                )),
                {},
                'native metadata note API mismatch',
            ),
            (
                'kind-3 expected-kind mismatch',
                dict(aot_payload=CANONICAL_CYTHON_NOTE),
                {},
                'metadata note kind mismatch',
            ),
            (
                'kind-4 expected-kind mismatch',
                dict(cython_payload=AOT_NOTE),
                dict(allow_legacy_cython=False),
                'metadata note kind mismatch',
            ),
        )
        for name, fixture_kwargs, validation_kwargs, message in cases:
            with self.subTest(name=name):
                _, _, _, prefix, _ = _fixture(**fixture_kwargs)
                with self.assertRaisesRegex(ValueError, message):
                    validate_native_prefix_v4_sector_linkage(
                        prefix,
                        expected_api=24,
                        **validation_kwargs,
                    )

    def test_sector_and_prefix_digests_change_with_metadata_payload(self):
        _, _, _, original_prefix, original_sector = _fixture()
        original_sector_fingerprint = parse_native_sector_structure(original_sector)

        changed_digest = hashlib.sha256(b'changed-aot-manifest').digest()
        changed_note = _metadata_note(NATIVE_METADATA_NOTE_AOT_MAGIC, changed_digest)
        _, _, _, changed_prefix, changed_sector = _fixture(
            aot_payload=changed_note,
        )
        changed_sector_fingerprint = parse_native_sector_structure(changed_sector)

        self.assertNotEqual(
            original_prefix.section(NATIVE_PREFIX_V4_SECTION_AOT).raw_digest,
            changed_prefix.section(NATIVE_PREFIX_V4_SECTION_AOT).raw_digest,
        )
        self.assertNotEqual(
            original_prefix.section_digest,
            changed_prefix.section_digest,
        )
        self.assertNotEqual(
            original_sector_fingerprint.aot_metadata_digest,
            changed_sector_fingerprint.aot_metadata_digest,
        )
        self.assertNotEqual(
            original_sector_fingerprint.metadata_digest,
            changed_sector_fingerprint.metadata_digest,
        )

    def test_prefix_payload_digest_rejects_section_mutation(self):
        _, _, raw_prefix, parsed, _ = _fixture()
        section = parsed.section(NATIVE_PREFIX_V4_SECTION_CYTHON)
        mutated = bytearray(raw_prefix)
        mutated[section.offset] ^= 0x5A

        with self.assertRaisesRegex(ValueError, 'Prefix V4'):
            parse_native_prefix_v4(bytes(mutated), TOKEN)

    def test_expected_target_and_profile_mismatches_are_rejected(self):
        target, _, _, prefix, _ = _fixture()

        with self.assertRaisesRegex(ValueError, 'target mismatch'):
            validate_native_prefix_v4_sector_linkage(
                prefix, expected_target='android-arm64-api24',
            )
        with self.assertRaisesRegex(ValueError, 'profile mismatch'):
            validate_native_prefix_v4_sector_linkage(
                prefix, expected_profile='adaptive',
            )
        self.assertEqual(target.name, TARGET)

    def test_aot_and_cython_section_kind_mapping_rejects_swapped_notes(self):
        _, _, _, prefix, _ = _fixture(
            cython_payload=AOT_NOTE,
        )

        with self.assertRaisesRegex(ValueError, 'metadata note kind mismatch'):
            validate_native_prefix_v4_sector_linkage(
                prefix, allow_legacy_cython=False,
            )

if __name__ == '__main__':
    unittest.main()
