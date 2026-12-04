import hashlib
import unittest

from pyobfuscator.packaging.native_sector import (
    NativeReaderBuild,
    SGR4_VERSION,
    build_native_prefix_v5,
    derive_native_variant,
    parse_native_prefix_v5,
    parse_native_sector_structure,
    resolve_native_target,
    seal_sector_graph,
)
from pyobfuscator.packaging.protection_fingerprint import (
    CompressionMetric,
    ProtectionFingerprint,
    make_protection_fingerprint,
)

class ProtectionFingerprintTests(unittest.TestCase):
    def _fingerprint(self, **changes):
        values = dict(
            profile='maximum',
            layers=('zip', 'marshal', 'zip'),
            native_target='win-x64-abi3',
            native_backend='internal',
            handoff_count=3,
            descriptor_lane_counts=(2, 3),
            native_sector_records=7,
            native_catalog_shards=4,
            native_layout_tag=19,
            native_function_records=2,
            native_function_fallbacks=1,
        )
        values.update(changes)
        return make_protection_fingerprint(**values)

    def test_serialization_and_digest_are_stable(self):
        first = self._fingerprint()
        second = self._fingerprint()
        self.assertEqual(first.to_bytes(), second.to_bytes())
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.as_dict(), second.as_dict())

    def test_structural_budget_changes_change_digest(self):
        baseline = self._fingerprint()
        cases = (
            ('layers', ('zip',)),
            ('handoff_count', 4),
            ('native_sector_records', 8),
            ('native_catalog_shards', 5),
            ('descriptor_lane_counts', (2, 4)),
        )
        for field, value in cases:
            with self.subTest(field=field):
                changed = self._fingerprint(**{field: value})
                self.assertNotEqual(baseline.digest, changed.digest)

    def test_android_aot_fields_are_canonical_and_structural(self):
        manifest = hashlib.sha256(b'Android AOT manifest').digest()
        image = hashlib.sha256(b'Android AOT image').digest()
        first = self._fingerprint(
            android_aot_record_count=5,
            android_aot_function_count=2,
            android_aot_sections=('.text', '.note.pyobf.aot', '.text'),
            android_aot_manifest_digest=manifest,
            android_aot_image_digest=image.hex().upper(),
            android_aot_analysis_guard_mode='STRICT',
            android_aot_ndk_fingerprint=hashlib.sha256(b'Android NDK').digest(),
        )
        second = self._fingerprint(
            android_aot_record_count=5,
            android_aot_function_count=2,
            android_aot_sections=('.note.pyobf.aot', '.text'),
            android_aot_manifest_digest=manifest.hex().upper(),
            android_aot_image_digest=image,
            android_aot_analysis_guard_mode='strict',
            android_aot_ndk_fingerprint=hashlib.sha256(b'Android NDK').hexdigest().upper(),
        )
        self.assertEqual(first, second)
        self.assertEqual(first.as_dict()['android_aot_sections'], [
            '.note.pyobf.aot', '.text',
        ])
        self.assertEqual(first.as_dict()['android_aot_manifest_digest'], manifest.hex())
        self.assertEqual(first.as_dict()['android_aot_image_digest'], image.hex())
        self.assertEqual(first.as_dict()['android_aot_analysis_guard_mode'], 'strict')
        self.assertEqual(
            first.as_dict()['android_aot_ndk_fingerprint'],
            hashlib.sha256(b'Android NDK').hexdigest(),
        )

        cases = (
            ('android_aot_record_count', 6),
            ('android_aot_function_count', 3),
            ('android_aot_sections', ('.note.pyobf.aot',)),
            ('android_aot_manifest_digest', hashlib.sha256(b'changed manifest').digest()),
            ('android_aot_image_digest', hashlib.sha256(b'changed image').hexdigest()),
            ('android_aot_analysis_guard_mode', 'audit'),
            ('android_aot_ndk_fingerprint', hashlib.sha256(b'changed NDK').digest()),
        )
        for field, value in cases:
            with self.subTest(field=field):
                changed_values = dict(
                    android_aot_record_count=5,
                    android_aot_function_count=2,
                    android_aot_sections=('.text', '.note.pyobf.aot'),
                    android_aot_manifest_digest=manifest,
                    android_aot_image_digest=image,
                    android_aot_analysis_guard_mode='strict',
                    android_aot_ndk_fingerprint=hashlib.sha256(
                        b'Android NDK',
                    ).digest(),
                )
                changed_values[field] = value
                changed = self._fingerprint(**changed_values)
                self.assertNotEqual(first.digest, changed.digest)
                with self.assertRaises(ValueError):
                    first.compare(changed)

    def test_default_android_aot_fields_preserve_non_aot_payload(self):
        payload = self._fingerprint().as_dict()
        self.assertFalse(set(payload).intersection({
            'android_aot_record_count',
            'android_aot_function_count',
            'android_aot_sections',
            'android_aot_manifest_digest',
            'android_aot_image_digest',
            'android_aot_analysis_guard_mode',
            'android_aot_ndk_fingerprint',
        }))

    def test_compare_accepts_equal_budget_and_rejects_changed_budget(self):
        baseline = self._fingerprint()
        baseline.compare(self._fingerprint())
        with self.assertRaises(ValueError):
            baseline.compare(self._fingerprint(native_function_fallbacks=2))

    def test_compression_metrics_are_not_part_of_fingerprint(self):
        baseline = self._fingerprint()
        smaller = CompressionMetric(
            name='module[0]', codec='DEFLATE-RAW',
            plain_size=1000, packed_size=100, elapsed_ms=1.0,
        )
        larger = CompressionMetric(
            name='module[0]', codec='STORE',
            plain_size=1000, packed_size=1000, elapsed_ms=9.0,
        )
        self.assertEqual(baseline.digest, self._fingerprint().digest)
        self.assertNotEqual(smaller.as_dict(), larger.as_dict())

    def test_v5_prefix_accepts_each_runtime_codec_in_fingerprint(self):
        """The V5 builder and fingerprint must agree on gate-supported codecs."""

        target = resolve_native_target('android-arm64-api24')
        seed = 91
        token = b'V' * 32
        variant = derive_native_variant(target, 'maximum', seed, 'v5-codecs')
        sector = seal_sector_graph(
            ((0, 0, b'main', b'v5-sector-record'),),
            token,
            target,
            'maximum',
            seed,
            variant,
        )
        reader = NativeReaderBuild(
            stage0=b'v5-stage0',
            main_reader=(b'v5-main-reader-' * 9000),
            variant_word=variant.word,
            variant=variant,
            target=target,
            profile='maximum',
        )
        prefix = parse_native_prefix_v5(
            build_native_prefix_v5(reader, sector, token, seed),
            token,
            expected_target=target,
            expected_profile='maximum',
            expected_variant_word=variant.word,
        )
        fields = prefix.as_fingerprint_fields()
        self.assertIn(
            2,
            tuple(section['codec'] for section in fields['native_prefix_v4_sections']),
        )

        fingerprint = make_protection_fingerprint(
            profile='maximum',
            layers=('zip',),
            native_target=target.name,
            native_backend='internal',
            handoff_count=0,
            native_prefix_version=fields['native_prefix_version'],
            native_prefix_v4_section_kinds=fields['native_prefix_v4_section_kinds'],
            native_prefix_v4_optional_section_kinds=(
                fields['native_prefix_v4_optional_section_kinds']
            ),
            native_prefix_v4_sections=fields['native_prefix_v4_sections'],
        )
        self.assertEqual(fingerprint.native_prefix_v4_section_kinds, (1, 2, 3))

    def test_sgr4_structure_is_accepted_in_fingerprint(self):
        """Android V5 builds use SGR4 and must retain its full structural proof."""

        target = resolve_native_target('android-arm64-api24')
        seed = 92
        token = b'W' * 32
        variant = derive_native_variant(target, 'maximum', seed, 'sgr4-fingerprint')
        sector = seal_sector_graph(
            ((0, 0, b'main', b'sgr4-sector-record'),),
            token,
            target,
            'maximum',
            seed,
            variant,
            graph_version=SGR4_VERSION,
        )
        sector_fields = parse_native_sector_structure(sector).as_fingerprint_fields()

        fingerprint = make_protection_fingerprint(
            profile='maximum',
            layers=('zip',),
            native_target=target.name,
            native_backend='internal',
            handoff_count=0,
            **sector_fields
        )
        self.assertEqual(fingerprint.native_sector_version, SGR4_VERSION)
        self.assertEqual(fingerprint.native_module_records, 1)
        self.assertEqual(fingerprint.native_sector_records, 1)

    def test_digest_is_a_sha256_hex_value(self):
        fingerprint = self._fingerprint()
        self.assertEqual(len(fingerprint.digest), 64)
        int(fingerprint.digest, 16)

    def test_transform_metrics_are_structural_and_canonical(self):
        first = self._fingerprint(transform_metrics=(
            {
                'label': 'module:main:string_vault',
                'stats': {'strings': 3, 'lanes': (2, 2), 'nested': {'b': 2, 'a': 1}},
            },
        ))
        second = self._fingerprint(transform_metrics=(
            {
                'label': 'module:main:string_vault',
                'stats': {'nested': {'a': 1, 'b': 2}, 'lanes': [2, 2], 'strings': 3},
            },
        ))
        self.assertEqual(first, second)
        changed = self._fingerprint(transform_metrics=(
            {
                'label': 'module:main:string_vault',
                'stats': {'strings': 4, 'lanes': (2, 2), 'nested': {'b': 2, 'a': 1}},
            },
        ))
        with self.assertRaises(ValueError):
            first.compare(changed)

if __name__ == '__main__':
    unittest.main()
