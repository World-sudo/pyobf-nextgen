import hashlib
import unittest
from unittest import mock

import pyobfuscator.packaging.native_sector as native_sector
from pyobfuscator.packaging.lossless_codec import CODEC_STORE, PackedBlob
from pyobfuscator.packaging.native_sector import (
    NATIVE_PREFIX_MAGIC_V6,
    NATIVE_PREFIX_V6_CATALOG_MAGIC,
    NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE,
    NATIVE_PREFIX_V6_FIXED_HEADER_SIZE,
    NATIVE_PREFIX_V6_MAX_SECTIONS,
    NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
    NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND,
    NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE,
    NativePrefixV6Island,
    NativeReaderBuild,
    build_native_prefix_v5,
    build_native_prefix_v6,
    build_native_prefix_v6_catalog,
    derive_native_variant,
    parse_native_prefix_v5,
    parse_native_prefix_v6,
    parse_native_prefix_v6_catalog,
    resolve_native_target,
    seal_sector_graph,
)

TOKEN = b"V" * 32
SEED = 0x600D
TARGET_NAME = "android-arm64-api24"

def _digest(label):
    return hashlib.sha256(label.encode("ascii")).digest()

def _island(index, *, backend="aot", image=None, python_abi=None):
    if image is None:
        image = b"\x7fELF-v6-image-" + str(index).encode("ascii") + bytes((index & 0xFF,)) * 37
    if backend == "cython" and python_abi is None:
        python_abi = "cp313"
    return NativePrefixV6Island(
        island_id=index.to_bytes(16, "big"),
        backend=backend,
        image=image,
        function_ids=((index + 0x10000).to_bytes(16, "big"),),
        manifest_digest=_digest("manifest-{}".format(index)),
        python_abi=python_abi,
    )

def _fixture(*, islands=None):
    target = resolve_native_target(TARGET_NAME)
    variant = derive_native_variant(target, "maximum", SEED, "prefix-v6-fixture")
    sector = seal_sector_graph(
        ((0, 0, b"main", b"protected-module-v6"),),
        TOKEN,
        target,
        "maximum",
        SEED,
        variant,
    )
    reader = NativeReaderBuild(
        stage0=b"clear-stage0-v6",
        main_reader=b"main-reader-v6-payload",
        variant_word=variant.word,
        variant=variant,
        target=target,
        profile="maximum",
    )
    if islands is None:
        islands = (
            _island(1, backend="aot", image=b"\x7fELF-aot-island-one" * 5),
            _island(2, backend="aot", image=b"\x7fELF-aot-island-two" * 7),
            _island(3, backend="cython", image=b"\x7fELF-cython-island" * 9),
        )
    prefix = build_native_prefix_v6(
        reader,
        sector,
        TOKEN,
        SEED,
        islands=islands,
    )
    parsed = parse_native_prefix_v6(
        prefix,
        TOKEN,
        expected_target=target,
        expected_profile="maximum",
        expected_variant_word=variant.word,
    )
    return prefix, parsed, reader, sector, target, variant, tuple(islands)

def _descriptor_offset(ordinal):
    return NATIVE_PREFIX_V6_FIXED_HEADER_SIZE + (
        ordinal * NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE
    )

class TestNativePrefixV6(unittest.TestCase):
    def test_round_trip_is_deterministic_and_only_stage0_is_clear(self):
        prefix, parsed, reader, sector, _, _, islands = _fixture()
        repeated, repeated_parsed, _, _, _, _, _ = _fixture()

        self.assertEqual(prefix, repeated)
        self.assertEqual(parsed, repeated_parsed)
        self.assertTrue(prefix.startswith(NATIVE_PREFIX_MAGIC_V6))
        self.assertEqual(len(parsed.sections), 7)
        self.assertEqual(parsed.stage0, reader.stage0)
        self.assertEqual(parsed.main_reader, reader.main_reader)
        self.assertEqual(parsed.sector_graph, sector)
        self.assertEqual(
            tuple(section.kind for section in parsed.island_sections),
            (
                NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
                NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
                NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND,
            ),
        )
        self.assertEqual(
            tuple(section.data for section in parsed.island_sections),
            tuple(item.image for item in islands),
        )
        self.assertIn(reader.stage0, prefix)
        for plaintext in (
            reader.main_reader,
            sector,
            parsed.island_catalog,
            *(item.image for item in islands),
        ):
            self.assertNotIn(plaintext, prefix)
        for section in parsed.sections[1:]:
            self.assertTrue(section.encrypted)
            self.assertNotEqual(section.nonce, bytes(24))
            self.assertNotEqual(section.tag, bytes(16))
        fields = parsed.as_fingerprint_fields()
        self.assertEqual(fields["native_prefix_version"], 6)
        self.assertEqual(fields["native_prefix_v6_section_count"], 7)

    def test_catalog_is_canonical_and_rejects_duplicate_identity(self):
        islands = (_island(1), _island(2), _island(3, backend="cython"))
        catalog = build_native_prefix_v6_catalog(islands)
        entries = parse_native_prefix_v6_catalog(catalog)
        self.assertEqual(tuple(item["island_id"] for item in entries), tuple(
            item.island_id for item in islands
        ))
        self.assertEqual(
            tuple(item["section_ordinal"] for item in entries),
            (4, 5, 6),
        )

        with self.assertRaises(ValueError):
            build_native_prefix_v6_catalog((islands[1], islands[0]))
        with self.assertRaises(ValueError):
            build_native_prefix_v6_catalog((islands[0], islands[0]))
        duplicate_function = NativePrefixV6Island(
            island_id=(4).to_bytes(16, "big"),
            backend="aot",
            image=b"other-image",
            function_ids=islands[0].function_ids,
            manifest_digest=_digest("other-manifest"),
        )
        with self.assertRaises(ValueError):
            build_native_prefix_v6_catalog((islands[0], duplicate_function))

    def test_descriptor_ciphertext_and_context_mutations_are_rejected(self):
        prefix, parsed, _, _, _, _, _ = _fixture()
        island = parsed.sections[4]
        descriptor = _descriptor_offset(4)
        fixed_start = len(NATIVE_PREFIX_MAGIC_V6)
        mutations = {
            "ciphertext": island.offset,
            "kind": descriptor,
            "flags": descriptor + 1,
            "codec": descriptor + 2,
            "reserved": descriptor + 3,
            "ordinal": descriptor + 4,
            "offset": descriptor + 8,
            "raw-size": descriptor + 16,
            "packed-size": descriptor + 24,
            "cipher-size": descriptor + 32,
            "raw-digest": descriptor + 40,
            "packed-digest": descriptor + 72,
            "cipher-digest": descriptor + 104,
            "nonce": descriptor + 136,
            "tag": descriptor + 160,
            "island-id": descriptor + 176,
            "target": fixed_start + 1,
            "profile": fixed_start + 2,
            "variant": fixed_start + 4,
        }
        for name, offset in mutations.items():
            with self.subTest(field=name):
                mutated = bytearray(prefix)
                mutated[offset] ^= 0x5A
                with self.assertRaises(ValueError):
                    parse_native_prefix_v6(bytes(mutated), TOKEN)

    def test_authenticated_catalog_cannot_exchange_island_images(self):
        islands = (
            _island(1, image=b"\x7fELF-first-image"),
            _island(2, image=b"\x7fELF-second-image"),
        )
        catalog = build_native_prefix_v6_catalog(islands)
        exchanged = bytearray(catalog)
        entry_size = 96
        image_digest_offset = 64
        left_offset = NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE + image_digest_offset
        right_offset = left_offset + entry_size
        left = bytes(exchanged[left_offset:left_offset + 32])
        exchanged[left_offset:left_offset + 32] = exchanged[
            right_offset:right_offset + 32
        ]
        exchanged[right_offset:right_offset + 32] = left

        with mock.patch.object(
            native_sector,
            "build_native_prefix_v6_catalog",
            return_value=bytes(exchanged),
        ):
            target = resolve_native_target(TARGET_NAME)
            variant = derive_native_variant(target, "maximum", SEED, "prefix-v6-fixture")
            sector = seal_sector_graph(
                ((0, 0, b"main", b"protected-module-v6"),),
                TOKEN,
                target,
                "maximum",
                SEED,
                variant,
            )
            reader = NativeReaderBuild(
                stage0=b"clear-stage0-v6",
                main_reader=b"main-reader-v6-payload",
                variant_word=variant.word,
                variant=variant,
                target=target,
                profile="maximum",
            )
            prefix = build_native_prefix_v6(
                reader, sector, TOKEN, SEED, islands=islands,
            )
        with self.assertRaisesRegex(ValueError, "catalog/image binding"):
            parse_native_prefix_v6(prefix, TOKEN)

    def test_catalog_rejects_noncanonical_binary_header_and_entry_fields(self):
        catalog = build_native_prefix_v6_catalog((_island(1), _island(2)))
        mutations = {
            "version": len(NATIVE_PREFIX_V6_CATALOG_MAGIC),
            "header-size": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 2,
            "entry-size": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 4,
            "function-size": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 6,
            "island-count": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 8,
            "function-count": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 12,
            "entries-offset": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 16,
            "functions-offset": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 20,
            "total-size": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 24,
            "header-reserved": len(NATIVE_PREFIX_V6_CATALOG_MAGIC) + 28,
            "backend": NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE,
            "abi": NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE + 1,
            "entry-reserved": NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE + 2,
            "ordinal": NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE + 4,
            "function-start": NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE + 8,
            "function-count-entry": NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE + 12,
            "island-id": NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE + 16,
        }
        for name, offset in mutations.items():
            with self.subTest(field=name):
                mutated = bytearray(catalog)
                mutated[offset] ^= 0x5A
                with self.assertRaises(ValueError):
                    parse_native_prefix_v6_catalog(bytes(mutated))

        with self.assertRaises(ValueError):
            parse_native_prefix_v6_catalog(catalog[:-1])

    def test_section_limit_accepts_1024_and_rejects_1025(self):
        target = resolve_native_target(TARGET_NAME)
        variant = derive_native_variant(target, "maximum", SEED, "prefix-v6-limit")
        sector = seal_sector_graph(
            ((0, 0, b"main", b"v6-limit"),), TOKEN, target, "maximum", SEED, variant,
        )
        reader = NativeReaderBuild(
            stage0=b"s",
            main_reader=b"r",
            variant_word=variant.word,
            variant=variant,
            target=target,
            profile="maximum",
        )
        accepted = tuple(
            _island(index, image=b"E" + index.to_bytes(2, "big"))
            for index in range(1, NATIVE_PREFIX_V6_MAX_SECTIONS - 3)
        )

        def store_only(data, **_kwargs):
            return PackedBlob(CODEC_STORE, len(data), bytes(data))

        with mock.patch.object(native_sector, "pack_lossless", side_effect=store_only):
            prefix = build_native_prefix_v6(
                reader, sector, TOKEN, SEED, islands=accepted,
            )
        parsed = parse_native_prefix_v6(prefix, TOKEN)
        self.assertEqual(len(parsed.sections), NATIVE_PREFIX_V6_MAX_SECTIONS)

        rejected = accepted + (_island(NATIVE_PREFIX_V6_MAX_SECTIONS),)
        with self.assertRaisesRegex(ValueError, "hard limit"):
            build_native_prefix_v6(
                reader, sector, TOKEN, SEED, islands=rejected,
            )

    def test_prefix_v5_remains_readable_after_v6_addition(self):
        _, _, reader, sector, target, variant, _ = _fixture()
        prefix = build_native_prefix_v5(
            reader,
            sector,
            TOKEN,
            SEED,
            aot_bytes=b"legacy-aot-image",
            cython_bytes=b"legacy-cython-image",
        )
        parsed = parse_native_prefix_v5(
            prefix,
            TOKEN,
            expected_target=target,
            expected_profile="maximum",
            expected_variant_word=variant.word,
        )
        self.assertEqual(parsed.aot_bytes, b"legacy-aot-image")
        self.assertEqual(parsed.cython_bytes, b"legacy-cython-image")

if __name__ == "__main__":
    unittest.main()
