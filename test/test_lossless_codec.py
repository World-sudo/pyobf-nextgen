import unittest

from pyobfuscator.packaging.lossless_codec import (
    CODEC_DEFLATE_RAW,
    CODEC_LZMA,
    CODEC_STORE,
    pack_lossless,
    unpack_lossless,
)

class LosslessCodecTests(unittest.TestCase):
    def test_all_codecs_roundtrip(self):
        samples = (b'', b'abc' * 1000, bytes(range(256)) * 4)
        for sample in samples:
            for codec in (CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA):
                with self.subTest(size=len(sample), codec=codec):
                    packed = pack_lossless(sample, candidate_codecs=(codec,))
                    self.assertEqual(packed.codec, codec)
                    self.assertEqual(unpack_lossless(codec, packed.data, len(sample)), sample)

    def test_selection_is_deterministic_and_prefers_smallest(self):
        sample = (b'route-only-record\0' * 500) + b'end'
        first = pack_lossless(sample)
        second = pack_lossless(sample)
        self.assertEqual(first, second)
        self.assertLessEqual(first.packed_size, len(sample))

    def test_repetitive_structured_data_selects_lzma(self):
        sample = b'route-only-record\0' * 10_000
        packed = pack_lossless(sample)
        self.assertEqual(packed.codec, CODEC_LZMA)
        self.assertEqual(
            unpack_lossless(packed.codec, packed.data, len(sample)),
            sample,
        )

    def test_high_entropy_data_can_fall_back_to_store(self):
        sample = bytes((index * 73 + 19) & 0xff for index in range(4096))
        packed = pack_lossless(sample)
        self.assertEqual(unpack_lossless(packed.codec, packed.data, len(sample)), sample)
        self.assertLessEqual(packed.packed_size, len(sample))

    def test_corrupt_or_wrong_size_data_is_rejected(self):
        packed = pack_lossless(b'payload' * 200)
        with self.assertRaises(ValueError):
            unpack_lossless(packed.codec, packed.data[:-1], packed.plain_size)
        with self.assertRaises(ValueError):
            unpack_lossless(packed.codec, packed.data, packed.plain_size + 1)

    def test_xz_truncation_and_trailing_data_are_rejected(self):
        sample = b'native-function-record\0' * 10_000
        packed = pack_lossless(sample, candidate_codecs=(CODEC_LZMA,))
        self.assertEqual(packed.codec, CODEC_LZMA)
        with self.assertRaises(ValueError):
            unpack_lossless(CODEC_LZMA, packed.data[:-1], len(sample))
        with self.assertRaises(ValueError):
            unpack_lossless(CODEC_LZMA, packed.data + b'trailing', len(sample))

    def test_invalid_codec_is_rejected(self):
        with self.assertRaises(ValueError):
            pack_lossless(b'x', candidate_codecs=(99,))
        with self.assertRaises(ValueError):
            unpack_lossless(99, b'x', 1)

if __name__ == '__main__':
    unittest.main()
