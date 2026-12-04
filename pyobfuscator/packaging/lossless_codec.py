"""Deterministic, authenticated-layer lossless packing primitives.

This module only operates on plaintext records before the existing encryption
and authentication steps.  It deliberately has no cryptographic role: the
codec id, sizes, and the resulting bytes are authenticated by their caller.
"""

from __future__ import annotations

import lzma
import struct
import zlib
from dataclasses import dataclass
from typing import Iterable, Sequence, Tuple

CODEC_STORE = 0
CODEC_DEFLATE_RAW = 1
CODEC_LZMA = 2
# Compatibility-only decoder for records emitted before the codec field was
# introduced.  New records never select this codec.
CODEC_ZLIB_WRAPPED = 3
CODEC_NAMES = {
    CODEC_STORE: 'STORE',
    CODEC_DEFLATE_RAW: 'DEFLATE-RAW',
    CODEC_LZMA: 'LZMA',
    CODEC_ZLIB_WRAPPED: 'ZLIB-WRAPPED(legacy)',
}

@dataclass(frozen=True)
class PackedBlob:
    codec: int
    plain_size: int
    data: bytes

    @property
    def packed_size(self) -> int:
        return len(self.data)

    @property
    def codec_name(self) -> str:
        return CODEC_NAMES.get(self.codec, 'UNKNOWN')

def _validate_candidate_codecs(candidate_codecs: Sequence[int]) -> Tuple[int, ...]:
    if not candidate_codecs:
        raise ValueError('lossless codec candidate list must not be empty')
    result = []
    seen = set()
    for codec in candidate_codecs:
        if type(codec) is not int or codec in seen or codec not in (
            CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA,
        ):
            raise ValueError('invalid lossless codec candidate')
        seen.add(codec)
        result.append(codec)
    return tuple(result)

def _raw_deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    return compressor.compress(data) + compressor.flush()

def _encode(codec: int, data: bytes) -> bytes:
    if codec == CODEC_STORE:
        return bytes(data)
    if codec == CODEC_DEFLATE_RAW:
        return _raw_deflate(data)
    if codec == CODEC_LZMA:
        return lzma.compress(data, format=lzma.FORMAT_XZ, preset=6)
    raise ValueError('unknown lossless codec {}'.format(codec))

def _decode(codec: int, data: bytes) -> bytes:
    if codec == CODEC_STORE:
        return bytes(data)
    if codec == CODEC_DEFLATE_RAW:
        decoder = zlib.decompressobj(wbits=-15)
        plain = decoder.decompress(data)
        plain += decoder.flush()
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError('raw DEFLATE stream was not consumed exactly')
        return plain
    if codec == CODEC_LZMA:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        plain = decoder.decompress(data)
        if not decoder.eof or decoder.unused_data:
            raise ValueError('XZ stream was not consumed exactly')
        return plain
    if codec == CODEC_ZLIB_WRAPPED:
        return zlib.decompress(data)
    raise ValueError('unknown lossless codec {}'.format(codec))

def pack_lossless(
    data: bytes,
    *,
    candidate_codecs: Sequence[int] = (CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA),
) -> PackedBlob:
    """Select the smallest deterministic representation of *data*.

    Ties are resolved by candidate order.  STORE is always available, so a
    codec failure never changes the protected record count or its boundaries.
    """

    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError('lossless codec input must be bytes-like')
    plain = bytes(data)
    candidate_codecs = _validate_candidate_codecs(candidate_codecs)
    candidates = []
    for codec in candidate_codecs:
        try:
            encoded = _encode(codec, plain)
            if _decode(codec, encoded) != plain:
                raise ValueError('lossless codec roundtrip failed')
        except (OSError, ValueError, lzma.LZMAError, zlib.error):
            continue
        candidates.append((len(encoded), len(candidates), codec, encoded))
    if not candidates:
        raise RuntimeError('no lossless codec candidate succeeded')
    _, _, codec, encoded = min(candidates, key=lambda item: (item[0], item[1]))
    return PackedBlob(codec=codec, plain_size=len(plain), data=encoded)

def unpack_lossless(codec: int, data: bytes, plain_size: int) -> bytes:
    """Decode and strictly validate one packed record."""

    if type(codec) is not int or codec not in CODEC_NAMES:
        raise ValueError('unknown lossless codec')
    if type(plain_size) is not int or plain_size < 0:
        raise ValueError('invalid lossless plain size')
    try:
        plain = _decode(codec, bytes(data))
    except (OSError, ValueError, lzma.LZMAError, zlib.error):
        raise ValueError('lossless codec decode failed') from None
    if len(plain) != plain_size:
        raise ValueError('lossless codec size mismatch')
    return plain

def pack_u32(codec: int, plain_size: int, packed_size: int) -> bytes:
    """Canonical compact codec metadata for authenticated descriptors."""

    if codec not in CODEC_NAMES or plain_size < 0 or packed_size < 0:
        raise ValueError('invalid lossless codec metadata')
    return struct.pack('>BQQ', codec, plain_size, packed_size)

def codec_name(codec: int) -> str:
    if codec not in CODEC_NAMES:
        raise ValueError('unknown lossless codec')
    return CODEC_NAMES[codec]
