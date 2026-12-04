"""Stable build metrics for comparing protection structure independently of size.

The fingerprint deliberately contains structural and execution-budget fields,
not compressed byte counts.  A smaller artifact is only an optimization when
this value remains unchanged for the same build inputs.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from collections.abc import Mapping as MappingABC
from typing import Any, Mapping, Optional, Sequence, Tuple, Union

from .lossless_codec import (
    CODEC_DEFLATE_RAW,
    CODEC_LZMA,
    CODEC_STORE,
    PackedBlob,
    _validate_candidate_codecs,
    pack_lossless,
)

@dataclass(frozen=True)
class CompressionMetric:
    name: str
    codec: str
    plain_size: int
    packed_size: int
    elapsed_ms: float

    @property
    def saved_bytes(self) -> int:
        return int(self.plain_size) - int(self.packed_size)

    def as_dict(self) -> Mapping[str, Any]:
        return {
            'name': self.name,
            'codec': self.codec,
            'plain_size': int(self.plain_size),
            'packed_size': int(self.packed_size),
            'saved_bytes': self.saved_bytes,
            'elapsed_ms': round(float(self.elapsed_ms), 3),
        }

class CompressionMetricsCollector:
    """Collect deterministic compression choices without changing structure."""

    def __init__(self, candidate_codecs: Sequence[int] = (
        CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA,
    )) -> None:
        self._candidate_codecs = _validate_candidate_codecs(candidate_codecs)
        self._items = []

    @property
    def candidate_codecs(self) -> Tuple[int, ...]:
        return self._candidate_codecs

    def pack(self, data: bytes, name: str) -> PackedBlob:
        started = time.perf_counter()
        packed = pack_lossless(data, candidate_codecs=self._candidate_codecs)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self._items.append(CompressionMetric(
            name=str(name),
            codec=packed.codec_name,
            plain_size=packed.plain_size,
            packed_size=packed.packed_size,
            elapsed_ms=elapsed_ms,
        ))
        return packed

    def observe(self, name: str, codec: str, plain_size: int, packed_size: int) -> None:
        """Record an already-compressed physical representation."""

        self._items.append(CompressionMetric(
            name=str(name),
            codec=str(codec),
            plain_size=int(plain_size),
            packed_size=int(packed_size),
            elapsed_ms=0.0,
        ))

    def extend(self, items: Sequence[CompressionMetric]) -> None:
        self._items.extend(items)

    def snapshot(self) -> Tuple[CompressionMetric, ...]:
        return tuple(self._items)

def _freeze_metric_value(value: Any) -> Any:
    """Convert transform statistics to a deterministic, comparable shape."""

    if isinstance(value, MappingABC):
        return tuple(
            (str(key), _freeze_metric_value(item))
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        )
    if isinstance(value, (tuple, list)):
        return tuple(_freeze_metric_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted((_freeze_metric_value(item) for item in value), key=repr))
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise TypeError('transform metric contains unsupported value {!r}'.format(
        type(value).__name__,
    ))

def canonicalize_transform_metrics(
    metrics: Sequence[Mapping[str, Any]] = (),
) -> Tuple[Tuple[str, Tuple[Tuple[str, Any], ...]], ...]:
    """Canonicalize per-transform metrics for exact baseline comparison.

    The metric label is deliberately separate from its values so repeated
    transforms in different modules remain visible.  Build timing is useful
    for audit output but is deliberately excluded from the structural
    fingerprint so a slower or faster machine cannot change the protection
    identity of an otherwise identical build.
    """

    volatile_keys = frozenset({'elapsed_ms', 'elapsed_seconds', 'duration_ms'})
    result = []
    for item in metrics:
        if not isinstance(item, MappingABC):
            raise TypeError('transform metric must be a mapping')
        label = str(item.get('label', item.get('transform', 'unknown')))
        values = item.get('stats', {})
        if not isinstance(values, MappingABC):
            raise TypeError('transform metric stats must be a mapping')
        frozen = _freeze_metric_value({
            key: item for key, item in values.items()
            if str(key) not in volatile_keys
        })
        if not isinstance(frozen, tuple):
            raise TypeError('transform metric stats must freeze to a mapping')
        result.append((label, frozen))
    return tuple(result)

def _thaw_metric_value(value: Any) -> Any:
    if isinstance(value, tuple):
        if all(
            isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str)
            for item in value
        ):
            return {item[0]: _thaw_metric_value(item[1]) for item in value}
        return [_thaw_metric_value(item) for item in value]
    return value

def _normalize_sha256_digest(
    value: Optional[Union[bytes, str]],
    *,
    label: str,
) -> Optional[str]:
    """Return a lowercase hexadecimal SHA-256 digest for canonical output."""

    if value is None:
        return None
    if isinstance(value, bytes):
        if len(value) != hashlib.sha256().digest_size:
            raise ValueError('{} must be a 32-byte SHA-256 digest'.format(label))
        return value.hex()
    if isinstance(value, str):
        if len(value) != hashlib.sha256().digest_size * 2:
            raise ValueError('{} must be a 64-character SHA-256 digest'.format(label))
        try:
            return bytes.fromhex(value).hex()
        except ValueError:
            raise ValueError('{} must be a hexadecimal SHA-256 digest'.format(label)) from None
    raise TypeError('{} must be bytes, hexadecimal text, or None'.format(label))

def _normalize_blake2s_digest(
    value: Optional[Union[bytes, str]],
    *,
    label: str,
) -> Optional[str]:
    """Return a lowercase hexadecimal BLAKE2s-256 digest."""

    if value is None:
        return None
    if isinstance(value, bytes):
        if len(value) != hashlib.blake2s().digest_size:
            raise ValueError('{} must be a 32-byte BLAKE2s digest'.format(label))
        return value.hex()
    if isinstance(value, str):
        if len(value) != hashlib.blake2s().digest_size * 2:
            raise ValueError('{} must be a 64-character BLAKE2s digest'.format(label))
        try:
            return bytes.fromhex(value).hex()
        except ValueError:
            raise ValueError('{} must be a hexadecimal BLAKE2s digest'.format(label)) from None
    raise TypeError('{} must be bytes, hexadecimal text, or None'.format(label))

_NATIVE_PREFIX_V4_SECTION_NAMES = {
    1: 'native-stage0',
    2: 'native-main-reader-ciphertext',
    3: 'native-sector-graph',
    4: 'native-aot',
    5: 'native-cython',
}
_NATIVE_PREFIX_V4_REQUIRED_KINDS = frozenset((1, 2, 3))
_NATIVE_PREFIX_V6_SECTION_NAMES = {
    1: 'native-stage0',
    2: 'native-main-reader-ciphertext',
    3: 'native-sector-graph',
    4: 'native-island-catalog',
    5: 'native-aot-island',
    6: 'native-cython-island',
    7: 'native-vm-island',
}
_NATIVE_PREFIX_V6_REQUIRED_KINDS = (1, 2, 3, 4)
_NATIVE_PREFIX_V6_ISLAND_KINDS = frozenset((5, 6, 7))

def _canonicalize_int_pairs(
    values: Sequence[Sequence[int]],
    *,
    label: str,
    expected_keys: Sequence[int],
) -> Tuple[Tuple[int, int], ...]:
    try:
        pairs = tuple(tuple(item) for item in values)
    except TypeError:
        raise TypeError('{} must be a sequence of integer pairs'.format(label)) from None
    if (
        len(pairs) != len(expected_keys) or
        any(
            len(pair) != 2 or type(pair[0]) is not int or
            type(pair[1]) is not int or pair[1] < 0
            for pair in pairs
        ) or
        tuple(pair[0] for pair in pairs) != tuple(expected_keys)
    ):
        raise ValueError('{} must contain canonical nonnegative integer pairs'.format(label))
    return pairs

def _canonicalize_kind_digests(
    values: Sequence[Sequence[object]],
) -> Tuple[Tuple[int, Optional[str]], ...]:
    try:
        pairs = tuple(tuple(item) for item in values)
    except TypeError:
        raise TypeError('native Sector kind digests must be a sequence of pairs') from None
    if (
        len(pairs) != 5 or any(len(pair) != 2 for pair in pairs) or
        tuple(pair[0] for pair in pairs) != tuple(range(5))
    ):
        raise ValueError('native Sector kind digests must use canonical kinds 0 through 4')
    result = tuple(
        (
            int(kind),
            _normalize_blake2s_digest(
                digest,
                label='native Sector kind {} digest'.format(kind),
            ),
        )
        for kind, digest in pairs
    )
    return result

def _canonicalize_prefix_v4_sections(
    sections: Sequence[Mapping[str, object]],
    *,
    require_v5_aead: bool = False,
) -> Tuple[Tuple[object, ...], ...]:
    if isinstance(sections, MappingABC):
        raise TypeError('native Prefix V4 sections must be a sequence of mappings')
    try:
        values = tuple(sections)
    except TypeError:
        raise TypeError('native Prefix V4 sections must be a sequence of mappings') from None
    if not values:
        return ()
    result = []
    previous_end = None
    for ordinal, section in enumerate(values):
        if not isinstance(section, MappingABC):
            raise TypeError('native Prefix V4 section must be a mapping')
        kind = section.get('kind')
        if type(kind) is not int or kind not in _NATIVE_PREFIX_V4_SECTION_NAMES:
            raise ValueError('native Prefix V4 section kind is invalid')
        name = section.get('name', _NATIVE_PREFIX_V4_SECTION_NAMES[kind])
        flags = section.get('flags')
        codec = section.get('codec')
        offset = section.get('offset')
        raw_size = section.get('raw_size')
        packed_size = section.get('packed_size')
        expected_flags = 1 if kind in _NATIVE_PREFIX_V4_REQUIRED_KINDS else 0
        if require_v5_aead and kind == 1:
            expected_flags |= 0x02
        # Prefix V5 encrypts the packed representation, but its native gate
        # supports the same STORE/raw-DEFLATE/XZ-LZMA codec set as the V5
        # builder.  AEAD is an orthogonal property, not a codec restriction.
        allowed_codecs = (0, 1, 2)
        if (
            name != _NATIVE_PREFIX_V4_SECTION_NAMES[kind] or
            type(flags) is not int or flags != expected_flags or
            type(codec) is not int or codec not in allowed_codecs or
            type(offset) is not int or offset <= 0 or
            type(raw_size) is not int or raw_size <= 0 or
            type(packed_size) is not int or packed_size <= 0 or
            (previous_end is not None and offset != previous_end)
        ):
            raise ValueError('native Prefix V4 section metadata is invalid')
        raw_digest = _normalize_blake2s_digest(
            section.get('raw_digest'),
            label='native Prefix V4 raw section digest',
        )
        packed_digest = _normalize_blake2s_digest(
            section.get('packed_digest'),
            label='native Prefix V4 packed section digest',
        )
        if raw_digest is None or packed_digest is None:
            raise ValueError('native Prefix V4 section digests are required')
        if require_v5_aead:
            section_aead = section.get('section_aead')
            cipher_size = section.get('cipher_size')
            cipher_digest = _normalize_blake2s_digest(
                section.get('cipher_digest'),
                label='native Prefix V5 ciphertext digest',
            )
            expected_aead = kind != 1
            if (
                type(section_aead) is not bool or section_aead != expected_aead or
                type(cipher_size) is not int or cipher_size <= 0 or
                cipher_digest is None
            ):
                raise ValueError('native Prefix V5 section AEAD metadata is invalid')
            if kind == 1 and cipher_size != packed_size:
                raise ValueError('native Prefix V5 bootstrap ciphertext size is invalid')
        # ``codec``, offset, packed size, and packed digest are authenticated
        # wire facts, but not protection-budget facts: lossless selection is
        # expressly allowed to change them.  Retain only the stable raw-image
        # identity in the fingerprint's canonical representation.
        result.append((kind, str(name), flags, raw_size, raw_digest))
        previous_end = offset + packed_size
    kinds = tuple(item[0] for item in result)
    canonical_kinds = tuple(kind for kind in range(1, 6) if kind in kinds)
    if (
        not _NATIVE_PREFIX_V4_REQUIRED_KINDS.issubset(kinds) or
        len(kinds) != len(set(kinds)) or kinds != canonical_kinds
    ):
        raise ValueError('native Prefix V4 section set is invalid')
    return tuple(result)

def _prefix_v4_section_digest(sections: Sequence[Tuple[object, ...]]) -> str:
    """Digest the immutable Prefix V4 protection layout.

    The runtime Prefix descriptor authenticates codec, packed size, offset,
    and packed digest.  Those facts intentionally differ when the lossless
    second pass picks DEFLATE or LZMA, so including them here would turn a
    physical encoding improvement into a false protection-budget regression.
    This fingerprint therefore covers the section identity, requiredness,
    uncompressed byte count, and uncompressed digest.  A missing/replaced raw
    image still changes it; packed-image integrity remains enforced by the
    authenticated Prefix parser.
    """

    material = json.dumps(
        [
            (
                section[0], section[2], section[3], section[4],
            )
            for section in sections
        ],
        separators=(',', ':'),
    ).encode('ascii')
    return hashlib.blake2s(
        b'pyobfuscator-native-prefix-v4-sections\0' + material,
    ).hexdigest()

def _normalize_prefix_v6_island_id(value: object) -> str:
    """Normalize one authenticated 16-byte Prefix V6 island identity."""

    if isinstance(value, bytes):
        if len(value) != 16:
            raise ValueError('native Prefix V6 island ID must contain 16 bytes')
        return value.hex()
    if isinstance(value, str):
        if len(value) != 32:
            raise ValueError('native Prefix V6 island ID must be 32 hexadecimal characters')
        try:
            return bytes.fromhex(value).hex()
        except ValueError:
            raise ValueError('native Prefix V6 island ID must be hexadecimal') from None
    raise TypeError('native Prefix V6 island ID must be bytes or hexadecimal text')

def _canonicalize_prefix_v6_sections(
    sections: Sequence[Mapping[str, object]],
) -> Tuple[Tuple[object, ...], ...]:
    """Validate the dynamic, repeated-island Prefix V6 descriptor layout.

    V4/V5 has one canonical instance of each section kind.  V6 deliberately
    permits many AOT/Cython section kinds, so it needs a separate validator
    rather than weakening the historical unique-kind rules.
    """

    if isinstance(sections, MappingABC):
        raise TypeError('native Prefix V6 sections must be a sequence of mappings')
    try:
        values = tuple(sections)
    except TypeError:
        raise TypeError('native Prefix V6 sections must be a sequence of mappings') from None
    if len(values) < len(_NATIVE_PREFIX_V6_REQUIRED_KINDS):
        raise ValueError('native Prefix V6 required sections are missing')

    result = []
    previous_end = None
    island_ids = set()
    for ordinal, section in enumerate(values):
        if not isinstance(section, MappingABC):
            raise TypeError('native Prefix V6 section must be a mapping')
        kind = section.get('kind')
        if type(kind) is not int or kind not in _NATIVE_PREFIX_V6_SECTION_NAMES:
            raise ValueError('native Prefix V6 section kind is invalid')
        name = section.get('name', _NATIVE_PREFIX_V6_SECTION_NAMES[kind])
        flags = section.get('flags')
        codec = section.get('codec')
        stored_ordinal = section.get('ordinal')
        offset = section.get('offset')
        raw_size = section.get('raw_size')
        packed_size = section.get('packed_size')
        cipher_size = section.get('cipher_size')
        section_aead = section.get('section_aead')
        expected_kind = (
            _NATIVE_PREFIX_V6_REQUIRED_KINDS[ordinal]
            if ordinal < len(_NATIVE_PREFIX_V6_REQUIRED_KINDS) else None
        )
        required = expected_kind is not None
        expected_flags = 1 if required else 0
        if kind == 1:
            expected_flags |= 0x02
        if name != _NATIVE_PREFIX_V6_SECTION_NAMES[kind]:
            raise ValueError('native Prefix V6 section ordering is invalid')
        if required:
            if kind != expected_kind:
                raise ValueError('native Prefix V6 section ordering is invalid')
        elif kind not in _NATIVE_PREFIX_V6_ISLAND_KINDS:
            raise ValueError('native Prefix V6 section ordering is invalid')
        if (
            type(flags) is not int or flags != expected_flags or
            type(codec) is not int or codec not in (0, 1, 2) or
            type(stored_ordinal) is not int or stored_ordinal != ordinal or
            type(offset) is not int or offset <= 0 or
            type(raw_size) is not int or raw_size <= 0 or
            type(packed_size) is not int or packed_size <= 0 or
            type(cipher_size) is not int or cipher_size <= 0 or
            type(section_aead) is not bool or section_aead != (kind != 1) or
            (previous_end is not None and offset != previous_end)
        ):
            raise ValueError('native Prefix V6 section metadata is invalid')
        if kind == 1 and (
            codec != 0 or raw_size != packed_size or
            packed_size != cipher_size
        ):
            raise ValueError('native Prefix V6 bootstrap section is invalid')
        if kind != 1 and cipher_size != packed_size:
            raise ValueError('native Prefix V6 encrypted section size is invalid')

        raw_digest = _normalize_blake2s_digest(
            section.get('raw_digest'),
            label='native Prefix V6 raw section digest',
        )
        packed_digest = _normalize_blake2s_digest(
            section.get('packed_digest'),
            label='native Prefix V6 packed section digest',
        )
        cipher_digest = _normalize_blake2s_digest(
            section.get('cipher_digest'),
            label='native Prefix V6 ciphertext section digest',
        )
        nonce = _normalize_prefix_v6_nonce_or_tag(
            section.get('nonce'), size=24, label='native Prefix V6 section nonce',
        )
        tag = _normalize_prefix_v6_nonce_or_tag(
            section.get('tag'), size=16, label='native Prefix V6 section tag',
        )
        island_id = _normalize_prefix_v6_island_id(section.get('island_id'))
        if raw_digest is None or packed_digest is None or cipher_digest is None:
            raise ValueError('native Prefix V6 section digests are required')
        if kind == 1:
            if (
                island_id != '0' * 32 or nonce != '0' * 48 or tag != '0' * 32 or
                raw_digest != packed_digest or packed_digest != cipher_digest
            ):
                raise ValueError('native Prefix V6 bootstrap authentication is invalid')
        elif required:
            if island_id != '0' * 32:
                raise ValueError('native Prefix V6 core section identity is invalid')
        else:
            if island_id == '0' * 32 or island_id in island_ids:
                raise ValueError('native Prefix V6 island identity is invalid')
            island_ids.add(island_id)

        result.append((
            kind, str(name), flags, codec, stored_ordinal, offset, raw_size,
            packed_size, cipher_size, raw_digest, packed_digest, cipher_digest,
            nonce, tag, island_id, section_aead,
        ))
        previous_end = offset + cipher_size

    if tuple(item[0] for item in result[:4]) != _NATIVE_PREFIX_V6_REQUIRED_KINDS:
        raise ValueError('native Prefix V6 required section order is invalid')
    return tuple(result)

def _normalize_prefix_v6_nonce_or_tag(
    value: object,
    *,
    size: int,
    label: str,
) -> str:
    if isinstance(value, bytes):
        if len(value) != size:
            raise ValueError('{} has an invalid size'.format(label))
        return value.hex()
    if isinstance(value, str):
        if len(value) != size * 2:
            raise ValueError('{} has an invalid size'.format(label))
        try:
            return bytes.fromhex(value).hex()
        except ValueError:
            raise ValueError('{} must be hexadecimal'.format(label)) from None
    raise TypeError('{} must be bytes or hexadecimal text'.format(label))

def _prefix_v6_section_digest(sections: Sequence[Tuple[object, ...]]) -> str:
    """Return the native Prefix V6 wire-descriptor digest.

    This intentionally covers the packed/cipher representation and nonce/tag:
    V6 descriptors are a fixed authenticated release input, unlike the
    compression-tolerant V4/V5 structural comparison surface.
    """

    material = json.dumps(
        [
            (
                section[0], section[2], section[3], section[4], section[5],
                section[6], section[7], section[8], section[9], section[10],
                section[11], section[12], section[13], section[14],
            )
            for section in sections
        ],
        separators=(',', ':'),
    ).encode('ascii')
    return hashlib.blake2s(
        b'pyobfuscator-native-prefix-v6-sections\0' + material,
    ).hexdigest()

def _prefix_v6_structural_sections(
    sections: Sequence[Tuple[object, ...]],
) -> Tuple[Tuple[object, ...], ...]:
    """Project V6 descriptors onto immutable protection structure.

    Prefix descriptors still authenticate their complete wire representation at
    runtime.  The build-time protection budget is different: lossless
    optimization may change codec, offsets, packed/cipher sizes, ciphertext
    digests, nonces and tags without changing the protected section set.
    """

    return tuple(
        (
            section[0],       # kind
            section[1],       # canonical name
            section[2],       # required/A-EAD flags
            section[4],       # logical ordinal
            section[6],       # raw size
            section[9],       # raw image digest
            section[14],      # island identity
            section[15],      # section AEAD presence
        )
        for section in sections
    )

def _prefix_v6_structural_digest(sections: Sequence[Tuple[object, ...]]) -> str:
    material = json.dumps(
        _prefix_v6_structural_sections(sections),
        separators=(',', ':'),
    ).encode('ascii')
    return hashlib.blake2s(
        b'pyobfuscator-native-prefix-v6-structure-v1\0' + material,
    ).hexdigest()

def _combined_native_sector_digest(
    kind_digests: Sequence[Tuple[int, Optional[str]]],
) -> Optional[str]:
    material = bytearray(b'pyobfuscator-native-sector-kind-digest-v1\0')
    for kind, digest in kind_digests:
        if digest is None:
            continue
        material.extend(bytes((kind,)))
        material.extend(bytes.fromhex(digest))
    if len(material) == len(b'pyobfuscator-native-sector-kind-digest-v1\0'):
        return None
    return hashlib.blake2s(bytes(material)).hexdigest()

def _prefix_v4_sections_as_dicts(
    sections: Sequence[Tuple[object, ...]],
) -> list:
    return [
        {
            'kind': item[0],
            'name': item[1],
            'flags': item[2],
            'raw_size': item[3],
            'raw_digest': item[4],
        }
        for item in sections
    ]

def _prefix_v6_sections_as_dicts(
    sections: Sequence[Tuple[object, ...]],
) -> list:
    """Serialize the complete Prefix V6 descriptor identity."""

    return [
        {
            'kind': item[0],
            'name': item[1],
            'flags': item[2],
            'codec': item[3],
            'ordinal': item[4],
            'offset': item[5],
            'raw_size': item[6],
            'packed_size': item[7],
            'cipher_size': item[8],
            'raw_digest': item[9],
            'packed_digest': item[10],
            'cipher_digest': item[11],
            'nonce': item[12],
            'tag': item[13],
            'island_id': item[14],
            'section_aead': item[15],
        }
        for item in sections
    ]

def _canonicalize_android_aot_sections(sections: Sequence[str]) -> Tuple[str, ...]:
    """Record AOT ELF section presence independently of section-table order."""

    if isinstance(sections, str):
        raise TypeError('Android AOT sections must be a sequence of section names')
    try:
        values = tuple(sections)
    except TypeError:
        raise TypeError('Android AOT sections must be a sequence of section names') from None
    if any(not isinstance(value, str) or not value for value in values):
        raise ValueError('Android AOT section names must be non-empty strings')
    return tuple(sorted(set(values)))

def _canonicalize_android_exports(exports: Sequence[str]) -> Tuple[str, ...]:
    if isinstance(exports, str):
        raise TypeError('Android ELF exports must be a sequence of names')
    try:
        values = tuple(exports)
    except TypeError:
        raise TypeError('Android ELF exports must be a sequence of names') from None
    if any(not isinstance(value, str) or not value or '\0' in value for value in values):
        raise ValueError('Android ELF export names must be non-empty text without NUL bytes')
    return tuple(sorted(set(values)))

def _normalize_android_aot_analysis_guard_mode(mode: Optional[str]) -> Optional[str]:
    """Normalize the modes exposed by the Android local analysis guard."""

    if mode is None:
        return None
    if not isinstance(mode, str):
        raise TypeError('Android AOT analysis guard mode must be a string or None')
    normalized = mode.lower()
    if normalized not in ('audit', 'strict'):
        raise ValueError('Android AOT analysis guard mode must be audit or strict')
    return normalized

def _normalize_nonnegative_count(value: object, *, label: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError('{} must be a nonnegative integer'.format(label))
    return value

def _normalize_optional_text(value: Optional[str], *, label: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value or '\0' in value:
        raise ValueError('{} must be non-empty text without NUL bytes'.format(label))
    return value

def _normalize_android_aot_backend(backend: Optional[str]) -> Optional[str]:
    value = _normalize_optional_text(backend, label='Android AOT backend')
    if value is not None and value not in ('tigress', 'omvll'):
        raise ValueError('Android AOT backend must be tigress or omvll')
    return value

def _normalize_android_aot_profile(profile: Optional[str]) -> Optional[str]:
    value = _normalize_optional_text(profile, label='Android AOT profile')
    if value is not None and value not in ('adaptive', 'maximum'):
        raise ValueError('Android AOT profile must be adaptive or maximum')
    return value

def _normalize_android_cython_publish_policy(
    policy: Optional[str],
) -> Optional[str]:
    value = _normalize_optional_text(
        policy,
        label='Android Cython publish policy',
    )
    if value is not None and value not in (
        'simple-typed-only', 'typed-and-fixed-bridge', 'all-eligible',
    ):
        raise ValueError(
            'Android Cython publish policy must be simple-typed-only, '
            'typed-and-fixed-bridge, or all-eligible',
        )
    return value

def _validate_android_aot_candidate_counts(
    *,
    candidate_count: int,
    selected_count: int,
    excluded_count: int,
) -> None:
    if selected_count > candidate_count:
        raise ValueError('Android AOT selected candidates exceed candidates')
    if excluded_count != candidate_count - selected_count:
        raise ValueError('Android AOT excluded candidate count is inconsistent')

def _validate_android_cython_candidate_counts(
    *,
    candidate_count: int,
    simple_typed_count: int,
    bridge_count: int,
    unsupported_count: int,
    selected_count: int,
    selected_simple_typed_count: int,
    selected_bridge_count: int,
    excluded_count: int,
    published_bridge_count: int,
    publish_policy: Optional[str],
) -> None:
    if candidate_count != simple_typed_count + bridge_count + unsupported_count:
        raise ValueError('Android Cython candidate counts are inconsistent')
    if selected_count != selected_simple_typed_count + selected_bridge_count:
        raise ValueError('Android Cython selected candidate counts are inconsistent')
    if selected_count > candidate_count:
        raise ValueError('Android Cython selected candidates exceed candidates')
    if selected_simple_typed_count > simple_typed_count:
        raise ValueError('Android Cython selected typed candidates exceed candidates')
    if selected_bridge_count > bridge_count:
        raise ValueError('Android Cython selected bridge candidates exceed candidates')
    if excluded_count != candidate_count - selected_count:
        raise ValueError('Android Cython excluded candidate count is inconsistent')
    if published_bridge_count > selected_bridge_count:
        raise ValueError('Android Cython published bridges exceed selected bridges')
    if publish_policy == 'simple-typed-only' and (
        selected_bridge_count or published_bridge_count
    ):
        raise ValueError(
            'simple-typed-only Android Cython payload cannot publish bridge candidates',
        )

@dataclass(frozen=True)
class ProtectionFingerprint:
    profile: str
    layers: Tuple[str, ...]
    native_target: Optional[str]
    native_backend: Optional[str]
    handoff_count: int
    project_record_count: int
    module_records: int
    resource_records: int
    catalog_shards: int
    catalog_dialects: Tuple[str, ...]
    record_dialects: Tuple[str, ...]
    descriptor_lane_counts: Tuple[int, ...]
    ratchet_records: int
    resource_directory_records: int
    zip_real_records: Tuple[int, ...]
    zip_decoy_records: Tuple[int, ...]
    zip_witnesses: Tuple[int, ...]
    zip_descriptor_banks: Tuple[int, ...]
    zip_facade_anchors: Tuple[int, ...]
    zip_binder_enabled: Tuple[bool, ...]
    raw_ledger_records: Tuple[int, ...]
    raw_ledger_layout: Tuple[str, ...]
    native_sector_records: int
    native_catalog_shards: int
    native_layout_tag: Optional[int]
    native_function_records: int
    native_function_fallbacks: int
    transform_metrics: Tuple[Tuple[str, Tuple[Tuple[str, Any], ...]], ...] = ()
    android_aot_record_count: int = 0
    android_aot_function_count: int = 0
    android_aot_sections: Tuple[str, ...] = ()
    android_aot_manifest_digest: Optional[str] = None
    android_aot_image_digest: Optional[str] = None
    android_aot_ndk_fingerprint: Optional[str] = None
    android_aot_analysis_guard_mode: Optional[str] = None
    native_prefix_version: Optional[int] = None
    native_prefix_v4_section_kinds: Tuple[int, ...] = ()
    native_prefix_v4_optional_section_kinds: Tuple[int, ...] = ()
    native_prefix_v4_section_digest: Optional[str] = None
    native_prefix_v4_sections: Tuple[Tuple[object, ...], ...] = ()
    native_prefix_v6_section_count: int = 0
    native_prefix_v6_section_digest: Optional[str] = None
    native_prefix_v6_sections: Tuple[Tuple[object, ...], ...] = ()
    native_sector_version: Optional[int] = None
    native_module_records: int = 0
    native_resource_records: int = 0
    native_aot_metadata_records: int = 0
    native_cython_metadata_records: int = 0
    native_metadata_records: int = 0
    native_sector_record_digest: Optional[str] = None
    native_sector_metadata_digest: Optional[str] = None
    native_sector_kind_counts: Tuple[Tuple[int, int], ...] = ()
    native_sector_kind_digests: Tuple[Tuple[int, Optional[str]], ...] = ()
    native_aot_metadata_digest: Optional[str] = None
    native_cython_metadata_digest: Optional[str] = None
    android_cython_record_count: int = 0
    android_cython_function_count: int = 0
    android_cython_sections: Tuple[str, ...] = ()
    android_cython_manifest_digest: Optional[str] = None
    android_cython_image_digest: Optional[str] = None
    android_aot_backend: Optional[str] = None
    android_aot_profile: Optional[str] = None
    android_aot_candidate_count: int = 0
    android_aot_selected_candidate_count: int = 0
    android_aot_excluded_candidate_count: int = 0
    android_aot_selected_cost: int = 0
    android_aot_selection_digest: Optional[str] = None
    android_aot_source_digest: Optional[str] = None
    android_aot_backend_profile_digest: Optional[str] = None
    android_aot_transform_digest: Optional[str] = None
    android_aot_object_digest: Optional[str] = None
    android_aot_exports: Tuple[str, ...] = ()
    android_cython_backend: Optional[str] = None
    android_cython_python_abi: Optional[str] = None
    android_cython_profile: Optional[str] = None
    android_cython_candidate_count: int = 0
    android_cython_simple_typed_count: int = 0
    android_cython_bridge_count: int = 0
    android_cython_unsupported_count: int = 0
    android_cython_selected_count: int = 0
    android_cython_selected_simple_typed_count: int = 0
    android_cython_selected_bridge_count: int = 0
    android_cython_excluded_count: int = 0
    android_cython_published_bridge_count: int = 0
    android_cython_selected_cost: int = 0
    android_cython_selection_digest: Optional[str] = None
    android_cython_candidate_report_digest: Optional[str] = None
    android_cython_metadata_digest: Optional[str] = None
    android_cython_source_digest: Optional[str] = None
    android_cython_toolchain_digest: Optional[str] = None
    android_cython_sdk_digest: Optional[str] = None
    android_cython_publish_policy: Optional[str] = None
    android_cython_exports: Tuple[str, ...] = ()
    native_vm_function_count: int = 0
    native_vm_island_count: int = 0
    native_vm_image_digests: Tuple[str, ...] = ()

    def as_dict(self) -> Mapping[str, Any]:
        result = {
            'profile': self.profile,
            'layers': list(self.layers),
            'native_target': self.native_target,
            'native_backend': self.native_backend,
            'handoff_count': int(self.handoff_count),
            'project_record_count': int(self.project_record_count),
            'module_records': int(self.module_records),
            'resource_records': int(self.resource_records),
            'catalog_shards': int(self.catalog_shards),
            'catalog_dialects': list(self.catalog_dialects),
            'record_dialects': list(self.record_dialects),
            'descriptor_lane_counts': list(self.descriptor_lane_counts),
            'ratchet_records': int(self.ratchet_records),
            'resource_directory_records': int(self.resource_directory_records),
            'zip_real_records': list(self.zip_real_records),
            'zip_decoy_records': list(self.zip_decoy_records),
            'zip_witnesses': list(self.zip_witnesses),
            'zip_descriptor_banks': list(self.zip_descriptor_banks),
            'zip_facade_anchors': list(self.zip_facade_anchors),
            'zip_binder_enabled': list(self.zip_binder_enabled),
            'raw_ledger_records': list(self.raw_ledger_records),
            'raw_ledger_layout': list(self.raw_ledger_layout),
            'native_sector_records': int(self.native_sector_records),
            'native_catalog_shards': int(self.native_catalog_shards),
            'native_layout_tag': self.native_layout_tag,
            'native_function_records': int(self.native_function_records),
            'native_function_fallbacks': int(self.native_function_fallbacks),
            'transform_metrics': [
                {
                    'label': label,
                    'stats': _thaw_metric_value(stats),
                }
                for label, stats in self.transform_metrics
            ],
        }
        if any((
            self.android_aot_record_count,
            self.android_aot_function_count,
            self.android_aot_sections,
            self.android_aot_manifest_digest,
            self.android_aot_image_digest,
            self.android_aot_ndk_fingerprint,
            self.android_aot_analysis_guard_mode,
        )):
            result.update({
                'android_aot_record_count': int(self.android_aot_record_count),
                'android_aot_function_count': int(self.android_aot_function_count),
                'android_aot_sections': list(self.android_aot_sections),
                'android_aot_manifest_digest': self.android_aot_manifest_digest,
                'android_aot_image_digest': self.android_aot_image_digest,
                'android_aot_ndk_fingerprint': self.android_aot_ndk_fingerprint,
                'android_aot_analysis_guard_mode': self.android_aot_analysis_guard_mode,
            })
        if any((
            self.android_aot_backend,
            self.android_aot_profile,
            self.android_aot_candidate_count,
            self.android_aot_selected_candidate_count,
            self.android_aot_excluded_candidate_count,
            self.android_aot_selected_cost,
            self.android_aot_selection_digest,
            self.android_aot_source_digest,
            self.android_aot_backend_profile_digest,
            self.android_aot_transform_digest,
            self.android_aot_object_digest,
            self.android_aot_exports,
        )):
            result.update({
                'android_aot_backend': self.android_aot_backend,
                'android_aot_profile': self.android_aot_profile,
                'android_aot_candidate_count': int(self.android_aot_candidate_count),
                'android_aot_selected_candidate_count': int(
                    self.android_aot_selected_candidate_count,
                ),
                'android_aot_excluded_candidate_count': int(
                    self.android_aot_excluded_candidate_count,
                ),
                'android_aot_selected_cost': int(self.android_aot_selected_cost),
                'android_aot_selection_digest': self.android_aot_selection_digest,
                'android_aot_source_digest': self.android_aot_source_digest,
                'android_aot_backend_profile_digest': (
                    self.android_aot_backend_profile_digest
                ),
                'android_aot_transform_digest': self.android_aot_transform_digest,
                'android_aot_object_digest': self.android_aot_object_digest,
                'android_aot_exports': list(self.android_aot_exports),
            })
        if self.native_prefix_version == 6:
            result.update({
                'native_prefix_version': int(self.native_prefix_version),
                'native_prefix_v6_section_count': int(
                    self.native_prefix_v6_section_count,
                ),
                'native_prefix_v6_section_digest': self.native_prefix_v6_section_digest,
                'native_prefix_v6_sections': [
                    list(section) for section in _prefix_v6_structural_sections(
                        self.native_prefix_v6_sections,
                    )
                ],
            })
        elif self.native_prefix_version is not None:
            result.update({
                'native_prefix_version': int(self.native_prefix_version),
                'native_prefix_v4_section_kinds': list(
                    self.native_prefix_v4_section_kinds,
                ),
                'native_prefix_v4_optional_section_kinds': list(
                    self.native_prefix_v4_optional_section_kinds,
                ),
                'native_prefix_v4_section_digest': self.native_prefix_v4_section_digest,
                'native_prefix_v4_sections': _prefix_v4_sections_as_dicts(
                    self.native_prefix_v4_sections,
                ),
            })
        if self.native_sector_version is not None:
            result.update({
                'native_sector_version': int(self.native_sector_version),
                'native_module_records': int(self.native_module_records),
                'native_resource_records': int(self.native_resource_records),
                'native_aot_metadata_records': int(self.native_aot_metadata_records),
                'native_cython_metadata_records': int(self.native_cython_metadata_records),
                'native_metadata_records': int(self.native_metadata_records),
                'native_sector_record_digest': self.native_sector_record_digest,
                'native_sector_metadata_digest': self.native_sector_metadata_digest,
                'native_sector_kind_counts': [
                    [kind, count] for kind, count in self.native_sector_kind_counts
                ],
                'native_sector_kind_digests': [
                    [kind, digest] for kind, digest in self.native_sector_kind_digests
                ],
                'native_aot_metadata_digest': self.native_aot_metadata_digest,
                'native_cython_metadata_digest': self.native_cython_metadata_digest,
            })
        if any((
            self.android_cython_record_count,
            self.android_cython_function_count,
            self.android_cython_sections,
            self.android_cython_manifest_digest,
            self.android_cython_image_digest,
        )):
            result.update({
                'android_cython_record_count': int(self.android_cython_record_count),
                'android_cython_function_count': int(self.android_cython_function_count),
                'android_cython_sections': list(self.android_cython_sections),
                'android_cython_manifest_digest': self.android_cython_manifest_digest,
                'android_cython_image_digest': self.android_cython_image_digest,
            })
        if any((
            self.android_cython_backend,
            self.android_cython_python_abi,
            self.android_cython_profile,
            self.android_cython_candidate_count,
            self.android_cython_simple_typed_count,
            self.android_cython_bridge_count,
            self.android_cython_unsupported_count,
            self.android_cython_selected_count,
            self.android_cython_selected_simple_typed_count,
            self.android_cython_selected_bridge_count,
            self.android_cython_excluded_count,
            self.android_cython_published_bridge_count,
            self.android_cython_selected_cost,
            self.android_cython_selection_digest,
            self.android_cython_candidate_report_digest,
            self.android_cython_metadata_digest,
            self.android_cython_source_digest,
            self.android_cython_toolchain_digest,
            self.android_cython_sdk_digest,
            self.android_cython_publish_policy,
            self.android_cython_exports,
        )):
            result.update({
                'android_cython_backend': self.android_cython_backend,
                'android_cython_python_abi': self.android_cython_python_abi,
                'android_cython_profile': self.android_cython_profile,
                'android_cython_candidate_count': int(self.android_cython_candidate_count),
                'android_cython_simple_typed_count': int(
                    self.android_cython_simple_typed_count,
                ),
                'android_cython_bridge_count': int(self.android_cython_bridge_count),
                'android_cython_unsupported_count': int(
                    self.android_cython_unsupported_count,
                ),
                'android_cython_selected_count': int(
                    self.android_cython_selected_count,
                ),
                'android_cython_selected_simple_typed_count': int(
                    self.android_cython_selected_simple_typed_count,
                ),
                'android_cython_selected_bridge_count': int(
                    self.android_cython_selected_bridge_count,
                ),
                'android_cython_excluded_count': int(
                    self.android_cython_excluded_count,
                ),
                'android_cython_published_bridge_count': int(
                    self.android_cython_published_bridge_count,
                ),
                'android_cython_selected_cost': int(self.android_cython_selected_cost),
                'android_cython_selection_digest': self.android_cython_selection_digest,
                'android_cython_candidate_report_digest': (
                    self.android_cython_candidate_report_digest
                ),
                'android_cython_metadata_digest': self.android_cython_metadata_digest,
                'android_cython_source_digest': self.android_cython_source_digest,
                'android_cython_toolchain_digest': self.android_cython_toolchain_digest,
                'android_cython_sdk_digest': self.android_cython_sdk_digest,
                'android_cython_publish_policy': self.android_cython_publish_policy,
                'android_cython_exports': list(self.android_cython_exports),
            })
        if self.native_vm_function_count or self.native_vm_island_count or self.native_vm_image_digests:
            result.update({
                'native_vm_function_count': int(self.native_vm_function_count),
                'native_vm_island_count': int(self.native_vm_island_count),
                'native_vm_image_digests': list(self.native_vm_image_digests),
            })
        return result

    def to_bytes(self) -> bytes:
        return json.dumps(
            self.as_dict(), sort_keys=True, separators=(',', ':'),
        ).encode('utf-8')

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    def compare(self, other: 'ProtectionFingerprint') -> None:
        if not isinstance(other, ProtectionFingerprint):
            raise TypeError('protection fingerprint comparison requires a fingerprint')
        # The dataclass also contains runtime wire details which are deliberately
        # excluded from the structural budget (for example V6 compression and
        # placement fields).  Compare the canonical projection used to derive
        # the digest, rather than the full in-memory representation.
        left = self.as_dict()
        right = other.as_dict()
        if left != right:
            differences = []
            for key in sorted(set(left) | set(right)):
                if left.get(key) != right.get(key):
                    differences.append(key)
            raise ValueError('protection budget changed: {} != {} (fields: {})'.format(
                self.digest, other.digest, ', '.join(differences),
            ))

def make_protection_fingerprint(
    *,
    profile: str,
    layers: Sequence[str],
    native_target: Optional[str],
    native_backend: Optional[str],
    handoff_count: int,
    project_stats: Any = None,
    capsule_stats: Sequence[Any] = (),
    descriptor_lane_counts: Sequence[int] = (),
    native_sector_records: int = 0,
    native_catalog_shards: int = 0,
    native_layout_tag: Optional[int] = None,
    native_function_records: int = 0,
    native_function_fallbacks: int = 0,
    transform_metrics: Sequence[Mapping[str, Any]] = (),
    android_aot_record_count: int = 0,
    android_aot_function_count: int = 0,
    android_aot_sections: Sequence[str] = (),
    android_aot_manifest_digest: Optional[Union[bytes, str]] = None,
    android_aot_image_digest: Optional[Union[bytes, str]] = None,
    android_aot_ndk_fingerprint: Optional[Union[bytes, str]] = None,
    android_aot_analysis_guard_mode: Optional[str] = None,
    android_aot_backend: Optional[str] = None,
    android_aot_profile: Optional[str] = None,
    android_aot_candidate_count: int = 0,
    android_aot_selected_candidate_count: int = 0,
    android_aot_excluded_candidate_count: int = 0,
    android_aot_selected_cost: int = 0,
    android_aot_selection_digest: Optional[Union[bytes, str]] = None,
    android_aot_source_digest: Optional[Union[bytes, str]] = None,
    android_aot_backend_profile_digest: Optional[Union[bytes, str]] = None,
    android_aot_transform_digest: Optional[Union[bytes, str]] = None,
    android_aot_object_digest: Optional[Union[bytes, str]] = None,
    android_aot_exports: Sequence[str] = (),
    native_prefix_version: Optional[int] = None,
    native_prefix_v4_section_kinds: Sequence[int] = (),
    native_prefix_v4_optional_section_kinds: Sequence[int] = (),
    native_prefix_v4_section_digest: Optional[Union[bytes, str]] = None,
    native_prefix_v4_sections: Sequence[Mapping[str, object]] = (),
    native_prefix_v6_section_count: int = 0,
    native_prefix_v6_section_digest: Optional[Union[bytes, str]] = None,
    native_prefix_v6_sections: Sequence[Mapping[str, object]] = (),
    native_sector_version: Optional[int] = None,
    native_module_records: int = 0,
    native_resource_records: int = 0,
    native_aot_metadata_records: int = 0,
    native_cython_metadata_records: int = 0,
    native_metadata_records: int = 0,
    native_sector_record_digest: Optional[Union[bytes, str]] = None,
    native_sector_metadata_digest: Optional[Union[bytes, str]] = None,
    native_sector_kind_counts: Sequence[Sequence[int]] = (),
    native_sector_kind_digests: Sequence[Sequence[object]] = (),
    native_aot_metadata_digest: Optional[Union[bytes, str]] = None,
    native_cython_metadata_digest: Optional[Union[bytes, str]] = None,
    android_cython_record_count: int = 0,
    android_cython_function_count: int = 0,
    android_cython_sections: Sequence[str] = (),
    android_cython_manifest_digest: Optional[Union[bytes, str]] = None,
    android_cython_image_digest: Optional[Union[bytes, str]] = None,
    android_cython_backend: Optional[str] = None,
    android_cython_python_abi: Optional[str] = None,
    android_cython_profile: Optional[str] = None,
    android_cython_candidate_count: int = 0,
    android_cython_simple_typed_count: int = 0,
    android_cython_bridge_count: int = 0,
    android_cython_unsupported_count: int = 0,
    android_cython_selected_count: int = 0,
    android_cython_selected_simple_typed_count: int = 0,
    android_cython_selected_bridge_count: int = 0,
    android_cython_excluded_count: int = 0,
    android_cython_published_bridge_count: int = 0,
    android_cython_selected_cost: int = 0,
    android_cython_selection_digest: Optional[Union[bytes, str]] = None,
    android_cython_candidate_report_digest: Optional[Union[bytes, str]] = None,
    android_cython_metadata_digest: Optional[Union[bytes, str]] = None,
    android_cython_source_digest: Optional[Union[bytes, str]] = None,
    android_cython_toolchain_digest: Optional[Union[bytes, str]] = None,
    android_cython_sdk_digest: Optional[Union[bytes, str]] = None,
    android_cython_publish_policy: Optional[str] = None,
    android_cython_exports: Sequence[str] = (),
    native_vm_function_count: int = 0,
    native_vm_island_count: int = 0,
    native_vm_image_digests: Sequence[str] = (),
) -> ProtectionFingerprint:
    capsules = tuple(capsule_stats)
    project_record_count = 0
    module_records = 0
    resource_records = 0
    catalog_shards = 0
    catalog_dialects: Tuple[str, ...] = ()
    record_dialects: Tuple[str, ...] = ()
    ratchet_records = 0
    resource_directory_records = 0
    if project_stats is not None:
        module_records = int(getattr(project_stats, 'module_records', 0))
        resource_records = int(getattr(project_stats, 'resource_records', 0))
        project_record_count = module_records + resource_records
        catalog_shards = int(getattr(project_stats, 'shards', 0))
        catalog_dialects = tuple(getattr(project_stats, 'catalog_dialects', ()))
        record_dialects = tuple(getattr(project_stats, 'record_dialects', ()))
        ratchet_records = int(getattr(project_stats, 'ratchet_records', 0))
        resource_directory_records = int(getattr(project_stats, 'resource_directories', 0))
    zip_real = tuple(int(getattr(item, 'real_records', 0)) for item in capsules)
    zip_decoy = tuple(int(getattr(item, 'decoy_records', 0)) for item in capsules)
    zip_witnesses = tuple(int(getattr(item, 'active_witnesses', 0)) for item in capsules)
    zip_banks = tuple(int(getattr(item, 'descriptor_banks', 0)) for item in capsules)
    zip_anchors = tuple(int(getattr(item, 'facade_anchors', 0)) for item in capsules)
    raw_records = tuple(int(getattr(item, 'raw_ledger_records', 0)) for item in capsules)
    raw_layout = tuple(str(getattr(item, 'raw_ledger_layout', '')) for item in capsules)
    zip_binder = tuple(bool(getattr(item, 'binder_enabled', False)) for item in capsules)
    aot_candidate_count = _normalize_nonnegative_count(
        android_aot_candidate_count, label='Android AOT candidate count',
    )
    aot_selected_candidate_count = _normalize_nonnegative_count(
        android_aot_selected_candidate_count,
        label='Android AOT selected candidate count',
    )
    aot_excluded_candidate_count = _normalize_nonnegative_count(
        android_aot_excluded_candidate_count,
        label='Android AOT excluded candidate count',
    )
    aot_selected_cost = _normalize_nonnegative_count(
        android_aot_selected_cost, label='Android AOT selected cost',
    )
    _validate_android_aot_candidate_counts(
        candidate_count=aot_candidate_count,
        selected_count=aot_selected_candidate_count,
        excluded_count=aot_excluded_candidate_count,
    )
    aot_backend = _normalize_android_aot_backend(android_aot_backend)
    aot_profile = _normalize_android_aot_profile(android_aot_profile)
    aot_exports = _canonicalize_android_exports(android_aot_exports)
    aot_selection_digest = _normalize_sha256_digest(
        android_aot_selection_digest,
        label='Android AOT selection digest',
    )
    aot_source_digest = _normalize_sha256_digest(
        android_aot_source_digest,
        label='Android AOT source digest',
    )
    aot_backend_profile_digest = _normalize_sha256_digest(
        android_aot_backend_profile_digest,
        label='Android AOT backend profile digest',
    )
    aot_transform_digest = _normalize_sha256_digest(
        android_aot_transform_digest,
        label='Android AOT transform digest',
    )
    aot_object_digest = _normalize_sha256_digest(
        android_aot_object_digest,
        label='Android AOT object digest',
    )
    aot_ndk_fingerprint = _normalize_sha256_digest(
        android_aot_ndk_fingerprint,
        label='Android AOT NDK fingerprint',
    )
    cython_counts = {
        'candidate_count': _normalize_nonnegative_count(
            android_cython_candidate_count,
            label='Android Cython candidate count',
        ),
        'simple_typed_count': _normalize_nonnegative_count(
            android_cython_simple_typed_count,
            label='Android Cython simple-typed count',
        ),
        'bridge_count': _normalize_nonnegative_count(
            android_cython_bridge_count,
            label='Android Cython bridge count',
        ),
        'unsupported_count': _normalize_nonnegative_count(
            android_cython_unsupported_count,
            label='Android Cython unsupported count',
        ),
        'selected_count': _normalize_nonnegative_count(
            android_cython_selected_count,
            label='Android Cython selected count',
        ),
        'selected_simple_typed_count': _normalize_nonnegative_count(
            android_cython_selected_simple_typed_count,
            label='Android Cython selected simple-typed count',
        ),
        'selected_bridge_count': _normalize_nonnegative_count(
            android_cython_selected_bridge_count,
            label='Android Cython selected bridge count',
        ),
        'excluded_count': _normalize_nonnegative_count(
            android_cython_excluded_count,
            label='Android Cython excluded count',
        ),
        'published_bridge_count': _normalize_nonnegative_count(
            android_cython_published_bridge_count,
            label='Android Cython published bridge count',
        ),
    }
    cython_selected_cost = _normalize_nonnegative_count(
        android_cython_selected_cost, label='Android Cython selected cost',
    )
    cython_publish_policy = _normalize_android_cython_publish_policy(
        android_cython_publish_policy,
    )
    _validate_android_cython_candidate_counts(
        **cython_counts,
        publish_policy=cython_publish_policy,
    )
    cython_backend = _normalize_optional_text(
        android_cython_backend, label='Android Cython backend',
    )
    if cython_backend is not None and cython_backend != 'cython':
        raise ValueError('Android Cython backend must be cython')
    cython_abi = _normalize_optional_text(
        android_cython_python_abi, label='Android Cython Python ABI',
    )
    if cython_abi is not None and cython_abi not in ('cp39', 'cp313'):
        raise ValueError('Android Cython Python ABI must be cp39 or cp313')
    cython_profile = _normalize_optional_text(
        android_cython_profile, label='Android Cython profile',
    )
    if cython_profile is not None and cython_profile not in ('adaptive', 'maximum'):
        raise ValueError('Android Cython profile must be adaptive or maximum')
    cython_selection_digest = _normalize_sha256_digest(
        android_cython_selection_digest,
        label='Android Cython selection digest',
    )
    cython_candidate_report_digest = _normalize_sha256_digest(
        android_cython_candidate_report_digest,
        label='Android Cython candidate report digest',
    )
    cython_metadata_digest = _normalize_sha256_digest(
        android_cython_metadata_digest,
        label='Android Cython metadata digest',
    )
    cython_source_digest = _normalize_sha256_digest(
        android_cython_source_digest,
        label='Android Cython source digest',
    )
    cython_toolchain_digest = _normalize_sha256_digest(
        android_cython_toolchain_digest,
        label='Android Cython toolchain digest',
    )
    cython_sdk_digest = _normalize_sha256_digest(
        android_cython_sdk_digest,
        label='Android Cython SDK digest',
    )
    cython_exports = _canonicalize_android_exports(android_cython_exports)
    prefix_sections = ()
    prefix_kinds = tuple(native_prefix_v4_section_kinds)
    prefix_optional_kinds = tuple(native_prefix_v4_optional_section_kinds)
    prefix_digest = _normalize_blake2s_digest(
        native_prefix_v4_section_digest,
        label='native Prefix V4 section digest',
    )
    prefix_v6_sections = ()
    prefix_v6_count = _normalize_nonnegative_count(
        native_prefix_v6_section_count,
        label='native Prefix V6 section count',
    )
    prefix_v6_digest = _normalize_blake2s_digest(
        native_prefix_v6_section_digest,
        label='native Prefix V6 section digest',
    )
    if native_prefix_version is not None:
        if type(native_prefix_version) is not int or native_prefix_version not in (2, 3, 4, 5, 6):
            raise ValueError('native Prefix version must be 2, 3, 4, 5, or 6')
        if native_prefix_version == 6:
            if any((
                prefix_kinds, prefix_optional_kinds, prefix_digest,
                native_prefix_v4_sections,
            )):
                raise ValueError('native Prefix V4/V5 fields are invalid for Prefix V6')
            prefix_v6_sections = _canonicalize_prefix_v6_sections(
                native_prefix_v6_sections,
            )
            if prefix_v6_count != len(prefix_v6_sections):
                raise ValueError('native Prefix V6 section count is inconsistent')
            wire_prefix_v6_digest = _prefix_v6_section_digest(prefix_v6_sections)
            if prefix_v6_digest is None:
                raise ValueError('native Prefix V6 section digest is required')
            if prefix_v6_digest != wire_prefix_v6_digest:
                raise ValueError('native Prefix V6 section digest is inconsistent')
            # Keep the authenticated wire digest validation above, but expose
            # only the stable logical section structure to the protection
            # budget so lossless codec selection remains an optimization.
            prefix_v6_digest = _prefix_v6_structural_digest(prefix_v6_sections)
        else:
            if any((
                prefix_v6_count, prefix_v6_digest, native_prefix_v6_sections,
            )):
                raise ValueError('native Prefix V6 fields require Prefix version 6')
            prefix_sections = _canonicalize_prefix_v4_sections(
                native_prefix_v4_sections,
                require_v5_aead=(native_prefix_version == 5),
            )
        if native_prefix_version in (4, 5):
            if not prefix_sections:
                raise ValueError('native Prefix V4/V5 sections are required')
            actual_kinds = tuple(item[0] for item in prefix_sections)
            actual_optional = tuple(kind for kind in actual_kinds if kind in (4, 5))
            if prefix_kinds and prefix_kinds != actual_kinds:
                raise ValueError('native Prefix V4/V5 section kinds are inconsistent')
            if prefix_optional_kinds and prefix_optional_kinds != actual_optional:
                raise ValueError('native Prefix V4/V5 optional sections are inconsistent')
            prefix_kinds = actual_kinds
            prefix_optional_kinds = actual_optional
            actual_prefix_digest = _prefix_v4_section_digest(prefix_sections)
            if prefix_digest is not None and prefix_digest != actual_prefix_digest:
                raise ValueError('native Prefix V4/V5 section digest is inconsistent')
            prefix_digest = actual_prefix_digest
        elif any((prefix_sections, prefix_kinds, prefix_optional_kinds, prefix_digest)):
            raise ValueError('native Prefix V4/V5 fields require Prefix version 4 or 5')
        elif any(type(value) is not int for value in prefix_kinds + prefix_optional_kinds):
            raise ValueError('native Prefix V4 section kinds must be integers')
    elif any((
        prefix_sections, prefix_kinds, prefix_optional_kinds, prefix_digest,
        prefix_v6_count, prefix_v6_digest, native_prefix_v6_sections,
    )):
        raise ValueError('native Prefix structural fields require a Prefix version')

    sector_counts = tuple(native_sector_kind_counts)
    if native_sector_version is not None:
        if type(native_sector_version) is not int or native_sector_version not in (3, 4):
            raise ValueError('native Sector structural fingerprint requires SGR3 or SGR4')
        generated_counts = (
            (0, int(native_module_records)),
            (1, int(native_resource_records)),
            (2, int(native_function_records)),
            (3, int(native_aot_metadata_records)),
            (4, int(native_cython_metadata_records)),
        )
        canonical_counts = (
            _canonicalize_int_pairs(
                sector_counts,
                label='native Sector kind counts',
                expected_keys=range(5),
            )
            if sector_counts else generated_counts
        )
        if canonical_counts != generated_counts:
            raise ValueError('native Sector kind counts are inconsistent')
        if any(count < 0 for _, count in generated_counts):
            raise ValueError('native Sector record counts must be nonnegative')
        if sum(count for _, count in generated_counts) != int(native_sector_records):
            raise ValueError('native Sector record counts do not match total records')
        expected_metadata_records = (
            int(native_aot_metadata_records) + int(native_cython_metadata_records)
        )
        if int(native_metadata_records) != expected_metadata_records:
            raise ValueError('native Sector metadata count is inconsistent')
        canonical_kind_digests = _canonicalize_kind_digests(
            native_sector_kind_digests,
        )
        if not canonical_kind_digests:
            raise ValueError('native Sector kind digests are required')
        specific_digests = (
            _normalize_blake2s_digest(
                native_aot_metadata_digest,
                label='native AOT metadata digest',
            ),
            _normalize_blake2s_digest(
                native_cython_metadata_digest,
                label='native Cython metadata digest',
            ),
        )
        if canonical_kind_digests[3][1] != specific_digests[0]:
            raise ValueError('native AOT metadata digest is inconsistent')
        if canonical_kind_digests[4][1] != specific_digests[1]:
            raise ValueError('native Cython metadata digest is inconsistent')
        for (kind, count), (_, digest) in zip(canonical_counts, canonical_kind_digests):
            if bool(count) != bool(digest):
                raise ValueError(
                    'native Sector kind {} count and digest are inconsistent'.format(kind),
                )
        sector_record_digest = _normalize_blake2s_digest(
            native_sector_record_digest,
            label='native Sector aggregate record digest',
        )
        sector_metadata_digest = _normalize_blake2s_digest(
            native_sector_metadata_digest,
            label='native Sector aggregate metadata digest',
        )
        if sector_record_digest is None:
            raise ValueError('native Sector aggregate record digest is required')
        if sector_record_digest != _combined_native_sector_digest(
            canonical_kind_digests,
        ):
            raise ValueError('native Sector aggregate record digest is inconsistent')
        if bool(expected_metadata_records) != bool(sector_metadata_digest):
            raise ValueError('native Sector metadata count and digest are inconsistent')
        if sector_metadata_digest != _combined_native_sector_digest(
            canonical_kind_digests[3:5],
        ):
            raise ValueError('native Sector aggregate metadata digest is inconsistent')
    else:
        if any((
            native_module_records, native_resource_records,
            native_aot_metadata_records, native_cython_metadata_records,
            native_metadata_records, native_sector_record_digest,
            native_sector_metadata_digest, sector_counts,
            native_sector_kind_digests, native_aot_metadata_digest,
            native_cython_metadata_digest,
        )):
            raise ValueError('native Sector structural fields require a version')
        canonical_counts = ()
        canonical_kind_digests = ()
        specific_digests = (None, None)
        sector_record_digest = None
        sector_metadata_digest = None
    return ProtectionFingerprint(
        profile=str(profile),
        layers=tuple(layers),
        native_target=native_target,
        native_backend=native_backend,
        handoff_count=int(handoff_count),
        project_record_count=project_record_count,
        module_records=module_records,
        resource_records=resource_records,
        catalog_shards=catalog_shards,
        catalog_dialects=catalog_dialects,
        record_dialects=record_dialects,
        descriptor_lane_counts=tuple(int(value) for value in descriptor_lane_counts),
        ratchet_records=ratchet_records,
        resource_directory_records=resource_directory_records,
        zip_real_records=zip_real,
        zip_decoy_records=zip_decoy,
        zip_witnesses=zip_witnesses,
        zip_descriptor_banks=zip_banks,
        zip_facade_anchors=zip_anchors,
        zip_binder_enabled=zip_binder,
        raw_ledger_records=raw_records,
        raw_ledger_layout=raw_layout,
        native_sector_records=int(native_sector_records),
        native_catalog_shards=int(native_catalog_shards),
        native_layout_tag=(None if native_layout_tag is None else int(native_layout_tag)),
        native_function_records=int(native_function_records),
        native_function_fallbacks=int(native_function_fallbacks),
        transform_metrics=canonicalize_transform_metrics(transform_metrics),
        android_aot_record_count=int(android_aot_record_count),
        android_aot_function_count=int(android_aot_function_count),
        android_aot_sections=_canonicalize_android_aot_sections(android_aot_sections),
        android_aot_manifest_digest=_normalize_sha256_digest(
            android_aot_manifest_digest,
            label='Android AOT manifest digest',
        ),
        android_aot_image_digest=_normalize_sha256_digest(
            android_aot_image_digest,
            label='Android AOT image digest',
        ),
        android_aot_ndk_fingerprint=aot_ndk_fingerprint,
        android_aot_analysis_guard_mode=_normalize_android_aot_analysis_guard_mode(
            android_aot_analysis_guard_mode,
        ),
        android_aot_backend=aot_backend,
        android_aot_profile=aot_profile,
        android_aot_candidate_count=aot_candidate_count,
        android_aot_selected_candidate_count=aot_selected_candidate_count,
        android_aot_excluded_candidate_count=aot_excluded_candidate_count,
        android_aot_selected_cost=aot_selected_cost,
        android_aot_selection_digest=aot_selection_digest,
        android_aot_source_digest=aot_source_digest,
        android_aot_backend_profile_digest=aot_backend_profile_digest,
        android_aot_transform_digest=aot_transform_digest,
        android_aot_object_digest=aot_object_digest,
        android_aot_exports=aot_exports,
        native_prefix_version=native_prefix_version,
        native_prefix_v4_section_kinds=prefix_kinds,
        native_prefix_v4_optional_section_kinds=prefix_optional_kinds,
        native_prefix_v4_section_digest=prefix_digest,
        native_prefix_v4_sections=prefix_sections,
        native_prefix_v6_section_count=prefix_v6_count,
        native_prefix_v6_section_digest=prefix_v6_digest,
        native_prefix_v6_sections=prefix_v6_sections,
        native_sector_version=native_sector_version,
        native_module_records=int(native_module_records),
        native_resource_records=int(native_resource_records),
        native_aot_metadata_records=int(native_aot_metadata_records),
        native_cython_metadata_records=int(native_cython_metadata_records),
        native_metadata_records=int(native_metadata_records),
        native_sector_record_digest=sector_record_digest,
        native_sector_metadata_digest=sector_metadata_digest,
        native_sector_kind_counts=canonical_counts,
        native_sector_kind_digests=canonical_kind_digests,
        native_aot_metadata_digest=specific_digests[0],
        native_cython_metadata_digest=specific_digests[1],
        android_cython_record_count=int(android_cython_record_count),
        android_cython_function_count=int(android_cython_function_count),
        android_cython_sections=_canonicalize_android_aot_sections(
            android_cython_sections,
        ),
        android_cython_manifest_digest=_normalize_sha256_digest(
            android_cython_manifest_digest,
            label='Android Cython manifest digest',
        ),
        android_cython_image_digest=_normalize_sha256_digest(
            android_cython_image_digest,
            label='Android Cython image digest',
        ),
        android_cython_backend=cython_backend,
        android_cython_python_abi=cython_abi,
        android_cython_profile=cython_profile,
        android_cython_candidate_count=cython_counts['candidate_count'],
        android_cython_simple_typed_count=cython_counts['simple_typed_count'],
        android_cython_bridge_count=cython_counts['bridge_count'],
        android_cython_unsupported_count=cython_counts['unsupported_count'],
        android_cython_selected_count=cython_counts['selected_count'],
        android_cython_selected_simple_typed_count=(
            cython_counts['selected_simple_typed_count']
        ),
        android_cython_selected_bridge_count=cython_counts['selected_bridge_count'],
        android_cython_excluded_count=cython_counts['excluded_count'],
        android_cython_published_bridge_count=cython_counts['published_bridge_count'],
        android_cython_selected_cost=cython_selected_cost,
        android_cython_selection_digest=cython_selection_digest,
        android_cython_candidate_report_digest=cython_candidate_report_digest,
        android_cython_metadata_digest=cython_metadata_digest,
        android_cython_source_digest=cython_source_digest,
        android_cython_toolchain_digest=cython_toolchain_digest,
        android_cython_sdk_digest=cython_sdk_digest,
        android_cython_publish_policy=cython_publish_policy,
        android_cython_exports=cython_exports,
        native_vm_function_count=int(native_vm_function_count),
        native_vm_island_count=int(native_vm_island_count),
        native_vm_image_digests=tuple(
            sorted(str(item) for item in native_vm_image_digests)
        ),
    )
