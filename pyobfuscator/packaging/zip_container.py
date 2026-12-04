from __future__ import annotations

import hashlib
import hmac
import io
import random
import struct
import sys
import zipfile
import zlib
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from ..utils.names import private_name
from .lossless_codec import (
    CODEC_DEFLATE_RAW,
    CODEC_LZMA,
    CODEC_STORE,
    CODEC_ZLIB_WRAPPED,
    pack_lossless,
)
from .protection_fingerprint import CompressionMetricsCollector

_MAIN_NAME = '__main__.py'
_ZIP_PREAMBLE = b'''#                         .-.
#                      .-'   '-.
#                 .---'  .-.  '---.
#                /      /   \\      \\
#                \\      \\___/      /
#                 '---.   |   .---'
#                      '-.|.-'
#                         |
#                    S H I Y I  ~
#
#             "The map is not the territory."
#                   - Alfred Korzybski

'''
_EXPECTED_PLACEHOLDER = b'\x00' * 32
_PAYLOAD_SOURCE = 0
_PAYLOAD_ZIP = 1
ZIP_BOOTSTRAP_GRAMMARS = ('cursor-chain', 'keyed-bucket', 'rotating-ring')
ZIP_DESCRIPTOR_LAYOUTS = ('sequential', 'shuffled-tlv', 'split-bank')
RAW_LEDGER_MARKER_SIZE = 18
FACADE_SHARD_MARKER_SIZE = 20
RAW_LEDGER_VERSION = 3
RAW_LEDGER_VERSION_V2 = 2
_RAW_LEDGER_LAYOUT_IDS = {
    'cursor-chain': 1,
    'keyed-bucket': 2,
    'rotating-ring': 3,
    'split-bank': 4,
}
_RAW_LEDGER_LAYOUT_NAMES = {value: key for key, value in _RAW_LEDGER_LAYOUT_IDS.items()}

@dataclass(frozen=True)
class ZipLayerStats:
    real_records: int
    decoy_records: int
    active_witnesses: int
    descriptor_banks: int
    bank_dialect: str
    nested_witness_archives: int
    witness_route_banks: int
    plaintext_bytes: int
    compressed_bytes: int
    stored_bytes: int
    archive_bytes: int
    binder_enabled: bool
    bootstrap_grammar: str = ''
    descriptor_layout: str = ''
    facade_anchors: int = 0
    raw_ledger_records: int = 0
    raw_ledger_bytes: int = 0
    raw_ledger_layout: str = ''

@dataclass(frozen=True)
class NativeZipFacadePlan:
    layers: Tuple[str, ...]
    handoff_slots: Tuple[str, ...]
    layer_tokens: Tuple[bytes, ...]
    anchor_entries: Tuple['_ArchiveEntry', ...]
    anchor_marker: bytes
    anchor_root: bytes
    context_digest: bytes
    descriptor_blob: bytes
    capsule_marker: bytes
    root_key: bytes
    target_code: int
    profile_code: int
    variant_word: int
    domain: int
    outer_grammar: str
    outer_layout: str

    @property
    def project_token(self) -> bytes:
        if not self.layer_tokens:
            raise RuntimeError('native ZIP facade has no handoff token')
        return self.layer_tokens[-1]

@dataclass(frozen=True)
class _ArchiveEntry:
    name: str
    data: bytes
    compression: int
    date_time: Tuple[int, int, int, int, int, int]
    external_attr: int
    extra: bytes
    comment: bytes

@dataclass(frozen=True)
class _LedgerArchiveMember:
    name: str
    data: bytes
    date_time: Tuple[int, int, int, int, int, int]
    compression: int
    crc: int
    file_size: int
    compress_size: int
    external_attr: int
    extra: bytes
    comment: bytes

def _zip_compression_choice(
    data: bytes,
    *,
    name: str,
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> int:
    """Choose the smallest real ZIP entry codec without changing entry count."""

    # zipimport must be able to execute __main__.py on every supported
    # CPython build.  Keep the executable bootstrap to STORE/DEFLATE; LZMA is
    # used by the authenticated raw-record codecs, where the custom loader
    # controls decompression explicitly.
    allowed = (
        compression_metrics.candidate_codecs
        if compression_metrics is not None else (0, 1, 2)
    )
    candidates = tuple(
        compression for compression in (
            zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED,
        )
        if (0 if compression == zipfile.ZIP_STORED else 1) in allowed
    )
    if not candidates:
        candidates = (zipfile.ZIP_STORED,)
    measurements = []
    for ordinal, compression in enumerate(candidates):
        try:
            output = io.BytesIO()
            with zipfile.ZipFile(output, 'w', compression=compression) as archive:
                archive.writestr('x', data)
            with zipfile.ZipFile(io.BytesIO(output.getvalue()), 'r') as archive:
                packed_size = archive.getinfo('x').compress_size
            measurements.append((packed_size, ordinal, compression))
        except (NotImplementedError, RuntimeError, ValueError, zlib.error):
            continue
    if not measurements:
        raise RuntimeError('no ZIP compression candidate succeeded')
    packed_size, _, compression = min(measurements)
    if compression_metrics is not None:
        codec = {
            zipfile.ZIP_STORED: 'ZIP-STORE',
            zipfile.ZIP_DEFLATED: 'ZIP-DEFLATE',
        }[compression]
        compression_metrics.observe(name, codec, len(data), packed_size)
    return compression

def _xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError('XOR operands must have equal lengths')
    return bytes(a ^ b for a, b in zip(left, right))

def _xor_shares(data: bytes, rng: random.Random, count: int) -> Tuple[bytes, ...]:
    if count < 2:
        raise ValueError('XOR sharing requires at least two banks')
    banks = [bytes(rng.getrandbits(8) for _ in range(len(data))) for _ in range(count - 1)]
    final = data
    for bank in banks:
        final = _xor_bytes(final, bank)
    banks.append(final)
    return tuple(banks)

def _rotate_left(data: bytes, turns: int) -> bytes:
    if not 1 <= turns < 8:
        raise ValueError('ZIP lane rotation must be between 1 and 7')
    return bytes(
        ((value << turns) & 0xff) | (value >> (8 - turns))
        for value in data
    )

def _rotate_right(data: bytes, turns: int) -> bytes:
    if not 1 <= turns < 8:
        raise ValueError('ZIP lane rotation must be between 1 and 7')
    return bytes(
        (value >> turns) | ((value << (8 - turns)) & 0xff)
        for value in data
    )

def _lane_context(
    master: bytes,
    dialect: str,
    order: Sequence[int],
    turns: Sequence[int],
) -> bytes:
    if dialect not in ('xor', 'cascade'):
        raise ValueError('unknown ZIP bank dialect {!r}'.format(dialect))
    if len(order) != len(turns) or sorted(order) != list(range(len(order))):
        raise ValueError('ZIP bank layout is inconsistent')
    if any(turn < 1 or turn > 7 for turn in turns):
        raise ValueError('ZIP bank layout has an invalid rotation')
    return hashlib.blake2s(
        b'pyobfuscator-zip-bank-layout-v1\0' + dialect.encode('ascii') +
        bytes(order) + bytes(turns),
        key=master,
        digest_size=32,
    ).digest()

def _stream(key: bytes, label: bytes, nonce: bytes, size: int) -> bytes:
    return b''.join(
        hashlib.blake2s(
            label + nonce + block.to_bytes(4, 'big'),
            key=key,
            digest_size=32,
        ).digest()
        for block in range((size + 31) // 32)
    )[:size]

def _layer_key_with_witness(
    secret: int,
    domain: int,
    witness_digest: bytes,
    required_handoff: Optional[bytes] = None,
) -> bytes:
    if len(witness_digest) != 32:
        raise ValueError('ZIP witness digest must contain 32 bytes')
    if required_handoff is not None and len(required_handoff) != 32:
        raise ValueError('ZIP handoff token must contain 32 bytes')
    handoff_digest = hashlib.blake2s(
        b'pyobfuscator-zip-handoff-input-v1\0' + (required_handoff or b''),
        digest_size=32,
    ).digest()
    return hashlib.blake2s(
        domain.to_bytes(8, 'big') + int(secret).to_bytes(32, 'big') +
        witness_digest + handoff_digest,
        digest_size=32,
    ).digest()

def _witness_route_key(domain: int) -> bytes:
    return hashlib.blake2s(
        b'pyobfuscator-zip-witness-route-v1\0' + domain.to_bytes(8, 'big'),
        digest_size=32,
    ).digest()

def _witness_route_token(name: str, route_key: bytes) -> bytes:
    return hashlib.blake2s(
        name.encode('utf-8'), key=route_key, digest_size=16,
    ).digest()

def _nested_witness_digest(data: bytes, route_key: bytes) -> bytes:

    try:
        with zipfile.ZipFile(io.BytesIO(data), 'r') as archive:
            if not archive.comment.startswith(b'PZW1'):
                return b'\x00' * 16
            pieces = [b'pyobfuscator-zip-nested-witness-v1\0', archive.comment]
            for ordinal, info in enumerate(archive.infolist()):
                payload = archive.read(info)
                name = info.filename.encode('utf-8')
                pieces.extend((
                    ordinal.to_bytes(4, 'big'),
                    len(name).to_bytes(2, 'big'),
                    name,
                    struct.pack('>IQQI', info.CRC & 0xffffffff, info.file_size,
                                info.compress_size, info.external_attr & 0xffffffff),
                    len(info.extra).to_bytes(2, 'big'),
                    info.extra,
                    len(info.comment).to_bytes(2, 'big'),
                    info.comment,
                    hashlib.blake2s(payload, digest_size=16).digest(),
                ))
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile, NotImplementedError):
        return b'\x00' * 16
    return hashlib.blake2s(b''.join(pieces), key=route_key, digest_size=16).digest()

def _witness_leaf(
    entry: _ArchiveEntry,
    ordinal: int,
    domain: int,
    route_key: bytes,
) -> bytes:

    if ordinal < 0:
        raise ValueError('ZIP witness ordinal must be non-negative')
    name = entry.name.encode('utf-8')
    payload_digest = hashlib.blake2s(entry.data, digest_size=32).digest()
    nested_digest = _nested_witness_digest(entry.data, route_key)
    nested_active = nested_digest != b'\x00' * 16
    payload_commitment = (
        nested_digest + hashlib.blake2s(nested_digest, digest_size=16).digest()
        if nested_active else payload_digest
    )
    crc = zlib.crc32(entry.data) & 0xffffffff
    material = b''.join((
        b'pyobfuscator-zip-witness-leaf-v1\0',
        domain.to_bytes(8, 'big'),
        ordinal.to_bytes(4, 'big'),
        len(name).to_bytes(2, 'big'),
        name,
        struct.pack('>6H', *entry.date_time),
        struct.pack('>H', entry.compression),
        struct.pack('>I', crc),
        len(entry.data).to_bytes(8, 'big'),
        len(entry.data).to_bytes(8, 'big'),
        struct.pack('>I', entry.external_attr & 0xffffffff),
        len(entry.extra).to_bytes(2, 'big'),
        entry.extra,
        len(entry.comment).to_bytes(2, 'big'),
        entry.comment,
        bytes((int(nested_active),)),
        payload_commitment,
    ))
    return hashlib.blake2s(material, key=route_key, digest_size=16).digest()

def _witness_root(
    leaves: Sequence[bytes],
    domain: int,
    route_key: bytes,
) -> bytes:
    if not leaves or any(len(leaf) != 16 for leaf in leaves):
        raise ValueError('ZIP witness set is incomplete')
    return hashlib.blake2s(
        b'pyobfuscator-zip-witness-root-v1\0' + domain.to_bytes(8, 'big') +
        b''.join(leaves),
        key=route_key,
        digest_size=32,
    ).digest()

def _random_name(rng: random.Random, used: set, suffix: str = '.bin') -> str:
    while True:
        depth = rng.randrange(1, 4)
        parts = [private_name(7, 13, rng).lstrip('_') for _ in range(depth)]
        candidate = '/'.join(parts) + suffix
        if candidate != _MAIN_NAME and candidate not in used:
            used.add(candidate)
            return candidate

def _nested_witness_archive(
    rng: random.Random,
    maximum: bool,
    target_size: int,
) -> bytes:

    used = set()
    count = rng.randrange(5, 11) if maximum else rng.randrange(2, 5)
    entries: List[_ArchiveEntry] = []
    remaining = max(target_size, count * 96)
    for ordinal in range(count):
        name = _random_name(
            rng,
            used,
            suffix=('.idx' if ordinal == 0 else '.dat' if ordinal % 2 else '.bin'),
        )
        fair_share = max(64, remaining // (count - ordinal))
        size = max(48, fair_share + rng.randrange(-min(64, fair_share // 3), 65))
        payload = bytes(rng.getrandbits(8) for _ in range(size))
        remaining = max(0, remaining - size)
        entries.append(_ArchiveEntry(
            name=name,
            data=payload,
            compression=zipfile.ZIP_DEFLATED if ordinal % 3 else zipfile.ZIP_STORED,
            date_time=(2016 + rng.randrange(0, 11), rng.randrange(1, 13), rng.randrange(1, 28),
                       rng.randrange(0, 24), rng.randrange(0, 60), rng.randrange(0, 30) * 2),
            external_attr=((0o100400 if ordinal % 2 else 0o100600) << 16),
            extra=_zip_extra(rng, maximum),
            comment=bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 17))),
        ))
    comment = b'PZW1' + bytes(rng.getrandbits(8) for _ in range(rng.randrange(24, 73)))
    return _build_archive(entries, comment)

def _zip_extra(rng: random.Random, maximum: bool) -> bytes:
    count = rng.randrange(1, 4 if maximum else 3)
    chunks = []
    for _ in range(count):
        field_id = rng.randrange(0x6000, 0xFFFE)
        data = bytes(rng.getrandbits(8) for _ in range(rng.randrange(2, 15)))
        chunks.append(struct.pack('<HH', field_id, len(data)) + data)
    return b''.join(chunks)

def _archive_comment(
    rng: random.Random,
    maximum: bool,
    expected_digest: bytes = _EXPECTED_PLACEHOLDER,
) -> bytes:
    if len(expected_digest) != 32:
        raise ValueError('ZIP graph digest must contain 32 bytes')

    rounds = rng.randrange(8, 15) if maximum else rng.randrange(3, 7)
    pieces = [b'PZA2', expected_digest]
    for _ in range(rounds):
        pieces.append(bytes(rng.getrandbits(8) for _ in range(rng.randrange(18, 57))))
    return b''.join(pieces)

def _build_archive(
    entries: Sequence[_ArchiveEntry],
    comment: bytes,
    prefix: bytes = b'',
    raw_prefix: bytes = b'',
) -> bytes:

    if prefix and (not prefix.startswith(b'#') or not prefix.endswith(b'\n')):
        raise ValueError('ZIP preamble must be a complete Python comment block')
    if not isinstance(raw_prefix, bytes):
        raise TypeError('ZIP raw prefix must be bytes')
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', allowZip64=True) as archive:
        for entry in entries:
            info = zipfile.ZipInfo(entry.name, date_time=entry.date_time)
            info.compress_type = entry.compression
            info.create_system = 3
            info.external_attr = entry.external_attr
            info.extra = entry.extra
            info.comment = entry.comment
            archive.writestr(info, entry.data)
        archive.comment = comment
    return prefix + raw_prefix + output.getvalue()

def archive_graph_digest(archive_bytes: bytes) -> bytes:

    signature = b'PK\x05\x06'
    eocd = archive_bytes.rfind(signature)
    if eocd < 0 or eocd + 22 > len(archive_bytes):
        raise ValueError('ZIP end-of-central-directory is unavailable')
    comment_size = int.from_bytes(archive_bytes[eocd + 20:eocd + 22], 'little')
    if eocd + 22 + comment_size != len(archive_bytes) or comment_size < 36:
        raise ValueError('ZIP end-of-central-directory is inconsistent')
    comment = eocd + 22
    if archive_bytes[comment:comment + 4] != b'PZA2':
        raise ValueError('ZIP graph metadata is unavailable')
    normalized = (
        archive_bytes[:comment + 4] + _EXPECTED_PLACEHOLDER +
        archive_bytes[comment + 36:]
    )
    return hashlib.blake2s(
        b'pyobfuscator-zip-graph-v2\0' + normalized,
        digest_size=32,
    ).digest()

def _descriptor(
    payload_kind: int,
    payload_size: int,
    compressed: bytes,
    record_names: Sequence[str],
    bootstrap_grammar: str,
    descriptor_layout: str,
    descriptor_marker: bytes,
    field_tags: Sequence[int],
    record_route_key: bytes,
    rng: random.Random,
    emitted_handoff: Optional[bytes] = None,
    handoff_slot: Optional[str] = None,
) -> bytes:
    if (emitted_handoff is None) != (handoff_slot is None):
        raise ValueError('ZIP emitted handoff and slot must be supplied together')
    if emitted_handoff is not None and len(emitted_handoff) != 32:
        raise ValueError('ZIP emitted handoff token must contain 32 bytes')
    slot = b'' if handoff_slot is None else handoff_slot.encode('ascii')
    if slot and (len(slot) > 255 or not handoff_slot.isidentifier()):
        raise ValueError('ZIP handoff slot must be a short identifier')
    if bootstrap_grammar not in ZIP_BOOTSTRAP_GRAMMARS:
        raise ValueError('unknown ZIP bootstrap grammar {!r}'.format(bootstrap_grammar))
    if descriptor_layout not in ZIP_DESCRIPTOR_LAYOUTS:
        raise ValueError('unknown ZIP descriptor layout {!r}'.format(descriptor_layout))
    if len(descriptor_marker) < 8 or len(field_tags) != 4 or len(set(field_tags)) != 4:
        raise ValueError('invalid ZIP descriptor field configuration')
    metadata = struct.pack(
        '>BQQI', payload_kind, payload_size, len(compressed), len(record_names),
    )
    digest = hashlib.blake2s(compressed, digest_size=32).digest()
    handoff = bytearray(struct.pack('>B', len(slot)))
    handoff.extend(slot)
    if emitted_handoff is not None:
        handoff.extend(emitted_handoff)

    routes = tuple(
        hashlib.blake2s(
            b'pyobfuscator-zip-record-route-v2\0' + name.encode('utf-8'),
            key=record_route_key,
            digest_size=16,
        ).digest()
        for name in record_names
    )
    if len(set(routes)) != len(routes):
        raise RuntimeError('ZIP payload record route collision')
    directory = bytearray()
    if bootstrap_grammar == 'cursor-chain':
        for ordinal, (name, route) in enumerate(zip(record_names, routes)):
            encoded = name.encode('utf-8')
            directory.extend(struct.pack('>IH', ordinal, len(encoded)))
            directory.extend(encoded)
            directory.extend(route)
    elif bootstrap_grammar == 'keyed-bucket':
        bucket_count = 17 if len(record_names) > 8 else 7
        directory.extend(struct.pack('>H', bucket_count))
        for ordinal, route in enumerate(routes):
            directory.extend(struct.pack('>IB16s', ordinal, route[0] % bucket_count, route))
    else:
        count = len(record_names)
        physical = list(range(count))
        rng.shuffle(physical)
        start = rng.randrange(count)
        strides = [
            value for value in range(1, count + 1)
            if __import__('math').gcd(value, count) == 1
        ]
        stride = rng.choice(strides)
        directory.extend(struct.pack('>II', start, stride))
        for physical_index in range(count):
            semantic = physical[physical_index]
            following = (physical_index + stride) % count
            directory.extend(struct.pack('>II16s', semantic, following, routes[semantic]))

    fields = [
        (int(field_tags[0]), metadata),
        (int(field_tags[1]), digest),
        (int(field_tags[2]), bytes(handoff)),
        (int(field_tags[3]), bytes(directory)),
    ]
    output = bytearray(descriptor_marker)
    if descriptor_layout == 'sequential':
        output.extend(bytes((len(fields),)))
        for _, value in fields:
            output.extend(struct.pack('>I', len(value)))
            output.extend(value)
    elif descriptor_layout == 'shuffled-tlv':
        shuffled = list(fields)
        rng.shuffle(shuffled)
        output.extend(bytes((len(shuffled),)))
        for tag, value in shuffled:
            output.extend(bytes((tag,)))
            output.extend(struct.pack('>I', len(value)))
            output.extend(value)
    else:
        shuffled = list(fields)
        rng.shuffle(shuffled)
        banks = (shuffled[::2], shuffled[1::2])
        encoded_banks = []
        for bank in banks:
            encoded = bytearray(bytes((len(bank),)))
            for tag, value in bank:
                encoded.extend(bytes((tag,)))
                encoded.extend(struct.pack('>I', len(value)))
                encoded.extend(value)
            encoded_banks.append(bytes(encoded))
        output.extend(struct.pack('>II', len(encoded_banks[0]), len(encoded_banks[1])))
        output.extend(encoded_banks[0])
        output.extend(encoded_banks[1])
    return bytes(output)

def _secret_shares(secret: int, rng: random.Random, maximum: bool) -> Tuple[Tuple[int, ...], ...]:
    lanes = 4 if maximum else 3
    rows: List[Tuple[int, ...]] = []
    for word_index in range(8):
        target = (secret >> (word_index * 32)) & 0xFFFFFFFF
        values = [rng.getrandbits(32) for _ in range(lanes - 1)]
        final = target
        for value in values:
            final ^= value
        values.append(final)
        rng.shuffle(values)
        rows.append(tuple(values))
    return tuple(rows)

def _runtime_source(
    *,
    domain: int,
    secret_shares: Sequence[Sequence[int]],
    route_tokens: Sequence[bytes],
    witness_route_banks: Sequence[bytes],
    witness_count: int,
    bank_count: int,
    bank_dialect: str,
    lane_order: Sequence[int],
    lane_turns: Sequence[int],
    bootstrap_grammar: str,
    descriptor_layout: str,
    descriptor_marker: bytes,
    field_tags: Sequence[int],
    bind_seal: bool,
    seed: int,
    required_handoff_slot: Optional[str] = None,
) -> str:
    rng = random.Random(seed ^ domain ^ 0x42535452505F5632)
    roles = (
        'sys', 'io', 'zipfile', 'hashlib', 'zlib', 'struct', 'archive_blob',
        'archive', 'archive_view', 'source_path', 'expected', 'graph', 'digest', 'info',
        'ordinal', 'name', 'data', 'crc', 'marker', 'value', 'size', 'secret',
        'word_index', 'row', 'part', 'word', 'drift', 'material', 'master',
        'route_key', 'tokens', 'banks', 'candidate', 'token', 'bank_index',
        'witness_route', 'witness_tokens', 'witnesses', 'witness_digest',
        'witness_leaf', 'witness_material', 'witness_payload',
        'witness_banks', 'witness_capsule', 'witness_prekey', 'witness_cipher',
        'witness_tag', 'witness_nonce', 'witness_pad', 'witness_plain',
        'nested_archive', 'nested_pieces', 'nested_info', 'nested_ordinal',
        'nested_payload', 'nested_name', 'nested_digest', 'nested_active',
        'payload_commitment',
        'bank_dialect', 'lane_order', 'lane_turns', 'lane_context', 'lane_state',
        'stage',
        'bank_data', 'bank_tag', 'bank_body', 'sealed', 'cursor', 'take',
        'nonce', 'cipher', 'tag', 'pad', 'descriptor', 'kind', 'plain_size',
        'packed_size', 'record_count', 'packed_digest', 'records', 'record_name',
        'record_blob', 'record_nonce', 'record_cipher', 'record_tag', 'chain',
        'chunks', 'plain', 'payload', 'inner', 'inner_main', 'scope', 'code',
        'field', 'comment', 'piece', 'lane', 'block', 'actual', 'expected_bytes',
        'handoff_input', 'handoff_slot', 'handoff_size', 'handoff_output',
        'handoff_digest',
        'bootstrap_grammar', 'descriptor_layout', 'descriptor_marker',
        'field_tags', 'fields', 'field_count', 'field_tag', 'field_size',
        'metadata', 'handoff_data', 'directory', 'bank_sizes', 'bank_blob',
        'bank_cursor', 'bucket_count', 'record_routes', 'record_route_key',
        'route', 'route_records', 'physical', 'semantic', 'following',
        'start', 'stride', 'seen', 'entry_data', 'resolve_routes',
        'resolved_infos', 'route_prefix',
    )
    used = {'__name__', '__file__', '__loader__', '__PYOBF_ARCHIVE__'}

    def fresh() -> str:
        while True:
            candidate = private_name(10, 18, rng)
            if candidate not in used:
                used.add(candidate)
                return candidate

    names: Dict[str, str] = {role: fresh() for role in roles}
    shares_source = repr(tuple(tuple(int(value) for value in row) for row in secret_shares))
    tokens_source = repr(tuple(bytes(value) for value in route_tokens))
    witness_banks_source = repr(tuple(bytes(value) for value in witness_route_banks))
    bank_dialect_source = repr(str(bank_dialect))
    lane_order_source = repr(tuple(int(value) for value in lane_order))
    lane_turns_source = repr(tuple(int(value) for value in lane_turns))
    bootstrap_grammar_source = repr(str(bootstrap_grammar))
    descriptor_layout_source = repr(str(descriptor_layout))
    descriptor_marker_source = repr(bytes(descriptor_marker))
    field_tags_source = repr(tuple(int(value) for value in field_tags))
    required_handoff_slot_source = repr(required_handoff_slot)
    graph_block = ''
    drift_expression = "b'\\x00' * 32"
    if bind_seal:
        graph_block = """
if {archive_view} is None:
    def {graph}({archive_blob}):
        {marker} = {archive_blob}.rfind(b'PK\\x05\\x06')
        if {marker} < 0 or {marker} + 22 > len({archive_blob}):
            raise RuntimeError()
        {size} = int.from_bytes({archive_blob}[{marker} + 20:{marker} + 22], 'little')
        {comment} = {marker} + 22
        if {comment} + {size} != len({archive_blob}) or {size} < 36:
            raise RuntimeError()
        if {archive_blob}[{comment}:{comment} + 4] != b'PZA2':
            raise RuntimeError()
        {data} = {archive_blob}[:{comment} + 4] + b'\\x00' * 32 + {archive_blob}[{comment} + 36:]
        return {hashlib}.blake2s(b'pyobfuscator-zip-graph-v2\\0' + {data}, digest_size=32).digest()
    try:
        {actual} = {graph}({archive_blob})
    except Exception:
        raise RuntimeError() from None
    {marker} = {archive_blob}.rfind(b'PK\\x05\\x06')
    {comment} = {marker} + 22
    {expected_bytes} = {archive_blob}[{comment} + 4:{comment} + 36]
    {drift} = bytes({value} ^ {expected_bytes}[{ordinal}] for {ordinal}, {value} in enumerate({actual}))
else:
    try:
        {drift} = {archive_view}.graph_drift()
    except Exception:
        raise RuntimeError() from None
    if type({drift}) is not bytes or len({drift}) != 32:
        raise RuntimeError()
""".format(**names)
        drift_expression = names['drift']

    source = """import sys as {sys}, io as {io}, zipfile as {zipfile}, hashlib as {hashlib}, zlib as {zlib}, struct as {struct}
{archive_view} = globals().pop('__PYOBF_LEDGER_ARCHIVE__', None)
{archive_blob} = globals().pop('__PYOBF_ARCHIVE__', None)
if {archive_view} is None and {archive_blob} is None:
    {source_path} = getattr(globals().get('__loader__'), 'archive', None) or {sys}.argv[0]
    try:
        with open({source_path}, 'rb') as {field}:
            {archive_blob} = {field}.read()
    except OSError:
        raise RuntimeError() from None
if {archive_view} is None:
    try:
        {archive} = {zipfile}.ZipFile({io}.BytesIO({archive_blob}), 'r')
    except Exception:
        raise RuntimeError() from None
else:
    if {archive_blob} is not None:
        raise RuntimeError()
    {archive} = {archive_view}
def {resolve_routes}({archive}, {route_prefix}, {route_key}, {tokens}):
    if (
        type({route_prefix}) is not bytes or type({route_key}) is not bytes or
        len({route_key}) != 32 or
        type({tokens}) is not tuple or not {tokens} or
        len({tokens}) != len(set({tokens})) or
        any(type({token}) is not bytes or len({token}) != 16 for {token} in {tokens})
    ):
        raise RuntimeError()
    {candidate} = getattr({archive}, 'resolve_routes', None)
    if {candidate} is not None:
        try:
            {records} = {candidate}({route_prefix}, {route_key}, {tokens})
        except RuntimeError:
            raise
        except Exception:
            raise RuntimeError() from None
        if type({records}) is not tuple or len({records}) != len({tokens}):
            raise RuntimeError()
        {seen} = set()
        for {ordinal}, {info} in enumerate({records}):
            try:
                {name} = {info}.filename
                {candidate} = {hashlib}.blake2s(
                    {route_prefix} + {name}.encode('utf-8'),
                    key={route_key}, digest_size=16,
                ).digest()
            except Exception:
                raise RuntimeError() from None
            if (
                type({name}) is not str or {name} == '__main__.py' or
                {name} in {seen} or {candidate} != {tokens}[{ordinal}]
            ):
                raise RuntimeError()
            {seen}.add({name})
        return {records}
    {records} = [None] * len({tokens})
    try:
        for {info} in {archive}.infolist():
            if {info}.filename == '__main__.py':
                continue
            {candidate} = {hashlib}.blake2s(
                {route_prefix} + {info}.filename.encode('utf-8'),
                key={route_key}, digest_size=16,
            ).digest()
            try:
                {ordinal} = {tokens}.index({candidate})
            except ValueError:
                continue
            if {records}[{ordinal}] is not None:
                raise RuntimeError()
            {records}[{ordinal}] = {info}
    except RuntimeError:
        raise
    except Exception:
        raise RuntimeError() from None
    if any({info} is None for {info} in {records}):
        raise RuntimeError()
    return tuple({records})
{graph_block}
{handoff_slot} = {required_handoff_slot_source}
if {handoff_slot} is None:
    {handoff_input} = b''
else:
    {handoff_input} = globals().pop({handoff_slot}, None)
    if type({handoff_input}) is not bytes or len({handoff_input}) != 32:
        raise RuntimeError()
{secret} = 0
for {word_index}, {row} in enumerate({shares_source}):
    {word} = 0
    for {part} in {row}:
        {word} ^= {part}
    {secret} |= ({word} & 0xffffffff) << (32 * {word_index})
{witness_prekey} = {hashlib}.blake2s(
    b'pyobfuscator-zip-witness-capsule-v1\\0' + ({domain}).to_bytes(8, 'big') +
    {secret}.to_bytes(32, 'big'), digest_size=32,
).digest()
{witness_banks} = {witness_banks_source}
if (
    len({witness_banks}) < 2 or
    len({{len({part}) for {part} in {witness_banks}}}) != 1
):
    raise RuntimeError()
{witness_capsule} = bytes(
    __import__('functools').reduce(
        lambda {actual}, {candidate}: {actual} ^ {candidate}, {piece}, 0,
    )
    for {piece} in zip(*{witness_banks})
)
if len({witness_capsule}) < 32:
    raise RuntimeError()
{witness_nonce}, {witness_cipher}, {witness_tag} = (
    {witness_capsule}[:16], {witness_capsule}[16:-16], {witness_capsule}[-16:]
)
if {hashlib}.blake2s(
    b'pyobfuscator-zip-witness-tag-v1\\0' + {witness_nonce} + {witness_cipher},
    key={witness_prekey}, digest_size=16,
).digest() != {witness_tag}:
    raise RuntimeError()
{witness_pad} = b''.join(
    {hashlib}.blake2s(
        b'pyobfuscator-zip-witness-routes-v1\\0' + {witness_nonce} +
        {block}.to_bytes(4, 'big'), key={witness_prekey}, digest_size=32,
    ).digest()
    for {block} in range((len({witness_cipher}) + 31) // 32)
)[:len({witness_cipher})]
{witness_plain} = bytes(
    {value} ^ {witness_pad}[{ordinal}]
    for {ordinal}, {value} in enumerate({witness_cipher})
)
if len({witness_plain}) != ({witness_count}) * 16:
    raise RuntimeError()
{witness_tokens} = tuple(
    {witness_plain}[{ordinal}:{ordinal} + 16]
    for {ordinal} in range(0, len({witness_plain}), 16)
)
{witness_route} = {hashlib}.blake2s(
    b'pyobfuscator-zip-witness-route-v1\\0' + ({domain}).to_bytes(8, 'big'),
    digest_size=32,
).digest()
{witnesses} = [None] * len({witness_tokens})
{resolved_infos} = {resolve_routes}(
    {archive}, b'', {witness_route}, {witness_tokens},
)
for {ordinal}, {info} in enumerate({resolved_infos}):
    try:
        {witness_payload} = {archive}.read({info})
    except Exception:
        raise RuntimeError() from None
    {nested_digest} = b'\\x00' * 16
    try:
        with {zipfile}.ZipFile({io}.BytesIO({witness_payload}), 'r') as {nested_archive}:
            if {nested_archive}.comment.startswith(b'PZW1'):
                {nested_pieces} = [
                    b'pyobfuscator-zip-nested-witness-v1\\0',
                    {nested_archive}.comment,
                ]
                for {nested_ordinal}, {nested_info} in enumerate({nested_archive}.infolist()):
                    {nested_payload} = {nested_archive}.read({nested_info})
                    {nested_name} = {nested_info}.filename.encode('utf-8')
                    {nested_pieces}.extend((
                        {nested_ordinal}.to_bytes(4, 'big'),
                        len({nested_name}).to_bytes(2, 'big'),
                        {nested_name},
                        {struct}.pack(
                            '>IQQI', {nested_info}.CRC & 0xffffffff,
                            {nested_info}.file_size, {nested_info}.compress_size,
                            {nested_info}.external_attr & 0xffffffff,
                        ),
                        len({nested_info}.extra).to_bytes(2, 'big'),
                        {nested_info}.extra,
                        len({nested_info}.comment).to_bytes(2, 'big'),
                        {nested_info}.comment,
                        {hashlib}.blake2s({nested_payload}, digest_size=16).digest(),
                    ))
                {nested_digest} = {hashlib}.blake2s(
                    b''.join({nested_pieces}), key={witness_route}, digest_size=16,
                ).digest()
    except Exception:
        {nested_digest} = b'\\x00' * 16
    {nested_active} = {nested_digest} != b'\\x00' * 16
    {payload_commitment} = (
        {nested_digest} + {hashlib}.blake2s({nested_digest}, digest_size=16).digest()
        if {nested_active}
        else {hashlib}.blake2s({witness_payload}, digest_size=32).digest()
    )
    {witness_material} = b''.join((
        b'pyobfuscator-zip-witness-leaf-v1\\0',
        ({domain}).to_bytes(8, 'big'),
        {ordinal}.to_bytes(4, 'big'),
        len({info}.filename.encode('utf-8')).to_bytes(2, 'big'),
        {info}.filename.encode('utf-8'),
        {struct}.pack('>6H', *{info}.date_time),
        {struct}.pack('>H', {info}.compress_type),
        {struct}.pack('>I', {info}.CRC & 0xffffffff),
        {info}.file_size.to_bytes(8, 'big'),
        {info}.compress_size.to_bytes(8, 'big'),
        {struct}.pack('>I', {info}.external_attr & 0xffffffff),
        len({info}.extra).to_bytes(2, 'big'),
        {info}.extra,
        len({info}.comment).to_bytes(2, 'big'),
        {info}.comment,
        bytes((int({nested_active}),)),
        {payload_commitment},
    ))
    {witness_leaf} = {hashlib}.blake2s(
        {witness_material}, key={witness_route}, digest_size=16,
    ).digest()
    {witnesses}[{ordinal}] = {witness_leaf}
if not {witnesses} or any({part} is None for {part} in {witnesses}):
    raise RuntimeError()
{witness_digest} = {hashlib}.blake2s(
    b'pyobfuscator-zip-witness-root-v1\\0' + ({domain}).to_bytes(8, 'big') +
    b''.join({witnesses}), key={witness_route}, digest_size=32,
).digest()
{material} = bytes(
    {value} ^ ({drift_expression})[{ordinal}]
    for {ordinal}, {value} in enumerate({secret}.to_bytes(32, 'big'))
)
{handoff_digest} = {hashlib}.blake2s(
    b'pyobfuscator-zip-handoff-input-v1\\0' + {handoff_input}, digest_size=32,
).digest()
{master} = {hashlib}.blake2s(
    ({domain}).to_bytes(8, 'big') + {material} + {witness_digest} +
    {handoff_digest}, digest_size=32,
).digest()
{bank_dialect} = {bank_dialect_source}
{lane_order} = {lane_order_source}
{lane_turns} = {lane_turns_source}
if (
    {bank_dialect} not in ('xor', 'cascade') or len({lane_order}) != {bank_count} or
    len({lane_turns}) != {bank_count} or sorted({lane_order}) != list(range({bank_count})) or
    any({part} < 1 or {part} > 7 for {part} in {lane_turns})
):
    raise RuntimeError()
{lane_context} = {hashlib}.blake2s(
    b'pyobfuscator-zip-bank-layout-v1\\0' + {bank_dialect}.encode('ascii') +
    bytes({lane_order}) + bytes({lane_turns}), key={master}, digest_size=32,
).digest()
{route_key} = {hashlib}.blake2s(
    b'route' + ({domain}).to_bytes(8, 'big') + {lane_context}, key={master}, digest_size=32,
).digest()
{tokens} = {tokens_source}
{banks} = [None] * {bank_count}
{resolved_infos} = {resolve_routes}({archive}, b'', {route_key}, {tokens})
for {bank_index}, {info} in enumerate({resolved_infos}):
    try:
        {bank_data} = {archive}.read({info})
    except Exception:
        raise RuntimeError() from None
    if len({bank_data}) < 16:
        raise RuntimeError()
    {bank_body}, {bank_tag} = {bank_data}[:-16], {bank_data}[-16:]
    if {hashlib}.blake2s(
        b'bank' + {lane_context} + bytes(({bank_index},)) + {bank_body},
        key={master}, digest_size=16,
    ).digest() != {bank_tag}:
        raise RuntimeError()
    {banks}[{bank_index}] = {bank_body}
if any({part} is None for {part} in {banks}) or len({{len({part}) for {part} in {banks}}}) != 1:
    raise RuntimeError()
if {bank_dialect} == 'xor':
    {sealed} = bytes(
        __import__('functools').reduce(
            lambda {actual}, {candidate}: {actual} ^ {candidate}, {piece}, 0,
        )
        for {piece} in zip(*({banks}[{part}] for {part} in {lane_order}))
    )
else:
    {lane_state} = {banks}[{lane_order}[-1]]
    for {stage} in range(len({lane_order}) - 2, -1, -1):
        {lane_state} = bytes(
            {value} ^ {banks}[{lane_order}[{stage}]][{ordinal}]
            for {ordinal}, {value} in enumerate({lane_state})
        )
        {size} = {lane_turns}[{stage}]
        {lane_state} = bytes(
            ({value} >> {size}) | (({value} << (8 - {size})) & 0xff)
            for {value} in {lane_state}
        )
    {sealed} = {lane_state}
if len({sealed}) < 32:
    raise RuntimeError()
{nonce}, {cipher}, {tag} = {sealed}[:16], {sealed}[16:-16], {sealed}[-16:]
{pad} = b''.join(
    {hashlib}.blake2s(
        b'descriptor' + {lane_context} + {nonce} + {block}.to_bytes(4, 'big'),
        key={master}, digest_size=32,
    ).digest()
    for {block} in range((len({cipher}) + 31) // 32)
)[:len({cipher})]
{descriptor} = bytes({value} ^ {pad}[{ordinal}] for {ordinal}, {value} in enumerate({cipher}))
if {hashlib}.blake2s(
    b'descriptor-tag' + {lane_context} + {nonce} + {descriptor}, key={master}, digest_size=16,
).digest() != {tag}:
    raise RuntimeError()
{cursor} = 0
def {take}({size}):
    global {cursor}
    if {size} < 0 or {cursor} + {size} > len({descriptor}):
        raise RuntimeError()
    {data} = {descriptor}[{cursor}:{cursor} + {size}]
    {cursor} += {size}
    return {data}
{bootstrap_grammar} = {bootstrap_grammar_source}
{descriptor_layout} = {descriptor_layout_source}
{descriptor_marker} = {descriptor_marker_source}
{field_tags} = {field_tags_source}
if (
    {bootstrap_grammar} not in ('cursor-chain', 'keyed-bucket', 'rotating-ring') or
    {descriptor_layout} not in ('sequential', 'shuffled-tlv', 'split-bank') or
    len({field_tags}) != 4 or len(set({field_tags})) != 4 or
    {take}(len({descriptor_marker})) != {descriptor_marker}
):
    raise RuntimeError()
if {descriptor_layout} == 'sequential':
    {field_count} = {take}(1)[0]
    if {field_count} != 4:
        raise RuntimeError()
    {fields} = []
    for _ in range({field_count}):
        {field_size} = int.from_bytes({take}(4), 'big')
        {fields}.append({take}({field_size}))
    {fields} = dict(zip({field_tags}, {fields}))
elif {descriptor_layout} == 'shuffled-tlv':
    {field_count} = {take}(1)[0]
    {fields} = dict()
    for _ in range({field_count}):
        {field_tag} = {take}(1)[0]
        {field_size} = int.from_bytes({take}(4), 'big')
        if {field_tag} in {fields}:
            raise RuntimeError()
        {fields}[{field_tag}] = {take}({field_size})
else:
    {bank_sizes} = {struct}.unpack('>II', {take}(8))
    {fields} = dict()
    for {field_size} in {bank_sizes}:
        {bank_blob} = {take}({field_size})
        if not {bank_blob}:
            raise RuntimeError()
        {bank_cursor} = 1
        for _ in range({bank_blob}[0]):
            if {bank_cursor} + 5 > len({bank_blob}):
                raise RuntimeError()
            {field_tag} = {bank_blob}[{bank_cursor}]
            {field_size} = int.from_bytes({bank_blob}[{bank_cursor} + 1:{bank_cursor} + 5], 'big')
            {bank_cursor} += 5
            if {field_tag} in {fields} or {bank_cursor} + {field_size} > len({bank_blob}):
                raise RuntimeError()
            {fields}[{field_tag}] = {bank_blob}[{bank_cursor}:{bank_cursor} + {field_size}]
            {bank_cursor} += {field_size}
        if {bank_cursor} != len({bank_blob}):
            raise RuntimeError()
if {cursor} != len({descriptor}) or sorted({fields}) != sorted({field_tags}):
    raise RuntimeError()
{metadata} = {fields}[{field_tags}[0]]
if len({metadata}) != 21:
    raise RuntimeError()
{kind}, {plain_size}, {packed_size}, {record_count} = {struct}.unpack('>BQQI', {metadata})
{packed_digest} = {fields}[{field_tags}[1]]
if len({packed_digest}) != 32 or not {record_count}:
    raise RuntimeError()
{handoff_data} = {fields}[{field_tags}[2]]
if not {handoff_data}:
    raise RuntimeError()
{handoff_size} = {handoff_data}[0]
if {handoff_size}:
    if len({handoff_data}) != 1 + {handoff_size} + 32:
        raise RuntimeError()
    try:
        {handoff_slot} = {handoff_data}[1:1 + {handoff_size}].decode('ascii')
    except UnicodeError:
        raise RuntimeError() from None
    if not {handoff_slot}.isidentifier():
        raise RuntimeError()
    {handoff_output} = {handoff_data}[1 + {handoff_size}:]
else:
    if len({handoff_data}) != 1:
        raise RuntimeError()
    {handoff_slot} = None
    {handoff_output} = None
{directory} = {fields}[{field_tags}[3]]
{record_route_key} = {hashlib}.blake2s(
    b'pyobfuscator-zip-record-route-key-v2\\0' + {lane_context},
    key={master}, digest_size=32,
).digest()
{descriptor} = {directory}
{cursor} = 0
{record_routes} = [None] * {record_count}
{records} = [None] * {record_count}
if {bootstrap_grammar} == 'cursor-chain':
    for {ordinal} in range({record_count}):
        {bank_index}, {size} = {struct}.unpack('>IH', {take}(6))
        try:
            {record_name} = {take}({size}).decode('utf-8')
        except UnicodeError:
            raise RuntimeError() from None
        {route} = {take}(16)
        if (
            {bank_index} != {ordinal} or
            {hashlib}.blake2s(
                b'pyobfuscator-zip-record-route-v2\\0' + {record_name}.encode('utf-8'),
                key={record_route_key}, digest_size=16,
            ).digest() != {route}
        ):
            raise RuntimeError()
        {records}[{ordinal}] = {record_name}
        {record_routes}[{ordinal}] = {route}
elif {bootstrap_grammar} == 'keyed-bucket':
    {bucket_count} = int.from_bytes({take}(2), 'big')
    if not {bucket_count}:
        raise RuntimeError()
    for _ in range({record_count}):
        {bank_index}, {field_tag} = {struct}.unpack('>IB', {take}(5))
        {route} = {take}(16)
        if (
            {bank_index} >= {record_count} or {record_routes}[{bank_index}] is not None or
            {field_tag} != {route}[0] % {bucket_count}
        ):
            raise RuntimeError()
        {record_routes}[{bank_index}] = {route}
else:
    {start}, {stride} = {struct}.unpack('>II', {take}(8))
    if {start} >= {record_count} or not {stride}:
        raise RuntimeError()
    {route_records} = []
    for _ in range({record_count}):
        {semantic}, {following} = {struct}.unpack('>II', {take}(8))
        {route_records}.append(({semantic}, {following}, {take}(16)))
    {physical} = {start}
    {seen} = set()
    for _ in range({record_count}):
        if {physical} in {seen}:
            raise RuntimeError()
        {seen}.add({physical})
        {semantic}, {following}, {route} = {route_records}[{physical}]
        if (
            {semantic} >= {record_count} or {record_routes}[{semantic}] is not None or
            {following} != ({physical} + {stride}) % {record_count}
        ):
            raise RuntimeError()
        {record_routes}[{semantic}] = {route}
        {physical} = {following}
    if len({seen}) != {record_count}:
        raise RuntimeError()
if {cursor} != len({descriptor}) or any({route} is None for {route} in {record_routes}):
    raise RuntimeError()
{resolved_infos} = {resolve_routes}(
    {archive}, b'pyobfuscator-zip-record-route-v2\\0', {record_route_key},
    tuple({record_routes}),
)
if {bootstrap_grammar} == 'cursor-chain' and any(
    {record_name} != {info}.filename
    for {record_name}, {info} in zip({records}, {resolved_infos})
):
    raise RuntimeError()
{records} = {resolved_infos}
{chain} = {hashlib}.blake2s(
    b'chain' + ({domain}).to_bytes(8, 'big') + {lane_context}, key={master}, digest_size=32,
).digest()
{chunks} = []
for {ordinal}, {info} in enumerate({records}):
    {record_name} = {info}.filename
    try:
        {record_blob} = {archive}.read({info})
    except Exception:
        raise RuntimeError() from None
    if len({record_blob}) < 32:
        raise RuntimeError()
    {record_nonce}, {record_cipher}, {record_tag} = {record_blob}[:16], {record_blob}[16:-16], {record_blob}[-16:]
    {candidate} = {hashlib}.blake2s(
        b'record' + {lane_context} + {ordinal}.to_bytes(4, 'big') + {record_name}.encode('utf-8') +
        {record_nonce} + {record_cipher} + {chain}, key={master}, digest_size=16,
    ).digest()
    if {candidate} != {record_tag}:
        raise RuntimeError()
    {pad} = b''.join(
        {hashlib}.blake2s(
            b'payload' + {lane_context} + {chain} + {record_nonce} + {block}.to_bytes(4, 'big'),
            key={master}, digest_size=32,
        ).digest()
        for {block} in range((len({record_cipher}) + 31) // 32)
    )[:len({record_cipher})]
    {plain} = bytes({value} ^ {pad}[{bank_index}] for {bank_index}, {value} in enumerate({record_cipher}))
    {chunks}.append({plain})
    {chain} = {hashlib}.blake2s({chain} + {record_cipher} + {record_tag}, key={master}, digest_size=32).digest()
{data} = b''.join({chunks})
if len({data}) != {packed_size} or {hashlib}.blake2s({data}, digest_size=32).digest() != {packed_digest}:
    raise RuntimeError()
try:
    {payload} = {zlib}.decompress({data})
except {zlib}.error:
    raise RuntimeError() from None
if len({payload}) != {plain_size}:
    raise RuntimeError()
{archive}.close()
if {handoff_slot} is not None:
    if {handoff_slot} in globals():
        raise RuntimeError()
    globals()[{handoff_slot}] = {handoff_output}
if {kind} == 0:
    try:
        {code} = compile({payload}.decode('utf-8'), '<sealed-stage>', 'exec')
    except (UnicodeError, SyntaxError):
        raise RuntimeError() from None
    exec({code}, globals(), globals())
elif {kind} == 1:
    try:
        with {zipfile}.ZipFile({io}.BytesIO({payload}), 'r') as {inner}:
            {inner_main} = {inner}.read('__main__.py')
    except Exception:
        raise RuntimeError() from None
    globals()['__PYOBF_ARCHIVE__'] = {payload}
    try:
        {code} = compile({inner_main}.decode('utf-8'), '<sealed-zip-stage>', 'exec')
    except (UnicodeError, SyntaxError):
        raise RuntimeError() from None
    exec({code}, globals(), globals())
else:
    raise RuntimeError()
if {handoff_slot} is not None and {handoff_slot} in globals():
    raise RuntimeError()
""".format(
        graph_block=graph_block,
        shares_source=shares_source,
        drift_expression=drift_expression,
        domain=domain,
        tokens_source=tokens_source,
        witness_banks_source=witness_banks_source,
        witness_count=witness_count,
        bank_dialect_source=bank_dialect_source,
        lane_order_source=lane_order_source,
        lane_turns_source=lane_turns_source,
        bootstrap_grammar_source=bootstrap_grammar_source,
        descriptor_layout_source=descriptor_layout_source,
        descriptor_marker_source=descriptor_marker_source,
        field_tags_source=field_tags_source,
        required_handoff_slot_source=required_handoff_slot_source,
        bank_count=bank_count,
        **names
    )
    compile(source, '<pyobfuscator-zip-bootstrap>', 'exec')
    return source

def _build_legacy_zip_layer(
    payload: bytes,
    *,
    payload_is_zip: bool,
    seed: Optional[int],
    profile: str,
    domain: int,
    bind_seal: bool,
    required_handoff: Optional[bytes] = None,
    required_handoff_slot: Optional[str] = None,
    emitted_handoff: Optional[bytes] = None,
    emitted_handoff_slot: Optional[str] = None,
    bootstrap_grammar: Optional[str] = None,
    descriptor_layout: Optional[str] = None,
    raw_prefix: bytes = b'',
    compression_metrics: Optional[CompressionMetricsCollector] = None,
    compression_candidates: Optional[Sequence[int]] = None,
    fixed_real_records: Optional[int] = None,
) -> Tuple[bytes, ZipLayerStats]:

    if profile not in ('adaptive', 'maximum'):
        raise ValueError('unknown ZIP profile {!r}'.format(profile))
    if not isinstance(payload, bytes):
        raise TypeError('ZIP payload must be bytes')
    if (required_handoff is None) != (required_handoff_slot is None):
        raise ValueError('ZIP required handoff and slot must be supplied together')
    if required_handoff is not None:
        if len(required_handoff) != 32:
            raise ValueError('ZIP required handoff token must contain 32 bytes')
        if not required_handoff_slot.isidentifier():
            raise ValueError('ZIP required handoff slot must be an identifier')
    if (emitted_handoff is None) != (emitted_handoff_slot is None):
        raise ValueError('ZIP emitted handoff and slot must be supplied together')
    if emitted_handoff is not None:
        if len(emitted_handoff) != 32:
            raise ValueError('ZIP emitted handoff token must contain 32 bytes')
        if not emitted_handoff_slot.isidentifier():
            raise ValueError('ZIP emitted handoff slot must be an identifier')
    maximum = profile == 'maximum'
    seed_value = 0 if seed is None else int(seed)
    rng = random.Random(seed_value ^ domain ^ 0x485A49505F5632)
    grammar_choices = ZIP_BOOTSTRAP_GRAMMARS if maximum else ZIP_BOOTSTRAP_GRAMMARS[:2]
    layout_choices = ZIP_DESCRIPTOR_LAYOUTS if maximum else ZIP_DESCRIPTOR_LAYOUTS[:2]
    if bootstrap_grammar is None:
        bootstrap_grammar = rng.choice(grammar_choices)
    elif bootstrap_grammar not in grammar_choices:
        raise ValueError(
            'ZIP bootstrap grammar {!r} is unavailable for profile {!r}'.format(
                bootstrap_grammar, profile,
            )
        )
    if descriptor_layout is None:
        descriptor_layout = rng.choice(layout_choices)
    elif descriptor_layout not in layout_choices:
        raise ValueError(
            'ZIP descriptor layout {!r} is unavailable for profile {!r}'.format(
                descriptor_layout, profile,
            )
        )
    descriptor_marker = bytes(rng.getrandbits(8) for _ in range(10))
    field_tags = tuple(rng.sample(range(1, 256), 4))
    descriptor_rng = random.Random(seed_value ^ domain ^ 0x4445534352495054)
    secret = rng.getrandbits(256) or 1
    # The legacy bootstrap decoder is deliberately kept zlib-compatible.  Its
    # record count and descriptor grammar are part of the protection budget,
    # so retain the historical zlib stream.  Newer authenticated record
    # formats carry an explicit codec field and are optimized independently.
    compressed = zlib.compress(payload, 9 if maximum else 7)
    if compression_metrics is not None:
        compression_metrics.observe(
            'zip-payload', 'ZLIB-WRAPPED(legacy)', len(payload), len(compressed),
        )
    minimum = 8192 if maximum else 16384
    maximum_chunk = 24576 if maximum else 49152
    chunks: List[bytes] = []
    if fixed_real_records is not None:
        if type(fixed_real_records) is not int or fixed_real_records < 1:
            raise ValueError('fixed ZIP record count must be a positive integer')
        if len(compressed) < fixed_real_records:
            raise ValueError(
                'compressed ZIP payload cannot preserve the requested record count'
            )
        # Consume the same number of deterministic RNG draws as the original
        # chunk loop, then use those draws only to choose non-empty cut points.
        # This preserves the real-record budget without adding padding records.
        requests = [rng.randrange(minimum, maximum_chunk + 1)
                    for _ in range(fixed_real_records)]
        total_requested = sum(requests)
        previous = 0
        requested_cursor = 0
        for index in range(fixed_real_records - 1):
            requested_cursor += requests[index]
            remaining_records = fixed_real_records - index - 1
            cut = (len(compressed) * requested_cursor) // total_requested
            cut = max(previous + 1, min(cut, len(compressed) - remaining_records))
            chunks.append(compressed[previous:cut])
            previous = cut
        chunks.append(compressed[previous:])
    else:
        cursor = 0
        while cursor < len(compressed):
            size = rng.randrange(minimum, maximum_chunk + 1)
            chunks.append(compressed[cursor:cursor + size])
            cursor += size
        if not chunks:
            chunks.append(b'')

    used_names = {_MAIN_NAME}
    record_names = [_random_name(rng, used_names) for _ in chunks]
    size_rng = random.Random()
    size_rng.setstate(descriptor_rng.getstate())
    descriptor_size = len(_descriptor(
        _PAYLOAD_ZIP if payload_is_zip else _PAYLOAD_SOURCE,
        len(payload),
        compressed,
        record_names,
        bootstrap_grammar,
        descriptor_layout,
        descriptor_marker,
        field_tags,
        b'\0' * 32,
        size_rng,
        emitted_handoff=emitted_handoff,
        handoff_slot=emitted_handoff_slot,
    ))
    bank_count = 4 if maximum else 2
    decoys_per_record = 4 if maximum else 2
    decoy_count = max(12 if maximum else 5, len(record_names) * decoys_per_record)
    nested_count = min(
        decoy_count,
        max(4, decoy_count // 3) if maximum else max(1, decoy_count // 4),
    )
    decoy_entries: List[_ArchiveEntry] = []
    target_size = max(128, descriptor_size + 32)
    for index in range(decoy_count):
        name = _random_name(rng, used_names, suffix='.dat' if index % 3 == 0 else '.bin')
        if index < bank_count:
            size = target_size + 16
        else:
            reference = len(chunks[index % len(chunks)]) + 32
            size = max(64, reference + rng.randrange(-min(reference // 3, 2048), 2049))
        data = (
            _nested_witness_archive(rng, maximum, size)
            if index < nested_count else
            bytes(rng.getrandbits(8) for _ in range(size))
        )
        decoy_entries.append(_ArchiveEntry(
            name=name,
            data=data,
            compression=zipfile.ZIP_STORED,
            date_time=(2017 + rng.randrange(0, 10), rng.randrange(1, 13), rng.randrange(1, 28),
                       rng.randrange(0, 24), rng.randrange(0, 60), rng.randrange(0, 30) * 2),
            external_attr=((0o100400 if index % 2 else 0o100600) << 16),
            extra=_zip_extra(rng, maximum),
            comment=(b'PZANCHOR1' + bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 15)))),
        ))

    witness_route = _witness_route_key(domain)
    nested_entries = list(decoy_entries[:nested_count])
    ordinary_entries = list(decoy_entries[nested_count:])
    rng.shuffle(nested_entries)
    rng.shuffle(ordinary_entries)
    witness_order = nested_entries + ordinary_entries

    active_count = len(witness_order)
    active_entries = witness_order[:active_count]
    witness_tokens = tuple(
        _witness_route_token(entry.name, witness_route) for entry in active_entries
    )
    if len(set(witness_tokens)) != len(witness_tokens):
        raise RuntimeError('ZIP witness route collision')
    witness_prekey = hashlib.blake2s(
        b'pyobfuscator-zip-witness-capsule-v1\0' + domain.to_bytes(8, 'big') +
        secret.to_bytes(32, 'big'),
        digest_size=32,
    ).digest()
    witness_nonce = bytes(rng.getrandbits(8) for _ in range(16))
    witness_plain = b''.join(witness_tokens)
    witness_cipher = _xor_bytes(
        witness_plain,
        _stream(
            witness_prekey,
            b'pyobfuscator-zip-witness-routes-v1\0',
            witness_nonce,
            len(witness_plain),
        ),
    )
    witness_tag = hashlib.blake2s(
        b'pyobfuscator-zip-witness-tag-v1\0' + witness_nonce + witness_cipher,
        key=witness_prekey,
        digest_size=16,
    ).digest()
    witness_capsule = witness_nonce + witness_cipher + witness_tag
    witness_bank_count = 4 if maximum else 2
    witness_route_banks = _xor_shares(witness_capsule, rng, witness_bank_count)
    witness_digest = _witness_root(
        tuple(
            _witness_leaf(entry, ordinal, domain, witness_route)
            for ordinal, entry in enumerate(active_entries)
        ),
        domain,
        witness_route,
    )
    master = _layer_key_with_witness(
        secret, domain, witness_digest, required_handoff,
    )
    bank_dialect = 'cascade' if maximum or rng.randrange(2) else 'xor'
    lane_order = list(range(bank_count))
    rng.shuffle(lane_order)
    lane_turns = [rng.randrange(1, 8) for _ in range(bank_count)]
    lane_context = _lane_context(
        master, bank_dialect, lane_order, lane_turns,
    )
    route_key = hashlib.blake2s(
        b'route' + domain.to_bytes(8, 'big') + lane_context,
        key=master,
        digest_size=32,
    ).digest()
    record_route_key = hashlib.blake2s(
        b'pyobfuscator-zip-record-route-key-v2\0' + lane_context,
        key=master,
        digest_size=32,
    ).digest()

    real_entries: List[_ArchiveEntry] = []
    chain = hashlib.blake2s(
        b'chain' + domain.to_bytes(8, 'big') + lane_context,
        key=master,
        digest_size=32,
    ).digest()
    for ordinal, (name, plain) in enumerate(zip(record_names, chunks)):
        nonce = bytes(rng.getrandbits(8) for _ in range(16))
        pad = _stream(master, b'payload' + lane_context + chain, nonce, len(plain))
        cipher = _xor_bytes(plain, pad)
        tag = hashlib.blake2s(
            b'record' + lane_context + ordinal.to_bytes(4, 'big') + name.encode('utf-8') +
            nonce + cipher + chain,
            key=master,
            digest_size=16,
        ).digest()
        real_entries.append(_ArchiveEntry(
            name=name,
            data=nonce + cipher + tag,
            compression=zipfile.ZIP_STORED,
            date_time=(2020 + rng.randrange(0, 7), rng.randrange(1, 13), rng.randrange(1, 28),
                       rng.randrange(0, 24), rng.randrange(0, 60), rng.randrange(0, 30) * 2),
            external_attr=(0o100600 << 16),
            extra=_zip_extra(rng, maximum),
            comment=bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 13))),
        ))
        chain = hashlib.blake2s(chain + cipher + tag, key=master, digest_size=32).digest()

    descriptor = _descriptor(
        _PAYLOAD_ZIP if payload_is_zip else _PAYLOAD_SOURCE,
        len(payload),
        compressed,
        record_names,
        bootstrap_grammar,
        descriptor_layout,
        descriptor_marker,
        field_tags,
        record_route_key,
        descriptor_rng,
        emitted_handoff=emitted_handoff,
        handoff_slot=emitted_handoff_slot,
    )
    nonce = bytes(rng.getrandbits(8) for _ in range(16))
    descriptor_cipher = _xor_bytes(
        descriptor,
        _stream(master, b'descriptor' + lane_context, nonce, len(descriptor)),
    )
    descriptor_tag = hashlib.blake2s(
        b'descriptor-tag' + lane_context + nonce + descriptor,
        key=master,
        digest_size=16,
    ).digest()
    sealed_descriptor = nonce + descriptor_cipher + descriptor_tag
    banks: List[Optional[bytes]] = [None] * bank_count
    for index in lane_order[:-1]:
        banks[index] = bytes(rng.getrandbits(8) for _ in range(len(sealed_descriptor)))
    if bank_dialect == 'xor':
        final_bank = sealed_descriptor
        for index in lane_order[:-1]:
            final_bank = _xor_bytes(final_bank, banks[index])
    else:
        final_bank = sealed_descriptor
        for stage, index in enumerate(lane_order[:-1]):
            final_bank = _xor_bytes(
                _rotate_left(final_bank, lane_turns[stage]),
                banks[index],
            )
    banks[lane_order[-1]] = final_bank
    concrete_banks = [bank for bank in banks if bank is not None]
    if len(concrete_banks) != bank_count:
        raise RuntimeError('ZIP bank layout is incomplete')
    bank_names = [_random_name(rng, used_names, suffix='.dat') for _ in banks]
    route_tokens = [
        hashlib.blake2s(name.encode('utf-8'), key=route_key, digest_size=16).digest()
        for name in bank_names
    ]
    if len(set(route_tokens)) != len(route_tokens):
        raise RuntimeError('ZIP bank route collision')
    bank_entries: List[_ArchiveEntry] = []
    for index, (name, bank) in enumerate(zip(bank_names, concrete_banks)):
        tag = hashlib.blake2s(
            b'bank' + lane_context + bytes((index,)) + bank,
            key=master,
            digest_size=16,
        ).digest()
        bank_entries.append(_ArchiveEntry(
            name=name,
            data=bank + tag,
            compression=zipfile.ZIP_STORED,
            date_time=(2018 + rng.randrange(0, 9), rng.randrange(1, 13), rng.randrange(1, 28),
                       rng.randrange(0, 24), rng.randrange(0, 60), rng.randrange(0, 30) * 2),
            external_attr=(0o100600 << 16),
            extra=_zip_extra(rng, maximum),
            comment=bytes(rng.getrandbits(8) for _ in range(rng.randrange(2, 18))),
        ))

    shares = _secret_shares(secret, rng, maximum)
    bootstrap = _runtime_source(
        domain=domain,
        secret_shares=shares,
        route_tokens=route_tokens,
        witness_route_banks=witness_route_banks,
        witness_count=len(witness_tokens),
        bank_count=bank_count,
        bank_dialect=bank_dialect,
        lane_order=lane_order,
        lane_turns=lane_turns,
        bootstrap_grammar=bootstrap_grammar,
        descriptor_layout=descriptor_layout,
        descriptor_marker=descriptor_marker,
        field_tags=field_tags,
        bind_seal=bind_seal,
        seed=seed_value,
        required_handoff_slot=required_handoff_slot,
    ).encode('utf-8')
    main_entry = _ArchiveEntry(
        name=_MAIN_NAME,
        data=bootstrap,
        compression=_zip_compression_choice(
            bootstrap, name='zip-bootstrap', compression_metrics=compression_metrics,
        ),
        date_time=(2024, 1, 1, 0, 0, 0),
        external_attr=(0o100600 << 16),
        extra=b'',
        comment=b'',
    )
    shuffled = real_entries + bank_entries + decoy_entries
    rng.shuffle(shuffled)
    entries = [main_entry] + shuffled
    comment = _archive_comment(rng, maximum)
    provisional = _build_archive(entries, comment, prefix=_ZIP_PREAMBLE, raw_prefix=raw_prefix)
    expected = archive_graph_digest(provisional) if bind_seal else _EXPECTED_PLACEHOLDER
    if bind_seal:
        comment = comment[:4] + expected + comment[36:]
    archive_bytes = _build_archive(entries, comment, prefix=_ZIP_PREAMBLE, raw_prefix=raw_prefix)
    if bind_seal and archive_graph_digest(archive_bytes) != expected:
        raise RuntimeError('ZIP binder did not stabilize')
    if not zipfile.is_zipfile(io.BytesIO(archive_bytes)):
        raise RuntimeError('generated ZIP layer is invalid')
    with zipfile.ZipFile(io.BytesIO(archive_bytes), 'r') as archive:
        if archive.read(_MAIN_NAME) != entries[0].data:
            raise RuntimeError('generated ZIP bootstrap is unreadable')

    return archive_bytes, ZipLayerStats(
        real_records=len(real_entries),
        decoy_records=len(decoy_entries),
        active_witnesses=len(active_entries),
        descriptor_banks=bank_count,
        bank_dialect=bank_dialect,
        nested_witness_archives=nested_count,
        witness_route_banks=witness_bank_count,
        plaintext_bytes=len(payload),
        compressed_bytes=len(compressed),
        stored_bytes=sum(len(entry.data) for entry in shuffled),
        archive_bytes=len(archive_bytes),
        binder_enabled=bind_seal,
        bootstrap_grammar=bootstrap_grammar,
        descriptor_layout=descriptor_layout,
    )

def _anchor_leaf(
    name: str,
    date_time: Sequence[int],
    compression: int,
    external_attr: int,
    extra: bytes,
    comment: bytes,
    data: bytes,
) -> bytes:
    encoded = name.encode('utf-8')
    material = bytearray(b'pyobfuscator-zip-facade-anchor-v1\0')
    material.extend(struct.pack('>H', len(encoded)))
    material.extend(encoded)
    material.extend(struct.pack('>6H', *tuple(date_time)))
    material.extend(struct.pack('>H', int(compression)))
    material.extend(struct.pack('>I', int(external_attr) & 0xffffffff))
    material.extend(struct.pack('>Q', len(data)))
    material.extend(struct.pack('>H', len(extra)))
    material.extend(extra)
    material.extend(struct.pack('>H', len(comment)))
    material.extend(comment)
    material.extend(hashlib.blake2s(data, digest_size=32).digest())
    return hashlib.blake2s(bytes(material), digest_size=32).digest()

def _anchor_root(entries: Sequence[_ArchiveEntry], domain: int) -> bytes:
    leaves = [
        _anchor_leaf(
            entry.name, entry.date_time, entry.compression, entry.external_attr,
            entry.extra, entry.comment, entry.data,
        )
        for entry in entries
    ]
    if not leaves:
        raise RuntimeError('ZIP facade requires an anchor')
    return hashlib.blake2s(
        b'pyobfuscator-zip-facade-root-v1\0' + int(domain).to_bytes(8, 'big') +
        b''.join(leaves), digest_size=32,
    ).digest()

def _native_layer_descriptor_chain(
    layers: Sequence[str],
    handoff_slots: Sequence[str],
    root_key: bytes,
    target_code: int,
    profile_code: int,
    variant_word: int,
    zip_dialects: Mapping[int, Tuple[str, str]],
) -> Tuple[bytes, Tuple[bytes, ...]]:
    if len(root_key) != 32 or len(layers) != len(handoff_slots) or not layers:
        raise ValueError('native handoff descriptor inputs are inconsistent')
    normalized_layers = tuple(layers)
    if not (
        normalized_layers[0] == 'zip' or
        normalized_layers == ('marshal', 'zip')
    ):
        raise ValueError(
            'native handoff descriptor requires an outer ZIP or marshal,zip'
        )
    grammar_ids = {name: index + 1 for index, name in enumerate(ZIP_BOOTSTRAP_GRAMMARS)}
    layout_ids = {name: index + 1 for index, name in enumerate(ZIP_DESCRIPTOR_LAYOUTS)}
    header = struct.pack(
        '>BBBBI', 1, len(layers), int(target_code), int(profile_code), int(variant_word),
    )
    records = bytearray(header)
    tokens: List[bytes] = []
    previous = b''
    for index, (layer, slot) in enumerate(zip(layers, handoff_slots)):
        if layer not in ('zip', 'marshal') or not slot.isidentifier():
            raise ValueError('invalid native handoff layer descriptor')
        encoded_slot = slot.encode('ascii')
        if not encoded_slot or len(encoded_slot) > 255:
            raise ValueError('native handoff slot is invalid')
        if layer == 'zip':
            if index not in zip_dialects:
                raise ValueError('native ZIP dialect plan is incomplete')
            grammar, layout = zip_dialects[index]
            grammar_id = grammar_ids[grammar]
            layout_id = layout_ids[layout]
            py_major = py_minor = 0
            kind = 1
        else:
            grammar_id = layout_id = 0
            py_major, py_minor = sys.version_info[:2]
            kind = 2
        input_commitment = hashlib.blake2s(
            b'pyobfuscator-native-handoff-input-v1\0' + previous,
            digest_size=16,
        ).digest()
        base = (
            struct.pack(
                '>BBBBBBB', index, kind, grammar_id, layout_id,
                int(py_major), int(py_minor), len(encoded_slot),
            ) + encoded_slot + input_commitment
        )
        token = hashlib.blake2s(
            b'pyobfuscator-native-handoff-token-v1\0' + header + base + previous,
            key=root_key,
            digest_size=32,
        ).digest()
        output_commitment = hashlib.blake2s(
            b'pyobfuscator-native-handoff-output-v1\0' + token,
            digest_size=16,
        ).digest()
        records.extend(struct.pack('>H', len(base) + len(output_commitment)))
        records.extend(base)
        records.extend(output_commitment)
        previous = token
        tokens.append(token)
    return bytes(records), tuple(tokens)

def prepare_native_zip_facade(
    *,
    layers: Sequence[str],
    handoff_slots: Sequence[str],
    seed: Optional[int],
    profile: str,
    domain: int,
    target_code: int,
    profile_code: int,
    variant_word: int,
    zip_dialects: Mapping[int, Tuple[str, str]],
) -> NativeZipFacadePlan:
    if profile not in ('adaptive', 'maximum'):
        raise ValueError('unknown native ZIP facade profile')
    seed_value = 0 if seed is None else int(seed)
    rng = random.Random(
        seed_value ^ int(domain) ^ int(variant_word) ^ 0x4E41544956454641
    )
    root_key = bytes(rng.getrandbits(8) for _ in range(32))
    if not any(root_key):
        root_key = b'\x01' + root_key[1:]
    descriptor_blob, layer_tokens = _native_layer_descriptor_chain(
        layers, handoff_slots, root_key, target_code, profile_code,
        variant_word, zip_dialects,
    )
    context_digest = hashlib.blake2s(
        b'pyobfuscator-native-facade-context-v1\0' + descriptor_blob,
        digest_size=32,
    ).digest()
    count = (4 + rng.randrange(5)) if profile == 'maximum' else (2 + rng.randrange(3))
    shares = _xor_shares(root_key, rng, count)
    anchor_marker = bytes(rng.getrandbits(8) for _ in range(16))
    capsule_marker = bytes(rng.getrandbits(8) for _ in range(16))
    used = {_MAIN_NAME}
    anchors: List[_ArchiveEntry] = []
    for index, share in enumerate(shares):
        witness = hashlib.blake2s(
            b'pyobfuscator-native-anchor-witness-v1\0' +
            bytes((index, count)) + context_digest + share,
            digest_size=16,
        ).digest()
        payload = (
            anchor_marker + struct.pack('>BBBB', 1, count, index, len(share)) +
            share + witness
        )
        name = _random_name(rng, used, suffix='.anchor')
        anchors.append(_ArchiveEntry(
            name=name,
            data=payload,
            compression=zipfile.ZIP_STORED,
            date_time=(
                2020 + rng.randrange(0, 7), rng.randrange(1, 13), rng.randrange(1, 28),
                rng.randrange(0, 24), rng.randrange(0, 60), rng.randrange(0, 30) * 2,
            ),
            external_attr=(0o100400 << 16),
            extra=_zip_extra(rng, profile == 'maximum'),
            comment=bytes(rng.getrandbits(8) for _ in range(8 + rng.randrange(9))),
        ))
    anchor_root = _anchor_root(anchors, domain)
    zip_indexes = [index for index, layer in enumerate(layers) if layer == 'zip']
    if not zip_indexes:
        raise ValueError('native ZIP facade requires a ZIP layer')
    outer_grammar, outer_layout = zip_dialects[zip_indexes[0]]
    return NativeZipFacadePlan(
        layers=tuple(layers),
        handoff_slots=tuple(handoff_slots),
        layer_tokens=layer_tokens,
        anchor_entries=tuple(anchors),
        anchor_marker=anchor_marker,
        anchor_root=anchor_root,
        context_digest=context_digest,
        descriptor_blob=descriptor_blob,
        capsule_marker=capsule_marker,
        root_key=root_key,
        target_code=int(target_code),
        profile_code=int(profile_code),
        variant_word=int(variant_word),
        domain=int(domain),
        outer_grammar=outer_grammar,
        outer_layout=outer_layout,
    )

def _native_facade_capsule(
    plan: NativeZipFacadePlan,
    native_prefix: bytes,
) -> bytes:
    raw_digest = hashlib.blake2s(
        b'pyobfuscator-native-raw-prefix-v1\0' + native_prefix,
        digest_size=32,
    ).digest()
    key = hashlib.blake2s(
        b'pyobfuscator-native-facade-key-v1\0' + plan.anchor_root +
        raw_digest + plan.context_digest,
        key=plan.root_key,
        digest_size=32,
    ).digest()
    nonce = hashlib.blake2s(
        b'pyobfuscator-native-facade-nonce-v1\0' + raw_digest +
        plan.context_digest,
        key=plan.root_key,
        digest_size=16,
    ).digest()
    stream = _stream(
        key, b'pyobfuscator-native-facade-descriptor-v1\0', nonce,
        len(plan.descriptor_blob),
    )
    cipher = _xor_bytes(plan.descriptor_blob, stream)
    header = (
        plan.capsule_marker +
        struct.pack(
            '>BBBBIQI', 1, plan.target_code, plan.profile_code, len(plan.layers),
            plan.variant_word, len(native_prefix), len(cipher),
        ) + nonce + plan.context_digest + raw_digest
    )
    tag = hashlib.blake2s(
        b'pyobfuscator-native-facade-tag-v1\0' + header + cipher,
        key=key,
        digest_size=16,
    ).digest()
    return header + cipher + tag

def _native_facade_runtime_source(
    plan: NativeZipFacadePlan,
    native_loader_source: str,
    bind_seal: bool,
) -> str:
    anchor_specs = tuple((
        entry.name, entry.date_time, entry.compression, entry.external_attr,
        entry.extra, entry.comment, len(entry.data),
        hashlib.blake2s(entry.data, digest_size=32).digest(),
    ) for entry in plan.anchor_entries)
    source = r'''import sys as _nf_sys, os as _nf_os, zipfile as _nf_zipfile, hashlib as _nf_hashlib, hmac as _nf_hmac, struct as _nf_struct
_nf_path = globals().pop('__PYOBF_NATIVE_ARCHIVE_PATH__', None)
if _nf_path is None:
    _nf_path = getattr(globals().get('__loader__'), 'archive', None) or (_nf_sys.argv[0] if _nf_sys.argv else '')
if not isinstance(_nf_path, str) or not _nf_os.path.isfile(_nf_path):
    raise RuntimeError()
try:
    _nf_archive = _nf_zipfile.ZipFile(_nf_path, 'r')
except Exception:
    raise RuntimeError() from None
_nf_specs = @@ANCHOR_SPECS@@
_nf_leaves = []
_nf_shares = {}
for _nf_spec in _nf_specs:
    try:
        _nf_info = _nf_archive.getinfo(_nf_spec[0])
        _nf_payload = _nf_archive.read(_nf_info)
    except Exception:
        raise RuntimeError() from None
    if ((_nf_info.date_time, _nf_info.compress_type, _nf_info.external_attr,
         _nf_info.extra, _nf_info.comment, len(_nf_payload),
         _nf_hashlib.blake2s(_nf_payload, digest_size=32).digest()) != _nf_spec[1:]):
        raise RuntimeError()
    _nf_name = _nf_spec[0].encode('utf-8')
    _nf_leaf_material = bytearray(b'pyobfuscator-zip-facade-anchor-v1\0')
    _nf_leaf_material.extend(_nf_struct.pack('>H', len(_nf_name)))
    _nf_leaf_material.extend(_nf_name)
    _nf_leaf_material.extend(_nf_struct.pack('>6H', *_nf_info.date_time))
    _nf_leaf_material.extend(_nf_struct.pack('>H', _nf_info.compress_type))
    _nf_leaf_material.extend(_nf_struct.pack('>I', _nf_info.external_attr & 0xffffffff))
    _nf_leaf_material.extend(_nf_struct.pack('>Q', len(_nf_payload)))
    _nf_leaf_material.extend(_nf_struct.pack('>H', len(_nf_info.extra)))
    _nf_leaf_material.extend(_nf_info.extra)
    _nf_leaf_material.extend(_nf_struct.pack('>H', len(_nf_info.comment)))
    _nf_leaf_material.extend(_nf_info.comment)
    _nf_leaf_material.extend(_nf_hashlib.blake2s(_nf_payload, digest_size=32).digest())
    _nf_leaves.append(_nf_hashlib.blake2s(bytes(_nf_leaf_material), digest_size=32).digest())
    if len(_nf_payload) != 68 or _nf_payload[:16] != @@ANCHOR_MARKER@@:
        raise RuntimeError()
    _nf_version, _nf_count, _nf_index, _nf_share_size = _nf_struct.unpack('>BBBB', _nf_payload[16:20])
    if (_nf_version != 1 or _nf_count != len(_nf_specs) or _nf_share_size != 32 or
            _nf_index >= _nf_count or _nf_index in _nf_shares):
        raise RuntimeError()
    _nf_share = _nf_payload[20:52]
    _nf_witness = _nf_hashlib.blake2s(
        b'pyobfuscator-native-anchor-witness-v1\0' + bytes((_nf_index, _nf_count)) +
        @@CONTEXT@@ + _nf_share, digest_size=16,
    ).digest()
    if not _nf_hmac.compare_digest(_nf_witness, _nf_payload[52:68]):
        raise RuntimeError()
    _nf_shares[_nf_index] = _nf_share
_nf_anchor_root = _nf_hashlib.blake2s(
    b'pyobfuscator-zip-facade-root-v1\0' + (@@DOMAIN@@).to_bytes(8, 'big') +
    b''.join(_nf_leaves), digest_size=32,
).digest()
if not _nf_hmac.compare_digest(_nf_anchor_root, @@ANCHOR_ROOT@@) or sorted(_nf_shares) != list(range(len(_nf_specs))):
    raise RuntimeError()
_nf_root_key = bytearray(32)
for _nf_index in range(len(_nf_specs)):
    for _nf_offset, _nf_value in enumerate(_nf_shares[_nf_index]):
        _nf_root_key[_nf_offset] ^= _nf_value

def _nf_read(_nf_offset, _nf_size):
    try:
        with open(_nf_path, 'rb') as _nf_handle:
            _nf_handle.seek(_nf_offset)
            _nf_value = _nf_handle.read(_nf_size)
    except Exception:
        raise RuntimeError() from None
    if len(_nf_value) != _nf_size:
        raise RuntimeError()
    return _nf_value

_nf_capsule_offset = @@CAPSULE_OFFSET@@
_nf_fixed_size = 16 + _nf_struct.calcsize('>BBBBIQI') + 16 + 32 + 32
_nf_fixed = _nf_read(_nf_capsule_offset, _nf_fixed_size)
if _nf_fixed[:16] != @@CAPSULE_MARKER@@:
    raise RuntimeError()
try:
    (_nf_version, _nf_target, _nf_profile, _nf_layer_count, _nf_variant,
     _nf_raw_size, _nf_cipher_size) = _nf_struct.unpack(
        '>BBBBIQI', _nf_fixed[16:16 + _nf_struct.calcsize('>BBBBIQI')]
    )
except Exception:
    raise RuntimeError() from None
if ((_nf_version, _nf_target, _nf_profile, _nf_layer_count, _nf_variant) !=
        (1, @@TARGET@@, @@PROFILE@@, @@LAYER_COUNT@@, @@VARIANT@@) or
        _nf_raw_size <= 0 or _nf_cipher_size <= 0):
    raise RuntimeError()
_nf_nonce_at = 16 + _nf_struct.calcsize('>BBBBIQI')
_nf_nonce = _nf_fixed[_nf_nonce_at:_nf_nonce_at + 16]
_nf_context = _nf_fixed[_nf_nonce_at + 16:_nf_nonce_at + 48]
_nf_raw_digest = _nf_fixed[_nf_nonce_at + 48:_nf_nonce_at + 80]
if not _nf_hmac.compare_digest(_nf_context, @@CONTEXT@@):
    raise RuntimeError()
_nf_cipher = _nf_read(_nf_capsule_offset + _nf_fixed_size, _nf_cipher_size)
_nf_tag = _nf_read(_nf_capsule_offset + _nf_fixed_size + _nf_cipher_size, 16)
_nf_raw_offset = _nf_capsule_offset + _nf_fixed_size + _nf_cipher_size + 16
_nf_digest = _nf_hashlib.blake2s(b'pyobfuscator-native-raw-prefix-v1\0', digest_size=32)
try:
    with open(_nf_path, 'rb') as _nf_handle:
        _nf_handle.seek(_nf_raw_offset)
        _nf_remaining = _nf_raw_size
        while _nf_remaining:
            _nf_chunk = _nf_handle.read(min(_nf_remaining, 1024 * 1024))
            if not _nf_chunk:
                raise RuntimeError()
            _nf_digest.update(_nf_chunk)
            _nf_remaining -= len(_nf_chunk)
except RuntimeError:
    raise
except Exception:
    raise RuntimeError() from None
if not _nf_hmac.compare_digest(_nf_digest.digest(), _nf_raw_digest):
    raise RuntimeError()
_nf_key = _nf_hashlib.blake2s(
    b'pyobfuscator-native-facade-key-v1\0' + _nf_anchor_root + _nf_raw_digest + _nf_context,
    key=bytes(_nf_root_key), digest_size=32,
).digest()
_nf_expected_tag = _nf_hashlib.blake2s(
    b'pyobfuscator-native-facade-tag-v1\0' + _nf_fixed + _nf_cipher,
    key=_nf_key, digest_size=16,
).digest()
if not _nf_hmac.compare_digest(_nf_expected_tag, _nf_tag):
    raise RuntimeError()
_nf_stream = b''.join(
    _nf_hashlib.blake2s(
        b'pyobfuscator-native-facade-descriptor-v1\0' + _nf_nonce +
        _nf_block.to_bytes(4, 'big'), key=_nf_key, digest_size=32,
    ).digest() for _nf_block in range((_nf_cipher_size + 31) // 32)
)[:_nf_cipher_size]
_nf_descriptor = bytes(_nf_left ^ _nf_right for _nf_left, _nf_right in zip(_nf_cipher, _nf_stream))
if not _nf_hmac.compare_digest(
        _nf_hashlib.blake2s(b'pyobfuscator-native-facade-context-v1\0' + _nf_descriptor, digest_size=32).digest(),
        _nf_context):
    raise RuntimeError()
if len(_nf_descriptor) < 8:
    raise RuntimeError()
_nf_header = _nf_descriptor[:8]
if _nf_struct.unpack('>BBBBI', _nf_header) != (1, _nf_layer_count, _nf_target, _nf_profile, _nf_variant):
    raise RuntimeError()
_nf_cursor = 8
_nf_previous = b''
_nf_first_token = None
for _nf_expected_index in range(_nf_layer_count):
    if _nf_cursor + 2 > len(_nf_descriptor):
        raise RuntimeError()
    _nf_record_size = int.from_bytes(_nf_descriptor[_nf_cursor:_nf_cursor + 2], 'big')
    _nf_cursor += 2
    if _nf_record_size < 24 or _nf_cursor + _nf_record_size > len(_nf_descriptor):
        raise RuntimeError()
    _nf_record = _nf_descriptor[_nf_cursor:_nf_cursor + _nf_record_size]
    _nf_cursor += _nf_record_size
    (_nf_index, _nf_kind, _nf_grammar, _nf_layout, _nf_major,
     _nf_minor, _nf_slot_size) = _nf_struct.unpack('>BBBBBBB', _nf_record[:7])
    if (_nf_index != _nf_expected_index or _nf_kind not in (1, 2) or
            7 + _nf_slot_size + 32 != len(_nf_record)):
        raise RuntimeError()
    _nf_slot = _nf_record[7:7 + _nf_slot_size]
    _nf_input = _nf_record[7 + _nf_slot_size:23 + _nf_slot_size]
    _nf_output = _nf_record[23 + _nf_slot_size:39 + _nf_slot_size]
    if _nf_kind == 2:
        if (_nf_grammar, _nf_layout) != (0, 0) or _nf_sys.version_info[:2] != (_nf_major, _nf_minor):
            raise RuntimeError('marshal layer requires Python {}.{}'.format(_nf_major, _nf_minor))
    elif (_nf_grammar not in (1, 2, 3) or _nf_layout not in (1, 2, 3) or
          (_nf_major, _nf_minor) != (0, 0)):
        raise RuntimeError()
    if not _nf_hmac.compare_digest(
        _nf_input,
        _nf_hashlib.blake2s(b'pyobfuscator-native-handoff-input-v1\0' + _nf_previous, digest_size=16).digest(),
    ):
        raise RuntimeError()
    _nf_base = _nf_record[:-16]
    _nf_token = _nf_hashlib.blake2s(
        b'pyobfuscator-native-handoff-token-v1\0' + _nf_header + _nf_base + _nf_previous,
        key=bytes(_nf_root_key), digest_size=32,
    ).digest()
    if not _nf_hmac.compare_digest(
        _nf_output,
        _nf_hashlib.blake2s(b'pyobfuscator-native-handoff-output-v1\0' + _nf_token, digest_size=16).digest(),
    ):
        raise RuntimeError()
    if _nf_expected_index == 0:
        _nf_first_token = _nf_token
    if _nf_expected_index == 0 and _nf_kind == 2:
        try:
            _nf_outer_slot = _nf_slot.decode('ascii')
        except UnicodeError:
            raise RuntimeError() from None
        if not _nf_outer_slot.isidentifier():
            raise RuntimeError()
        _nf_outer_token = globals().pop(_nf_outer_slot, None)
        if (
            type(_nf_outer_token) is not bytes or
            not _nf_hmac.compare_digest(_nf_outer_token, _nf_token)
        ):
            raise RuntimeError()
    _nf_previous = _nf_token
if _nf_cursor != len(_nf_descriptor) or not _nf_previous:
    raise RuntimeError()
if @@INNER_MARSHAL@@:
    if (
        type(_nf_first_token) is not bytes or
        @@FIRST_SLOT@@ in globals() or
        @@FINAL_SLOT@@ in globals()
    ):
        raise RuntimeError()
    globals()[@@FIRST_SLOT@@] = _nf_first_token
else:
    if @@FINAL_SLOT@@ in globals():
        raise RuntimeError()
    globals()[@@FINAL_SLOT@@] = _nf_previous
for _nf_offset in range(len(_nf_root_key)):
    _nf_root_key[_nf_offset] = 0
del _nf_descriptor, _nf_cipher, _nf_stream, _nf_previous, _nf_token, _nf_key, _nf_first_token
'''
    replacements = {
        '@@ANCHOR_SPECS@@': repr(anchor_specs),
        '@@ANCHOR_MARKER@@': repr(plan.anchor_marker),
        '@@CONTEXT@@': repr(plan.context_digest),
        '@@DOMAIN@@': repr(plan.domain),
        '@@ANCHOR_ROOT@@': repr(plan.anchor_root),
        '@@CAPSULE_OFFSET@@': repr(len(_ZIP_PREAMBLE)),
        '@@CAPSULE_MARKER@@': repr(plan.capsule_marker),
        '@@TARGET@@': repr(plan.target_code),
        '@@PROFILE@@': repr(plan.profile_code),
        '@@LAYER_COUNT@@': repr(len(plan.layers)),
        '@@VARIANT@@': repr(plan.variant_word),
        '@@FINAL_SLOT@@': repr(plan.handoff_slots[-1]),
        '@@FIRST_SLOT@@': repr(plan.handoff_slots[0]),
        '@@INNER_MARSHAL@@': repr(tuple(plan.layers) == ('zip', 'marshal')),
    }
    for key, value in replacements.items():
        source = source.replace(key, value)
    if bind_seal:
        source += r'''
try:
    _nf_size = _nf_os.path.getsize(_nf_path)
    with open(_nf_path, 'rb') as _nf_handle:
        _nf_handle.seek(max(0, _nf_size - 65557))
        _nf_tail_offset = _nf_handle.tell()
        _nf_tail = _nf_handle.read()
    _nf_local_eocd = _nf_tail.rfind(b'PK\x05\x06')
    if _nf_local_eocd < 0:
        raise RuntimeError()
    _nf_eocd = _nf_tail_offset + _nf_local_eocd
    _nf_comment_size = int.from_bytes(_nf_tail[_nf_local_eocd + 20:_nf_local_eocd + 22], 'little')
    if _nf_eocd + 22 + _nf_comment_size != _nf_size or _nf_comment_size < 36:
        raise RuntimeError()
    _nf_digest_offset = _nf_eocd + 26
    _nf_expected_graph = _nf_read(_nf_digest_offset, 32)
    _nf_graph = _nf_hashlib.blake2s(b'pyobfuscator-zip-graph-v2\0', digest_size=32)
    with open(_nf_path, 'rb') as _nf_handle:
        _nf_remaining = _nf_digest_offset
        while _nf_remaining:
            _nf_chunk = _nf_handle.read(min(_nf_remaining, 1024 * 1024))
            if not _nf_chunk:
                raise RuntimeError()
            _nf_graph.update(_nf_chunk)
            _nf_remaining -= len(_nf_chunk)
        _nf_graph.update(b'\0' * 32)
        _nf_handle.seek(_nf_digest_offset + 32)
        while True:
            _nf_chunk = _nf_handle.read(1024 * 1024)
            if not _nf_chunk:
                break
            _nf_graph.update(_nf_chunk)
    if not _nf_hmac.compare_digest(_nf_graph.digest(), _nf_expected_graph):
        raise RuntimeError()
except RuntimeError:
    raise
except Exception:
    raise RuntimeError() from None
'''
    source += "\nglobals()['__PYOBF_NATIVE_ARCHIVE_PATH__'] = _nf_path\n"
    source += '\n' + native_loader_source
    if tuple(plan.layers) == ('zip', 'marshal'):
        source += "\nif {} in globals() or {} in globals():\n    raise RuntimeError()\n".format(
            repr(plan.handoff_slots[0]),
            repr(plan.handoff_slots[-1]),
        )
    compile(source, '<pyobfuscator-native-zip-facade>', 'exec')
    return source

def build_native_zip_facade(
    plan: NativeZipFacadePlan,
    native_prefix: bytes,
    native_loader_source: str,
    *,
    bind_seal: bool,
    seed: Optional[int],
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> Tuple[bytes, ZipLayerStats]:
    if not native_prefix or not isinstance(native_loader_source, str):
        raise ValueError('native ZIP facade inputs are incomplete')
    capsule = _native_facade_capsule(plan, native_prefix)
    bootstrap = _native_facade_runtime_source(
        plan, native_loader_source, bind_seal,
    ).encode('utf-8')
    main_entry = _ArchiveEntry(
        name=_MAIN_NAME,
        data=bootstrap,
        compression=_zip_compression_choice(
            bootstrap,
            name='native-zip-bootstrap',
            compression_metrics=compression_metrics,
        ),
        date_time=(2024, 1, 1, 0, 0, 0),
        external_attr=(0o100600 << 16),
        extra=b'',
        comment=b'',
    )
    seed_value = 0 if seed is None else int(seed)
    comment_rng = random.Random(seed_value ^ plan.domain ^ plan.variant_word ^ 0x4E46434F4D4D454E)
    comment = _archive_comment(comment_rng, plan.profile_code == 2)
    entries = [main_entry] + list(plan.anchor_entries)
    raw = capsule + native_prefix
    facade = _build_archive(entries, comment, prefix=_ZIP_PREAMBLE, raw_prefix=raw)
    if bind_seal:
        expected = archive_graph_digest(facade)
        comment = comment[:4] + expected + comment[36:]
        facade = _build_archive(entries, comment, prefix=_ZIP_PREAMBLE, raw_prefix=raw)
        if archive_graph_digest(facade) != expected:
            raise RuntimeError('native ZIP facade binder did not stabilize')
    if not zipfile.is_zipfile(io.BytesIO(facade)):
        raise RuntimeError('generated native ZIP facade is invalid')
    with zipfile.ZipFile(io.BytesIO(facade), 'r') as archive:
        if archive.namelist() != [_MAIN_NAME] + [entry.name for entry in plan.anchor_entries]:
            raise RuntimeError('native ZIP facade contains an unexpected entry')
        if archive.read(_MAIN_NAME) != bootstrap:
            raise RuntimeError('native ZIP facade bootstrap is unreadable')
    return facade, ZipLayerStats(
        real_records=len(plan.layers),
        decoy_records=0,
        active_witnesses=len(plan.anchor_entries),
        descriptor_banks=len(plan.anchor_entries),
        bank_dialect='xor-shares',
        nested_witness_archives=0,
        witness_route_banks=len(plan.anchor_entries),
        plaintext_bytes=len(native_loader_source.encode('utf-8')),
        compressed_bytes=len(bootstrap),
        stored_bytes=len(raw),
        archive_bytes=len(facade),
        binder_enabled=bind_seal,
        bootstrap_grammar=plan.outer_grammar,
        descriptor_layout=plan.outer_layout,
        facade_anchors=len(plan.anchor_entries),
        raw_ledger_records=len(plan.layers),
        raw_ledger_bytes=len(raw),
        raw_ledger_layout='native-handoff-chain',
    )

def _legacy_archive_members(legacy: bytes) -> Tuple[_LedgerArchiveMember, ...]:
    members: List[_LedgerArchiveMember] = []
    with zipfile.ZipFile(io.BytesIO(legacy), 'r') as archive:
        for info in archive.infolist():
            data = archive.read(info)
            members.append(_LedgerArchiveMember(
                name=info.filename,
                data=data,
                date_time=tuple(info.date_time),
                compression=int(info.compress_type),
                crc=int(info.CRC) & 0xffffffff,
                file_size=int(info.file_size),
                compress_size=int(info.compress_size),
                external_attr=int(info.external_attr) & 0xffffffff,
                extra=bytes(info.extra),
                comment=bytes(info.comment),
            ))
    if not members or members[0].name != _MAIN_NAME:
        raise RuntimeError('legacy ZIP bootstrap is unavailable')
    if len({member.name for member in members}) != len(members):
        raise RuntimeError('legacy ZIP contains duplicate member names')
    return tuple(members)

def _ledger_archive_material(
    members: Sequence[_LedgerArchiveMember],
) -> bytes:
    if not members or members[0].name != _MAIN_NAME:
        raise ValueError('raw ledger archive requires a bootstrap member')
    metadata = bytearray(b'pyobfuscator-facade-member-metadata-v2\0')
    commitments = bytearray(b'pyobfuscator-facade-member-commitments-v2\0')
    for ordinal, member in enumerate(members):
        encoded = member.name.encode('utf-8')
        digest = hashlib.blake2s(member.data, digest_size=32).digest()
        metadata.extend(struct.pack('>IH', ordinal, len(encoded)))
        metadata.extend(encoded)
        metadata.extend(struct.pack('>6H', *member.date_time))
        metadata.extend(struct.pack(
            '>HIQQI', member.compression, member.crc, member.file_size,
            member.compress_size, member.external_attr,
        ))
        metadata.extend(struct.pack('>H', len(member.extra)))
        metadata.extend(member.extra)
        metadata.extend(struct.pack('>H', len(member.comment)))
        metadata.extend(member.comment)
        commitments.extend(struct.pack('>I16s', ordinal, hashlib.blake2s(
            b'pyobfuscator-facade-member-route-v2\0' +
            ordinal.to_bytes(4, 'big') + encoded,
            digest_size=16,
        ).digest()))
        commitments.extend(digest)
    return b''.join((
        hashlib.blake2s(
            b'pyobfuscator-facade-bootstrap-v2\0' +
            hashlib.blake2s(members[0].data, digest_size=32).digest(),
            digest_size=32,
        ).digest(),
        hashlib.blake2s(bytes(metadata), digest_size=32).digest(),
        hashlib.blake2s(bytes(commitments), digest_size=32).digest(),
    ))

def _facade_anchor_entries(
    members: Sequence[_LedgerArchiveMember],
    rng: random.Random,
    profile: str,
) -> Tuple[List[_ArchiveEntry], bytes]:

    maximum = profile == 'maximum'
    count = (4 + rng.randrange(5)) if maximum else (2 + rng.randrange(3))
    material = _ledger_archive_material(members)
    marker_key = bytes(rng.getrandbits(8) for _ in range(32))
    shard_marker = hashlib.blake2s(
        b'pyobfuscator-facade-shard-marker-v2\0' + material,
        key=marker_key,
        digest_size=FACADE_SHARD_MARKER_SIZE,
    ).digest()
    anchor_comment = hashlib.blake2s(
        b'pyobfuscator-facade-anchor-comment-v2\0' + shard_marker + material,
        key=marker_key,
        digest_size=9,
    ).digest()
    shard_size = (len(material) + count - 1) // count
    used = {_MAIN_NAME}
    entries: List[_ArchiveEntry] = []
    for index in range(count):
        part = material[index * shard_size:(index + 1) * shard_size]
        if not part:
            raise RuntimeError('facade anchor shard is empty')
        data = (
            shard_marker +
            struct.pack('>BBHH', 1, count, index, len(part)) + part
        )
        name = _random_name(rng, used, suffix='.anchor')
        used.add(name)
        entries.append(_ArchiveEntry(
            name=name,
            data=data,
            compression=zipfile.ZIP_STORED,
            date_time=(2024, 1, 1, 0, 0, 0),
            external_attr=(0o100600 << 16),
            extra=b'',
            comment=anchor_comment,
        ))
    return entries, shard_marker

def _raw_frame_key(master: bytes, route: bytes, epoch: int) -> bytes:
    return hashlib.blake2s(
        b'pyobfuscator-raw-ledger-frame-key-v1\0' + route + int(epoch).to_bytes(8, 'big'),
        key=master, digest_size=32,
    ).digest()

def _raw_frame_stream(key: bytes, nonce: bytes, size: int) -> bytes:
    return _stream(key, b'pyobfuscator-raw-ledger-frame-v1\0', nonce, size)

def _raw_ledger_marker(
    anchor_root: bytes,
    secret: int,
    required_handoff: Optional[bytes],
    domain: int,
    version: int = RAW_LEDGER_VERSION,
) -> bytes:
    if len(anchor_root) != 32:
        raise ValueError('ZIP facade anchor root must contain 32 bytes')
    if required_handoff is not None and len(required_handoff) != 32:
        raise ValueError('ZIP handoff token must contain 32 bytes')
    if version not in (RAW_LEDGER_VERSION_V2, RAW_LEDGER_VERSION):
        raise ValueError('unknown raw ledger marker version')
    return hashlib.blake2s(
        'pyobfuscator-raw-ledger-marker-v{}\0'.format(version).encode('ascii') +
        int(domain).to_bytes(8, 'big') +
        anchor_root + (required_handoff or b''),
        key=int(secret).to_bytes(32, 'big'),
        digest_size=RAW_LEDGER_MARKER_SIZE,
    ).digest()

def _raw_header_offsets(version: int = RAW_LEDGER_VERSION_V2) -> Tuple[int, int, int]:
    if version == RAW_LEDGER_VERSION_V2:
        extension = 0
    elif version == RAW_LEDGER_VERSION:
        extension = 8
    else:
        raise ValueError('unknown raw ledger header version')
    base = RAW_LEDGER_MARKER_SIZE + struct.calcsize('>BBBBIQQ') + extension + 16 + 16
    return base, base + 32, base + 32 + 16

def _raw_normalized(
    header: bytes,
    directory_cipher: bytes,
    data: bytes,
    version: int = RAW_LEDGER_VERSION_V2,
) -> bytes:
    raw_root_offset, joint_tag_offset, header_tag_offset = _raw_header_offsets(version)
    if len(header) < header_tag_offset + 16:
        raise ValueError('raw ledger header is incomplete')
    normalized = bytearray(header + directory_cipher + data)
    normalized[raw_root_offset:raw_root_offset + 32] = b'\0' * 32
    normalized[joint_tag_offset:joint_tag_offset + 16] = b'\0' * 16
    normalized[header_tag_offset:header_tag_offset + 16] = b'\0' * 16
    return bytes(normalized)

def _raw_directory_entry(
    ordinal: int,
    offset: int,
    length: int,
    route: bytes,
    epoch: int,
    predecessor: bytes,
    successor: bytes,
    commitment: bytes,
    codec: int = CODEC_ZLIB_WRAPPED,
    plain_size: int = 0,
    packed_size: int = 0,
    v3: bool = False,
) -> bytes:
    if any(len(value) != 32 for value in (predecessor, successor, commitment)):
        raise ValueError('raw ledger link digest must contain 32 bytes')
    if len(route) != 16:
        raise ValueError('raw ledger route must contain 16 bytes')
    if codec not in (CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA,
                     CODEC_ZLIB_WRAPPED):
        raise ValueError('unknown raw ledger frame codec')
    if int(plain_size) < 0 or int(packed_size) < 0:
        raise ValueError('invalid raw ledger frame size')
    if not v3:
        return struct.pack(
            '>IQQ16sQ32s32s32s',
            int(ordinal), int(offset), int(length), route, int(epoch),
            predecessor, successor, commitment,
        )
    return struct.pack(
        '>IQQ16sQ32s32s32sBQQ',
        int(ordinal), int(offset), int(length), route, int(epoch),
        predecessor, successor, commitment, int(codec), int(plain_size),
        int(packed_size),
    )

def _raw_archive_manifest(
    members: Sequence[_LedgerArchiveMember],
) -> bytes:
    output = bytearray(struct.pack('>I', len(members)))
    for ordinal, member in enumerate(members):
        encoded = member.name.encode('utf-8')
        if len(encoded) > 65535 or len(member.extra) > 65535 or len(member.comment) > 65535:
            raise ValueError('legacy ZIP member metadata is too large')
        if member.file_size != len(member.data):
            raise ValueError('legacy ZIP member size is inconsistent')
        output.extend(struct.pack('>IH', ordinal, len(encoded)))
        output.extend(encoded)
        output.extend(struct.pack('>6H', *member.date_time))
        output.extend(struct.pack(
            '>HIQQI', member.compression, member.crc, member.file_size,
            member.compress_size, member.external_attr,
        ))
        output.extend(struct.pack('>H', len(member.extra)))
        output.extend(member.extra)
        output.extend(struct.pack('>H', len(member.comment)))
        output.extend(member.comment)
        output.extend(hashlib.blake2s(member.data, digest_size=32).digest())
    return bytes(output)

def _encode_raw_directory(
    descriptors: Sequence[bytes],
    layout: str,
    rng: random.Random,
) -> bytes:
    if layout not in _RAW_LEDGER_LAYOUT_IDS:
        raise ValueError('unknown raw ledger layout {!r}'.format(layout))
    count = len(descriptors)
    if not count:
        raise ValueError('raw ledger needs at least one record')
    if layout == 'cursor-chain':
        order = list(range(count))
        body = b''.join(descriptors[index] for index in order)
        return struct.pack('>BI', _RAW_LEDGER_LAYOUT_IDS[layout], count) + body
    if layout == 'keyed-bucket':
        bucket_count = max(3, min(31, count * 2 + 1))
        order = sorted(
            range(count),

            key=lambda index: (descriptors[index][20] % bucket_count, index),
        )
        body = bytearray(struct.pack('>BI', _RAW_LEDGER_LAYOUT_IDS[layout], count))
        body.extend(struct.pack('>H', bucket_count))
        for index in order:
            body.extend(bytes((descriptors[index][20] % bucket_count,)))
            body.extend(descriptors[index])
        return bytes(body)
    order = list(range(count))
    rng.shuffle(order)
    if layout == 'rotating-ring':
        strides = [
            value for value in range(1, count + 1)
            if __import__('math').gcd(value, count) == 1
        ]
        stride = rng.choice(strides)
        start = rng.randrange(count)
        body = bytearray(struct.pack('>BI', _RAW_LEDGER_LAYOUT_IDS[layout], count))
        body.extend(struct.pack('>II', start, stride))

        for physical, semantic in enumerate(order):
            body.extend(struct.pack('>I', physical))
            body.extend(descriptors[semantic])
        return bytes(body)
    midpoint = (count + 1) // 2
    first = order[:midpoint]
    second = order[midpoint:]
    body = bytearray(struct.pack('>BI', _RAW_LEDGER_LAYOUT_IDS[layout], count))
    for bank in (first, second):
        encoded = b''.join(descriptors[index] for index in bank)
        body.extend(struct.pack('>I', len(encoded)))
        body.extend(encoded)
    return bytes(body)

def _build_raw_ledger(
    members: Sequence[_LedgerArchiveMember],
    anchor_root: bytes,
    secret: int,
    required_handoff: Optional[bytes],
    domain: int,
    profile: str,
    layout: str,
    rng: random.Random,
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> Tuple[bytes, int]:
    if len(anchor_root) != 32:
        raise ValueError('ZIP facade anchor root must contain 32 bytes')
    if required_handoff is not None and len(required_handoff) != 32:
        raise ValueError('ZIP handoff token must contain 32 bytes')
    if not members or members[0].name != _MAIN_NAME:
        raise ValueError('legacy ZIP archive members are incomplete')
    handoff = required_handoff or b''
    master = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-master-v1\0' + int(domain).to_bytes(8, 'big') +
        int(secret).to_bytes(32, 'big') + anchor_root + handoff,
        digest_size=32,
    ).digest()
    layout_id = _RAW_LEDGER_LAYOUT_IDS[layout]
    chunks = [member.data for member in members]
    route_key = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-route-v1\0' + int(domain).to_bytes(8, 'big') + anchor_root,
        key=master, digest_size=32,
    ).digest()
    start_chain = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-chain-start-v1\0' + int(domain).to_bytes(8, 'big'),
        key=master, digest_size=32,
    ).digest()
    frames: List[bytes] = []
    links: List[Tuple[int, bytes, int, bytes, bytes, int, int, int]] = []
    chain = start_chain
    for ordinal, plain in enumerate(chunks):
        member_name = members[ordinal].name.encode('utf-8')
        route = hashlib.blake2s(
            b'pyobfuscator-raw-ledger-route-v2\0' +
            ordinal.to_bytes(4, 'big') + member_name,
            key=route_key, digest_size=16,
        ).digest()
        epoch = ordinal + 1
        packed = (
            compression_metrics.pack(plain, 'raw-ledger-frame[{}]'.format(ordinal))
            if compression_metrics is not None else pack_lossless(plain)
        )
        frame_key = _raw_frame_key(master, route, epoch)
        nonce = bytes(rng.getrandbits(8) for _ in range(16))
        cipher = _xor_bytes(
            packed.data, _raw_frame_stream(frame_key, nonce, len(packed.data)),
        )
        tag = hashlib.blake2s(
            b'pyobfuscator-raw-ledger-frame-tag-v3\0' + ordinal.to_bytes(4, 'big') +
            route + epoch.to_bytes(8, 'big') + chain + nonce +
            bytes((packed.codec,)) + packed.plain_size.to_bytes(8, 'big') +
            packed.packed_size.to_bytes(8, 'big') + cipher,
            key=frame_key, digest_size=16,
        ).digest()
        frame = (
            nonce + bytes((packed.codec,)) + packed.plain_size.to_bytes(8, 'big') +
            packed.packed_size.to_bytes(8, 'big') + cipher + tag
        )
        successor = hashlib.blake2s(
            b'pyobfuscator-raw-ledger-successor-v3\0' + chain +
            bytes((packed.codec,)) + packed.plain_size.to_bytes(8, 'big') +
            packed.packed_size.to_bytes(8, 'big') + frame,
            key=master, digest_size=32,
        ).digest()
        frames.append(frame)
        links.append((ordinal, route, epoch, chain, successor, packed.codec,
                      packed.plain_size, packed.packed_size))
        chain = successor

    physical_order = list(range(len(frames)))
    rng.shuffle(physical_order)
    offsets: Dict[int, int] = {}
    physical_frames: List[bytes] = []
    cursor = 0
    for ordinal in physical_order:
        offsets[ordinal] = cursor
        frame = frames[ordinal]
        physical_frames.append(frame)
        cursor += len(frame)

    descriptors: List[bytes] = []
    for ordinal, route, epoch, predecessor, successor, codec, plain_size, packed_size in links:
        frame = frames[ordinal]
        frame_offset = offsets[ordinal]
        fixed = struct.pack(
            '>IQQ16sQ32s32s', ordinal, frame_offset, len(frame), route,
            epoch, predecessor, successor,
        )
        fixed += bytes((codec,)) + plain_size.to_bytes(8, 'big') + packed_size.to_bytes(8, 'big')
        commitment = hashlib.blake2s(
            b'pyobfuscator-raw-ledger-commit-v3\0' + fixed + frame,
            key=master, digest_size=32,
        ).digest()
        descriptors.append(_raw_directory_entry(
            ordinal, frame_offset, len(frame), route, epoch, predecessor,
            successor, commitment, codec, plain_size, packed_size, v3=True,
        ))
    archive_manifest = _raw_archive_manifest(members)
    encoded_directory = _encode_raw_directory(descriptors, layout, rng)
    directory_plain = (
        bytes((RAW_LEDGER_VERSION,)) +
        struct.pack('>I', len(archive_manifest)) +
        archive_manifest + encoded_directory
    )
    directory_packed = (
        compression_metrics.pack(directory_plain, 'raw-ledger-directory')
        if compression_metrics is not None else pack_lossless(directory_plain)
    )
    directory_nonce = bytes(rng.getrandbits(8) for _ in range(16))
    directory_key = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-directory-key-v1\0', key=master, digest_size=32,
    ).digest()
    directory_cipher = _xor_bytes(
        directory_packed.data,
        _stream(directory_key, b'raw-directory', directory_nonce, len(directory_packed.data)),
    )
    directory_tag = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-directory-tag-v3\0' + directory_nonce +
        bytes((directory_packed.codec,)) + directory_packed.plain_size.to_bytes(8, 'big') +
        directory_packed.packed_size.to_bytes(8, 'big') + directory_cipher,
        key=master, digest_size=16,
    ).digest()
    data = b''.join(physical_frames)
    marker = _raw_ledger_marker(
        anchor_root, secret, required_handoff, domain, RAW_LEDGER_VERSION,
    )
    header_size = RAW_LEDGER_MARKER_SIZE + struct.calcsize('>BBBBIQQ') + 8 + 16 + 16 + 32 + 16 + 16
    header = bytearray(marker)
    header.extend(struct.pack('>BBBBIQQ', RAW_LEDGER_VERSION, layout_id,
                              1 if profile == 'maximum' else 0, 0,
                              len(frames), len(directory_cipher), len(data)))
    header.extend(struct.pack('>B3xI', directory_packed.codec, directory_packed.plain_size))
    header.extend(directory_nonce)
    header.extend(directory_tag)
    root_offset, joint_offset, header_tag_offset = _raw_header_offsets(RAW_LEDGER_VERSION)
    if len(header) + 32 + 16 + 16 != header_size or root_offset != len(header):
        raise RuntimeError('raw ledger header layout drift')
    header.extend(b'\0' * 32)
    header.extend(b'\0' * 16)
    header.extend(b'\0' * 16)
    normalized = _raw_normalized(bytes(header), directory_cipher, data, RAW_LEDGER_VERSION)
    raw_root = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-root-v3\0' + normalized, digest_size=32,
    ).digest()
    joint_tag = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-joint-tag-v3\0' + anchor_root + raw_root + handoff,
        key=master, digest_size=16,
    ).digest()
    header[root_offset:root_offset + 32] = raw_root
    header[joint_offset:joint_offset + 16] = joint_tag
    header_tag = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-header-tag-v3\0' + bytes(header) + directory_cipher,
        key=master, digest_size=16,
    ).digest()
    header[header_tag_offset:header_tag_offset + 16] = header_tag
    return bytes(header) + directory_cipher + data, len(frames)

def _raw_ledger_runtime_source(
    *,
    anchor_specs: Sequence[Tuple[object, ...]],
    facade_shard_marker: bytes,
    secret_shares: Sequence[Sequence[int]],
    domain: int,
    required_handoff_slot: Optional[str],
    bind_seal: bool,
) -> str:
    if len(facade_shard_marker) != FACADE_SHARD_MARKER_SIZE:
        raise ValueError('facade shard marker has an invalid size')
    rng = random.Random(int(domain) ^ 0x5241574C45444745)
    roles = (
        'blob', 'path', 'handle', 'source_handle', 'source_size', 'read_at',
        'scan_offset', 'scan_chunk', 'scan_overlap', 'scan_buffer', 'remaining',
        'digest', 'tail', 'tail_start', 'archive', 'magic', 'cursor', 'header',
        'layout', 'count', 'directory_size', 'data_size', 'nonce', 'tag',
        'root', 'joint', 'header_tag', 'directory_cipher', 'data', 'secret',
        'magic_v2', 'header_min', 'directory_codec', 'directory_plain_size',
        'entry_format', 'frame_codec', 'frame_plain_size', 'frame_packed_size',
        'unpack_lossless', 'packed_plain', 'version_extra', 'decode_record',
        'handoff', 'handoff_token', 'master', 'anchor_root', 'leaf', 'material',
        'spec', 'info', 'payload', 'route_key', 'plain_directory', 'entry',
        'records', 'frame', 'offset', 'length', 'ordinal', 'route', 'epoch',
        'predecessor', 'successor', 'commitment', 'frame_key', 'cipher',
        'frame_tag', 'plain', 'chain', 'chunks', 'legacy', 'main', 'code',
        'value', 'root_marker', 'name', 'normalized', 'header_check',
        'directory_key', 'entry_size', 'dcursor', 'bucket_count', 'bucket',
        'record', 'start', 'stride', 'physical', 'bank_size', 'end', 'raw_end',
        'raw_offset', 'data_start', 'item', 'a', 'b', 'pad', 'frame_body',
        'frame_pad', 'value_version', 'value_flags', 'value_reserved', 'slots',
        'seen', 'ranges', 'anchor_payloads', 'shard', 'shard_count',
        'shard_index', 'shard_length', 'anchor_material', 'legacy_archive',
        'graph_material', 'graph_digest', 'body_digest', 'archive_digest',
        'recovered_member', 'recovered_payload', 'recovered_name',
        'recovered_info', 'shard_version', 'shard_count_value', 'shard_end',
        'anchor_material_expected', 'reconstructed_material', 'manifest',
        'manifest_size', 'manifest_cursor', 'manifest_count', 'manifest_entries',
        'metadata_material', 'commitment_material', 'member_digest',
        'info_class', 'archive_class', 'infos', 'cache', 'read_members',
        'closed', 'archive_view', 'close_source', 'member', 'encoded_name',
        'compression', 'crc', 'file_size', 'compress_size', 'external_attr',
        'extra', 'comment', 'date_time', 'record_route_key', 'resolve_routes',
        'route_prefix', 'tokens', 'token', 'resolved_infos', 'token_map',
         'candidate', 'frame_codec_value', 'frame_plain_size_value',
         'frame_packed_size_value',
    )
    used = {'__name__', '__file__', '__loader__', '__PYOBF_ARCHIVE__',
            '__PYOBF_LEDGER_ARCHIVE__'}

    def fresh() -> str:
        while True:
            candidate = private_name(10, 18, rng)
            if candidate not in used:
                used.add(candidate)
                return candidate

    names = {role: fresh() for role in roles}
    n = names
    shares = repr(tuple(tuple(int(value) for value in row) for row in secret_shares))
    specs = repr(tuple(tuple(value) for value in anchor_specs))
    shard_marker = repr(facade_shard_marker)
    required = repr(required_handoff_slot)
    binder = ''
    if bind_seal:
        binder = r'''
{tail_start} = max(0, {source_size} - 65557)
{tail} = {read_at}({tail_start}, {source_size} - {tail_start})
{value} = {tail}.rfind(b'PK\x05\x06')
if {value} < 0:
    raise RuntimeError()
{root_marker} = {tail_start} + {value}
if {root_marker} + 22 > {source_size}:
    raise RuntimeError()
{value} = int.from_bytes({read_at}({root_marker} + 20, 2), 'little')
if ({root_marker} + 22 + {value} != {source_size} or {value} < 36 or
        {read_at}({root_marker} + 22, 4) != b'PZA2'):
    raise RuntimeError()
{material} = {read_at}({root_marker} + 26, 32)
{digest} = hashlib.blake2s(b'pyobfuscator-zip-graph-v2\0', digest_size=32)
{scan_offset} = 0
while {scan_offset} < {root_marker} + 26:
    {scan_chunk} = {read_at}(
        {scan_offset}, min(1024 * 1024, {root_marker} + 26 - {scan_offset}),
    )
    {digest}.update({scan_chunk})
    {scan_offset} += len({scan_chunk})
{digest}.update(b'\0' * 32)
{scan_offset} = {root_marker} + 58
while {scan_offset} < {source_size}:
    {scan_chunk} = {read_at}(
        {scan_offset}, min(1024 * 1024, {source_size} - {scan_offset}),
    )
    {digest}.update({scan_chunk})
    {scan_offset} += len({scan_chunk})
if {digest}.digest() != {material}:
    raise RuntimeError()
'''.format(**n)
    source = r'''import sys, io, zipfile, hashlib, struct, zlib, lzma
{blob} = globals().pop('__PYOBF_ARCHIVE__', None)
{source_handle} = None
if {blob} is None:
    {path} = getattr(globals().get('__loader__'), 'archive', None) or (sys.argv[0] if sys.argv else '')
    try:
        with open({path}, 'rb') as {handle}:
            {handle}.seek(0, 2)
            {source_size} = {handle}.tell()
        {source_handle} = True
    except Exception:
        raise RuntimeError() from None
elif type({blob}) is bytes:
    {source_size} = len({blob})
else:
    raise RuntimeError()

def {read_at}({offset}, {length}):
    if (type({offset}) is not int or type({length}) is not int or
            {offset} < 0 or {length} < 0 or {offset} + {length} > {source_size}):
        raise RuntimeError()
    if {source_handle} is None:
        {value} = {blob}[{offset}:{offset} + {length}]
    else:
        try:
            with open({path}, 'rb') as {handle}:
                {handle}.seek({offset})
                {value} = {handle}.read({length})
        except Exception:
            raise RuntimeError() from None
    if len({value}) != {length}:
        raise RuntimeError()
    return {value}

def _unpack_lossless(codec, data, plain_size):
    try:
        if codec == 0:
            plain = bytes(data)
        elif codec == 1:
            plain = zlib.decompress(data, wbits=-15)
        elif codec == 2:
            plain = lzma.decompress(data, format=lzma.FORMAT_XZ)
        else:
            raise ValueError()
    except Exception:
        raise RuntimeError() from None
    if len(plain) != plain_size:
        raise RuntimeError()
    return plain

{handoff} = {required}
if {handoff} is None:
    {handoff_token} = b''
else:
    {handoff_token} = globals().pop({handoff}, None)
    if type({handoff_token}) is not bytes or len({handoff_token}) != 32:
        raise RuntimeError()
try:
    {archive} = zipfile.ZipFile(io.BytesIO({blob}), 'r') if {source_handle} is None else zipfile.ZipFile({path}, 'r')
except Exception:
    raise RuntimeError() from None
{spec} = {specs}
{leaf} = []
{anchor_payloads} = []
for {entry} in {spec}:
    try:
        {info} = {archive}.getinfo({entry}[0])
        {payload} = {archive}.read({info})
    except Exception:
        raise RuntimeError() from None
    if ({info}.date_time, {info}.compress_type, {info}.external_attr,
        {info}.extra, {info}.comment, len({payload}),
        hashlib.blake2s({payload}, digest_size=32).digest()) != {entry}[1:]:
        raise RuntimeError()
    {material} = bytearray(b'pyobfuscator-zip-facade-anchor-v1\0')
    {name} = {entry}[0].encode('utf-8')
    {material}.extend(struct.pack('>H', len({name})))
    {material}.extend({name})
    {material}.extend(struct.pack('>6H', *{info}.date_time))
    {material}.extend(struct.pack('>H', {info}.compress_type))
    {material}.extend(struct.pack('>I', {info}.external_attr & 0xffffffff))
    {material}.extend(struct.pack('>Q', len({payload})))
    {material}.extend(struct.pack('>H', len({info}.extra)))
    {material}.extend({info}.extra)
    {material}.extend(struct.pack('>H', len({info}.comment)))
    {material}.extend({info}.comment)
    {material}.extend(hashlib.blake2s({payload}, digest_size=32).digest())
    {leaf}.append(hashlib.blake2s(bytes({material}), digest_size=32).digest())
    {anchor_payloads}.append({payload})
{archive}.close()
if not {leaf}:
    raise RuntimeError()
{shard_count} = None
{anchor_material} = {{}}
for {payload} in {anchor_payloads}:
    {shard} = {shard_marker}
    if not {payload}.startswith({shard}) or len({payload}) < len({shard}) + 6:
        raise RuntimeError()
    {shard_version}, {shard_count_value}, {shard_index}, {shard_length} = struct.unpack(
        '>BBHH', {payload}[len({shard}):len({shard}) + 6]
    )
    if {shard_version} != 1 or not {shard_count_value} or {shard_count_value} != len({anchor_payloads}):
        raise RuntimeError()
    if {shard_count} is None:
        {shard_count} = {shard_count_value}
    elif {shard_count} != {shard_count_value}:
        raise RuntimeError()
    {shard_end} = len({shard}) + 6 + {shard_length}
    if {shard_end} != len({payload}) or {shard_index} >= {shard_count} or {shard_index} in {anchor_material}:
        raise RuntimeError()
    {anchor_material}[{shard_index}] = {payload}[len({shard}) + 6:{shard_end}]
if {shard_count} is None or sorted({anchor_material}) != list(range({shard_count})):
    raise RuntimeError()
{anchor_root} = hashlib.blake2s(
    b'pyobfuscator-zip-facade-root-v1\0' + ({domain}).to_bytes(8, 'big') +
    b''.join({leaf}), digest_size=32,
).digest()
{secret} = 0
for {ordinal}, {entry} in enumerate({shares}):
    {value} = 0
    for {frame} in {entry}:
        {value} ^= {frame}
    {secret} |= ({value} & 0xffffffff) << (32 * {ordinal})
{magic} = hashlib.blake2s(
    b'pyobfuscator-raw-ledger-marker-v3\0' + ({domain}).to_bytes(8, 'big') +
    {anchor_root} + {handoff_token},
    key={secret}.to_bytes(32, 'big'), digest_size=18,
).digest()
{magic_v2} = hashlib.blake2s(
    b'pyobfuscator-raw-ledger-marker-v2\0' + ({domain}).to_bytes(8, 'big') +
    {anchor_root} + {handoff_token},
    key={secret}.to_bytes(32, 'big'), digest_size=18,
).digest()
{root_marker} = -1
{value_version} = 0
{scan_offset} = 0
{scan_overlap} = b''
while {scan_offset} < {source_size}:
    {scan_chunk} = {read_at}(
        {scan_offset}, min(1024 * 1024, {source_size} - {scan_offset}),
    )
    {scan_buffer} = {scan_overlap} + {scan_chunk}
    {value} = {scan_buffer}.find({magic})
    {value_version} = 3
    if {value} < 0:
        {value} = {scan_buffer}.find({magic_v2})
        {value_version} = 2
    if {value} >= 0:
        {root_marker} = {scan_offset} - len({scan_overlap}) + {value}
        break
    {scan_overlap} = {scan_buffer}[-(max(len({magic}), len({magic_v2})) - 1):]
    {scan_offset} += len({scan_chunk})
if {root_marker} < 0:
    raise RuntimeError()
{value} = len({magic}) + 4 + 4 + 8 + 8 + 8 + 16 + 16 + 32 + 16 + 16
if {value_version} == 2:
    {value} = len({magic_v2}) + 4 + 4 + 8 + 8 + 16 + 16 + 32 + 16 + 16
if {root_marker} + {value} > {source_size}:
    raise RuntimeError()
{header} = {read_at}({root_marker}, {value})
{cursor} = len({magic})
{value_version}, {layout}, {value_flags}, {value_reserved} = {header}[{cursor}:{cursor} + 4]
{cursor} += 4
{count} = int.from_bytes({header}[{cursor}:{cursor} + 4], 'big'); {cursor} += 4
{directory_size} = int.from_bytes({header}[{cursor}:{cursor} + 8], 'big'); {cursor} += 8
{data_size} = int.from_bytes({header}[{cursor}:{cursor} + 8], 'big'); {cursor} += 8
if {value_version} == 3:
    {directory_codec} = {header}[{cursor}]
    {cursor} += 4
    {directory_plain_size} = int.from_bytes({header}[{cursor}:{cursor} + 4], 'big')
    {cursor} += 4
else:
    {directory_codec} = 3
    {directory_plain_size} = 0
{nonce} = {header}[{cursor}:{cursor} + 16]; {cursor} += 16
{tag} = {header}[{cursor}:{cursor} + 16]; {cursor} += 16
{root} = {header}[{cursor}:{cursor} + 32]; {cursor} += 32
{joint} = {header}[{cursor}:{cursor} + 16]; {cursor} += 16
{header_tag} = {header}[{cursor}:{cursor} + 16]; {cursor} += 16
if {cursor} != len({header}):
    raise RuntimeError()
{cursor} = {root_marker} + len({header})
{data_start} = {cursor} + {directory_size}
{raw_end} = {data_start} + {data_size}
if {raw_end} + 4 > {source_size} or {read_at}({raw_end}, 4) != b'PK\x03\x04':
    raise RuntimeError()
{directory_cipher} = {read_at}({cursor}, {directory_size})
if ({value_version}, {value_reserved}, {count}, len({directory_cipher})) != ({value_version}, 0, {count}, {directory_size}):
    raise RuntimeError()
if {value_version} not in (2, 3) or {value_version} == 3 and (
        {directory_codec} not in (0, 1, 2) or {directory_plain_size} <= 0):
    raise RuntimeError()
{normalized} = bytearray({header})
{raw_offset} = 18 + 4 + 4 + 8 + 8 + (8 if {value_version} == 3 else 0) + 16 + 16
{normalized}[{raw_offset}:{raw_offset} + 32] = b'\0' * 32
{normalized}[{raw_offset} + 32:{raw_offset} + 48] = b'\0' * 16
{normalized}[{raw_offset} + 48:{raw_offset} + 64] = b'\0' * 16
{digest} = hashlib.blake2s(
    (b'pyobfuscator-raw-ledger-root-v3\0' if {value_version} == 3 else
     b'pyobfuscator-raw-ledger-root-v1\0') + bytes({normalized}), digest_size=32,
)
{digest}.update({directory_cipher})
{scan_offset} = {data_start}
{remaining} = {data_size}
while {remaining}:
    {scan_chunk} = {read_at}({scan_offset}, min(1024 * 1024, {remaining}))
    {digest}.update({scan_chunk})
    {scan_offset} += len({scan_chunk})
    {remaining} -= len({scan_chunk})
if {digest}.digest() != {root}:
    raise RuntimeError()
{master} = hashlib.blake2s(
    b'pyobfuscator-raw-ledger-master-v1\0' + ({domain}).to_bytes(8, 'big') +
    {secret}.to_bytes(32, 'big') + {anchor_root} + {handoff_token}, digest_size=32,
).digest()
{record_route_key} = hashlib.blake2s(
    b'pyobfuscator-raw-ledger-route-v1\0' + ({domain}).to_bytes(8, 'big') +
    {anchor_root}, key={master}, digest_size=32,
).digest()
if hashlib.blake2s(
    (b'pyobfuscator-raw-ledger-joint-tag-v3\0' if {value_version} == 3 else
     b'pyobfuscator-raw-ledger-joint-tag-v1\0') + {anchor_root} + {root} + {handoff_token},
    key={master}, digest_size=16,
).digest() != {joint}:
    raise RuntimeError()
{header_check} = bytearray({header})
{header_check}[{raw_offset} + 48:{raw_offset} + 64] = b'\0' * 16
if hashlib.blake2s(
    (b'pyobfuscator-raw-ledger-header-tag-v3\0' if {value_version} == 3 else
     b'pyobfuscator-raw-ledger-header-tag-v1\0') + bytes({header_check}) + {directory_cipher},
    key={master}, digest_size=16,
).digest() != {header_tag}:
    raise RuntimeError()
{directory_key} = hashlib.blake2s(
    b'pyobfuscator-raw-ledger-directory-key-v1\0', key={master}, digest_size=32,
).digest()
{pad} = b''.join(hashlib.blake2s(
    b'raw-directory' + {nonce} + _pz_block.to_bytes(4, 'big'),
    key={directory_key}, digest_size=32,
).digest() for _pz_block in range((len({directory_cipher}) + 31) // 32))[:len({directory_cipher})]
if hashlib.blake2s(
    (b'pyobfuscator-raw-ledger-directory-tag-v3\0' if {value_version} == 3 else
     b'pyobfuscator-raw-ledger-directory-tag-v1\0') + {nonce} +
    (bytes(({directory_codec},)) + {directory_plain_size}.to_bytes(8, 'big') +
     {directory_size}.to_bytes(8, 'big') if {value_version} == 3 else b'') +
    {directory_cipher},
    key={master}, digest_size=16,
).digest() != {tag}:
    raise RuntimeError()
{packed_plain} = bytes({a} ^ {b} for {a}, {b} in zip({directory_cipher}, {pad}))
if {value_version} == 3:
    try:
        if {directory_codec} == 0:
            {plain_directory} = {packed_plain}
        elif {directory_codec} == 1:
            {plain_directory} = zlib.decompress({packed_plain}, wbits=-15)
        elif {directory_codec} == 2:
            {plain_directory} = lzma.decompress({packed_plain}, format=lzma.FORMAT_XZ)
        else:
            raise ValueError()
    except Exception:
        raise RuntimeError() from None
    if len({plain_directory}) != {directory_plain_size}:
        raise RuntimeError()
else:
    {plain_directory} = {packed_plain}
if len({plain_directory}) < 5 or {plain_directory}[0] != {value_version}:
    raise RuntimeError()
{manifest_size} = int.from_bytes({plain_directory}[1:5], 'big')
if {manifest_size} < 4 or 5 + {manifest_size} > len({plain_directory}):
    raise RuntimeError()
{manifest} = {plain_directory}[5:5 + {manifest_size}]
{plain_directory} = {plain_directory}[5 + {manifest_size}:]
{manifest_cursor} = 0
{manifest_count} = int.from_bytes({manifest}[{manifest_cursor}:{manifest_cursor} + 4], 'big')
{manifest_cursor} += 4
if {manifest_count} != {count}:
    raise RuntimeError()
{manifest_entries} = []
{metadata_material} = bytearray(b'pyobfuscator-facade-member-metadata-v2\0')
{commitment_material} = bytearray(b'pyobfuscator-facade-member-commitments-v2\0')
for {ordinal} in range({manifest_count}):
    if {manifest_cursor} + 6 > len({manifest}):
        raise RuntimeError()
    {value} = int.from_bytes({manifest}[{manifest_cursor}:{manifest_cursor} + 4], 'big')
    {manifest_cursor} += 4
    {length} = int.from_bytes({manifest}[{manifest_cursor}:{manifest_cursor} + 2], 'big')
    {manifest_cursor} += 2
    if {value} != {ordinal} or not {length} or {manifest_cursor} + {length} > len({manifest}):
        raise RuntimeError()
    {encoded_name} = {manifest}[{manifest_cursor}:{manifest_cursor} + {length}]
    {manifest_cursor} += {length}
    try:
        {name} = {encoded_name}.decode('utf-8')
    except UnicodeError:
        raise RuntimeError() from None
    if not {name} or any({entry}[0] == {name} for {entry} in {manifest_entries}):
        raise RuntimeError()
    if {manifest_cursor} + 12 + 2 + 4 + 8 + 8 + 4 > len({manifest}):
        raise RuntimeError()
    {date_time} = struct.unpack('>6H', {manifest}[{manifest_cursor}:{manifest_cursor} + 12])
    {manifest_cursor} += 12
    {compression}, {crc}, {file_size}, {compress_size}, {external_attr} = struct.unpack(
        '>HIQQI', {manifest}[{manifest_cursor}:{manifest_cursor} + 26]
    )
    {manifest_cursor} += 26
    if {manifest_cursor} + 2 > len({manifest}):
        raise RuntimeError()
    {length} = int.from_bytes({manifest}[{manifest_cursor}:{manifest_cursor} + 2], 'big')
    {manifest_cursor} += 2
    if {manifest_cursor} + {length} > len({manifest}):
        raise RuntimeError()
    {extra} = {manifest}[{manifest_cursor}:{manifest_cursor} + {length}]
    {manifest_cursor} += {length}
    if {manifest_cursor} + 2 > len({manifest}):
        raise RuntimeError()
    {length} = int.from_bytes({manifest}[{manifest_cursor}:{manifest_cursor} + 2], 'big')
    {manifest_cursor} += 2
    if {manifest_cursor} + {length} + 32 > len({manifest}):
        raise RuntimeError()
    {comment} = {manifest}[{manifest_cursor}:{manifest_cursor} + {length}]
    {manifest_cursor} += {length}
    {member_digest} = {manifest}[{manifest_cursor}:{manifest_cursor} + 32]
    {manifest_cursor} += 32
    if {file_size} < 0 or {compress_size} < 0 or {crc} > 0xffffffff:
        raise RuntimeError()
    {manifest_entries}.append((
        {name}, {date_time}, {compression}, {crc}, {file_size}, {compress_size},
        {external_attr}, {extra}, {comment}, {member_digest},
    ))
    {metadata_material}.extend(struct.pack('>IH', {ordinal}, len({encoded_name})))
    {metadata_material}.extend({encoded_name})
    {metadata_material}.extend(struct.pack('>6H', *{date_time}))
    {metadata_material}.extend(struct.pack(
        '>HIQQI', {compression}, {crc}, {file_size}, {compress_size}, {external_attr},
    ))
    {metadata_material}.extend(struct.pack('>H', len({extra})))
    {metadata_material}.extend({extra})
    {metadata_material}.extend(struct.pack('>H', len({comment})))
    {metadata_material}.extend({comment})
    {commitment_material}.extend(struct.pack(
        '>I16s', {ordinal}, hashlib.blake2s(
            b'pyobfuscator-facade-member-route-v2\0' +
            {ordinal}.to_bytes(4, 'big') + {encoded_name}, digest_size=16,
        ).digest(),
    ))
    {commitment_material}.extend({member_digest})
if {manifest_cursor} != len({manifest}) or {manifest_entries}[0][0] != '__main__.py':
    raise RuntimeError()
if {value_version} == 3:
    {entry_size} = struct.calcsize('>IQQ16sQ32s32s32sBQQ')
else:
    {entry_size} = struct.calcsize('>IQQ16sQ32s32s32s')
def {decode_record}({frame_body}):
    if {value_version} == 3:
        if len({frame_body}) != struct.calcsize('>IQQ16sQ32s32s32sBQQ'):
            raise RuntimeError()
        return struct.unpack('>IQQ16sQ32s32s32sBQQ', {frame_body})
    if len({frame_body}) != struct.calcsize('>IQQ16sQ32s32s32s'):
        raise RuntimeError()
    return struct.unpack('>IQQ16sQ32s32s32s', {frame_body})
{records} = []
{dcursor} = 0
if {layout} == 1:
    if {plain_directory}[:5] != bytes(({layout},)) + ({count}).to_bytes(4, 'big'):
        raise RuntimeError()
    {dcursor} = 5
    for _ in range({count}):
        if {dcursor} + {entry_size} > len({plain_directory}):
            raise RuntimeError()
        {records}.append({decode_record}({plain_directory}[{dcursor}:{dcursor} + {entry_size}]))
        {dcursor} += {entry_size}
elif {layout} == 2:
    if len({plain_directory}) < 7 or {plain_directory}[:5] != bytes(({layout},)) + ({count}).to_bytes(4, 'big'):
        raise RuntimeError()
    {bucket_count} = int.from_bytes({plain_directory}[5:7], 'big'); {dcursor} = 7
    for _ in range({count}):
        if {dcursor} + 1 + {entry_size} > len({plain_directory}): raise RuntimeError()
        {bucket} = {plain_directory}[{dcursor}]; {dcursor} += 1
        {record} = {decode_record}({plain_directory}[{dcursor}:{dcursor} + {entry_size}]); {dcursor} += {entry_size}
        if {record}[3][0] % {bucket_count} != {bucket}: raise RuntimeError()
        {records}.append({record})
elif {layout} == 3:
    if len({plain_directory}) < 13 or {plain_directory}[:5] != bytes(({layout},)) + ({count}).to_bytes(4, 'big'):
        raise RuntimeError()
    {start} = int.from_bytes({plain_directory}[5:9], 'big'); {stride} = int.from_bytes({plain_directory}[9:13], 'big'); {dcursor} = 13
    if {start} >= {count} or not {stride}: raise RuntimeError()
    {seen} = set()
    {physical} = {start}
    for _ in range({count}):
        if {physical} in {seen}:
            raise RuntimeError()
        {seen}.add({physical})
        {physical} = ({physical} + {stride}) % {count}
    if {physical} != {start} or len({seen}) != {count}:
        raise RuntimeError()
    {slots} = [None] * {count}
    for _ in range({count}):
        if {dcursor} + 4 + {entry_size} > len({plain_directory}):
            raise RuntimeError()
        {physical} = int.from_bytes({plain_directory}[{dcursor}:{dcursor} + 4], 'big'); {dcursor} += 4
        if {physical} >= {count} or {slots}[{physical}] is not None: raise RuntimeError()
        {record} = {decode_record}({plain_directory}[{dcursor}:{dcursor} + {entry_size}]); {dcursor} += {entry_size}
        {slots}[{physical}] = {record}
    for {physical} in range({count}):
        if {slots}[{physical}] is None:
            raise RuntimeError()
    {physical} = {start}
    for _ in range({count}):
        {records}.append({slots}[{physical}])
        {physical} = ({physical} + {stride}) % {count}
elif {layout} == 4:
    if {plain_directory}[:5] != bytes(({layout},)) + ({count}).to_bytes(4, 'big'):
        raise RuntimeError()
    {dcursor} = 5
    for _ in range(2):
        if {dcursor} + 4 > len({plain_directory}):
            raise RuntimeError()
        {bank_size} = int.from_bytes({plain_directory}[{dcursor}:{dcursor} + 4], 'big'); {dcursor} += 4
        {end} = {dcursor} + {bank_size}
        if {end} > len({plain_directory}):
            raise RuntimeError()
        while {dcursor} < {end}:
            if {dcursor} + {entry_size} > {end}:
                raise RuntimeError()
            {records}.append({decode_record}({plain_directory}[{dcursor}:{dcursor} + {entry_size}]))
            {dcursor} += {entry_size}
        if {dcursor} != {end}: raise RuntimeError()
else:
    raise RuntimeError()
if len({records}) != {count} or {dcursor} != len({plain_directory}):
    raise RuntimeError()
{ranges} = sorted(({item}[1], {item}[1] + {item}[2]) for {item} in {records})
{cursor} = 0
for {start}, {end} in {ranges}:
    if {start} != {cursor} or {end} <= {start}:
        raise RuntimeError()
    {cursor} = {end}
if {cursor} != {data_size}:
    raise RuntimeError()
{records}.sort(key=lambda {item}: {item}[0])
if [item[0] for item in {records}] != list(range({count})):
    raise RuntimeError()
{chain} = hashlib.blake2s(b'pyobfuscator-raw-ledger-chain-start-v1\0' + ({domain}).to_bytes(8, 'big'), key={master}, digest_size=32).digest()
for {ordinal}, {entry} in enumerate({records}):
    if {value_version} == 3:
        (_, {offset}, {length}, {route}, {epoch}, {predecessor}, {successor},
         {commitment}, {frame_codec}, {frame_plain_size}, {frame_packed_size}) = {entry}
    else:
        (_, {offset}, {length}, {route}, {epoch}, {predecessor}, {successor}, {commitment}) = {entry}
    {encoded_name} = {manifest_entries}[{ordinal}][0].encode('utf-8')
    if (
        {offset} + {length} > {data_size} or {length} < (49 if {value_version} == 3 else 32) or
        {predecessor} != {chain} or {epoch} != {ordinal} + 1 or
        hashlib.blake2s(
            b'pyobfuscator-raw-ledger-route-v2\0' +
            {ordinal}.to_bytes(4, 'big') + {encoded_name},
            key={record_route_key}, digest_size=16,
        ).digest() != {route}
    ):
        raise RuntimeError()
    {frame} = {read_at}({data_start} + {offset}, {length})
    if {value_version} == 3:
        {nonce} = {frame}[:16]
        {frame_codec_value} = {frame}[16]
        {frame_plain_size_value} = int.from_bytes({frame}[17:25], 'big')
        {frame_packed_size_value} = int.from_bytes({frame}[25:33], 'big')
        {cipher} = {frame}[33:-16]
        {frame_tag} = {frame}[-16:]
        if (
            {frame_codec_value} not in (0, 1, 2) or
            {frame_codec_value} != {frame_codec} or
            {frame_plain_size_value} != {frame_plain_size} or
            {frame_packed_size_value} != {frame_packed_size} or
            {frame_packed_size_value} != len({cipher})
        ):
            raise RuntimeError()
    else:
        {nonce} = {frame}[:16]; {cipher} = {frame}[16:-16]; {frame_tag} = {frame}[-16:]
    {frame_key} = hashlib.blake2s(
        b'pyobfuscator-raw-ledger-frame-key-v1\0' + {route} + {epoch}.to_bytes(8, 'big'),
        key={master}, digest_size=32,
    ).digest()
    if hashlib.blake2s(
        (b'pyobfuscator-raw-ledger-frame-tag-v3\0' if {value_version} == 3 else
         b'pyobfuscator-raw-ledger-frame-tag-v1\0') + {ordinal}.to_bytes(4, 'big') +
        {route} + {epoch}.to_bytes(8, 'big') + {predecessor} + {nonce} +
        ((bytes(({frame_codec},)) + {frame_plain_size}.to_bytes(8, 'big') +
          {frame_packed_size}.to_bytes(8, 'big')) if {value_version} == 3 else b'') +
        {cipher}, key={frame_key}, digest_size=16,
    ).digest() != {frame_tag}:
        raise RuntimeError()
    if {value_version} == 3:
        {frame_body} = struct.pack(
            '>IQQ16sQ32s32sBQQ', {ordinal}, {offset}, {length}, {route}, {epoch},
            {predecessor}, {successor}, {frame_codec}, {frame_plain_size},
            {frame_packed_size},
        )
    else:
        {frame_body} = struct.pack(
            '>IQQ16sQ32s32s', {ordinal}, {offset}, {length}, {route}, {epoch},
            {predecessor}, {successor},
        )
    if hashlib.blake2s(
        (b'pyobfuscator-raw-ledger-commit-v3\0' if {value_version} == 3 else
         b'pyobfuscator-raw-ledger-commit-v1\0') + {frame_body} + {frame},
        key={master}, digest_size=32,
    ).digest() != {commitment}:
        raise RuntimeError()
    if hashlib.blake2s(
        (b'pyobfuscator-raw-ledger-successor-v3\0' if {value_version} == 3 else
         b'pyobfuscator-raw-ledger-successor-v1\0') + {chain} +
        ((bytes(({frame_codec},)) + {frame_plain_size}.to_bytes(8, 'big') +
          {frame_packed_size}.to_bytes(8, 'big')) if {value_version} == 3 else b'') +
        {frame},
        key={master}, digest_size=32,
    ).digest() != {successor}:
        raise RuntimeError()
    {chain} = {successor}
{anchor_material_expected} = b''.join((
    hashlib.blake2s(
        b'pyobfuscator-facade-bootstrap-v2\0' + {manifest_entries}[0][9],
        digest_size=32,
    ).digest(),
    hashlib.blake2s(bytes({metadata_material}), digest_size=32).digest(),
    hashlib.blake2s(bytes({commitment_material}), digest_size=32).digest(),
))
{reconstructed_material} = b''.join({anchor_material}[{item}] for {item} in range({shard_count}))
if {reconstructed_material} != {anchor_material_expected}:
    raise RuntimeError()

class {info_class}:
    def __init__(self, {ordinal}, {member}):
        (self.filename, self.date_time, self.compress_type, self.CRC,
         self.file_size, self.compress_size, self.external_attr, self.extra,
         self.comment, self._digest) = {member}
        self._ordinal = {ordinal}

class {archive_class}:
    def __init__(self):
        self._infos = tuple(
            {info_class}({ordinal}, {member})
            for {ordinal}, {member} in enumerate({manifest_entries})
        )
        self._cache = {{}}
        self._closed = False

    def infolist(self):
        raise RuntimeError()

    def namelist(self):
        raise RuntimeError()

    def getinfo(self, name):
        if self._closed or type(name) is not str:
            raise RuntimeError()
        {resolved_infos} = tuple(
            {info} for {info} in self._infos if {info}.filename == name
        )
        if len({resolved_infos}) != 1:
            raise RuntimeError()
        return {resolved_infos}[0]

    def resolve_routes(self, {route_prefix}, {route_key}, {tokens}):
        if (
            self._closed or type({route_prefix}) is not bytes or
            type({route_key}) is not bytes or len({route_key}) != 32 or
            type({tokens}) is not tuple or not {tokens} or
            len({tokens}) != len(set({tokens})) or
            any(type({token}) is not bytes or len({token}) != 16 for {token} in {tokens})
        ):
            raise RuntimeError()
        {token_map} = {{
            {token}: {ordinal} for {ordinal}, {token} in enumerate({tokens})
        }}
        {resolved_infos} = [None] * len({tokens})
        for {info} in self._infos:
            if {info}.filename == '__main__.py':
                continue
            {candidate} = hashlib.blake2s(
                {route_prefix} + {info}.filename.encode('utf-8'),
                key={route_key}, digest_size=16,
            ).digest()
            {ordinal} = {token_map}.get({candidate})
            if {ordinal} is None:
                continue
            if {resolved_infos}[{ordinal}] is not None:
                raise RuntimeError()
            {resolved_infos}[{ordinal}] = {info}
        if any({info} is None for {info} in {resolved_infos}):
            raise RuntimeError()
        return tuple({resolved_infos})

    def read(self, member):
        if self._closed:
            raise RuntimeError()
        if isinstance(member, {info_class}):
            {ordinal} = member._ordinal
            if (
                type({ordinal}) is not int or {ordinal} < 0 or
                {ordinal} >= len(self._infos) or self._infos[{ordinal}] is not member
            ):
                raise RuntimeError()
        elif type(member) is str:
            {resolved_infos} = tuple(
                {info} for {info} in self._infos if {info}.filename == member
            )
            if len({resolved_infos}) != 1:
                raise RuntimeError()
            {ordinal} = {resolved_infos}[0]._ordinal
        else:
            raise RuntimeError()
        cached = self._cache.get({ordinal})
        if cached is not None:
            return cached
        info = self._infos[{ordinal}]
        if {value_version} == 3:
            (_, offset, length, route, epoch, predecessor, successor, commitment,
             frame_codec, frame_plain_size, frame_packed_size) = {records}[{ordinal}]
        else:
            (_, offset, length, route, epoch, predecessor, successor, commitment) = {records}[{ordinal}]
        frame = {read_at}({data_start} + offset, length)
        if {value_version} == 3:
            nonce = frame[:16]
            frame_codec_value = frame[16]
            frame_plain_size_value = int.from_bytes(frame[17:25], 'big')
            frame_packed_size_value = int.from_bytes(frame[25:33], 'big')
            cipher = frame[33:-16]
            frame_tag = frame[-16:]
            if (
                frame_codec_value not in (0, 1, 2) or
                frame_codec_value != frame_codec or
                frame_plain_size_value != frame_plain_size or
                frame_packed_size_value != frame_packed_size or
                frame_packed_size_value != len(cipher)
            ):
                raise RuntimeError()
        else:
            nonce, cipher, frame_tag = frame[:16], frame[16:-16], frame[-16:]
        frame_key = hashlib.blake2s(
            b'pyobfuscator-raw-ledger-frame-key-v1\0' + route + epoch.to_bytes(8, 'big'),
            key={master}, digest_size=32,
        ).digest()
        if hashlib.blake2s(
            (b'pyobfuscator-raw-ledger-frame-tag-v3\0' if {value_version} == 3 else
             b'pyobfuscator-raw-ledger-frame-tag-v1\0') + {ordinal}.to_bytes(4, 'big') +
            route + epoch.to_bytes(8, 'big') + predecessor + nonce +
            ((bytes((frame_codec,)) + frame_plain_size.to_bytes(8, 'big') +
              frame_packed_size.to_bytes(8, 'big')) if {value_version} == 3 else b'') +
            cipher, key=frame_key, digest_size=16,
        ).digest() != frame_tag:
            raise RuntimeError()
        if {value_version} == 3:
            frame_body = struct.pack(
                '>IQQ16sQ32s32sBQQ', {ordinal}, offset, length, route, epoch,
                predecessor, successor, frame_codec, frame_plain_size,
                frame_packed_size,
            )
        else:
            frame_body = struct.pack(
                '>IQQ16sQ32s32s', {ordinal}, offset, length, route, epoch,
                predecessor, successor,
            )
        if hashlib.blake2s(
            (b'pyobfuscator-raw-ledger-commit-v3\0' if {value_version} == 3 else
             b'pyobfuscator-raw-ledger-commit-v1\0') + frame_body + frame,
            key={master}, digest_size=32,
        ).digest() != commitment:
            raise RuntimeError()
        frame_pad = b''.join(hashlib.blake2s(
            b'pyobfuscator-raw-ledger-frame-v1\0' + nonce + block.to_bytes(4, 'big'),
            key=frame_key, digest_size=32,
        ).digest() for block in range((len(cipher) + 31) // 32))[:len(cipher)]
        packed_plain = bytes(left ^ right for left, right in zip(cipher, frame_pad))
        if {value_version} == 3:
            plain = _unpack_lossless(frame_codec, packed_plain, frame_plain_size)
        else:
            plain = packed_plain
        if (
            len(plain) != info.file_size or
            (zlib.crc32(plain) & 0xffffffff) != info.CRC or
            hashlib.blake2s(plain, digest_size=32).digest() != info._digest
        ):
            raise RuntimeError()
        self._cache[{ordinal}] = plain
        return plain

    def graph_drift(self):
        if self._closed:
            raise RuntimeError()
        return b'\0' * 32

    def close(self):
        if self._closed:
            return
        self._cache.clear()
        self._infos = ()
        self._closed = True

    def __enter__(self):
        if self._closed:
            raise RuntimeError()
        return self

    def __exit__(self, *args):
        self.close()

{archive_view} = {archive_class}()
if {handoff} is not None:
    if {handoff} in globals():
        raise RuntimeError()
    globals()[{handoff}] = {handoff_token}
    '''.format(
        required=required,
        specs=specs,
        shard_marker=shard_marker,
        shares=shares,
        domain=int(domain),
        **n
    )
    binder = binder.format(**n)
    source = source + binder + r'''
try:
    {main} = {archive_view}.read('__main__.py')
    globals()['__PYOBF_LEDGER_ARCHIVE__'] = {archive_view}
    {code} = compile({main}.decode('utf-8'), '<sealed-zip-facade-stage>', 'exec')
    exec({code}, globals(), globals())
except RuntimeError:
    raise
except Exception:
    raise RuntimeError() from None
'''.format(
        archive_view=n['archive_view'], main=n['main'], code=n['code'],
    )
    compile(source, '<pyobfuscator-raw-ledger-bootstrap>', 'exec')
    return source

def build_zip_layer(
    payload: bytes,
    *,
    payload_is_zip: bool,
    seed: Optional[int],
    profile: str,
    domain: int,
    bind_seal: bool,
    required_handoff: Optional[bytes] = None,
    required_handoff_slot: Optional[str] = None,
    emitted_handoff: Optional[bytes] = None,
    emitted_handoff_slot: Optional[str] = None,
    bootstrap_grammar: Optional[str] = None,
    descriptor_layout: Optional[str] = None,
    raw_ledger_layout: Optional[str] = None,
    raw_prefix: bytes = b'',
    compression_metrics: Optional[CompressionMetricsCollector] = None,
    compression_candidates: Optional[Sequence[int]] = None,
    fixed_real_records: Optional[int] = None,
) -> Tuple[bytes, ZipLayerStats]:

    legacy, legacy_stats = _build_legacy_zip_layer(
        payload,
        payload_is_zip=payload_is_zip,
        seed=seed,
        profile=profile,
        domain=domain,
        bind_seal=bind_seal,
        required_handoff=required_handoff,
        required_handoff_slot=required_handoff_slot,
        emitted_handoff=emitted_handoff,
        emitted_handoff_slot=emitted_handoff_slot,
        bootstrap_grammar=bootstrap_grammar,
        descriptor_layout=descriptor_layout,
        raw_prefix=b'',
        compression_metrics=compression_metrics,
        compression_candidates=compression_candidates,
        fixed_real_records=fixed_real_records,
    )
    seed_value = 0 if seed is None else int(seed)
    rng = random.Random(seed_value ^ int(domain) ^ 0x4641434144455631)
    members = _legacy_archive_members(legacy)
    anchor_entries, facade_shard_marker = _facade_anchor_entries(
        members, rng, profile,
    )
    anchor_root = _anchor_root(anchor_entries, domain)
    secret_rng = random.Random(seed_value ^ int(domain) ^ 0x53454352455431)
    secret = secret_rng.getrandbits(256) or 1
    shares = _secret_shares(secret, secret_rng, profile == 'maximum')
    raw_layout_choices = (
        ('cursor-chain', 'keyed-bucket')
        if profile == 'adaptive'
        else tuple(_RAW_LEDGER_LAYOUT_IDS)
    )
    if raw_ledger_layout is not None and raw_ledger_layout not in raw_layout_choices:
        raise ValueError('raw ledger layout {!r} is unavailable for profile {!r}'.format(
            raw_ledger_layout, profile,
        ))
    layout = raw_ledger_layout or rng.choice(raw_layout_choices)
    ledger, ledger_count = _build_raw_ledger(
        members, anchor_root, secret, required_handoff, domain, profile, layout, rng,
        compression_metrics,
    )
    anchor_specs = tuple((
        item.name, item.date_time, item.compression, item.external_attr, item.extra,
        item.comment, len(item.data), hashlib.blake2s(item.data, digest_size=32).digest(),
    ) for item in anchor_entries)
    bootstrap = _raw_ledger_runtime_source(
        anchor_specs=anchor_specs,
        facade_shard_marker=facade_shard_marker,
        secret_shares=shares,
        domain=domain,
        required_handoff_slot=required_handoff_slot,
        bind_seal=bind_seal,
    ).encode('utf-8')
    main_entry = _ArchiveEntry(
        name=_MAIN_NAME,
        data=bootstrap,
        compression=zipfile.ZIP_DEFLATED,
        date_time=(2024, 1, 1, 0, 0, 0),
        external_attr=(0o100600 << 16), extra=b'', comment=b'',
    )
    comment_rng = random.Random(seed_value ^ int(domain) ^ 0x4F55544552434F4D)
    comment = _archive_comment(comment_rng, profile == 'maximum')
    facade = _build_archive(
        [main_entry] + anchor_entries,
        comment,
        prefix=_ZIP_PREAMBLE,
        raw_prefix=raw_prefix + ledger,
    )
    if bind_seal:
        expected = archive_graph_digest(facade)
        comment = comment[:4] + expected + comment[36:]
        facade = _build_archive(
            [main_entry] + anchor_entries,
            comment,
            prefix=_ZIP_PREAMBLE,
            raw_prefix=raw_prefix + ledger,
        )
        if archive_graph_digest(facade) != expected:
            raise RuntimeError('ZIP facade binder did not stabilize')
    if not zipfile.is_zipfile(io.BytesIO(facade)):
        raise RuntimeError('generated ZIP facade is invalid')
    return facade, ZipLayerStats(
        real_records=legacy_stats.real_records,
        decoy_records=legacy_stats.decoy_records,
        active_witnesses=legacy_stats.active_witnesses,
        descriptor_banks=legacy_stats.descriptor_banks,
        bank_dialect=legacy_stats.bank_dialect,
        nested_witness_archives=legacy_stats.nested_witness_archives,
        witness_route_banks=legacy_stats.witness_route_banks,
        plaintext_bytes=legacy_stats.plaintext_bytes,
        compressed_bytes=legacy_stats.compressed_bytes,
        stored_bytes=len(ledger),
        archive_bytes=len(facade),
        binder_enabled=bind_seal,
        bootstrap_grammar=legacy_stats.bootstrap_grammar,
        descriptor_layout=legacy_stats.descriptor_layout,
        facade_anchors=len(anchor_entries),
        raw_ledger_records=ledger_count,
        raw_ledger_bytes=len(ledger),
        raw_ledger_layout=layout,
    )

def nested_zip_launcher(archive_bytes: bytes, seed: Optional[int], domain: int) -> str:

    rng = random.Random((0 if seed is None else int(seed)) ^ domain ^ 0x4E4553544544)
    blob = private_name(10, 17, rng)
    stream = private_name(10, 17, rng)
    archive = private_name(10, 17, rng)
    source = private_name(10, 17, rng)
    code = private_name(10, 17, rng)
    return """import io, zipfile
{blob} = {archive_bytes!r}
try:
    with zipfile.ZipFile(io.BytesIO({blob}), 'r') as {archive}:
        {source} = {archive}.read('__main__.py')
except Exception:
    raise RuntimeError() from None
globals()['__PYOBF_ARCHIVE__'] = {blob}
try:
    {code} = compile({source}.decode('utf-8'), '<sealed-zip-stage>', 'exec')
except (UnicodeError, SyntaxError):
    raise RuntimeError() from None
exec({code}, globals(), globals())
""".format(
        blob=blob,
        archive_bytes=archive_bytes,
        stream=stream,
        archive=archive,
        source=source,
        code=code,
    )

def nested_native_zip_launcher(
    archive_bytes: bytes,
    seed: Optional[int],
    domain: int,
) -> str:
    """Return the marshal-inner launcher for a materialized native ZIP facade.

    A native facade performs authenticated range reads from its physical ZIP
    and Raw Prefix.  A marshal outer layer therefore cannot simply pass an
    in-memory ``BytesIO`` object: Stage-0 and the Sector Reader need a stable
    file path for the exact inner archive.  This launcher writes the verified
    inner bytes once to a private cache directory, then hands that path to the
    facade through a reserved one-shot global.  The facade re-authenticates
    its anchors, Binder, Raw Prefix, and handoff chain before native loading.
    """

    if not isinstance(archive_bytes, bytes) or not archive_bytes:
        raise ValueError('native ZIP launcher requires archive bytes')
    rng = random.Random((0 if seed is None else int(seed)) ^ domain ^ 0x4E4D41525348414C)
    blob = private_name(10, 17, rng)
    digest = private_name(10, 17, rng)
    root = private_name(10, 17, rng)
    folder = private_name(10, 17, rng)
    path = private_name(10, 17, rng)
    temporary = private_name(10, 17, rng)
    archive = private_name(10, 17, rng)
    source = private_name(10, 17, rng)
    code = private_name(10, 17, rng)
    expected = hashlib.blake2s(archive_bytes, digest_size=32).digest()
    return """import os, tempfile, hashlib, zipfile
{blob} = {archive_bytes!r}
{digest} = hashlib.blake2s({blob}, digest_size=32).digest()
if {digest} != {expected!r}:
    raise RuntimeError()
{root} = os.environ.get('PBOZ_NATIVE_CACHE')
try:
    if {root}:
        os.makedirs({root}, exist_ok=True)
        {folder} = tempfile.mkdtemp(prefix='pyo-facade-', dir={root})
    else:
        {folder} = tempfile.mkdtemp(prefix='pyo-facade-')
    {path} = os.path.join({folder}, 'native-facade.py')
    {temporary} = {path} + '.tmp'
    with open({temporary}, 'wb') as _pboz_handle:
        _pboz_handle.write({blob})
        _pboz_handle.flush()
        os.fsync(_pboz_handle.fileno())
    os.replace({temporary}, {path})
    with open({path}, 'rb') as _pboz_handle:
        if hashlib.blake2s(_pboz_handle.read(), digest_size=32).digest() != {digest}:
            raise RuntimeError()
    with zipfile.ZipFile({path}, 'r') as {archive}:
        {source} = {archive}.read('__main__.py')
except RuntimeError:
    raise
except Exception:
    raise RuntimeError() from None
if '__PYOBF_NATIVE_ARCHIVE_PATH__' in globals():
    raise RuntimeError()
globals()['__PYOBF_NATIVE_ARCHIVE_PATH__'] = {path}
try:
    {code} = compile({source}.decode('utf-8'), '<sealed-native-zip-stage>', 'exec')
except (UnicodeError, SyntaxError):
    raise RuntimeError() from None
exec({code}, globals(), globals())
""".format(
        blob=blob,
        archive_bytes=archive_bytes,
        digest=digest,
        expected=expected,
        root=root,
        folder=folder,
        path=path,
        temporary=temporary,
        archive=archive,
        source=source,
        code=code,
    )
