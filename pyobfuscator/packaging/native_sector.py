from __future__ import annotations

import hashlib
import hmac
import json
import os
import random
import shutil
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Dict, Iterable, Mapping, Optional, Sequence, Tuple, Union

from .lossless_codec import (
    CODEC_DEFLATE_RAW,
    CODEC_LZMA,
    CODEC_STORE,
    codec_name,
    pack_lossless,
    unpack_lossless,
)
from .protection_fingerprint import CompressionMetricsCollector
from .android_targets import android_target_config

if TYPE_CHECKING:
    from .android_aot import AndroidElfInspection

ANDROID_STAGE0_ABI_EXPORTS = (
    'pyo_android_gate_children',
    'pyo_android_gate_close',
    'pyo_android_gate_execute',
    'pyo_android_gate_execute_aot_bound',
    'pyo_android_gate_execute_bound',
    'pyo_android_gate_execute_cython_bound',
    'pyo_android_gate_execute_vm_bound',
    'pyo_android_gate_exists',
    'pyo_android_gate_free',
    'pyo_android_gate_issue_lease',
    'pyo_android_gate_open',
    'pyo_android_gate_open_v5_prefix',
    'pyo_android_gate_open_v6_prefix',
    'pyo_android_gate_read',
    'pyo_android_stage0_abi',
    'pyo_android_stage0_unlock_file',
    'pyo_android_stage0_unlock_v5_prefix_section_file',
    'pyo_android_stage0_unlock_v6_prefix_section_file',
    'pyo_android_stage0_variant',
)
ANDROID_SECTOR_ABI_EXPORTS = (
    'pyo_android_sector_abi',
    'pyo_android_sector_acquire_bound',
    'pyo_android_sector_children',
    'pyo_android_sector_close',
    'pyo_android_sector_commit_bound',
    'pyo_android_sector_execute',
    'pyo_android_sector_execute_bound',
    'pyo_android_sector_exists',
    'pyo_android_sector_free',
    'pyo_android_sector_ir_execute',
    'pyo_android_sector_lease_backend',
    'pyo_android_sector_lease_backend_binding',
    'pyo_android_sector_lease_function_id',
    'pyo_android_sector_lease_module_binding',
    'pyo_android_sector_lease_program',
    'pyo_android_sector_metadata_exists',
    'pyo_android_sector_open_file',
    'pyo_android_sector_read',
    'pyo_android_sector_read_metadata',
    'pyo_android_sector_release_bound',
    'pyo_android_sector_variant',
)

SGR3_MAGIC = b"PYOSECT3"
SGR4_MAGIC = b"PYOSECT4"
# Keep the original public names pinned to SGR3 for existing callers and
# fixtures. New Android hybrid builds opt into SGR4 explicitly.
SGR_MAGIC = SGR3_MAGIC
SGR3_VERSION = 3
SGR4_VERSION = 4
SGR_VERSION = SGR3_VERSION
SGR_HEADER_SIZE = 96
SGR_ROOT_OFFSET = 64
SGR_CATALOG_SHARD_DESCRIPTOR_SIZE = 96
SGR3_RECORD_HEADER_SIZE = 74
SGR4_RECORD_HEADER_SIZE = 116
SGR_RECORD_HEADER_SIZE = SGR3_RECORD_HEADER_SIZE
SGR_MAX_RECORDS = 1024 * 1024
SGR_MAX_CATALOG_SHARDS = 8
SGR_MAX_SIZE = 1024 * 1024 * 1024
NATIVE_PREFIX_MAGIC = b"PYO_NATIVE_V1\0"
NATIVE_PREFIX_VERSION = 1
NATIVE_PREFIX_MAGIC_V2 = b"PYO_NATIVE_V2\0"
NATIVE_PREFIX_VERSION_V2 = 2
NATIVE_PREFIX_MAGIC_V3 = b"PYO_NATIVE_V3\0"
NATIVE_PREFIX_VERSION_V3 = 3
NATIVE_PREFIX_MAGIC_V4 = b"PYO_NATIVE_V4\0"
NATIVE_PREFIX_VERSION_V4 = 4
NATIVE_PREFIX_MAGIC_V5 = b"PYO_NATIVE_V5\0"
NATIVE_PREFIX_VERSION_V5 = 5
NATIVE_PREFIX_MAGIC_V6 = b"PYO_NATIVE_V6\0"
NATIVE_PREFIX_VERSION_V6 = 6
_NATIVE_PREFIX_V4_FIXED_FORMAT = ">BBBBI16sHHIQ24s16s"
_NATIVE_PREFIX_V4_DESCRIPTOR_FORMAT = ">BBBBIQQQ32s32s"
NATIVE_PREFIX_V4_FIXED_HEADER_SIZE = (
    len(NATIVE_PREFIX_MAGIC_V4) + struct.calcsize(_NATIVE_PREFIX_V4_FIXED_FORMAT)
)
NATIVE_PREFIX_V4_SECTION_DESCRIPTOR_SIZE = 96
# V5 deliberately does not retain V4's single reader nonce/tag.  Every
# non-bootstrap section has its own nonce, tag, and descriptor-bound AD.
_NATIVE_PREFIX_V5_FIXED_FORMAT = ">BBBBI16sHHIQ"
_NATIVE_PREFIX_V5_DESCRIPTOR_FORMAT = ">BBBBIQQQQ32s32s32s24s16s"
NATIVE_PREFIX_V5_FIXED_HEADER_SIZE = (
    len(NATIVE_PREFIX_MAGIC_V5) + struct.calcsize(_NATIVE_PREFIX_V5_FIXED_FORMAT)
)
NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE = 176
# Prefix V6 changes the aggregate AOT/Cython payloads into independent image
# islands.  A descriptor carries a stable opaque island identifier so a
# ciphertext cannot be transplanted between two otherwise valid islands.
_NATIVE_PREFIX_V6_FIXED_FORMAT = ">BBBBI16sHHIQ"
_NATIVE_PREFIX_V6_DESCRIPTOR_FORMAT = ">BBBBIQQQQ32s32s32s24s16s16s"
NATIVE_PREFIX_V6_FIXED_HEADER_SIZE = (
    len(NATIVE_PREFIX_MAGIC_V6) + struct.calcsize(_NATIVE_PREFIX_V6_FIXED_FORMAT)
)
NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE = struct.calcsize(
    _NATIVE_PREFIX_V6_DESCRIPTOR_FORMAT
)
NATIVE_PREFIX_V6_MAX_SECTIONS = 1024
NATIVE_PREFIX_V4_SECTION_STAGE0 = 1
NATIVE_PREFIX_V4_SECTION_MAIN_READER = 2
NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH = 3
NATIVE_PREFIX_V4_SECTION_AOT = 4
NATIVE_PREFIX_V4_SECTION_CYTHON = 5
NATIVE_PREFIX_V6_SECTION_ISLAND_CATALOG = 4
NATIVE_PREFIX_V6_SECTION_AOT_ISLAND = 5
NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND = 6
NATIVE_PREFIX_V6_SECTION_VM_ISLAND = 7
NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED = 0x01
# Stage0 is the one clear bootstrap image.  It is still descriptor and header
# authenticated, but cannot itself be encrypted because it performs V5 opens.
NATIVE_PREFIX_V5_SECTION_FLAG_CLEAR_STAGE0 = 0x02
NATIVE_PREFIX_V4_SECTION_NAMES = {
    NATIVE_PREFIX_V4_SECTION_STAGE0: 'native-stage0',
    NATIVE_PREFIX_V4_SECTION_MAIN_READER: 'native-main-reader-ciphertext',
    NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH: 'native-sector-graph',
    NATIVE_PREFIX_V4_SECTION_AOT: 'native-aot',
    NATIVE_PREFIX_V4_SECTION_CYTHON: 'native-cython',
}
NATIVE_PREFIX_V6_SECTION_NAMES = {
    NATIVE_PREFIX_V4_SECTION_STAGE0: 'native-stage0',
    NATIVE_PREFIX_V4_SECTION_MAIN_READER: 'native-main-reader-ciphertext',
    NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH: 'native-sector-graph',
    NATIVE_PREFIX_V6_SECTION_ISLAND_CATALOG: 'native-island-catalog',
    NATIVE_PREFIX_V6_SECTION_AOT_ISLAND: 'native-aot-island',
    NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND: 'native-cython-island',
    NATIVE_PREFIX_V6_SECTION_VM_ISLAND: 'native-vm-island',
}
NATIVE_PREFIX_V4_REQUIRED_SECTIONS = frozenset((
    NATIVE_PREFIX_V4_SECTION_STAGE0,
    NATIVE_PREFIX_V4_SECTION_MAIN_READER,
    NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
))
NATIVE_PREFIX_V4_OPTIONAL_SECTIONS = frozenset((
    NATIVE_PREFIX_V4_SECTION_AOT,
    NATIVE_PREFIX_V4_SECTION_CYTHON,
))
NATIVE_PREFIX_V6_REQUIRED_SECTIONS = frozenset((
    NATIVE_PREFIX_V4_SECTION_STAGE0,
    NATIVE_PREFIX_V4_SECTION_MAIN_READER,
    NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
    NATIVE_PREFIX_V6_SECTION_ISLAND_CATALOG,
))
NATIVE_PREFIX_V6_ISLAND_SECTIONS = frozenset((
    NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
    NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND,
    NATIVE_PREFIX_V6_SECTION_VM_ISLAND,
))
NATIVE_PREFIX_V6_CATALOG_MAGIC = b'PYOISL1\0'
_NATIVE_PREFIX_V6_CATALOG_HEADER_FORMAT = '>HHHHIIIIII'
_NATIVE_PREFIX_V6_CATALOG_ENTRY_FORMAT = '>BBHIII16s32s32s'
NATIVE_PREFIX_V6_CATALOG_VERSION = 1
NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE = (
    len(NATIVE_PREFIX_V6_CATALOG_MAGIC) +
    struct.calcsize(_NATIVE_PREFIX_V6_CATALOG_HEADER_FORMAT)
)
NATIVE_PREFIX_V6_CATALOG_ENTRY_SIZE = struct.calcsize(
    _NATIVE_PREFIX_V6_CATALOG_ENTRY_FORMAT
)
NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE = 16
NATIVE_PREFIX_V6_CATALOG_BACKEND_AOT = 1
NATIVE_PREFIX_V6_CATALOG_BACKEND_CYTHON = 2
NATIVE_PREFIX_V6_CATALOG_BACKEND_VM = 3
NATIVE_PREFIX_V6_CATALOG_ABI_NONE = 0
NATIVE_PREFIX_V6_CATALOG_ABI_CP39 = 1
NATIVE_PREFIX_V6_CATALOG_ABI_CP313 = 2
SECTOR_KIND_MODULE = 0
SECTOR_KIND_RESOURCE = 1
SECTOR_KIND_FUNCTION = 2
SECTOR_KIND_AOT_METADATA = 3
SECTOR_KIND_CYTHON_METADATA = 4
NATIVE_METADATA_NOTE_AOT_MAGIC = b"PYOAOT1\0"
NATIVE_METADATA_NOTE_CYTHON_MAGIC = b"PYOCY1\0"
NATIVE_METADATA_NOTE_SIZE = 42
NATIVE_METADATA_NOTE_CYTHON_SIZE = (
    len(NATIVE_METADATA_NOTE_CYTHON_MAGIC) + 2 + 32
)
NATIVE_METADATA_KIND_AOT = "aot"
NATIVE_METADATA_KIND_CYTHON = "cython"
NATIVE_METADATA_NOTE_MAGICS = {
    NATIVE_METADATA_KIND_AOT: NATIVE_METADATA_NOTE_AOT_MAGIC,
    NATIVE_METADATA_KIND_CYTHON: NATIVE_METADATA_NOTE_CYTHON_MAGIC,
}
NATIVE_TARGETS = {
    "win-x64-abi3": (1, ".pyd", "win", "pyo_sector.pyd"),
    "android-arm64-api24": (2, ".so", "android", "libpyo_sector.so"),
    "android-x86_64-api24": (3, ".so", "android", "libpyo_sector.so"),
}
NATIVE_PROFILES = {"adaptive": 1, "maximum": 2}
NATIVE_BACKENDS = {"internal", "llvm"}
_LLVM_ALLOWED_TARGETS = frozenset(NATIVE_TARGETS)
_LLVM_FORBIDDEN_SOURCES = frozenset((
    'monocypher.c',
    'blake2s-ref.c',
    'sector_win.c',
    'sector_android.c',
    'sector_ir.c',
    'stage0_win.c',
    'stage0_android.c',
    'sector_core.c',
    'stage0_core.c',
))

@dataclass(frozen=True)
class NativeVariant:

    word: int
    key_dialect: int
    ratchet_dialect: int
    catalog_layout: int
    record_layout: int
    lookup_dialect: int
    stage0_dialect: int
    witness_family: int
    witness_a: int
    witness_b: int
    witness_c: int
    witness_d: int

    @property
    def layout_tag(self) -> int:
        return (
            ((self.catalog_layout & 0x3) << 4) |
            ((self.record_layout & 0x3) << 2) |
            (self.lookup_dialect & 0x3)
        )

    @property
    def dialects(self) -> Dict[str, int]:
        return {
            "key": self.key_dialect,
            "ratchet": self.ratchet_dialect,
            "catalog": self.catalog_layout,
            "record": self.record_layout,
            "lookup": self.lookup_dialect,
            "stage0": self.stage0_dialect,
            "witness": self.witness_family,
        }

def _u32(value: int) -> bytes:
    return struct.pack(">I", int(value))

def _u64(value: int) -> bytes:
    return struct.pack(">Q", int(value))

def _blake(message: bytes, key: bytes = b"", size: int = 32) -> bytes:
    return hashlib.blake2s(message, key=key, digest_size=size).digest()

def _rotl32(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (32 - amount))) & 0xFFFFFFFF

def _qr(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 7)

def _words(data: bytes) -> Tuple[int, ...]:
    return struct.unpack("<{}I".format(len(data) // 4), data)

def _hchacha20(key: bytes, nonce16: bytes) -> bytes:
    state = list(_words(b"expand 32-byte k" + key + nonce16))
    for _ in range(10):
        _qr(state, 0, 4, 8, 12)
        _qr(state, 1, 5, 9, 13)
        _qr(state, 2, 6, 10, 14)
        _qr(state, 3, 7, 11, 15)
        _qr(state, 0, 5, 10, 15)
        _qr(state, 1, 6, 11, 12)
        _qr(state, 2, 7, 8, 13)
        _qr(state, 3, 4, 9, 14)
    return struct.pack("<4I4I", state[0], state[1], state[2], state[3],
                       state[12], state[13], state[14], state[15])

def _chacha_block(key: bytes, nonce12: bytes, counter: int) -> bytes:
    state = list(_words(b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce12))
    original = list(state)
    for _ in range(10):
        _qr(state, 0, 4, 8, 12)
        _qr(state, 1, 5, 9, 13)
        _qr(state, 2, 6, 10, 14)
        _qr(state, 3, 7, 11, 15)
        _qr(state, 0, 5, 10, 15)
        _qr(state, 1, 6, 11, 12)
        _qr(state, 2, 7, 8, 13)
        _qr(state, 3, 4, 9, 14)
    return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(state, original)])

def _xchacha_stream(key: bytes, nonce: bytes, size: int, counter: int = 1) -> bytes:
    subkey = _hchacha20(key, nonce[:16])
    nonce12 = b"\0\0\0\0" + nonce[16:]
    return b"".join(_chacha_block(subkey, nonce12, counter + i)
                    for i in range((size + 63) // 64))[:size]

def _poly1305(message: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little")
    r &= 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    modulus = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(message), 16):
        block = message[offset:offset + 16]
        acc = (acc + int.from_bytes(block + b"\1", "little")) * r % modulus
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")

def xchacha20_poly1305_seal(key: bytes, nonce: bytes, ad: bytes, plain: bytes) -> Tuple[bytes, bytes]:
    if len(key) != 32 or len(nonce) != 24:
        raise ValueError("invalid XChaCha key or nonce")
    subkey = _hchacha20(key, nonce[:16])
    nonce12 = b"\0\0\0\0" + nonce[16:]
    poly_key = _chacha_block(subkey, nonce12, 0)[:32]
    cipher = bytes(a ^ b for a, b in zip(plain, _xchacha_stream(key, nonce, len(plain))))
    mac_input = (
        ad + b"\0" * ((16 - len(ad) % 16) % 16) +
        cipher + b"\0" * ((16 - len(cipher) % 16) % 16) +
        struct.pack("<QQ", len(ad), len(cipher))
    )
    return cipher, _poly1305(mac_input, poly_key)

def xchacha20_poly1305_open(
    key: bytes,
    nonce: bytes,
    ad: bytes,
    cipher: bytes,
    tag: bytes,
) -> bytes:
    """Authenticate and open one XChaCha20-Poly1305 payload.

    Prefix V5 uses independently authenticated sections, so the builder-side
    parser needs the inverse of ``xchacha20_poly1305_seal`` for deterministic
    round-trip validation.  Runtime V5 opening is performed by stage0, not by
    the generated Python loader.
    """

    if len(key) != 32 or len(nonce) != 24 or len(tag) != 16:
        raise ValueError("invalid XChaCha key, nonce, or tag")
    subkey = _hchacha20(key, nonce[:16])
    nonce12 = b"\0\0\0\0" + nonce[16:]
    poly_key = _chacha_block(subkey, nonce12, 0)[:32]
    mac_input = (
        ad + b"\0" * ((16 - len(ad) % 16) % 16) +
        cipher + b"\0" * ((16 - len(cipher) % 16) % 16) +
        struct.pack("<QQ", len(ad), len(cipher))
    )
    expected_tag = _poly1305(mac_input, poly_key)
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("XChaCha20-Poly1305 authentication failed")
    return bytes(
        left ^ right
        for left, right in zip(cipher, _xchacha_stream(key, nonce, len(cipher)))
    )

@dataclass(frozen=True)
class NativeTarget:
    name: str
    code: int
    suffix: str
    platform: str
    filename: str

@dataclass(frozen=True)
class NativeAndroidElfAudit:
    """Stable, path-free facts collected from one Android runtime ELF.

    ``AndroidElfInspection`` refers to a temporary build path.  Keeping that
    object in a build result would leak a host-specific path into otherwise
    deterministic publication reports, so the native reader retains only the
    checked release facts needed by callers to audit the final container.
    """

    sha256: str
    size: int
    elf_type: int
    machine: int
    needed_libraries: Tuple[str, ...]
    exports: Tuple[str, ...]
    sections: Tuple[str, ...]
    debug_sections: Tuple[str, ...]
    has_relro: bool
    bind_now: bool
    non_executable_stack: bool
    api_level: Optional[int]

    def as_dict(self) -> Mapping[str, object]:
        """Return a JSON-ready audit record without a local build path."""

        return {
            'sha256': self.sha256,
            'size': self.size,
            'elf_type': self.elf_type,
            'machine': self.machine,
            'needed_libraries': list(self.needed_libraries),
            'exports': list(self.exports),
            'sections': list(self.sections),
            'debug_sections': list(self.debug_sections),
            'has_relro': self.has_relro,
            'bind_now': self.bind_now,
            'non_executable_stack': self.non_executable_stack,
            'api_level': self.api_level,
        }

@dataclass(frozen=True)
class NativeReaderBuild:

    stage0: bytes
    main_reader: bytes
    variant_word: int
    variant: NativeVariant
    target: NativeTarget
    profile: str
    backend: str = "internal"
    toolchain_fingerprint: Optional[str] = None
    generated_source_hash: Optional[str] = None
    stage0_elf_sha256: Optional[str] = None
    main_reader_elf_sha256: Optional[str] = None
    stage0_exports: Tuple[str, ...] = ()
    main_reader_exports: Tuple[str, ...] = ()
    stage0_elf_audit: Optional[NativeAndroidElfAudit] = None
    main_reader_elf_audit: Optional[NativeAndroidElfAudit] = None

@dataclass(frozen=True)
class NativePrefixV4Section:

    kind: int
    flags: int
    codec: int
    offset: int
    raw_size: int
    packed_size: int
    raw_digest: bytes
    packed_digest: bytes
    data: bytes
    packed_data: bytes

    @property
    def name(self) -> str:
        return NATIVE_PREFIX_V4_SECTION_NAMES[self.kind]

    @property
    def structural_tuple(self) -> Tuple[object, ...]:
        """Return the authenticated descriptor facts in stable order."""

        return (
            self.kind, self.flags, self.codec, self.offset,
            self.raw_size, self.packed_size,
            self.raw_digest.hex(), self.packed_digest.hex(),
        )

@dataclass(frozen=True)
class NativePrefixV4:

    target_code: int
    profile_code: int
    flags: int
    variant_word: int
    marker: bytes
    nonce: bytes
    tag: bytes
    sections: Tuple[NativePrefixV4Section, ...]
    header_size: int
    total_size: int

    @property
    def target_name(self) -> str:
        for name, values in NATIVE_TARGETS.items():
            if values[0] == self.target_code:
                return name
        raise ValueError('unknown native target code')

    @property
    def profile(self) -> str:
        for name, code in NATIVE_PROFILES.items():
            if code == self.profile_code:
                return name
        raise ValueError('unknown native profile code')

    def section(self, kind: int) -> Optional[NativePrefixV4Section]:
        for section in self.sections:
            if section.kind == kind:
                return section
        return None

    @property
    def section_kinds(self) -> Tuple[int, ...]:
        return tuple(section.kind for section in self.sections)

    @property
    def optional_section_kinds(self) -> Tuple[int, ...]:
        return tuple(
            kind for kind in (
                NATIVE_PREFIX_V4_SECTION_AOT,
                NATIVE_PREFIX_V4_SECTION_CYTHON,
            ) if self.section(kind) is not None
        )

    def payload(self, kind: int) -> Optional[bytes]:
        """Return one decoded section payload, if the section is present."""

        section = self.section(kind)
        return None if section is None else section.data

    @property
    def aot_bytes(self) -> Optional[bytes]:
        return self.payload(NATIVE_PREFIX_V4_SECTION_AOT)

    @property
    def cython_bytes(self) -> Optional[bytes]:
        return self.payload(NATIVE_PREFIX_V4_SECTION_CYTHON)

    @property
    def metadata_payloads(self) -> Tuple[Tuple[int, bytes], ...]:
        """Return optional AOT/Cython payloads in canonical section order."""

        return tuple(
            (kind, payload)
            for kind, payload in (
                (NATIVE_PREFIX_V4_SECTION_AOT, self.aot_bytes),
                (NATIVE_PREFIX_V4_SECTION_CYTHON, self.cython_bytes),
            )
            if payload is not None
        )

    @property
    def section_digest(self) -> bytes:
        """Digest the V4 section manifest without including timing metadata."""

        material = json.dumps(
            [section.structural_tuple for section in self.sections],
            separators=(',', ':'),
        ).encode('ascii')
        return _blake(b'pyobfuscator-native-prefix-v4-sections\0' + material)

    def as_fingerprint_fields(self) -> Mapping[str, object]:
        """Return structural fields suitable for a protection fingerprint."""

        sections = tuple(
            {
                'kind': section.kind,
                'name': section.name,
                'flags': section.flags,
                'codec': section.codec,
                'offset': section.offset,
                'raw_size': section.raw_size,
                'packed_size': section.packed_size,
                'raw_digest': section.raw_digest,
                'packed_digest': section.packed_digest,
            }
            for section in self.sections
        )
        return {
            'native_prefix_version': NATIVE_PREFIX_VERSION_V4,
            # Version-neutral names are for current reports.  The established
            # V4-shaped aliases remain fingerprint ABI for older consumers.
            'native_prefix_section_kinds': self.section_kinds,
            'native_prefix_optional_section_kinds': self.optional_section_kinds,
            'native_prefix_section_digest': self.section_digest,
            'native_prefix_sections': sections,
            'native_prefix_v4_section_kinds': self.section_kinds,
            'native_prefix_v4_optional_section_kinds': self.optional_section_kinds,
            'native_prefix_v4_section_digest': self.section_digest,
            'native_prefix_v4_sections': sections,
        }

@dataclass(frozen=True)
class NativePrefixV5Section:
    """One Prefix V5 section, decoded only by build-time parsers.

    V5 section ``data`` is never handed to the generated Python loader for
    non-stage0 sections.  It exists here so packaging can prove that the
    generated raw prefix and Sector/AOT/Cython manifests are mutually bound.
    """

    kind: int
    flags: int
    codec: int
    offset: int
    raw_size: int
    packed_size: int
    cipher_size: int
    raw_digest: bytes
    packed_digest: bytes
    cipher_digest: bytes
    nonce: bytes
    tag: bytes
    data: bytes
    packed_data: bytes
    cipher_data: bytes

    @property
    def name(self) -> str:
        return NATIVE_PREFIX_V4_SECTION_NAMES[self.kind]

    @property
    def encrypted(self) -> bool:
        return self.kind != NATIVE_PREFIX_V4_SECTION_STAGE0

    @property
    def structural_tuple(self) -> Tuple[object, ...]:
        return (
            self.kind, self.flags, self.codec, self.offset,
            self.raw_size, self.packed_size, self.cipher_size,
            self.raw_digest.hex(), self.packed_digest.hex(),
            self.cipher_digest.hex(), self.nonce.hex(), self.tag.hex(),
        )

@dataclass(frozen=True)
class NativePrefixV5:
    """Prefix V5 authenticated section container.

    Unlike V4, all payloads after the clear stage0 bootstrap are encrypted
    independently.  The native gate is the runtime decryptor; this object is
    strictly a build-time validation representation.
    """

    target_code: int
    profile_code: int
    flags: int
    variant_word: int
    marker: bytes
    sections: Tuple[NativePrefixV5Section, ...]
    header_size: int
    total_size: int

    @property
    def target_name(self) -> str:
        for name, values in NATIVE_TARGETS.items():
            if values[0] == self.target_code:
                return name
        raise ValueError('unknown native target code')

    @property
    def profile(self) -> str:
        for name, code in NATIVE_PROFILES.items():
            if code == self.profile_code:
                return name
        raise ValueError('unknown native profile code')

    def section(self, kind: int) -> Optional[NativePrefixV5Section]:
        for section in self.sections:
            if section.kind == kind:
                return section
        return None

    @property
    def section_kinds(self) -> Tuple[int, ...]:
        return tuple(section.kind for section in self.sections)

    @property
    def optional_section_kinds(self) -> Tuple[int, ...]:
        return tuple(
            kind for kind in (
                NATIVE_PREFIX_V4_SECTION_AOT,
                NATIVE_PREFIX_V4_SECTION_CYTHON,
            ) if self.section(kind) is not None
        )

    def payload(self, kind: int) -> Optional[bytes]:
        section = self.section(kind)
        return None if section is None else section.data

    @property
    def aot_bytes(self) -> Optional[bytes]:
        return self.payload(NATIVE_PREFIX_V4_SECTION_AOT)

    @property
    def cython_bytes(self) -> Optional[bytes]:
        return self.payload(NATIVE_PREFIX_V4_SECTION_CYTHON)

    @property
    def section_digest(self) -> bytes:
        material = json.dumps(
            [section.structural_tuple for section in self.sections],
            separators=(',', ':'),
        ).encode('ascii')
        return _blake(b'pyobfuscator-native-prefix-v5-sections\0' + material)

    def as_fingerprint_fields(self) -> Mapping[str, object]:
        sections = tuple(
            {
                'kind': section.kind,
                'name': section.name,
                'flags': section.flags,
                'codec': section.codec,
                'offset': section.offset,
                'raw_size': section.raw_size,
                'packed_size': section.packed_size,
                'raw_digest': section.raw_digest,
                'packed_digest': section.packed_digest,
                'cipher_size': section.cipher_size,
                'cipher_digest': section.cipher_digest,
                'section_aead': section.encrypted,
            }
            for section in self.sections
        )
        # Keep the established V4-shaped field names for historical
        # fingerprint compatibility.  Version-neutral names are the canonical
        # reporting surface and identify this as Prefix V5 through the paired
        # native_prefix_version field.
        return {
            'native_prefix_version': NATIVE_PREFIX_VERSION_V5,
            'native_prefix_section_kinds': self.section_kinds,
            'native_prefix_optional_section_kinds': self.optional_section_kinds,
            'native_prefix_section_digest': self.section_digest,
            'native_prefix_sections': sections,
            'native_prefix_v4_section_kinds': self.section_kinds,
            'native_prefix_v4_optional_section_kinds': self.optional_section_kinds,
            'native_prefix_v4_section_digest': self.section_digest,
            'native_prefix_v4_sections': sections,
        }

@dataclass(frozen=True)
class NativePrefixV6Island:
    """One final, independently encrypted Android V6 native image.

    The caller supplies only opaque function IDs and digests.  Source names,
    routes, tickets, and build paths deliberately have no representation in
    this container format.  Their authenticated bindings remain in Sector
    function records, while the V6 catalog binds those opaque IDs to one image
    section before stage0 issues a lease.
    """

    island_id: bytes
    backend: str
    image: bytes
    function_ids: Tuple[bytes, ...]
    manifest_digest: bytes
    python_abi: Optional[str] = None

    def __post_init__(self) -> None:
        if (
            type(self.island_id) is not bytes or len(self.island_id) != 16 or
            not any(self.island_id) or self.backend not in ('aot', 'cython', 'vm') or
            type(self.image) is not bytes or not self.image or
            not isinstance(self.function_ids, tuple) or not self.function_ids or
            any(type(item) is not bytes or len(item) != 16 for item in self.function_ids) or
            len(set(self.function_ids)) != len(self.function_ids) or
            type(self.manifest_digest) is not bytes or len(self.manifest_digest) != 32
        ):
            raise ValueError('invalid native Prefix V6 island')
        if self.backend in ('aot', 'vm'):
            if self.python_abi is not None:
                raise ValueError('{} Prefix V6 island cannot claim a Python ABI'.format(self.backend))
        elif self.python_abi not in ('cp39', 'cp313'):
            raise ValueError('Cython Prefix V6 island requires a Python ABI')

    @property
    def section_kind(self) -> int:
        return {
            'aot': NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
            'cython': NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND,
            'vm': NATIVE_PREFIX_V6_SECTION_VM_ISLAND,
        }[self.backend]

    @property
    def image_sha256(self) -> bytes:
        return hashlib.sha256(self.image).digest()

    def catalog_entry(self) -> Mapping[str, object]:
        return {
            'backend': self.backend,
            'function_ids': [item.hex() for item in self.function_ids],
            'image_sha256': self.image_sha256.hex(),
            'island_id': self.island_id.hex(),
            'manifest_digest': self.manifest_digest.hex(),
            'python_abi': self.python_abi,
        }

@dataclass(frozen=True)
class NativePrefixV6Section:
    """One decoded Prefix V6 section for build-time validation only."""

    kind: int
    flags: int
    codec: int
    ordinal: int
    offset: int
    raw_size: int
    packed_size: int
    cipher_size: int
    raw_digest: bytes
    packed_digest: bytes
    cipher_digest: bytes
    nonce: bytes
    tag: bytes
    island_id: bytes
    data: bytes
    packed_data: bytes
    cipher_data: bytes

    @property
    def name(self) -> str:
        return NATIVE_PREFIX_V6_SECTION_NAMES[self.kind]

    @property
    def encrypted(self) -> bool:
        return self.kind != NATIVE_PREFIX_V4_SECTION_STAGE0

    @property
    def structural_tuple(self) -> Tuple[object, ...]:
        return (
            self.kind, self.flags, self.codec, self.ordinal, self.offset,
            self.raw_size, self.packed_size, self.cipher_size,
            self.raw_digest.hex(), self.packed_digest.hex(),
            self.cipher_digest.hex(), self.nonce.hex(), self.tag.hex(),
            self.island_id.hex(),
        )

@dataclass(frozen=True)
class NativePrefixV6:
    """Authenticated Prefix V6 container with lazy native image islands."""

    target_code: int
    profile_code: int
    flags: int
    variant_word: int
    marker: bytes
    sections: Tuple[NativePrefixV6Section, ...]
    header_size: int
    total_size: int

    @property
    def target_name(self) -> str:
        for name, values in NATIVE_TARGETS.items():
            if values[0] == self.target_code:
                return name
        raise ValueError('unknown native target code')

    @property
    def profile(self) -> str:
        for name, code in NATIVE_PROFILES.items():
            if code == self.profile_code:
                return name
        raise ValueError('unknown native profile code')

    def section(self, ordinal: int) -> Optional[NativePrefixV6Section]:
        for section in self.sections:
            if section.ordinal == ordinal:
                return section
        return None

    def sections_by_kind(self, kind: int) -> Tuple[NativePrefixV6Section, ...]:
        return tuple(section for section in self.sections if section.kind == kind)

    @property
    def stage0(self) -> bytes:
        return self.sections[0].data

    @property
    def main_reader(self) -> bytes:
        return self.sections[1].data

    @property
    def sector_graph(self) -> bytes:
        return self.sections[2].data

    @property
    def island_catalog(self) -> bytes:
        return self.sections[3].data

    @property
    def island_sections(self) -> Tuple[NativePrefixV6Section, ...]:
        return tuple(section for section in self.sections if section.kind in NATIVE_PREFIX_V6_ISLAND_SECTIONS)

    @property
    def section_digest(self) -> bytes:
        material = json.dumps(
            [section.structural_tuple for section in self.sections],
            separators=(',', ':'),
        ).encode('ascii')
        return _blake(b'pyobfuscator-native-prefix-v6-sections\0' + material)

    def as_fingerprint_fields(self) -> Mapping[str, object]:
        sections = tuple(
            {
                'kind': section.kind,
                'name': section.name,
                'flags': section.flags,
                'codec': section.codec,
                'ordinal': section.ordinal,
                'offset': section.offset,
                'raw_size': section.raw_size,
                'packed_size': section.packed_size,
                'cipher_size': section.cipher_size,
                'raw_digest': section.raw_digest,
                'packed_digest': section.packed_digest,
                'cipher_digest': section.cipher_digest,
                'nonce': section.nonce,
                'tag': section.tag,
                'island_id': section.island_id.hex(),
                'section_aead': section.encrypted,
            }
            for section in self.sections
        )
        return {
            'native_prefix_version': NATIVE_PREFIX_VERSION_V6,
            'native_prefix_section_count': len(self.sections),
            'native_prefix_section_digest': self.section_digest,
            'native_prefix_sections': sections,
            'native_prefix_v6_section_count': len(self.sections),
            'native_prefix_v6_section_digest': self.section_digest,
            'native_prefix_v6_sections': sections,
        }

def build_native_prefix_v6_catalog(
    islands: Sequence[NativePrefixV6Island],
) -> bytes:
    """Build the strict binary, deterministic ``PYOISL1`` catalog."""

    islands = tuple(islands)
    ordered = tuple(sorted(
        islands,
        key=lambda item: (item.section_kind, item.island_id),
    ))
    if islands != ordered:
        raise ValueError('native Prefix V6 islands must use canonical order')
    if len({item.island_id for item in islands}) != len(islands):
        raise ValueError('native Prefix V6 island IDs must be unique')
    if any(item.function_ids != tuple(sorted(item.function_ids)) for item in islands):
        raise ValueError('native Prefix V6 function IDs must use canonical order')
    function_ids = tuple(
        function_id for island in islands for function_id in island.function_ids
    )
    if len(set(function_ids)) != len(function_ids):
        raise ValueError('native Prefix V6 function IDs must be globally unique')
    if len(islands) > NATIVE_PREFIX_V6_MAX_SECTIONS - 4:
        raise ValueError('native Prefix V6 catalog island count exceeds the hard limit')
    entries_offset = NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE
    functions_offset = entries_offset + (
        len(islands) * NATIVE_PREFIX_V6_CATALOG_ENTRY_SIZE
    )
    total_size = functions_offset + (
        len(function_ids) * NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE
    )
    if total_size > 0xFFFFFFFF:
        raise ValueError('native Prefix V6 catalog is too large')
    header = NATIVE_PREFIX_V6_CATALOG_MAGIC + struct.pack(
        _NATIVE_PREFIX_V6_CATALOG_HEADER_FORMAT,
        NATIVE_PREFIX_V6_CATALOG_VERSION,
        NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE,
        NATIVE_PREFIX_V6_CATALOG_ENTRY_SIZE,
        NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE,
        len(islands),
        len(function_ids),
        entries_offset,
        functions_offset,
        total_size,
        0,
    )
    entries = bytearray()
    function_start = 0
    for index, island in enumerate(islands):
        backend_code = {
            'aot': NATIVE_PREFIX_V6_CATALOG_BACKEND_AOT,
            'cython': NATIVE_PREFIX_V6_CATALOG_BACKEND_CYTHON,
            'vm': NATIVE_PREFIX_V6_CATALOG_BACKEND_VM,
        }[island.backend]
        abi_code = {
            None: NATIVE_PREFIX_V6_CATALOG_ABI_NONE,
            'cp39': NATIVE_PREFIX_V6_CATALOG_ABI_CP39,
            'cp313': NATIVE_PREFIX_V6_CATALOG_ABI_CP313,
        }[island.python_abi]
        entries.extend(struct.pack(
            _NATIVE_PREFIX_V6_CATALOG_ENTRY_FORMAT,
            backend_code,
            abi_code,
            0,
            index + 4,
            function_start,
            len(island.function_ids),
            island.island_id,
            island.manifest_digest,
            island.image_sha256,
        ))
        function_start += len(island.function_ids)
    return header + bytes(entries) + b''.join(function_ids)

def parse_native_prefix_v6_catalog(payload: bytes) -> Tuple[Mapping[str, object], ...]:
    """Parse the fixed binary catalog without accepting extensible fields."""

    if (
        not isinstance(payload, bytes) or
        len(payload) < NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE or
        not payload.startswith(NATIVE_PREFIX_V6_CATALOG_MAGIC)
    ):
        raise ValueError('invalid native Prefix V6 island catalog')
    try:
        (
            version, header_size, entry_size, function_id_size,
            island_count, function_count, entries_offset, functions_offset,
            total_size, reserved,
        ) = struct.unpack(
            _NATIVE_PREFIX_V6_CATALOG_HEADER_FORMAT,
            payload[
                len(NATIVE_PREFIX_V6_CATALOG_MAGIC):
                NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE
            ],
        )
    except struct.error:
        raise ValueError('invalid native Prefix V6 island catalog header') from None
    expected_functions_offset = (
        NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE +
        island_count * NATIVE_PREFIX_V6_CATALOG_ENTRY_SIZE
    )
    expected_total_size = (
        expected_functions_offset +
        function_count * NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE
    )
    if (
        version != NATIVE_PREFIX_V6_CATALOG_VERSION or
        header_size != NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE or
        entry_size != NATIVE_PREFIX_V6_CATALOG_ENTRY_SIZE or
        function_id_size != NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE or
        island_count > NATIVE_PREFIX_V6_MAX_SECTIONS - 4 or
        entries_offset != NATIVE_PREFIX_V6_CATALOG_HEADER_SIZE or
        functions_offset != expected_functions_offset or
        total_size != expected_total_size or total_size != len(payload) or
        reserved != 0
    ):
        raise ValueError('invalid native Prefix V6 island catalog schema')
    entries = []
    previous = None
    all_functions = set()
    seen_islands = set()
    expected_function_start = 0
    for index in range(island_count):
        entry_offset = entries_offset + index * entry_size
        try:
            (
                backend_code, abi_code, entry_reserved, section_ordinal,
                function_start, entry_function_count, island_id,
                manifest_digest, image_digest,
            ) = struct.unpack(
                _NATIVE_PREFIX_V6_CATALOG_ENTRY_FORMAT,
                payload[entry_offset:entry_offset + entry_size],
            )
        except struct.error:
            raise ValueError('invalid native Prefix V6 island catalog entry') from None
        backend = {
            NATIVE_PREFIX_V6_CATALOG_BACKEND_AOT: 'aot',
            NATIVE_PREFIX_V6_CATALOG_BACKEND_CYTHON: 'cython',
            NATIVE_PREFIX_V6_CATALOG_BACKEND_VM: 'vm',
        }.get(backend_code)
        abi = {
            NATIVE_PREFIX_V6_CATALOG_ABI_NONE: None,
            NATIVE_PREFIX_V6_CATALOG_ABI_CP39: 'cp39',
            NATIVE_PREFIX_V6_CATALOG_ABI_CP313: 'cp313',
        }.get(abi_code, False)
        if (
            backend is None or abi is False or entry_reserved != 0 or
            section_ordinal != index + 4 or not entry_function_count or
            function_start != expected_function_start or
            entry_function_count > function_count - function_start or
            (backend in ('aot', 'vm') and abi is not None) or
            (backend == 'cython' and abi not in ('cp39', 'cp313')) or
            not any(island_id) or island_id in seen_islands
        ):
            raise ValueError('invalid native Prefix V6 island catalog value')
        function_offset = functions_offset + (
            function_start * NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE
        )
        function_end = function_offset + (
            entry_function_count * NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE
        )
        function_ids = tuple(
            payload[offset:offset + NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE]
            for offset in range(
                function_offset, function_end,
                NATIVE_PREFIX_V6_CATALOG_FUNCTION_ID_SIZE,
            )
        )
        if (
            function_ids != tuple(sorted(function_ids)) or
            len(set(function_ids)) != len(function_ids) or
            any(value in all_functions for value in function_ids)
        ):
            raise ValueError('invalid native Prefix V6 island catalog identity')
        kind = {
            'aot': NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
            'cython': NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND,
            'vm': NATIVE_PREFIX_V6_SECTION_VM_ISLAND,
        }[backend]
        sort_key = (kind, island_id)
        if previous is not None and sort_key <= previous:
            raise ValueError('native Prefix V6 island catalog is not canonical')
        previous = sort_key
        seen_islands.add(island_id)
        all_functions.update(function_ids)
        expected_function_start += entry_function_count
        entries.append({
            'backend': backend,
            'function_ids': function_ids,
            'image_sha256': image_digest,
            'island_id': island_id,
            'manifest_digest': manifest_digest,
            'python_abi': abi,
            'section_ordinal': section_ordinal,
        })
    if expected_function_start != function_count:
        raise ValueError('invalid native Prefix V6 island catalog function table')
    return tuple(entries)

@dataclass(frozen=True)
class NativeMetadataNote:
    """Unified representation of an Android AOT or Cython metadata note."""

    kind: str
    magic: bytes
    api_level: int
    manifest_digest: bytes
    legacy: bool = False

    @property
    def metadata_kind(self) -> str:
        return self.kind

    @property
    def manifest_sha256(self) -> str:
        return self.manifest_digest.hex()

    def as_dict(self) -> Mapping[str, object]:
        return {
            'kind': self.kind,
            'magic': self.magic.decode('ascii', errors='strict').rstrip('\0'),
            'api_level': self.api_level,
            'manifest_sha256': self.manifest_sha256,
            'legacy': self.legacy,
        }

@dataclass(frozen=True)
class NativeSectorStructuralFingerprint:
    """Authenticated-layout-independent facts from an SGR3 graph.

    This parser intentionally does not decrypt catalog names or record data.
    It validates the bounded physical record layout and hashes the complete
    sealed records, which makes kind-3 and kind-4 metadata changes visible to
    build-budget comparisons without exposing metadata contents.
    """

    version: int
    target_code: int
    profile_code: int
    layout_tag: int
    record_count: int
    catalog_shards: int
    module_records: int
    resource_records: int
    function_records: int
    aot_metadata_records: int
    cython_metadata_records: int
    record_digest: bytes
    module_digest: Optional[bytes]
    resource_digest: Optional[bytes]
    function_digest: Optional[bytes]
    aot_metadata_digest: Optional[bytes]
    cython_metadata_digest: Optional[bytes]

    @property
    def metadata_records(self) -> int:
        return self.aot_metadata_records + self.cython_metadata_records

    @property
    def metadata_digest(self) -> Optional[bytes]:
        if not self.metadata_records:
            return None
        return _native_sector_kind_digest(
            ((SECTOR_KIND_AOT_METADATA, self.aot_metadata_digest),
             (SECTOR_KIND_CYTHON_METADATA, self.cython_metadata_digest)),
        )

    @property
    def kind_counts(self) -> Tuple[Tuple[int, int], ...]:
        return (
            (SECTOR_KIND_MODULE, self.module_records),
            (SECTOR_KIND_RESOURCE, self.resource_records),
            (SECTOR_KIND_FUNCTION, self.function_records),
            (SECTOR_KIND_AOT_METADATA, self.aot_metadata_records),
            (SECTOR_KIND_CYTHON_METADATA, self.cython_metadata_records),
        )

    @property
    def kind_digests(self) -> Tuple[Tuple[int, Optional[bytes]], ...]:
        return (
            (SECTOR_KIND_MODULE, self.module_digest),
            (SECTOR_KIND_RESOURCE, self.resource_digest),
            (SECTOR_KIND_FUNCTION, self.function_digest),
            (SECTOR_KIND_AOT_METADATA, self.aot_metadata_digest),
            (SECTOR_KIND_CYTHON_METADATA, self.cython_metadata_digest),
        )

    def as_fingerprint_fields(self) -> Mapping[str, object]:
        return {
            'native_sector_version': self.version,
            'native_sector_records': self.record_count,
            'native_catalog_shards': self.catalog_shards,
            'native_layout_tag': self.layout_tag,
            'native_module_records': self.module_records,
            'native_resource_records': self.resource_records,
            'native_function_records': self.function_records,
            'native_aot_metadata_records': self.aot_metadata_records,
            'native_cython_metadata_records': self.cython_metadata_records,
            'native_metadata_records': self.metadata_records,
            'native_sector_record_digest': self.record_digest,
            'native_sector_metadata_digest': self.metadata_digest,
            'native_sector_kind_counts': self.kind_counts,
            'native_sector_kind_digests': self.kind_digests,
            'native_aot_metadata_digest': self.aot_metadata_digest,
            'native_cython_metadata_digest': self.cython_metadata_digest,
        }

@dataclass(frozen=True)
class NativePrefixV4SectorLinkage:
    """Validated relationship between one Prefix V4/V5 and its Sector Graph.

    The historical class name is retained because it is part of the packaging
    report surface.  V5 has the same Sector relationship, but its non-stage0
    sections are independently encrypted before the native gate stages them.
    """

    prefix: Union[NativePrefixV4, NativePrefixV5]
    sector: NativeSectorStructuralFingerprint
    aot_note: Optional[NativeMetadataNote]
    cython_note: Optional[NativeMetadataNote]

    @property
    def metadata_notes(self) -> Tuple[Tuple[str, NativeMetadataNote], ...]:
        return tuple(
            (kind, note)
            for kind, note in (
                (NATIVE_METADATA_KIND_AOT, self.aot_note),
                (NATIVE_METADATA_KIND_CYTHON, self.cython_note),
            )
            if note is not None
        )

    @property
    def aot_metadata(self) -> Optional[NativeMetadataNote]:
        return self.aot_note

    @property
    def cython_metadata(self) -> Optional[NativeMetadataNote]:
        return self.cython_note

    def as_fingerprint_fields(self) -> Mapping[str, object]:
        return {
            'native_prefix_v4_section_kinds': self.prefix.section_kinds,
            'native_prefix_v4_section_digest': self.prefix.section_digest,
            'native_sector_target_code': self.sector.target_code,
            'native_sector_profile_code': self.sector.profile_code,
            'native_sector_layout_tag': self.sector.layout_tag,
            'native_aot_metadata_records': self.sector.aot_metadata_records,
            'native_cython_metadata_records': self.sector.cython_metadata_records,
            'native_aot_metadata_note': (
                self.aot_note.as_dict() if self.aot_note is not None else None
            ),
            'native_cython_metadata_note': (
                self.cython_note.as_dict()
                if self.cython_note is not None else None
            ),
        }

def _native_sector_kind_digest(
    items: Iterable[Tuple[int, Optional[bytes]]],
) -> bytes:
    """Combine ordered per-kind record digests into one BLAKE2s value."""

    material = bytearray(b'pyobfuscator-native-sector-kind-digest-v1\0')
    count = 0
    for kind, digest in items:
        if digest is None:
            continue
        if type(kind) is not int or kind < 0 or kind > 255:
            raise ValueError('invalid native Sector Graph digest kind')
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError('invalid native Sector Graph record digest')
        material.extend(bytes((kind,)))
        material.extend(digest)
        count += 1
    if not count:
        raise ValueError('native Sector Graph digest requires at least one item')
    return _blake(bytes(material))

def _native_sector_record_collection_digest(
    kind: int,
    digests: Sequence[bytes],
) -> Optional[bytes]:
    if not digests:
        return None
    material = bytearray(
        b'pyobfuscator-native-sector-records-v1\0' +
        bytes((kind,)) + _u32(len(digests))
    )
    for digest in digests:
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError('invalid native Sector Graph record digest')
        material.extend(digest)
    return _blake(bytes(material))

def _native_sector_record_fields(
    header: bytes,
    record_layout: int,
) -> Tuple[int, int, int, bytes, bytes, int, bytes]:
    """Decode one SGR3 record header into its logical field order."""

    if len(header) != SGR_RECORD_HEADER_SIZE:
        raise ValueError('invalid native Sector Graph record header')
    if record_layout == 0:
        kind, flags = header[0], header[1]
        epoch = int.from_bytes(header[2:10], 'big')
        route = header[10:26]
        nonce = header[26:50]
        cipher_size = int.from_bytes(header[50:58], 'big')
        tag = header[58:74]
    elif record_layout == 1:
        route = header[0:16]
        epoch = int.from_bytes(header[16:24], 'big')
        kind, flags = header[24], header[25]
        nonce = header[26:50]
        tag = header[50:66]
        cipher_size = int.from_bytes(header[66:74], 'big')
    elif record_layout == 2:
        nonce = header[0:24]
        kind, flags = header[24], header[25]
        route = header[26:42]
        cipher_size = int.from_bytes(header[42:50], 'big')
        epoch = int.from_bytes(header[50:58], 'big')
        tag = header[58:74]
    elif record_layout == 3:
        kind, flags = header[0], header[1]
        route = header[2:18]
        tag = header[18:34]
        cipher_size = int.from_bytes(header[34:42], 'big')
        nonce = header[42:66]
        epoch = int.from_bytes(header[66:74], 'big')
    else:
        raise ValueError('invalid native Sector Graph record layout')
    return kind, flags, epoch, route, nonce, cipher_size, tag

def _native_sector_record_fields_v4(
    header: bytes,
) -> Tuple[int, int, int, int, int, bytes, bytes, int, int, bytes, bytes]:
    """Decode the canonical SGR4 record header.

    SGR4 deliberately does not reuse the variant-selected SGR3 physical
    layouts: codec and raw-content commitments need one unambiguous layout for
    the native decoder before a record is ever handed to a business runtime.
    """

    if len(header) != SGR4_RECORD_HEADER_SIZE:
        raise ValueError('invalid native Sector Graph v4 record header')
    kind, flags, codec, reserved = header[:4]
    epoch = int.from_bytes(header[4:12], 'big')
    route = header[12:28]
    nonce = header[28:52]
    raw_size = int.from_bytes(header[52:60], 'big')
    packed_size = int.from_bytes(header[60:68], 'big')
    raw_sha256 = header[68:100]
    tag = header[100:116]
    return (
        kind, flags, codec, reserved, epoch, route, nonce,
        raw_size, packed_size, raw_sha256, tag,
    )

def _native_sector_version_fields(version: int) -> Tuple[bytes, int, int, bytes]:
    if version == SGR3_VERSION:
        return SGR3_MAGIC, SGR3_RECORD_HEADER_SIZE, 0, b'pyobfuscator-sgr3-root\0'
    if version == SGR4_VERSION:
        return SGR4_MAGIC, SGR4_RECORD_HEADER_SIZE, 1, b'pyobfuscator-sgr4-root\0'
    raise ValueError('unsupported native Sector Graph version')

def _is_native_sector_graph(sector_bytes: bytes) -> bool:
    return isinstance(sector_bytes, bytes) and sector_bytes.startswith((
        SGR3_MAGIC, SGR4_MAGIC,
    ))

def _valid_native_sector_kind_flags(kind: int, flags: int) -> bool:
    if kind in (SECTOR_KIND_MODULE, SECTOR_KIND_RESOURCE):
        return flags & ~3 == 0
    if kind in (
        SECTOR_KIND_FUNCTION,
        SECTOR_KIND_AOT_METADATA,
        SECTOR_KIND_CYTHON_METADATA,
    ):
        return flags == 0
    return False

def parse_native_sector_structure(
    sector_bytes: bytes,
) -> NativeSectorStructuralFingerprint:
    """Validate bounded SGR3/SGR4 structure and return record fingerprints.

    The parser does not receive the project token and therefore does not open
    catalog shards or records. It validates the same physical bounds and kind
    rules as the native reader, then fingerprints canonical logical record
    fields so generated record-layout permutations compare consistently.
    """

    if not isinstance(sector_bytes, bytes):
        raise TypeError('native Sector Graph input must be bytes')
    size = len(sector_bytes)
    if (
        size < SGR_HEADER_SIZE or size > SGR_MAX_SIZE or
        not _is_native_sector_graph(sector_bytes)
    ):
        raise ValueError('invalid native Sector Graph header')
    version, target_code, profile_code, layout_tag = sector_bytes[8:12]
    record_count = int.from_bytes(sector_bytes[28:32], 'big')
    shard_count = int.from_bytes(sector_bytes[32:36], 'big')
    catalog_size = int.from_bytes(sector_bytes[52:60], 'big')
    descriptor_size = int.from_bytes(sector_bytes[60:64], 'big')
    try:
        magic, record_header_size, _record_format, _root_domain = (
            _native_sector_version_fields(version)
        )
    except ValueError:
        raise ValueError('invalid native Sector Graph metadata') from None
    if (
        sector_bytes[:len(magic)] != magic or
        target_code not in {values[0] for values in NATIVE_TARGETS.values()} or
        profile_code not in set(NATIVE_PROFILES.values()) or
        layout_tag & 0xC0 or
        not record_count or record_count > SGR_MAX_RECORDS or
        not shard_count or shard_count > SGR_MAX_CATALOG_SHARDS or
        shard_count > record_count or
        descriptor_size != shard_count * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE or
        descriptor_size > size - SGR_HEADER_SIZE or
        catalog_size > size - SGR_HEADER_SIZE - descriptor_size
    ):
        raise ValueError('invalid native Sector Graph metadata')
    catalog_start = SGR_HEADER_SIZE + descriptor_size
    catalog_end = catalog_start + catalog_size
    shard_ranges = []
    catalog_entries = 0
    catalog_bytes = 0
    for slot in range(shard_count):
        start = SGR_HEADER_SIZE + slot * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE
        descriptor = sector_bytes[start:start + SGR_CATALOG_SHARD_DESCRIPTOR_SIZE]
        if len(descriptor) != SGR_CATALOG_SHARD_DESCRIPTOR_SIZE:
            raise ValueError('truncated native Sector Graph shard descriptor')
        shard_index = int.from_bytes(descriptor[0:4], 'big')
        entry_count = int.from_bytes(descriptor[4:8], 'big')
        cipher_offset = int.from_bytes(descriptor[8:16], 'big')
        cipher_size = int.from_bytes(descriptor[16:24], 'big')
        cipher_end = cipher_offset + cipher_size
        if (
            shard_index != slot or not entry_count or
            entry_count > record_count or cipher_size < 12 or
            cipher_offset < catalog_start or cipher_offset > catalog_end or
            cipher_end > catalog_end
        ):
            raise ValueError('invalid native Sector Graph shard descriptor')
        catalog_entries += entry_count
        catalog_bytes += cipher_size
        shard_ranges.append((cipher_offset, cipher_end))
    if catalog_entries != record_count or catalog_bytes != catalog_size:
        raise ValueError('invalid native Sector Graph catalog totals')
    cursor = catalog_start
    for start, end in sorted(shard_ranges):
        if start != cursor:
            raise ValueError('invalid native Sector Graph catalog layout')
        cursor = end
    if cursor != catalog_end:
        raise ValueError('invalid native Sector Graph catalog layout')

    record_layout = (layout_tag >> 2) & 0x3
    kind_record_digests = {kind: [] for kind in range(5)}
    all_record_digests = []
    routes = set()
    cursor = catalog_end
    for index in range(record_count):
        if cursor > size or size - cursor < record_header_size:
            raise ValueError('truncated native Sector Graph record header')
        header = sector_bytes[cursor:cursor + record_header_size]
        if version == SGR3_VERSION:
            kind, flags, epoch, route, nonce, cipher_size, tag = (
                _native_sector_record_fields(header, record_layout)
            )
            metadata = b''
        else:
            (
                kind, flags, codec, reserved, epoch, route, nonce,
                raw_size, cipher_size, raw_sha256, tag,
            ) = _native_sector_record_fields_v4(header)
            if (
                reserved != 0 or codec not in (
                    CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA,
                ) or
                raw_size > SGR_MAX_SIZE or not raw_sha256
            ):
                raise ValueError('invalid native Sector Graph v4 record metadata')
            metadata = bytes((codec,)) + _u64(raw_size) + raw_sha256
        cipher_start = cursor + record_header_size
        cipher_end = cipher_start + cipher_size
        if (
            not _valid_native_sector_kind_flags(kind, flags) or
            route in routes or cipher_size <= 0 or cipher_end > size
        ):
            raise ValueError('invalid native Sector Graph record')
        routes.add(route)
        cipher = sector_bytes[cipher_start:cipher_end]
        record_domain = (
            b'pyobfuscator-native-sector-record-v1\0'
            if version == SGR3_VERSION else
            b'pyobfuscator-native-sector-record-v4\0'
        )
        logical_record = (
            record_domain + _u32(index) +
            bytes((kind, flags)) + _u64(epoch) + route + nonce +
            metadata + _u64(cipher_size) + tag + cipher
        )
        digest = _blake(logical_record)
        all_record_digests.append(digest)
        kind_record_digests[kind].append(digest)
        cursor = cipher_end
    if cursor != size:
        raise ValueError('native Sector Graph contains trailing data')

    kind_digests = {
        kind: _native_sector_record_collection_digest(kind, digests)
        for kind, digests in kind_record_digests.items()
    }
    return NativeSectorStructuralFingerprint(
        version=version,
        target_code=target_code,
        profile_code=profile_code,
        layout_tag=layout_tag,
        record_count=record_count,
        catalog_shards=shard_count,
        module_records=len(kind_record_digests[SECTOR_KIND_MODULE]),
        resource_records=len(kind_record_digests[SECTOR_KIND_RESOURCE]),
        function_records=len(kind_record_digests[SECTOR_KIND_FUNCTION]),
        aot_metadata_records=len(kind_record_digests[SECTOR_KIND_AOT_METADATA]),
        cython_metadata_records=len(kind_record_digests[SECTOR_KIND_CYTHON_METADATA]),
        record_digest=_native_sector_kind_digest(
            (kind, kind_digests[kind]) for kind in range(5)
        ),
        module_digest=kind_digests[SECTOR_KIND_MODULE],
        resource_digest=kind_digests[SECTOR_KIND_RESOURCE],
        function_digest=kind_digests[SECTOR_KIND_FUNCTION],
        aot_metadata_digest=kind_digests[SECTOR_KIND_AOT_METADATA],
        cython_metadata_digest=kind_digests[SECTOR_KIND_CYTHON_METADATA],
    )

@dataclass(frozen=True)
class LlvmToolchain:

    compiler: Path
    compiler_sha256: str
    version_text: str
    targets: Tuple[str, ...]
    target_flags: Tuple[str, ...]
    pass_flags: Tuple[str, ...]
    fingerprint: str

def _native_variant_word(target: NativeTarget, profile: str, seed: int,
                         variant_id: Optional[str]) -> int:
    label = (
        b'pyobfuscator-native-variant-v2\0' +
        target.name.encode('ascii') + b'\0' + profile.encode('ascii') + b'\0' +
        str(int(seed)).encode('ascii') + b'\0' +
        ('' if variant_id is None else str(variant_id)).encode('utf-8')
    )
    value = int.from_bytes(_blake(label, size=4), 'big')
    return value or 1

def _native_variant(target: NativeTarget, profile: str, seed: int,
                    variant_id: Optional[str]) -> NativeVariant:

    word = _native_variant_word(target, profile, seed, variant_id)
    seed_bytes = _blake(
        b'pyobfuscator-native-dialects-v1\0' + _u32(word) +
        target.name.encode('ascii') + b'\0' + profile.encode('ascii'),
        size=32,
    )
    stream = iter(seed_bytes)
    if profile == 'adaptive':
        bounds = (2, 2, 2, 2, 2, 2, 2)
    else:
        bounds = (4, 4, 4, 4, 4, 4, 4)
    values = [next(stream) % bound for bound in bounds]
    if profile == 'maximum' and values[1] == values[5]:

        values[1] = (values[1] + 1) % bounds[1]
    constants = tuple(
        int.from_bytes(seed_bytes[offset:offset + 4], 'big') or (offset + 1)
        for offset in range(4, 20, 4)
    )
    return NativeVariant(
        word=word,
        key_dialect=values[0],
        ratchet_dialect=values[1],
        catalog_layout=values[2],
        record_layout=values[3],
        lookup_dialect=values[4],
        stage0_dialect=values[5],
        witness_family=values[6],
        witness_a=constants[0],
        witness_b=constants[1],
        witness_c=constants[2],
        witness_d=constants[3],
    )

def derive_native_variant(target: NativeTarget, profile: str, seed: int,
                          variant_id: Optional[str] = None) -> NativeVariant:

    if not isinstance(target, NativeTarget):
        raise TypeError('target must be a NativeTarget')
    if profile not in NATIVE_PROFILES:
        raise ValueError('unknown native profile')
    return _native_variant(target, profile, int(seed), variant_id)

def _variant_config_source(variant: NativeVariant) -> str:

    values = {
        'PYO_VARIANT_WORD': variant.word,
        'PYO_VARIANT_KEY_DIALECT': variant.key_dialect,
        'PYO_VARIANT_RATCHET_DIALECT': variant.ratchet_dialect,
        'PYO_VARIANT_CATALOG_LAYOUT': variant.catalog_layout,
        'PYO_VARIANT_RECORD_LAYOUT': variant.record_layout,
        'PYO_VARIANT_LOOKUP_DIALECT': variant.lookup_dialect,
        'PYO_VARIANT_STAGE0_DIALECT': variant.stage0_dialect,
        'PYO_VARIANT_WITNESS_FAMILY': variant.witness_family,
        'PYO_VARIANT_WITNESS_A': variant.witness_a,
        'PYO_VARIANT_WITNESS_B': variant.witness_b,
        'PYO_VARIANT_WITNESS_C': variant.witness_c,
        'PYO_VARIANT_WITNESS_D': variant.witness_d,
        'PYO_VARIANT_LAYOUT_TAG': variant.layout_tag,
    }
    lines = [
        '#ifndef PYO_VARIANT_CONFIG_H',
        '#define PYO_VARIANT_CONFIG_H',
        '/* Generated during this build; never written to the source tree. */',
    ]
    for name, value in values.items():
        lines.append('#define {} 0x{:08X}u'.format(name, int(value) & 0xFFFFFFFF))
    lines.extend(('#endif', ''))
    return '\n'.join(lines)

def _variant_ops_source(variant: NativeVariant) -> str:

    family = int(variant.witness_family)
    body = {
        0: (
            'return rotl32((value ^ PYO_VARIANT_WITNESS_A) + '
            '(salt ^ PYO_VARIANT_WITNESS_B), '
            '(PYO_VARIANT_WITNESS_C ^ salt) & 31u) ^ PYO_VARIANT_WITNESS_D;'
        ),
        1: (
            'uint32_t state = value + PYO_VARIANT_WITNESS_A;\n'
            '    state ^= rotl32(salt ^ PYO_VARIANT_WITNESS_B, 7u);\n'
            '    return rotl32(state, (PYO_VARIANT_WITNESS_C >> 27u) & 31u) '
            '+ PYO_VARIANT_WITNESS_D;'
        ),
        2: (
            'uint32_t state = value ^ rotl32(salt + PYO_VARIANT_WITNESS_A, 11u);\n'
            '    state *= (PYO_VARIANT_WITNESS_B | 1u);\n'
            '    return rotl32(state ^ PYO_VARIANT_WITNESS_C, 13u) '
            '^ PYO_VARIANT_WITNESS_D;'
        ),
        3: (
            'uint32_t state = value + rotl32(salt ^ PYO_VARIANT_WITNESS_A, 3u);\n'
            '    state ^= state >> 15u;\n'
            '    state *= (PYO_VARIANT_WITNESS_B | 1u);\n'
            '    return rotl32(state ^ PYO_VARIANT_WITNESS_C, 9u) '
            '+ PYO_VARIANT_WITNESS_D;'
        ),
    }[family]
    return '''#include "pyo_variant.h"

static uint32_t rotl32(uint32_t value, unsigned int amount)
{
    amount &= 31u;
    return (value << amount) | (value >> ((32u - amount) & 31u));
}

uint32_t pyo_variant_witness(uint32_t value, uint32_t salt)
{
    %s
}
''' % body

def _rotl_word(value: int, amount: int) -> int:
    value &= 0xFFFFFFFF
    amount &= 31
    return ((value << amount) | (value >> ((32 - amount) & 31))) & 0xFFFFFFFF

def _variant_witness(variant: NativeVariant, value: int, salt: int) -> int:

    value &= 0xFFFFFFFF
    salt &= 0xFFFFFFFF
    if variant.witness_family == 0:
        return _rotl_word(
            ((value ^ variant.witness_a) + (salt ^ variant.witness_b)) & 0xFFFFFFFF,
            (variant.witness_c ^ salt) & 31,
        ) ^ variant.witness_d
    if variant.witness_family == 1:
        state = (value + variant.witness_a) & 0xFFFFFFFF
        state ^= _rotl_word(salt ^ variant.witness_b, 7)
        return (_rotl_word(state, (variant.witness_c >> 27) & 31) +
                variant.witness_d) & 0xFFFFFFFF
    if variant.witness_family == 2:
        state = (value ^ _rotl_word(salt + variant.witness_a, 11)) & 0xFFFFFFFF
        state = (state * ((variant.witness_b | 1) & 0xFFFFFFFF)) & 0xFFFFFFFF
        return _rotl_word(state ^ variant.witness_c, 13) ^ variant.witness_d
    state = (value + _rotl_word(salt ^ variant.witness_a, 3)) & 0xFFFFFFFF
    state ^= (state >> 15)
    state = (state * ((variant.witness_b | 1) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return _rotl_word(state ^ variant.witness_c, 9) + variant.witness_d & 0xFFFFFFFF

def _stage0_key(project_token: bytes, target: int, profile: int,
                marker: bytes, variant: NativeVariant) -> bytes:
    witness = _u32(_variant_witness(
        variant, variant.word,
        0x53544730 ^ (int(target) << 8) ^ int(profile),
    ))
    if variant.stage0_dialect & 1:
        material = (
            b'pyobfuscator-stage0-main\0' + witness + bytes((target, profile)) +
            marker + _u32(variant.word)
        )
    else:
        material = (
            b'pyobfuscator-stage0-main\0' + bytes((target, profile)) + marker +
            witness + _u32(variant.word)
        )
    return _blake(material, key=project_token)

def _stage0_ad(target: int, profile: int, marker: bytes,
               variant: NativeVariant) -> bytes:
    output = bytearray(
        b'pyobfuscator-stage0-main-ad\0' + bytes((target, profile)) + marker +
        _u32(variant.word)
    )
    witness = _u32(_variant_witness(
        variant, variant.word,
        0x41443030 ^ (int(target) << 8) ^ int(profile),
    ))
    if variant.stage0_dialect & 2:
        for offset, value in enumerate(witness):
            output[46 + offset] ^= value
    else:
        output[28] ^= witness[0]
        output[29] ^= witness[1]
        output[30] ^= witness[2]
        output[45] ^= witness[3]
    return bytes(output)

def resolve_native_target(value: str) -> NativeTarget:
    try:
        code, suffix, platform, filename = NATIVE_TARGETS[value]
    except KeyError:
        raise ValueError(
            "unknown native target {!r}; choose win-x64-abi3, android-arm64-api24, or android-x86_64-api24".format(value)
        ) from None
    return NativeTarget(value, code, suffix, platform, filename)

def _route_salt(route: bytes, epoch: int, domain: int) -> int:
    if len(route) != 16:
        raise ValueError('native route must contain 16 bytes')
    return (
        int(domain) ^ int(epoch) ^
        (route[0] << 24) ^ (route[5] << 16) ^ (route[10] << 8) ^ route[15]
    ) & 0xFFFFFFFF

def _dialect_parts(dialect: int, first: bytes, second: bytes,
                   third: bytes) -> bytes:

    if dialect == 0:
        return first + second + third
    if dialect == 1:
        return third + first + second
    if dialect == 2:
        return second + third + first
    return first + third + second

def _master(token: bytes, target: int, profile: int, marker: bytes,
            variant: NativeVariant) -> bytes:
    witness = _u32(_variant_witness(
        variant, variant.word,
        0x53475232 ^ (int(target) << 8) ^ int(profile),
    ))
    return _blake(
        b"pyobfuscator-sgr3-master\0" + _dialect_parts(
            variant.key_dialect, bytes((target, profile)), marker, witness,
        ),
        key=token,
    )

def _record_key(master: bytes, route: bytes, epoch: int,
                variant: NativeVariant) -> bytes:
    epoch_bytes = _u64(epoch)
    witness = _u32(_variant_witness(
        variant, variant.word, _route_salt(route, epoch, 0x524B4559),
    ))
    return _blake(
        b"record\0" + _dialect_parts(
            variant.key_dialect, route, epoch_bytes, witness,
        ),
        key=master,
    )

def _record_ad(kind: int, flags: int, route: bytes, epoch: int,
               variant: NativeVariant) -> bytes:
    epoch_bytes = _u64(epoch)
    witness = _u32(_variant_witness(
        variant,
        variant.word,
        _route_salt(route, epoch, 0x52414430 ^ int(kind) ^ (int(flags) << 8)),
    ))
    return b"record-ad\0" + _dialect_parts(
        variant.key_dialect, bytes((kind, flags)) + route, epoch_bytes, witness,
    )

def _record_ad_v4(
    kind: int,
    flags: int,
    codec: int,
    route: bytes,
    epoch: int,
    raw_size: int,
    packed_size: int,
    raw_sha256: bytes,
    variant: NativeVariant,
) -> bytes:
    if codec not in (CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA):
        raise ValueError('invalid native Sector Graph v4 codec')
    if len(route) != 16 or len(raw_sha256) != 32:
        raise ValueError('invalid native Sector Graph v4 record metadata')
    witness = _u32(_variant_witness(
        variant,
        variant.word,
        _route_salt(
            route,
            epoch,
            0x52414434 ^ int(kind) ^ (int(flags) << 8) ^ (int(codec) << 16),
        ),
    ))
    return (
        b'record-ad-v4\0' + bytes((kind, flags, codec, 0)) + route +
        _u64(epoch) + _u64(raw_size) + _u64(packed_size) + raw_sha256 + witness
    )

def _catalog_shard_index(master: bytes, route_salt: bytes, route: bytes,
                         shard_count: int, variant: NativeVariant) -> int:
    if len(route_salt) != 16 or len(route) != 16 or shard_count <= 0:
        raise ValueError('invalid native catalog shard route')
    witness = _u32(_variant_witness(
        variant, variant.word,
        0x43525445 ^ int(shard_count),
    ))
    return int.from_bytes(_blake(
        b"catalog-route\0" + _dialect_parts(
            variant.key_dialect, route_salt, route, witness,
        ),
        key=master,
        size=4,
    ), 'big') % shard_count

def _catalog_shard_key(master: bytes, shard_index: int, route_salt: bytes,
                       marker: bytes, variant: NativeVariant) -> bytes:
    witness = _u32(_variant_witness(
        variant, variant.word, 0x434B4559 ^ int(shard_index),
    ))
    return _blake(
        b"catalog-shard-key\0" + _dialect_parts(
            variant.key_dialect, _u32(shard_index), route_salt,
            marker + witness,
        ),
        key=master,
    )

def _catalog_shard_ad(target: int, profile: int, marker: bytes,
                      route_salt: bytes, shard_index: int,
                      entry_count: int, cipher_offset: int, cipher_size: int,
                      variant: NativeVariant) -> bytes:
    witness = _u32(_variant_witness(
        variant, variant.word,
        0x43414433 ^ int(shard_index) ^ int(entry_count),
    ))
    return b"catalog-shard-ad\0" + _dialect_parts(
        variant.key_dialect,
        bytes((target, profile)) + _u32(shard_index),
        _u32(entry_count) + _u64(cipher_offset) + _u64(cipher_size),
        marker + route_salt + witness,
    )

def _catalog_shard_commitment(
    master: bytes,
    target: int,
    profile: int,
    marker: bytes,
    route_salt: bytes,
    shard_index: int,
    entry_count: int,
    cipher_offset: int,
    nonce: bytes,
    tag: bytes,
    cipher: bytes,
) -> bytes:
    return _blake(
        b"catalog-shard-commit\0" + bytes((target, profile)) + marker +
        route_salt + _u32(shard_index) + _u32(entry_count) +
        _u64(cipher_offset) + _u64(len(cipher)) + nonce + tag + cipher,
        key=master,
    )

def _route(master: bytes, kind: int, name: bytes,
           variant: NativeVariant) -> bytes:
    witness = _u32(_variant_witness(
        variant, variant.word, 0x52545545 ^ int(kind),
    ))
    return _blake(
        b"route\0" + _dialect_parts(
            variant.key_dialect, bytes((kind,)), name, witness,
        ),
        key=master,
        size=16,
    )

def _catalog_plain(items, shard_index: int,
                   variant: NativeVariant) -> bytes:
    witness = _u32(_variant_witness(
        variant, variant.word,
        0x43504C33 ^ int(shard_index) ^ len(items),
    ))
    output = bytearray(_u32(shard_index) + _u32(len(items)) + witness)
    for kind, flags, name, route, index in items:
        if variant.catalog_layout == 0:
            output.extend(bytes((kind, flags)))
            output.extend(route)
            output.extend(_u32(index))
            output.extend(_u32(len(name)))
            output.extend(name)
        elif variant.catalog_layout == 1:
            output.extend(_u32(index))
            output.extend(bytes((kind, flags)))
            output.extend(_u32(len(name)))
            output.extend(name)
            output.extend(route)
        elif variant.catalog_layout == 2:
            output.extend(_u32(len(name)))
            output.extend(name)
            output.extend(route)
            output.extend(bytes((kind, flags)))
            output.extend(_u32(index))
        else:
            output.extend(route)
            output.extend(_u32(index))
            output.extend(bytes((kind, flags)))
            output.extend(_u32(len(name)))
            output.extend(name)
    return bytes(output)

def _seal_sector_graph_v3(
    records: Sequence[Tuple[int, int, bytes, bytes]],
    token: bytes,
    target: NativeTarget,
    profile: str,
    seed: int,
    variant: NativeVariant,
) -> bytes:

    if len(token) != 32:
        raise ValueError("project token must contain 32 bytes")
    if profile not in NATIVE_PROFILES:
        raise ValueError("unknown native profile")
    profile_code = NATIVE_PROFILES[profile]
    if not records:
        raise ValueError("native Sector Graph requires at least one record")
    rng = random.Random(int(seed) ^ 0x534752335F504143)
    marker = bytes(rng.getrandbits(8) for _ in range(16))
    master = _master(token, target.code, profile_code, marker, variant)
    sealed_records = []
    catalog_items = []
    routes = set()
    for index, (kind, flags, name, plain) in enumerate(records):
        if type(kind) is not int or type(flags) is not int:
            raise ValueError("invalid native record kind or flags")
        if kind in (SECTOR_KIND_MODULE, SECTOR_KIND_RESOURCE):
            if flags & ~3:
                raise ValueError("invalid native module/resource flags")
        elif kind == SECTOR_KIND_FUNCTION:
            if flags != 0:
                raise ValueError("native function records require zero flags")
        elif kind in (SECTOR_KIND_AOT_METADATA, SECTOR_KIND_CYTHON_METADATA):
            if flags != 0:
                raise ValueError("native metadata records require zero flags")
        else:
            raise ValueError("unknown native record kind")
        if not isinstance(name, bytes) or not name or len(name) > 65535:
            raise ValueError("invalid native record name")
        if not isinstance(plain, bytes):
            raise ValueError("native record payload must be bytes")
        route = _route(master, kind, name, variant)
        if route in routes:
            raise ValueError("native record route collision")
        routes.add(route)
        epoch = 0
        key = _record_key(master, route, epoch, variant)
        nonce = bytes(rng.getrandbits(8) for _ in range(24))
        cipher, tag = xchacha20_poly1305_seal(
            key, nonce, _record_ad(kind, flags, route, epoch, variant), plain,
        )
        sealed_records.append((kind, flags, epoch, route, nonce, cipher, tag))
        catalog_items.append((kind, flags, name, route, index))
    shard_low, shard_high = ((4, 8) if profile == 'maximum' else (2, 4))
    shard_count = min(len(catalog_items), rng.randint(shard_low, shard_high))
    route_salt = bytes(rng.getrandbits(8) for _ in range(16))
    for _ in range(4096):
        shard_indexes = [
            _catalog_shard_index(master, route_salt, item[3], shard_count, variant)
            for item in catalog_items
        ]
        if len(set(shard_indexes)) == shard_count:
            break
        route_salt = bytes(rng.getrandbits(8) for _ in range(16))
    else:
        raise RuntimeError('native catalog shard allocation failed')
    catalog_shards = [[] for _ in range(shard_count)]
    for item, shard_index in zip(catalog_items, shard_indexes):
        catalog_shards[shard_index].append(item)
    for shard in catalog_shards:
        rng.shuffle(shard)
    shard_plain = [
        _catalog_plain(items, shard_index, variant)
        for shard_index, items in enumerate(catalog_shards)
    ]
    physical_order = list(range(shard_count))
    rng.shuffle(physical_order)
    catalog_region_start = (
        SGR_HEADER_SIZE + shard_count * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE
    )
    cipher_offsets = [0] * shard_count
    cursor = catalog_region_start
    for shard_index in physical_order:
        cipher_offsets[shard_index] = cursor
        cursor += len(shard_plain[shard_index])
    catalog_region_size = cursor - catalog_region_start
    shard_descriptors = []
    shard_ciphers = [b''] * shard_count
    for shard_index, (items, plain) in enumerate(zip(catalog_shards, shard_plain)):
        nonce = bytes(rng.getrandbits(8) for _ in range(24))
        key = _catalog_shard_key(master, shard_index, route_salt, marker, variant)
        ad = _catalog_shard_ad(
            target.code, profile_code, marker, route_salt, shard_index,
            len(items), cipher_offsets[shard_index], len(plain), variant,
        )
        cipher, tag = xchacha20_poly1305_seal(key, nonce, ad, plain)
        commitment = _catalog_shard_commitment(
            master, target.code, profile_code, marker, route_salt,
            shard_index, len(items), cipher_offsets[shard_index], nonce, tag,
            cipher,
        )
        shard_descriptors.append((
            shard_index, len(items), cipher_offsets[shard_index], len(cipher),
            nonce, tag, commitment,
        ))
        shard_ciphers[shard_index] = cipher
    body = bytearray()
    body.extend(SGR_MAGIC)
    body.extend(bytes((SGR_VERSION, target.code, profile_code, variant.layout_tag)))
    body.extend(marker)
    body.extend(_u32(len(sealed_records)))
    body.extend(_u32(shard_count))
    body.extend(route_salt)
    body.extend(_u64(catalog_region_size))
    body.extend(_u32(shard_count * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE))
    root_start = len(body)
    body.extend(b"\0" * 32)
    if len(body) != SGR_HEADER_SIZE or root_start != SGR_ROOT_OFFSET:
        raise AssertionError('invalid native Sector Graph header layout')
    for descriptor in shard_descriptors:
        shard_index, entry_count, cipher_offset, cipher_size, nonce, tag, commitment = descriptor
        body.extend(_u32(shard_index))
        body.extend(_u32(entry_count))
        body.extend(_u64(cipher_offset))
        body.extend(_u64(cipher_size))
        body.extend(nonce)
        body.extend(tag)
        body.extend(commitment)
    for shard_index in physical_order:
        if len(body) != cipher_offsets[shard_index]:
            raise AssertionError('invalid native catalog shard offset')
        body.extend(shard_ciphers[shard_index])
    for kind, flags, epoch, route, nonce, cipher, tag in sealed_records:
        if variant.record_layout == 0:
            body.extend(bytes((kind, flags)))
            body.extend(_u64(epoch))
            body.extend(route)
            body.extend(nonce)
            body.extend(_u64(len(cipher)))
            body.extend(tag)
        elif variant.record_layout == 1:
            body.extend(route)
            body.extend(_u64(epoch))
            body.extend(bytes((kind, flags)))
            body.extend(nonce)
            body.extend(tag)
            body.extend(_u64(len(cipher)))
        elif variant.record_layout == 2:
            body.extend(nonce)
            body.extend(bytes((kind, flags)))
            body.extend(route)
            body.extend(_u64(len(cipher)))
            body.extend(_u64(epoch))
            body.extend(tag)
        else:
            body.extend(bytes((kind, flags)))
            body.extend(route)
            body.extend(tag)
            body.extend(_u64(len(cipher)))
            body.extend(nonce)
            body.extend(_u64(epoch))
        body.extend(cipher)
    root_material = bytes(body[:root_start] + body[root_start + 32:])
    root = _blake(b"pyobfuscator-sgr3-root\0" + root_material, key=master)
    body[root_start:root_start + 32] = root
    return bytes(body)

def _seal_sector_graph_v4(
    records: Sequence[Tuple[int, int, bytes, bytes]],
    token: bytes,
    target: NativeTarget,
    profile: str,
    seed: int,
    variant: NativeVariant,
) -> bytes:
    if len(token) != 32:
        raise ValueError("project token must contain 32 bytes")
    if profile not in NATIVE_PROFILES:
        raise ValueError("unknown native profile")
    profile_code = NATIVE_PROFILES[profile]
    if not records:
        raise ValueError("native Sector Graph requires at least one record")
    rng = random.Random(int(seed) ^ 0x534752345F504143)
    marker = bytes(rng.getrandbits(8) for _ in range(16))
    master = _master(token, target.code, profile_code, marker, variant)
    sealed_records = []
    catalog_items = []
    routes = set()
    for index, (kind, flags, name, plain) in enumerate(records):
        if type(kind) is not int or type(flags) is not int:
            raise ValueError("invalid native record kind or flags")
        if kind in (SECTOR_KIND_MODULE, SECTOR_KIND_RESOURCE):
            if flags & ~3:
                raise ValueError("invalid native module/resource flags")
        elif kind == SECTOR_KIND_FUNCTION:
            if flags != 0:
                raise ValueError("native function records require zero flags")
        elif kind in (SECTOR_KIND_AOT_METADATA, SECTOR_KIND_CYTHON_METADATA):
            if flags != 0:
                raise ValueError("native metadata records require zero flags")
        else:
            raise ValueError("unknown native record kind")
        if not isinstance(name, bytes) or not name or len(name) > 65535:
            raise ValueError("invalid native record name")
        if not isinstance(plain, bytes):
            raise ValueError("native record payload must be bytes")
        packed = pack_lossless(
            plain,
            candidate_codecs=(
                (CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA)
                if plain else (CODEC_DEFLATE_RAW, CODEC_LZMA)
            ),
        )
        route = _route(master, kind, name, variant)
        if route in routes:
            raise ValueError("native record route collision")
        routes.add(route)
        epoch = 0
        key = _record_key(master, route, epoch, variant)
        nonce = bytes(rng.getrandbits(8) for _ in range(24))
        raw_sha256 = hashlib.sha256(plain).digest()
        cipher, tag = xchacha20_poly1305_seal(
            key,
            nonce,
            _record_ad_v4(
                kind, flags, packed.codec, route, epoch, len(plain),
                len(packed.data), raw_sha256, variant,
            ),
            packed.data,
        )
        sealed_records.append((
            kind, flags, packed.codec, epoch, route, nonce, len(plain),
            raw_sha256, cipher, tag,
        ))
        catalog_items.append((kind, flags, name, route, index))
    shard_low, shard_high = ((4, 8) if profile == 'maximum' else (2, 4))
    shard_count = min(len(catalog_items), rng.randint(shard_low, shard_high))
    route_salt = bytes(rng.getrandbits(8) for _ in range(16))
    for _ in range(4096):
        shard_indexes = [
            _catalog_shard_index(master, route_salt, item[3], shard_count, variant)
            for item in catalog_items
        ]
        if len(set(shard_indexes)) == shard_count:
            break
        route_salt = bytes(rng.getrandbits(8) for _ in range(16))
    else:
        raise RuntimeError('native catalog shard allocation failed')
    catalog_shards = [[] for _ in range(shard_count)]
    for item, shard_index in zip(catalog_items, shard_indexes):
        catalog_shards[shard_index].append(item)
    for shard in catalog_shards:
        rng.shuffle(shard)
    shard_plain = [
        _catalog_plain(items, shard_index, variant)
        for shard_index, items in enumerate(catalog_shards)
    ]
    physical_order = list(range(shard_count))
    rng.shuffle(physical_order)
    catalog_region_start = (
        SGR_HEADER_SIZE + shard_count * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE
    )
    cipher_offsets = [0] * shard_count
    cursor = catalog_region_start
    for shard_index in physical_order:
        cipher_offsets[shard_index] = cursor
        cursor += len(shard_plain[shard_index])
    catalog_region_size = cursor - catalog_region_start
    shard_descriptors = []
    shard_ciphers = [b''] * shard_count
    for shard_index, (items, plain) in enumerate(zip(catalog_shards, shard_plain)):
        nonce = bytes(rng.getrandbits(8) for _ in range(24))
        key = _catalog_shard_key(master, shard_index, route_salt, marker, variant)
        ad = _catalog_shard_ad(
            target.code, profile_code, marker, route_salt, shard_index,
            len(items), cipher_offsets[shard_index], len(plain), variant,
        )
        cipher, tag = xchacha20_poly1305_seal(key, nonce, ad, plain)
        commitment = _catalog_shard_commitment(
            master, target.code, profile_code, marker, route_salt,
            shard_index, len(items), cipher_offsets[shard_index], nonce, tag,
            cipher,
        )
        shard_descriptors.append((
            shard_index, len(items), cipher_offsets[shard_index], len(cipher),
            nonce, tag, commitment,
        ))
        shard_ciphers[shard_index] = cipher
    body = bytearray()
    body.extend(SGR4_MAGIC)
    body.extend(bytes((SGR4_VERSION, target.code, profile_code, variant.layout_tag)))
    body.extend(marker)
    body.extend(_u32(len(sealed_records)))
    body.extend(_u32(shard_count))
    body.extend(route_salt)
    body.extend(_u64(catalog_region_size))
    body.extend(_u32(shard_count * SGR_CATALOG_SHARD_DESCRIPTOR_SIZE))
    root_start = len(body)
    body.extend(b"\0" * 32)
    if len(body) != SGR_HEADER_SIZE or root_start != SGR_ROOT_OFFSET:
        raise AssertionError('invalid native Sector Graph header layout')
    for descriptor in shard_descriptors:
        shard_index, entry_count, cipher_offset, cipher_size, nonce, tag, commitment = descriptor
        body.extend(_u32(shard_index))
        body.extend(_u32(entry_count))
        body.extend(_u64(cipher_offset))
        body.extend(_u64(cipher_size))
        body.extend(nonce)
        body.extend(tag)
        body.extend(commitment)
    for shard_index in physical_order:
        if len(body) != cipher_offsets[shard_index]:
            raise AssertionError('invalid native catalog shard offset')
        body.extend(shard_ciphers[shard_index])
    for (
        kind, flags, codec, epoch, route, nonce, raw_size,
        raw_sha256, cipher, tag,
    ) in sealed_records:
        body.extend(bytes((kind, flags, codec, 0)))
        body.extend(_u64(epoch))
        body.extend(route)
        body.extend(nonce)
        body.extend(_u64(raw_size))
        body.extend(_u64(len(cipher)))
        body.extend(raw_sha256)
        body.extend(tag)
        body.extend(cipher)
    root_material = bytes(body[:root_start] + body[root_start + 32:])
    root = _blake(b"pyobfuscator-sgr4-root\0" + root_material, key=master)
    body[root_start:root_start + 32] = root
    return bytes(body)

def seal_sector_graph(
    records: Sequence[Tuple[int, int, bytes, bytes]],
    token: bytes,
    target: NativeTarget,
    profile: str,
    seed: int,
    variant: NativeVariant,
    graph_version: int = SGR3_VERSION,
) -> bytes:
    if graph_version == SGR3_VERSION:
        return _seal_sector_graph_v3(
            records, token, target, profile, seed, variant,
        )
    if graph_version == SGR4_VERSION:
        return _seal_sector_graph_v4(
            records, token, target, profile, seed, variant,
        )
    raise ValueError('unsupported native Sector Graph version')

def _native_prefix_v4_header_key(
    project_token: bytes,
    target_code: int,
    profile_code: int,
    variant_word: int,
    marker: bytes,
) -> bytes:

    return _blake(
        b'pyobfuscator-native-prefix-v4-header-key\0' +
        bytes((target_code, profile_code)) + _u32(variant_word) + marker,
        key=project_token,
    )

def _native_prefix_v5_section_key(
    project_token: bytes,
    kind: int,
    ordinal: int,
    target_code: int,
    profile_code: int,
    variant_word: int,
    marker: bytes,
) -> bytes:
    return _blake(
        b'pyobfuscator-native-prefix-v5-section-key\0' +
        bytes((kind,)) + _u32(ordinal) + bytes((target_code, profile_code)) +
        _u32(variant_word) + marker,
        key=project_token,
    )

def _native_prefix_v5_section_ad(
    kind: int,
    flags: int,
    codec: int,
    ordinal: int,
    raw_size: int,
    packed_size: int,
    raw_digest: bytes,
    packed_digest: bytes,
    target_code: int,
    profile_code: int,
    variant_word: int,
    marker: bytes,
) -> bytes:
    if len(raw_digest) != 32 or len(packed_digest) != 32:
        raise ValueError('invalid Prefix V5 section digest')
    return (
        b'pyobfuscator-native-prefix-v5-section-ad\0' +
        bytes((kind, flags, codec)) + _u32(ordinal) +
        _u64(raw_size) + _u64(packed_size) + raw_digest + packed_digest +
        bytes((target_code, profile_code)) + _u32(variant_word) + marker
    )

def _native_prefix_v5_header_key(
    project_token: bytes,
    target_code: int,
    profile_code: int,
    variant_word: int,
    marker: bytes,
) -> bytes:
    return _blake(
        b'pyobfuscator-native-prefix-v5-header-key\0' +
        bytes((target_code, profile_code)) + _u32(variant_word) + marker,
        key=project_token,
    )

def _native_prefix_v6_section_key(
    project_token: bytes,
    kind: int,
    ordinal: int,
    island_id: bytes,
    target_code: int,
    profile_code: int,
    variant_word: int,
    marker: bytes,
) -> bytes:
    if type(island_id) is not bytes or len(island_id) != 16:
        raise ValueError('invalid Prefix V6 island identity')
    return _blake(
        b'pyobfuscator-native-prefix-v6-section-key\0' +
        bytes((kind,)) + _u32(ordinal) + island_id +
        bytes((target_code, profile_code)) + _u32(variant_word) + marker,
        key=project_token,
    )

def _native_prefix_v6_section_ad(
    kind: int,
    flags: int,
    codec: int,
    ordinal: int,
    island_id: bytes,
    raw_size: int,
    packed_size: int,
    raw_digest: bytes,
    packed_digest: bytes,
    target_code: int,
    profile_code: int,
    variant_word: int,
    marker: bytes,
) -> bytes:
    if (
        type(island_id) is not bytes or len(island_id) != 16 or
        len(raw_digest) != 32 or len(packed_digest) != 32
    ):
        raise ValueError('invalid Prefix V6 section identity')
    return (
        b'pyobfuscator-native-prefix-v6-section-ad\0' +
        bytes((kind, flags, codec)) + _u32(ordinal) + island_id +
        _u64(raw_size) + _u64(packed_size) + raw_digest + packed_digest +
        bytes((target_code, profile_code)) + _u32(variant_word) + marker
    )

def _native_prefix_v6_header_key(
    project_token: bytes,
    target_code: int,
    profile_code: int,
    variant_word: int,
    marker: bytes,
) -> bytes:
    return _blake(
        b'pyobfuscator-native-prefix-v6-header-key\0' +
        bytes((target_code, profile_code)) + _u32(variant_word) + marker,
        key=project_token,
    )

def _validate_native_prefix_v6_reader(
    reader: NativeReaderBuild,
    sector_bytes: bytes,
    project_token: bytes,
) -> Tuple[NativeTarget, int]:
    if not isinstance(reader, NativeReaderBuild):
        raise TypeError('native reader must be a NativeReaderBuild')
    target = reader.target
    profile = reader.profile
    if not isinstance(target, NativeTarget):
        raise TypeError('native reader target must be a NativeTarget')
    if NATIVE_TARGETS.get(target.name) != (
        target.code, target.suffix, target.platform, target.filename,
    ):
        raise ValueError('native reader target is not registered')
    if target.platform != 'android' or target.name not in {
        'android-arm64-api24', 'android-x86_64-api24',
    }:
        raise ValueError('Prefix V6 requires a supported Android native-gate build')
    if len(project_token) != 32:
        raise ValueError('native project token must contain 32 bytes')
    if profile not in NATIVE_PROFILES:
        raise ValueError('unknown native profile')
    if not isinstance(reader.variant, NativeVariant):
        raise TypeError('native reader variant must be a NativeVariant')
    if (
        type(reader.variant_word) is not int or
        not 0 < reader.variant_word <= 0xFFFFFFFF or
        reader.variant_word != reader.variant.word
    ):
        raise ValueError('native reader variant word mismatch')
    if not _is_native_sector_graph(sector_bytes):
        raise ValueError('invalid sector graph')
    profile_code = NATIVE_PROFILES[profile]
    sector_structure = parse_native_sector_structure(sector_bytes)
    if (
        sector_structure.target_code != target.code or
        sector_structure.profile_code != profile_code or
        sector_structure.layout_tag != reader.variant.layout_tag
    ):
        raise ValueError('native Sector Graph context mismatch')
    if not isinstance(reader.stage0, bytes) or not reader.stage0:
        raise ValueError('native stage0 section must be non-empty bytes')
    if not isinstance(reader.main_reader, bytes) or not reader.main_reader:
        raise ValueError('native main reader section must be non-empty bytes')
    return target, profile_code

def build_native_prefix_v6(
    reader: NativeReaderBuild,
    sector_bytes: bytes,
    project_token: bytes,
    seed: int,
    *,
    islands: Sequence[NativePrefixV6Island],
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> bytes:
    """Build Prefix V6 with independently encrypted, lazy native islands.

    The clear stage0 descriptor is bound to the authenticated header.  Every
    other payload, including the catalog, follows ``compress -> AEAD``.  This
    is intentionally a pure format primitive: stage0 V6 loading is added only
    when its C ABI can consume this exact dynamic descriptor format.
    """

    target, profile_code = _validate_native_prefix_v6_reader(
        reader, sector_bytes, project_token,
    )
    if compression_metrics is not None and not isinstance(
        compression_metrics, CompressionMetricsCollector,
    ):
        raise TypeError('compression metrics must be a CompressionMetricsCollector')
    islands = tuple(islands)
    if any(not isinstance(item, NativePrefixV6Island) for item in islands):
        raise TypeError('native Prefix V6 islands are invalid')
    if len(islands) + 4 > NATIVE_PREFIX_V6_MAX_SECTIONS:
        raise ValueError('native Prefix V6 section count exceeds the hard limit')
    catalog = build_native_prefix_v6_catalog(islands)
    rng = random.Random(
        int(seed) ^ target.code ^ (profile_code << 8) ^
        reader.variant_word ^ 0x5354414745305636
    )
    marker = bytes(rng.getrandbits(8) for _ in range(16))
    zeros = bytes(16)
    section_values = [
        (
            NATIVE_PREFIX_V4_SECTION_STAGE0,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED |
            NATIVE_PREFIX_V5_SECTION_FLAG_CLEAR_STAGE0,
            zeros,
            reader.stage0,
        ),
        (
            NATIVE_PREFIX_V4_SECTION_MAIN_READER,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
            zeros,
            reader.main_reader,
        ),
        (
            NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
            zeros,
            sector_bytes,
        ),
        (
            NATIVE_PREFIX_V6_SECTION_ISLAND_CATALOG,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
            zeros,
            catalog,
        ),
    ]
    section_values.extend(
        (item.section_kind, 0, item.island_id, item.image) for item in islands
    )
    prepared = []
    for ordinal, (kind, flags, island_id, plain) in enumerate(section_values):
        raw_digest = _blake(plain)
        if kind == NATIVE_PREFIX_V4_SECTION_STAGE0:
            packed = plain
            codec = CODEC_STORE
            nonce = bytes(24)
            tag = bytes(16)
            cipher = packed
        else:
            packed_blob = (
                compression_metrics.pack(plain, NATIVE_PREFIX_V6_SECTION_NAMES[kind])
                if compression_metrics is not None else pack_lossless(
                    plain,
                    candidate_codecs=(CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA),
                )
            )
            codec = packed_blob.codec
            packed = packed_blob.data
            packed_digest = _blake(packed)
            nonce = bytes(rng.getrandbits(8) for _ in range(24))
            key = _native_prefix_v6_section_key(
                project_token, kind, ordinal, island_id, target.code,
                profile_code, reader.variant_word, marker,
            )
            ad = _native_prefix_v6_section_ad(
                kind, flags, codec, ordinal, island_id, len(plain), len(packed),
                raw_digest, packed_digest, target.code, profile_code,
                reader.variant_word, marker,
            )
            cipher, tag = xchacha20_poly1305_seal(key, nonce, ad, packed)
        packed_digest = _blake(packed)
        prepared.append((
            kind, flags, codec, island_id, plain, packed, cipher, raw_digest,
            packed_digest, _blake(cipher), nonce, tag,
        ))

    section_count = len(prepared)
    header_size = (
        NATIVE_PREFIX_V6_FIXED_HEADER_SIZE +
        section_count * NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE + 16
    )
    total_size = header_size + sum(len(item[6]) for item in prepared)
    header = bytearray(NATIVE_PREFIX_MAGIC_V6)
    header.extend(struct.pack(
        _NATIVE_PREFIX_V6_FIXED_FORMAT,
        NATIVE_PREFIX_VERSION_V6, target.code, profile_code, 0,
        reader.variant_word, marker, section_count,
        NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE, header_size, total_size,
    ))
    payload_offset = header_size
    payload = bytearray()
    for ordinal, item in enumerate(prepared):
        (
            kind, flags, codec, island_id, plain, packed, cipher, raw_digest,
            packed_digest, cipher_digest, nonce, tag,
        ) = item
        header.extend(struct.pack(
            _NATIVE_PREFIX_V6_DESCRIPTOR_FORMAT,
            kind, flags, codec, 0, ordinal, payload_offset, len(plain),
            len(packed), len(cipher), raw_digest, packed_digest, cipher_digest,
            nonce, tag, island_id,
        ))
        payload.extend(cipher)
        payload_offset += len(cipher)
    if len(header) + 16 != header_size or payload_offset != total_size:
        raise AssertionError('invalid Prefix V6 manifest layout')
    header_key = _native_prefix_v6_header_key(
        project_token, target.code, profile_code, reader.variant_word, marker,
    )
    header_tag = _blake(
        b'pyobfuscator-native-prefix-v6-header-tag\0' +
        bytes(header) + bytes(payload),
        key=header_key, size=16,
    )
    return bytes(header + header_tag + payload)

def parse_native_prefix_v6(
    prefix: bytes,
    project_token: bytes,
    *,
    expected_target=None,
    expected_profile=None,
    expected_variant_word: Optional[int] = None,
) -> NativePrefixV6:
    """Parse and authenticate a dynamic-descriptor Prefix V6 container."""

    if not isinstance(prefix, bytes):
        raise TypeError('native Prefix V6 input must be bytes')
    if len(project_token) != 32:
        raise ValueError('native project token must contain 32 bytes')
    minimum_size = (
        NATIVE_PREFIX_V6_FIXED_HEADER_SIZE +
        4 * NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE + 16
    )
    if len(prefix) < minimum_size or not prefix.startswith(NATIVE_PREFIX_MAGIC_V6):
        raise ValueError('invalid native Prefix V6 header')
    fixed_start = len(NATIVE_PREFIX_MAGIC_V6)
    fixed_end = NATIVE_PREFIX_V6_FIXED_HEADER_SIZE
    try:
        (
            version, target_code, profile_code, flags, variant_word, marker,
            section_count, descriptor_size, header_size, total_size,
        ) = struct.unpack(_NATIVE_PREFIX_V6_FIXED_FORMAT, prefix[fixed_start:fixed_end])
    except struct.error:
        raise ValueError('invalid native Prefix V6 fixed header') from None
    expected_header_size = (
        NATIVE_PREFIX_V6_FIXED_HEADER_SIZE +
        section_count * NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE + 16
    )
    if (
        version != NATIVE_PREFIX_VERSION_V6 or
        target_code not in {
            NATIVE_TARGETS['android-arm64-api24'][0],
            NATIVE_TARGETS['android-x86_64-api24'][0],
        } or
        profile_code not in NATIVE_PROFILES.values() or flags != 0 or
        not variant_word or section_count < 4 or
        section_count > NATIVE_PREFIX_V6_MAX_SECTIONS or
        descriptor_size != NATIVE_PREFIX_V6_SECTION_DESCRIPTOR_SIZE or
        header_size != expected_header_size or total_size != len(prefix) or
        header_size > total_size
    ):
        raise ValueError('invalid native Prefix V6 metadata')
    if expected_target is not None:
        expected_target_code = (
            expected_target.code if isinstance(expected_target, NativeTarget) else
            resolve_native_target(expected_target).code if isinstance(expected_target, str) else
            expected_target if type(expected_target) is int else None
        )
        if expected_target_code is None:
            raise TypeError('invalid expected native target')
        if target_code != expected_target_code:
            raise ValueError('native Prefix V6 target mismatch')
    if expected_profile is not None:
        expected_profile_code = (
            NATIVE_PROFILES[expected_profile] if isinstance(expected_profile, str) and
            expected_profile in NATIVE_PROFILES else
            expected_profile if type(expected_profile) is int else None
        )
        if expected_profile_code is None:
            raise ValueError('unknown expected native profile')
        if profile_code != expected_profile_code:
            raise ValueError('native Prefix V6 profile mismatch')
    if expected_variant_word is not None:
        if type(expected_variant_word) is not int:
            raise TypeError('invalid expected native variant word')
        if variant_word != expected_variant_word:
            raise ValueError('native Prefix V6 variant mismatch')

    descriptor_start = NATIVE_PREFIX_V6_FIXED_HEADER_SIZE
    descriptor_end = descriptor_start + section_count * descriptor_size
    header_tag = prefix[descriptor_end:header_size]
    if len(header_tag) != 16:
        raise ValueError('invalid native Prefix V6 header tag')
    header_key = _native_prefix_v6_header_key(
        project_token, target_code, profile_code, variant_word, marker,
    )
    expected_header_tag = _blake(
        b'pyobfuscator-native-prefix-v6-header-tag\0' +
        prefix[:descriptor_end] + prefix[header_size:], key=header_key, size=16,
    )
    if not hmac.compare_digest(header_tag, expected_header_tag):
        raise ValueError('native Prefix V6 authentication failed')

    descriptors = []
    expected_offset = header_size
    seen_islands = set()
    expected_required = (
        NATIVE_PREFIX_V4_SECTION_STAGE0,
        NATIVE_PREFIX_V4_SECTION_MAIN_READER,
        NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
        NATIVE_PREFIX_V6_SECTION_ISLAND_CATALOG,
    )
    for ordinal in range(section_count):
        start = descriptor_start + ordinal * descriptor_size
        end = start + descriptor_size
        try:
            (
                kind, section_flags, codec, reserved, stored_ordinal, offset,
                raw_size, packed_size, cipher_size, raw_digest, packed_digest,
                cipher_digest, nonce, tag, island_id,
            ) = struct.unpack(_NATIVE_PREFIX_V6_DESCRIPTOR_FORMAT, prefix[start:end])
        except struct.error:
            raise ValueError('invalid native Prefix V6 section descriptor') from None
        required_kind = ordinal < 4
        expected_kind = expected_required[ordinal] if required_kind else None
        is_stage0 = kind == NATIVE_PREFIX_V4_SECTION_STAGE0
        expected_flags = NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED if required_kind else 0
        if is_stage0:
            expected_flags |= NATIVE_PREFIX_V5_SECTION_FLAG_CLEAR_STAGE0
        if (
            kind not in NATIVE_PREFIX_V6_SECTION_NAMES or reserved != 0 or
            stored_ordinal != ordinal or offset != expected_offset or
            not raw_size or not packed_size or not cipher_size or
            cipher_size > total_size - offset or section_flags != expected_flags or
            codec not in (CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA) or
            (required_kind and kind != expected_kind) or
            (not required_kind and kind not in NATIVE_PREFIX_V6_ISLAND_SECTIONS)
        ):
            raise ValueError('invalid native Prefix V6 section metadata')
        if required_kind:
            if island_id != bytes(16):
                raise ValueError('native Prefix V6 required section has island identity')
        elif not any(island_id) or island_id in seen_islands:
            raise ValueError('invalid native Prefix V6 island descriptor identity')
        cipher = prefix[offset:offset + cipher_size]
        if len(cipher) != cipher_size or _blake(cipher) != cipher_digest:
            raise ValueError('native Prefix V6 ciphertext digest mismatch')
        if is_stage0:
            if (
                codec != CODEC_STORE or raw_size != packed_size or
                packed_size != cipher_size or nonce != bytes(24) or
                tag != bytes(16) or packed_digest != cipher_digest
            ):
                raise ValueError('invalid native Prefix V6 bootstrap section')
            packed = cipher
        else:
            if cipher_size != packed_size:
                raise ValueError('invalid native Prefix V6 encrypted size')
            key = _native_prefix_v6_section_key(
                project_token, kind, ordinal, island_id, target_code,
                profile_code, variant_word, marker,
            )
            ad = _native_prefix_v6_section_ad(
                kind, section_flags, codec, ordinal, island_id, raw_size,
                packed_size, raw_digest, packed_digest, target_code,
                profile_code, variant_word, marker,
            )
            try:
                packed = xchacha20_poly1305_open(key, nonce, ad, cipher, tag)
            except ValueError:
                raise ValueError('native Prefix V6 section authentication failed') from None
        if len(packed) != packed_size or _blake(packed) != packed_digest:
            raise ValueError('native Prefix V6 packed section digest mismatch')
        try:
            plain = unpack_lossless(codec, packed, raw_size)
        except ValueError:
            raise ValueError('native Prefix V6 section decode failed') from None
        if _blake(plain) != raw_digest:
            raise ValueError('native Prefix V6 raw section digest mismatch')
        descriptors.append(NativePrefixV6Section(
            kind=kind, flags=section_flags, codec=codec, ordinal=ordinal,
            offset=offset, raw_size=raw_size, packed_size=packed_size,
            cipher_size=cipher_size, raw_digest=raw_digest,
            packed_digest=packed_digest, cipher_digest=cipher_digest,
            nonce=nonce, tag=tag, island_id=island_id, data=plain,
            packed_data=packed, cipher_data=cipher,
        ))
        if not required_kind:
            seen_islands.add(island_id)
        expected_offset += cipher_size
    if expected_offset != total_size:
        raise ValueError('invalid native Prefix V6 section offsets')
    sector_structure = parse_native_sector_structure(descriptors[2].data)
    if (
        sector_structure.target_code != target_code or
        sector_structure.profile_code != profile_code
    ):
        raise ValueError('invalid native Prefix V6 Sector binding')
    catalog = parse_native_prefix_v6_catalog(descriptors[3].data)
    image_sections = {
        section.island_id: section
        for section in descriptors[4:]
    }
    if len(catalog) != len(image_sections):
        raise ValueError('native Prefix V6 catalog/image count mismatch')
    for entry in catalog:
        section = image_sections.get(entry['island_id'])
        expected_kind = {
            'aot': NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
            'cython': NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND,
            'vm': NATIVE_PREFIX_V6_SECTION_VM_ISLAND,
        }[entry['backend']]
        if (
            section is None or section.kind != expected_kind or
            section.ordinal != entry['section_ordinal'] or
            hashlib.sha256(section.data).digest() != entry['image_sha256']
        ):
            raise ValueError('native Prefix V6 catalog/image binding mismatch')
    return NativePrefixV6(
        target_code=target_code, profile_code=profile_code, flags=flags,
        variant_word=variant_word, marker=marker, sections=tuple(descriptors),
        header_size=header_size, total_size=total_size,
    )

def build_native_prefix_v5(
    reader: NativeReaderBuild,
    sector_bytes: bytes,
    project_token: bytes,
    seed: int,
    *,
    aot_bytes: Optional[bytes] = None,
    cython_bytes: Optional[bytes] = None,
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> bytes:
    """Build the Android Prefix V5 native-gate container.

    Stage0 remains a clear, descriptor-bound bootstrap image.  Every other
    section is encoded with STORE, raw DEFLATE, or XZ/LZMA, then encrypted
    independently with descriptor-bound XChaCha20-Poly1305.  The Android
    stage0 image links the audited native decoders for those codecs.
    ``compression_metrics`` remains accepted for a stable public builder API.
    """

    if not isinstance(reader, NativeReaderBuild):
        raise TypeError('native reader must be a NativeReaderBuild')
    target = reader.target
    profile = reader.profile
    if not isinstance(target, NativeTarget):
        raise TypeError('native reader target must be a NativeTarget')
    registered_target = NATIVE_TARGETS.get(target.name)
    if registered_target != (
        target.code, target.suffix, target.platform, target.filename,
    ):
        raise ValueError('native reader target is not registered')
    if target.platform != 'android':
        raise ValueError('Prefix V5 is reserved for Android native-gate builds')
    if len(project_token) != 32:
        raise ValueError('native project token must contain 32 bytes')
    if profile not in NATIVE_PROFILES:
        raise ValueError('unknown native profile')
    if not isinstance(reader.variant, NativeVariant):
        raise TypeError('native reader variant must be a NativeVariant')
    if (
        type(reader.variant_word) is not int or
        not 0 < reader.variant_word <= 0xFFFFFFFF or
        reader.variant_word != reader.variant.word
    ):
        raise ValueError('native reader variant word mismatch')
    if not _is_native_sector_graph(sector_bytes):
        raise ValueError('invalid sector graph')
    sector_structure = parse_native_sector_structure(sector_bytes)
    profile_code = NATIVE_PROFILES[profile]
    if (
        sector_structure.target_code != target.code or
        sector_structure.profile_code != profile_code or
        sector_structure.layout_tag != reader.variant.layout_tag
    ):
        raise ValueError('native Sector Graph context mismatch')
    if not isinstance(reader.stage0, bytes) or not reader.stage0:
        raise ValueError('native stage0 section must be non-empty bytes')
    if not isinstance(reader.main_reader, bytes) or not reader.main_reader:
        raise ValueError('native main reader section must be non-empty bytes')
    for name, value in (('AOT', aot_bytes), ('Cython', cython_bytes)):
        if value is not None and (not isinstance(value, bytes) or not value):
            raise ValueError('{} section must be non-empty bytes'.format(name))
    if compression_metrics is not None and not isinstance(
        compression_metrics, CompressionMetricsCollector,
    ):
        raise TypeError('compression metrics must be a CompressionMetricsCollector')

    rng = random.Random(
        int(seed) ^ target.code ^ (profile_code << 8) ^
        reader.variant_word ^ 0x5354414745305635
    )
    marker = bytes(rng.getrandbits(8) for _ in range(16))
    section_values = [
        (
            NATIVE_PREFIX_V4_SECTION_STAGE0,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED |
            NATIVE_PREFIX_V5_SECTION_FLAG_CLEAR_STAGE0,
            reader.stage0,
        ),
        (
            NATIVE_PREFIX_V4_SECTION_MAIN_READER,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
            reader.main_reader,
        ),
        (
            NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED,
            sector_bytes,
        ),
    ]
    if aot_bytes is not None:
        section_values.append((NATIVE_PREFIX_V4_SECTION_AOT, 0, aot_bytes))
    if cython_bytes is not None:
        section_values.append((NATIVE_PREFIX_V4_SECTION_CYTHON, 0, cython_bytes))

    prepared = []
    for ordinal, (kind, flags, plain) in enumerate(section_values):
        raw_digest = _blake(plain)
        if kind == NATIVE_PREFIX_V4_SECTION_STAGE0:
            packed = plain
            codec = CODEC_STORE
            nonce = b'\0' * 24
            tag = b'\0' * 16
            cipher = packed
        else:
            # Prefix V5 section staging is native-only.  Keep this list in
            # lockstep with the decoders linked into stage0.
            packed_blob = pack_lossless(
                plain,
                candidate_codecs=(CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA),
            )
            codec = packed_blob.codec
            packed = packed_blob.data
            nonce = bytes(rng.getrandbits(8) for _ in range(24))
            packed_digest = _blake(packed)
            key = _native_prefix_v5_section_key(
                project_token, kind, ordinal, target.code, profile_code,
                reader.variant_word, marker,
            )
            ad = _native_prefix_v5_section_ad(
                kind, flags, codec, ordinal, len(plain), len(packed),
                raw_digest, packed_digest, target.code, profile_code,
                reader.variant_word, marker,
            )
            cipher, tag = xchacha20_poly1305_seal(key, nonce, ad, packed)
        packed_digest = _blake(packed)
        prepared.append((
            kind, flags, codec, plain, packed, cipher, raw_digest,
            packed_digest, _blake(cipher), nonce, tag,
        ))

    section_count = len(prepared)
    header_size = (
        NATIVE_PREFIX_V5_FIXED_HEADER_SIZE +
        section_count * NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE + 16
    )
    total_size = header_size + sum(len(item[5]) for item in prepared)
    header = bytearray(NATIVE_PREFIX_MAGIC_V5)
    header.extend(struct.pack(
        _NATIVE_PREFIX_V5_FIXED_FORMAT,
        NATIVE_PREFIX_VERSION_V5,
        target.code,
        profile_code,
        0,
        reader.variant_word,
        marker,
        section_count,
        NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE,
        header_size,
        total_size,
    ))
    payload_offset = header_size
    payload = bytearray()
    for ordinal, item in enumerate(prepared):
        (
            kind, flags, codec, plain, packed, cipher, raw_digest,
            packed_digest, cipher_digest, nonce, tag,
        ) = item
        header.extend(struct.pack(
            _NATIVE_PREFIX_V5_DESCRIPTOR_FORMAT,
            kind, flags, codec, 0, ordinal, payload_offset,
            len(plain), len(packed), len(cipher), raw_digest, packed_digest,
            cipher_digest, nonce, tag,
        ))
        payload.extend(cipher)
        payload_offset += len(cipher)
    if len(header) + 16 != header_size or payload_offset != total_size:
        raise AssertionError('invalid Prefix V5 manifest layout')
    header_key = _native_prefix_v5_header_key(
        project_token, target.code, profile_code, reader.variant_word, marker,
    )
    header_tag = _blake(
        b'pyobfuscator-native-prefix-v5-header-tag\0' +
        bytes(header) + bytes(payload),
        key=header_key,
        size=16,
    )
    return bytes(header + header_tag + payload)

def parse_native_prefix_v5(
    prefix: bytes,
    project_token: bytes,
    *,
    expected_target=None,
    expected_profile=None,
    expected_variant_word: Optional[int] = None,
) -> NativePrefixV5:
    """Parse and authenticate one Prefix V5 container at build time."""

    if not isinstance(prefix, bytes):
        raise TypeError('native Prefix V5 input must be bytes')
    if len(project_token) != 32:
        raise ValueError('native project token must contain 32 bytes')
    minimum_size = (
        NATIVE_PREFIX_V5_FIXED_HEADER_SIZE +
        3 * NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE + 16
    )
    if len(prefix) < minimum_size or not prefix.startswith(NATIVE_PREFIX_MAGIC_V5):
        raise ValueError('invalid native Prefix V5 header')
    fixed_start = len(NATIVE_PREFIX_MAGIC_V5)
    fixed_end = NATIVE_PREFIX_V5_FIXED_HEADER_SIZE
    try:
        (
            version, target_code, profile_code, flags, variant_word, marker,
            section_count, descriptor_size, header_size, total_size,
        ) = struct.unpack(_NATIVE_PREFIX_V5_FIXED_FORMAT, prefix[fixed_start:fixed_end])
    except struct.error:
        raise ValueError('invalid native Prefix V5 fixed header') from None
    valid_target_codes = {values[0] for values in NATIVE_TARGETS.values()}
    valid_profile_codes = set(NATIVE_PROFILES.values())
    expected_header_size = (
        NATIVE_PREFIX_V5_FIXED_HEADER_SIZE +
        section_count * NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE + 16
    )
    if (
        version != NATIVE_PREFIX_VERSION_V5 or
        target_code not in valid_target_codes or
        profile_code not in valid_profile_codes or flags != 0 or
        not variant_word or section_count < 3 or section_count > 5 or
        descriptor_size != NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE or
        header_size != expected_header_size or total_size != len(prefix) or
        header_size > total_size
    ):
        raise ValueError('invalid native Prefix V5 metadata')
    if expected_target is not None:
        if isinstance(expected_target, NativeTarget):
            expected_target_code = expected_target.code
        elif isinstance(expected_target, str):
            expected_target_code = resolve_native_target(expected_target).code
        elif type(expected_target) is int:
            expected_target_code = expected_target
        else:
            raise TypeError('invalid expected native target')
        if target_code != expected_target_code:
            raise ValueError('native Prefix V5 target mismatch')
    if expected_profile is not None:
        if isinstance(expected_profile, str):
            if expected_profile not in NATIVE_PROFILES:
                raise ValueError('unknown expected native profile')
            expected_profile_code = NATIVE_PROFILES[expected_profile]
        elif type(expected_profile) is int:
            expected_profile_code = expected_profile
        else:
            raise TypeError('invalid expected native profile')
        if profile_code != expected_profile_code:
            raise ValueError('native Prefix V5 profile mismatch')
    if expected_variant_word is not None:
        if type(expected_variant_word) is not int:
            raise TypeError('invalid expected native variant word')
        if variant_word != expected_variant_word:
            raise ValueError('native Prefix V5 variant mismatch')

    descriptor_start = NATIVE_PREFIX_V5_FIXED_HEADER_SIZE
    descriptor_end = descriptor_start + section_count * descriptor_size
    header_tag = prefix[descriptor_end:header_size]
    if len(header_tag) != 16:
        raise ValueError('invalid native Prefix V5 header tag')
    header_key = _native_prefix_v5_header_key(
        project_token, target_code, profile_code, variant_word, marker,
    )
    expected_header_tag = _blake(
        b'pyobfuscator-native-prefix-v5-header-tag\0' +
        prefix[:descriptor_end] + prefix[header_size:],
        key=header_key,
        size=16,
    )
    if not hmac.compare_digest(header_tag, expected_header_tag):
        raise ValueError('native Prefix V5 authentication failed')

    descriptors = []
    seen = set()
    expected_offset = header_size
    for ordinal in range(section_count):
        start = descriptor_start + ordinal * descriptor_size
        end = start + descriptor_size
        try:
            (
                kind, section_flags, codec, reserved, stored_ordinal, offset,
                raw_size, packed_size, cipher_size, raw_digest, packed_digest,
                cipher_digest, nonce, tag,
            ) = struct.unpack(_NATIVE_PREFIX_V5_DESCRIPTOR_FORMAT, prefix[start:end])
        except struct.error:
            raise ValueError('invalid native Prefix V5 section descriptor') from None
        expected_flags = (
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED
            if kind in NATIVE_PREFIX_V4_REQUIRED_SECTIONS else 0
        )
        is_stage0 = kind == NATIVE_PREFIX_V4_SECTION_STAGE0
        if is_stage0:
            expected_flags |= NATIVE_PREFIX_V5_SECTION_FLAG_CLEAR_STAGE0
        if (
            kind not in NATIVE_PREFIX_V4_SECTION_NAMES or kind in seen or
                section_flags != expected_flags or codec not in (
                    CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA,
                ) or
            reserved != 0 or stored_ordinal != ordinal or
            offset != expected_offset or not raw_size or not packed_size or
            not cipher_size or cipher_size > total_size - offset
        ):
            raise ValueError('invalid native Prefix V5 section metadata')
        cipher = prefix[offset:offset + cipher_size]
        if len(cipher) != cipher_size or _blake(cipher) != cipher_digest:
            raise ValueError('native Prefix V5 ciphertext digest mismatch')
        if is_stage0:
            if (
                codec != CODEC_STORE or raw_size != packed_size or
                packed_size != cipher_size or nonce != b'\0' * 24 or
                tag != b'\0' * 16 or cipher_digest != packed_digest
            ):
                raise ValueError('invalid native Prefix V5 bootstrap section')
            packed = cipher
        else:
            if cipher_size != packed_size:
                raise ValueError('invalid native Prefix V5 encrypted size')
            key = _native_prefix_v5_section_key(
                project_token, kind, ordinal, target_code, profile_code,
                variant_word, marker,
            )
            ad = _native_prefix_v5_section_ad(
                kind, section_flags, codec, ordinal, raw_size, packed_size,
                raw_digest, packed_digest, target_code, profile_code,
                variant_word, marker,
            )
            try:
                packed = xchacha20_poly1305_open(key, nonce, ad, cipher, tag)
            except ValueError:
                raise ValueError('native Prefix V5 section authentication failed') from None
        if len(packed) != packed_size or _blake(packed) != packed_digest:
            raise ValueError('native Prefix V5 packed section digest mismatch')
        try:
            plain = unpack_lossless(codec, packed, raw_size)
        except ValueError:
            raise ValueError('native Prefix V5 section decode failed') from None
        if _blake(plain) != raw_digest:
            raise ValueError('native Prefix V5 raw section digest mismatch')
        descriptors.append(NativePrefixV5Section(
            kind=kind,
            flags=section_flags,
            codec=codec,
            offset=offset,
            raw_size=raw_size,
            packed_size=packed_size,
            cipher_size=cipher_size,
            raw_digest=raw_digest,
            packed_digest=packed_digest,
            cipher_digest=cipher_digest,
            nonce=nonce,
            tag=tag,
            data=plain,
            packed_data=packed,
            cipher_data=cipher,
        ))
        seen.add(kind)
        expected_offset += cipher_size
    canonical_kinds = tuple(
        kind for kind in (
            NATIVE_PREFIX_V4_SECTION_STAGE0,
            NATIVE_PREFIX_V4_SECTION_MAIN_READER,
            NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
            NATIVE_PREFIX_V4_SECTION_AOT,
            NATIVE_PREFIX_V4_SECTION_CYTHON,
        ) if kind in seen
    )
    sector_structure = parse_native_sector_structure(descriptors[2].data)
    if (
        target_code != NATIVE_TARGETS['android-arm64-api24'][0] or
        not NATIVE_PREFIX_V4_REQUIRED_SECTIONS.issubset(seen) or
        tuple(section.kind for section in descriptors) != canonical_kinds or
        expected_offset != total_size or
        sector_structure.target_code != target_code or
        sector_structure.profile_code != profile_code
    ):
        raise ValueError('invalid native Prefix V5 section set')
    return NativePrefixV5(
        target_code=target_code,
        profile_code=profile_code,
        flags=flags,
        variant_word=variant_word,
        marker=marker,
        sections=tuple(descriptors),
        header_size=header_size,
        total_size=total_size,
    )

def build_native_prefix_v4(
    reader: NativeReaderBuild,
    sector_bytes: bytes,
    project_token: bytes,
    seed: int,
    *,
    aot_bytes: Optional[bytes] = None,
    cython_bytes: Optional[bytes] = None,
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> bytes:
    """Build an authenticated Prefix V4 section manifest.

    V4 is explicit and opt-in so the existing release path continues to emit
    V3 until its runtime loader is upgraded. AOT and Cython sections are
    optional singleton payloads; all other sections are mandatory.
    """

    if not isinstance(reader, NativeReaderBuild):
        raise TypeError('native reader must be a NativeReaderBuild')
    target = reader.target
    profile = reader.profile
    if not isinstance(target, NativeTarget):
        raise TypeError('native reader target must be a NativeTarget')
    registered_target = NATIVE_TARGETS.get(target.name)
    if registered_target != (
        target.code, target.suffix, target.platform, target.filename,
    ):
        raise ValueError('native reader target is not registered')
    if len(project_token) != 32:
        raise ValueError('native project token must contain 32 bytes')
    if profile not in NATIVE_PROFILES:
        raise ValueError('unknown native profile')
    if not isinstance(reader.variant, NativeVariant):
        raise TypeError('native reader variant must be a NativeVariant')
    if (
        type(reader.variant_word) is not int or
        not 0 < reader.variant_word <= 0xFFFFFFFF
    ):
        raise ValueError('native reader variant word must be a non-zero u32')
    if reader.variant_word != reader.variant.word:
        raise ValueError('native reader variant word mismatch')
    if not _is_native_sector_graph(sector_bytes):
        raise ValueError('invalid sector graph')
    sector_structure = parse_native_sector_structure(sector_bytes)
    if (
        sector_structure.target_code != target.code or
        sector_structure.profile_code != NATIVE_PROFILES[profile] or
        sector_structure.layout_tag != reader.variant.layout_tag
    ):
        raise ValueError('native Sector Graph context mismatch')
    if not isinstance(reader.stage0, bytes) or not reader.stage0:
        raise ValueError('native stage0 section must be non-empty bytes')
    if not isinstance(reader.main_reader, bytes) or not reader.main_reader:
        raise ValueError('native main reader section must be non-empty bytes')
    for name, value in (('AOT', aot_bytes), ('Cython', cython_bytes)):
        if value is not None and (not isinstance(value, bytes) or not value):
            raise ValueError('{} section must be non-empty bytes'.format(name))
    profile_code = NATIVE_PROFILES[profile]
    rng = random.Random(
        int(seed) ^ target.code ^ (profile_code << 8) ^
        reader.variant_word ^ 0x5354414745305634
    )
    marker = bytes(rng.getrandbits(8) for _ in range(16))
    nonce = bytes(rng.getrandbits(8) for _ in range(24))
    cipher, tag = xchacha20_poly1305_seal(
        _stage0_key(project_token, target.code, profile_code,
                    marker, reader.variant),
        nonce,
        _stage0_ad(target.code, profile_code, marker, reader.variant),
        reader.main_reader,
    )
    section_values = [
        (NATIVE_PREFIX_V4_SECTION_STAGE0,
         NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED, reader.stage0),
        (NATIVE_PREFIX_V4_SECTION_MAIN_READER,
         NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED, cipher),
        (NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
         NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED, sector_bytes),
    ]
    if aot_bytes is not None:
        section_values.append((NATIVE_PREFIX_V4_SECTION_AOT, 0, aot_bytes))
    if cython_bytes is not None:
        section_values.append((NATIVE_PREFIX_V4_SECTION_CYTHON, 0, cython_bytes))
    packed_sections = []
    for kind, flags, plain in section_values:
        name = NATIVE_PREFIX_V4_SECTION_NAMES[kind]
        packed = (
            compression_metrics.pack(plain, name)
            if compression_metrics is not None else pack_lossless(plain)
        )
        packed_sections.append((kind, flags, plain, packed))
    section_count = len(packed_sections)
    header_size = (
        NATIVE_PREFIX_V4_FIXED_HEADER_SIZE +
        section_count * NATIVE_PREFIX_V4_SECTION_DESCRIPTOR_SIZE + 16
    )
    total_size = header_size + sum(len(packed.data) for _, _, _, packed in packed_sections)
    header = bytearray(NATIVE_PREFIX_MAGIC_V4)
    header.extend(struct.pack(
        _NATIVE_PREFIX_V4_FIXED_FORMAT,
        NATIVE_PREFIX_VERSION_V4,
        target.code,
        profile_code,
        0,
        reader.variant_word,
        marker,
        section_count,
        NATIVE_PREFIX_V4_SECTION_DESCRIPTOR_SIZE,
        header_size,
        total_size,
        nonce,
        tag,
    ))
    payload_offset = header_size
    packed_payload = bytearray()
    for ordinal, (kind, flags, plain, packed) in enumerate(packed_sections):
        header.extend(struct.pack(
            _NATIVE_PREFIX_V4_DESCRIPTOR_FORMAT,
            kind,
            flags,
            packed.codec,
            0,
            ordinal,
            payload_offset,
            len(plain),
            len(packed.data),
            _blake(plain),
            _blake(packed.data),
        ))
        packed_payload.extend(packed.data)
        payload_offset += len(packed.data)
    if len(header) + 16 != header_size or payload_offset != total_size:
        raise AssertionError('invalid Prefix V4 manifest layout')
    header_key = _native_prefix_v4_header_key(
        project_token, target.code, profile_code, reader.variant_word, marker,
    )
    header_tag = _blake(
        b'pyobfuscator-native-prefix-v4-header-tag\0' +
        bytes(header) + bytes(packed_payload),
        key=header_key,
        size=16,
    )
    return bytes(header + header_tag + packed_payload)

def parse_native_prefix_v4(
    prefix: bytes,
    project_token: bytes,
    *,
    expected_target=None,
    expected_profile=None,
    expected_variant_word: Optional[int] = None,
) -> NativePrefixV4:
    """Parse and authenticate one complete Prefix V4 byte string."""

    if not isinstance(prefix, bytes):
        raise TypeError('native Prefix V4 input must be bytes')
    if len(project_token) != 32:
        raise ValueError('native project token must contain 32 bytes')
    minimum_size = (
        NATIVE_PREFIX_V4_FIXED_HEADER_SIZE +
        3 * NATIVE_PREFIX_V4_SECTION_DESCRIPTOR_SIZE + 16
    )
    if len(prefix) < minimum_size or not prefix.startswith(NATIVE_PREFIX_MAGIC_V4):
        raise ValueError('invalid native Prefix V4 header')
    fixed_start = len(NATIVE_PREFIX_MAGIC_V4)
    fixed_end = NATIVE_PREFIX_V4_FIXED_HEADER_SIZE
    try:
        (
            version, target_code, profile_code, flags, variant_word, marker,
            section_count, descriptor_size, header_size, total_size, nonce, tag,
        ) = struct.unpack(
            _NATIVE_PREFIX_V4_FIXED_FORMAT, prefix[fixed_start:fixed_end],
        )
    except struct.error:
        raise ValueError('invalid native Prefix V4 fixed header') from None
    valid_target_codes = {values[0] for values in NATIVE_TARGETS.values()}
    valid_profile_codes = set(NATIVE_PROFILES.values())
    expected_header_size = (
        NATIVE_PREFIX_V4_FIXED_HEADER_SIZE +
        section_count * NATIVE_PREFIX_V4_SECTION_DESCRIPTOR_SIZE + 16
    )
    if (
        version != NATIVE_PREFIX_VERSION_V4 or
        target_code not in valid_target_codes or
        profile_code not in valid_profile_codes or flags != 0 or
        not variant_word or section_count < 3 or section_count > 5 or
        descriptor_size != NATIVE_PREFIX_V4_SECTION_DESCRIPTOR_SIZE or
        header_size != expected_header_size or total_size != len(prefix) or
        header_size > total_size
    ):
        raise ValueError('invalid native Prefix V4 metadata')
    if expected_target is not None:
        if isinstance(expected_target, NativeTarget):
            expected_target_code = expected_target.code
        elif isinstance(expected_target, str):
            expected_target_code = resolve_native_target(expected_target).code
        elif type(expected_target) is int:
            expected_target_code = expected_target
        else:
            raise TypeError('invalid expected native target')
        if target_code != expected_target_code:
            raise ValueError('native Prefix V4 target mismatch')
    if expected_profile is not None:
        if isinstance(expected_profile, str):
            if expected_profile not in NATIVE_PROFILES:
                raise ValueError('unknown expected native profile')
            expected_profile_code = NATIVE_PROFILES[expected_profile]
        elif type(expected_profile) is int:
            expected_profile_code = expected_profile
        else:
            raise TypeError('invalid expected native profile')
        if profile_code != expected_profile_code:
            raise ValueError('native Prefix V4 profile mismatch')
    if expected_variant_word is not None:
        if type(expected_variant_word) is not int:
            raise TypeError('invalid expected native variant word')
        if variant_word != expected_variant_word:
            raise ValueError('native Prefix V4 variant mismatch')
    descriptor_start = NATIVE_PREFIX_V4_FIXED_HEADER_SIZE
    descriptor_end = descriptor_start + section_count * descriptor_size
    header_tag = prefix[descriptor_end:header_size]
    if len(header_tag) != 16:
        raise ValueError('invalid native Prefix V4 header tag')
    header_key = _native_prefix_v4_header_key(
        project_token, target_code, profile_code, variant_word, marker,
    )
    expected_header_tag = _blake(
        b'pyobfuscator-native-prefix-v4-header-tag\0' +
        prefix[:descriptor_end] + prefix[header_size:],
        key=header_key,
        size=16,
    )
    if not hmac.compare_digest(header_tag, expected_header_tag):
        raise ValueError('native Prefix V4 authentication failed')
    descriptors = []
    seen = set()
    expected_offset = header_size
    for ordinal in range(section_count):
        start = descriptor_start + ordinal * descriptor_size
        end = start + descriptor_size
        try:
            (
                kind, section_flags, codec, reserved, stored_ordinal,
                offset, raw_size, packed_size, raw_digest, packed_digest,
            ) = struct.unpack(_NATIVE_PREFIX_V4_DESCRIPTOR_FORMAT, prefix[start:end])
        except struct.error:
            raise ValueError('invalid native Prefix V4 section descriptor') from None
        expected_flags = (
            NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED
            if kind in NATIVE_PREFIX_V4_REQUIRED_SECTIONS else 0
        )
        if (
            kind not in NATIVE_PREFIX_V4_SECTION_NAMES or kind in seen or
            section_flags != expected_flags or codec not in (0, 1, 2) or
            reserved != 0 or stored_ordinal != ordinal or
            offset != expected_offset or not raw_size or not packed_size or
            packed_size > total_size - offset
        ):
            raise ValueError('invalid native Prefix V4 section metadata')
        packed = prefix[offset:offset + packed_size]
        if len(packed) != packed_size or _blake(packed) != packed_digest:
            raise ValueError('native Prefix V4 packed section digest mismatch')
        try:
            plain = unpack_lossless(codec, packed, raw_size)
        except ValueError:
            raise ValueError('native Prefix V4 section decode failed') from None
        if _blake(plain) != raw_digest:
            raise ValueError('native Prefix V4 raw section digest mismatch')
        descriptors.append(NativePrefixV4Section(
            kind=kind,
            flags=section_flags,
            codec=codec,
            offset=offset,
            raw_size=raw_size,
            packed_size=packed_size,
            raw_digest=raw_digest,
            packed_digest=packed_digest,
            data=plain,
            packed_data=packed,
        ))
        seen.add(kind)
        expected_offset += packed_size
    canonical_kinds = tuple(
        kind for kind in (
            NATIVE_PREFIX_V4_SECTION_STAGE0,
            NATIVE_PREFIX_V4_SECTION_MAIN_READER,
            NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH,
            NATIVE_PREFIX_V4_SECTION_AOT,
            NATIVE_PREFIX_V4_SECTION_CYTHON,
        ) if kind in seen
    )
    sector_structure = parse_native_sector_structure(descriptors[2].data)
    if (
        not NATIVE_PREFIX_V4_REQUIRED_SECTIONS.issubset(seen) or
        tuple(section.kind for section in descriptors) != canonical_kinds or
        expected_offset != total_size or
        sector_structure.target_code != target_code or
        sector_structure.profile_code != profile_code
    ):
        raise ValueError('invalid native Prefix V4 section set')
    return NativePrefixV4(
        target_code=target_code,
        profile_code=profile_code,
        flags=flags,
        variant_word=variant_word,
        marker=marker,
        nonce=nonce,
        tag=tag,
        sections=tuple(descriptors),
        header_size=header_size,
        total_size=total_size,
    )

def _native_metadata_kind(value: object) -> str:
    if value in (NATIVE_METADATA_KIND_AOT, SECTOR_KIND_AOT_METADATA):
        return NATIVE_METADATA_KIND_AOT
    if value in (NATIVE_METADATA_KIND_CYTHON, SECTOR_KIND_CYTHON_METADATA):
        return NATIVE_METADATA_KIND_CYTHON
    raise ValueError('unknown native metadata kind')

def _native_metadata_digest(value: object, label: str) -> bytes:
    if isinstance(value, bytes):
        digest = value
    elif isinstance(value, str):
        try:
            digest = bytes.fromhex(value)
        except ValueError:
            raise ValueError('{} must be hexadecimal'.format(label)) from None
    else:
        raise TypeError('{} must be bytes or hexadecimal text'.format(label))
    if len(digest) != 32:
        raise ValueError('{} must contain 32 bytes'.format(label))
    return digest

def build_native_metadata_note(
    kind: Union[str, int],
    api_level: int,
    manifest_digest: Union[bytes, str],
) -> bytes:
    """Build one canonical compact AOT or Cython metadata note."""

    metadata_kind = _native_metadata_kind(kind)
    if type(api_level) is not int or not 0 <= api_level <= 0xFFFF:
        raise ValueError('native metadata API must be a u16')
    digest = _native_metadata_digest(
        manifest_digest, 'native metadata manifest digest',
    )
    return (
        NATIVE_METADATA_NOTE_MAGICS[metadata_kind] +
        struct.pack('>H', api_level) + digest
    )

def parse_native_metadata_note(
    payload: bytes,
    *,
    expected_kind: Optional[Union[str, int]] = None,
    expected_api: Optional[int] = None,
    expected_manifest_digest: Optional[Union[bytes, str]] = None,
    allow_legacy_cython: bool = True,
) -> NativeMetadataNote:
    """Parse the compact AOT/Cython metadata note.

    Canonical Cython notes use ``PYOCY1``.  Existing Cython producers used
    the AOT magic, so that spelling is accepted as Cython only when the
    caller explicitly identifies the expected kind.  Arbitrary low-level
    Prefix V4 payloads are intentionally outside this API and remain valid
    through :func:`parse_native_prefix_v4`.
    """

    if not isinstance(payload, bytes):
        raise TypeError('native metadata note must be bytes')
    magic = next(
        (candidate for candidate in NATIVE_METADATA_NOTE_MAGICS.values()
         if payload.startswith(candidate)),
        None,
    )
    if magic is None:
        raise ValueError('invalid native metadata note magic')
    expected_size = len(magic) + 2 + 32
    if len(payload) != expected_size:
        raise ValueError('invalid native metadata note size')
    if magic == NATIVE_METADATA_NOTE_AOT_MAGIC:
        kind = NATIVE_METADATA_KIND_AOT
        legacy = False
    elif magic == NATIVE_METADATA_NOTE_CYTHON_MAGIC:
        kind = NATIVE_METADATA_KIND_CYTHON
        legacy = False
    if expected_kind is not None:
        requested_kind = _native_metadata_kind(expected_kind)
        if (
            requested_kind == NATIVE_METADATA_KIND_CYTHON and
            kind == NATIVE_METADATA_KIND_AOT and
            allow_legacy_cython
        ):
            kind = requested_kind
            legacy = True
        elif kind != requested_kind:
            raise ValueError('native metadata note kind mismatch')
    api_offset = len(magic)
    api_level = struct.unpack('>H', payload[api_offset:api_offset + 2])[0]
    manifest_digest = payload[api_offset + 2:]
    if expected_api is not None:
        if type(expected_api) is not int or not 0 <= expected_api <= 0xFFFF:
            raise ValueError('invalid expected native metadata API')
        if api_level != expected_api:
            raise ValueError('native metadata note API mismatch')
    if expected_manifest_digest is not None:
        expected_digest = _native_metadata_digest(
            expected_manifest_digest, 'expected native metadata digest',
        )
        if not hmac.compare_digest(manifest_digest, expected_digest):
            raise ValueError('native metadata note digest mismatch')
    return NativeMetadataNote(
        kind=kind,
        magic=magic,
        api_level=api_level,
        manifest_digest=manifest_digest,
        legacy=legacy,
    )

def validate_native_prefix_v4_sector_linkage(
    prefix_or_bytes: Union[NativePrefixV4, NativePrefixV5, bytes],
    sector_bytes: Optional[bytes] = None,
    project_token: Optional[bytes] = None,
    *,
    expected_target=None,
    expected_profile=None,
    expected_variant_word: Optional[int] = None,
    expected_variant: Optional[NativeVariant] = None,
    expected_layout_tag: Optional[int] = None,
    expected_api: Optional[int] = None,
    expected_aot_manifest_digest: Optional[Union[bytes, str]] = None,
    expected_cython_manifest_digest: Optional[Union[bytes, str]] = None,
    allow_legacy_payloads: bool = False,
    allow_legacy_cython: bool = True,
) -> NativePrefixV4SectorLinkage:
    """Validate Prefix V4/V5 optional metadata against its Sector Graph.

    This is deliberately separate from the low-level Prefix V4 parser.  A
    legacy caller can continue to use arbitrary AOT/Cython fixture bytes;
    callers that are publishing Android metadata opt into this stricter
    relationship check.
    """

    if type(allow_legacy_payloads) is not bool:
        raise TypeError('allow_legacy_payloads must be a boolean')
    if type(allow_legacy_cython) is not bool:
        raise TypeError('allow_legacy_cython must be a boolean')
    if expected_variant is not None:
        if not isinstance(expected_variant, NativeVariant):
            raise TypeError('invalid expected native variant')
        if (
            expected_variant_word is not None and
            expected_variant_word != expected_variant.word
        ):
            raise ValueError('native Prefix V4 variant mismatch')
        expected_variant_word = expected_variant.word
        if (
            expected_layout_tag is not None and
            expected_layout_tag != expected_variant.layout_tag
        ):
            raise ValueError('native Prefix V4/Sector Graph layout mismatch')
        expected_layout_tag = expected_variant.layout_tag
    if isinstance(prefix_or_bytes, (NativePrefixV4, NativePrefixV5)):
        prefix = prefix_or_bytes
        if any(value is not None for value in (
            expected_target, expected_profile, expected_variant_word,
        )):
            expected_prefix_target = prefix.target_name
            if expected_target is not None:
                if isinstance(expected_target, NativeTarget):
                    expected_target = expected_target.name
                if isinstance(expected_target, str):
                    if expected_target != expected_prefix_target:
                        raise ValueError('native Prefix target mismatch')
                elif type(expected_target) is int and expected_target != prefix.target_code:
                    raise ValueError('native Prefix target mismatch')
                elif not isinstance(expected_target, (str, NativeTarget)) and type(expected_target) is not int:
                    raise TypeError('invalid expected native target')
            if expected_profile is not None:
                if isinstance(expected_profile, str):
                    if expected_profile not in NATIVE_PROFILES:
                        raise ValueError('unknown expected native profile')
                    expected_profile_code = NATIVE_PROFILES[expected_profile]
                elif type(expected_profile) is int:
                    expected_profile_code = expected_profile
                else:
                    raise TypeError('invalid expected native profile')
                if prefix.profile_code != expected_profile_code:
                    raise ValueError('native Prefix profile mismatch')
            if expected_variant_word is not None:
                if type(expected_variant_word) is not int:
                    raise TypeError('invalid expected native variant word')
                if prefix.variant_word != expected_variant_word:
                    raise ValueError('native Prefix variant mismatch')
    elif isinstance(prefix_or_bytes, bytes):
        if not isinstance(project_token, bytes):
            raise TypeError('project token is required for native Prefix bytes')
        if prefix_or_bytes.startswith(NATIVE_PREFIX_MAGIC_V5):
            prefix = parse_native_prefix_v5(
                prefix_or_bytes,
                project_token,
                expected_target=expected_target,
                expected_profile=expected_profile,
                expected_variant_word=expected_variant_word,
            )
        else:
            prefix = parse_native_prefix_v4(
                prefix_or_bytes,
                project_token,
                expected_target=expected_target,
                expected_profile=expected_profile,
                expected_variant_word=expected_variant_word,
            )
    else:
        raise TypeError('native Prefix input must be bytes, NativePrefixV4, or NativePrefixV5')

    if isinstance(prefix, NativePrefixV5):
        for section in prefix.sections:
            if section.kind == NATIVE_PREFIX_V4_SECTION_STAGE0:
                if not (
                    section.flags == (
                        NATIVE_PREFIX_V4_SECTION_FLAG_REQUIRED |
                        NATIVE_PREFIX_V5_SECTION_FLAG_CLEAR_STAGE0
                    ) and
                    section.nonce == b'\0' * 24 and
                    section.tag == b'\0' * 16
                ):
                    raise ValueError('native Prefix V5 bootstrap binding mismatch')
            elif not section.encrypted or not any(section.nonce) or not any(section.tag):
                raise ValueError('native Prefix V5 section AEAD binding mismatch')

    embedded_sector = prefix.payload(NATIVE_PREFIX_V4_SECTION_SECTOR_GRAPH)
    if embedded_sector is None:
        raise ValueError('native Prefix has no Sector Graph section')
    if sector_bytes is None:
        sector_bytes = embedded_sector
    elif not isinstance(sector_bytes, bytes):
        raise TypeError('native Sector Graph input must be bytes')
    elif sector_bytes != embedded_sector:
        raise ValueError('native Prefix/Sector Graph payload mismatch')
    sector = parse_native_sector_structure(sector_bytes)
    if (
        sector.target_code != prefix.target_code or
        sector.profile_code != prefix.profile_code
    ):
        raise ValueError('native Prefix/Sector Graph context mismatch')
    if expected_layout_tag is not None:
        if type(expected_layout_tag) is not int or not 0 <= expected_layout_tag <= 0x3F:
            raise ValueError('invalid expected native Sector Graph layout tag')
        if sector.layout_tag != expected_layout_tag:
            raise ValueError('native Prefix V4/Sector Graph layout mismatch')

    def _section_note(section_kind: int, sector_kind: int, expected_digest, label: str):
        section = prefix.section(section_kind)
        record_count = (
            sector.aot_metadata_records
            if sector_kind == SECTOR_KIND_AOT_METADATA
            else sector.cython_metadata_records
        )
        if section is None:
            if record_count:
                raise ValueError(
                    'native {} metadata linkage requires a Prefix V4 section'.format(label),
                )
            return None
        if record_count != 1:
            raise ValueError(
                'native {} metadata linkage requires exactly one Sector record'.format(label),
            )
        if allow_legacy_payloads and not any(
            len(section.data) == len(magic) + 2 + 32 and
            section.data.startswith(magic)
            for magic in NATIVE_METADATA_NOTE_MAGICS.values()
        ):
            return None
        return parse_native_metadata_note(
            section.data,
            expected_kind=label.lower(),
            expected_api=expected_api,
            expected_manifest_digest=expected_digest,
            allow_legacy_cython=allow_legacy_cython,
        )

    aot_note = _section_note(
        NATIVE_PREFIX_V4_SECTION_AOT, SECTOR_KIND_AOT_METADATA,
        expected_aot_manifest_digest, 'AOT',
    )
    cython_note = _section_note(
        NATIVE_PREFIX_V4_SECTION_CYTHON, SECTOR_KIND_CYTHON_METADATA,
        expected_cython_manifest_digest, 'Cython',
    )
    return NativePrefixV4SectorLinkage(
        prefix=prefix,
        sector=sector,
        aot_note=aot_note,
        cython_note=cython_note,
    )

def validate_native_prefix_v5_sector_linkage(
    prefix_or_bytes: Union[NativePrefixV5, bytes],
    sector_bytes: Optional[bytes] = None,
    project_token: Optional[bytes] = None,
    **kwargs,
) -> NativePrefixV4SectorLinkage:
    """Validate the V5-only authenticated Prefix/Sector relationship.

    Keep the V4 helper as the compatibility implementation, but reject a
    caller that accidentally feeds a legacy Prefix to a V5 release boundary.
    """

    if isinstance(prefix_or_bytes, bytes):
        if not prefix_or_bytes.startswith(NATIVE_PREFIX_MAGIC_V5):
            raise ValueError('native Prefix V5 magic is required')
    elif not isinstance(prefix_or_bytes, NativePrefixV5):
        raise TypeError('native Prefix V5 input must be bytes or NativePrefixV5')
    return validate_native_prefix_v4_sector_linkage(
        prefix_or_bytes,
        sector_bytes,
        project_token,
        **kwargs,
    )

validate_native_prefix_sector_linkage = validate_native_prefix_v4_sector_linkage

def build_native_prefix(
    reader: NativeReaderBuild,
    sector_bytes: bytes,
    project_token: bytes,
    seed: int,
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> bytes:

    target = reader.target
    profile = reader.profile
    if len(project_token) != 32:
        raise ValueError('native project token must contain 32 bytes')
    if profile not in NATIVE_PROFILES:
        raise ValueError('unknown native profile')
    if not sector_bytes.startswith(SGR_MAGIC):
        raise ValueError("invalid sector graph")
    seed_value = int(seed)
    rng = random.Random(
        seed_value ^ target.code ^ (NATIVE_PROFILES[profile] << 8) ^
        reader.variant_word ^ 0x5354414745305632
    )
    marker = bytes(rng.getrandbits(8) for _ in range(16))
    nonce = bytes(rng.getrandbits(8) for _ in range(24))
    cipher, tag = xchacha20_poly1305_seal(
        _stage0_key(project_token, target.code, NATIVE_PROFILES[profile],
                    marker, reader.variant),
        nonce,
        _stage0_ad(target.code, NATIVE_PROFILES[profile], marker,
                   reader.variant),
        reader.main_reader,
    )
    section_values = (
        ('native-stage0', reader.stage0),
        ('native-main-reader-ciphertext', cipher),
        ('native-sector-graph', sector_bytes),
    )
    sections = tuple(
        compression_metrics.pack(value, name)
        if compression_metrics is not None else pack_lossless(value)
        for name, value in section_values
    )
    packed_payload = b''.join(section.data for section in sections)
    header = bytearray(NATIVE_PREFIX_MAGIC_V3)
    header.extend(bytes((
        NATIVE_PREFIX_VERSION_V3, target.code, NATIVE_PROFILES[profile], 0,
    )))
    header.extend(_u32(reader.variant_word))
    header.extend(marker)
    for section, plain in zip(sections, (reader.stage0, cipher, sector_bytes)):
        header.extend(bytes((section.codec,)))
        header.extend(_u64(len(plain)))
        header.extend(_u64(len(section.data)))
        header.extend(_blake(plain))
        header.extend(_blake(section.data))
    header.extend(nonce)
    header.extend(tag)
    header_key = _blake(
        b'pyobfuscator-native-prefix-v3-header-key\0' +
        bytes((target.code, NATIVE_PROFILES[profile])) +
        _u32(reader.variant_word) + marker,
        key=project_token,
    )
    header_tag = _blake(
        b'pyobfuscator-native-prefix-v3-header-tag\0' +
        bytes(header) + packed_payload,
        key=header_key,
        size=16,
    )
    header.extend(header_tag)
    header.extend(packed_payload)
    return bytes(header)

def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()

def _llvm_argument_list(value, name: str, *, required: bool) -> Tuple[str, ...]:
    if not isinstance(value, list) or (required and not value):
        raise RuntimeError('LLVM toolchain manifest requires a non-empty {} list'.format(name))
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or '\x00' in item:
            raise RuntimeError('LLVM toolchain manifest has an invalid {} entry'.format(name))
        lowered = item.replace('\\', '/').lower()
        if (
            any(forbidden in lowered for forbidden in _LLVM_FORBIDDEN_SOURCES) or
            lowered.endswith(('.c', '.cc', '.cpp', '.cxx', '.h', '.hpp'))
        ):
            raise RuntimeError('LLVM toolchain manifest may not name native source files')
        result.append(item)
    return tuple(result)

def _is_clang_cl(compiler: Path) -> bool:
    return compiler.name.lower().startswith('clang-cl')

def _llvm_compile_command(
    compiler: Path,
    source: Path,
    output: Path,
    target: NativeTarget,
    target_flags: Sequence[str],
    pass_flags: Sequence[str],
    include_dirs: Sequence[Path] = (),
) -> list:

    if _is_clang_cl(compiler):
        if target.platform != 'win':
            raise RuntimeError('clang-cl cannot build the Android native target')
        command = [str(compiler), '/nologo', '/c', str(source), '/Fo' + str(output)]
        command.extend('/I' + str(directory) for directory in include_dirs)
    else:
        command = [str(compiler), '-c', str(source), '-o', str(output)]
        command.extend('-I' + str(directory) for directory in include_dirs)
        if target.platform == 'android':
            command.extend((
                '--target={}'.format(android_target_config(target.name)['triple']),
                '-fPIC',
            ))
    command.extend(target_flags)
    command.extend(pass_flags)
    return command

def _validate_llvm_pass_probe(toolchain: LlvmToolchain, target: NativeTarget) -> None:

    with tempfile.TemporaryDirectory(prefix='pyobf-llvm-probe-') as directory:
        root = Path(directory)
        source = root / 'probe.c'
        output = root / ('probe.obj' if target.platform == 'win' else 'probe.o')
        source.write_text(
            'unsigned int pyo_llvm_probe(unsigned int value) { return value + 1u; }\n',
            encoding='ascii',
        )
        command = _llvm_compile_command(
            toolchain.compiler, source, output, target,
            toolchain.target_flags, toolchain.pass_flags,
        )
        try:
            completed = subprocess.run(
                command,
                cwd=str(root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError('LLVM pass availability probe failed') from None
        if completed.returncode or not output.is_file() or output.stat().st_size == 0:
            raise RuntimeError('LLVM toolchain does not accept the pinned pass set')

def validate_llvm_toolchain(manifest_path: Path, target: NativeTarget) -> LlvmToolchain:

    if not isinstance(target, NativeTarget):
        raise TypeError('target must be a NativeTarget')
    path = Path(manifest_path)
    if not path.is_file():
        raise RuntimeError('LLVM toolchain manifest is unavailable')
    try:
        raw = path.read_bytes()
        payload = json.loads(raw.decode('utf-8'))
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
        raise RuntimeError('LLVM toolchain manifest is invalid') from None
    if not isinstance(payload, dict):
        raise RuntimeError('LLVM toolchain manifest must be an object')
    if any(name in payload for name in ('sources', 'input_sources', 'allowed_sources')):
        raise RuntimeError('LLVM toolchain manifest may not select native source files')
    compiler_text = payload.get('compiler')
    expected_hash = payload.get('compiler_sha256')
    version_text = payload.get('version_text')
    targets = payload.get('targets')
    if not isinstance(compiler_text, str) or not compiler_text:
        raise RuntimeError('LLVM toolchain manifest requires an absolute compiler path')
    compiler = Path(compiler_text)
    if not compiler.is_absolute() or not compiler.is_file():
        raise RuntimeError('LLVM compiler path is unavailable')
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        raise RuntimeError('LLVM toolchain manifest has an invalid compiler hash')
    try:
        int(expected_hash, 16)
    except ValueError:
        raise RuntimeError('LLVM toolchain manifest has an invalid compiler hash') from None
    actual_hash = _file_sha256(compiler)
    if actual_hash.lower() != expected_hash.lower():
        raise RuntimeError('LLVM compiler hash does not match the pinned manifest')
    if not isinstance(version_text, str) or not version_text.strip():
        raise RuntimeError('LLVM toolchain manifest requires version_text')
    if not isinstance(targets, list) or not targets or any(
        not isinstance(name, str) or name not in _LLVM_ALLOWED_TARGETS
        for name in targets
    ):
        raise RuntimeError('LLVM toolchain manifest has invalid targets')
    if target.name not in targets:
        raise RuntimeError('LLVM toolchain manifest does not permit {}'.format(target.name))
    target_flags = _llvm_argument_list(payload.get('target_flags'), 'target_flags', required=True)
    pass_flags = _llvm_argument_list(payload.get('pass_flags'), 'pass_flags', required=True)
    if not any('llvm' in item.lower() or 'fla' in item.lower() or 'bcf' in item.lower()
               or 'sub' in item.lower() for item in pass_flags):
        raise RuntimeError('LLVM toolchain manifest does not declare an OLLVM pass')
    try:
        completed = subprocess.run(
            [str(compiler), '--version'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('LLVM compiler version probe failed') from None
    actual_version = (
        completed.stdout.decode('utf-8', 'replace') +
        completed.stderr.decode('utf-8', 'replace')
    )
    if (
        completed.returncode or version_text not in actual_version or
        'clang' not in actual_version.lower()
    ):
        raise RuntimeError('LLVM compiler version does not match the pinned manifest')
    fingerprint = hashlib.sha256(
        b'pyobfuscator-llvm-toolchain-v1\0' + raw + b'\0' +
        actual_hash.encode('ascii') + b'\0' + actual_version.encode('utf-8')
    ).hexdigest()
    toolchain = LlvmToolchain(
        compiler=compiler,
        compiler_sha256=actual_hash,
        version_text=version_text,
        targets=tuple(targets),
        target_flags=target_flags,
        pass_flags=pass_flags,
        fingerprint=fingerprint,
    )
    _validate_llvm_pass_probe(toolchain, target)
    return toolchain

def _find_python_include() -> Optional[Path]:
    candidates = []
    prefix = Path(os.environ.get("CONDA_PREFIX", ""))
    if prefix:
        candidates.append(prefix / "include")
    candidates.append(Path(os.sys.prefix) / "include")
    for candidate in candidates:
        if (candidate / "Python.h").is_file():
            return candidate
    return None

def _find_python_lib(include: Path) -> Optional[Path]:
    root = include.parent
    candidates = list((root / "libs").glob("python3*.lib"))
    return candidates[0] if candidates else None

def _run(command: Sequence[str], cwd: Optional[Path] = None) -> None:
    completed = subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode:
        detail = (
            completed.stdout.decode('utf-8', 'replace') + '\n' +
            completed.stderr.decode('utf-8', 'replace')
        ).strip()
        raise RuntimeError('native build failed: {}'.format(detail))

def _windows_vcvars() -> Optional[Path]:
    # Prefer an explicit caller-provided location.  Otherwise use the
    # Visual Studio installer locator instead of embedding any host path.
    value = os.environ.get('PYO_MSVC_VCVARS')
    if value:
        candidate = Path(value).expanduser()
        return candidate if candidate.is_file() else None

    install_root = os.environ.get('VSINSTALLDIR')
    if install_root:
        candidate = Path(install_root) / 'VC' / 'Auxiliary' / 'Build' / 'vcvars64.bat'
        if candidate.is_file():
            return candidate

    program_files_x86 = os.environ.get('ProgramFiles(x86)')
    if program_files_x86:
        vswhere = Path(program_files_x86) / 'Microsoft Visual Studio' / 'Installer' / 'vswhere.exe'
        if vswhere.is_file():
            try:
                result = subprocess.run(
                    [str(vswhere), '-latest', '-products', '*', '-requires',
                     'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
                     '-property', 'installationPath'],
                    check=False, capture_output=True, text=True, timeout=10,
                )
                if result.returncode == 0 and result.stdout.strip():
                    candidate = (Path(result.stdout.strip()) / 'VC' / 'Auxiliary' /
                                 'Build' / 'vcvars64.bat')
                    if candidate.is_file():
                        return candidate
            except (OSError, subprocess.SubprocessError):
                pass
    return None

def _build_msvc_dll(
    output: Path,
    sources: Sequence[Path],
    include: Path,
    python_lib: Optional[Path],
    native: Path,
    variant_include: Path,
    vendor_blake: Path,
    temp: Path,
    vendor_xz: Optional[Path] = None,
) -> None:
    vcvars = _windows_vcvars()
    if vcvars is None:
        raise RuntimeError('Windows native target requires vcvars64.bat')
    if shutil.which('cl.exe') is None and not vcvars.is_file():
        raise RuntimeError('Windows native target requires MSVC cl.exe')
    obj_dir = temp / ('obj-' + output.stem)
    obj_dir.mkdir()
    command = [
        'cl.exe', '/nologo', '/LD', '/O2', '/EHsc-',
        '/D', 'PYO_SECTOR_BUILD_DLL',
        '/D', 'Py_LIMITED_API=0x03090000',
        '/I' + str(variant_include), '/I' + str(include),
        '/I' + str(native), '/I' + str(vendor_blake),
        '/Fo' + str(obj_dir) + os.sep,
        '/Fe:' + str(output),
    ] + [str(item) for item in sources] + ['/link', '/Brepro']
    if vendor_xz is not None:
        command.insert(command.index('/Fo' + str(obj_dir) + os.sep), '/I' + str(vendor_xz / 'userspace'))
        command.insert(command.index('/Fo' + str(obj_dir) + os.sep), '/I' + str(vendor_xz / 'linux' / 'include' / 'linux'))
        command.insert(command.index('/Fo' + str(obj_dir) + os.sep), '/I' + str(vendor_xz / 'linux' / 'lib' / 'xz'))
    if python_lib is not None:
        command.append(str(python_lib))
    command_text = subprocess.list2cmdline(command)

    response = temp / 'build-native.cmd'
    with response.open('w', encoding='ascii', newline='') as handle:
        handle.write(
            '@echo off\r\n'
            'call "{}" >nul\r\n'
            'if errorlevel 1 exit /b %errorlevel%\r\n'
            '{}\r\n'
            'exit /b %errorlevel%\r\n'.format(str(vcvars), command_text)
        )
    _run(['cmd.exe', '/d', '/c', str(response)], cwd=temp)

def _build_android_so(
    output: Path,
    sources: Sequence[Path],
    native: Path,
    variant_include: Path,
    vendor_blake: Path,
    temp: Path,
    vendor_xz: Optional[Path] = None,
    *,
    family: str,
    target_name: str = 'android-arm64-api24',
) -> 'AndroidElfInspection':
    """Build and statically audit one Android gate or Sector shared object.

    The Android loader uses a narrow dlsym ABI.  This helper makes that ABI a
    linker-enforced contract instead of relying on a best-effort visibility
    convention in C sources.  It deliberately does not share the AOT metadata
    note requirement: gate and Sector images are authenticated by Prefix V5
    and the runtime transaction graph rather than an AOT manifest note.
    """
    explicit = os.environ.get('ANDROID_NDK_HOME') or os.environ.get('ANDROID_NDK_ROOT')
    candidates = [Path(explicit).expanduser()] if explicit else []
    sdk_root = os.environ.get('ANDROID_SDK_ROOT') or os.environ.get('ANDROID_HOME')
    if sdk_root:
        sdk_path = Path(sdk_root).expanduser()
        ndk_dir = sdk_path / 'ndk'
        if ndk_dir.is_dir():
            candidates.extend(sorted(
                (item for item in ndk_dir.iterdir() if item.is_dir()),
                key=lambda item: item.name, reverse=True,
            ))
        bundled = sdk_path / 'ndk-bundle'
        if bundled.is_dir():
            candidates.append(bundled)
    clang = None
    for ndk in candidates:
        candidate = (
            ndk / 'toolchains' / 'llvm' / 'prebuilt' /
            'windows-x86_64' / 'bin' / 'clang.exe'
        )
        if candidate.is_file():
            clang = candidate
            break
    if clang is None:
        raise RuntimeError('Android native target requires NDK clang.exe for API 24')
    if family == 'stage0':
        exports = ANDROID_STAGE0_ABI_EXPORTS
    elif family == 'sector':
        exports = ANDROID_SECTOR_ABI_EXPORTS
    else:
        raise ValueError('Android native image family is invalid')
    version_script = _write_android_version_script(temp, family, exports)
    build_root = native.parent.resolve()
    command = [
        str(clang), '--target={}'.format(android_target_config(target_name)['triple']),
        '-shared', '-fPIC',
        '-std=c11', '-O2', '-DNDEBUG', '-fvisibility=hidden',
        '-fno-semantic-interposition', '-ffunction-sections', '-fdata-sections',
        '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2', '-fno-ident',
        '-ffile-prefix-map={}={}'.format(temp.resolve(), '.'),
        '-fdebug-prefix-map={}={}'.format(temp.resolve(), '.'),
        '-ffile-prefix-map={}={}'.format(build_root, '.'),
        '-fdebug-prefix-map={}={}'.format(build_root, '.'),
        '-DPYO_SECTOR_BUILD_DLL', '-I' + str(variant_include),
        '-I' + str(native), '-I' + str(vendor_blake),
        '-Wl,-z,relro', '-Wl,-z,now', '-Wl,-z,noexecstack',
        '-Wl,--gc-sections', '-Wl,--exclude-libs,ALL', '-Wl,--build-id=none',
        '-Wl,--no-undefined', '-Wl,--strip-all',
        '-Wl,--version-script={}'.format(version_script),
        '-o', str(output),
    ]
    if vendor_xz is not None:
        command.extend((
            '-I' + str(vendor_xz / 'userspace'),
            '-I' + str(vendor_xz / 'linux' / 'include' / 'linux'),
            '-I' + str(vendor_xz / 'linux' / 'lib' / 'xz'),
        ))
    command.extend([str(item) for item in sources] + ['-lz'])
    _run(command, cwd=temp)
    strip = clang.parent / 'llvm-strip.exe'
    if not strip.is_file():
        raise RuntimeError('Android native target requires pinned llvm-strip.exe')
    _run([
        str(strip), '--strip-all', '--remove-section=.comment', str(output),
    ], cwd=temp)
    return _audit_android_runtime_elf(output, exports, family, target_name)

def _write_android_version_script(
    temp: Path,
    family: str,
    exports: Sequence[str],
) -> Path:
    if family not in ('stage0', 'sector'):
        raise ValueError('Android native image family is invalid')
    if not exports or any(
        not isinstance(symbol, str) or not symbol.startswith('pyo_android_')
        for symbol in exports
    ):
        raise ValueError('Android native export whitelist is invalid')
    path = Path(temp) / 'android-{}-exports.map'.format(family)
    lines = ['{', '  global:']
    lines.extend('    {};'.format(symbol) for symbol in sorted(exports))
    lines.extend(('  local:', '    *;', '};', ''))
    # Path.write_text gained its newline argument after Python 3.9.  The
    # Android CP39 build path must emit the same deterministic LF file.
    with path.open('w', encoding='ascii', newline='\n') as handle:
        handle.write('\n'.join(lines))
    return path

def _audit_android_runtime_elf(
    output: Path,
    expected_exports: Sequence[str],
    family: str,
    target_name: str,
) -> object:
    """Apply the same static ELF hardening checks as generated AOT images."""

    try:
        from .android_aot import AndroidElfInspectionError, inspect_android_aot_elf
    except ImportError as exc:
        raise RuntimeError('Android ELF inspection support is unavailable') from exc
    try:
        inspection = inspect_android_aot_elf(
            Path(output),
            expected_exports=expected_exports,
            expected_api=None,
            require_metadata_note=False,
            expected_target=target_name,
        )
    except AndroidElfInspectionError as exc:
        raise RuntimeError(
            'Android {} ELF audit failed: {}'.format(family, exc),
        ) from exc
    if '.comment' in inspection.sections:
        raise RuntimeError('Android {} ELF retains .comment metadata'.format(family))
    try:
        data = Path(output).read_bytes()
    except OSError as exc:
        raise RuntimeError('Android {} ELF cannot be read after audit'.format(family)) from exc
    # Reject common absolute host-workspace prefixes without binding the
    # source to one developer's machine or toolchain installation.
    host_path_patterns = (
        rb'[A-Z]:\\Users\\', rb'[A-Z]:\\Documents and Settings\\',
        rb'[A-Z]:\\Builds?\\', rb'/home/[^/]+/', rb'/Users/[^/]+/',
    )
    import re
    if any(re.search(pattern, data, re.IGNORECASE) for pattern in host_path_patterns):
        raise RuntimeError(
            'Android {} ELF retains an absolute host build path'.format(family),
        )
    return inspection

def _freeze_android_runtime_elf_audit(
    inspection: 'AndroidElfInspection',
) -> NativeAndroidElfAudit:
    """Detach an Android ELF audit from its temporary build directory."""

    try:
        size = inspection.path.stat().st_size
    except OSError as exc:
        raise RuntimeError('Android runtime ELF is unavailable after audit') from exc
    if size <= 0:
        raise RuntimeError('Android runtime ELF size is invalid after audit')
    return NativeAndroidElfAudit(
        sha256=inspection.sha256,
        size=size,
        elf_type=inspection.elf_type,
        machine=inspection.machine,
        needed_libraries=tuple(inspection.needed_libraries),
        exports=tuple(inspection.exports),
        sections=tuple(inspection.sections),
        debug_sections=tuple(inspection.debug_sections),
        has_relro=inspection.has_relro,
        bind_now=inspection.bind_now,
        non_executable_stack=inspection.non_executable_stack,
        api_level=inspection.api_level,
    )

def _build_llvm_variant_object(
    source: Path,
    output: Path,
    target: NativeTarget,
    native: Path,
    variant_include: Path,
    toolchain: LlvmToolchain,
    temp: Path,
) -> None:

    if source.name != 'pyo_variant_ops.c' or source.parent != temp:
        raise RuntimeError('LLVM backend accepts only the generated variant helper')
    if target.name not in toolchain.targets:
        raise RuntimeError('LLVM toolchain does not permit the requested native target')
    command = _llvm_compile_command(
        toolchain.compiler, source, output, target,
        toolchain.target_flags, toolchain.pass_flags,
        (variant_include, native),
    )
    _run(command, cwd=temp)
    if not output.is_file() or output.stat().st_size == 0:
        raise RuntimeError('LLVM helper compilation did not produce an object')

def build_native_reader(
    target: NativeTarget,
    profile: str,
    seed: int,
    variant_id: Optional[str] = None,
    backend: str = 'internal',
    llvm_toolchain: Optional[Path] = None,
) -> NativeReaderBuild:

    root = Path(__file__).resolve().parents[2]
    native = root / "native"
    vendor = native / "vendor"
    vendor_xz = vendor / 'xz-embedded'
    if backend not in NATIVE_BACKENDS:
        raise ValueError('unknown native backend')
    if backend == 'llvm' and llvm_toolchain is None:
        raise RuntimeError('LLVM native backend requires --llvm-toolchain')
    if backend == 'internal' and llvm_toolchain is not None:
        raise ValueError('LLVM toolchain is only valid for the LLVM native backend')
    verified_llvm = (
        validate_llvm_toolchain(Path(llvm_toolchain), target)
        if backend == 'llvm' else None
    )
    sector_sources = [native / 'sector_win.c' if target.platform == 'win' else native / 'sector_android.c',
                      native / 'sector_core.c', native / 'sector_ir.c',
                      native / 'pyo_sha256.c',
                      vendor / 'monocypher-4.0.3' / 'monocypher.c',
                      vendor / 'blake2-reference' / 'blake2s-ref.c']
    stage0_sources = [native / 'stage0_win.c' if target.platform == 'win' else native / 'stage0_android.c',
                     native / 'stage0_core.c', native / 'pyo_sha256.c',
                     vendor / 'monocypher-4.0.3' / 'monocypher.c',
                     vendor / 'blake2-reference' / 'blake2s-ref.c']
    if target.platform == 'android':
        stage0_sources.append(native / 'android_guard.c')
        sector_sources.extend((
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_crc32.c',
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_crc64.c',
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_dec_lzma2.c',
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_dec_stream.c',
        ))
        stage0_sources.extend((
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_crc32.c',
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_crc64.c',
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_dec_lzma2.c',
            vendor_xz / 'linux' / 'lib' / 'xz' / 'xz_dec_stream.c',
        ))
    if any(not item.is_file() for item in sector_sources + stage0_sources):
        raise RuntimeError("native sources are incomplete")
    if profile not in NATIVE_PROFILES:
        raise ValueError('unknown native profile')
    variant = derive_native_variant(target, profile, int(seed), variant_id)
    variant_word = variant.word
    with tempfile.TemporaryDirectory(prefix="pyobf-native-") as temp_name:
        temp = Path(temp_name)
        variant_include = temp / 'variant-include'
        variant_include.mkdir()
        variant_config = variant_include / 'pyo_variant_config.h'
        variant_source = temp / 'pyo_variant_ops.c'
        with variant_config.open('w', encoding='ascii', newline='\n') as handle:
            handle.write(_variant_config_source(variant))
        with variant_source.open('w', encoding='ascii', newline='\n') as handle:
            handle.write(_variant_ops_source(variant))
        generated_source_hash = hashlib.sha256(
            variant_config.read_bytes() + b'\0' + variant_source.read_bytes()
        ).hexdigest()
        if backend == 'llvm':
            suffix = '.obj' if target.platform == 'win' else '.o'
            llvm_variant_object = temp / ('pyo_variant_ops' + suffix)
            _build_llvm_variant_object(
                variant_source, llvm_variant_object, target, native,
                variant_include, verified_llvm, temp,
            )
            variant_unit = llvm_variant_object
        else:
            variant_unit = variant_source
        sector_build_sources = sector_sources + [variant_unit]
        stage0_build_sources = stage0_sources + [variant_unit]
        stage0_name = 'pyo_gate.pyd' if target.platform == 'win' else 'libpyo_gate.so'
        stage0_output = temp / stage0_name
        sector_output = temp / target.filename
        stage0_inspection = None
        sector_inspection = None
        if target.platform == "win":
            include = _find_python_include()
            python_lib = _find_python_lib(include) if include else None
            if include is None or python_lib is None:
                raise RuntimeError("Windows native target requires Python headers and python3.lib")
            _build_msvc_dll(
                stage0_output, stage0_build_sources, include, python_lib, native,
                variant_include, vendor / 'blake2-reference', temp,
                vendor_xz if target.platform == 'android' else None,
            )
            _build_msvc_dll(
                sector_output, sector_build_sources, include, python_lib, native,
                variant_include, vendor / 'blake2-reference', temp,
                vendor_xz if target.platform == 'android' else None,
            )
        else:
            stage0_inspection = _build_android_so(
                stage0_output, stage0_build_sources, native,
                variant_include, vendor / 'blake2-reference', temp,
                vendor_xz, family='stage0', target_name=target.name,
            )
            sector_inspection = _build_android_so(
                sector_output, sector_build_sources, native,
                variant_include, vendor / 'blake2-reference', temp,
                vendor_xz, family='sector', target_name=target.name,
            )
        stage0_audit = (
            _freeze_android_runtime_elf_audit(stage0_inspection)
            if stage0_inspection is not None else None
        )
        sector_audit = (
            _freeze_android_runtime_elf_audit(sector_inspection)
            if sector_inspection is not None else None
        )
        return NativeReaderBuild(
            stage0=stage0_output.read_bytes(),
            main_reader=sector_output.read_bytes(),
            variant_word=variant_word,
            variant=variant,
            target=target,
            profile=profile,
            backend=backend,
            toolchain_fingerprint=(
                verified_llvm.fingerprint if verified_llvm is not None else None
            ),
            generated_source_hash=generated_source_hash,
            stage0_elf_sha256=(
                stage0_inspection.sha256 if stage0_inspection is not None else None
            ),
            main_reader_elf_sha256=(
                sector_inspection.sha256 if sector_inspection is not None else None
            ),
            stage0_exports=(
                stage0_audit.exports if stage0_audit is not None else ()
            ),
            main_reader_exports=(
                sector_audit.exports if sector_audit is not None else ()
            ),
            stage0_elf_audit=stage0_audit,
            main_reader_elf_audit=sector_audit,
        )
