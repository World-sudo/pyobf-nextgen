"""Deterministic support primitives for a hybrid Android Cython build.

This module is intentionally not wired into the package builder or CLI.  It
provides strict manifest validation, conservative source candidate analysis,
generated Cython source, command composition, and final ELF inspection for a
parent builder to integrate explicitly.

Manifest validation never searches ``PATH``.  Version probes and build command
execution are opt-in so unit tests can validate the complete contract without
requiring Cython, an Android NDK, or an Android Python SDK on the host.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .android_aot import (
    ANDROID_AOT_API,
    ANDROID_AOT_CLANG_TARGET,
    AndroidElfInspection,
    AndroidElfInspectionError,
    inspect_android_aot_elf,
)
from .native_sector import NATIVE_METADATA_NOTE_CYTHON_MAGIC
from .android_targets import ANDROID_TARGET_NAMES, android_target_config

ANDROID_CYTHON_API = ANDROID_AOT_API
ANDROID_CYTHON_CLANG_TARGET = ANDROID_AOT_CLANG_TARGET
ANDROID_CYTHON_TARGET = 'android-arm64-api24'
ANDROID_CYTHON_NOTE_MAGIC = NATIVE_METADATA_NOTE_CYTHON_MAGIC
ANDROID_CYTHON_BACKEND = 'cython'
ANDROID_CYTHON_BACKENDS = (ANDROID_CYTHON_BACKEND,)
ANDROID_CYTHON_ABIS = ('cp39', 'cp313')
ANDROID_PYTHON_ABIS = ANDROID_CYTHON_ABIS
ANDROID_CYTHON_ABI_VERSIONS = {
    'cp39': '3.9',
    'cp313': '3.13',
}
ANDROID_CYTHON_PROFILES = ('adaptive', 'maximum')
ANDROID_CYTHON_ADAPTIVE_MAX_CANDIDATES = 32
ANDROID_CYTHON_ADAPTIVE_MAX_COST = 4096
ANDROID_CYTHON_REPORT_SCHEMA_VERSION = 1
ANDROID_CYTHON_STRONG_DIAGNOSTICS_SCHEMA = 2
ANDROID_CYTHON_METADATA_SCHEMA_VERSION = 1
ANDROID_CYTHON_PAYLOAD_MODEL = 'aggregate-elf'
ANDROID_CYTHON_TRANSACTION_ABI = 0x00010000
ANDROID_CYTHON_TRANSACTION_EXPORTS = (
    'pyo_cython_abi',
    'pyo_cython_variant',
    'pyo_cython_open',
    'pyo_cython_execute_bound',
    'pyo_cython_free',
    'pyo_cython_close',
)

# These are report-level facts, not extra payload bytes.  The Cython source
# generator emits one extension module containing all selected functions;
# the parent Sector builder binds each selected function to its own metadata,
# route, ticket, and authentication edge.
ANDROID_CYTHON_AGGREGATE_REPORT_FIELDS = {
    'payload_model': ANDROID_CYTHON_PAYLOAD_MODEL,
    'per_function_metadata': True,
    'per_function_route_edges': True,
    'per_function_ticket_edges': True,
    'per_function_auth_edges': True,
}

CYTHON_CANDIDATE_SIMPLE_TYPED = 'simple-typed'
CYTHON_CANDIDATE_FIXED_BRIDGE = 'fixed-bridge'
CYTHON_CANDIDATE_MODULE_ISLAND = 'module-island'
# Compatibility import for callers that used the old name.  The value is
# deliberately changed: a generic callable bridge is no longer a candidate.
CYTHON_CANDIDATE_BRIDGE = CYTHON_CANDIDATE_FIXED_BRIDGE
CYTHON_CANDIDATE_UNSUPPORTED = 'unsupported'
CYTHON_STRONG_REQUIRED_PASSES = (
    'BreakControlFlow',
    'AntiHook',
)
CYTHON_CANDIDATE_CLASSIFICATIONS = (
    CYTHON_CANDIDATE_BRIDGE,
    CYTHON_CANDIDATE_MODULE_ISLAND,
    CYTHON_CANDIDATE_SIMPLE_TYPED,
    CYTHON_CANDIDATE_UNSUPPORTED,
)

_SHA256_RE = re.compile(r'^[0-9a-fA-F]{64}$')
_C_IDENTIFIER_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_CYTHON_SCHEMA = 'pyobfuscator-cython-toolchain-v1'
_SDK_SCHEMA = 'pyobfuscator-android-python-sdk-v1'
_CYTHON_MANIFEST_FIELDS = frozenset((
    'schema', 'backend', 'executable', 'executable_sha256', 'version_substring',
    'command_prefix', 'cython_args',
))
_SDK_MANIFEST_FIELDS = frozenset((
    'schema', 'python_abi', 'python_version', 'android_target', 'android_api',
    'clang', 'clang_sha256', 'clang_version_substring', 'sysroot',
    'sysroot_sha256', 'python_include', 'python_header_sha256',
    'python_library', 'python_library_sha256', 'llvm_objcopy',
    'llvm_objcopy_sha256', 'compile_args', 'link_args',
))

class AndroidCythonError(RuntimeError):
    """Base class for isolated Android Cython support failures."""

class AndroidCythonBackendError(AndroidCythonError):
    """The requested Android Cython backend is unsupported or inconsistent."""

class CythonManifestError(AndroidCythonError):
    """A Cython executable manifest is missing, malformed, or mismatched."""

class AndroidPythonAbiSdkError(AndroidCythonError):
    """An Android Python ABI SDK manifest is missing or mismatched."""

class AndroidCythonCandidateError(AndroidCythonError):
    """Python source cannot be classified or rendered deterministically."""

class AndroidCythonCommandError(AndroidCythonError):
    """An Android Cython build command is invalid or failed."""

class AndroidCythonElfError(AndroidCythonError):
    """A generated Android Cython extension violates its ELF contract."""

@dataclass(frozen=True)
class CythonToolchainManifest:
    """Validated and byte-pinned Cython command contract."""

    manifest_path: Path
    backend: str
    executable: Path
    executable_sha256: str
    version_substring: str
    command_prefix: Tuple[str, ...]
    cython_args: Tuple[str, ...]
    fingerprint: str
    actual_version: Optional[str] = None

    @property
    def argv_prefix(self) -> Tuple[str, ...]:
        return (str(self.executable),) + self.command_prefix

@dataclass(frozen=True)
class AndroidPythonAbiSdkManifest:
    """Validated Android compiler and Python ABI SDK contract.

    The compiler, Python header, Python shared library, and complete sysroot
    tree are all hashed.  Only CPython 3.9 and 3.13 Android ABIs are accepted.
    """

    manifest_path: Path
    python_abi: str
    python_version: str
    android_target: str
    android_api: int
    clang: Path
    clang_sha256: str
    clang_version_substring: str
    llvm_objcopy: Path
    llvm_objcopy_sha256: str
    sysroot: Path
    sysroot_sha256: str
    python_include: Path
    python_header_sha256: str
    python_library: Path
    python_library_sha256: str
    compile_args: Tuple[str, ...]
    link_args: Tuple[str, ...]
    fingerprint: str
    actual_clang_version: Optional[str] = None

    @property
    def abi(self) -> str:
        return self.python_abi

    @property
    def compiler(self) -> Path:
        return self.clang

    @property
    def compiler_sha256(self) -> str:
        return self.clang_sha256

@dataclass(frozen=True)
class AndroidCythonToolchains:
    """One mutually consistent Cython and Android Python SDK selection."""

    cython: CythonToolchainManifest
    sdk: AndroidPythonAbiSdkManifest
    fingerprint: str

    @property
    def python_abi(self) -> str:
        return self.sdk.python_abi

    @property
    def backend(self) -> str:
        return self.cython.backend

@dataclass(frozen=True)
class AndroidCythonCandidate:
    """Stable classification for one module-level Python function."""

    module: str
    function: str
    line: int
    end_line: int
    classification: str
    reason: str
    argument_types: Tuple[str, ...]
    return_type: Optional[str]
    implementation_symbol: Optional[str]
    bridge_symbol: Optional[str]
    source_sha256: str
    # These fields describe eligibility only.  They are not compiler proof;
    # publication still requires schema-v2 diagnostics for the business
    # helper and explicit exclusion evidence for the CPython glue.
    strong_eligible: bool = False
    strong_reason: Optional[str] = None
    business_region_digest: Optional[str] = None
    glue_exclusion_digest: Optional[str] = None

    @property
    def eligible(self) -> bool:
        return self.classification != CYTHON_CANDIDATE_UNSUPPORTED

    @property
    def business_symbol(self) -> Optional[str]:
        """Generated helper symbol that excludes the Python ABI wrapper."""

        return self.implementation_symbol

    @property
    def business_symbol_digest(self) -> Optional[str]:
        """Anonymous identity used to match compiler evidence."""

        if self.business_symbol is None:
            return None
        return hashlib.sha256(self.business_symbol.encode('ascii')).hexdigest()

    @property
    def strong_passes(self) -> Tuple[str, ...]:
        if not self.strong_eligible:
            return ()
        return CYTHON_STRONG_REQUIRED_PASSES

    @property
    def candidate_id(self) -> bytes:
        material = json.dumps(
            {
                'function': self.function,
                'line': self.line,
                'module': self.module,
                'source_sha256': self.source_sha256,
            },
            sort_keys=True, separators=(',', ':'), ensure_ascii=True,
        ).encode('ascii')
        return hashlib.blake2s(
            b'pyobfuscator-android-cython-selection-candidate-v1\0' + material,
            digest_size=16,
        ).digest()

    @property
    def estimated_cost(self) -> int:
        """Return a stable source-complexity estimate for adaptive selection."""

        span = max(1, self.end_line - self.line + 1)
        argument_count = len(self.argument_types)
        if self.classification == CYTHON_CANDIDATE_SIMPLE_TYPED:
            return 16 + span * 4 + argument_count * 4
        if self.classification == CYTHON_CANDIDATE_BRIDGE:
            return 64 + span * 8 + argument_count * 8
        if self.classification == CYTHON_CANDIDATE_MODULE_ISLAND:
            # This is deliberately considered only after ordinary winners.
            # Its estimate represents compiling the complete entry module.
            return 512 + span * 16
        return 0

    @property
    def ineligibility_reason(self) -> Optional[str]:
        return None if self.eligible else self.reason

    def to_dict(self) -> Dict[str, object]:
        return {
            'argument_types': list(self.argument_types),
            'bridge_symbol': self.bridge_symbol,
            'business_symbol_digest': self.business_symbol_digest,
            'business_region_digest': self.business_region_digest,
            'candidate_id': self.candidate_id.hex(),
            'classification': self.classification,
            'eligible': self.eligible,
            'end_line': self.end_line,
            'estimated_cost': self.estimated_cost,
            'function': self.function,
            'implementation_symbol': self.implementation_symbol,
            'ineligibility_reason': self.ineligibility_reason,
            'line': self.line,
            'module': self.module,
            'reason': self.reason,
            'return_type': self.return_type,
            'source_sha256': self.source_sha256,
            'strong_eligible': self.strong_eligible,
            'strong_passes': list(self.strong_passes),
            'strong_reason': self.strong_reason,
            'glue_exclusion_digest': self.glue_exclusion_digest,
        }

    def to_report_dict(self) -> Dict[str, object]:
        return self.to_dict()

@dataclass(frozen=True)
class AndroidCythonCandidateReport:
    """Deterministic candidate report for one exact UTF-8 source string."""

    module: str
    source_sha256: str
    candidates: Tuple[AndroidCythonCandidate, ...]

    @property
    def typed(self) -> Tuple[AndroidCythonCandidate, ...]:
        return tuple(
            item for item in self.candidates
            if item.classification == CYTHON_CANDIDATE_SIMPLE_TYPED
        )

    @property
    def bridges(self) -> Tuple[AndroidCythonCandidate, ...]:
        return tuple(
            item for item in self.candidates
            if item.classification == CYTHON_CANDIDATE_BRIDGE
        )

    @property
    def module_islands(self) -> Tuple[AndroidCythonCandidate, ...]:
        return tuple(
            item for item in self.candidates
            if item.classification == CYTHON_CANDIDATE_MODULE_ISLAND
        )

    @property
    def unsupported(self) -> Tuple[AndroidCythonCandidate, ...]:
        return tuple(
            item for item in self.candidates
            if item.classification == CYTHON_CANDIDATE_UNSUPPORTED
        )

    @property
    def strong_eligible(self) -> Tuple[AndroidCythonCandidate, ...]:
        return tuple(item for item in self.candidates if item.strong_eligible)

    def to_dict(self) -> Dict[str, object]:
        counts = {
            CYTHON_CANDIDATE_BRIDGE: len(self.bridges),
            CYTHON_CANDIDATE_MODULE_ISLAND: len(self.module_islands),
            CYTHON_CANDIDATE_SIMPLE_TYPED: len(self.typed),
            CYTHON_CANDIDATE_UNSUPPORTED: len(self.unsupported),
            'strong-eligible': len(self.strong_eligible),
        }
        return {
            'candidates': [item.to_dict() for item in self.candidates],
            'counts': counts,
            'module': self.module,
            'source_sha256': self.source_sha256,
        }

    def to_report_dict(self) -> Dict[str, object]:
        return self.to_dict()

    def to_json(self, *, indent: Optional[int] = None) -> str:
        separators = (',', ':') if indent is None else None
        return json.dumps(
            self.to_dict(), sort_keys=True, separators=separators,
            ensure_ascii=True, indent=indent,
        )

    @property
    def report_sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode('ascii')).hexdigest()

@dataclass(frozen=True)
class AndroidCythonCandidateSelection:
    """The deterministic selection decision for one Cython candidate."""

    candidate: AndroidCythonCandidate
    rank: int
    selected: bool
    reason: str

    @property
    def candidate_id(self) -> bytes:
        return self.candidate.candidate_id

    def to_report_dict(self) -> Dict[str, object]:
        output = self.candidate.to_report_dict()
        output.update({
            'rank': self.rank,
            'selected': self.selected,
            'selection_reason': self.reason,
        })
        return output

@dataclass(frozen=True)
class AndroidCythonSelection:
    """Profile-specific Cython candidate selection with stable tie-breaking."""

    target: str
    profile: str
    candidates: Tuple[AndroidCythonCandidateSelection, ...]
    selected_candidate_ids: Tuple[bytes, ...]
    selected_cost: int
    maximum_candidates: Optional[int]
    maximum_cost: Optional[int]
    selection_digest: str
    typed_only: bool = False
    explicit: bool = False

    @property
    def selected(self) -> Tuple[AndroidCythonCandidateSelection, ...]:
        return tuple(item for item in self.candidates if item.selected)

    @property
    def excluded(self) -> Tuple[AndroidCythonCandidateSelection, ...]:
        return tuple(item for item in self.candidates if not item.selected)

    def to_dict(self) -> Dict[str, object]:
        output = {
            'candidate_count': len(self.candidates),
            'candidates': [item.to_report_dict() for item in self.candidates],
            'excluded_count': len(self.candidates) - len(self.selected_candidate_ids),
            'limits': {
                'maximum_candidates': self.maximum_candidates,
                'maximum_cost': self.maximum_cost,
            },
            'profile': self.profile,
            'selected_candidate_ids': [
                value.hex() for value in self.selected_candidate_ids
            ],
            'selected_cost': self.selected_cost,
            'selected_count': len(self.selected_candidate_ids),
            'selection_digest': self.selection_digest,
            'target': self.target,
        }
        if self.typed_only:
            output['selection_mode'] = 'typed-only'
        if self.explicit:
            output['selection_source'] = 'publication-plan'
        return output

    def to_report_dict(self) -> Dict[str, object]:
        return self.to_dict()

    def to_json(self, *, indent: Optional[int] = None) -> str:
        separators = (',', ':') if indent is None else None
        return json.dumps(
            self.to_dict(), sort_keys=True, separators=separators,
            ensure_ascii=True, indent=indent,
        )

    @property
    def report_sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode('ascii')).hexdigest()

@dataclass(frozen=True)
class AndroidCythonReport:
    """JSON-ready generated-source report bound to selection and digests."""

    candidate_report: AndroidCythonCandidateReport
    selection: AndroidCythonSelection
    backend: str
    python_abi: str
    extension_module: str
    manifest_sha256: str
    metadata_sha256: str
    source_sha256: str
    schema_version: int = ANDROID_CYTHON_REPORT_SCHEMA_VERSION
    payload_model: str = ANDROID_CYTHON_PAYLOAD_MODEL
    per_function_metadata: bool = True
    per_function_route_edges: bool = True
    per_function_ticket_edges: bool = True
    per_function_auth_edges: bool = True
    module_island: bool = False
    module_entry_name: Optional[str] = None

    def __post_init__(self) -> None:
        """Keep aggregate-ELF claims explicit and tamper-evident in reports."""

        expected = ANDROID_CYTHON_AGGREGATE_REPORT_FIELDS
        actual = {
            'payload_model': self.payload_model,
            'per_function_metadata': self.per_function_metadata,
            'per_function_route_edges': self.per_function_route_edges,
            'per_function_ticket_edges': self.per_function_ticket_edges,
            'per_function_auth_edges': self.per_function_auth_edges,
        }
        if actual != expected:
            raise AndroidCythonCandidateError(
                'Cython report must describe an authenticated aggregate ELF payload',
            )

    def to_dict(self) -> Dict[str, object]:
        output = {
            'payload_model': self.payload_model,
            'per_function_auth_edges': self.per_function_auth_edges,
            'per_function_metadata': self.per_function_metadata,
            'per_function_route_edges': self.per_function_route_edges,
            'per_function_ticket_edges': self.per_function_ticket_edges,
            'backend': self.backend,
            'candidate_report': self.candidate_report.to_report_dict(),
            'candidate_report_sha256': self.candidate_report.report_sha256,
            'extension_module': self.extension_module,
            'manifest_sha256': self.manifest_sha256,
            'metadata_sha256': self.metadata_sha256,
            'python_abi': self.python_abi,
            'schema_version': self.schema_version,
            'selection': self.selection.to_report_dict(),
            'source_sha256': self.source_sha256,
            'target': self.selection.target,
        }
        if self.selection.typed_only:
            output['selection_mode'] = 'typed-only'
        if self.module_island:
            output['module_island'] = True
            output['module_entry_name'] = self.module_entry_name
        return output

    def to_json(self, *, indent: Optional[int] = None) -> str:
        separators = (',', ':') if indent is None else None
        return json.dumps(
            self.to_dict(), sort_keys=True, separators=separators,
            ensure_ascii=True, indent=indent,
        )

    @property
    def report_sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode('ascii')).hexdigest()

@dataclass(frozen=True)
class AndroidCythonSource:
    """Generated Cython module bound to one candidate report and ABI."""

    source: str
    source_sha256: str
    source_report: AndroidCythonCandidateReport
    selection: AndroidCythonSelection
    report: AndroidCythonReport
    extension_module: str
    python_abi: str
    backend: str
    target: str
    profile: str
    manifest_digest: bytes
    metadata_note: bytes
    metadata_payload: bytes
    emitted_candidates: Tuple[AndroidCythonCandidate, ...]
    functions: Tuple['AndroidCythonFunction', ...] = ()
    variant_word: int = 0
    module_island: bool = False
    module_entry_name: Optional[str] = None

    @property
    def manifest_sha256(self) -> str:
        return self.manifest_digest.hex()

    @property
    def init_symbol(self) -> str:
        return 'PyInit_{}'.format(self.extension_module)

    @property
    def expected_exports(self) -> Tuple[str, ...]:
        return (self.init_symbol,) + ANDROID_CYTHON_TRANSACTION_EXPORTS

    @property
    def report_dict(self) -> Dict[str, object]:
        return self.report.to_dict()

@dataclass(frozen=True)
class AndroidCythonFunction:
    """Authenticated transaction identity for one emitted Cython function."""

    candidate: AndroidCythonCandidate
    function_id: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.candidate, AndroidCythonCandidate):
            raise AndroidCythonCandidateError('Cython function candidate is invalid')
        if type(self.function_id) is not bytes or len(self.function_id) != 16:
            raise AndroidCythonCandidateError('Cython function id must contain 16 bytes')

    @property
    def candidate_id(self) -> bytes:
        return self.candidate.candidate_id

    def to_dict(self) -> Dict[str, object]:
        return {
            'candidate_id': self.candidate_id.hex(),
            'classification': self.candidate.classification,
            'function': self.candidate.function,
            'function_id': self.function_id.hex(),
            'line': self.candidate.line,
            'module': self.candidate.module,
        }

@dataclass(frozen=True)
class AndroidCythonCommand:
    """One deterministic, non-shell Android Cython build command."""

    stage: str
    argv: Tuple[str, ...]
    input_paths: Tuple[Path, ...]
    input_sha256s: Tuple[Optional[str], ...]
    output_path: Path
    cwd: Path
    toolchain_fingerprint: str
    tool_paths: Tuple[Path, ...] = ()
    tool_sha256s: Tuple[str, ...] = ()
    in_place: bool = False

@dataclass(frozen=True)
class AndroidCythonBuildCommands:
    """Cythonize, Android compile, and Android link commands in order."""

    cythonize: AndroidCythonCommand
    compile: AndroidCythonCommand
    link: AndroidCythonCommand

    @property
    def commands(self) -> Tuple[AndroidCythonCommand, ...]:
        return (self.cythonize, self.compile, self.link)

@dataclass(frozen=True)
class AndroidCythonCommandResult:
    command: AndroidCythonCommand
    returncode: int
    stdout: bytes
    stderr: bytes
    output_sha256: str

@dataclass(frozen=True)
class AndroidCythonElfInspection:
    """ELF facts plus the generated Cython/CPython binding that was checked."""

    inspection: AndroidElfInspection
    extension_module: str
    init_symbol: str
    python_abi: str
    manifest_digest: bytes

    @property
    def path(self) -> Path:
        return self.inspection.path

    @property
    def sha256(self) -> str:
        return self.inspection.sha256

# Concise public aliases for callers that use the validated objects as their
# toolchain records rather than distinguishing declaration and validation.
CythonToolchain = CythonToolchainManifest
PinnedCythonManifest = CythonToolchainManifest
AndroidPythonAbiSdk = AndroidPythonAbiSdkManifest
PinnedAndroidPythonAbiSdkManifest = AndroidPythonAbiSdkManifest

def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()

def android_sdk_tree_sha256(root: Path) -> str:
    """Hash a directory by sorted relative path, file length, and file bytes."""

    path = Path(root)
    if not path.is_dir():
        raise AndroidPythonAbiSdkError('Android Python SDK sysroot is unavailable')
    digest = hashlib.sha256(b'pyobfuscator-directory-tree-v1\0')
    files = []
    try:
        for candidate in path.rglob('*'):
            if candidate.is_symlink():
                raise AndroidPythonAbiSdkError(
                    'Android Python SDK sysroot may not contain symlinks',
                )
            if candidate.is_file():
                files.append(candidate)
    except OSError:
        raise AndroidPythonAbiSdkError(
            'Android Python SDK sysroot cannot be enumerated',
        ) from None
    for candidate in sorted(files, key=lambda item: item.relative_to(path).as_posix()):
        relative = candidate.relative_to(path).as_posix().encode('utf-8')
        try:
            size = candidate.stat().st_size
            file_digest = bytes.fromhex(_file_sha256(candidate))
        except OSError:
            raise AndroidPythonAbiSdkError(
                'Android Python SDK sysroot file cannot be read',
            ) from None
        digest.update(struct.pack('>I', len(relative)))
        digest.update(relative)
        digest.update(struct.pack('>Q', size))
        digest.update(file_digest)
    return digest.hexdigest()

def _strict_json_object(path: Path, label: str, error_type) -> Tuple[bytes, dict]:
    if not path.is_file():
        raise error_type('{} manifest is unavailable'.format(label))
    try:
        raw = path.read_bytes()

        def pairs_hook(pairs):
            output = {}
            for key, value in pairs:
                if key in output:
                    raise ValueError('duplicate manifest field')
                output[key] = value
            return output

        payload = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs_hook)
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
        raise error_type('{} manifest is invalid'.format(label)) from None
    if not isinstance(payload, dict):
        raise error_type('{} manifest must be an object'.format(label))
    return raw, payload

def _required_sha256(value: object, label: str, error_type) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise error_type('{} must be a SHA-256 hex string'.format(label))
    return value.lower()

def _absolute_file(value: object, label: str, error_type) -> Path:
    if not isinstance(value, str) or not value or '\0' in value:
        raise error_type('{} must be an absolute file path'.format(label))
    path = Path(value)
    if not path.is_absolute() or not path.is_file():
        raise error_type('{} is unavailable'.format(label))
    return path.resolve()

def _absolute_directory(value: object, label: str, error_type) -> Path:
    if not isinstance(value, str) or not value or '\0' in value:
        raise error_type('{} must be an absolute directory path'.format(label))
    path = Path(value)
    if not path.is_absolute() or not path.is_dir():
        raise error_type('{} is unavailable'.format(label))
    return path.resolve()

def _argument_list(
    value: object,
    label: str,
    error_type,
    *,
    default: Tuple[str, ...] = (),
) -> Tuple[str, ...]:
    if value is None:
        return default
    if not isinstance(value, list):
        raise error_type('{} must be a list'.format(label))
    output = []
    for item in value:
        if not isinstance(item, str) or not item or '\0' in item:
            raise error_type('{} contains an invalid argument'.format(label))
        output.append(item)
    return tuple(output)

def _canonical_fingerprint(prefix: bytes, material: Mapping[str, object]) -> str:
    encoded = json.dumps(
        material, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
    ).encode('ascii')
    return hashlib.sha256(prefix + encoded).hexdigest()

def _probe_version(
    argv: Sequence[str],
    expected: str,
    label: str,
    error_type,
    runner: Optional[Callable[..., object]],
) -> str:
    invoke = subprocess.run if runner is None else runner
    try:
        completed = invoke(
            list(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=15,
        )
        stdout = bytes(completed.stdout)
        stderr = bytes(completed.stderr)
        returncode = int(completed.returncode)
    except (AttributeError, OSError, TypeError, ValueError, subprocess.SubprocessError):
        raise error_type('{} version probe failed'.format(label)) from None
    actual = (stdout + stderr).decode('utf-8', 'replace')
    if returncode or expected not in actual:
        raise error_type('{} version does not match the pinned manifest'.format(label))
    return actual

def _cython_args_are_safe(values: Sequence[str]) -> bool:
    blocked = ('-o', '--output-file', '--working', '--module-name')
    blocked_prefixes = ('-o=', '--output-file=', '--working=', '--module-name=')
    for value in values:
        lowered = value.lower()
        if (
            value.startswith('@') or lowered in blocked or
            any(lowered.startswith(prefix) for prefix in blocked_prefixes) or
            lowered == '--cplus'
        ):
            return False
        if any(lowered.endswith(suffix) for suffix in ('.py', '.pyx', '.pxd', '.c', '.cpp')):
            return False
    return True

def normalize_android_cython_backend(backend: str) -> str:
    """Normalize and validate an explicit Android Cython backend identifier."""

    if not isinstance(backend, str):
        raise AndroidCythonBackendError('Android Cython backend must be a string')
    normalized = backend.strip().lower().replace('-', '').replace('_', '')
    normalized = {
        'cython': ANDROID_CYTHON_BACKEND,
        'androidcython': ANDROID_CYTHON_BACKEND,
    }.get(normalized, normalized)
    if normalized not in ANDROID_CYTHON_BACKENDS:
        raise AndroidCythonBackendError(
            'Android Cython backend must be {}'.format(ANDROID_CYTHON_BACKEND),
        )
    return normalized

def _compiler_args_are_safe(values: Sequence[str]) -> bool:
    blocked_exact = frozenset(('-c', '-o', '-target', '--target', '--sysroot'))
    blocked_prefixes = ('-o', '-target=', '--target=', '--sysroot=', '-fplugin=', '-fpass-plugin=')
    for value in values:
        lowered = value.lower()
        if (
            value.startswith('@') or value in blocked_exact or
            any(value.startswith(prefix) for prefix in blocked_prefixes) or
            lowered.endswith(('.c', '.cc', '.cpp', '.o', '.a', '.so'))
        ):
            return False
    return True

def validate_cython_toolchain(
    manifest_path: Path,
    *,
    backend: str = ANDROID_CYTHON_BACKEND,
    probe_version: bool = False,
    runner: Optional[Callable[..., object]] = None,
) -> CythonToolchainManifest:
    """Validate one exact Cython executable without invoking it by default."""

    path = Path(manifest_path)
    raw, payload = _strict_json_object(path, 'Cython toolchain', CythonManifestError)
    del raw
    if set(payload) - _CYTHON_MANIFEST_FIELDS:
        raise CythonManifestError('Cython toolchain manifest has unsupported fields')
    if payload.get('schema') != _CYTHON_SCHEMA:
        raise CythonManifestError('Cython toolchain manifest schema is unsupported')
    required = {
        'backend', 'executable', 'executable_sha256', 'schema',
        'version_substring',
    }
    if not required.issubset(payload):
        raise CythonManifestError('Cython toolchain manifest has missing fields')
    try:
        expected_backend = normalize_android_cython_backend(backend)
        declared_backend = normalize_android_cython_backend(payload.get('backend'))
    except AndroidCythonBackendError:
        raise CythonManifestError(
            'Cython toolchain manifest backend must be cython',
        ) from None
    if declared_backend != expected_backend:
        raise CythonManifestError(
            'Cython toolchain manifest does not match the requested backend',
        )

    executable = _absolute_file(
        payload.get('executable'), 'Cython executable', CythonManifestError,
    )
    expected_hash = _required_sha256(
        payload.get('executable_sha256'), 'Cython executable_sha256',
        CythonManifestError,
    )
    try:
        actual_hash = _file_sha256(executable)
    except OSError:
        raise CythonManifestError('Cython executable cannot be read') from None
    if actual_hash != expected_hash:
        raise CythonManifestError(
            'Cython executable hash does not match the pinned manifest',
        )
    version_substring = payload.get('version_substring')
    if not isinstance(version_substring, str) or not version_substring.strip():
        raise CythonManifestError('Cython manifest requires version_substring')
    command_prefix = _argument_list(
        payload.get('command_prefix'), 'Cython command_prefix',
        CythonManifestError,
    )
    cython_args = _argument_list(
        payload.get('cython_args'), 'Cython cython_args', CythonManifestError,
    )
    if not _cython_args_are_safe(command_prefix + cython_args):
        raise CythonManifestError('Cython manifest contains unsafe command arguments')
    material = {
        'backend': declared_backend,
        'command_prefix': list(command_prefix),
        'cython_args': list(cython_args),
        'executable_sha256': actual_hash,
        'schema': _CYTHON_SCHEMA,
        'version_substring': version_substring,
    }
    actual_version = None
    if probe_version:
        actual_version = _probe_version(
            (str(executable),) + command_prefix + ('--version',),
            version_substring, 'Cython', CythonManifestError, runner,
        )
    return CythonToolchainManifest(
        manifest_path=path.resolve(),
        backend=declared_backend,
        executable=executable,
        executable_sha256=actual_hash,
        version_substring=version_substring,
        command_prefix=command_prefix,
        cython_args=cython_args,
        fingerprint=_canonical_fingerprint(
            b'pyobfuscator-cython-toolchain-v1\0', material,
        ),
        actual_version=actual_version,
    )

validate_cython_manifest = validate_cython_toolchain

def validate_android_cython_backend(
    manifest_path: Path,
    *,
    backend: str,
    probe_version: bool = False,
    runner: Optional[Callable[..., object]] = None,
) -> CythonToolchainManifest:
    """Validate exactly the requested backend without inference or fallback."""

    selected = normalize_android_cython_backend(backend)
    return validate_cython_toolchain(
        manifest_path,
        backend=selected,
        probe_version=probe_version,
        runner=runner,
    )

select_android_cython_backend = validate_android_cython_backend

def normalize_android_python_abi(value: str) -> str:
    if not isinstance(value, str):
        raise AndroidPythonAbiSdkError('Android Python ABI must be a string')
    normalized = value.strip().lower().replace('-', '').replace('_', '')
    normalized = {
        'python39': 'cp39',
        'cpython39': 'cp39',
        '39': 'cp39',
        'python313': 'cp313',
        'cpython313': 'cp313',
        '313': 'cp313',
    }.get(normalized, normalized)
    if normalized not in ANDROID_CYTHON_ABIS:
        raise AndroidPythonAbiSdkError(
            'Android Python ABI must be one of {}'.format(
                ', '.join(ANDROID_CYTHON_ABIS),
            ),
        )
    return normalized

def validate_android_python_abi_sdk(
    manifest_path: Path,
    *,
    expected_abi: Optional[str] = None,
    target: str = ANDROID_CYTHON_TARGET,
    probe_version: bool = False,
    runner: Optional[Callable[..., object]] = None,
) -> AndroidPythonAbiSdkManifest:
    """Validate a fully pinned cp39 or cp313 Android Python SDK manifest."""

    path = Path(manifest_path)
    raw, payload = _strict_json_object(
        path, 'Android Python ABI SDK', AndroidPythonAbiSdkError,
    )
    del raw
    if set(payload) - _SDK_MANIFEST_FIELDS:
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK manifest has unsupported fields',
        )
    if payload.get('schema') != _SDK_SCHEMA:
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK manifest schema is unsupported',
        )
    required = _SDK_MANIFEST_FIELDS - frozenset(('compile_args', 'link_args'))
    if not required.issubset(payload):
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK manifest has missing fields',
        )

    abi = normalize_android_python_abi(payload.get('python_abi'))
    requested_abi = None if expected_abi is None else normalize_android_python_abi(expected_abi)
    if requested_abi is not None and abi != requested_abi:
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK does not match requested ABI {}'.format(requested_abi),
        )
    expected_version = ANDROID_CYTHON_ABI_VERSIONS[abi]
    if payload.get('python_version') != expected_version:
        raise AndroidPythonAbiSdkError(
            '{} requires Python {}'.format(abi, expected_version),
        )
    expected_target = android_target_config(target)['triple']
    if payload.get('android_target') != expected_target:
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK must target {}'.format(
                expected_target,
            ),
        )
    if payload.get('android_api') != ANDROID_CYTHON_API:
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK must target API {}'.format(ANDROID_CYTHON_API),
        )

    clang = _absolute_file(payload.get('clang'), 'Android clang', AndroidPythonAbiSdkError)
    clang_hash = _required_sha256(
        payload.get('clang_sha256'), 'Android clang_sha256',
        AndroidPythonAbiSdkError,
    )
    try:
        actual_clang_hash = _file_sha256(clang)
    except OSError:
        raise AndroidPythonAbiSdkError('Android clang cannot be read') from None
    if actual_clang_hash != clang_hash:
        raise AndroidPythonAbiSdkError(
            'Android clang hash does not match the pinned manifest',
        )
    clang_version = payload.get('clang_version_substring')
    if not isinstance(clang_version, str) or not clang_version.strip():
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK requires clang_version_substring',
        )

    llvm_objcopy = _absolute_file(
        payload.get('llvm_objcopy'), 'Android llvm-objcopy', AndroidPythonAbiSdkError,
    )
    llvm_objcopy_hash = _required_sha256(
        payload.get('llvm_objcopy_sha256'), 'Android llvm-objcopy_sha256',
        AndroidPythonAbiSdkError,
    )
    try:
        actual_llvm_objcopy_hash = _file_sha256(llvm_objcopy)
    except OSError:
        raise AndroidPythonAbiSdkError('Android llvm-objcopy cannot be read') from None
    if actual_llvm_objcopy_hash != llvm_objcopy_hash:
        raise AndroidPythonAbiSdkError(
            'Android llvm-objcopy hash does not match the pinned manifest',
        )

    sysroot = _absolute_directory(
        payload.get('sysroot'), 'Android sysroot', AndroidPythonAbiSdkError,
    )
    sysroot_hash = _required_sha256(
        payload.get('sysroot_sha256'), 'Android sysroot_sha256',
        AndroidPythonAbiSdkError,
    )
    actual_sysroot_hash = android_sdk_tree_sha256(sysroot)
    if actual_sysroot_hash != sysroot_hash:
        raise AndroidPythonAbiSdkError(
            'Android sysroot hash does not match the pinned manifest',
        )

    python_include = _absolute_directory(
        payload.get('python_include'), 'Android Python include directory',
        AndroidPythonAbiSdkError,
    )
    python_header = python_include / 'Python.h'
    if not python_header.is_file():
        raise AndroidPythonAbiSdkError('Android Python.h is unavailable')
    header_hash = _required_sha256(
        payload.get('python_header_sha256'), 'Android Python header hash',
        AndroidPythonAbiSdkError,
    )
    try:
        actual_header_hash = _file_sha256(python_header)
    except OSError:
        raise AndroidPythonAbiSdkError('Android Python.h cannot be read') from None
    if actual_header_hash != header_hash:
        raise AndroidPythonAbiSdkError(
            'Android Python.h hash does not match the pinned manifest',
        )

    python_library = _absolute_file(
        payload.get('python_library'), 'Android Python library',
        AndroidPythonAbiSdkError,
    )
    library_hash = _required_sha256(
        payload.get('python_library_sha256'), 'Android Python library hash',
        AndroidPythonAbiSdkError,
    )
    try:
        actual_library_hash = _file_sha256(python_library)
    except OSError:
        raise AndroidPythonAbiSdkError(
            'Android Python library cannot be read',
        ) from None
    if actual_library_hash != library_hash:
        raise AndroidPythonAbiSdkError(
            'Android Python library hash does not match the pinned manifest',
        )

    compile_args = _argument_list(
        payload.get('compile_args'), 'Android SDK compile_args',
        AndroidPythonAbiSdkError,
    )
    link_args = _argument_list(
        payload.get('link_args'), 'Android SDK link_args',
        AndroidPythonAbiSdkError,
    )
    if not _compiler_args_are_safe(compile_args + link_args):
        raise AndroidPythonAbiSdkError(
            'Android Python ABI SDK contains unsafe compiler arguments',
        )
    material = {
        'android_api': ANDROID_CYTHON_API,
        'android_target': ANDROID_CYTHON_CLANG_TARGET,
        'clang_sha256': actual_clang_hash,
        'clang_version_substring': clang_version,
        'compile_args': list(compile_args),
        'link_args': list(link_args),
        'python_abi': abi,
        'python_header_sha256': actual_header_hash,
        'python_library_sha256': actual_library_hash,
        'python_version': expected_version,
        'schema': _SDK_SCHEMA,
        'sysroot_sha256': actual_sysroot_hash,
        'llvm_objcopy_sha256': actual_llvm_objcopy_hash,
    }
    actual_version = None
    if probe_version:
        actual_version = _probe_version(
            (str(clang), '--version'), clang_version, 'Android clang',
            AndroidPythonAbiSdkError, runner,
        )
    return AndroidPythonAbiSdkManifest(
        manifest_path=path.resolve(),
        python_abi=abi,
        python_version=expected_version,
        android_target=expected_target,
        android_api=ANDROID_CYTHON_API,
        clang=clang,
        clang_sha256=actual_clang_hash,
        clang_version_substring=clang_version,
        llvm_objcopy=llvm_objcopy,
        llvm_objcopy_sha256=actual_llvm_objcopy_hash,
        sysroot=sysroot,
        sysroot_sha256=actual_sysroot_hash,
        python_include=python_include,
        python_header_sha256=actual_header_hash,
        python_library=python_library,
        python_library_sha256=actual_library_hash,
        compile_args=compile_args,
        link_args=link_args,
        fingerprint=_canonical_fingerprint(
            b'pyobfuscator-android-python-sdk-v1\0', material,
        ),
        actual_clang_version=actual_version,
    )

validate_android_python_sdk_manifest = validate_android_python_abi_sdk
validate_android_python_abi_manifest = validate_android_python_abi_sdk

def validate_android_cython_toolchains(
    cython_manifest_path: Path,
    sdk_manifest_path: Path,
    *,
    python_abi: str,
    target: str = ANDROID_CYTHON_TARGET,
    backend: str = ANDROID_CYTHON_BACKEND,
    probe_versions: bool = False,
    runner: Optional[Callable[..., object]] = None,
) -> AndroidCythonToolchains:
    """Validate both requested manifests and bind them to one ABI."""

    abi = normalize_android_python_abi(python_abi)
    selected_backend = normalize_android_cython_backend(backend)
    cython = validate_cython_toolchain(
        cython_manifest_path, backend=selected_backend,
        probe_version=probe_versions, runner=runner,
    )
    sdk = validate_android_python_abi_sdk(
        sdk_manifest_path, expected_abi=abi, probe_version=probe_versions,
        target=target, runner=runner,
    )
    fingerprint = _canonical_fingerprint(
        b'pyobfuscator-android-cython-toolchains-v1\0',
        {
            'cython': cython.fingerprint,
            'backend': selected_backend,
            'python_abi': abi,
            'sdk': sdk.fingerprint,
        },
    )
    return AndroidCythonToolchains(
        cython=cython, sdk=sdk, fingerprint=fingerprint,
    )

validate_android_cython_toolchain = validate_android_cython_toolchains

_TYPED_ANNOTATIONS = {
    'bool': 'bint',
}
_FIXED_BRIDGE_ANNOTATIONS = frozenset(('bool', 'bytes', 'int', 'str'))
_FIXED_BRIDGE_BUILTINS = frozenset((
    'abs', 'bool', 'bytes', 'int', 'len', 'max', 'min', 'range', 'str',
))
_TYPED_BINARY_OPERATORS = (
    ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod,
    ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift, ast.RShift,
)
_TYPED_UNARY_OPERATORS = (ast.Not, ast.UAdd, ast.USub, ast.Invert)
_TYPED_BOOLEAN_OPERATORS = (ast.And, ast.Or)
_TYPED_COMPARE_OPERATORS = (
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
)

def _annotation_name(node: Optional[ast.expr]) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None

def _candidate_symbols(
    module: str, function: str, line: int, source_sha256: str,
) -> Tuple[str, str]:
    material = (
        b'pyobfuscator-android-cython-candidate-v1\0' +
        module.encode('utf-8') + b'\0' + function.encode('utf-8') + b'\0' +
        str(line).encode('ascii') + b'\0' + source_sha256.encode('ascii')
    )
    suffix = hashlib.blake2s(material, digest_size=10).hexdigest()
    # O-MVLL may transform only the business region, never the CPython bridge.
    return '_pyo_cy_business_' + suffix, '_pyo_cy_bridge_' + suffix

def _typed_expression_supported(node: ast.expr, names: frozenset) -> bool:
    if isinstance(node, ast.Constant):
        return type(node.value) is bool
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.UnaryOp):
        return (
            isinstance(node.op, _TYPED_UNARY_OPERATORS) and
            _typed_expression_supported(node.operand, names)
        )
    if isinstance(node, ast.BinOp):
        return (
            isinstance(node.op, _TYPED_BINARY_OPERATORS) and
            _typed_expression_supported(node.left, names) and
            _typed_expression_supported(node.right, names)
        )
    if isinstance(node, ast.BoolOp):
        return (
            isinstance(node.op, _TYPED_BOOLEAN_OPERATORS) and
            all(_typed_expression_supported(item, names) for item in node.values)
        )
    if isinstance(node, ast.Compare):
        return (
            all(isinstance(item, _TYPED_COMPARE_OPERATORS) for item in node.ops) and
            _typed_expression_supported(node.left, names) and
            all(_typed_expression_supported(item, names) for item in node.comparators)
        )
    if isinstance(node, ast.IfExp):
        return all((
            _typed_expression_supported(node.test, names),
            _typed_expression_supported(node.body, names),
            _typed_expression_supported(node.orelse, names),
        ))
    return False

def _typed_block_supported(statements: Sequence[ast.stmt], names: frozenset) -> bool:
    if not statements:
        return False
    for statement in statements:
        if isinstance(statement, ast.Return):
            if statement.value is None or not _typed_expression_supported(statement.value, names):
                return False
        elif isinstance(statement, ast.If):
            if (
                not statement.orelse or
                not _typed_expression_supported(statement.test, names) or
                not _typed_block_supported(statement.body, names) or
                not _typed_block_supported(statement.orelse, names)
            ):
                return False
        else:
            return False
    return _block_always_returns(statements)

def _block_always_returns(statements: Sequence[ast.stmt]) -> bool:
    for statement in statements:
        if isinstance(statement, ast.Return):
            return True
        if isinstance(statement, ast.If) and statement.orelse:
            if _block_always_returns(statement.body) and _block_always_returns(statement.orelse):
                return True
    return False

def _simple_typed_signature(node: ast.FunctionDef) -> Optional[Tuple[Tuple[str, ...], str]]:
    arguments = node.args
    if (
        node.decorator_list or arguments.posonlyargs or arguments.kwonlyargs or
        arguments.vararg is not None or arguments.kwarg is not None or
        arguments.defaults or any(item is not None for item in arguments.kw_defaults)
    ):
        return None
    argument_types = tuple(_annotation_name(item.annotation) for item in arguments.args)
    return_type = _annotation_name(node.returns)
    if (
        any(item not in _TYPED_ANNOTATIONS for item in argument_types) or
        return_type not in _TYPED_ANNOTATIONS
    ):
        return None
    names = frozenset(item.arg for item in arguments.args)
    if not _typed_block_supported(node.body, names):
        return None
    return tuple(argument_types), return_type

def _assigned_fixed_names(node: ast.FunctionDef) -> frozenset:
    names = {item.arg for item in node.args.args}

    class AssignmentVisitor(ast.NodeVisitor):
        def visit_Name(self, child):
            if isinstance(child.ctx, ast.Store):
                names.add(child.id)

        def visit_FunctionDef(self, child):
            if child is node:
                for statement in child.body:
                    self.visit(statement)

        def visit_AsyncFunctionDef(self, child):
            del child

        def visit_Lambda(self, child):
            del child

    AssignmentVisitor().visit(node)
    return frozenset(names)

def _fixed_expression_supported(node: ast.expr, names: frozenset) -> bool:
    if isinstance(node, ast.Constant):
        return node.value is None or type(node.value) in (bool, bytes, int, str)
    if isinstance(node, ast.Name):
        return node.id in names or node.id in _FIXED_BRIDGE_BUILTINS
    if isinstance(node, ast.UnaryOp):
        return (
            isinstance(node.op, _TYPED_UNARY_OPERATORS) and
            _fixed_expression_supported(node.operand, names)
        )
    if isinstance(node, ast.BinOp):
        return (
            isinstance(node.op, _TYPED_BINARY_OPERATORS) and
            _fixed_expression_supported(node.left, names) and
            _fixed_expression_supported(node.right, names)
        )
    if isinstance(node, ast.BoolOp):
        return (
            isinstance(node.op, _TYPED_BOOLEAN_OPERATORS) and
            all(_fixed_expression_supported(item, names) for item in node.values)
        )
    if isinstance(node, ast.Compare):
        return (
            all(isinstance(item, _TYPED_COMPARE_OPERATORS) for item in node.ops) and
            _fixed_expression_supported(node.left, names) and
            all(_fixed_expression_supported(item, names) for item in node.comparators)
        )
    if isinstance(node, ast.IfExp):
        return all((
            _fixed_expression_supported(node.test, names),
            _fixed_expression_supported(node.body, names),
            _fixed_expression_supported(node.orelse, names),
        ))
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_fixed_expression_supported(item, names) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (key is None or _fixed_expression_supported(key, names)) and
            _fixed_expression_supported(value, names)
            for key, value in zip(node.keys, node.values)
        )
    if isinstance(node, ast.Subscript):
        return (
            _fixed_expression_supported(node.value, names) and
            _fixed_expression_supported(node.slice, names)
        )
    if isinstance(node, ast.Slice):
        return all(
            item is None or _fixed_expression_supported(item, names)
            for item in (node.lower, node.upper, node.step)
        )
    if isinstance(node, ast.Call):
        return (
            isinstance(node.func, ast.Name) and
            node.func.id in _FIXED_BRIDGE_BUILTINS and
            all(_fixed_expression_supported(item, names) for item in node.args) and
            all(
                item.arg is not None and _fixed_expression_supported(item.value, names)
                for item in node.keywords
            )
        )
    return False

def _fixed_target_supported(node: ast.expr, names: frozenset) -> bool:
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_fixed_target_supported(item, names) for item in node.elts)
    return False

def _fixed_block_supported(statements: Sequence[ast.stmt], names: frozenset) -> bool:
    for statement in statements:
        if isinstance(statement, ast.Return):
            if statement.value is not None and not _fixed_expression_supported(
                statement.value, names,
            ):
                return False
        elif isinstance(statement, ast.Assign):
            if (
                not statement.targets or
                not all(_fixed_target_supported(item, names) for item in statement.targets) or
                not _fixed_expression_supported(statement.value, names)
            ):
                return False
        elif isinstance(statement, ast.AnnAssign):
            if (
                not _fixed_target_supported(statement.target, names) or
                statement.value is None or
                not _fixed_expression_supported(statement.value, names)
            ):
                return False
        elif isinstance(statement, ast.AugAssign):
            if (
                not isinstance(statement.op, _TYPED_BINARY_OPERATORS) or
                not _fixed_target_supported(statement.target, names) or
                not _fixed_expression_supported(statement.value, names)
            ):
                return False
        elif isinstance(statement, ast.If):
            if (
                not _fixed_expression_supported(statement.test, names) or
                not _fixed_block_supported(statement.body, names) or
                not _fixed_block_supported(statement.orelse, names)
            ):
                return False
        elif isinstance(statement, ast.For):
            if (
                not _fixed_target_supported(statement.target, names) or
                not isinstance(statement.iter, ast.Call) or
                not isinstance(statement.iter.func, ast.Name) or
                statement.iter.func.id != 'range' or
                not _fixed_expression_supported(statement.iter, names) or
                not _fixed_block_supported(statement.body, names) or
                not _fixed_block_supported(statement.orelse, names)
            ):
                return False
        elif isinstance(statement, ast.While):
            if (
                not _fixed_expression_supported(statement.test, names) or
                not _fixed_block_supported(statement.body, names) or
                not _fixed_block_supported(statement.orelse, names)
            ):
                return False
        elif not isinstance(statement, (ast.Break, ast.Continue, ast.Pass)):
            return False
    return bool(statements)

def _fixed_bridge_signature(
    node: ast.FunctionDef,
) -> Optional[Tuple[Tuple[str, ...], Optional[str]]]:
    arguments = node.args
    if (
        node.decorator_list or arguments.posonlyargs or arguments.kwonlyargs or
        arguments.vararg is not None or arguments.kwarg is not None or
        arguments.defaults or any(item is not None for item in arguments.kw_defaults)
    ):
        return None
    argument_types = tuple(
        _annotation_name(item.annotation) or 'object' for item in arguments.args
    )
    return_type = _annotation_name(node.returns)
    if any(
        item != 'object' and item not in _FIXED_BRIDGE_ANNOTATIONS
        for item in argument_types
    ):
        return None
    if return_type is not None and return_type not in _FIXED_BRIDGE_ANNOTATIONS:
        return None
    names = _assigned_fixed_names(node)
    if not _fixed_block_supported(node.body, names):
        return None
    return tuple(argument_types), return_type

def _candidate_source_sha256(source: str, node: ast.AST) -> str:
    del source
    canonical = ast.dump(node, annotate_fields=True, include_attributes=False)
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()

def _function_has_yield(node: ast.FunctionDef) -> bool:
    class YieldVisitor(ast.NodeVisitor):
        found = False

        def visit_Yield(self, child):
            del child
            self.found = True

        def visit_YieldFrom(self, child):
            del child
            self.found = True

        def visit_FunctionDef(self, child):
            if child is node:
                self.generic_visit(child)

        def visit_AsyncFunctionDef(self, child):
            del child

        def visit_Lambda(self, child):
            del child

    visitor = YieldVisitor()
    visitor.visit(node)
    return visitor.found

def classify_android_cython_candidates(
    source: str,
    *,
    module_name: str,
) -> AndroidCythonCandidateReport:
    """Classify module-level functions using a conservative stable taxonomy."""

    if not isinstance(source, str):
        raise AndroidCythonCandidateError('Android Cython source must be text')
    if not isinstance(module_name, str) or not module_name or '\0' in module_name:
        raise AndroidCythonCandidateError('module_name must be non-empty text')
    try:
        module_name.encode('utf-8')
        source_bytes = source.encode('utf-8')
        tree = ast.parse(source, filename=module_name)
    except (SyntaxError, UnicodeError, ValueError):
        raise AndroidCythonCandidateError('Android Cython source is invalid') from None
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    candidates = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        candidate_hash = _candidate_source_sha256(source, node)
        implementation_symbol, bridge_symbol = _candidate_symbols(
            module_name, node.name, node.lineno, candidate_hash,
        )
        argument_nodes = (
            tuple(node.args.posonlyargs) + tuple(node.args.args) +
            tuple(node.args.kwonlyargs)
        )
        argument_types = tuple(
            _annotation_name(item.annotation) or 'object' for item in argument_nodes
        )
        if node.args.vararg is not None:
            argument_types += ('*object',)
        if node.args.kwarg is not None:
            argument_types += ('**object',)
        return_type = _annotation_name(node.returns)
        if isinstance(node, ast.AsyncFunctionDef):
            classification = CYTHON_CANDIDATE_UNSUPPORTED
            reason = 'async functions require an asynchronous runtime bridge'
            implementation = None
            bridge = None
        elif _function_has_yield(node):
            classification = CYTHON_CANDIDATE_UNSUPPORTED
            reason = 'generator functions require a resumable runtime bridge'
            implementation = None
            bridge = None
        else:
            typed_signature = _simple_typed_signature(node)
            if typed_signature is not None:
                argument_types, return_type = typed_signature
                classification = CYTHON_CANDIDATE_SIMPLE_TYPED
                reason = 'primitive typed signature and straight-line typed body'
                implementation = implementation_symbol
                bridge = bridge_symbol
            else:
                fixed_signature = _fixed_bridge_signature(node)
                if fixed_signature is not None:
                    argument_types, return_type = fixed_signature
                    classification = CYTHON_CANDIDATE_FIXED_BRIDGE
                    reason = 'static function body is eligible for the fixed CPython bridge'
                    implementation = implementation_symbol
                    bridge = bridge_symbol
                else:
                    classification = CYTHON_CANDIDATE_UNSUPPORTED
                    reason = 'function requires a dynamic or unsupported Python call edge'
                    implementation = None
                    bridge = None
        strong_eligible = (
            classification == CYTHON_CANDIDATE_SIMPLE_TYPED and
            implementation is not None and bridge is not None
        )
        strong_reason = (
            'typed business helper has no PyObject ABI in its implementation'
            if strong_eligible else None
        )
        business_region_digest = None
        glue_exclusion_digest = None
        if strong_eligible:
            business_region_digest = hashlib.sha256(
                b'pyobfuscator-cython-business-region-v2\0' +
                candidate_hash.encode('ascii') + implementation.encode('ascii')
            ).hexdigest()
            glue_exclusion_digest = hashlib.sha256(
                b'pyobfuscator-cython-glue-exclusion-v2\0' +
                bridge.encode('ascii') + b'\0' +
                b'PyInit,transaction,refcount,exception,cleanup'
            ).hexdigest()
        candidates.append(AndroidCythonCandidate(
            module=module_name,
            function=node.name,
            line=node.lineno,
            end_line=getattr(node, 'end_lineno', node.lineno),
            classification=classification,
            reason=reason,
            argument_types=tuple(argument_types),
            return_type=return_type,
            implementation_symbol=implementation,
            bridge_symbol=bridge,
            source_sha256=candidate_hash,
            strong_eligible=strong_eligible,
            strong_reason=strong_reason,
            business_region_digest=business_region_digest,
            glue_exclusion_digest=glue_exclusion_digest,
        ))
    candidates.sort(key=lambda item: (item.line, item.function, item.source_sha256))
    return AndroidCythonCandidateReport(
        module=module_name,
        source_sha256=source_hash,
        candidates=tuple(candidates),
    )

def _zero_argument_main_call(node: ast.AST) -> bool:
    """Return whether *node* is a direct, zero-argument ``main()`` call."""

    return (
        isinstance(node, ast.Call) and not node.args and not node.keywords and
        isinstance(node.func, ast.Name) and node.func.id == 'main'
    )

def _module_island_guard_kind(node: ast.stmt) -> Optional[str]:
    """Classify a supported terminal ``__main__`` entry guard."""

    if not isinstance(node, ast.If) or node.orelse or len(node.body) != 1:
        return None
    test = node.test
    if not (
        isinstance(test, ast.Compare) and len(test.ops) == 1 and
        isinstance(test.ops[0], ast.Eq) and len(test.comparators) == 1 and
        isinstance(test.left, ast.Name) and test.left.id == '__name__' and
        isinstance(test.comparators[0], ast.Constant) and
        test.comparators[0].value == '__main__'
    ):
        return None
    statement = node.body[0]
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
        outer = statement.value
        if (
            not outer.keywords and len(outer.args) == 1 and
            isinstance(outer.func, ast.Attribute) and outer.func.attr == 'exit' and
            isinstance(outer.func.value, ast.Name) and
            outer.func.value.id == 'sys' and
            _zero_argument_main_call(outer.args[0])
        ):
            return 'sys-exit'
        if _zero_argument_main_call(outer):
            return 'plain'
        return None
    if isinstance(statement, ast.Try):
        if (
            not statement.handlers or statement.orelse or statement.finalbody or
            len(statement.body) != 1
        ):
            return None
        body_statement = statement.body[0]
        if not (
            isinstance(body_statement, ast.Expr) and
            _zero_argument_main_call(body_statement.value)
        ):
            return None
        if any(not handler.body for handler in statement.handlers):
            return None
        return 'try'
    return None

def _module_island_guard(node: ast.stmt) -> bool:
    """Return whether *node* is a supported terminal entry guard."""

    return _module_island_guard_kind(node) is not None

def analyze_android_cython_module_island(
    source: str,
    *,
    module_name: str,
) -> Optional[AndroidCythonCandidate]:
    """Recognize one strict zero-argument ``main`` entry-module island.

    Supported terminal forms are direct ``main()``, ``sys.exit(main())``, and
    a ``try/except`` whose only protected statement is ``main()``.
    """

    if not isinstance(source, str):
        raise AndroidCythonCandidateError('Android Cython source must be text')
    if not isinstance(module_name, str) or not module_name or '\0' in module_name:
        raise AndroidCythonCandidateError('module_name must be non-empty text')
    try:
        source_bytes = source.encode('utf-8')
        tree = ast.parse(source, filename=module_name)
    except (SyntaxError, UnicodeError, ValueError):
        raise AndroidCythonCandidateError('Android Cython source is invalid') from None
    if not tree.body or _module_island_guard_kind(tree.body[-1]) is None:
        return None
    mains = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == 'main'
    ]
    if len(mains) != 1:
        return None
    main_node = mains[0]
    arguments = main_node.args
    if any((
        arguments.posonlyargs, arguments.args, arguments.kwonlyargs,
        arguments.defaults, arguments.kw_defaults,
        arguments.vararg is not None, arguments.kwarg is not None,
    )):
        return None
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    entry_name = '_pyo_module_entry_' + source_hash[:24]
    return AndroidCythonCandidate(
        module=module_name,
        function=entry_name,
        line=main_node.lineno,
        end_line=getattr(main_node, 'end_lineno', main_node.lineno),
        classification=CYTHON_CANDIDATE_MODULE_ISLAND,
        reason='full entry module compiled through fixed zero-argument main transaction',
        argument_types=(),
        return_type='int',
        implementation_symbol=entry_name,
        bridge_symbol=None,
        source_sha256=source_hash,
    )

classify_cython_candidates = classify_android_cython_candidates
analyze_android_cython_candidates = classify_android_cython_candidates

def _normalize_android_cython_profile(profile: object) -> str:
    if not isinstance(profile, str) or profile not in ANDROID_CYTHON_PROFILES:
        raise AndroidCythonCandidateError(
            'Android Cython profile must be adaptive or maximum',
        )
    return profile

def _checked_selection_limit(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise AndroidCythonCandidateError('{} must fit in uint32'.format(label))
    return value

def select_android_cython_candidates(
    candidates: Sequence[AndroidCythonCandidate],
    *,
    profile: str,
    target: str = ANDROID_CYTHON_TARGET,
    maximum_candidates: int = ANDROID_CYTHON_ADAPTIVE_MAX_CANDIDATES,
    maximum_cost: int = ANDROID_CYTHON_ADAPTIVE_MAX_COST,
    typed_only: bool = False,
) -> AndroidCythonSelection:
    """Select candidates deterministically for adaptive or maximum Cython.

    Eligible candidates are ranked by estimated cost, classification, and an
    opaque candidate id. Unsupported candidates remain in the decision report
    with their classification reason and are never silently bridged.
    """

    selected_profile = _normalize_android_cython_profile(profile)
    if type(typed_only) is not bool:
        raise AndroidCythonCandidateError('typed_only must be a boolean')
    if target not in ANDROID_TARGET_NAMES:
        raise AndroidCythonCandidateError(
            'Android Cython target is unsupported',
        )
    try:
        supplied_candidates = tuple(candidates)
    except TypeError:
        raise AndroidCythonCandidateError(
            'candidates must be an ordered iterable',
        ) from None
    if any(not isinstance(item, AndroidCythonCandidate) for item in supplied_candidates):
        raise AndroidCythonCandidateError(
            'Android Cython selection requires AndroidCythonCandidate entries',
        )
    if any(
        item.classification not in CYTHON_CANDIDATE_CLASSIFICATIONS
        for item in supplied_candidates
    ):
        raise AndroidCythonCandidateError(
            'Android Cython candidate classification is invalid',
        )
    if len({item.candidate_id for item in supplied_candidates}) != len(supplied_candidates):
        raise AndroidCythonCandidateError(
            'Android Cython candidates contain duplicate ids',
        )
    classification_rank = {
        CYTHON_CANDIDATE_SIMPLE_TYPED: 0,
        CYTHON_CANDIDATE_BRIDGE: 1,
        CYTHON_CANDIDATE_MODULE_ISLAND: 2,
        CYTHON_CANDIDATE_UNSUPPORTED: 3,
    }
    ranked = tuple(sorted(
        supplied_candidates,
        key=lambda item: (
            not item.eligible,
            item.estimated_cost,
            classification_rank[item.classification],
            item.candidate_id,
        ),
    ))
    candidate_limit = None
    cost_limit = None
    if selected_profile == 'adaptive':
        candidate_limit = _checked_selection_limit(
            maximum_candidates, 'adaptive maximum_candidates',
        )
        cost_limit = _checked_selection_limit(
            maximum_cost, 'adaptive maximum_cost',
        )

    decisions = []
    selected_ids = []
    selected_cost = 0
    for rank, candidate in enumerate(ranked, 1):
        if not candidate.eligible:
            chosen = False
            reason = candidate.ineligibility_reason or 'ineligible'
        elif typed_only and candidate.classification != CYTHON_CANDIDATE_SIMPLE_TYPED:
            chosen = False
            reason = 'typed-only-selection'
        elif selected_profile == 'maximum':
            chosen = True
            reason = 'maximum-profile'
        elif len(selected_ids) >= candidate_limit:
            chosen = False
            reason = 'candidate-limit'
        elif candidate.estimated_cost > cost_limit - selected_cost:
            chosen = False
            reason = 'cost-limit'
        else:
            chosen = True
            reason = 'adaptive-budget'
        if chosen:
            selected_ids.append(candidate.candidate_id)
            selected_cost += candidate.estimated_cost
        decisions.append(AndroidCythonCandidateSelection(
            candidate=candidate,
            rank=rank,
            selected=chosen,
            reason=reason,
        ))

    digest_payload = {
        'decisions': [{
            'candidate_id': item.candidate_id.hex(),
            'rank': item.rank,
            'reason': item.reason,
            'selected': item.selected,
        } for item in decisions],
        'maximum_candidates': candidate_limit,
        'maximum_cost': cost_limit,
        'profile': selected_profile,
        'target': target,
    }
    if typed_only:
        digest_payload['typed_only'] = True
    selection_digest = hashlib.sha256(
        b'pyobfuscator-android-cython-selection-v1\0' + json.dumps(
            digest_payload,
            sort_keys=True, separators=(',', ':'), ensure_ascii=True,
        ).encode('ascii'),
    ).hexdigest()
    return AndroidCythonSelection(
        target=target,
        profile=selected_profile,
        candidates=tuple(decisions),
        selected_candidate_ids=tuple(selected_ids),
        selected_cost=selected_cost,
        maximum_candidates=candidate_limit,
        maximum_cost=cost_limit,
        selection_digest=selection_digest,
        typed_only=typed_only,
    )

def select_android_cython_candidates_explicit(
    candidates: Sequence[AndroidCythonCandidate],
    selected_candidate_ids: Sequence[bytes],
    *,
    profile: str,
    target: str = ANDROID_CYTHON_TARGET,
    typed_only: bool = False,
) -> AndroidCythonSelection:
    """Bind an externally planned winner set to the full candidate report."""

    selected_profile = _normalize_android_cython_profile(profile)
    if target not in ANDROID_TARGET_NAMES:
        raise AndroidCythonCandidateError(
            'Android Cython target is unsupported',
        )
    if type(typed_only) is not bool:
        raise AndroidCythonCandidateError('typed_only must be a boolean')
    supplied = tuple(candidates)
    if any(not isinstance(item, AndroidCythonCandidate) for item in supplied):
        raise AndroidCythonCandidateError(
            'Android Cython selection requires AndroidCythonCandidate entries',
        )
    if len({item.candidate_id for item in supplied}) != len(supplied):
        raise AndroidCythonCandidateError('Android Cython candidates contain duplicate ids')
    try:
        selected_ids = tuple(selected_candidate_ids)
    except TypeError:
        raise AndroidCythonCandidateError(
            'selected_candidate_ids must be an ordered iterable',
        ) from None
    if any(type(value) is not bytes or len(value) != 16 for value in selected_ids):
        raise AndroidCythonCandidateError('selected Cython candidate id is invalid')
    if len(set(selected_ids)) != len(selected_ids):
        raise AndroidCythonCandidateError('selected Cython candidate ids contain duplicates')
    by_id = {item.candidate_id: item for item in supplied}
    unknown = tuple(value for value in selected_ids if value not in by_id)
    if unknown:
        raise AndroidCythonCandidateError(
            'selected Cython candidate id is not present in the report',
        )
    for value in selected_ids:
        candidate = by_id[value]
        if not candidate.eligible:
            raise AndroidCythonCandidateError('an ineligible Cython candidate was selected')
        if typed_only and candidate.classification != CYTHON_CANDIDATE_SIMPLE_TYPED:
            raise AndroidCythonCandidateError('typed-only Cython selected a bridge candidate')
    classification_rank = {
        CYTHON_CANDIDATE_SIMPLE_TYPED: 0,
        CYTHON_CANDIDATE_BRIDGE: 1,
        CYTHON_CANDIDATE_MODULE_ISLAND: 2,
        CYTHON_CANDIDATE_UNSUPPORTED: 3,
    }
    ranked = tuple(sorted(
        supplied,
        key=lambda item: (
            not item.eligible,
            item.estimated_cost,
            classification_rank[item.classification],
            item.candidate_id,
        ),
    ))
    selected_set = frozenset(selected_ids)
    decisions = tuple(
        AndroidCythonCandidateSelection(
            candidate=item,
            rank=rank,
            selected=item.candidate_id in selected_set,
            reason=(
                'publication-plan-winner'
                if item.candidate_id in selected_set else
                (item.ineligibility_reason or 'publication-plan-excluded')
            ),
        )
        for rank, item in enumerate(ranked, 1)
    )
    ordered_selected = tuple(
        item.candidate_id for item in ranked if item.candidate_id in selected_set
    )
    digest_payload = {
        'decisions': [{
            'candidate_id': item.candidate_id.hex(),
            'rank': item.rank,
            'reason': item.reason,
            'selected': item.selected,
        } for item in decisions],
        'explicit': True,
        'profile': selected_profile,
        'target': target,
        'typed_only': typed_only,
    }
    selection_digest = hashlib.sha256(
        b'pyobfuscator-android-cython-selection-v2\0' + json.dumps(
            digest_payload,
            sort_keys=True, separators=(',', ':'), ensure_ascii=True,
        ).encode('ascii'),
    ).hexdigest()
    return AndroidCythonSelection(
        target=target,
        profile=selected_profile,
        candidates=decisions,
        selected_candidate_ids=ordered_selected,
        selected_cost=sum(by_id[value].estimated_cost for value in ordered_selected),
        maximum_candidates=None,
        maximum_cost=None,
        selection_digest=selection_digest,
        typed_only=typed_only,
        explicit=True,
    )

def select_android_cython_typed_candidates(
    candidates: Sequence[AndroidCythonCandidate],
    *,
    profile: str,
    target: str = ANDROID_CYTHON_TARGET,
    maximum_candidates: int = ANDROID_CYTHON_ADAPTIVE_MAX_CANDIDATES,
    maximum_cost: int = ANDROID_CYTHON_ADAPTIVE_MAX_COST,
) -> AndroidCythonSelection:
    """Select only conservative simple-typed candidates for a payload."""

    return select_android_cython_candidates(
        candidates,
        profile=profile,
        target=target,
        maximum_candidates=maximum_candidates,
        maximum_cost=maximum_cost,
        typed_only=True,
    )

def _validated_android_cython_selection(
    report: AndroidCythonCandidateReport,
    selection: AndroidCythonSelection,
    *,
    typed_only: bool = False,
) -> AndroidCythonSelection:
    if not isinstance(report, AndroidCythonCandidateReport):
        raise AndroidCythonCandidateError(
            'metadata payload requires AndroidCythonCandidateReport',
        )
    if not isinstance(selection, AndroidCythonSelection):
        raise AndroidCythonCandidateError(
            'metadata payload requires AndroidCythonSelection',
        )
    if type(typed_only) is not bool:
        raise AndroidCythonCandidateError('typed_only must be a boolean')
    maximum_candidates = (
        ANDROID_CYTHON_ADAPTIVE_MAX_CANDIDATES
        if selection.maximum_candidates is None else selection.maximum_candidates
    )
    maximum_cost = (
        ANDROID_CYTHON_ADAPTIVE_MAX_COST
        if selection.maximum_cost is None else selection.maximum_cost
    )
    if selection.explicit:
        expected = select_android_cython_candidates_explicit(
            report.candidates,
            selection.selected_candidate_ids,
            profile=selection.profile,
            target=selection.target,
            typed_only=typed_only,
        )
    else:
        expected = select_android_cython_candidates(
            report.candidates,
            profile=selection.profile,
            target=selection.target,
            maximum_candidates=maximum_candidates,
            maximum_cost=maximum_cost,
            typed_only=typed_only,
        )
    if selection != expected:
        raise AndroidCythonCandidateError(
            'candidate selection does not match the candidate report',
        )
    return expected

def build_android_cython_metadata_payload(
    report: AndroidCythonCandidateReport,
    selection: AndroidCythonSelection,
    *,
    python_abi: str,
    extension_module: str,
    backend: str = ANDROID_CYTHON_BACKEND,
    typed_only: bool = False,
    functions: Sequence[AndroidCythonFunction] = (),
) -> bytes:
    """Return canonical JSON bytes for the authenticated Cython metadata section."""

    abi = normalize_android_python_abi(python_abi)
    selected_backend = normalize_android_cython_backend(backend)
    extension = _validated_extension_module_name(extension_module)
    if type(typed_only) is not bool:
        raise AndroidCythonCandidateError('typed_only must be a boolean')
    validated_selection = _validated_android_cython_selection(
        report, selection, typed_only=typed_only,
    )
    selected_ids = frozenset(validated_selection.selected_candidate_ids)
    selected_candidates = sorted(
        (item for item in report.candidates if item.candidate_id in selected_ids),
        key=lambda item: item.candidate_id,
    )
    function_items = tuple(functions)
    if function_items:
        if any(not isinstance(item, AndroidCythonFunction) for item in function_items):
            raise AndroidCythonCandidateError('Cython function metadata is invalid')
        function_by_candidate = {item.candidate_id: item for item in function_items}
        if len(function_by_candidate) != len(function_items) or set(function_by_candidate) != selected_ids:
            raise AndroidCythonCandidateError(
                'Cython function metadata does not match selected candidates',
            )
    else:
        function_by_candidate = {}
    payload = {
        'android_api': ANDROID_CYTHON_API,
        'backend': selected_backend,
        'candidate_report_sha256': report.report_sha256,
        'extension_module': extension,
        'profile': validated_selection.profile,
        'python_abi': abi,
        'schema_version': ANDROID_CYTHON_METADATA_SCHEMA_VERSION,
        'selected_candidates': [
            dict(
                item.to_report_dict(),
                **(
                    {'function_id': function_by_candidate[item.candidate_id].function_id.hex()}
                    if item.candidate_id in function_by_candidate else {}
                ),
            )
            for item in selected_candidates
        ],
        'selection_digest': validated_selection.selection_digest,
        'source_sha256': report.source_sha256,
        'target': validated_selection.target,
    }
    if typed_only:
        payload['selection_mode'] = 'typed-only'
    return json.dumps(
        payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
    ).encode('ascii')

android_cython_metadata_payload = build_android_cython_metadata_payload
generate_android_cython_metadata_payload = build_android_cython_metadata_payload

def _extension_module_name(report: AndroidCythonCandidateReport) -> str:
    material = (
        b'pyobfuscator-android-cython-module-v1\0' +
        report.module.encode('utf-8') + b'\0' +
        report.source_sha256.encode('ascii')
    )
    return '_pyo_cython_' + hashlib.blake2s(material, digest_size=10).hexdigest()

def _validated_extension_module_name(value: str) -> str:
    if not isinstance(value, str) or not _C_IDENTIFIER_RE.fullmatch(value):
        raise AndroidCythonCandidateError(
            'extension_module_name must be a C identifier',
        )
    return value

def _indent_rendered_statement(statement: ast.stmt, amount: int = 4) -> List[str]:
    prefix = ' ' * amount
    return [prefix + line if line else line for line in ast.unparse(statement).splitlines()]

def _render_typed_candidate(node: ast.FunctionDef, candidate: AndroidCythonCandidate) -> List[str]:
    if candidate.implementation_symbol is None or candidate.bridge_symbol is None:
        raise AndroidCythonCandidateError('typed Cython candidate symbols are invalid')
    parameters = []
    bridge_parameters = []
    bridge_arguments = []
    for argument, annotation in zip(node.args.args, candidate.argument_types):
        cython_type = _TYPED_ANNOTATIONS[annotation]
        parameters.append('{} {}'.format(cython_type, argument.arg))
        bridge_parameters.append('object {}'.format(argument.arg))
        bridge_arguments.append('<{}>{}'.format(cython_type, argument.arg))
    return_cython_type = _TYPED_ANNOTATIONS[candidate.return_type]
    lines = [
        'cdef {} {}({}):'.format(
            return_cython_type, candidate.implementation_symbol,
            ', '.join(parameters),
        ),
    ]
    for statement in node.body:
        lines.extend(_indent_rendered_statement(statement))
    lines.extend((
        '',
        'def {}({}):'.format(candidate.bridge_symbol, ', '.join(bridge_parameters)),
        '    return {}({})'.format(
            candidate.implementation_symbol, ', '.join(bridge_arguments),
        ),
        '',
    ))
    return lines

def _render_fixed_bridge_candidate(
    node: ast.FunctionDef,
    candidate: AndroidCythonCandidate,
) -> List[str]:
    if candidate.implementation_symbol is None or candidate.bridge_symbol is None:
        raise AndroidCythonCandidateError('fixed Cython bridge symbols are invalid')
    parameters = ['object {}'.format(item.arg) for item in node.args.args]
    argument_names = [item.arg for item in node.args.args]
    lines = [
        'cdef object {}({}):'.format(
            candidate.implementation_symbol, ', '.join(parameters),
        ),
    ]
    for statement in node.body:
        lines.extend(_indent_rendered_statement(statement))
    lines.extend((
        '',
        'def {}({}):'.format(candidate.bridge_symbol, ', '.join(parameters)),
        '    return {}({})'.format(
            candidate.implementation_symbol, ', '.join(argument_names),
        ),
        '',
    ))
    return lines

def _cython_function_id(
    candidate: AndroidCythonCandidate,
    *,
    python_abi: str,
    variant_word: int,
    variant_id: Optional[str],
    module_source_sha256: str,
) -> bytes:
    if type(variant_word) is not int or not 1 <= variant_word <= 0xFFFFFFFF:
        raise AndroidCythonCandidateError('Cython variant word must be a non-zero uint32')
    material = json.dumps({
        'candidate_id': candidate.candidate_id.hex(),
        'module_source_sha256': module_source_sha256,
        'python_abi': python_abi,
        'variant_id': variant_id,
        'variant_word': variant_word,
    }, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return hashlib.blake2s(
        b'pyobfuscator-android-cython-function-id-v1\0' + material,
        digest_size=16,
    ).digest()

def _render_transaction_helpers(
    functions: Sequence[AndroidCythonFunction],
    manifest_digest: bytes,
    variant_word: int,
) -> List[str]:
    manifest_literal = repr(bytes(manifest_digest))
    lines = [
        'cdef extern from *:',
        '    """',
        '    #include <stddef.h>',
        '    #include <stdint.h>',
        '    #if defined(_WIN32)',
        '    #define PYO_CYTHON_EXPORT __declspec(dllexport)',
        '    #elif defined(__GNUC__) || defined(__clang__)',
        '    #define PYO_CYTHON_EXPORT __attribute__((visibility("default")))',
        '    #else',
        '    #define PYO_CYTHON_EXPORT',
        '    #endif',
        '    PYO_CYTHON_EXPORT uint32_t pyo_cython_abi(void);',
        '    PYO_CYTHON_EXPORT uint32_t pyo_cython_variant(void);',
        '    PYO_CYTHON_EXPORT int pyo_cython_open(',
        '        const unsigned char *, size_t);',
        '    PYO_CYTHON_EXPORT int pyo_cython_execute_bound(',
        '        const unsigned char *, const unsigned char *, size_t,',
        '        unsigned char **, size_t *);',
        '    PYO_CYTHON_EXPORT void pyo_cython_free(unsigned char *, size_t);',
        '    PYO_CYTHON_EXPORT int pyo_cython_close(void);',
        '    """',
        '',
        'from libc.stddef cimport size_t',
        'from libc.stdint cimport uint32_t',
        'from libc.stdlib cimport malloc, free',
        'from libc.string cimport memcpy, memset',
        '',
        'cdef bint _pyo_cython_opened = False',
        'cdef bytes _pyo_cython_manifest = {}'.format(manifest_literal),
        '',
        'cdef object _pyo_cython_decode_arguments(bytes data):',
        "    if len(data) < 12 or data[:8] != b'PYOARG2\\0':",
        "        raise ValueError('invalid native argument envelope')",
        "    if int.from_bytes(data[8:10], 'big') != 2:",
        "        raise ValueError('invalid native argument envelope')",
        "    count = int.from_bytes(data[10:12], 'big')",
        '    offset = 12',
        '    values = []',
        '    for _ in range(count):',
        '        if offset + 8 > len(data):',
        "            raise ValueError('invalid native argument envelope')",
        '        tag = data[offset]',
        "        if data[offset + 1:offset + 4] != b'\\0\\0\\0':",
        "            raise ValueError('invalid native argument envelope')",
        "        size = int.from_bytes(data[offset + 4:offset + 8], 'big')",
        '        offset += 8',
        '        if size > len(data) - offset:',
        "            raise ValueError('invalid native argument envelope')",
        '        payload = data[offset:offset + size]',
        '        offset += size',
        '        if tag == 0 and size == 0:',
        '            value = None',
        "        elif tag == 1 and size == 1 and payload in (b'\\0', b'\\1'):",
        "            value = payload == b'\\1'",
        '        elif tag == 2 and size >= 2 and payload[0] in (0, 1):',
        '            magnitude = payload[1:]',
        "            if len(magnitude) > 1 and magnitude[0] == 0:",
        "                raise ValueError('non-canonical native bigint')",
        "            integer = int.from_bytes(magnitude, 'big')",
        "            if integer == 0 and payload[0] != 0:",
        "                raise ValueError('negative zero')",
        '            value = -integer if payload[0] else integer',
        '        elif tag == 3:',
        "            value = payload.decode('utf-8')",
        '        elif tag == 4:',
        '            value = payload',
        '        else:',
        "            raise ValueError('invalid native argument value')",
        '        values.append(value)',
        '    if offset != len(data):',
        "        raise ValueError('trailing native argument data')",
        '    return tuple(values)',
        '',
        'cdef bytes _pyo_cython_encode_result(object value):',
        '    if value is None:',
        '        tag, payload = 0, b""',
        '    elif type(value) is bool:',
        "        tag, payload = 1, (b'\\1' if value else b'\\0')",
        '    elif type(value) is int:',
        '        tag = 2',
        '        magnitude_value = -value if value < 0 else value',
        '        magnitude_size = max(1, (magnitude_value.bit_length() + 7) // 8)',
        "        magnitude = magnitude_value.to_bytes(magnitude_size, 'big')",
        "        payload = (b'\\1' if value < 0 else b'\\0') + magnitude",
        '    elif type(value) is str:',
        "        tag, payload = 3, value.encode('utf-8')",
        '    elif type(value) is bytes:',
        '        tag, payload = 4, value',
        '    else:',
        "        raise TypeError('unsupported native result type')",
        "    return (b'PYORES2\\0' + (2).to_bytes(2, 'big') + b'\\0\\0' +",
        "            bytes((tag, 0, 0, 0)) + len(payload).to_bytes(4, 'big') + payload)",
        '',
        'cdef public uint32_t pyo_cython_abi() noexcept nogil:',
        '    return 0x{:08x}'.format(ANDROID_CYTHON_TRANSACTION_ABI),
        '',
        'cdef public uint32_t pyo_cython_variant() noexcept nogil:',
        '    return 0x{:08x}'.format(variant_word),
        '',
        'cdef public int pyo_cython_open(const unsigned char *manifest, size_t manifest_size) except -1:',
        '    global _pyo_cython_opened',
        '    if manifest == NULL or manifest_size != 32:',
        "        raise ValueError('invalid Cython manifest')",
        '    if (<char *>manifest)[:manifest_size] != _pyo_cython_manifest:',
        "        raise RuntimeError('Cython manifest mismatch')",
        '    if _pyo_cython_opened:',
        "        raise RuntimeError('Cython backend already open')",
        '    _pyo_cython_opened = True',
        '    return 0',
        '',
        'cdef public int pyo_cython_execute_bound(',
        '        const unsigned char *function_id,',
        '        const unsigned char *arguments, size_t arguments_size,',
        '        unsigned char **result_out, size_t *result_size_out) except -1:',
        '    cdef bytes identifier',
        '    cdef bytes encoded_arguments',
        '    cdef bytes encoded_result',
        '    cdef unsigned char *allocated',
        '    cdef object values',
        '    cdef object answer',
        '    if result_out == NULL or result_size_out == NULL:',
        "        raise ValueError('invalid Cython result output')",
        '    result_out[0] = NULL',
        '    result_size_out[0] = 0',
        '    if not _pyo_cython_opened or function_id == NULL or arguments == NULL:',
        "        raise RuntimeError('Cython backend is unavailable')",
        '    identifier = (<char *>function_id)[:16]',
        '    encoded_arguments = (<char *>arguments)[:arguments_size]',
        '    values = _pyo_cython_decode_arguments(encoded_arguments)',
    ]
    for index, function in enumerate(functions):
        candidate = function.candidate
        condition = 'if' if index == 0 else 'elif'
        lines.append('    {} identifier == {}:'.format(
            condition, repr(function.function_id),
        ))
        lines.append('        if len(values) != {}:'.format(len(candidate.argument_types)))
        lines.append("            raise TypeError('native argument count mismatch')")
        arguments = []
        for argument_index, annotation in enumerate(candidate.argument_types):
            if candidate.classification == CYTHON_CANDIDATE_SIMPLE_TYPED:
                arguments.append('<{}>values[{}]'.format(
                    _TYPED_ANNOTATIONS[annotation], argument_index,
                ))
            else:
                arguments.append('values[{}]'.format(argument_index))
        lines.append('        answer = {}({})'.format(
            candidate.implementation_symbol, ', '.join(arguments),
        ))
    lines.extend([
        '    else:',
        "        raise KeyError('unknown Cython function id')",
        '    encoded_result = _pyo_cython_encode_result(answer)',
        '    allocated = <unsigned char *>malloc(len(encoded_result))',
        '    if allocated == NULL:',
        '        raise MemoryError()',
        '    memcpy(allocated, <const char *>encoded_result, len(encoded_result))',
        '    result_out[0] = allocated',
        '    result_size_out[0] = len(encoded_result)',
        '    return 0',
        '',
        'cdef public void pyo_cython_free(unsigned char *buffer, size_t size) noexcept nogil:',
        '    if buffer != NULL:',
        '        memset(buffer, 0, size)',
        '        free(buffer)',
        '',
        'cdef public int pyo_cython_close() except -1:',
        '    global _pyo_cython_opened',
        '    if not _pyo_cython_opened:',
        "        raise RuntimeError('Cython backend is not open')",
        '    _pyo_cython_opened = False',
        '    return 0',
        '',
    ])
    return lines

def _render_note(note: bytes) -> List[str]:
    values = ', '.join('0x{:02x}'.format(value) for value in note)
    return [
        'cdef extern from *:',
        '    """',
        '    #if defined(__GNUC__) || defined(__clang__)',
        '    __attribute__((used, section(".note.pyobf.aot"), aligned(1)))',
        '    #endif',
        '    static const unsigned char pyo_cython_build_note[{}] = {{{}}};'.format(
            len(note), values,
        ),
        '    """',
        '',
    ]

def generate_android_cython_source(
    source: str,
    *,
    module_name: str,
    python_abi: str,
    report: Optional[AndroidCythonCandidateReport] = None,
    selection: Optional[AndroidCythonSelection] = None,
    profile: str = 'maximum',
    target: str = ANDROID_CYTHON_TARGET,
    maximum_candidates: int = ANDROID_CYTHON_ADAPTIVE_MAX_CANDIDATES,
    maximum_cost: int = ANDROID_CYTHON_ADAPTIVE_MAX_COST,
    backend: str = ANDROID_CYTHON_BACKEND,
    extension_module_name: Optional[str] = None,
    typed_only: bool = False,
    selected_candidate_ids: Optional[Sequence[bytes]] = None,
    variant_word: int = 1,
    variant_id: Optional[str] = None,
) -> AndroidCythonSource:
    """Generate deterministic `.pyx` for the selected typed and bridge candidates."""

    abi = normalize_android_python_abi(python_abi)
    selected_backend = normalize_android_cython_backend(backend)
    selected_profile = _normalize_android_cython_profile(profile)
    if type(typed_only) is not bool:
        raise AndroidCythonCandidateError('typed_only must be a boolean')
    if target not in ANDROID_TARGET_NAMES:
        raise AndroidCythonCandidateError(
            'Android Cython target is unsupported',
        )
    actual_report = classify_android_cython_candidates(
        source, module_name=module_name,
    )
    if report is not None and report != actual_report:
        raise AndroidCythonCandidateError(
            'candidate report does not match the supplied source',
        )
    report = actual_report
    if selected_candidate_ids is None:
        actual_selection = select_android_cython_candidates(
            report.candidates,
            profile=selected_profile,
            target=target,
            maximum_candidates=maximum_candidates,
            maximum_cost=maximum_cost,
            typed_only=typed_only,
        )
    else:
        actual_selection = select_android_cython_candidates_explicit(
            report.candidates,
            selected_candidate_ids,
            profile=selected_profile,
            target=target,
            typed_only=typed_only,
        )
    if selection is not None and selection != actual_selection:
        raise AndroidCythonCandidateError(
            'candidate selection does not match the supplied source report',
        )
    selection = actual_selection
    extension_module = _validated_extension_module_name(
        _extension_module_name(report)
        if extension_module_name is None else extension_module_name,
    )
    selected_ids = frozenset(selection.selected_candidate_ids)
    emitted = tuple(
        item for item in report.candidates if item.candidate_id in selected_ids
    )
    functions = tuple(
        AndroidCythonFunction(
            candidate=item,
            function_id=_cython_function_id(
                item,
                python_abi=abi,
                variant_word=variant_word,
                variant_id=variant_id,
                module_source_sha256=report.source_sha256,
            ),
        )
        for item in emitted
    )
    preliminary_payload = build_android_cython_metadata_payload(
        report,
        selection,
        python_abi=abi,
        extension_module=extension_module,
        backend=selected_backend,
        typed_only=typed_only,
        functions=functions,
    )
    metadata_sha256 = hashlib.sha256(preliminary_payload).hexdigest()
    material = json.dumps({
        'backend': selected_backend,
        'extension_module': extension_module,
        'metadata_sha256': metadata_sha256,
        'profile': selected_profile,
        'python_abi': abi,
        'selection_digest': selection.selection_digest,
        'target': target,
    }, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    manifest_digest = hashlib.sha256(
        b'pyobfuscator-android-cython-source-v1\0' + material,
    ).digest()
    metadata_payload = preliminary_payload
    metadata_note = (
        ANDROID_CYTHON_NOTE_MAGIC + struct.pack('>H', ANDROID_CYTHON_API) +
        manifest_digest
    )

    try:
        tree = ast.parse(source, filename=module_name)
    except SyntaxError:
        raise AndroidCythonCandidateError('Android Cython source is invalid') from None
    node_by_location = {
        (node.lineno, node.name): node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    lines = [
        '# cython: language_level=3',
        '# cython: binding=False',
        '# cython: embedsignature=False',
        '# Generated Android Cython hybrid module; do not edit.',
        '',
    ]
    lines.extend(_render_note(metadata_note))
    for candidate in emitted:
        if candidate.classification == CYTHON_CANDIDATE_SIMPLE_TYPED:
            node = node_by_location.get((candidate.line, candidate.function))
            if not isinstance(node, ast.FunctionDef):
                raise AndroidCythonCandidateError(
                    'typed candidate no longer matches the source tree',
                )
            lines.extend(_render_typed_candidate(node, candidate))
        elif candidate.classification == CYTHON_CANDIDATE_FIXED_BRIDGE:
            node = node_by_location.get((candidate.line, candidate.function))
            if not isinstance(node, ast.FunctionDef):
                raise AndroidCythonCandidateError(
                    'fixed bridge candidate no longer matches the source tree',
                )
            lines.extend(_render_fixed_bridge_candidate(node, candidate))
        else:
            raise AndroidCythonCandidateError('candidate classification is invalid')
    lines.extend(_render_transaction_helpers(functions, manifest_digest, variant_word))
    generated = '\n'.join(lines).rstrip() + '\n'
    source_sha256 = hashlib.sha256(generated.encode('utf-8')).hexdigest()
    generated_report = AndroidCythonReport(
        candidate_report=report,
        selection=selection,
        backend=selected_backend,
        python_abi=abi,
        extension_module=extension_module,
        manifest_sha256=manifest_digest.hex(),
        metadata_sha256=metadata_sha256,
        source_sha256=source_sha256,
    )
    return AndroidCythonSource(
        source=generated,
        source_sha256=source_sha256,
        source_report=report,
        selection=selection,
        report=generated_report,
        extension_module=extension_module,
        python_abi=abi,
        backend=selected_backend,
        target=target,
        profile=selected_profile,
        manifest_digest=manifest_digest,
        metadata_note=metadata_note,
        metadata_payload=metadata_payload,
        emitted_candidates=emitted,
        functions=functions,
        variant_word=variant_word,
    )

def generate_android_cython_module_island_source(
    source: str,
    *,
    module_name: str,
    python_abi: str,
    profile: str = 'maximum',
    target: str = ANDROID_CYTHON_TARGET,
    backend: str = ANDROID_CYTHON_BACKEND,
    extension_module_name: Optional[str] = None,
    variant_word: int = 1,
    variant_id: Optional[str] = None,
) -> AndroidCythonSource:
    """Generate a full CP39 entry-module Cython island.

    Only the terminal ``__main__`` guard is removed.  Imports, classes,
    helpers, module state, and the zero-argument ``main`` implementation are
    compiled as one Cython extension and can be reached solely through the
    authenticated transaction helper appended below the module body.
    """

    abi = normalize_android_python_abi(python_abi)
    selected_backend = normalize_android_cython_backend(backend)
    selected_profile = _normalize_android_cython_profile(profile)
    if target not in ANDROID_TARGET_NAMES:
        raise AndroidCythonCandidateError(
            'Android Cython target is unsupported',
        )
    candidate = analyze_android_cython_module_island(
        source, module_name=module_name,
    )
    if candidate is None:
        raise AndroidCythonCandidateError(
            'Android Cython module island requires a terminal zero-argument main guard',
        )
    try:
        tree = ast.parse(source, filename=module_name)
    except SyntaxError:
        raise AndroidCythonCandidateError('Android Cython source is invalid') from None
    guard = tree.body[-1]
    if _module_island_guard_kind(guard) is None:
        raise AndroidCythonCandidateError('Android Cython module island guard changed')
    tree.body = tree.body[:-1]
    entry = ast.FunctionDef(
        name=candidate.implementation_symbol,
        args=ast.arguments(
            posonlyargs=[], args=[], vararg=None, kwonlyargs=[],
            kw_defaults=[], kwarg=None, defaults=[],
        ),
        body=list(guard.body),
        decorator_list=[],
        returns=None,
        type_comment=None,
    )
    tree.body.append(entry)
    ast.fix_missing_locations(tree)
    module_source = ast.unparse(tree).rstrip() + '\n'
    report = AndroidCythonCandidateReport(
        module=module_name,
        source_sha256=candidate.source_sha256,
        candidates=(candidate,),
    )
    selection = select_android_cython_candidates_explicit(
        report.candidates,
        (candidate.candidate_id,),
        profile=selected_profile,
        target=target,
    )
    extension_module = _validated_extension_module_name(
        _extension_module_name(report)
        if extension_module_name is None else extension_module_name,
    )
    function = AndroidCythonFunction(
        candidate=candidate,
        function_id=_cython_function_id(
            candidate,
            python_abi=abi,
            variant_word=variant_word,
            variant_id=variant_id,
            module_source_sha256=report.source_sha256,
        ),
    )
    metadata_payload = build_android_cython_metadata_payload(
        report,
        selection,
        python_abi=abi,
        extension_module=extension_module,
        backend=selected_backend,
        functions=(function,),
    )
    metadata_sha256 = hashlib.sha256(metadata_payload).hexdigest()
    material = json.dumps({
        'backend': selected_backend,
        'extension_module': extension_module,
        'metadata_sha256': metadata_sha256,
        'module_island': True,
        'profile': selected_profile,
        'python_abi': abi,
        'selection_digest': selection.selection_digest,
        'target': target,
    }, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    manifest_digest = hashlib.sha256(
        b'pyobfuscator-android-cython-module-island-v1\0' + material,
    ).digest()
    metadata_note = (
        ANDROID_CYTHON_NOTE_MAGIC + struct.pack('>H', ANDROID_CYTHON_API) +
        manifest_digest
    )
    lines = [
        '# cython: language_level=3',
        '# cython: binding=False',
        '# cython: embedsignature=False',
        '# Generated Android Cython entry-module island; do not edit.',
        '',
        module_source.rstrip(),
        '',
    ]
    lines.extend(_render_note(metadata_note))
    lines.extend(_render_transaction_helpers((function,), manifest_digest, variant_word))
    generated = '\n'.join(lines).rstrip() + '\n'
    source_sha256 = hashlib.sha256(generated.encode('utf-8')).hexdigest()
    generated_report = AndroidCythonReport(
        candidate_report=report,
        selection=selection,
        backend=selected_backend,
        python_abi=abi,
        extension_module=extension_module,
        manifest_sha256=manifest_digest.hex(),
        metadata_sha256=metadata_sha256,
        source_sha256=source_sha256,
        module_island=True,
        module_entry_name=candidate.implementation_symbol,
    )
    return AndroidCythonSource(
        source=generated,
        source_sha256=source_sha256,
        source_report=report,
        selection=selection,
        report=generated_report,
        extension_module=extension_module,
        python_abi=abi,
        backend=selected_backend,
        target=target,
        profile=selected_profile,
        manifest_digest=manifest_digest,
        metadata_note=metadata_note,
        metadata_payload=metadata_payload,
        emitted_candidates=(candidate,),
        functions=(function,),
        variant_word=variant_word,
        module_island=True,
        module_entry_name=candidate.implementation_symbol,
    )

def generate_android_cython_typed_source(
    source: str,
    *,
    module_name: str,
    python_abi: str,
    profile: str = 'maximum',
    target: str = ANDROID_CYTHON_TARGET,
    maximum_candidates: int = ANDROID_CYTHON_ADAPTIVE_MAX_CANDIDATES,
    maximum_cost: int = ANDROID_CYTHON_ADAPTIVE_MAX_COST,
    backend: str = ANDROID_CYTHON_BACKEND,
    extension_module_name: Optional[str] = None,
) -> AndroidCythonSource:
    """Generate a Cython payload containing only conservative typed functions."""

    return generate_android_cython_source(
        source,
        module_name=module_name,
        python_abi=python_abi,
        profile=profile,
        target=target,
        maximum_candidates=maximum_candidates,
        maximum_cost=maximum_cost,
        backend=backend,
        extension_module_name=extension_module_name,
        typed_only=True,
    )

generate_cython_source = generate_android_cython_source

def _resolve_build_path(value: Path, suffix: str, label: str) -> Path:
    path = Path(value)
    if path.suffix.lower() != suffix:
        raise AndroidCythonCommandError('{} must use a {} suffix'.format(label, suffix))
    if not path.parent.is_dir():
        raise AndroidCythonCommandError('{} directory is unavailable'.format(label))
    return path.resolve()

def _require_build_siblings(first: Path, second: Path, label: str) -> None:
    """Keep related artifacts in one work directory for basename invocations."""

    if first.parent != second.parent:
        raise AndroidCythonCommandError(
            '{} must be in the same build directory'.format(label),
        )

def _input_hash(path: Path) -> Optional[str]:
    if not path.is_file():
        return None
    try:
        return _file_sha256(path)
    except OSError:
        raise AndroidCythonCommandError('Android Cython command input cannot be read') from None

def _command(
    stage: str,
    argv: Sequence[str],
    inputs: Sequence[Path],
    output: Path,
    fingerprint: str,
    *,
    tool_paths: Sequence[Path] = (),
    tool_sha256s: Sequence[str] = (),
    cwd: Optional[Path] = None,
) -> AndroidCythonCommand:
    if output.exists():
        raise AndroidCythonCommandError(
            'Android Cython {} output already exists'.format(stage),
        )
    resolved_inputs = tuple(Path(item).resolve() for item in inputs)
    if output in resolved_inputs:
        raise AndroidCythonCommandError('Android Cython output cannot replace an input')
    resolved_tools = tuple(Path(item).resolve() for item in tool_paths)
    hashes = tuple(tool_sha256s)
    if len(resolved_tools) != len(hashes) or any(
        not item.is_file() or not isinstance(expected, str) or
        not _SHA256_RE.fullmatch(expected)
        for item, expected in zip(resolved_tools, hashes)
    ):
        raise AndroidCythonCommandError('Android Cython command tool inputs are invalid')
    return AndroidCythonCommand(
        stage=stage,
        argv=tuple(str(item) for item in argv),
        input_paths=resolved_inputs,
        input_sha256s=tuple(_input_hash(item) for item in resolved_inputs),
        output_path=output,
        cwd=(output.parent if cwd is None else Path(cwd).resolve()),
        toolchain_fingerprint=fingerprint,
        tool_paths=resolved_tools,
        tool_sha256s=hashes,
    )

def build_cythonize_command(
    generated: AndroidCythonSource,
    toolchain: CythonToolchainManifest,
    source_path: Path,
    c_output_path: Path,
) -> AndroidCythonCommand:
    """Compose Cython's command for one exact generated `.pyx` input."""

    if not isinstance(generated, AndroidCythonSource):
        raise AndroidCythonCommandError('Cythonize requires AndroidCythonSource')
    if not isinstance(toolchain, CythonToolchainManifest):
        raise AndroidCythonCommandError('Cythonize requires a validated Cython manifest')
    source_file = _resolve_build_path(source_path, '.pyx', 'Cython source')
    if source_file.stem != generated.extension_module:
        raise AndroidCythonCommandError(
            'Cython source filename must match the extension module',
        )
    if not source_file.is_file():
        raise AndroidCythonCommandError('generated Cython source is unavailable')
    try:
        materialized_source = source_file.read_text(encoding='utf-8')
    except (OSError, UnicodeError):
        raise AndroidCythonCommandError('generated Cython source cannot be read') from None
    if materialized_source != generated.source:
        raise AndroidCythonCommandError(
            'Cython source does not match the generated source object',
        )
    c_output = _resolve_build_path(c_output_path, '.c', 'generated C output')
    _require_build_siblings(source_file, c_output, 'Cython source and output')
    # Pass only the basename to Cython.  Cython copies the input filename into
    # generated ``#line`` directives; passing the absolute Windows path would
    # therefore leak the host build directory into the Android ELF.  The
    # command cwd remains authenticated as the source directory, so this does
    # not change which input is read.
    argv = (
        str(toolchain.executable), *toolchain.command_prefix,
        *toolchain.cython_args, '--output-file', c_output.name, source_file.name,
    )
    return _command(
        'cythonize', argv, (source_file,), c_output, toolchain.fingerprint,
        tool_paths=(toolchain.executable,),
        tool_sha256s=(toolchain.executable_sha256,),
        cwd=source_file.parent,
    )

build_cython_command = build_cythonize_command
compose_cython_command = build_cythonize_command

def build_android_cython_compile_command(
    sdk: AndroidPythonAbiSdkManifest,
    c_source_path: Path,
    object_output_path: Path,
) -> AndroidCythonCommand:
    """Compose deterministic AArch64 compilation for generated Cython C."""

    if not isinstance(sdk, AndroidPythonAbiSdkManifest):
        raise AndroidCythonCommandError('compile requires a validated Android Python SDK')
    c_source = _resolve_build_path(c_source_path, '.c', 'generated C source')
    object_output = _resolve_build_path(object_output_path, '.o', 'object output')
    _require_build_siblings(c_source, object_output, 'C source and object output')
    build_map = c_source.parent.resolve()
    argv = (
        str(sdk.clang), '-target', sdk.android_target,
        '--sysroot={}'.format(sdk.sysroot), '-fPIC', '-fvisibility=hidden',
        '-fno-semantic-interposition', '-fdata-sections', '-ffunction-sections',
        '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2', '-fno-ident',
        '-O2', '-DNDEBUG',
        '-ffile-prefix-map={}={}'.format(build_map, '.'),
        '-fdebug-prefix-map={}={}'.format(build_map, '.'),
        '-I{}'.format(sdk.python_include), *sdk.compile_args,
        '-c', c_source.name, '-o', object_output.name,
    )
    return _command(
        'compile', argv, (c_source,), object_output, sdk.fingerprint,
        tool_paths=(sdk.clang,),
        tool_sha256s=(sdk.clang_sha256,),
        cwd=c_source.parent,
    )

compose_android_cython_compile_command = build_android_cython_compile_command

def build_android_python_boundary_compile_commands(
    sdk: AndroidPythonAbiSdkManifest,
    source_paths: Sequence[Path],
    object_output_paths: Sequence[Path],
) -> Tuple[AndroidCythonCommand, ...]:
    """Compose one hardened Android C compile command per boundary source.

    The boundary extension is deliberately compiled as ordinary C rather than
    routed through Cython.  Keeping one object per source makes the source
    and digest evidence explicit while the final link still produces one
    CPython extension per ABI.
    """
    if not isinstance(sdk, AndroidPythonAbiSdkManifest):
        raise AndroidCythonCommandError(
            'boundary compile requires a validated Android Python SDK',
        )
    sources = tuple(Path(item) for item in source_paths)
    outputs = tuple(Path(item) for item in object_output_paths)
    if not sources or len(sources) != len(outputs):
        raise AndroidCythonCommandError(
            'boundary compile sources and outputs must have equal non-zero length',
        )
    commands = []
    for source, output in zip(sources, outputs):
        source = _resolve_build_path(source, '.c', 'boundary C source')
        output = _resolve_build_path(output, '.o', 'boundary object output')
        _require_build_siblings(source, output, 'boundary C source and object output')
        build_map = source.parent.resolve()
        argv = (
            str(sdk.clang), '-target', sdk.android_target,
            '--sysroot={}'.format(sdk.sysroot), '-fPIC', '-fvisibility=hidden',
            '-fno-semantic-interposition', '-fdata-sections', '-ffunction-sections',
            '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2', '-fno-ident',
            '-O2', '-DNDEBUG',
            '-ffile-prefix-map={}={}'.format(build_map, '.'),
            '-fdebug-prefix-map={}={}'.format(build_map, '.'),
            '-I{}'.format(sdk.python_include), *sdk.compile_args,
            '-c', source.name, '-o', output.name,
        )
        commands.append(_command(
            'boundary-compile', argv, (source,), output, sdk.fingerprint,
            tool_paths=(sdk.clang,), tool_sha256s=(sdk.clang_sha256,),
            cwd=source.parent,
        ))
    return tuple(commands)

def build_android_python_boundary_link_command(
    sdk: AndroidPythonAbiSdkManifest,
    object_paths: Sequence[Path],
    shared_object_path: Path,
) -> AndroidCythonCommand:
    """Compose the hardened ABI-specific `_pyo_pyboundary.so` link command."""
    if not isinstance(sdk, AndroidPythonAbiSdkManifest):
        raise AndroidCythonCommandError(
            'boundary link requires a validated Android Python SDK',
        )
    objects = tuple(
        _resolve_build_path(Path(item), '.o', 'boundary object input')
        for item in object_paths
    )
    if not objects:
        raise AndroidCythonCommandError('boundary link requires object inputs')
    shared = _resolve_build_path(
        shared_object_path, '.so', 'boundary shared object output',
    )
    if any(item.parent != objects[0].parent for item in objects) or shared.parent != objects[0].parent:
        raise AndroidCythonCommandError(
            'boundary objects and shared object must be in the same build directory',
        )
    argv = (
        str(sdk.clang), '-target', sdk.android_target,
        '--sysroot={}'.format(sdk.sysroot), '-shared',
        '-Wl,-z,relro', '-Wl,-z,now', '-Wl,--build-id=none',
        '-Wl,--exclude-libs,ALL', '-Wl,--no-undefined',
        *(item.name for item in objects), str(sdk.python_library), *sdk.link_args,
        '-Wl,--gc-sections', '-o', shared.name,
    )
    return _command(
        'boundary-link', argv, objects + (sdk.python_library,), shared,
        sdk.fingerprint, tool_paths=(sdk.clang,),
        tool_sha256s=(sdk.clang_sha256,), cwd=shared.parent,
    )

compose_android_python_boundary_compile_commands = build_android_python_boundary_compile_commands
compose_android_python_boundary_link_command = build_android_python_boundary_link_command

def build_android_cython_link_command(
    sdk: AndroidPythonAbiSdkManifest,
    object_path: Path,
    shared_object_path: Path,
) -> AndroidCythonCommand:
    """Compose deterministic hardened linking for one Cython extension."""

    if not isinstance(sdk, AndroidPythonAbiSdkManifest):
        raise AndroidCythonCommandError('link requires a validated Android Python SDK')
    object_file = _resolve_build_path(object_path, '.o', 'object input')
    shared_object = _resolve_build_path(shared_object_path, '.so', 'shared object output')
    _require_build_siblings(object_file, shared_object, 'object and shared object output')
    argv = (
        str(sdk.clang), '-target', sdk.android_target,
        '--sysroot={}'.format(sdk.sysroot), '-shared',
        '-Wl,-z,relro', '-Wl,-z,now', '-Wl,--build-id=none',
        '-Wl,--exclude-libs,ALL', '-Wl,--no-undefined',
        object_file.name, str(sdk.python_library), *sdk.link_args,
        '-o', shared_object.name,
    )
    return _command(
        'link', argv, (object_file, sdk.python_library), shared_object,
        sdk.fingerprint,
        tool_paths=(sdk.clang,),
        tool_sha256s=(sdk.clang_sha256,),
        cwd=object_file.parent,
    )

compose_android_cython_link_command = build_android_cython_link_command

def build_android_cython_sanitize_command(
    sdk: AndroidPythonAbiSdkManifest,
    shared_object_path: Path,
) -> AndroidCythonCommand:
    """Compose the pinned in-place `.comment` removal stage for release ELF."""

    if not isinstance(sdk, AndroidPythonAbiSdkManifest):
        raise AndroidCythonCommandError('sanitize requires a validated Android Python SDK')
    shared_object = _resolve_build_path(
        shared_object_path, '.so', 'Cython shared object input',
    )
    if not shared_object.is_file():
        raise AndroidCythonCommandError('Cython shared object input is unavailable')
    return AndroidCythonCommand(
        stage='sanitize',
        argv=(
            str(sdk.llvm_objcopy), '--remove-section=.comment',
            str(shared_object),
        ),
        input_paths=(shared_object,),
        input_sha256s=(_input_hash(shared_object),),
        output_path=shared_object,
        cwd=shared_object.parent,
        toolchain_fingerprint=sdk.fingerprint,
        tool_paths=(sdk.llvm_objcopy,),
        tool_sha256s=(sdk.llvm_objcopy_sha256,),
        in_place=True,
    )

def compose_android_cython_commands(
    generated: AndroidCythonSource,
    toolchains: AndroidCythonToolchains,
    source_path: Path,
    c_output_path: Path,
    object_output_path: Path,
    shared_object_path: Path,
) -> AndroidCythonBuildCommands:
    """Compose all three commands without running an external process."""

    if not isinstance(toolchains, AndroidCythonToolchains):
        raise AndroidCythonCommandError(
            'Android Cython build requires validated toolchains',
        )
    if generated.python_abi != toolchains.python_abi:
        raise AndroidCythonCommandError(
            'generated Cython ABI does not match the Android Python SDK',
        )
    cythonize = build_cythonize_command(
        generated, toolchains.cython, source_path, c_output_path,
    )
    compile_command = build_android_cython_compile_command(
        toolchains.sdk, c_output_path, object_output_path,
    )
    link = build_android_cython_link_command(
        toolchains.sdk, object_output_path, shared_object_path,
    )
    return AndroidCythonBuildCommands(
        cythonize=cythonize, compile=compile_command, link=link,
    )

build_android_cython_commands = compose_android_cython_commands
compose_android_cython_build_commands = compose_android_cython_commands

def execute_android_cython_command(
    command: AndroidCythonCommand,
    *,
    timeout: Optional[float] = 300,
    runner: Optional[Callable[..., object]] = None,
) -> AndroidCythonCommandResult:
    """Run one composed command after rechecking all available input hashes."""

    if not isinstance(command, AndroidCythonCommand):
        raise AndroidCythonCommandError('execution requires AndroidCythonCommand')
    if command.stage not in (
        'cythonize', 'compile', 'link', 'sanitize',
        'boundary-compile', 'boundary-link',
    ):
        raise AndroidCythonCommandError('Android Cython command stage is invalid')
    if not command.cwd.is_dir():
        raise AndroidCythonCommandError('Android Cython command output is unavailable')
    if command.in_place:
        if (
            command.stage != 'sanitize' or len(command.input_paths) != 1 or
            command.input_paths[0] != command.output_path or
            not command.output_path.is_file()
        ):
            raise AndroidCythonCommandError(
                'Android Cython in-place sanitize command is invalid',
            )
    elif command.output_path.exists():
        raise AndroidCythonCommandError('Android Cython command output is unavailable')
    for path, expected_hash in zip(command.input_paths, command.input_sha256s):
        if not path.is_file():
            raise AndroidCythonCommandError(
                'Android Cython command input is unavailable',
            )
        if expected_hash is not None:
            try:
                actual_hash = _file_sha256(path)
            except OSError:
                raise AndroidCythonCommandError(
                    'Android Cython command input cannot be read',
                ) from None
            if actual_hash != expected_hash:
                raise AndroidCythonCommandError(
                    'Android Cython command input changed after composition',
                )
    for path, expected_hash in zip(command.tool_paths, command.tool_sha256s):
        if not path.is_file():
            raise AndroidCythonCommandError('Android Cython command tool is unavailable')
        try:
            actual_hash = _file_sha256(path)
        except OSError:
            raise AndroidCythonCommandError('Android Cython command tool cannot be read') from None
        if actual_hash != expected_hash:
            raise AndroidCythonCommandError(
                'Android Cython command tool changed after composition',
            )
    invoke = subprocess.run if runner is None else runner
    try:
        completed = invoke(
            list(command.argv), cwd=str(command.cwd), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=timeout,
        )
        stdout = bytes(completed.stdout)
        stderr = bytes(completed.stderr)
        returncode = int(completed.returncode)
    except (AttributeError, OSError, TypeError, ValueError, subprocess.SubprocessError):
        if command.in_place and command.output_path.is_file():
            command.output_path.unlink()
        raise AndroidCythonCommandError(
            'Android Cython {} execution failed'.format(command.stage),
        ) from None
    if returncode:
        if command.in_place and command.output_path.is_file():
            command.output_path.unlink()
        raise AndroidCythonCommandError(
            'Android Cython {} exited with status {}'.format(
                command.stage, returncode,
            ),
        )
    if not command.output_path.is_file():
        raise AndroidCythonCommandError(
            'Android Cython {} did not create its output'.format(command.stage),
        )
    try:
        output_hash = _file_sha256(command.output_path)
    except OSError:
        raise AndroidCythonCommandError('Android Cython output cannot be read') from None
    return AndroidCythonCommandResult(
        command=command,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
        output_sha256=output_hash,
    )

run_android_cython_command = execute_android_cython_command

def android_cython_expected_exports(source: AndroidCythonSource) -> Tuple[str, ...]:
    if not isinstance(source, AndroidCythonSource):
        raise AndroidCythonElfError('expected exports require AndroidCythonSource')
    return source.expected_exports

def inspect_android_cython_elf(
    elf_path: Path,
    source: AndroidCythonSource,
    *,
    sdk: Optional[AndroidPythonAbiSdkManifest] = None,
    require_python_library: bool = False,
    forbidden_plaintexts: Iterable[Union[bytes, str]] = (),
    reject_windows_paths: bool = True,
) -> AndroidCythonElfInspection:
    """Apply Android hardening, export, API-note, and ABI binding checks."""

    if not isinstance(source, AndroidCythonSource):
        raise AndroidCythonElfError('ELF inspection requires AndroidCythonSource')
    if sdk is not None:
        if not isinstance(sdk, AndroidPythonAbiSdkManifest):
            raise AndroidCythonElfError('ELF inspection SDK is invalid')
        if sdk.python_abi != source.python_abi:
            raise AndroidCythonElfError(
                'ELF inspection SDK ABI does not match generated Cython source',
            )
        if sdk.android_target != android_target_config(source.target)['triple']:
            raise AndroidCythonElfError(
                'ELF inspection SDK target does not match generated Cython source',
            )
    try:
        inspection = inspect_android_aot_elf(
            elf_path,
            expected_exports=source.expected_exports,
            expected_api=ANDROID_CYTHON_API,
            expected_manifest_digest=source.manifest_digest,
            expected_metadata_magic=ANDROID_CYTHON_NOTE_MAGIC,
            require_metadata_note=True,
            reject_debug_sections=True,
            expected_target=source.target,
            forbidden_plaintexts=forbidden_plaintexts,
            reject_windows_paths=reject_windows_paths,
        )
    except AndroidElfInspectionError as exc:
        raise AndroidCythonElfError(str(exc)) from exc
    if require_python_library:
        if sdk is None:
            raise AndroidCythonElfError(
                'Python library validation requires an Android Python SDK',
            )
        if sdk.python_library.name not in inspection.needed_libraries:
            raise AndroidCythonElfError(
                'Android Cython ELF is not bound to the pinned Python library',
            )
    return AndroidCythonElfInspection(
        inspection=inspection,
        extension_module=source.extension_module,
        init_symbol=source.init_symbol,
        python_abi=source.python_abi,
        manifest_digest=source.manifest_digest,
    )

def inspect_android_python_boundary_elf(
    elf_path: Path,
    sdk: AndroidPythonAbiSdkManifest,
    *,
    forbidden_plaintexts: Iterable[Union[bytes, str]] = (),
    reject_windows_paths: bool = True,
) -> AndroidElfInspection:
    """Inspect the ordinary CPython boundary extension.

    This helper has no Cython metadata note and is not a business payload.
    It is nevertheless held to the same AArch64/RELRO/NOW/NX/export policy.
    Keeping this contract separate prevents the boundary extension from being
    accidentally counted as an AOT or Cython winner.
    """
    if not isinstance(sdk, AndroidPythonAbiSdkManifest):
        raise AndroidCythonElfError('boundary ELF inspection SDK is invalid')
    try:
        inspection = inspect_android_aot_elf(
            elf_path,
            expected_exports=('PyInit__pyo_pyboundary',),
            expected_api=None,
            expected_manifest_digest=None,
            require_metadata_note=False,
            reject_debug_sections=True,
            expected_target=next(
                name for name, config in ((name, android_target_config(name)) for name in ANDROID_TARGET_NAMES)
                if config['triple'] == sdk.android_target
            ),
            forbidden_plaintexts=forbidden_plaintexts,
            reject_windows_paths=reject_windows_paths,
        )
    except AndroidElfInspectionError as exc:
        raise AndroidCythonElfError(str(exc)) from exc
    if sdk.python_library.name not in inspection.needed_libraries:
        raise AndroidCythonElfError(
            'Android Python boundary ELF is not bound to the pinned Python library',
        )
    return inspection

validate_android_cython_elf = inspect_android_cython_elf

__all__ = (
    'ANDROID_CYTHON_ABIS',
    'ANDROID_CYTHON_ABI_VERSIONS',
    'ANDROID_CYTHON_ADAPTIVE_MAX_CANDIDATES',
    'ANDROID_CYTHON_ADAPTIVE_MAX_COST',
    'ANDROID_CYTHON_API',
    'ANDROID_CYTHON_BACKEND',
    'ANDROID_CYTHON_BACKENDS',
    'ANDROID_CYTHON_CLANG_TARGET',
    'ANDROID_CYTHON_METADATA_SCHEMA_VERSION',
    'ANDROID_CYTHON_NOTE_MAGIC',
    'ANDROID_CYTHON_PAYLOAD_MODEL',
    'ANDROID_CYTHON_AGGREGATE_REPORT_FIELDS',
    'ANDROID_CYTHON_PROFILES',
    'ANDROID_CYTHON_REPORT_SCHEMA_VERSION',
    'ANDROID_CYTHON_STRONG_DIAGNOSTICS_SCHEMA',
    'ANDROID_CYTHON_TARGET',
    'ANDROID_CYTHON_TRANSACTION_ABI',
    'ANDROID_CYTHON_TRANSACTION_EXPORTS',
    'ANDROID_PYTHON_ABIS',
    'CYTHON_CANDIDATE_BRIDGE',
    'CYTHON_CANDIDATE_CLASSIFICATIONS',
    'CYTHON_CANDIDATE_FIXED_BRIDGE',
    'CYTHON_CANDIDATE_MODULE_ISLAND',
    'CYTHON_CANDIDATE_SIMPLE_TYPED',
    'CYTHON_CANDIDATE_UNSUPPORTED',
    'CYTHON_STRONG_REQUIRED_PASSES',
    'AndroidCythonBackendError',
    'AndroidCythonBuildCommands',
    'AndroidCythonCandidate',
    'AndroidCythonCandidateError',
    'AndroidCythonCandidateReport',
    'AndroidCythonCandidateSelection',
    'AndroidCythonCommand',
    'AndroidCythonCommandError',
    'AndroidCythonCommandResult',
    'AndroidCythonElfError',
    'AndroidCythonElfInspection',
    'AndroidCythonFunction',
    'AndroidCythonError',
    'AndroidCythonReport',
    'AndroidCythonSelection',
    'AndroidCythonSource',
    'AndroidCythonToolchains',
    'AndroidPythonAbiSdk',
    'AndroidPythonAbiSdkError',
    'AndroidPythonAbiSdkManifest',
    'CythonManifestError',
    'CythonToolchain',
    'CythonToolchainManifest',
    'PinnedAndroidPythonAbiSdkManifest',
    'PinnedCythonManifest',
    'analyze_android_cython_candidates',
    'analyze_android_cython_module_island',
    'android_cython_expected_exports',
    'android_cython_metadata_payload',
    'android_sdk_tree_sha256',
    'build_android_cython_commands',
    'build_android_cython_compile_command',
    'build_android_cython_link_command',
    'build_android_cython_sanitize_command',
    'build_android_python_boundary_compile_commands',
    'build_android_python_boundary_link_command',
    'build_android_cython_metadata_payload',
    'build_cython_command',
    'build_cythonize_command',
    'classify_android_cython_candidates',
    'classify_cython_candidates',
    'compose_android_cython_build_commands',
    'compose_android_cython_commands',
    'compose_android_cython_compile_command',
    'compose_android_cython_link_command',
    'compose_android_python_boundary_compile_commands',
    'compose_android_python_boundary_link_command',
    'compose_cython_command',
    'execute_android_cython_command',
    'generate_android_cython_source',
    'generate_android_cython_module_island_source',
    'generate_android_cython_typed_source',
    'generate_android_cython_metadata_payload',
    'generate_cython_source',
    'inspect_android_cython_elf',
    'inspect_android_python_boundary_elf',
    'normalize_android_cython_backend',
    'normalize_android_python_abi',
    'run_android_cython_command',
    'select_android_cython_backend',
    'select_android_cython_candidates',
    'select_android_cython_candidates_explicit',
    'select_android_cython_typed_candidates',
    'validate_android_cython_backend',
    'validate_android_cython_elf',
    'validate_android_cython_toolchain',
    'validate_android_cython_toolchains',
    'validate_android_python_abi_manifest',
    'validate_android_python_abi_sdk',
    'validate_android_python_sdk_manifest',
    'validate_cython_manifest',
    'validate_cython_toolchain',
)
