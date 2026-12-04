from __future__ import annotations

import ast
import base64
import hashlib
import os
import random
import struct
import sys
import tempfile
import time
import zlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from ..core.pipeline import (
    _embed_unbound_runtime_key,
    _heartbeat,
    _marshal_wrap,
    _resolve_bind_seal,
    obfuscate,
)
from ..transforms.security.integrity import (
    allocate_seal_binding,
    bind_module_code,
)
from ..utils.log import Logger, get_logger
from ..utils.names import private_name
from .native_function_ir import (
    NATIVE_FUNCTION_RECORD_KIND,
    NativeFunctionFacade,
    NativeFunctionRecord,
    analyze_native_functions,
    lower_native_functions,
    rewrite_native_function_facades,
)
from .android_aot import (
    ANDROID_AOT_BACKEND_OMVLL,
    ANDROID_AOT_BACKEND_TIGRESS,
    android_aot_runtime_input_fingerprint,
    build_android_aot_shared_object_from_object,
    inspect_android_aot_elf,
    validate_android_aot_backend,
)
from .android_cython import (
    CYTHON_CANDIDATE_FIXED_BRIDGE,
    CYTHON_CANDIDATE_MODULE_ISLAND,
    CYTHON_CANDIDATE_SIMPLE_TYPED,
    CYTHON_CANDIDATE_UNSUPPORTED,
    validate_android_cython_toolchains,
)
from .android_hybrid import (
    ANDROID_PUBLICATION_BACKEND_AOT,
    ANDROID_PUBLICATION_BACKEND_VM,
    ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
    ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
    ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED,
    ANDROID_PUBLICATION_BACKEND_PYTHON,
    build_android_aot_islands,
    build_android_cython_islands,
    build_android_vm_islands,
    build_android_hybrid,
    AndroidAotIslandBuild,
    AndroidCythonIslandBuild,
    AndroidVmIslandBuild,
)
from .android_vm import (
    AndroidVmBuildError,
    AndroidVmUnsupported,
    generate_android_vm_source,
)
from .android_islands import (
    AndroidV6FunctionDecision,
    AndroidV6IslandPlan,
    AndroidV6TopLevelSegment,
    index_android_v6_function_sources,
    make_android_v6_island_plan,
    parse_android_native_required_pragmas,
    plan_android_v6_top_level_segments,
)
from .android_boundaries import discover_android_boundaries
from .android_targets import ANDROID_TARGET_NAMES
from .android_python_integrity import build_python_runtime_baseline
from .lossless_codec import (
    CODEC_DEFLATE_RAW,
    CODEC_LZMA,
    CODEC_STORE,
    CODEC_ZLIB_WRAPPED,
    codec_name,
    pack_lossless,
    unpack_lossless,
)
from .native_sector import (
    NATIVE_PROFILES,
    SGR3_VERSION,
    SGR4_VERSION,
    NativeReaderBuild,
    NativeTarget,
    build_native_prefix,
    build_native_prefix_v4,
    build_native_prefix_v5,
    build_native_prefix_v6,
    build_native_reader,
    derive_native_variant,
    parse_native_prefix_v4,
    parse_native_prefix_v5,
    parse_native_prefix_v6,
    parse_native_prefix_v6_catalog,
    parse_native_sector_structure,
    parse_native_metadata_note,
    resolve_native_target,
    SECTOR_KIND_AOT_METADATA,
    SECTOR_KIND_CYTHON_METADATA,
    seal_sector_graph,
    NATIVE_PREFIX_V4_SECTION_AOT,
    NATIVE_PREFIX_V4_SECTION_CYTHON,
    NATIVE_PREFIX_V6_SECTION_AOT_ISLAND,
    NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND,
    NATIVE_PREFIX_V6_SECTION_VM_ISLAND,
    NativePrefixV6Island,
    NativePrefixV6,
    validate_native_prefix_v4_sector_linkage,
    validate_native_prefix_v5_sector_linkage,
)
from .protection_fingerprint import (
    CompressionMetric,
    CompressionMetricsCollector,
    ProtectionFingerprint,
    make_protection_fingerprint,
)
from .zip_container import (
    NativeZipFacadePlan,
    ZipLayerStats,
    build_native_zip_facade,
    build_zip_layer,
    nested_native_zip_launcher,
    nested_zip_launcher,
    prepare_native_zip_facade,
)

MAX_LAYERS = 6
LAYER_NAMES = frozenset(('zip', 'marshal'))
_EXCLUDED_TREE = 'third-party-obfuscator-benchmark-20260725'

NATIVE_FUNCTION_BACKEND_IR = 2
NATIVE_FUNCTION_BACKEND_AOT = 3
NATIVE_FUNCTION_BACKEND_CYTHON = 4
NATIVE_FUNCTION_BACKEND_VM = 5

_ANDROID_CYTHON_PUBLICATION_BACKENDS = (
    ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED,
    ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
    ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
)

def _android_v6_function_id(
    location: Tuple[str, str, int],
    source_digest: str,
) -> bytes:
    module, function, line = location
    material = (
        module.encode('utf-8') + b'\0' + function.encode('utf-8') + b'\0' +
        str(line).encode('ascii') + b'\0' + source_digest.encode('ascii')
    )
    return hashlib.blake2s(
        b'pyobfuscator-android-v6-function-id-v1\0' + material,
        digest_size=16,
    ).digest()

def _android_vm_function_nodes(
    source: str,
    *,
    module_name: str,
    function_sources: Mapping[Tuple[str, str, int], str],
) -> Mapping[bytes, ast.FunctionDef]:
    """Bind original module-level function nodes to anonymous V6 IDs."""

    tree = ast.parse(source, filename=module_name)
    result: Dict[bytes, ast.FunctionDef] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        location = (module_name, node.name, int(node.lineno))
        source_digest = function_sources.get(location)
        if source_digest is None:
            continue
        function_id = _android_v6_function_id(location, source_digest)
        if function_id in result:
            raise RuntimeError('Android VM function identity is ambiguous')
        result[function_id] = node
    return result

def _probe_android_vm_candidates(
    source: str,
    *,
    module_name: str,
    function_sources: Mapping[Tuple[str, str, int], str],
    required_locations: Mapping[Tuple[str, str, int], Any],
    seed: int,
    variant_id: Optional[str],
    python_abi: str,
    target: str,
    native_audit_dir: Optional[Path],
) -> Tuple[Mapping[Tuple[str, str, int], Mapping[str, Any]], Mapping[bytes, Any], Tuple[Mapping[str, Any], ...]]:
    """Build VM candidates independently so failures can fall through.

    A candidate enters the map only after semantic lowering and a real,
    independently built ELF have both succeeded.  Each candidate is built as a
    singleton island, which prevents one failed function from affecting the
    others and keeps VM images non-shareable.
    """

    nodes = _android_vm_function_nodes(
        source, module_name=module_name, function_sources=function_sources,
    )
    candidates: Dict[Tuple[str, str, int], Mapping[str, Any]] = {}
    builds: Dict[bytes, Any] = {}
    rows: List[Mapping[str, Any]] = []
    for location, source_digest in sorted(
        function_sources.items(), key=lambda item: (item[0][2], item[0][1], item[0][0]),
    ):
        function_id = _android_v6_function_id(location, source_digest)
        node = nodes.get(function_id)
        if node is None:
            rows.append({
                'candidate_id': function_id.hex(),
                'eligible': False,
                'reason': 'function-node-binding',
                'source_sha256': source_digest,
            })
            continue
        try:
            vm_source = generate_android_vm_source(
                node,
                function_id=function_id,
                seed=seed,
                python_abi=python_abi,
                variant_id=variant_id,
            )
            decision = AndroidV6FunctionDecision(
                module=location[0],
                function=location[1],
                line=location[2],
                source_sha256=source_digest,
                tier='native-vm',
                function_id=function_id,
                native_required=location in required_locations,
                reason='verified-native-vm-candidate',
                estimated_raw_elf_bytes=vm_source.estimated_raw_elf_bytes,
            )
            vm_plan = make_android_v6_island_plan(
                (decision,), seed=seed, variant_id=variant_id,
            )
            built = build_android_vm_islands(
                source,
                vm_plan.islands,
                module_name=module_name,
                function_nodes={function_id: node},
                seed=seed,
                variant_id=variant_id,
                python_abi=python_abi,
                target=target,
                native_audit_dir=native_audit_dir,
            )
            if len(built) != 1:
                raise AndroidVmBuildError('native-vm-singleton-build')
            build = built[0]
            candidates[location] = {
                'candidate_id': function_id,
                'function_id': function_id,
                'source_sha256': source_digest,
                'estimated_raw_elf_bytes': vm_source.estimated_raw_elf_bytes,
                'reason': 'verified-native-vm-winner',
            }
            builds[function_id] = build
            rows.append({
                'candidate_id': function_id.hex(),
                'eligible': True,
                'reason': 'verified-native-vm-winner',
                'source_sha256': source_digest,
                'island_id': build.island_id.hex(),
                'image_sha256': build.image_digest,
                'manifest_sha256': build.manifest_digest.hex(),
                'dialect_digest': build.source.dialect_digest,
                'instruction_digest': build.source.instruction_digest,
                'semantic_digest': build.source.semantic_digest,
            })
        except (AndroidVmUnsupported, AndroidVmBuildError, RuntimeError, ValueError, TypeError) as exc:
            rows.append({
                'candidate_id': function_id.hex(),
                'eligible': False,
                'reason': str(exc) or type(exc).__name__,
                'source_sha256': source_digest,
            })
    return candidates, builds, tuple(rows)

def _plan_android_v6_from_hybrid(
    *,
    hybrid_build: Any,
    function_sources: Mapping[Tuple[str, str, int], str],
    required_locations: Mapping[Tuple[str, str, int], Any],
    seed: int,
    variant_id: Optional[str],
    python_abi: str,
) -> Tuple[AndroidV6IslandPlan, bool]:
    """Build the one-winner-per-function Android V6 publication plan.

    V6 keeps the Python fallback functions in the decision table, but only
    AOT and per-function Cython winners become payload-island members.  The
    historical complete-module Cython island is deliberately rejected here:
    it has no function-level binding and cannot satisfy the V6 catalog
    contract.
    """

    publication_plan = hybrid_build.publication_plan
    if publication_plan is None:
        raise RuntimeError('Android V6 planning requires a publication plan')
    if python_abi not in ('cp39', 'cp313'):
        raise RuntimeError('Android V6 planning requires an explicit Python ABI')

    publication_by_location = {}
    module_island_compatibility = False
    for entry in publication_plan.entries:
        if entry.backend == ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND:
            module_island_compatibility = True
            raise RuntimeError(
                'Android V6 does not publish the Cython module-island compatibility path'
            )
        if entry.location in publication_by_location:
            raise RuntimeError('Android V6 publication location is ambiguous')
        publication_by_location[entry.location] = entry
    unknown = set(publication_by_location) - set(function_sources)
    if unknown:
        raise RuntimeError('Android V6 publication is not bound to original source')
    if set(required_locations) - set(function_sources):
        raise RuntimeError('Android V6 native-required source binding is unavailable')

    decisions = []
    native_winner_count = 0
    cython_report = hybrid_build.report.as_dict().get('cython', {})
    cython_evidence = cython_report.get('omvll_diagnostics', {})
    strong_symbol_digests = frozenset(
        row.get('symbol_digest')
        for row in cython_evidence.get('functions', ())
        if isinstance(row, Mapping) and row.get('symbol_digest')
    ) if (
        isinstance(cython_evidence, Mapping) and
        cython_evidence.get('strong_cython') is True
    ) else frozenset()
    strong_candidates = {
        (item.candidate.function, item.candidate.line): item.candidate
        for item in getattr(hybrid_build.cython_source, 'functions', ())
        if item.candidate.strong_eligible and
        item.candidate.business_symbol_digest in strong_symbol_digests
    }
    for location in sorted(function_sources, key=lambda item: (item[2], item[1], item[0])):
        source_digest = function_sources[location]
        publication = publication_by_location.get(location)
        required = location in required_locations
        if required and required_locations[location].source_sha256 != source_digest:
            raise RuntimeError('Android V6 native-required source digest changed')
        if publication is None:
            tier = 'python-fallback'
            function_id = _android_v6_function_id(location, source_digest)
            estimate = 0
            decision_abi = None
            reason = 'no-published-native-candidate'
        elif publication.backend == ANDROID_PUBLICATION_BACKEND_AOT:
            if not (publication.published and publication.routed):
                raise RuntimeError('Android V6 AOT publication lifecycle is incomplete')
            tier = 'aot'
            function_id = publication.function_id
            estimate = max(1, len(source_digest))
            decision_abi = None
            reason = 'verified-aot-winner'
            native_winner_count += 1
        elif publication.backend in (
            ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED,
            ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
        ):
            if not (publication.published and publication.routed):
                raise RuntimeError('Android V6 Cython publication lifecycle is incomplete')
            candidate_key = (publication.function, publication.line)
            candidate = strong_candidates.get(candidate_key)
            if candidate is not None:
                tier = 'strong-cython'
                reason = 'verified-strong-cython-business-helper'
            else:
                tier = 'baseline-cython'
                reason = 'verified-baseline-cython-winner'
            function_id = publication.function_id
            estimate = max(1, len(source_digest) * 2)
            decision_abi = publication.python_abi or python_abi
            native_winner_count += 1
        elif publication.backend == ANDROID_PUBLICATION_BACKEND_VM:
            if not (publication.published and publication.routed):
                raise RuntimeError('Android V6 VM publication lifecycle is incomplete')
            if publication.function_id is None:
                raise RuntimeError('Android V6 VM publication has no function id')
            tier = 'native-vm'
            function_id = publication.function_id
            estimate = max(1, len(source_digest))
            decision_abi = None
            reason = 'verified-native-vm-winner'
            native_winner_count += 1
        elif publication.backend == ANDROID_PUBLICATION_BACKEND_PYTHON:
            tier = 'python-fallback'
            function_id = _android_v6_function_id(location, source_digest)
            estimate = 0
            decision_abi = None
            reason = publication.reason or 'protected-python-fallback'
        elif publication.backend == ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND:
            module_island_compatibility = True
            raise RuntimeError(
                'Android V6 does not publish the Cython module-island compatibility path'
            )
        else:
            tier = 'python-fallback'
            function_id = _android_v6_function_id(location, source_digest)
            estimate = 0
            decision_abi = None
            reason = 'unsupported-native-candidate-fallback'
        if function_id is None:
            function_id = _android_v6_function_id(location, source_digest)
        if required and tier not in ('aot', 'strong-cython'):
            raise RuntimeError(
                'Android native-required function has no AOT or strong-Cython winner',
            )
        decisions.append(AndroidV6FunctionDecision(
            module=location[0],
            function=location[1],
            line=location[2],
            source_sha256=source_digest,
            tier=tier,
            function_id=function_id,
            native_required=required,
            reason=reason,
            python_abi=decision_abi,
            estimated_raw_elf_bytes=estimate,
        ))
    if not decisions:
        raise RuntimeError('Android V6 planning found no module-level functions')
    if native_winner_count == 0:
        raise RuntimeError(
            'Android V6 maximum has no published AOT or Cython function; '
            'fallback-only output is not a native release'
        )
    return (
        make_android_v6_island_plan(
            tuple(decisions), seed=seed, variant_id=variant_id,
        ),
        module_island_compatibility,
    )

def _android_module_island_facade(
    *,
    module_name: str,
    bridge_name: str,
    route_name: bytes,
    seed: int,
) -> str:
    """Build the minimal Python entry facade for a complete Cython island."""

    if not isinstance(module_name, str) or not module_name:
        raise ValueError('Android module-island module name is invalid')
    if not isinstance(bridge_name, str) or not bridge_name.isidentifier():
        raise ValueError('Android module-island bridge name is invalid')
    if type(route_name) is not bytes or not route_name or len(route_name) > 65535:
        raise ValueError('Android module-island route is invalid')
    rng = random.Random(
        int(seed) ^ int.from_bytes(hashlib.blake2s(
            b'pyobfuscator-android-module-island-facade-v1\0' +
            module_name.encode('utf-8') + route_name,
            digest_size=8,
        ).digest(), 'big')
    )
    used = {bridge_name}
    names = []
    while len(names) < 2:
        candidate = private_name(16, 24, rng)
        if candidate not in used:
            used.add(candidate)
            names.append(candidate)
    sys_name, entry_name = names
    tree = ast.Module(body=[
        ast.Import(names=[ast.alias(name='sys', asname=sys_name)]),
        ast.FunctionDef(
            name=entry_name,
            args=ast.arguments(
                posonlyargs=[], args=[], vararg=None, kwonlyargs=[],
                kw_defaults=[], kwarg=None, defaults=[],
            ),
            body=[ast.Return(value=ast.Call(
                func=ast.Name(id=bridge_name, ctx=ast.Load()),
                args=[
                    ast.Constant(value=route_name),
                    ast.Tuple(elts=[], ctx=ast.Load()),
                ],
                keywords=[],
            ))],
            decorator_list=[],
        ),
        ast.Expr(value=ast.Call(
            func=ast.Attribute(
                value=ast.Name(id=sys_name, ctx=ast.Load()),
                attr='exit', ctx=ast.Load(),
            ),
            args=[ast.Call(
                func=ast.Name(id=entry_name, ctx=ast.Load()),
                args=[], keywords=[],
            )],
            keywords=[],
        )),
    ], type_ignores=[])
    ast.fix_missing_locations(tree)
    source = ast.unparse(tree) + '\n'
    compile(source, 'native:/{}'.format(module_name.replace('.', '/')), 'exec')
    return source

@dataclass(frozen=True)
class ModuleSource:
    name: str
    path: Path
    is_package: bool

@dataclass(frozen=True)
class ResourceSource:
    package: str
    relative_name: str
    path: Path

@dataclass(frozen=True)
class ProjectGraph:
    root: Path
    entry: ModuleSource
    modules: Tuple[ModuleSource, ...]
    resources: Tuple[ResourceSource, ...]

@dataclass(frozen=True)
class ProtectedModuleArtifact:
    source: str
    seal_name: Optional[str] = None
    seal_secret: Optional[int] = None
    drift_names: Tuple[str, ...] = ()
    native_bridge_name: Optional[str] = None
    module_ticket: bytes = b''
    transform_metrics: Tuple[Mapping[str, Any], ...] = ()
    transform_audit_metrics: Tuple[Mapping[str, Any], ...] = ()

@dataclass(frozen=True)
class ProjectSealStats:
    shards: int
    module_records: int
    resource_records: int
    catalog_dialects: Tuple[str, ...]
    record_dialects: Tuple[str, ...]
    ratchet_records: int
    resource_directories: int

@dataclass(frozen=True)
class _SealedProject:
    catalogs: Tuple[Tuple[int, bytes, bytes, bytes], ...]
    records: Tuple[Tuple[object, ...], ...]
    resource_directories: Tuple[Tuple[object, ...], ...]
    root_tag: bytes
    catalog_marker: bytes
    descriptor_marker: bytes
    resource_marker: bytes
    entry_marker: bytes
    entry_ticket: bytes
    catalog_route_salt: bytes
    descriptor_tags: Tuple[int, ...]
    stats: ProjectSealStats

@dataclass(frozen=True)
class CapsuleStats:
    layer: str
    real_records: int
    decoy_records: int
    active_witnesses: int
    plaintext_bytes: int
    stored_bytes: int
    descriptor_banks: int = 0
    bank_dialect: str = ''
    nested_witness_archives: int = 0
    witness_route_banks: int = 0
    archive_bytes: int = 0
    binder_enabled: bool = False
    bootstrap_grammar: str = ''
    descriptor_layout: str = ''
    facade_anchors: int = 0
    raw_ledger_records: int = 0
    raw_ledger_bytes: int = 0
    raw_ledger_layout: str = ''

@dataclass(frozen=True)
class PackageBuildResult:
    source: Union[str, bytes]
    layers: Tuple[str, ...]
    modules: int
    resources: int
    capsule_stats: Tuple[CapsuleStats, ...]
    version_bound: bool
    project_stats: Optional[ProjectSealStats] = None
    native_target: Optional[str] = None
    native_stage0_bytes: int = 0
    native_reader_bytes: int = 0
    native_sector_bytes: int = 0
    native_backend: Optional[str] = None
    native_variant_word: Optional[int] = None
    native_generated_source_hash: Optional[str] = None
    native_toolchain_fingerprint: Optional[str] = None
    native_function_records: int = 0
    native_function_fallbacks: int = 0
    native_ir_report: Optional[Mapping[str, Any]] = None
    native_aot_backend: Optional[str] = None
    native_aot_profile_digest: Optional[str] = None
    native_aot_manifest_digest: Optional[str] = None
    native_aot_image_digest: Optional[str] = None
    native_aot_ndk_fingerprint: Optional[str] = None
    native_guard_mode: Optional[str] = None
    native_aot_report: Optional[Mapping[str, Any]] = None
    native_cython_report: Optional[Mapping[str, Any]] = None
    native_hybrid_report: Optional[Mapping[str, Any]] = None
    native_publication_report: Optional[Mapping[str, Any]] = None
    native_size_report: Optional[Mapping[str, Any]] = None
    native_island_report: Optional[Mapping[str, Any]] = None
    native_vm_mode: Optional[str] = None
    native_vm_report: Optional[Mapping[str, Any]] = None
    native_vm_candidate_count: int = 0
    native_vm_selected_count: int = 0
    native_vm_published_count: int = 0
    native_vm_failure_count: int = 0
    native_vm_island_count: int = 0
    native_vm_image_digests: Tuple[str, ...] = ()
    native_top_level_report: Optional[Mapping[str, Any]] = None
    native_guard_report: Optional[Mapping[str, Any]] = None
    native_boundary_report: Optional[Mapping[str, Any]] = None
    native_integrity_report: Optional[Mapping[str, Any]] = None
    native_cython_image_digest: Optional[str] = None
    native_cython_candidate_count: int = 0
    native_cython_selected_count: int = 0
    native_cython_bridge_count: int = 0
    native_cython_published_bridge_count: int = 0
    native_prefix_v4_sector_linkage: Optional[Mapping[str, Any]] = None
    compression_metrics: Tuple[CompressionMetric, ...] = ()
    protection_fingerprint: Optional[ProtectionFingerprint] = None
    protection_fingerprint_digest: Optional[str] = None
    transform_metrics: Tuple[Mapping[str, Any], ...] = ()
    transform_audit_metrics: Tuple[Mapping[str, Any], ...] = ()

def _install_python_executor(module_source: str, lowering: Any) -> str:
    """Emit the Python executor for a lowered module into its own source.

    Lowering replaces each eligible function's body with a bridge call, and only the native
    reader can answer it -- so an artifact built without the shared object dies with
    ``NameError`` the moment a lowered function runs.  With ``native_python_executor`` the build
    carries its own interpreter instead (``native_executor.executor_source``), spliced in after
    the module's docstring and ``__future__`` imports.  This is a *build-time* choice: the
    emitted code never falls back at run time, and a failure inside it is the bare
    ``RuntimeError`` the native reader raises.
    """

    if not getattr(lowering, 'records', None):
        return module_source
    from .native_executor import executor_source, insert_executor

    block = executor_source(lowering.records, lowering.bridge_name)
    return insert_executor(module_source, block)

def _zip_stats(stats: ZipLayerStats) -> CapsuleStats:
    return CapsuleStats(
        layer='zip',
        real_records=stats.real_records,
        decoy_records=stats.decoy_records,
        active_witnesses=stats.active_witnesses,
        plaintext_bytes=stats.plaintext_bytes,
        stored_bytes=stats.stored_bytes,
        descriptor_banks=stats.descriptor_banks,
        bank_dialect=stats.bank_dialect,
        nested_witness_archives=stats.nested_witness_archives,
        witness_route_banks=stats.witness_route_banks,
        archive_bytes=stats.archive_bytes,
        binder_enabled=stats.binder_enabled,
        bootstrap_grammar=stats.bootstrap_grammar,
        descriptor_layout=stats.descriptor_layout,
        facade_anchors=stats.facade_anchors,
        raw_ledger_records=stats.raw_ledger_records,
        raw_ledger_bytes=stats.raw_ledger_bytes,
        raw_ledger_layout=stats.raw_ledger_layout,
    )

def _native_sector_fingerprint_fields(sector_bytes: bytes) -> Tuple[int, int, Optional[int]]:
    """Read only structural Sector Graph header fields for the build fingerprint."""

    if not sector_bytes:
        return 0, 0, None
    try:
        structure = parse_native_sector_structure(sector_bytes)
    except (TypeError, ValueError):
        raise RuntimeError('native Sector Graph header is unavailable')
    return structure.record_count, structure.catalog_shards, structure.layout_tag

def _native_linkage_report(linkage: Any) -> Mapping[str, Any]:
    """Return JSON-ready structural evidence for one validated V4 linkage."""

    if linkage is None:
        return {}

    fields: Dict[str, Any] = {}
    fields.update(linkage.prefix.as_fingerprint_fields())
    fields.update(linkage.sector.as_fingerprint_fields())
    fields.update(linkage.as_fingerprint_fields())
    fields['native_prefix_v4_sector_linkage_validated'] = True

    def _json_value(value: Any) -> Any:
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, Mapping):
            return {
                str(key): _json_value(item)
                for key, item in value.items()
            }
        if isinstance(value, (tuple, list)):
            return [_json_value(item) for item in value]
        return value

    return _json_value(fields)

def _native_runtime_images_report(
    reader: Optional[NativeReaderBuild],
) -> Mapping[str, Any]:
    """Return verified Android gate/Sector facts for publication reports.

    The temporary native build paths intentionally do not leave the builder.
    Instead, ``NativeReaderBuild`` retains immutable inspection snapshots and
    this helper also proves each snapshot still describes the embedded image.
    """

    if reader is None or reader.target.name not in ANDROID_TARGET_NAMES:
        return {}
    stage0 = reader.stage0_elf_audit
    sector = reader.main_reader_elf_audit
    if stage0 is None or sector is None:
        raise RuntimeError('Android runtime ELF audit snapshots are unavailable')
    images = (
        ('stage0', stage0, reader.stage0),
        ('sector', sector, reader.main_reader),
    )
    report: Dict[str, Any] = {}
    for name, audit, image in images:
        if audit.size != len(image):
            raise RuntimeError('Android {} ELF audit size is not bound to its image'.format(name))
        if audit.sha256 != hashlib.sha256(image).hexdigest():
            raise RuntimeError('Android {} ELF audit digest is not bound to its image'.format(name))
        report[name] = dict(audit.as_dict())
    return report

def _validate_android_hybrid_payload_binding(
    *,
    hybrid_build: Any,
    records: Sequence[Tuple[int, int, bytes, bytes]],
    sector_bytes: bytes,
    sector_structure: Any,
    raw_prefix: bytes,
    parsed_prefix: Any,
    target: NativeTarget,
    profile: str,
    seed: int,
    variant: Any,
    project_token: bytes,
    native_route_bindings: Optional[Mapping[bytes, Tuple[int, bytes]]] = None,
) -> Mapping[str, Any]:
    """Enforce the project-level binding for real Android hybrid payloads.

    Prefix V4/V5 optional sections contain the complete ELF images in the
    Android hybrid path, while the lower-level linkage helper also supports
    compact metadata-note fixtures for older callers.  This helper closes
    that compatibility gap at the publishing boundary: a release image must
    match the retained ELF bytes, the inspected ELF, its manifest note, and
    the exact plaintext kind-3/kind-4 records before the final output exists.
    """

    if target.name not in ANDROID_TARGET_NAMES:
        raise ValueError('Android hybrid payload binding requires a supported Android API 24 target')
    if hybrid_build is None:
        raise ValueError('Android hybrid build is unavailable')
    if not isinstance(records, (tuple, list)):
        raise TypeError('Android hybrid Sector records must be a sequence')
    if not isinstance(sector_bytes, bytes) or not sector_bytes:
        raise ValueError('Android hybrid Sector payload is unavailable')
    if not isinstance(raw_prefix, bytes) or not raw_prefix:
        raise ValueError('Android hybrid Prefix payload is unavailable')
    if not isinstance(project_token, bytes) or len(project_token) != 32:
        raise ValueError('Android hybrid project token is invalid')

    # Re-sealing the exact plaintext record sequence proves that the sealed
    # Sector graph was made from the records checked below, rather than from
    # an independently assembled legacy metadata set.
    expected_sector = seal_sector_graph(
        tuple(records), project_token, target, profile, seed, variant,
        graph_version=sector_structure.version,
    )
    if expected_sector != sector_bytes:
        raise ValueError('Android hybrid Sector is not bound to its plaintext records')

    publication_plan = hybrid_build.publication_plan
    if publication_plan is None:
        raise ValueError('Android hybrid publication plan is unavailable')

    published_backends = {
        entry.backend
        for entry in publication_plan.entries
        if entry.published and entry.routed
    }
    has_aot = ANDROID_PUBLICATION_BACKEND_AOT in published_backends
    has_cython = any(
        backend in published_backends
        for backend in _ANDROID_CYTHON_PUBLICATION_BACKENDS
    )
    if not has_aot and not has_cython:
        raise ValueError('Android hybrid release has no published native payload')

    expected_aot_payload = hybrid_build.aot_source.metadata_payload
    expected_cython_payload = hybrid_build.metadata_payload
    expected_aot_name = b'__pyobfuscator_aot_metadata__'
    expected_cython_name = b'__pyobfuscator_cython_metadata__'

    def _metadata_records(
        kind: int,
        expected_name: bytes,
        expected_payload: bytes,
        *,
        present: bool,
    ):
        matches = [
            (record_kind, flags, name, payload)
            for record_kind, flags, name, payload in records
            if record_kind == kind
        ]
        if not present:
            if matches:
                raise ValueError(
                    'Android hybrid has an unpublished kind-{} Sector record'.format(kind),
                )
            return None
        if len(matches) != 1:
            raise ValueError(
                'Android hybrid requires exactly one kind-{} Sector record'.format(kind),
            )
        record_kind, flags, name, payload = matches[0]
        if flags != 0 or name != expected_name:
            raise ValueError(
                'Android hybrid kind-{} Sector record identity mismatch'.format(kind),
            )
        if payload != expected_payload:
            raise ValueError(
                'Android hybrid kind-{} Sector payload is not bound to the build metadata'.format(kind),
            )
        return payload

    aot_metadata = _metadata_records(
        SECTOR_KIND_AOT_METADATA, expected_aot_name, expected_aot_payload,
        present=has_aot,
    )
    cython_metadata = _metadata_records(
        SECTOR_KIND_CYTHON_METADATA, expected_cython_name, expected_cython_payload,
        present=has_cython,
    )

    if (
        sector_structure.aot_metadata_records != int(has_aot) or
        sector_structure.cython_metadata_records != int(has_cython)
    ):
        raise ValueError('Android hybrid Sector metadata record counts are not bound')

    aot_section = parsed_prefix.section(NATIVE_PREFIX_V4_SECTION_AOT)
    cython_section = parsed_prefix.section(NATIVE_PREFIX_V4_SECTION_CYTHON)
    expected_aot_manifest = hybrid_build.aot_source.manifest_digest
    expected_cython_manifest = hybrid_build.cython_source.manifest_digest

    def _validate_payload(
        *,
        label: str,
        present: bool,
        section: Any,
        image: bytes,
        image_digest: Optional[str],
        metadata: Optional[bytes],
        expected_metadata: bytes,
        metadata_note: bytes,
        expected_manifest: bytes,
        inspection: Any,
        metadata_kind: str,
    ) -> Mapping[str, Optional[str]]:
        if not present:
            if section is not None:
                raise ValueError(
                    'Android hybrid Prefix has an unpublished {} section'.format(label),
                )
            if image:
                raise ValueError(
                    'Android hybrid retained an unpublished {} image'.format(label),
                )
            return {
                'image_digest': None,
                'manifest_digest': None,
                'metadata_digest': None,
                'raw_digest': None,
            }
        if section is None:
            raise ValueError('Android hybrid Prefix is missing its {} section'.format(label))
        if not image or section.data != image:
            raise ValueError('Android hybrid Prefix {} image is not bound to the build image'.format(label))
        if not image_digest or hashlib.sha256(section.data).hexdigest() != image_digest:
            raise ValueError('Android hybrid Prefix {} image digest mismatch'.format(label))
        if hashlib.blake2s(section.data).digest() != section.raw_digest:
            raise ValueError('Android hybrid Prefix {} raw digest mismatch'.format(label))
        if metadata is None or metadata != expected_metadata:
            raise ValueError('Android hybrid {} metadata payload is not bound to Sector'.format(label))
        if hashlib.sha256(metadata).hexdigest() != hashlib.sha256(expected_metadata).hexdigest():
            raise ValueError('Android hybrid {} metadata digest mismatch'.format(label))
        if inspection is None:
            raise ValueError('Android hybrid {} ELF inspection is unavailable'.format(label))
        if inspection.sha256 != image_digest:
            raise ValueError('Android hybrid {} ELF digest is not bound to Prefix'.format(label))
        if inspection.manifest_digest != expected_manifest:
            raise ValueError('Android hybrid {} ELF manifest is not bound to Sector metadata'.format(label))
        parse_native_metadata_note(
            metadata_note,
            expected_kind=metadata_kind,
            expected_api=24,
            expected_manifest_digest=expected_manifest,
            allow_legacy_cython=False,
        )
        return {
            'image_digest': image_digest,
            'manifest_digest': expected_manifest.hex(),
            'metadata_digest': hashlib.sha256(metadata).hexdigest(),
            'raw_digest': section.raw_digest.hex(),
        }

    aot_binding = _validate_payload(
        label='AOT',
        present=has_aot,
        section=aot_section,
        image=hybrid_build.aot_shared_object_bytes,
        image_digest=(hybrid_build.aot_shared_object_sha256 if has_aot else None),
        metadata=aot_metadata,
        expected_metadata=expected_aot_payload,
        metadata_note=hybrid_build.aot_source.metadata_note,
        expected_manifest=expected_aot_manifest,
        inspection=getattr(hybrid_build.aot_build, 'inspection', None),
        metadata_kind='aot',
    )
    cython_binding = _validate_payload(
        label='Cython',
        present=has_cython,
        section=cython_section,
        image=hybrid_build.cython_bytes,
        image_digest=(hybrid_build.cython_sha256 if has_cython else None),
        metadata=cython_metadata,
        expected_metadata=expected_cython_payload,
        # The kind-4 Sector record carries the deterministic Cython
        # publication JSON.  The ELF itself carries the compact PYOCY1 note;
        # validate that note independently instead of treating JSON as ELF
        # metadata.
        metadata_note=hybrid_build.cython_source.metadata_note,
        expected_manifest=expected_cython_manifest,
        inspection=getattr(hybrid_build.cython_elf, 'inspection', None),
        metadata_kind='cython',
    )

    expected_native_routes = {}
    for entry in publication_plan.entries:
        if not entry.published or not entry.routed:
            continue
        if entry.backend == ANDROID_PUBLICATION_BACKEND_AOT:
            backend = NATIVE_FUNCTION_BACKEND_AOT
        elif entry.backend in _ANDROID_CYTHON_PUBLICATION_BACKENDS:
            backend = NATIVE_FUNCTION_BACKEND_CYTHON
        else:
            continue
        if entry.function_id is None:
            raise ValueError('Android hybrid published route has no function id')
        binding = (backend, entry.function_id)
        existing = expected_native_routes.setdefault(entry.route_name, binding)
        if existing != binding:
            raise ValueError('Android hybrid published route is ambiguous')

    actual_native_routes = dict(native_route_bindings or {})
    for route, binding in actual_native_routes.items():
        if (
            not isinstance(route, bytes) or
            not isinstance(binding, tuple) or len(binding) != 2
        ):
            raise ValueError('Android hybrid route binding is malformed')
        backend = binding[0]
        if backend not in (
            NATIVE_FUNCTION_BACKEND_AOT,
            NATIVE_FUNCTION_BACKEND_CYTHON,
        ):
            continue
        if backend == NATIVE_FUNCTION_BACKEND_AOT and not has_aot:
            raise ValueError('Android hybrid has an AOT route without an AOT payload')
        if backend == NATIVE_FUNCTION_BACKEND_CYTHON and not has_cython:
            raise ValueError('Android hybrid has a Cython route without a Cython payload')
        if expected_native_routes.get(route) != binding:
            raise ValueError('Android hybrid route is not bound to a published payload')
    for route, binding in expected_native_routes.items():
        if actual_native_routes.get(route) != binding:
            raise ValueError('Android hybrid published route is absent from native bindings')

    # Ensure the parsed Prefix really is the byte string that is about to be
    # packaged.  The Prefix parser already authenticates its descriptors;
    # this explicit equality prevents a later caller from swapping objects.
    parse_prefix = (
        parse_native_prefix_v5
        if raw_prefix.startswith(b'PYO_NATIVE_V5\0')
        else parse_native_prefix_v4
    )
    reparsed_prefix = parse_prefix(
        raw_prefix,
        project_token,
        expected_target=target.name,
        expected_profile=profile,
        expected_variant_word=parsed_prefix.variant_word,
    )
    if reparsed_prefix != parsed_prefix:
        raise ValueError('Android hybrid Prefix parse result changed during binding')

    return {
        'android_hybrid_payload_binding': 'strict-elf',
        'android_hybrid_aot_image_sha256': aot_binding['image_digest'],
        'android_hybrid_cython_image_sha256': cython_binding['image_digest'],
        'android_hybrid_aot_manifest_sha256': aot_binding['manifest_digest'],
        'android_hybrid_cython_manifest_sha256': cython_binding['manifest_digest'],
        'android_hybrid_aot_metadata_sha256': aot_binding['metadata_digest'],
        'android_hybrid_cython_metadata_sha256': cython_binding['metadata_digest'],
        'android_hybrid_prefix_aot_raw_digest': aot_binding['raw_digest'],
        'android_hybrid_prefix_cython_raw_digest': cython_binding['raw_digest'],
        'android_hybrid_prefix_sha256': hashlib.sha256(raw_prefix).hexdigest(),
        'android_hybrid_sector_sha256': hashlib.sha256(sector_bytes).hexdigest(),
        'android_hybrid_aot_metadata_records': sector_structure.aot_metadata_records,
        'android_hybrid_cython_metadata_records': sector_structure.cython_metadata_records,
    }

def _validate_android_v6_payload_binding(
    *,
    hybrid_build: Any,
    records: Sequence[Tuple[int, int, bytes, bytes]],
    sector_bytes: bytes,
    sector_structure: Any,
    raw_prefix: bytes,
    parsed_prefix: Any,
    plan: AndroidV6IslandPlan,
    island_builds: Sequence[Any],
    prefix_islands: Sequence[NativePrefixV6Island],
    target: NativeTarget,
    profile: str,
    seed: int,
    variant: Any,
    project_token: bytes,
    native_route_bindings: Optional[Mapping[bytes, Tuple[int, bytes]]] = None,
) -> Mapping[str, Any]:
    """Bind the V6 catalog and island images to the final Sector records."""

    if target.name not in ANDROID_TARGET_NAMES:
        raise ValueError('Android V6 payload binding requires a supported Android API 24 target')
    if not isinstance(parsed_prefix, NativePrefixV6):
        raise ValueError('Android V6 payload binding received a non-V6 Prefix')
    if sector_structure.aot_metadata_records or sector_structure.cython_metadata_records:
        raise ValueError('Android V6 cannot contain aggregate native metadata records')
    expected_sector = seal_sector_graph(
        tuple(records), project_token, target, profile, seed, variant,
        graph_version=sector_structure.version,
    )
    if expected_sector != sector_bytes:
        raise ValueError('Android V6 Sector is not bound to its plaintext records')
    if not isinstance(raw_prefix, bytes) or not raw_prefix.startswith(b'PYO_NATIVE_V6\0'):
        raise ValueError('Android V6 Prefix magic is missing')
    reparsed = parse_native_prefix_v6(
        raw_prefix, project_token, expected_target=target.name,
        expected_profile=profile, expected_variant_word=parsed_prefix.variant_word,
    )
    if reparsed != parsed_prefix:
        raise ValueError('Android V6 Prefix parse result changed during binding')

    builds = tuple(island_builds)
    containers = tuple(prefix_islands)
    if len(builds) != len(containers) or len(builds) != len(plan.islands):
        raise ValueError('Android V6 island build count is not bound to the plan')
    expected_plan_islands = {
        item.island_id: item for item in plan.islands
    }
    expected_function_ids = {
        item.function_id for item in plan.decisions
        if item.backend in ('aot', 'cython', 'vm')
    }
    actual_function_ids = set()
    image_digests = {}
    for build, container in zip(builds, containers):
        planned = expected_plan_islands.get(container.island_id)
        if planned is None or planned.backend not in ('aot', 'cython', 'vm'):
            raise ValueError('Android V6 island is not present in the final plan')
        if container.backend != planned.backend:
            raise ValueError('Android V6 published island backend mismatch')
        if planned.backend == 'aot':
            if (
                not isinstance(build, AndroidAotIslandBuild) or
                container.python_abi is not None
            ):
                raise ValueError('Android V6 AOT island build/ABI mismatch')
        elif planned.backend == 'cython':
            if (
                not isinstance(build, AndroidCythonIslandBuild) or
                container.python_abi != planned.python_abi or
                build.source.python_abi != planned.python_abi
            ):
                raise ValueError('Android V6 Cython island build/ABI mismatch')
        else:
            if (
                not isinstance(build, AndroidVmIslandBuild) or
                container.python_abi is not None or
                not build.source.semantic_verified
            ):
                raise ValueError('Android V6 VM island build/ABI mismatch')
        if container.function_ids != tuple(sorted(planned.function_ids)):
            raise ValueError('Android V6 island function membership changed')
        if build.island_id != container.island_id or build.function_ids != container.function_ids:
            raise ValueError('Android V6 island build identity changed')
        if container.image != build.shared_object_bytes:
            raise ValueError('Android V6 island image changed after compilation')
        if container.manifest_digest != build.source.manifest_digest:
            raise ValueError('Android V6 island manifest binding changed')
        if container.image_sha256.hex() != build.image_digest:
            raise ValueError('Android V6 island image digest changed')
        if container.image_sha256 != hashlib.sha256(build.shared_object_bytes).digest():
            raise ValueError('Android V6 island image digest is not reproducible')
        if tuple(sorted(build.function_ids)) != container.function_ids:
            raise ValueError('Android V6 island source membership changed')
        actual_function_ids.update(container.function_ids)
        image_digests[container.island_id.hex()] = container.image_sha256.hex()
    if actual_function_ids != expected_function_ids:
        raise ValueError('Android V6 island functions do not match the plan')

    catalog_entries = parse_native_prefix_v6_catalog(parsed_prefix.island_catalog)
    if len(catalog_entries) != len(containers):
        raise ValueError('Android V6 catalog count mismatch')
    catalog_by_id = {item['island_id'].hex(): item for item in catalog_entries}
    for container in containers:
        item = catalog_by_id.get(container.island_id.hex())
        if item is None or item['backend'] != container.backend:
            raise ValueError('Android V6 catalog backend mismatch')
        if item['python_abi'] != container.python_abi:
            raise ValueError('Android V6 catalog ABI mismatch')
        if tuple(item['function_ids']) != container.function_ids:
            raise ValueError('Android V6 catalog function membership mismatch')
        if item['manifest_digest'] != container.manifest_digest:
            raise ValueError('Android V6 catalog manifest binding mismatch')
        if item['image_sha256'] != container.image_sha256:
            raise ValueError('Android V6 catalog image binding mismatch')
        section = parsed_prefix.section(item['section_ordinal'])
        if section is None or section.island_id != container.island_id:
            raise ValueError('Android V6 catalog section binding mismatch')
        expected_kind = (
            NATIVE_PREFIX_V6_SECTION_AOT_ISLAND
            if container.backend == 'aot'
            else (
                NATIVE_PREFIX_V6_SECTION_CYTHON_ISLAND
                if container.backend == 'cython'
                else NATIVE_PREFIX_V6_SECTION_VM_ISLAND
            )
        )
        if section.kind != expected_kind or section.data != container.image:
            raise ValueError('Android V6 island section image mismatch')
        if section.raw_digest != hashlib.blake2s(container.image).digest():
            raise ValueError('Android V6 island section digest mismatch')

    publications = {
        item.function_id: item
        for item in hybrid_build.publication_plan.entries
        if item.published and item.routed and item.backend in (
            ANDROID_PUBLICATION_BACKEND_AOT,
            ANDROID_PUBLICATION_BACKEND_VM,
            *_ANDROID_CYTHON_PUBLICATION_BACKENDS,
        )
    }
    if set(publications) != expected_function_ids:
        raise ValueError('Android V6 publication functions do not match the plan')
    for publication in publications.values():
        expected_backend = (
            NATIVE_FUNCTION_BACKEND_AOT
            if publication.backend == ANDROID_PUBLICATION_BACKEND_AOT
            else (
                NATIVE_FUNCTION_BACKEND_VM
                if publication.backend == ANDROID_PUBLICATION_BACKEND_VM
                else NATIVE_FUNCTION_BACKEND_CYTHON
            )
        )
        if publication.function_id not in expected_function_ids:
            raise ValueError('Android V6 publication contains an unknown function')
        if native_route_bindings is not None and native_route_bindings.get(
            publication.route_name
        ) != (expected_backend, publication.function_id):
            raise ValueError('Android V6 route binding is not backed by the selected island')
        matching_islands = tuple(
            island for island in containers
            if publication.function_id in island.function_ids
        )
        if len(matching_islands) != 1 or (
            matching_islands[0].backend != (
                'aot' if expected_backend == NATIVE_FUNCTION_BACKEND_AOT
                else (
                    'vm' if expected_backend == NATIVE_FUNCTION_BACKEND_VM
                    else 'cython'
                )
            )
        ):
            raise ValueError('Android V6 publication is not bound to one island')
        island = matching_islands[0]
        if publication.image_digest != island.image_sha256.hex():
            raise ValueError(
                'Android V6 publication image digest is not bound to its island',
            )
        if publication.manifest_digest != island.manifest_digest.hex():
            raise ValueError(
                'Android V6 publication manifest digest is not bound to its island',
            )
    if any(record[0] in (SECTOR_KIND_AOT_METADATA, SECTOR_KIND_CYTHON_METADATA) for record in records):
        raise ValueError('Android V6 records contain aggregate metadata')
    v6_fields = parsed_prefix.as_fingerprint_fields()
    return {
        'android_native_v6_payload_binding': 'strict-native-islands',
        'android_native_v6_prefix_sha256': hashlib.sha256(raw_prefix).hexdigest(),
        'android_native_v6_sector_sha256': hashlib.sha256(sector_bytes).hexdigest(),
        'android_native_v6_island_count': len(containers),
        'android_native_v6_function_count': len(actual_function_ids),
        'android_native_v6_island_images': image_digests,
        'native_prefix_version': v6_fields['native_prefix_version'],
        'native_prefix_section_count': v6_fields['native_prefix_section_count'],
        'native_prefix_section_digest': v6_fields['native_prefix_section_digest'],
        'native_prefix_sections': v6_fields['native_prefix_sections'],
        'native_prefix_v6_section_count': v6_fields['native_prefix_v6_section_count'],
        'native_prefix_v6_section_digest': v6_fields['native_prefix_v6_section_digest'],
        'native_prefix_v6_sections': v6_fields['native_prefix_v6_sections'],
    }

def _bind_android_v6_publication_images(
    publication_plan: Any,
    island_builds: Sequence[Any],
) -> Any:
    """Bind V6 function publications to the final island ELF image.

    The aggregate hybrid build is produced before V6 islands are compiled.
    Its publication entries therefore initially contain the aggregate AOT or
    Cython image digest.  V6 records are authenticated against the exact
    island loaded by stage0, so carrying that aggregate digest into a V6
    record makes a valid artifact fail at ``gate_aot_acquire_bound``.  This
    helper is the single build-time handoff from final island images to
    function records.
    """
    if publication_plan is None:
        raise RuntimeError('Android V6 publication plan is unavailable')
    image_by_function = {}
    manifest_by_function = {}
    for build in island_builds:
        image = bytes(getattr(build, 'shared_object_bytes', b''))
        function_ids = tuple(getattr(build, 'function_ids', ()))
        if not image or not function_ids:
            raise RuntimeError('Android V6 island build has no final image')
        image_digest = hashlib.sha256(image).hexdigest()
        if getattr(build, 'image_digest', image_digest) != image_digest:
            raise RuntimeError('Android V6 island final image digest is unstable')
        manifest_digest = bytes(getattr(build.source, 'manifest_digest', b''))
        if len(manifest_digest) != 32:
            raise RuntimeError('Android V6 island manifest digest is invalid')
        for function_id in function_ids:
            if function_id in image_by_function:
                raise RuntimeError('Android V6 function belongs to multiple islands')
            image_by_function[function_id] = image_digest
            manifest_by_function[function_id] = manifest_digest.hex()

    entries = []
    for entry in publication_plan.entries:
        if entry.published and entry.routed and entry.function_id is not None:
            image_digest = image_by_function.get(entry.function_id)
            if image_digest is None:
                raise RuntimeError('Android V6 publication has no island image')
            manifest_digest = manifest_by_function.get(entry.function_id)
            if manifest_digest is None:
                raise RuntimeError('Android V6 publication has no island manifest')
            entries.append(replace(
                entry,
                image_digest=image_digest,
                manifest_digest=manifest_digest,
            ))
        else:
            entries.append(entry)
    return replace(publication_plan, entries=tuple(entries))

def _hybrid_cache_key(
    *,
    source: str,
    records: Sequence[NativeFunctionRecord],
    seed: int,
    profile: str,
    variant_id: Optional[str],
    omvll_toolchain: Path,
    android_python_abi: str,
    android_python_sdk: Path,
    cython_toolchain: Path,
    native_cython_report: Optional[Path],
    native_audit_dir: Optional[Path] = None,
    vm_mode: str = 'off',
    vm_candidate_ids: Sequence[str] = (),
    variant_word: Optional[int] = None,
) -> Tuple[object, ...]:
    """Return a stable key for reuse across the STORE and optimized passes."""

    record_material = bytearray()
    for record in records:
        record_material.extend(record.module.encode('utf-8'))
        record_material.extend(b'\0')
        record_material.extend(record.function.encode('utf-8'))
        record_material.extend(b'\0')
        record_material.extend(record.route_name)
        record_material.extend(record.ir)
        record_material.extend(struct.pack(
            '>IIIII', record.ir_version, record.line, record.max_steps,
            record.max_value_bytes, record.maximum_loop_depth,
        ))
    return (
        hashlib.sha256(source.encode('utf-8')).hexdigest(),
        hashlib.sha256(bytes(record_material)).hexdigest(),
        int(seed), profile, variant_id,
        None if variant_word is None else int(variant_word),
        str(Path(omvll_toolchain).resolve()), android_python_abi,
        str(Path(android_python_sdk).resolve()),
        str(Path(cython_toolchain).resolve()),
        None if native_cython_report is None else str(Path(native_cython_report).resolve()),
        None if native_audit_dir is None else str(Path(native_audit_dir).resolve()),
        vm_mode,
        tuple(sorted(str(item) for item in vm_candidate_ids)),
        android_aot_runtime_input_fingerprint(),
    )

def _zip_layer_dialects(
    layers: Sequence[str],
    seed: int,
    profile: str,
) -> Dict[int, Tuple[str, str]]:

    if profile not in ('adaptive', 'maximum'):
        raise ValueError('unknown ZIP profile {!r}'.format(profile))
    grammar_choices = (
        ('cursor-chain', 'keyed-bucket')
        if profile == 'adaptive' else
        ('cursor-chain', 'keyed-bucket', 'rotating-ring')
    )
    layout_choices = (
        ('sequential', 'shuffled-tlv')
        if profile == 'adaptive' else
        ('sequential', 'shuffled-tlv', 'split-bank')
    )
    rng = random.Random(int(seed) ^ 0x50424F5A5F444941)
    grammar_order = list(grammar_choices)
    layout_order = list(layout_choices)
    rng.shuffle(grammar_order)
    rng.shuffle(layout_order)
    selected: Dict[int, Tuple[str, str]] = {}
    previous: Optional[Tuple[str, str]] = None
    zip_ordinal = 0
    for layer_index, layer in enumerate(layers):
        if layer != 'zip':
            continue
        grammar = grammar_order[zip_ordinal % len(grammar_order)]
        layout = layout_order[(zip_ordinal + 1) % len(layout_order)]
        candidate = (grammar, layout)
        if previous is not None:

            if candidate[0] == previous[0]:
                grammar = grammar_order[(zip_ordinal + 1) % len(grammar_order)]
            if candidate[1] == previous[1]:
                layout = layout_order[(zip_ordinal + 1) % len(layout_order)]
            candidate = (grammar, layout)
            if candidate == previous:
                layout = layout_order[(zip_ordinal + 1) % len(layout_order)]
                candidate = (grammar, layout)
        selected[layer_index] = candidate
        previous = candidate
        zip_ordinal += 1
    return selected

def _native_layer_shape_supported(layers: Sequence[str]) -> bool:
    """Return whether native packaging can faithfully materialize *layers*.

    A native facade is normally the executable outer ZIP.  The supported
    layouts are deliberately narrow: a plain native ZIP, a native ZIP whose
    Python entrypoint is wrapped by Marshal, and the historical Marshal outer
    wrapper around a native ZIP.  Keeping this predicate narrow prevents the
    descriptor chain from claiming arbitrary layer shapes that the runtime does
    not actually execute.
    """

    normalized = tuple(layers)
    return normalized in (
        ('zip',),
        ('zip', 'marshal'),
        ('marshal', 'zip'),
    )

def _assert_adjacent_zip_dialects(dialects: Mapping[int, Tuple[str, str]]) -> None:

    ordered = [dialects[index] for index in sorted(dialects)]
    if any(left == right for left, right in zip(ordered, ordered[1:])):
        raise RuntimeError()

def parse_layer_list(value: str) -> Tuple[str, ...]:

    if not isinstance(value, str):
        raise TypeError('layer list must be a string')
    layers = tuple(part.strip().lower() for part in value.split(','))
    if not layers or any(not layer for layer in layers):
        raise ValueError('layers must be a non-empty comma-separated list')
    unknown = sorted(set(layers) - LAYER_NAMES)
    if unknown:
        raise ValueError('unknown layer(s): {}'.format(', '.join(unknown)))
    if len(layers) > MAX_LAYERS:
        raise ValueError('at most {} packaging layers are allowed'.format(MAX_LAYERS))
    if layers.count('marshal') > 1:
        raise ValueError('at most one marshal layer is allowed')
    if 'zip' not in layers:
        raise ValueError('layered project packaging requires at least one zip layer')
    return layers

def resolve_layer_options(
    use_zip: bool = False,
    use_marshal: bool = False,
    layers: Optional[str] = None,
) -> Optional[Tuple[str, ...]]:

    if layers is not None:
        if use_zip or use_marshal:
            raise ValueError('--layers cannot be combined with -z or -m')
        return parse_layer_list(layers)
    if use_zip and use_marshal:
        return ('marshal', 'zip')
    if use_zip:
        return ('zip',)
    return None

def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False

def _reject_excluded(path: Path) -> None:
    if _EXCLUDED_TREE in path.parts:
        raise ValueError('the excluded benchmark tree cannot be packaged')

def _automatic_source_root(entry: Path) -> Path:
    parent = entry.parent
    current = parent
    while (current / '__init__.py').is_file():
        current = current.parent
    return current if current != parent else parent

def _module_for_path(path: Path, root: Path) -> ModuleSource:
    relative = path.relative_to(root)
    if path.name == '__init__.py':
        parts = relative.parent.parts
        if not parts:
            raise ValueError('source root cannot itself be a package __init__.py')
        return ModuleSource('.'.join(parts), path, True)
    parts = list(relative.with_suffix('').parts)
    if not parts:
        raise ValueError('entry path has no module name')
    if all(part.isidentifier() for part in parts):
        return ModuleSource('.'.join(parts), path, False)

    # A script can be executed even when its filename is not importable as a
    # Python module (for example, ``2.py``).  The sealed project runtime uses
    # the entry name for a real module spec and therefore needs an identifier.
    # Keep valid package parents intact so relative imports retain their
    # package context, and derive the final alias from the source-relative
    # path so repeated builds bind to the same authenticated catalog entry.
    if any(not part.isidentifier() for part in parts[:-1]):
        raise ValueError(
            'entry package path contains a non-identifier component: {}'.format(
                relative.as_posix(),
            )
        )
    alias_digest = hashlib.blake2s(
        b'pyobfuscator-script-entry-alias-v1\0' +
        relative.as_posix().encode('utf-8'),
        digest_size=8,
    ).hexdigest()
    parts[-1] = '_pyo_entry_' + alias_digest
    return ModuleSource('.'.join(parts), path, False)

def _candidate_for_name(name: str, root: Path) -> Optional[ModuleSource]:
    if not name or any(not part.isidentifier() for part in name.split('.')):
        return None
    relative = Path(*name.split('.'))
    module_path = (root / relative).with_suffix('.py')
    package_path = root / relative / '__init__.py'
    if module_path.is_file():
        resolved = module_path.resolve()
        _reject_excluded(resolved)
        return ModuleSource(name, resolved, False)
    if package_path.is_file():
        resolved = package_path.resolve()
        _reject_excluded(resolved)
        return ModuleSource(name, resolved, True)
    return None

def _parent_packages(name: str, root: Path) -> Iterable[ModuleSource]:
    parts = name.split('.')
    for count in range(1, len(parts)):
        candidate = _candidate_for_name('.'.join(parts[:count]), root)
        if candidate is not None and candidate.is_package:
            yield candidate

def _absolute_from_import(module: ModuleSource, node: ast.ImportFrom) -> str:
    if node.level == 0:
        return node.module or ''
    package = module.name if module.is_package else module.name.rpartition('.')[0]
    parts = package.split('.') if package else []
    climb = node.level - 1
    if climb > len(parts):
        raise ValueError(
            'relative import escapes source root at {}:{}'.format(
                module.path, getattr(node, 'lineno', '?'),
            )
        )
    base = parts[:len(parts) - climb]
    if node.module:
        base.extend(node.module.split('.'))
    return '.'.join(base)

def _dynamic_import_issue(tree: ast.AST) -> Optional[int]:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        direct = isinstance(node.func, ast.Name) and node.func.id == '__import__'
        indirect = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == 'import_module'
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == 'importlib'
        )
        if not (direct or indirect):
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(
            node.args[0].value, str
        ):
            return getattr(node, 'lineno', 0)
    return None

def _adjacent_file_issue(tree: ast.AST) -> Optional[int]:

    opening_names = frozenset(('open', 'read_text', 'read_bytes'))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        direct = isinstance(node.func, ast.Name) and node.func.id == 'open'
        attribute = isinstance(node.func, ast.Attribute) and node.func.attr in opening_names
        if not (direct or attribute):
            continue
        if any(
            isinstance(child, ast.Name) and child.id == '__file__'
            for child in ast.walk(node)
        ):
            return getattr(node, 'lineno', 0)

        if any(
            isinstance(child, ast.Name) and child.id == '__file__'
            for child in ast.walk(tree)
        ):
            return getattr(node, 'lineno', 0)
    return None

def _import_targets(module: ModuleSource, tree: ast.AST, root: Path) -> Set[str]:
    targets: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                targets.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = _absolute_from_import(module, node)
            if base:
                targets.add(base)
            for alias in node.names:
                if alias.name != '*':
                    targets.add('.'.join(part for part in (base, alias.name) if part))
        elif isinstance(node, ast.Call):
            direct = isinstance(node.func, ast.Name) and node.func.id == '__import__'
            indirect = (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == 'import_module'
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == 'importlib'
            )
            if (direct or indirect) and node.args and isinstance(node.args[0], ast.Constant):
                value = node.args[0].value
                if isinstance(value, str) and value:
                    if value.startswith('.'):
                        fake = ast.ImportFrom(
                            module=value.lstrip('.') or None,
                            names=[],
                            level=len(value) - len(value.lstrip('.')),
                        )
                        targets.add(_absolute_from_import(module, fake))
                    else:
                        targets.add(value)
    return targets

def _resource_for_path(path: Path, root: Path) -> ResourceSource:
    relative = path.relative_to(root)
    package_parts: List[str] = []
    current = root
    consumed = 0
    for index, part in enumerate(relative.parts[:-1]):
        current = current / part
        if (current / '__init__.py').is_file():
            package_parts.append(part)
            consumed = index + 1
        elif package_parts:
            break
    relative_name = Path(*relative.parts[consumed:]).as_posix()
    return ResourceSource('.'.join(package_parts), relative_name, path)

def resolve_project(
    entry_path: Path,
    source_root: Optional[Path] = None,
    include_modules: Sequence[str] = (),
    include_resources: Sequence[str] = (),
) -> ProjectGraph:

    entry = Path(entry_path).resolve()
    if not entry.is_file() or entry.suffix.lower() != '.py':
        raise ValueError('entry must be an existing .py file')
    _reject_excluded(entry)
    root = (
        Path(source_root).resolve()
        if source_root is not None else _automatic_source_root(entry).resolve()
    )
    _reject_excluded(root)
    if not root.is_dir() or not _inside(entry, root):
        raise ValueError('entry must stay within source root')

    entry_module = _module_for_path(entry, root)
    pending: List[ModuleSource] = [entry_module]
    for name in include_modules:
        candidate = _candidate_for_name(name, root)
        if candidate is None:
            raise ValueError('included module is not local: {}'.format(name))
        pending.append(candidate)

    resolved: Dict[str, ModuleSource] = {}
    explicit_dynamic_permission = bool(include_modules)
    while pending:
        module = pending.pop()
        if module.name in resolved:
            if resolved[module.name].path != module.path:
                raise ValueError('ambiguous local module {}'.format(module.name))
            continue
        if not _inside(module.path, root):
            raise ValueError('local module escapes source root: {}'.format(module.path))
        _reject_excluded(module.path)
        source = module.path.read_text(encoding='utf-8')
        tree = ast.parse(source, filename=str(module.path))
        adjacent_line = _adjacent_file_issue(tree)
        if adjacent_line is not None:
            raise ValueError(
                '__file__-relative file access at {}:{} must be converted to '
                'importlib.resources/pkgutil.get_data and included explicitly'.format(
                    module.path, adjacent_line,
                )
            )
        issue_line = _dynamic_import_issue(tree)
        if issue_line is not None and not explicit_dynamic_permission:
            raise ValueError(
                'dynamic import at {}:{} requires explicit --include-module entries'.format(
                    module.path, issue_line,
                )
            )
        resolved[module.name] = module
        for parent in _parent_packages(module.name, root):
            pending.append(parent)
        for target_name in sorted(_import_targets(module, tree, root)):
            candidate = _candidate_for_name(target_name, root)
            if candidate is not None:
                pending.append(candidate)
                continue

            prefix = target_name
            while '.' in prefix:
                prefix = prefix.rpartition('.')[0]
                candidate = _candidate_for_name(prefix, root)
                if candidate is not None:
                    pending.append(candidate)
                    break

    resources: List[ResourceSource] = []
    seen_resources: Set[Path] = set()
    for value in include_resources:
        supplied = Path(value)
        path = (root / supplied).resolve() if not supplied.is_absolute() else supplied.resolve()
        if not _inside(path, root):
            raise ValueError('resource escapes source root: {}'.format(value))
        _reject_excluded(path)
        if not path.is_file():
            raise ValueError('included resource is not a file: {}'.format(value))
        if path in seen_resources:
            continue
        seen_resources.add(path)
        resources.append(_resource_for_path(path, root))

    return ProjectGraph(
        root=root,
        entry=entry_module,
        modules=tuple(sorted(resolved.values(), key=lambda item: item.name)),
        resources=tuple(sorted(resources, key=lambda item: (item.package, item.relative_name))),
    )

def _top_level_binding_kinds(tree: ast.Module) -> Mapping[str, str]:
    """Return statically visible module bindings and their coarse kind."""

    bindings: Dict[str, str] = {}

    def add_target(target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            bindings.setdefault(target.id, 'binding')
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                add_target(item)

    for statement in tree.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bindings[statement.name] = 'function'
        elif isinstance(statement, ast.ClassDef):
            bindings[statement.name] = 'class'
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                add_target(target)
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
            add_target(statement.target)
    return bindings

def _static_identifier_strings(value: ast.AST) -> Optional[Set[str]]:
    """Return a finite literal identifier collection, or ``None`` if dynamic."""

    if isinstance(value, ast.Constant):
        if isinstance(value.value, str) and value.value.isidentifier():
            return {value.value}
        return set()
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        result: Set[str] = set()
        for item in value.elts:
            nested = _static_identifier_strings(item)
            if nested is None:
                return None
            result.update(nested)
        return result
    return None

def _declared_all_names(tree: ast.Module) -> Tuple[Set[str], bool]:
    """Read a simple ``__all__`` declaration without evaluating Python code."""

    names: Set[str] = set()
    dynamic = False
    for statement in tree.body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
            continue
        targets = statement.targets if isinstance(statement, ast.Assign) else (statement.target,)
        if not any(isinstance(target, ast.Name) and target.id == '__all__' for target in targets):
            continue
        value = _static_identifier_strings(statement.value)
        if value is None:
            dynamic = True
        else:
            names.update(value)
    return names, dynamic

def _project_name_visibility(
    graph: ProjectGraph,
) -> Mapping[str, Tuple[Tuple[str, ...], Tuple[str, ...]]]:
    """Compute the narrow per-module public surface needed by sealed imports.

    The former project policy reserved every identifier-looking token found in
    every module.  Besides leaking business function names, that made the
    rename transform largely cosmetic.  This analysis retains only names used
    as a local-project interface: explicit imports, literal module attribute
    access, ``__all__`` and finite reflection.  Dynamic reflection remains
    conservative for the affected module only.

    The returned tuples are ``(reserved_bindings, public_functions)``.  Public
    functions retain their import-compatible alias while their actual function
    object receives an opaque implementation name before normal renaming.
    """

    modules = {module.name: module for module in graph.modules}
    trees = {
        module.name: ast.parse(
            module.path.read_text(encoding='utf-8'), filename=str(module.path),
        )
        for module in graph.modules
    }
    bindings = {
        name: _top_level_binding_kinds(tree) for name, tree in trees.items()
    }
    visible: Dict[str, Set[str]] = {name: set() for name in modules}
    conservative: Set[str] = set()

    def expose(module_name: str, name: str) -> None:
        if name in bindings.get(module_name, {}):
            visible[module_name].add(name)

    def expose_all(module_name: str) -> None:
        visible[module_name].update(bindings.get(module_name, {}))
        conservative.add(module_name)

    for module in graph.modules:
        tree = trees[module.name]
        all_names, dynamic_all = _declared_all_names(tree)
        for name in all_names:
            expose(module.name, name)
        if dynamic_all:
            expose_all(module.name)

        imported_modules: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in modules:
                        imported_modules[alias.asname or alias.name.split('.', 1)[0]] = alias.name
                    elif alias.asname is None:
                        root = alias.name.split('.', 1)[0]
                        if root in modules:
                            imported_modules[root] = root
                continue
            if not isinstance(node, ast.ImportFrom):
                continue
            base = _absolute_from_import(module, node)
            if not base:
                continue
            for alias in node.names:
                if alias.name == '*':
                    if base in modules:
                        all_names, dynamic_all = _declared_all_names(trees[base])
                        if dynamic_all or not all_names:
                            expose_all(base)
                        else:
                            for name in all_names:
                                expose(base, name)
                    continue
                child_module = '.'.join((base, alias.name))
                if child_module in modules:
                    imported_modules[alias.asname or alias.name] = child_module
                elif base in modules:
                    expose(base, alias.name)

        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                target = imported_modules.get(node.value.id)
                if target is not None:
                    expose(target, node.attr)
                continue
            if not isinstance(node, ast.Call):
                continue
            direct = isinstance(node.func, ast.Name) and node.func.id in {
                'getattr', 'setattr', 'delattr',
            }
            if direct and node.args and isinstance(node.args[0], ast.Name):
                target = imported_modules.get(node.args[0].id)
                if target is not None:
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        name = node.args[1].value
                        if isinstance(name, str) and name.isidentifier():
                            expose(target, name)
                    else:
                        expose_all(target)
                continue
            local_reflection = isinstance(node.func, ast.Name) and node.func.id in {
                'globals', 'locals', 'vars',
            }
            if local_reflection:
                expose_all(module.name)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Subscript) or not isinstance(node.value, ast.Call):
                continue
            call = node.value
            if not isinstance(call.func, ast.Name) or call.func.id not in {'globals', 'locals'}:
                continue
            if isinstance(node.slice, ast.Constant):
                name = node.slice.value
                if isinstance(name, str) and name.isidentifier():
                    expose(module.name, name)
            else:
                expose_all(module.name)

    result: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {}
    for module_name in sorted(modules):
        visible_names = visible[module_name]
        module_bindings = bindings[module_name]
        public_functions = tuple(sorted(
            name for name in visible_names if module_bindings.get(name) == 'function'
        ))
        reserved = tuple(sorted(
            name for name in visible_names if module_bindings.get(name) != 'function'
        ))
        result[module_name] = (reserved, public_functions)
    return result

def _project_interface_names(graph: ProjectGraph) -> Tuple[str, ...]:
    """Return a stable union for compatibility callers and handoff allocation."""

    visibility = _project_name_visibility(graph)
    names = {
        name
        for reserved, public_functions in visibility.values()
        for name in reserved + public_functions
    }
    return tuple(sorted(names))

def _project_stream(key: bytes, label: bytes, nonce: bytes, size: int) -> bytes:
    return b''.join(
        hashlib.blake2s(
            label + nonce + block.to_bytes(4, 'big'),
            key=key,
            digest_size=32,
        ).digest()
        for block in range((size + 31) // 32)
    )[:size]

def _project_xor(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError('project XOR operands must have equal lengths')
    return bytes(a ^ b for a, b in zip(left, right))

def _project_master(
    token: bytes,
    domain: int,
    catalog_marker: bytes,
    descriptor_marker: bytes,
    resource_marker: bytes = b'',
) -> bytes:
    return hashlib.blake2s(
        domain.to_bytes(8, 'big') + catalog_marker + descriptor_marker + resource_marker,
        key=token,
        digest_size=32,
    ).digest()

def _project_route(master: bytes, kind: int, name: bytes) -> bytes:
    return hashlib.blake2s(
        b'pyobfuscator-project-route-v2\0' + bytes((kind,)) + name,
        key=master,
        digest_size=16,
    ).digest()

def _project_resource_directory_route(master: bytes, package: str, relative: str) -> bytes:
    name = (package + '\0' + relative).encode('utf-8')
    return hashlib.blake2s(
        b'pyobfuscator-resource-directory-route-v1\0' + name,
        key=master,
        digest_size=16,
    ).digest()

def _resource_directory_plain(
    marker: bytes,
    route: bytes,
    children: Sequence[Tuple[str, int]],
) -> bytes:
    if len(route) != 16 or len(children) > 65535:
        raise ValueError('invalid project resource directory')
    output = bytearray(marker + route + struct.pack('>H', len(children)))
    for name, flags in children:
        encoded = name.encode('utf-8')
        if (
            not encoded or len(encoded) > 65535 or flags not in (1, 2, 3) or
            '/' in name or '\\' in name or name in ('.', '..')
        ):
            raise ValueError('invalid project resource directory child')
        output.extend(struct.pack('>BH', flags, len(encoded)))
        output.extend(encoded)
    return bytes(output)

def _resource_directory_records(
    graph: ProjectGraph,
    master: bytes,
    marker: bytes,
    rng: random.Random,
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> Tuple[Tuple[bytes, bytes, bytes, bytes], ...]:
    directories: Dict[Tuple[str, str], Dict[str, int]] = {}
    for module in graph.modules:
        if module.is_package:
            directories.setdefault((module.name, ''), {})
    for resource in graph.resources:
        package = resource.package
        parts = tuple(part for part in resource.relative_name.split('/') if part)
        if not parts or any(part in ('.', '..') for part in parts):
            raise ValueError('invalid project resource path')
        directories.setdefault((package, ''), {})
        for index, child in enumerate(parts):
            relative = '/'.join(parts[:index])
            child_flags = 1 if index == len(parts) - 1 else 2
            children = directories.setdefault((package, relative), {})
            previous = children.get(child, 0)
            children[child] = previous | child_flags
            if child_flags == 2:
                directories.setdefault((package, '/'.join(parts[:index + 1])), {})

    records: List[Tuple[object, ...]] = []
    seen_routes: Set[bytes] = set()
    for directory_index, (package, relative) in enumerate(sorted(directories)):
        route = _project_resource_directory_route(master, package, relative)
        if route in seen_routes:
            raise RuntimeError('project resource directory route collision')
        seen_routes.add(route)
        children = tuple(sorted(directories[(package, relative)].items()))
        plain = _resource_directory_plain(marker, route, children)
        key = hashlib.blake2s(
            b'project-resource-directory-key-v1\0' + route + marker,
            key=master,
            digest_size=32,
        ).digest()
        nonce = bytes(rng.getrandbits(8) for _ in range(16))
        packed = (
            compression_metrics.pack(
                plain, 'resource-directory[{}]'.format(directory_index),
            )
            if compression_metrics is not None else pack_lossless(plain)
        )
        cipher = _project_xor(
            packed.data,
            _project_stream(
                key, b'project-resource-directory-v1' + route, nonce, len(packed.data),
            ),
        )
        tag = hashlib.blake2s(
            b'project-resource-directory-tag-v2\0' + route + nonce +
            bytes((packed.codec,)) + packed.plain_size.to_bytes(8, 'big') + packed.data,
            key=key,
            digest_size=16,
        ).digest()
        records.append((route, nonce, cipher, tag, packed.codec, packed.plain_size))
    return tuple(sorted(records, key=lambda item: item[0]))

def _catalog_entry(kind: int, flags: int, index: int, route: bytes, name: bytes) -> bytes:
    if len(route) != 16 or len(name) > 65535:
        raise ValueError('invalid project catalog entry')
    return struct.pack('>BBI16sH', kind, flags, index, route, len(name)) + name

def _catalog_plain(
    entries: Sequence[Tuple[int, int, int, bytes, bytes]],
    dialect: int,
    marker: bytes,
    key: bytes,
    rng: random.Random,
) -> bytes:
    if dialect == 0:
        output = bytearray(marker + struct.pack('>H', len(entries)))
        chain = hashlib.blake2s(b'catalog-chain', key=key, digest_size=16).digest()
        for entry in entries:
            body = _catalog_entry(*entry)
            leaf = hashlib.blake2s(chain + body, key=key, digest_size=16).digest()
            output.extend(struct.pack('>I', len(body)))
            output.extend(body)
            output.extend(leaf)
            chain = leaf
        output.extend(chain)
        return bytes(output)

    if dialect == 1:
        ordered = sorted(entries, key=lambda item: item[3])
        children = [(-1, -1) for _ in ordered]

        def link(low: int, high: int) -> int:
            if low >= high:
                return -1
            middle = (low + high) // 2
            left = link(low, middle)
            right = link(middle + 1, high)
            children[middle] = (left, right)
            return middle

        root = link(0, len(ordered))
        output = bytearray(marker + struct.pack('>HI', len(ordered), root))
        leaves = []
        for ordinal, (entry, (left, right)) in enumerate(zip(ordered, children)):
            body = _catalog_entry(*entry) + struct.pack(
                '>II', 0xffffffff if left < 0 else left, 0xffffffff if right < 0 else right,
            )
            leaf = hashlib.blake2s(
                ordinal.to_bytes(4, 'big') + body, key=key, digest_size=16,
            ).digest()
            output.extend(struct.pack('>I', len(body)))
            output.extend(body)
            output.extend(leaf)
            leaves.append(leaf)
        output.extend(hashlib.blake2s(b''.join(leaves), key=key, digest_size=16).digest())
        return bytes(output)

    if dialect == 2:
        physical = list(entries)
        rng.shuffle(physical)
        count = len(physical)
        start = rng.randrange(count)
        strides = [value for value in range(1, count + 1) if __import__('math').gcd(value, count) == 1]
        stride = rng.choice(strides)
        bodies = [_catalog_entry(*entry) for entry in physical]
        tags: List[bytes] = [b''] * count
        chain = hashlib.blake2s(b'catalog-ring', key=key, digest_size=16).digest()
        cursor = start
        for _ in range(count):
            following = (cursor + stride) % count
            tags[cursor] = hashlib.blake2s(
                chain + cursor.to_bytes(4, 'big') + following.to_bytes(4, 'big') + bodies[cursor],
                key=key,
                digest_size=16,
            ).digest()
            chain = tags[cursor]
            cursor = following
        output = bytearray(marker + struct.pack('>HII', count, start, stride))
        for index, body in enumerate(bodies):
            output.extend(struct.pack('>II', len(body), (index + stride) % count))
            output.extend(body)
            output.extend(tags[index])
        output.extend(chain)
        return bytes(output)
    raise ValueError('unknown project catalog dialect')

def _descriptor_plain(
    marker: bytes,
    index: int,
    route: bytes,
    kind: int,
    flags: int,
    epoch: int,
    plain_size: int,
    packed_size: int,
    plain_digest: bytes,
    payload_key: bytes,
    name: bytes,
    artifact: Optional[ProtectedModuleArtifact],
    payload_codec: int,
) -> bytes:
    seal_name = b''
    seal_secret = 0
    drift_names: Tuple[str, ...] = ()
    if artifact is not None and artifact.seal_name is not None:
        seal_name = artifact.seal_name.encode('ascii')
        seal_secret = int(artifact.seal_secret or 0)
        drift_names = artifact.drift_names
    if len(seal_name) > 255 or len(drift_names) > 255:
        raise ValueError('project integrity context is too large')
    if payload_codec not in (CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA):
        raise ValueError('invalid project payload codec')
    # The version byte makes the codec field unambiguous while preserving the
    # legacy descriptor parser for records emitted before lossless packing.
    output = bytearray(marker + b'\x03P' + bytes((payload_codec,)))
    output.extend(struct.pack(
        '>I16sBBQQQ32s32sH', index, route, kind, flags, epoch,
        plain_size, packed_size, plain_digest, payload_key, len(name),
    ))
    output.extend(name)
    output.extend(bytes((len(seal_name),)))
    output.extend(seal_name)
    output.extend(seal_secret.to_bytes(8, 'big'))
    output.extend(bytes((len(drift_names),)))
    for drift_name in drift_names:
        encoded = drift_name.encode('ascii')
        if len(encoded) > 255:
            raise ValueError('project drift name is too long')
        output.extend(bytes((len(encoded),)))
        output.extend(encoded)
    return bytes(output)

def _descriptor_lanes(sealed: bytes, dialect: int, key: bytes, nonce: bytes, epoch: int) -> Tuple[bytes, ...]:
    if dialect == 0:
        return (sealed,)
    if dialect == 1:
        count = 3 if len(sealed) >= 3 else 1
        boundaries = [len(sealed) * index // count for index in range(count + 1)]
        lanes = [
            struct.pack('>HH', index, boundaries[index + 1] - boundaries[index]) +
            sealed[boundaries[index]:boundaries[index + 1]]
            for index in range(count)
        ]
        shift = epoch % len(lanes)
        return tuple(lanes[shift:] + lanes[:shift])
    if dialect == 2:
        count = 4
        lanes = [
            _project_stream(
                key, b'project-descriptor-share' + bytes((index,)), nonce, len(sealed),
            )
            for index in range(count - 1)
        ]
        final = sealed
        for lane in lanes:
            final = _project_xor(final, lane)
        lanes.append(final)
        return tuple(lanes)
    raise ValueError('unknown project descriptor dialect')

def _record_commitment(master: bytes, index: int, record: Sequence[object]) -> bytes:
    dialect, route, lanes, nonce, cipher, tag = record[:6]
    body = bytearray(struct.pack('>IB', index, int(dialect)))
    body.extend(route)
    body.extend(struct.pack('>H', len(lanes)))
    for lane in lanes:
        body.extend(struct.pack('>I', len(lane)))
        body.extend(lane)
    body.extend(nonce)
    body.extend(struct.pack('>Q', len(cipher)))
    body.extend(cipher)
    body.extend(tag)
    if len(record) >= 10:
        body.extend(struct.pack(
            '>BQQ', int(record[7]), int(record[8]), int(record[9]),
        ))
    if len(record) >= 12:
        body.extend(struct.pack(
            '>BQ', int(record[10]), int(record[11]),
        ))
    return hashlib.blake2s(bytes(body), key=master, digest_size=32).digest()

def _project_root_material(
    catalogs: Sequence[Tuple[int, bytes, bytes, bytes]],
    records: Sequence[Sequence[object]],
    entry_ticket: bytes,
    catalog_route_salt: bytes,
    resource_directories: Sequence[Sequence[object]] = (),
) -> bytes:
    output = bytearray(struct.pack(
        '>HHH', len(catalogs), len(records), len(resource_directories),
    ))
    for dialect, nonce, cipher, tag in catalogs:
        output.extend(struct.pack('>BQ', dialect, len(cipher)))
        output.extend(nonce + cipher + tag)
    for record in records:
        output.extend(record[6])
    for resource in resource_directories:
        route, nonce, cipher, tag = resource[:4]
        output.extend(route)
        output.extend(struct.pack('>Q', len(cipher)))
        output.extend(nonce + cipher + tag)
        if len(resource) >= 6:
            output.extend(struct.pack('>BQ', int(resource[4]), int(resource[5])))
    output.extend(struct.pack('>H', len(catalog_route_salt)))
    output.extend(catalog_route_salt)
    output.extend(struct.pack('>Q', len(entry_ticket)))
    output.extend(entry_ticket)
    return bytes(output)

def _project_catalog_shard(
    master: bytes,
    catalog_route_salt: bytes,
    route: bytes,
    shard_count: int,
) -> int:
    if shard_count <= 0:
        raise ValueError('project catalog shard count must be positive')
    return int.from_bytes(
        hashlib.blake2s(
            b'project-catalog-route-v2\0' + catalog_route_salt + route,
            key=master,
            digest_size=4,
        ).digest(),
        'big',
    ) % shard_count

def _seal_project(
    graph: ProjectGraph,
    module_artifacts: Mapping[str, ProtectedModuleArtifact],
    project_token: bytes,
    seed: Optional[int],
    profile: str,
    domain: int,
    compression_metrics: Optional[CompressionMetricsCollector] = None,
) -> _SealedProject:
    if profile not in ('adaptive', 'maximum'):
        raise ValueError('unknown project seal profile {!r}'.format(profile))
    rng = random.Random((0 if seed is None else int(seed)) ^ domain ^ 0x5345414C45445F52)
    maximum = profile == 'maximum'
    catalog_marker = bytes(rng.getrandbits(8) for _ in range(12))
    descriptor_marker = bytes(rng.getrandbits(8) for _ in range(10))
    resource_marker = bytes(rng.getrandbits(8) for _ in range(10))
    entry_marker = bytes(rng.getrandbits(8) for _ in range(10))
    master = _project_master(
        project_token, domain, catalog_marker, descriptor_marker, resource_marker,
    )
    items: List[Tuple[int, int, bytes, bytes, Optional[ProtectedModuleArtifact]]] = []
    for module in graph.modules:
        artifact = module_artifacts[module.name]
        flags = (1 if module.is_package else 0) | (2 if module.name == graph.entry.name else 0)
        items.append((0, flags, module.name.encode('utf-8'), artifact.source.encode('utf-8'), artifact))
    for resource in graph.resources:
        name = (resource.package + '\0' + resource.relative_name).encode('utf-8')
        items.append((1, 0, name, resource.path.read_bytes(), None))

    record_dialects = (0, 1, 2) if maximum else (0, 1)
    records: List[Tuple[object, ...]] = []
    catalog_entries: List[Tuple[int, int, int, bytes, bytes]] = []
    routes: Set[bytes] = set()
    for index, (kind, flags, name, plain, artifact) in enumerate(items):
        route = _project_route(master, kind, name)
        if route in routes:
            raise RuntimeError('project route collision')
        routes.add(route)
        packed_blob = (
            compression_metrics.pack(
                plain, '{}[{}]'.format('module' if kind == 0 else 'resource', index),
            )
            if compression_metrics is not None else pack_lossless(plain)
        )
        packed = packed_blob.data
        payload_key = bytes(rng.getrandbits(8) for _ in range(32))
        payload_nonce = bytes(rng.getrandbits(8) for _ in range(16))
        payload_cipher = _project_xor(
            packed,
            _project_stream(payload_key, b'project-payload-v2' + route, payload_nonce, len(packed)),
        )
        payload_tag = hashlib.blake2s(
            b'project-payload-tag-v2\0' + route + (0).to_bytes(8, 'big') +
            payload_nonce + bytes((packed_blob.codec,)) +
            packed_blob.plain_size.to_bytes(8, 'big') + payload_cipher,
            key=payload_key,
            digest_size=16,
        ).digest()
        descriptor = _descriptor_plain(
            descriptor_marker, index, route, kind, flags, 0, len(plain), len(packed),
            hashlib.blake2s(plain, digest_size=32).digest(), payload_key, name, artifact,
            packed_blob.codec,
        )
        descriptor_packed_blob = (
            compression_metrics.pack(
                descriptor, 'descriptor[{}]'.format(index),
            )
            if compression_metrics is not None else pack_lossless(descriptor)
        )
        descriptor_key = hashlib.blake2s(
            b'project-descriptor-key-v2\0' + route + descriptor_marker,
            key=master,
            digest_size=32,
        ).digest()
        descriptor_nonce = bytes(rng.getrandbits(8) for _ in range(16))
        descriptor_cipher = _project_xor(
            descriptor_packed_blob.data,
            _project_stream(
                descriptor_key, b'project-descriptor-v2' + route,
                descriptor_nonce, len(descriptor_packed_blob.data),
            ),
        )
        descriptor_tag = hashlib.blake2s(
            b'project-descriptor-tag-v3\0' + route + descriptor_nonce +
            bytes((descriptor_packed_blob.codec,)) +
            descriptor_packed_blob.plain_size.to_bytes(8, 'big') + descriptor_cipher,
            key=descriptor_key,
            digest_size=16,
        ).digest()
        sealed = descriptor_nonce + descriptor_cipher + descriptor_tag
        dialect = record_dialects[index % len(record_dialects)]
        lanes = _descriptor_lanes(sealed, dialect, descriptor_key, descriptor_nonce, 0)
        record_head: Tuple[object, ...] = (
            dialect, route, lanes, payload_nonce, payload_cipher, payload_tag,
            None, packed_blob.codec, packed_blob.plain_size, len(packed),
            descriptor_packed_blob.codec, descriptor_packed_blob.plain_size,
        )
        commitment = _record_commitment(master, index, record_head)
        records.append((
            dialect, route, lanes, payload_nonce, payload_cipher, payload_tag,
            commitment, packed_blob.codec, packed_blob.plain_size, len(packed),
            descriptor_packed_blob.codec, descriptor_packed_blob.plain_size,
        ))
        catalog_entries.append((kind, flags, index, route, name))

    low, high = ((4, 8) if maximum else (2, 4))
    shard_count = min(len(records), rng.randint(low, high))

    catalog_route_salt = bytes(rng.getrandbits(8) for _ in range(16))
    for _ in range(4096):
        shard_indexes = [
            _project_catalog_shard(master, catalog_route_salt, entry[3], shard_count)
            for entry in catalog_entries
        ]
        if len(set(shard_indexes)) == shard_count:
            break
        catalog_route_salt = bytes(rng.getrandbits(8) for _ in range(16))
    else:
        raise RuntimeError('project catalog shard allocation failed')
    shards: List[List[Tuple[int, int, int, bytes, bytes]]] = [list() for _ in range(shard_count)]

    for entry, shard_index in zip(catalog_entries, shard_indexes):
        shards[shard_index].append(entry)
    for shard in shards:
        rng.shuffle(shard)
    catalog_choices = (0, 1, 2) if maximum else (0, 1)
    catalogs: List[Tuple[int, bytes, bytes, bytes]] = []
    catalog_dialects: List[str] = []
    catalog_names = ('chained-directory', 'bucket-tree', 'ring-index')
    for shard_index, entries in enumerate(shards):
        dialect = catalog_choices[shard_index % len(catalog_choices)]
        key = hashlib.blake2s(
            b'project-catalog-key-v2\0' + shard_index.to_bytes(4, 'big') + catalog_marker,
            key=master,
            digest_size=32,
        ).digest()
        plain = _catalog_plain(entries, dialect, catalog_marker, key, rng)
        nonce = bytes(rng.getrandbits(8) for _ in range(16))
        cipher = _project_xor(
            plain,
            _project_stream(key, b'project-catalog-v2', nonce, len(plain)),
        )
        tag = hashlib.blake2s(
            b'project-catalog-tag-v2\0' + bytes((dialect,)) + nonce + plain,
            key=key,
            digest_size=16,
        ).digest()
        catalogs.append((dialect, nonce, cipher, tag))
        catalog_dialects.append(catalog_names[dialect])
    entry_name = graph.entry.name.encode('utf-8')
    entry_flags = next(
        entry[1] for entry in catalog_entries
        if entry[0] == 0 and entry[4] == entry_name
    )
    entry_plain = entry_marker + struct.pack('>BH', entry_flags, len(entry_name)) + entry_name
    entry_nonce = bytes(rng.getrandbits(8) for _ in range(16))
    entry_cipher = _project_xor(
        entry_plain,
        _project_stream(master, b'project-entry-v2', entry_nonce, len(entry_plain)),
    )
    entry_tag = hashlib.blake2s(
        b'project-entry-tag-v2\0' + entry_nonce + entry_plain,
        key=master, digest_size=16,
    ).digest()
    entry_ticket = entry_nonce + entry_cipher + entry_tag
    resource_directories = _resource_directory_records(
        graph, master, resource_marker, rng, compression_metrics,
    )
    root_tag = hashlib.blake2s(
        _project_root_material(
            catalogs, records, entry_ticket, catalog_route_salt,
            resource_directories,
        ),
        key=master, digest_size=32,
    ).digest()
    record_names = ('sequential', 'shuffled-tlv', 'split-bank')
    return _SealedProject(
        catalogs=tuple(catalogs),
        records=tuple(records),
        resource_directories=resource_directories,
        root_tag=root_tag,
        catalog_marker=catalog_marker,
        descriptor_marker=descriptor_marker,
        resource_marker=resource_marker,
        entry_marker=entry_marker,
        entry_ticket=entry_ticket,
        catalog_route_salt=catalog_route_salt,
        descriptor_tags=tuple(record_dialects),
        stats=ProjectSealStats(
            shards=shard_count,
            module_records=len(graph.modules),
            resource_records=len(graph.resources),
            catalog_dialects=tuple(catalog_dialects),
            record_dialects=tuple(record_names[value] for value in sorted(set(record_dialects))),
            ratchet_records=len(records),
            resource_directories=len(resource_directories),
        ),
    )

class _RuntimeNameRandomizer(ast.NodeTransformer):
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.mapping: Dict[str, str] = {}
        self.used: Set[str] = set()

    def renamed(self, name: str) -> str:
        if not name.startswith('_pz_'):
            return name
        if name not in self.mapping:
            while True:
                candidate = private_name(12, 20, self.rng)
                if candidate not in self.used:
                    self.used.add(candidate)
                    self.mapping[name] = candidate
                    break
        return self.mapping[name]

    def visit_Name(self, node: ast.Name):
        node.id = self.renamed(node.id)
        return node

    def visit_arg(self, node: ast.arg):
        node.arg = self.renamed(node.arg)
        return node

    def visit_alias(self, node: ast.alias):
        if node.asname is not None:
            node.asname = self.renamed(node.asname)
        return node

    def visit_Attribute(self, node: ast.Attribute):
        self.generic_visit(node)
        node.attr = self.renamed(node.attr)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef):
        node.name = self.renamed(node.name)
        return self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        node.name = self.renamed(node.name)
        return self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef):
        node.name = self.renamed(node.name)
        return self.generic_visit(node)

    def visit_Global(self, node: ast.Global):
        node.names = [self.renamed(name) for name in node.names]
        return node

    def visit_Nonlocal(self, node: ast.Nonlocal):
        node.names = [self.renamed(name) for name in node.names]
        return node

def _randomize_runtime_source(source: str, seed: Optional[int], domain: int) -> str:
    tree = ast.parse(source)
    randomizer = _RuntimeNameRandomizer(
        random.Random((0 if seed is None else int(seed)) ^ domain ^ 0x52554E54494D455F)
    )
    tree = randomizer.visit(tree)
    ast.fix_missing_locations(tree)
    return ast.unparse(tree)

def _native_module_payload(artifact: ProtectedModuleArtifact) -> bytes:

    source = artifact.source.encode('utf-8')
    seal = (artifact.seal_name or '').encode('ascii')
    bridge = (artifact.native_bridge_name or '').encode('ascii')
    module_ticket = bytes(artifact.module_ticket)
    if (
        len(seal) > 255 or len(artifact.drift_names) > 255 or
        len(bridge) > 255 or len(module_ticket) != 32
    ):
        raise RuntimeError('native module integrity metadata is too large')
    if bridge and not artifact.native_bridge_name.isidentifier():
        raise RuntimeError('native module bridge metadata is invalid')
    output = bytearray(b'PYO_MOD4\0')
    output.extend(struct.pack('>I', len(source)))
    output.extend(module_ticket)
    output.extend(bytes((len(seal),)))
    output.extend(seal)
    output.extend(int(artifact.seal_secret or 0).to_bytes(8, 'big'))
    output.extend(bytes((len(artifact.drift_names),)))
    for name in artifact.drift_names:
        encoded = name.encode('ascii')
        if len(encoded) > 255:
            raise RuntimeError('native module drift metadata is too large')
        output.extend(bytes((len(encoded),)))
        output.extend(encoded)
    output.extend(bytes((len(bridge),)))
    output.extend(bridge)
    output.extend(source)
    return bytes(output)

def _native_module_ticket(
    project_token: bytes,
    target: NativeTarget,
    profile: str,
    variant_word: int,
    module_name: str,
    artifact: ProtectedModuleArtifact,
) -> bytes:
    """Derive the module binding supplied to the native record bridge.

    The ticket is not a license or a device binding.  It is a deterministic,
    per-build binding between the native project root and the exact protected
    module artifact that owns the lowered records.
    """

    if len(project_token) != 32 or profile not in NATIVE_PROFILES:
        raise ValueError('invalid native module ticket inputs')
    name = module_name.encode('utf-8')
    seal = (artifact.seal_name or '').encode('ascii')
    source_digest = hashlib.blake2s(
        artifact.source.encode('utf-8'), digest_size=32,
    ).digest()
    drift_blob = b''.join(
        item.encode('ascii') + b'\0' for item in artifact.drift_names
    )
    material = (
        b'pyobfuscator-native-module-ticket-v1\0' +
        bytes((target.code, NATIVE_PROFILES[profile])) +
        int(variant_word).to_bytes(4, 'big') +
        len(name).to_bytes(2, 'big') + name +
        len(seal).to_bytes(1, 'big') + seal +
        int(artifact.seal_secret or 0).to_bytes(8, 'big') +
        len(drift_blob).to_bytes(4, 'big') + drift_blob + source_digest
    )
    return hashlib.blake2s(material, key=project_token, digest_size=32).digest()

def _native_backend_binding(
    backend: int,
    function_id: bytes,
    module_ticket: bytes,
    module_binding: bytes,
    route_name: bytes,
    manifest_digest: bytes,
    image_digest: bytes,
) -> bytes:
    if backend not in (
        NATIVE_FUNCTION_BACKEND_IR,
        NATIVE_FUNCTION_BACKEND_AOT,
        NATIVE_FUNCTION_BACKEND_CYTHON,
        NATIVE_FUNCTION_BACKEND_VM,
    ):
        raise RuntimeError('invalid native function backend')
    if (
        type(function_id) is not bytes or len(function_id) != 16 or
        type(module_ticket) is not bytes or len(module_ticket) != 32 or
        type(module_binding) is not bytes or len(module_binding) > 65535 or
        type(route_name) is not bytes or not route_name or len(route_name) > 65535 or
        type(manifest_digest) is not bytes or len(manifest_digest) != 32 or
        type(image_digest) is not bytes or len(image_digest) != 32
    ):
        raise RuntimeError('invalid native backend binding inputs')
    material = (
        b'pyobfuscator-native-backend-binding-v1\0' + bytes((backend,)) +
        function_id + module_ticket +
        struct.pack('>H', len(module_binding)) + module_binding +
        manifest_digest + image_digest +
        struct.pack('>H', len(route_name)) + route_name
    )
    return hashlib.blake2s(material, digest_size=32).digest()

def _android_python_boundary_binding_digest(hybrid_build: Any) -> bytes:
    """Return the stable digest bound into Android native function records.

    This deliberately uses build evidence, rather than a digest generated by
    the process being checked.  The latter would allow a modified runtime to
    manufacture its own trust baseline.  The digest is carried inside the
    existing authenticated module-binding blob, so old PYOFNC5 readers remain
    wire-compatible while new records are tied to the ABI-specific boundary
    helper that was actually built.
    """
    if hybrid_build is None:
        raise RuntimeError('Android Python boundary build is unavailable')
    report = hybrid_build.report.as_dict().get('python_boundary', {})
    schema = str(report.get('schema') or 'android-python-boundary-v1').encode('utf-8')
    abi = str(getattr(hybrid_build.toolchains, 'python_abi', '')).encode('ascii')
    elf = bytes(getattr(hybrid_build, 'python_boundary_bytes', b''))
    source = str(getattr(hybrid_build, 'python_boundary_source_sha256', '') or '').encode('ascii')
    objects = tuple(
        str(value).encode('ascii')
        for value in getattr(hybrid_build, 'python_boundary_object_sha256s', ())
    )
    if not abi or not elf or not source or not objects:
        raise RuntimeError('Android Python boundary build evidence is incomplete')
    material = (
        b'pyobfuscator-python-boundary-binding-v1\0' +
        len(schema).to_bytes(2, 'big') + schema +
        len(abi).to_bytes(1, 'big') + abi +
        hashlib.sha256(elf).digest() +
        len(source).to_bytes(2, 'big') + source +
        len(objects).to_bytes(2, 'big') +
        b''.join(len(item).to_bytes(2, 'big') + item for item in objects)
    )
    return hashlib.sha256(material).digest()

def _bind_android_python_boundary(
    module_binding: bytes,
    boundary_digest: Optional[bytes],
) -> bytes:
    """Add the boundary digest without changing the PYOFNC5 envelope shape."""
    if boundary_digest is None:
        return module_binding
    if type(module_binding) is not bytes or type(boundary_digest) is not bytes:
        raise RuntimeError('invalid Android Python boundary binding')
    if len(boundary_digest) != 32:
        raise RuntimeError('invalid Android Python boundary digest')
    marker = b'PYOBOUNDARY1\0'
    return module_binding + marker + boundary_digest

def _native_function_id(record: NativeFunctionRecord) -> bytes:
    return hashlib.blake2s(
        b'pyobfuscator-native-ir-function-id-v1\0' +
        record.module.encode('utf-8') + b'\0' + record.route_name +
        hashlib.sha256(record.ir).digest(),
        digest_size=16,
    ).digest()

def _native_bound_function_payload(
    *,
    backend: int,
    module_ticket: bytes,
    function_id: bytes,
    module_binding: bytes,
    route_name: bytes,
    manifest_digest: bytes,
    image_digest: bytes,
    program: bytes = b'',
    python_boundary_digest: Optional[bytes] = None,
) -> bytes:
    if backend in (NATIVE_FUNCTION_BACKEND_IR, NATIVE_FUNCTION_BACKEND_AOT):
        if not program.startswith(b'PYOFIR2\0') or len(program) <= 8:
            raise RuntimeError('native IR/AOT backend requires PYOFIR2')
    elif backend in (NATIVE_FUNCTION_BACKEND_CYTHON, NATIVE_FUNCTION_BACKEND_VM):
        if program:
            if backend == NATIVE_FUNCTION_BACKEND_CYTHON:
                raise RuntimeError(
                    'native Cython backend cannot carry replayable IR',
                )
            raise RuntimeError('native VM backend cannot carry replayable IR')
    bound_module_binding = _bind_android_python_boundary(
        module_binding, python_boundary_digest,
    )
    backend_binding = _native_backend_binding(
        backend, function_id, module_ticket, bound_module_binding, route_name,
        manifest_digest, image_digest,
    )
    return (
        b'PYOFNC5\0' + bytes((backend,)) + module_ticket + function_id +
        backend_binding + struct.pack('>HH', len(bound_module_binding), len(route_name)) +
        bound_module_binding + route_name + program
    )

def _native_function_payload(
    record: NativeFunctionRecord,
    module_ticket: bytes,
    function_id: Optional[bytes] = None,
    *,
    backend: Optional[int] = None,
    manifest_digest: Optional[bytes] = None,
    image_digest: Optional[bytes] = None,
    python_boundary_digest: Optional[bytes] = None,
) -> bytes:
    """Wrap a native function in the backend-bound PYOFNC5 envelope."""

    program = bytes(record.ir)
    if record.ir_version < 2:
        return program
    selected_backend = backend or (
        NATIVE_FUNCTION_BACKEND_AOT
        if function_id is not None else NATIVE_FUNCTION_BACKEND_IR
    )
    if function_id is None:
        function_id = _native_function_id(record)
    zero_digest = bytes(32)
    return _native_bound_function_payload(
        backend=selected_backend,
        module_ticket=module_ticket,
        function_id=function_id,
        module_binding=bytes(record.module_binding),
        route_name=record.route_name,
        manifest_digest=manifest_digest or zero_digest,
        image_digest=image_digest or zero_digest,
        program=program,
        python_boundary_digest=python_boundary_digest,
    )

def _native_entry_ticket(
    project_token: bytes,
    target: NativeTarget,
    profile: str,
    variant_word: int,
    entry_name: str,
    entry_flags: int,
) -> Tuple[bytes, bytes]:

    if len(project_token) != 32 or profile not in NATIVE_PROFILES:
        raise ValueError('invalid native entry ticket inputs')
    encoded_name = entry_name.encode('utf-8')
    if (
        not encoded_name or len(encoded_name) > 65535 or entry_flags & ~3 or
        any(
            not part or not (
                part.isidentifier() or
                all('0' <= char <= '9' for char in part)
            )
            for part in entry_name.split('.')
        )
    ):
        raise ValueError('invalid native entry ticket route')
    context = (
        bytes((target.code, NATIVE_PROFILES[profile])) +
        int(variant_word).to_bytes(4, 'big')
    )
    marker = hashlib.blake2s(
        b'pyobfuscator-native-entry-marker-v1\0' + context,
        key=project_token,
        digest_size=10,
    ).digest()
    key = hashlib.blake2s(
        b'pyobfuscator-native-entry-key-v1\0' + context,
        key=project_token,
        digest_size=32,
    ).digest()
    nonce = hashlib.blake2s(
        b'pyobfuscator-native-entry-nonce-v1\0' + encoded_name,
        key=key,
        digest_size=16,
    ).digest()
    plain = marker + struct.pack('>BH', entry_flags, len(encoded_name)) + encoded_name
    cipher = _project_xor(
        plain,
        _project_stream(key, b'native-entry-ticket-v1\0' + context, nonce, len(plain)),
    )
    tag = hashlib.blake2s(
        b'native-entry-ticket-tag-v1\0' + context + nonce + plain,
        key=key,
        digest_size=16,
    ).digest()
    return marker, nonce + cipher + tag

def _native_project_loader(
    target: NativeTarget,
    profile: str,
    variant_word: int,
    entry_name: str,
    entry_flags: int,
    project_token: bytes,
    required_handoff_slot: str,
    bind_seal: bool,
    seed: int,
    domain: int,
    cython_init_symbol: Optional[str] = None,
    aot_manifest_digest: Optional[bytes] = None,
    cython_manifest_digest: Optional[bytes] = None,
    native_route_bindings: Optional[Mapping[bytes, Tuple[int, bytes]]] = None,
    native_analysis_guard: Optional[str] = None,
) -> str:

    native_routes = dict(native_route_bindings or {})
    for route, binding in native_routes.items():
        if type(route) is not bytes or not route or len(route) > 65535:
            raise ValueError('invalid Android native route mapping')
        if (
            type(binding) is not tuple or len(binding) != 2 or
                type(binding[0]) is not int or binding[0] not in (
                    NATIVE_FUNCTION_BACKEND_IR,
                    NATIVE_FUNCTION_BACKEND_AOT,
                    NATIVE_FUNCTION_BACKEND_CYTHON,
                    NATIVE_FUNCTION_BACKEND_VM,
                )
        ):
            raise ValueError('invalid Android native route backend')
        function_id = binding[1]
        if type(function_id) is not bytes or len(function_id) != 16:
            raise ValueError('Android native function id must be 16-byte bytes')
    if any(
        binding[0] == NATIVE_FUNCTION_BACKEND_AOT
        for binding in native_routes.values()
    ) and (
        type(aot_manifest_digest) is not bytes or len(aot_manifest_digest) != 32
    ):
        raise ValueError('Android AOT routes require a 32-byte manifest digest')
    if any(
        binding[0] == NATIVE_FUNCTION_BACKEND_CYTHON
        for binding in native_routes.values()
    ) and (
        type(cython_manifest_digest) is not bytes or len(cython_manifest_digest) != 32
    ):
        raise ValueError('Android Cython routes require a 32-byte manifest digest')
    if any(
        binding[0] == NATIVE_FUNCTION_BACKEND_CYTHON
        for binding in native_routes.values()
    ) and (
        type(cython_init_symbol) is not str or
        not cython_init_symbol.isascii() or
        not cython_init_symbol.startswith('PyInit_') or
        not cython_init_symbol[7:] or
        not cython_init_symbol[7:].isidentifier()
    ):
        raise ValueError('Android Cython routes require a valid PyInit symbol')
    if native_analysis_guard not in (None, 'audit', 'strict'):
        raise ValueError('invalid Android native analysis guard mode')
    aot_guard_mode = 1 if native_analysis_guard == 'strict' else 0

    if target.platform == 'win':
        stage0_name = 'pyo_gate.pyd'
        reader_name = 'pyo_sector.pyd'
        target_branch = 'win'
    else:
        stage0_name = 'libpyo_gate.so'
        reader_name = 'libpyo_sector.so'
        target_branch = 'android'
    entry_marker, entry_ticket = _native_entry_ticket(
        project_token, target, profile, variant_word, entry_name, entry_flags,
    )
    source = r'''import sys as _pz_sys, os as _pz_os, io as _pz_io, struct as _pz_struct, hashlib as _pz_hashlib, hmac as _pz_hmac, tempfile as _pz_tempfile, shutil as _pz_shutil, atexit as _pz_atexit, platform as _pz_platform, importlib as _pz_importlib, importlib.util as _pz_util, importlib.machinery as _pz_machinery, importlib.resources as _pz_resources, zlib as _pz_zlib, lzma as _pz_lzma

_pz_target = @@TARGET@@
_pz_profile = @@PROFILE@@
_pz_variant = @@VARIANT@@
_pz_bind = @@BIND@@
_pz_slot = @@SLOT@@
_pz_magic_values = @@MAGIC@@
_pz_stage0_name = @@STAGE0@@
_pz_reader_name = @@READER@@
_pz_target_branch = @@BRANCH@@
_pz_entry_marker = @@ENTRY_MARKER@@
_pz_entry_ticket = @@ENTRY_TICKET@@
_pz_cython_init_symbol = @@CYTHON_INIT@@
_pz_aot_manifest_digest = @@AOT_MANIFEST@@
_pz_cython_manifest_digest = @@CYTHON_MANIFEST@@
_pz_native_functions = @@NATIVE_FUNCTIONS@@
_pz_aot_guard_mode = @@AOT_GUARD@@

def _pz_fail(_pz_reason=None):
    _pz_cleanup = globals().get('_pz_cleanup')
    if callable(_pz_cleanup):
        try:
            _pz_cleanup()
        except Exception:
            pass
    if _pz_reason is None:
        raise RuntimeError()
    raise RuntimeError('sealed native loader refused: ' + str(_pz_reason))

_pz_token = globals().pop(_pz_slot, None)
if type(_pz_token) is not bytes or len(_pz_token) != 32:
    _pz_fail('handoff token missing or malformed')

def _pz_self_path():
    _pz_embedded_path = globals().pop('__PYOBF_NATIVE_ARCHIVE_PATH__', None)
    if isinstance(_pz_embedded_path, str):
        try:
            if _pz_os.path.isfile(_pz_embedded_path):
                with open(_pz_embedded_path, 'rb') as _pz_handle:
                    _pz_probe = _pz_handle.read(1024 * 1024)
                if any(_pz_magic in _pz_probe for _pz_magic in _pz_magic_values):
                    return _pz_embedded_path
        except (OSError, TypeError):
            pass
        _pz_fail('embedded archive path rejected by magic probe')
    _pz_candidates = []
    for _pz_value in (_pz_sys.argv[0] if _pz_sys.argv else None, globals().get('__file__')):
        if isinstance(_pz_value, str):
            _pz_candidates.append(_pz_value)
    for _pz_candidate in _pz_candidates:
        try:
            if not _pz_os.path.isfile(_pz_candidate):
                continue
            with open(_pz_candidate, 'rb') as _pz_handle:
                _pz_probe = _pz_handle.read(1024 * 1024)
        except (OSError, TypeError):
            continue
        if any(_pz_magic in _pz_probe for _pz_magic in _pz_magic_values):
            return _pz_candidate
    _pz_fail('embedded archive path could not be resolved from argv[0]/__file__')

def _pz_read_range(_pz_path, _pz_offset, _pz_size):
    if type(_pz_offset) is not int or type(_pz_size) is not int or _pz_offset < 0 or _pz_size < 0:
        _pz_fail('native range read failed')
    try:
        with open(_pz_path, 'rb') as _pz_handle:
            _pz_handle.seek(_pz_offset)
            _pz_data = _pz_handle.read(_pz_size)
    except (OSError, ValueError):
        _pz_fail('native loader contract violated near line 3032')
    if len(_pz_data) != _pz_size:
        _pz_fail('native loader contract violated near line 3034')
    return _pz_data

def _pz_unpack(_pz_codec, _pz_data, _pz_plain_size):
    try:
        if _pz_codec == 0:
            _pz_plain = bytes(_pz_data)
        elif _pz_codec == 1:
            _pz_plain = _pz_zlib.decompress(_pz_data, wbits=-15)
        elif _pz_codec == 2:
            _pz_plain = _pz_lzma.decompress(_pz_data, format=_pz_lzma.FORMAT_XZ)
        else:
            raise ValueError()
    except Exception:
        raise ValueError() from None
    if type(_pz_plain_size) is not int or _pz_plain_size < 0 or len(_pz_plain) != _pz_plain_size:
        raise ValueError()
    return _pz_plain

def _pz_find_magic(_pz_path):
    _pz_file_size = _pz_os.path.getsize(_pz_path)
    _pz_cursor = 0
    _pz_tail = b''
    _pz_found = []
    _pz_max_magic = max(len(_pz_magic) for _pz_magic in _pz_magic_values)
    try:
        with open(_pz_path, 'rb') as _pz_handle:
            while _pz_cursor < _pz_file_size:
                _pz_chunk = _pz_handle.read(1024 * 1024)
                if not _pz_chunk:
                    break
                _pz_window = _pz_tail + _pz_chunk
                _pz_base = _pz_cursor - len(_pz_tail)
                for _pz_magic in _pz_magic_values:
                    _pz_local = _pz_window.find(_pz_magic)
                    if _pz_local >= 0:
                        _pz_found.append((_pz_base + _pz_local, _pz_magic))
                _pz_tail = _pz_window[-(_pz_max_magic - 1):]
                _pz_cursor += len(_pz_chunk)
    except (OSError, TypeError):
        _pz_fail('native loader contract violated near line 3074')
    if not _pz_found:
        _pz_fail('native loader contract violated near line 3076')
    return min(_pz_found, key=lambda _pz_item: _pz_item[0])

def _pz_prefix(_pz_path):
    _pz_magic_offset, _pz_magic = _pz_find_magic(_pz_path)
    _pz_magic_size = len(_pz_magic)
    _pz_file_size = _pz_os.path.getsize(_pz_path)
    try:
        _pz_fixed = _pz_read_range(_pz_path, _pz_magic_offset, _pz_magic_size + 8 + 16)
        _pz_version = _pz_fixed[_pz_magic_size]
        _pz_expected_target = _pz_fixed[_pz_magic_size + 1]
        _pz_expected_profile = _pz_fixed[_pz_magic_size + 2]
        _pz_flags = _pz_fixed[_pz_magic_size + 3]
        _pz_word = int.from_bytes(_pz_fixed[_pz_magic_size + 4:_pz_magic_size + 8], 'big')
        _pz_marker = _pz_fixed[_pz_magic_size + 8:_pz_magic_size + 24]
        if (
            _pz_expected_target != _pz_target or
            _pz_expected_profile != _pz_profile or _pz_flags != 0 or
            _pz_word != _pz_variant or len(_pz_marker) != 16
        ):
            raise ValueError()
        if _pz_version == 2:
            _pz_header_size = _pz_magic_size + 4 + 4 + 16 + 24 + 24 + 16 + 96
            _pz_blob = _pz_read_range(_pz_path, _pz_magic_offset, _pz_header_size)
            _pz_at = _pz_magic_size + 4 + 4 + 16
            _pz_stage0_size = int.from_bytes(_pz_blob[_pz_at:_pz_at + 8], 'big')
            _pz_at += 8
            _pz_main_size = int.from_bytes(_pz_blob[_pz_at:_pz_at + 8], 'big')
            _pz_at += 8
            _pz_sector_size = int.from_bytes(_pz_blob[_pz_at:_pz_at + 8], 'big')
            _pz_at += 8
            _pz_nonce = _pz_blob[_pz_at:_pz_at + 24]
            _pz_at += 24
            _pz_tag = _pz_blob[_pz_at:_pz_at + 16]
            _pz_at += 16
            _pz_stage0_digest = _pz_blob[_pz_at:_pz_at + 32]
            _pz_at += 32
            _pz_main_digest = _pz_blob[_pz_at:_pz_at + 32]
            _pz_at += 32
            _pz_sector_digest = _pz_blob[_pz_at:_pz_at + 32]
            _pz_at += 32
            _pz_data_offset = _pz_magic_offset + _pz_at
            if (
                _pz_version != 2 or len(_pz_nonce) != 24 or len(_pz_tag) != 16 or
                len(_pz_stage0_digest) != 32 or len(_pz_main_digest) != 32 or
                len(_pz_sector_digest) != 32 or _pz_stage0_size <= 0 or
                _pz_main_size <= 0 or _pz_sector_size <= 0
            ):
                raise ValueError()
            _pz_stage0_offset = _pz_data_offset
            _pz_main_offset = _pz_stage0_offset + _pz_stage0_size
            _pz_sector_offset = _pz_main_offset + _pz_main_size
            _pz_end = _pz_sector_offset + _pz_sector_size
            if _pz_end > _pz_file_size:
                raise ValueError()
            _pz_stage0 = _pz_read_range(_pz_path, _pz_stage0_offset, _pz_stage0_size)
            if _pz_hashlib.blake2s(_pz_stage0, digest_size=32).digest() != _pz_stage0_digest:
                raise ValueError()
            return (_pz_path, _pz_stage0, _pz_main_offset, _pz_main_size,
                    _pz_main_digest, _pz_sector_offset, _pz_sector_size,
                    _pz_nonce, _pz_tag, _pz_marker, _pz_stage0_digest,
                    None, None, _pz_sector_digest, None, None, None, None,
                    None)
        if _pz_version == 4 and _pz_magic == b'PYO_NATIVE_V4\0':
            _pz_fixed_size = _pz_struct.calcsize('>BBBBI16sHHIQ24s16s')
            _pz_v4_fixed = _pz_read_range(
                _pz_path, _pz_magic_offset + _pz_magic_size, _pz_fixed_size,
            )
            try:
                (
                    _pz_v4_version, _pz_v4_target, _pz_v4_profile,
                    _pz_v4_flags, _pz_v4_word, _pz_v4_marker,
                    _pz_section_count, _pz_descriptor_size, _pz_header_size,
                    _pz_total_size, _pz_v4_nonce, _pz_v4_tag,
                ) = _pz_struct.unpack('>BBBBI16sHHIQ24s16s', _pz_v4_fixed)
            except _pz_struct.error:
                raise ValueError()
            _pz_v4_fixed_end = _pz_magic_size + _pz_fixed_size
            _pz_descriptor_end = (
                _pz_v4_fixed_end + _pz_section_count * 96
            )
            _pz_expected_header_size = _pz_descriptor_end + 16
            if (
                _pz_v4_version != 4 or _pz_v4_target != _pz_target or
                _pz_v4_profile != _pz_profile or _pz_v4_flags != 0 or
                _pz_v4_word != _pz_variant or len(_pz_v4_marker) != 16 or
                _pz_section_count < 3 or _pz_section_count > 5 or
                _pz_descriptor_size != 96 or
                _pz_header_size != _pz_expected_header_size or
                _pz_total_size < _pz_header_size or
                _pz_total_size > _pz_file_size - _pz_magic_offset
            ):
                raise ValueError()
            _pz_header_tag = _pz_read_range(
                _pz_path, _pz_magic_offset + _pz_descriptor_end, 16,
            )
            _pz_header_key = _pz_hashlib.blake2s(
                b'pyobfuscator-native-prefix-v4-header-key\0' +
                bytes((_pz_v4_target, _pz_v4_profile)) +
                _pz_v4_word.to_bytes(4, 'big') + _pz_v4_marker,
                key=_pz_token, digest_size=32,
            ).digest()
            _pz_expected_header_tag = _pz_hashlib.blake2s(
                b'pyobfuscator-native-prefix-v4-header-tag\0' +
                _pz_read_range(
                    _pz_path, _pz_magic_offset, _pz_descriptor_end,
                ) + _pz_read_range(
                    _pz_path, _pz_magic_offset + _pz_header_size,
                    _pz_total_size - _pz_header_size,
                ),
                key=_pz_header_key, digest_size=16,
            ).digest()
            if not _pz_hmac.compare_digest(_pz_header_tag, _pz_expected_header_tag):
                raise ValueError()
            _pz_sections = []
            _pz_expected_offset = _pz_header_size
            _pz_seen = set()
            for _pz_ordinal in range(_pz_section_count):
                _pz_descriptor = _pz_read_range(
                    _pz_path,
                    _pz_magic_offset + _pz_v4_fixed_end + _pz_ordinal * 96,
                    96,
                )
                try:
                    (
                        _pz_kind, _pz_section_flags, _pz_codec, _pz_reserved,
                        _pz_stored_ordinal, _pz_offset, _pz_raw_size,
                        _pz_packed_size, _pz_raw_digest, _pz_packed_digest,
                    ) = _pz_struct.unpack('>BBBBIQQQ32s32s', _pz_descriptor)
                except _pz_struct.error:
                    raise ValueError()
                _pz_required_flags = 1 if _pz_kind in (1, 2, 3) else 0
                if (
                    _pz_kind not in (1, 2, 3, 4, 5) or
                    _pz_kind in _pz_seen or _pz_section_flags != _pz_required_flags or
                    _pz_codec not in (0, 1, 2) or _pz_reserved != 0 or
                    _pz_stored_ordinal != _pz_ordinal or
                    _pz_offset != _pz_expected_offset or
                    _pz_raw_size <= 0 or _pz_packed_size <= 0 or
                    _pz_offset < _pz_header_size or
                    _pz_packed_size > _pz_total_size - _pz_offset
                ):
                    raise ValueError()
                _pz_packed = _pz_read_range(
                    _pz_path, _pz_magic_offset + _pz_offset, _pz_packed_size,
                )
                if _pz_hashlib.blake2s(_pz_packed, digest_size=32).digest() != _pz_packed_digest:
                    raise ValueError()
                _pz_plain = _pz_unpack(_pz_codec, _pz_packed, _pz_raw_size)
                if _pz_hashlib.blake2s(_pz_plain, digest_size=32).digest() != _pz_raw_digest:
                    raise ValueError()
                _pz_sections.append((
                    _pz_kind, _pz_plain, _pz_raw_digest,
                ))
                _pz_seen.add(_pz_kind)
                _pz_expected_offset += _pz_packed_size
            _pz_canonical = tuple(
                _pz_kind for _pz_kind in (1, 2, 3, 4, 5)
                if _pz_kind in _pz_seen
            )
            if (
                tuple(_pz_item[0] for _pz_item in _pz_sections) != _pz_canonical or
                _pz_expected_offset != _pz_total_size or
                not {1, 2, 3}.issubset(_pz_seen)
            ):
                raise ValueError()
            _pz_by_kind = {_pz_item[0]: _pz_item for _pz_item in _pz_sections}
            _pz_stage0 = _pz_by_kind[1][1]
            _pz_main_cipher = _pz_by_kind[2][1]
            _pz_sector = _pz_by_kind[3][1]
            if not _pz_sector.startswith(b'PYOSECT3'):
                raise ValueError()
            _pz_aot_item = _pz_by_kind.get(4)
            _pz_cython_item = _pz_by_kind.get(5)
            if _pz_target_branch != 'android' and (
                _pz_aot_item is not None or _pz_cython_item is not None
            ):
                raise ValueError()
            return (
                _pz_path, _pz_stage0, 0, len(_pz_main_cipher),
                _pz_by_kind[2][2], 0, len(_pz_sector), _pz_v4_nonce,
                _pz_v4_tag, _pz_v4_marker, _pz_by_kind[1][2],
                _pz_main_cipher, _pz_sector, _pz_by_kind[3][2],
                None if _pz_aot_item is None else _pz_aot_item[1],
                None if _pz_cython_item is None else _pz_cython_item[1],
                None if _pz_aot_item is None else _pz_aot_item[2],
                None if _pz_cython_item is None else _pz_cython_item[2], None,
            )
        if _pz_version == 5 and _pz_magic == b'PYO_NATIVE_V5\0':
            # V5 exposes only its clear stage0 image to Python.  Stage0 owns
            # the authenticated descriptor table and every encrypted payload.
            if _pz_target_branch != 'android':
                raise ValueError()
            _pz_fixed_size = _pz_struct.calcsize('>BBBBI16sHHIQ')
            _pz_v5_fixed = _pz_read_range(
                _pz_path, _pz_magic_offset + _pz_magic_size, _pz_fixed_size,
            )
            try:
                (
                    _pz_v5_version, _pz_v5_target, _pz_v5_profile,
                    _pz_v5_flags, _pz_v5_word, _pz_v5_marker,
                    _pz_section_count, _pz_descriptor_size, _pz_header_size,
                    _pz_total_size,
                ) = _pz_struct.unpack('>BBBBI16sHHIQ', _pz_v5_fixed)
            except _pz_struct.error:
                raise ValueError()
            _pz_v5_fixed_end = _pz_magic_size + _pz_fixed_size
            _pz_descriptor_end = _pz_v5_fixed_end + _pz_section_count * 176
            _pz_expected_header_size = _pz_descriptor_end + 16
            if (
                _pz_v5_version != 5 or _pz_v5_target != _pz_target or
                _pz_v5_profile != _pz_profile or _pz_v5_flags != 0 or
                _pz_v5_word != _pz_variant or _pz_v5_marker != _pz_marker or
                _pz_section_count < 3 or _pz_section_count > 5 or
                _pz_descriptor_size != 176 or
                _pz_header_size != _pz_expected_header_size or
                _pz_total_size < _pz_header_size or
                _pz_total_size > _pz_file_size - _pz_magic_offset
            ):
                raise ValueError()
            try:
                _pz_stage0_descriptor = _pz_read_range(
                    _pz_path, _pz_magic_offset + _pz_v5_fixed_end, 176,
                )
                (
                    _pz_stage0_kind, _pz_stage0_flags, _pz_stage0_codec,
                    _pz_stage0_reserved, _pz_stage0_ordinal, _pz_stage0_offset,
                    _pz_stage0_raw_size, _pz_stage0_packed_size,
                    _pz_stage0_cipher_size, _pz_stage0_raw_digest,
                    _pz_stage0_packed_digest, _pz_stage0_cipher_digest,
                    _pz_stage0_nonce, _pz_stage0_tag,
                ) = _pz_struct.unpack(
                    '>BBBBIQQQQ32s32s32s24s16s', _pz_stage0_descriptor,
                )
            except _pz_struct.error:
                raise ValueError()
            if (
                _pz_stage0_kind != 1 or _pz_stage0_flags != 3 or
                _pz_stage0_codec != 0 or _pz_stage0_reserved != 0 or
                _pz_stage0_ordinal != 0 or
                _pz_stage0_offset != _pz_header_size or
                _pz_stage0_raw_size <= 0 or
                _pz_stage0_raw_size != _pz_stage0_packed_size or
                _pz_stage0_packed_size != _pz_stage0_cipher_size or
                _pz_stage0_offset > _pz_total_size or
                _pz_stage0_cipher_size > _pz_total_size - _pz_stage0_offset or
                _pz_stage0_raw_digest != _pz_stage0_packed_digest or
                _pz_stage0_packed_digest != _pz_stage0_cipher_digest or
                _pz_stage0_nonce != b'\0' * 24 or
                _pz_stage0_tag != b'\0' * 16
            ):
                raise ValueError()
            _pz_stage0 = _pz_read_range(
                _pz_path, _pz_magic_offset + _pz_stage0_offset,
                _pz_stage0_raw_size,
            )
            if _pz_hashlib.blake2s(_pz_stage0, digest_size=32).digest() != _pz_stage0_raw_digest:
                raise ValueError()
            return (
                _pz_path, _pz_stage0, None, None, None, None, None,
                None, None, _pz_v5_marker, _pz_stage0_raw_digest,
                None, None, None, None, None, None, None,
                _pz_magic_offset,
            )
        if _pz_version == 6 and _pz_magic == b'PYO_NATIVE_V6\0':
            # Prefix V6 is gate-owned.  Python validates only enough clear
            # bootstrap metadata to stage the gate; the native gate owns the
            # authenticated descriptor table, catalog, Sector and islands.
            if _pz_target_branch != 'android':
                raise ValueError()
            _pz_fixed_size = _pz_struct.calcsize('>BBBBI16sHHIQ')
            _pz_v6_fixed = _pz_read_range(
                _pz_path, _pz_magic_offset + _pz_magic_size, _pz_fixed_size,
            )
            try:
                (
                    _pz_v6_version, _pz_v6_target, _pz_v6_profile,
                    _pz_v6_flags, _pz_v6_word, _pz_v6_marker,
                    _pz_section_count, _pz_descriptor_size, _pz_header_size,
                    _pz_total_size,
                ) = _pz_struct.unpack('>BBBBI16sHHIQ', _pz_v6_fixed)
            except _pz_struct.error:
                raise ValueError()
            _pz_v6_fixed_end = _pz_magic_size + _pz_fixed_size
            _pz_descriptor_end = _pz_v6_fixed_end + _pz_section_count * 192
            _pz_expected_header_size = _pz_descriptor_end + 16
            if (
                _pz_v6_version != 6 or _pz_v6_target != _pz_target or
                _pz_v6_profile != _pz_profile or _pz_v6_flags != 0 or
                _pz_v6_word != _pz_variant or _pz_v6_marker != _pz_marker or
                _pz_section_count < 4 or _pz_section_count > 1024 or
                _pz_descriptor_size != 192 or
                _pz_header_size != _pz_expected_header_size or
                _pz_total_size < _pz_header_size or
                _pz_total_size > _pz_file_size - _pz_magic_offset
            ):
                raise ValueError()
            try:
                _pz_stage0_descriptor = _pz_read_range(
                    _pz_path, _pz_magic_offset + _pz_v6_fixed_end, 192,
                )
                (
                    _pz_stage0_kind, _pz_stage0_flags, _pz_stage0_codec,
                    _pz_stage0_reserved, _pz_stage0_ordinal, _pz_stage0_offset,
                    _pz_stage0_raw_size, _pz_stage0_packed_size,
                    _pz_stage0_cipher_size, _pz_stage0_raw_digest,
                    _pz_stage0_packed_digest, _pz_stage0_cipher_digest,
                    _pz_stage0_nonce, _pz_stage0_tag, _pz_stage0_island_id,
                ) = _pz_struct.unpack(
                    '>BBBBIQQQQ32s32s32s24s16s16s', _pz_stage0_descriptor,
                )
            except _pz_struct.error:
                raise ValueError()
            if (
                _pz_stage0_kind != 1 or _pz_stage0_flags != 3 or
                _pz_stage0_codec != 0 or _pz_stage0_reserved != 0 or
                _pz_stage0_ordinal != 0 or
                _pz_stage0_offset != _pz_header_size or
                _pz_stage0_raw_size <= 0 or
                _pz_stage0_raw_size != _pz_stage0_packed_size or
                _pz_stage0_packed_size != _pz_stage0_cipher_size or
                _pz_stage0_cipher_size > _pz_total_size - _pz_stage0_offset or
                _pz_stage0_raw_digest != _pz_stage0_packed_digest or
                _pz_stage0_packed_digest != _pz_stage0_cipher_digest or
                _pz_stage0_nonce != b'\0' * 24 or
                _pz_stage0_tag != b'\0' * 16 or
                _pz_stage0_island_id != b'\0' * 16
            ):
                raise ValueError()
            _pz_stage0 = _pz_read_range(
                _pz_path, _pz_magic_offset + _pz_stage0_offset,
                _pz_stage0_raw_size,
            )
            if _pz_hashlib.blake2s(_pz_stage0, digest_size=32).digest() != _pz_stage0_raw_digest:
                raise ValueError()
            return (
                _pz_path, _pz_stage0, None, None, None, None, None,
                None, None, _pz_v6_marker, _pz_stage0_raw_digest,
                None, None, None, None, None, None, None,
                None, _pz_magic_offset,
            )
        if _pz_version != 3 or _pz_magic != b'PYO_NATIVE_V3\0':
            raise ValueError()
        _pz_at = _pz_magic_size + 4 + 4 + 16
        _pz_sections = []
        for _ in range(3):
            _pz_codec = _pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 1)[0]
            _pz_at += 1
            _pz_raw_size = int.from_bytes(_pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 8), 'big')
            _pz_at += 8
            _pz_packed_size = int.from_bytes(_pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 8), 'big')
            _pz_at += 8
            _pz_raw_digest = _pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 32)
            _pz_at += 32
            _pz_packed_digest = _pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 32)
            _pz_at += 32
            if _pz_codec not in (0, 1, 2) or _pz_raw_size <= 0 or _pz_packed_size <= 0:
                raise ValueError()
            _pz_sections.append((_pz_codec, _pz_raw_size, _pz_packed_size,
                                 _pz_raw_digest, _pz_packed_digest))
        _pz_nonce = _pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 24)
        _pz_at += 24
        _pz_tag = _pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 16)
        _pz_at += 16
        _pz_header_tag = _pz_read_range(_pz_path, _pz_magic_offset + _pz_at, 16)
        _pz_header_tag_offset = _pz_at
        _pz_at += 16
        _pz_data_offset = _pz_magic_offset + _pz_at
        _pz_ranges = []
        _pz_cursor = _pz_data_offset
        for _pz_codec, _pz_raw_size, _pz_packed_size, _pz_raw_digest, _pz_packed_digest in _pz_sections:
            _pz_end = _pz_cursor + _pz_packed_size
            if _pz_end > _pz_file_size:
                raise ValueError()
            _pz_ranges.append((_pz_cursor, _pz_end))
            _pz_cursor = _pz_end
        _pz_payload = b''.join(_pz_read_range(_pz_path, _pz_start, _pz_end - _pz_start)
                               for _pz_start, _pz_end in _pz_ranges)
        _pz_header = _pz_read_range(_pz_path, _pz_magic_offset, _pz_header_tag_offset)
        _pz_header_key = _pz_hashlib.blake2s(
            b'pyobfuscator-native-prefix-v3-header-key\0' +
            bytes((_pz_target, _pz_profile)) + _pz_variant.to_bytes(4, 'big') + _pz_marker,
            key=_pz_token, digest_size=32,
        ).digest()
        _pz_expected_header_tag = _pz_hashlib.blake2s(
            b'pyobfuscator-native-prefix-v3-header-tag\0' + _pz_header + _pz_payload,
            key=_pz_header_key, digest_size=16,
        ).digest()
        if not _pz_hmac.compare_digest(_pz_header_tag, _pz_expected_header_tag):
            raise ValueError()
        _pz_raw = []
        for (_pz_codec, _pz_raw_size, _pz_packed_size, _pz_raw_digest, _pz_packed_digest), (_pz_start, _pz_end) in zip(_pz_sections, _pz_ranges):
            _pz_packed = _pz_read_range(_pz_path, _pz_start, _pz_end - _pz_start)
            if _pz_hashlib.blake2s(_pz_packed, digest_size=32).digest() != _pz_packed_digest:
                raise ValueError()
            _pz_plain = _pz_unpack(_pz_codec, _pz_packed, _pz_raw_size)
            if _pz_hashlib.blake2s(_pz_plain, digest_size=32).digest() != _pz_raw_digest:
                raise ValueError()
            _pz_raw.append(_pz_plain)
        _pz_main_digest = _pz_hashlib.blake2s(_pz_raw[1], digest_size=32).digest()
        _pz_sector_digest = _pz_hashlib.blake2s(_pz_raw[2], digest_size=32).digest()
        return (_pz_path, _pz_raw[0], 0, len(_pz_raw[1]),
                _pz_main_digest,
                0, len(_pz_raw[2]), _pz_nonce, _pz_tag, _pz_marker,
                _pz_hashlib.blake2s(_pz_raw[0], digest_size=32).digest(),
                _pz_raw[1], _pz_raw[2], _pz_sector_digest,
                None, None, None, None, None)
    except (IndexError, TypeError, ValueError, _pz_struct.error, OSError):
        _pz_fail('native loader contract violated near line 3484')

_pz_prefix_info = _pz_prefix(_pz_self_path())
if len(_pz_prefix_info) == 19:
    _pz_prefix_info = _pz_prefix_info + (None,)
if len(_pz_prefix_info) != 20:
    _pz_fail('native loader contract violated near line 3490')
_pz_source_path, _pz_stage0, _pz_main_offset, _pz_main_size, _pz_main_digest, _pz_sector_offset, _pz_sector_size, _pz_nonce, _pz_tag, _pz_marker, _pz_stage0_digest, _pz_main_raw, _pz_sector_raw, _pz_sector_digest, _pz_aot_raw, _pz_cython_raw, _pz_aot_digest, _pz_cython_digest, _pz_v5_prefix_offset, _pz_v6_prefix_offset = _pz_prefix_info
_pz_is_prefix_v5 = _pz_v5_prefix_offset is not None
_pz_is_prefix_v6 = _pz_v6_prefix_offset is not None
_pz_is_gate_owned_prefix = _pz_is_prefix_v5 or _pz_is_prefix_v6
if _pz_target_branch == 'android':
    _pz_cache_root = _pz_os.environ.get('PBOZ_NATIVE_CACHE')
    try:
        if _pz_cache_root:
            _pz_os.makedirs(_pz_cache_root, exist_ok=True)
            _pz_cache = _pz_tempfile.mkdtemp(prefix='pyo-native-', dir=_pz_cache_root)
        else:
            _pz_cache = _pz_tempfile.mkdtemp(prefix='pyo-native-')
    except Exception:
        _pz_fail('native cache directory is unavailable')
else:
    _pz_cache = _pz_tempfile.mkdtemp(prefix='pyo-native-')
_pz_stage0_path = _pz_os.path.join(_pz_cache, _pz_stage0_name)
_pz_reader_path = None
_pz_main_input_path = None
_pz_sector_input_path = None
_pz_aot_path = None
_pz_cython_path = None
_pz_aot_size = 0
_pz_cython_size = 0
_pz_cython_island_modules = {}
if not _pz_is_gate_owned_prefix:
    _pz_reader_path = _pz_os.path.join(_pz_cache, _pz_reader_name)
    _pz_main_input_path = _pz_os.path.join(_pz_cache, 'pyo-main-reader.bin')
    _pz_sector_input_path = _pz_os.path.join(_pz_cache, 'pyo-sector-graph.bin')

def _pz_cleanup():
    _pz_modules = globals().get('_pz_cython_island_modules')
    if isinstance(_pz_modules, dict):
        for _pz_name, _pz_module in tuple(_pz_modules.items()):
            if _pz_sys.modules.get(_pz_name) is _pz_module:
                try:
                    del _pz_sys.modules[_pz_name]
                except Exception:
                    pass
        _pz_modules.clear()
    _pz_context = globals().get('_pz_gate_context')
    _pz_gate_object = globals().get('_pz_gate')
    if _pz_context is not None and _pz_gate_object is not None:
        try:
            _pz_gate_object.pyo_android_gate_close(_pz_context)
        except Exception:
            pass
        globals()['_pz_gate_context'] = None
    _pz_directory = globals().get('_pz_cache')
    if not isinstance(_pz_directory, str):
        return
    try:
        _pz_shutil.rmtree(_pz_directory, ignore_errors=True)
    except Exception:
        pass

_pz_atexit.register(_pz_cleanup)

def _pz_store(_pz_path, _pz_data, _pz_expected=None, _pz_expected_size=None, _pz_mode=None):
    _pz_temporary = _pz_path + '.tmp'
    try:
        if not isinstance(_pz_data, bytes) or (
            _pz_expected_size is not None and len(_pz_data) != _pz_expected_size
        ):
            _pz_fail('native loader contract violated near line 3555')
        with open(_pz_temporary, 'wb') as _pz_handle:
            _pz_handle.write(_pz_data)
            _pz_handle.flush()
            _pz_os.fsync(_pz_handle.fileno())
        if _pz_mode is not None:
            _pz_os.chmod(_pz_temporary, _pz_mode)
        _pz_os.replace(_pz_temporary, _pz_path)
        if _pz_expected is not None:
            with open(_pz_path, 'rb') as _pz_handle:
                _pz_stored = _pz_handle.read()
            if (
                (_pz_expected_size is not None and len(_pz_stored) != _pz_expected_size) or
                _pz_hashlib.blake2s(_pz_stored, digest_size=32).digest() != _pz_expected
            ):
                _pz_fail('staging the native payload failed')
    except RuntimeError:
        raise
    except Exception:
        _pz_fail('native loader contract violated near line 3574')

def _pz_legacy_staged_file_digest(_pz_path):
    try:
        if not _pz_os.path.isfile(_pz_path):
            _pz_fail('native loader contract violated near line 3579')
        _pz_mode = _pz_os.stat(_pz_path).st_mode & 0o777
        if _pz_mode != 0o500:
            _pz_fail('native loader contract violated near line 3582')
        _pz_size = 0
        _pz_state = _pz_hashlib.blake2s(digest_size=32)
        with open(_pz_path, 'rb') as _pz_handle:
            while True:
                _pz_chunk = _pz_handle.read(64 * 1024)
                if not _pz_chunk:
                    break
                _pz_state.update(_pz_chunk)
                _pz_size += len(_pz_chunk)
        if _pz_size <= 0 or _pz_size != _pz_os.path.getsize(_pz_path):
            _pz_fail('native loader contract violated near line 3593')
        return _pz_size, _pz_state.digest()
    except RuntimeError:
        raise
    except Exception:
        _pz_fail('native loader contract violated near line 3598')

def _pz_legacy_validate_staged_payload(_pz_path, _pz_expected, _pz_expected_size, _pz_kind):
    try:
        _pz_size, _pz_digest = _pz_legacy_staged_file_digest(_pz_path)
        _pz_stored = _pz_read_range(_pz_path, 0, _pz_size)
        if (
            _pz_size != _pz_expected_size or _pz_digest != _pz_expected or
            not _pz_is_android_elf(_pz_stored, _pz_kind)
        ):
            _pz_fail('native range read failed')
    except RuntimeError:
        raise
    except Exception:
        _pz_fail('native loader contract violated near line 3612')

def _pz_android_slice(_pz_data, _pz_offset, _pz_size):
    if type(_pz_offset) is not int or type(_pz_size) is not int:
        return None
    if _pz_offset < 0 or _pz_size < 0 or _pz_offset > len(_pz_data):
        return None
    if _pz_size > len(_pz_data) - _pz_offset:
        return None
    return _pz_data[_pz_offset:_pz_offset + _pz_size]

def _pz_android_cstring(_pz_data, _pz_offset):
    if type(_pz_offset) is not int or _pz_offset < 0 or _pz_offset >= len(_pz_data):
        return None
    _pz_end = _pz_data.find(b'\0', _pz_offset)
    if _pz_end < 0:
        return None
    try:
        return _pz_data[_pz_offset:_pz_end].decode('ascii')
    except (UnicodeDecodeError, ValueError):
        return None

def _pz_android_aot_export_whitelist():
    return (
        'pyo_android_aot_abi',
        'pyo_android_aot_close',
        'pyo_android_aot_execute_bound',
        'pyo_android_aot_free',
        'pyo_android_aot_open',
        'pyo_android_aot_variant',
    )

def _pz_android_cython_export_whitelist(_pz_init_symbol):
    if (not isinstance(_pz_init_symbol, str) or
            not _pz_init_symbol.startswith('PyInit_')):
        return False
    _pz_suffix = _pz_init_symbol[7:]
    if not _pz_suffix or not (
        _pz_suffix[0].isalpha() or _pz_suffix[0] == '_'
    ):
        return False
    if not all(_pz_char.isalnum() or _pz_char == '_' for _pz_char in _pz_suffix):
        return False
    return tuple(sorted((
        _pz_init_symbol,
        'pyo_cython_abi',
        'pyo_cython_close',
        'pyo_cython_execute_bound',
        'pyo_cython_free',
        'pyo_cython_open',
        'pyo_cython_variant',
    )))

def _pz_android_elf_exports(_pz_data, _pz_kind):
    _pz_header = _pz_android_slice(_pz_data, 0, 64)
    if _pz_header is None:
        return None
    _pz_program_offset = int.from_bytes(_pz_header[32:40], 'little')
    _pz_program_count = int.from_bytes(_pz_header[56:58], 'little')
    _pz_section_offset = int.from_bytes(_pz_header[40:48], 'little')
    _pz_section_count = int.from_bytes(_pz_header[60:62], 'little')
    _pz_section_name_index = int.from_bytes(_pz_header[62:64], 'little')
    _pz_programs = _pz_android_slice(
        _pz_data, _pz_program_offset, _pz_program_count * 56,
    )
    _pz_sections_data = _pz_android_slice(
        _pz_data, _pz_section_offset, _pz_section_count * 64,
    )
    if (
        _pz_programs is None or _pz_sections_data is None or
        not _pz_section_count or _pz_section_name_index >= _pz_section_count
    ):
        return None
    _pz_sections = []
    for _pz_index in range(_pz_section_count):
        _pz_start = _pz_index * 64
        try:
            _pz_sections.append(_pz_struct.unpack(
                '<IIQQQQIIQQ', _pz_sections_data[_pz_start:_pz_start + 64],
            ))
        except _pz_struct.error:
            return None
    _pz_name_section = _pz_sections[_pz_section_name_index]
    _pz_names = _pz_android_slice(
        _pz_data, _pz_name_section[4], _pz_name_section[5],
    )
    if _pz_names is None:
        return None
    _pz_section_names = []
    for _pz_section in _pz_sections:
        _pz_name = _pz_android_cstring(_pz_names, _pz_section[0]) if _pz_section[0] else ''
        if _pz_name is None:
            return None
        _pz_section_names.append(_pz_name)

    _pz_has_relro = False
    _pz_has_nx_stack = False
    for _pz_index in range(_pz_program_count):
        _pz_start = _pz_index * 56
        try:
            _pz_program_type, _pz_program_flags, _pz_file_offset, _, _, _pz_file_size, _, _ = _pz_struct.unpack(
                '<IIQQQQQQ', _pz_programs[_pz_start:_pz_start + 56],
            )
        except _pz_struct.error:
            return None
        if _pz_android_slice(_pz_data, _pz_file_offset, _pz_file_size) is None:
            return None
        if _pz_program_type == 0x6474E552:
            _pz_has_relro = True
        elif _pz_program_type == 0x6474E551 and not (_pz_program_flags & 1):
            _pz_has_nx_stack = True
    if not _pz_has_relro or not _pz_has_nx_stack:
        return None

    _pz_note_index = _pz_section_names.index('.note.pyobf.aot') if '.note.pyobf.aot' in _pz_section_names else -1
    if _pz_note_index < 0:
        return None
    _pz_note_section = _pz_sections[_pz_note_index]
    _pz_note = _pz_android_slice(_pz_data, _pz_note_section[4], _pz_note_section[5])
    if _pz_kind == 'aot':
        _pz_note_magic = b'PYOAOT1\0'
    elif _pz_kind == 'cython':
        _pz_note_magic = b'PYOCY1\0'
    else:
        return None
    _pz_note_magic_end = len(_pz_note_magic)
    if (
        _pz_note is None or len(_pz_note) != _pz_note_magic_end + 2 + 32 or
        not _pz_note.startswith(_pz_note_magic) or
        int.from_bytes(
            _pz_note[_pz_note_magic_end:_pz_note_magic_end + 2], 'big',
        ) != 24 or
        not any(_pz_note[_pz_note_magic_end + 2:])
    ):
        return None

    _pz_dynamic_found = False
    _pz_bind_now = False
    _pz_dynstr = None
    _pz_dynsym = []
    for _pz_section in _pz_sections:
        if _pz_section[1] == 6:
            _pz_dynamic_found = True
            if _pz_section[6] >= _pz_section_count:
                return None
            _pz_dynstr_section = _pz_sections[_pz_section[6]]
            _pz_dynstr = _pz_android_slice(
                _pz_data, _pz_dynstr_section[4], _pz_dynstr_section[5],
            )
            _pz_dynamic = _pz_android_slice(
                _pz_data, _pz_section[4], _pz_section[5],
            )
            if _pz_dynstr is None or _pz_dynamic is None or len(_pz_dynamic) % 16:
                return None
            for _pz_at in range(0, len(_pz_dynamic), 16):
                try:
                    _pz_tag, _pz_value = _pz_struct.unpack(
                        '<qQ', _pz_dynamic[_pz_at:_pz_at + 16],
                    )
                except _pz_struct.error:
                    return None
                if _pz_tag == 24 or (_pz_tag == 30 and (_pz_value & 8)) or (
                    _pz_tag == 0x6FFFFFFB and (_pz_value & 1)
                ):
                    _pz_bind_now = True
    if not _pz_dynamic_found or not _pz_bind_now:
        return None
    for _pz_section in _pz_sections:
        if _pz_section[1] != 11:
            continue
        if _pz_section[6] >= _pz_section_count:
            return None
        _pz_strings_section = _pz_sections[_pz_section[6]]
        _pz_strings = _pz_android_slice(
            _pz_data, _pz_strings_section[4], _pz_strings_section[5],
        )
        _pz_symbols = _pz_android_slice(
            _pz_data, _pz_section[4], _pz_section[5],
        )
        if _pz_strings is None or _pz_symbols is None or len(_pz_symbols) % 24:
            return None
        for _pz_at in range(0, len(_pz_symbols), 24):
            try:
                _pz_name_offset, _pz_info, _, _pz_section_index, _, _ = _pz_struct.unpack(
                    '<IBBHQQ', _pz_symbols[_pz_at:_pz_at + 24],
                )
            except _pz_struct.error:
                return None
            if _pz_name_offset and _pz_section_index and (_pz_info >> 4) in (1, 2):
                _pz_name = _pz_android_cstring(_pz_strings, _pz_name_offset)
                if _pz_name is None:
                    return None
                _pz_dynsym.append(_pz_name)
    if not _pz_dynsym:
        return None
    _pz_exports = tuple(sorted(set(_pz_dynsym)))
    if len(_pz_exports) != len(_pz_dynsym):
        return None
    if _pz_kind == 'aot':
        return _pz_exports if _pz_exports == _pz_android_aot_export_whitelist() else None
    if _pz_kind == 'cython':
        _pz_expected_exports = _pz_android_cython_export_whitelist(
            _pz_cython_init_symbol,
        )
        return _pz_exports if (
            _pz_expected_exports is not False and
            _pz_exports == _pz_expected_exports
        ) else None
    return None

def _pz_is_android_elf(_pz_data, _pz_kind=None):
    if not isinstance(_pz_data, bytes) or len(_pz_data) < 64:
        return False
    _pz_expected_machine = 183 if _pz_target == 2 else (62 if _pz_target == 3 else None)
    if (
        _pz_data[:4] != b'\x7fELF' or _pz_data[4] != 2 or
        _pz_data[5] != 1 or _pz_data[6] != 1 or
        int.from_bytes(_pz_data[16:18], 'little') != 3 or
        int.from_bytes(_pz_data[18:20], 'little') != _pz_expected_machine or
        int.from_bytes(_pz_data[20:24], 'little') != 1 or
        int.from_bytes(_pz_data[52:54], 'little') != 64 or
        int.from_bytes(_pz_data[54:56], 'little') != 56 or
        int.from_bytes(_pz_data[56:58], 'little') <= 0 or
        int.from_bytes(_pz_data[58:60], 'little') != 64 or
        int.from_bytes(_pz_data[60:62], 'little') <= 0
    ):
        return False
    _pz_program_offset = int.from_bytes(_pz_data[32:40], 'little')
    _pz_program_count = int.from_bytes(_pz_data[56:58], 'little')
    if (
        _pz_program_offset < 64 or
        _pz_program_count * 56 > len(_pz_data) - _pz_program_offset
    ):
        return False
    if _pz_kind is None:
        return True
    # _pz_target is the authenticated numeric target identifier.  The ELF
    # header above enforces the selected Android machine/API-24 contract.
    if _pz_target_branch != 'android':
        return False
    try:
        return _pz_android_elf_exports(_pz_data, _pz_kind) is not None
    except (IndexError, TypeError, ValueError, _pz_struct.error):
        return False

_pz_store(_pz_stage0_path, _pz_stage0, _pz_stage0_digest, len(_pz_stage0))
if not _pz_is_gate_owned_prefix:
    if _pz_main_raw is not None or _pz_sector_raw is not None:
        if _pz_main_raw is None or _pz_sector_raw is None:
            _pz_fail('native loader contract violated near line 3861')
        _pz_store(_pz_main_input_path, _pz_main_raw, _pz_main_digest, len(_pz_main_raw))
        _pz_store(_pz_sector_input_path, _pz_sector_raw, _pz_sector_digest, len(_pz_sector_raw))
        _pz_main_source_path = _pz_main_input_path
        _pz_main_offset = 0
        _pz_sector_source_path = _pz_sector_input_path
        _pz_sector_offset = 0
    else:
        _pz_main_source_path = _pz_source_path
        _pz_sector_source_path = _pz_source_path

    if _pz_aot_raw is not None:
        if not _pz_is_android_elf(_pz_aot_raw, 'aot'):
            _pz_fail('payload is not a usable android ELF')
        _pz_aot_path = _pz_os.path.join(_pz_cache, 'pyo-aot.so')
        _pz_store(
            _pz_aot_path, _pz_aot_raw, _pz_aot_digest, len(_pz_aot_raw), 0o500,
        )
        _pz_legacy_validate_staged_payload(
            _pz_aot_path, _pz_aot_digest, len(_pz_aot_raw), 'aot',
        )
        _pz_aot_size = len(_pz_aot_raw)
    if _pz_cython_raw is not None:
        if not _pz_is_android_elf(_pz_cython_raw, 'cython'):
            _pz_fail('payload is not a usable android ELF')
        _pz_cython_path = _pz_os.path.join(_pz_cache, 'pyo-cython.so')
        _pz_store(
            _pz_cython_path, _pz_cython_raw, _pz_cython_digest, len(_pz_cython_raw), 0o500,
        )
        _pz_legacy_validate_staged_payload(
            _pz_cython_path, _pz_cython_digest, len(_pz_cython_raw), 'cython',
        )
        _pz_cython_size = len(_pz_cython_raw)

if _pz_target_branch == 'win':
    if (_pz_sys.version_info[:2] < (3, 9) or _pz_sys.platform != 'win32' or
            getattr(_pz_sys.implementation, 'name', '') != 'cpython' or
            _pz_struct.calcsize('P') != 8):
        raise RuntimeError('native target requires Windows CPython 3.9+')
    try:
        _pz_gate_spec = _pz_util.spec_from_file_location('pyo_gate', _pz_stage0_path)
        if _pz_gate_spec is None or _pz_gate_spec.loader is None:
            _pz_fail('pyo_gate module spec is unavailable')
        _pz_gate = _pz_util.module_from_spec(_pz_gate_spec)
        _pz_sys.modules['pyo_gate'] = _pz_gate
        _pz_gate_spec.loader.exec_module(_pz_gate)
        if _pz_gate.variant() != _pz_variant or _pz_gate.abi() != 0x00010004:
            _pz_fail('pyo_gate module spec is unavailable')
        _pz_gate.unlock_file(
            _pz_main_source_path, _pz_main_offset, _pz_main_size, _pz_reader_path,
            _pz_nonce, _pz_tag, _pz_token, _pz_marker,
            _pz_target, _pz_profile, _pz_variant, _pz_main_digest,
        )
    except RuntimeError:
        raise
    except Exception:
        _pz_fail('native loader contract violated near line 3917')
    try:
        _pz_reader_spec = _pz_util.spec_from_file_location('pyo_sector', _pz_reader_path)
        if _pz_reader_spec is None or _pz_reader_spec.loader is None:
            _pz_fail('pyo_sector module spec is unavailable')
        _pz_reader_module = _pz_util.module_from_spec(_pz_reader_spec)
        _pz_sys.modules['pyo_sector'] = _pz_reader_module
        _pz_reader_spec.loader.exec_module(_pz_reader_module)
        if _pz_reader_module.variant() != _pz_variant or _pz_reader_module.abi() != 0x00030003:
            _pz_fail('pyo_sector module spec is unavailable')
        _pz_reader = _pz_reader_module.open_file(
            _pz_sector_source_path, _pz_sector_offset, _pz_sector_size,
            _pz_token, _pz_target, _pz_profile,
        )
    except RuntimeError:
        raise
    except Exception:
        _pz_fail('native loader contract violated near line 3934')
else:
    _pz_python_elf_machine_detail = None

    def _pz_python_elf_machine():
        # platform.machine() may be translated by an Android compatibility
        # layer.  The interpreter ELF header is the binding fact for native
        # payload selection (EM_AARCH64=183, EM_X86_64=62).
        global _pz_python_elf_machine_detail
        try:
            _pz_path = _pz_os.path.realpath(_pz_sys.executable)
            with open(_pz_path, 'rb') as _pz_handle:
                _pz_header = _pz_handle.read(20)
            if len(_pz_header) < 20 or _pz_header[:4] != b'\x7fELF':
                _pz_python_elf_machine_detail = (
                    _pz_sys.executable, _pz_path, len(_pz_header), _pz_header[:4])
                return None
            if _pz_header[4] != 2 or _pz_header[5] != 1:
                _pz_python_elf_machine_detail = (
                    _pz_sys.executable, _pz_path, _pz_header[4], _pz_header[5])
                return None
            _pz_python_elf_machine_detail = (_pz_sys.executable, _pz_path, 'elf')
            return _pz_struct.unpack_from('<H', _pz_header, 18)[0]
        except (OSError, TypeError, ValueError, IndexError) as _pz_exc:
            _pz_python_elf_machine_detail = (
                _pz_sys.executable, repr(_pz_exc))
            return None

    _pz_expected_machine = 183 if _pz_target == 2 else (62 if _pz_target == 3 else None)
    if (_pz_sys.version_info[:2] < (3, 9) or
            getattr(_pz_sys.implementation, 'name', '') != 'cpython' or
            _pz_python_elf_machine() != _pz_expected_machine):
        _pz_fail(
            'interpreter does not match the native payload target '
            '(python {}.{}, impl={!r}, target={!r}, elf_machine={!r}, expected={!r}, '
            'executable={!r}, probe={!r})'.format(
                _pz_sys.version_info[0], _pz_sys.version_info[1],
                getattr(_pz_sys.implementation, 'name', ''), _pz_target,
                _pz_python_elf_machine(), _pz_expected_machine,
                _pz_sys.executable, _pz_python_elf_machine_detail,
            )
        )
    try:
        import ctypes as _pz_ctypes
        _pz_gate = _pz_ctypes.CDLL(_pz_stage0_path)
        _pz_gate_py = _pz_ctypes.PyDLL(_pz_stage0_path)
        if (not hasattr(_pz_gate, 'pyo_android_stage0_variant') or
                not hasattr(_pz_gate, 'pyo_android_stage0_abi') or
                not hasattr(_pz_gate, 'pyo_android_gate_read') or
                not hasattr(_pz_gate, 'pyo_android_gate_exists') or
                not hasattr(_pz_gate, 'pyo_android_gate_children') or
                not hasattr(_pz_gate, 'pyo_android_gate_execute') or
                not hasattr(_pz_gate, 'pyo_android_gate_issue_lease') or
                not hasattr(_pz_gate, 'pyo_android_gate_execute_bound') or
                not hasattr(_pz_gate, 'pyo_android_gate_execute_aot_bound') or
                (_pz_cython_raw is not None and
                 not hasattr(_pz_gate_py, 'pyo_android_gate_execute_cython_bound')) or
                (_pz_is_prefix_v6 and
                 not hasattr(_pz_gate, 'pyo_android_gate_execute_vm_bound')) or
                not hasattr(_pz_gate, 'pyo_android_gate_free') or
                not hasattr(_pz_gate_py, 'pyo_android_gate_close')):
            _pz_fail('native gate is missing a required entry point')
        if _pz_is_prefix_v6:
            if (not hasattr(_pz_gate_py, 'pyo_android_gate_open_v6_prefix') or
                    (_pz_cython_raw is not None and
                     (not hasattr(_pz_gate_py, 'pyo_android_gate_prepare_cython_import') or
                      not hasattr(_pz_gate_py, 'pyo_android_gate_bind_cython_import') or
                      not hasattr(_pz_gate_py, 'pyo_android_gate_abort_cython_import')))):
                _pz_fail('native gate symbol set is incomplete')
        elif _pz_is_prefix_v5:
            if not hasattr(_pz_gate_py, 'pyo_android_gate_open_v5_prefix'):
                _pz_fail('native gate symbol set is incomplete')
        else:
            if (not hasattr(_pz_gate, 'pyo_android_stage0_unlock_file') or
                    not hasattr(_pz_gate, 'pyo_android_gate_open')):
                _pz_fail('native gate symbol set is incomplete')
        _pz_gate.pyo_android_stage0_variant.restype = _pz_ctypes.c_uint32
        _pz_gate.pyo_android_stage0_abi.restype = _pz_ctypes.c_uint32
        _pz_gate_abi = _pz_gate.pyo_android_stage0_abi()
        if (
                _pz_gate.pyo_android_stage0_variant() != _pz_variant or
                (_pz_gate_abi not in (0x0001000A,) if _pz_is_prefix_v6 else False) or
                (_pz_gate_abi not in (0x00010007, 0x00010008, 0x00010009) if _pz_v5_prefix_offset is not None else False) or
                (_pz_gate_abi not in (0x00010004, 0x00010005)
                 if not _pz_is_gate_owned_prefix else False)
        ):
            _pz_fail(
                'native gate variant/abi mismatch '
                '(variant={!r} expected={!r}, abi={!r})'.format(
                    _pz_gate.pyo_android_stage0_variant(), _pz_variant, _pz_gate_abi,
                )
            )
        _pz_token_buf = _pz_ctypes.create_string_buffer(_pz_token)
        if _pz_is_prefix_v6:
            _pz_gate_py.pyo_android_gate_open_v6_prefix.argtypes = [
                _pz_ctypes.c_char_p, _pz_ctypes.c_uint64,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p,
                _pz_ctypes.c_ubyte, _pz_ctypes.c_ubyte,
                _pz_ctypes.c_uint32, _pz_ctypes.c_uint32,
                _pz_ctypes.POINTER(_pz_ctypes.c_void_p),
            ]
            _pz_gate_py.pyo_android_gate_open_v6_prefix.restype = _pz_ctypes.c_int
            _pz_gate_context = _pz_ctypes.c_void_p()
            if _pz_gate_py.pyo_android_gate_open_v6_prefix(
                _pz_os.fsencode(_pz_source_path), _pz_v6_prefix_offset,
                _pz_os.fsencode(_pz_cache),
                _pz_ctypes.cast(_pz_token_buf, _pz_ctypes.c_void_p),
                _pz_target, _pz_profile, _pz_variant, _pz_aot_guard_mode,
                _pz_ctypes.byref(_pz_gate_context),
            ) != 0 or not _pz_gate_context.value:
                _pz_fail('native gate v6 prefix open failed')
        elif _pz_is_prefix_v5:
            if (
                _pz_aot_manifest_digest is not None and
                (type(_pz_aot_manifest_digest) is not bytes or
                 len(_pz_aot_manifest_digest) != 32)
            ):
                _pz_fail('native loader contract violated near line 4051')
            if (
                _pz_cython_manifest_digest is not None and
                (type(_pz_cython_manifest_digest) is not bytes or
                 len(_pz_cython_manifest_digest) != 32 or
                 type(_pz_cython_init_symbol) is not str or
                 not _pz_cython_init_symbol.isascii() or
                 not _pz_cython_init_symbol.startswith('PyInit_') or
                 not _pz_cython_init_symbol[7:] or
                 not _pz_cython_init_symbol[7:].isidentifier())
            ):
                _pz_fail('native loader contract violated near line 4062')
            _pz_gate_py.pyo_android_gate_open_v5_prefix.argtypes = [
                _pz_ctypes.c_char_p, _pz_ctypes.c_uint64,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p,
                _pz_ctypes.c_ubyte, _pz_ctypes.c_ubyte,
                _pz_ctypes.c_uint32, _pz_ctypes.c_uint32,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p,
                _pz_ctypes.c_void_p,
                _pz_ctypes.POINTER(_pz_ctypes.c_void_p),
            ]
            _pz_gate_py.pyo_android_gate_open_v5_prefix.restype = _pz_ctypes.c_int
            _pz_aot_manifest_buf = (
                _pz_ctypes.create_string_buffer(_pz_aot_manifest_digest)
                if _pz_aot_manifest_digest is not None else None
            )
            _pz_cython_manifest_buf = (
                _pz_ctypes.create_string_buffer(_pz_cython_manifest_digest)
                if _pz_cython_manifest_digest is not None else None
            )
            _pz_cython_init_bytes = (
                _pz_cython_init_symbol.encode('ascii')
                if _pz_cython_manifest_buf is not None else None
            )
            _pz_gate_context = _pz_ctypes.c_void_p()
            if _pz_gate_py.pyo_android_gate_open_v5_prefix(
                _pz_os.fsencode(_pz_source_path), _pz_v5_prefix_offset,
                _pz_os.fsencode(_pz_cache),
                _pz_ctypes.cast(_pz_token_buf, _pz_ctypes.c_void_p),
                _pz_target, _pz_profile, _pz_variant, _pz_aot_guard_mode,
                _pz_cython_init_bytes,
                None if _pz_aot_manifest_buf is None else _pz_ctypes.cast(_pz_aot_manifest_buf, _pz_ctypes.c_void_p),
                None if _pz_cython_manifest_buf is None else _pz_ctypes.cast(_pz_cython_manifest_buf, _pz_ctypes.c_void_p),
                _pz_ctypes.byref(_pz_gate_context),
            ) != 0 or not _pz_gate_context.value:
                _pz_fail('native gate v5 prefix open failed')
        else:
            _pz_marker_buf = _pz_ctypes.create_string_buffer(_pz_marker)
            _pz_nonce_buf = _pz_ctypes.create_string_buffer(_pz_nonce)
            _pz_tag_buf = _pz_ctypes.create_string_buffer(_pz_tag)
            _pz_gate.pyo_android_stage0_unlock_file.argtypes = [
                _pz_ctypes.c_char_p, _pz_ctypes.c_uint64, _pz_ctypes.c_uint64,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p, _pz_ctypes.c_void_p,
                _pz_ctypes.c_void_p, _pz_ctypes.c_ubyte, _pz_ctypes.c_ubyte,
                _pz_ctypes.c_void_p, _pz_ctypes.c_uint32, _pz_ctypes.c_void_p,
            ]
            _pz_digest_buf = _pz_ctypes.create_string_buffer(_pz_main_digest)
            _pz_source_path_bytes = _pz_os.fsencode(_pz_main_source_path)
            _pz_reader_path_bytes = _pz_os.fsencode(_pz_reader_path)
            if _pz_gate.pyo_android_stage0_unlock_file(
                _pz_source_path_bytes, _pz_main_offset, _pz_main_size,
                _pz_reader_path_bytes,
                _pz_ctypes.cast(_pz_nonce_buf, _pz_ctypes.c_void_p),
                _pz_ctypes.cast(_pz_tag_buf, _pz_ctypes.c_void_p),
                _pz_ctypes.cast(_pz_token_buf, _pz_ctypes.c_void_p),
                _pz_target, _pz_profile,
                _pz_ctypes.cast(_pz_marker_buf, _pz_ctypes.c_void_p),
                _pz_variant,
                _pz_ctypes.cast(_pz_digest_buf, _pz_ctypes.c_void_p),
            ) != 0:
                _pz_fail('native gate legacy unlock failed')
            try:
                _pz_reader_size, _pz_reader_digest = _pz_legacy_staged_file_digest(_pz_reader_path)
                _pz_reader_raw = _pz_read_range(_pz_reader_path, 0, _pz_reader_size)
            except Exception:
                _pz_fail('native range read failed')
            if not _pz_is_android_elf(_pz_reader_raw):
                _pz_fail('payload is not a usable android ELF')
            _pz_legacy_validate_staged_payload(
                _pz_reader_path, _pz_reader_digest, _pz_reader_size, None,
            )
            del _pz_reader_raw
            _pz_gate_py.pyo_android_gate_open.argtypes = [
                _pz_ctypes.c_char_p,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p, _pz_ctypes.c_uint64,
                _pz_ctypes.c_char_p, _pz_ctypes.c_uint64, _pz_ctypes.c_uint64,
                _pz_ctypes.c_void_p,
                _pz_ctypes.c_void_p, _pz_ctypes.c_ubyte, _pz_ctypes.c_ubyte,
                _pz_ctypes.c_uint32,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p, _pz_ctypes.c_void_p,
                _pz_ctypes.c_uint64, _pz_ctypes.c_uint32,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p, _pz_ctypes.c_uint64,
                _pz_ctypes.c_char_p, _pz_ctypes.c_void_p,
                _pz_ctypes.POINTER(_pz_ctypes.c_void_p),
            ]
            _pz_gate_py.pyo_android_gate_open.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_read.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_ubyte, _pz_ctypes.c_void_p,
            _pz_ctypes.c_size_t, _pz_ctypes.POINTER(_pz_ctypes.c_void_p),
            _pz_ctypes.POINTER(_pz_ctypes.c_size_t), _pz_ctypes.POINTER(_pz_ctypes.c_ubyte),
        ]
        _pz_gate.pyo_android_gate_read.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_exists.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_ubyte, _pz_ctypes.c_void_p,
            _pz_ctypes.c_size_t, _pz_ctypes.POINTER(_pz_ctypes.c_ubyte),
        ]
        _pz_gate.pyo_android_gate_exists.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_children.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_ubyte, _pz_ctypes.c_void_p,
            _pz_ctypes.c_size_t, _pz_ctypes.POINTER(_pz_ctypes.c_void_p),
            _pz_ctypes.POINTER(_pz_ctypes.c_size_t),
        ]
        _pz_gate.pyo_android_gate_children.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_execute.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.POINTER(_pz_ctypes.c_void_p), _pz_ctypes.POINTER(_pz_ctypes.c_size_t),
        ]
        _pz_gate.pyo_android_gate_execute.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_issue_lease.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_ubyte, _pz_ctypes.c_void_p,
            _pz_ctypes.c_size_t, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.c_uint64, _pz_ctypes.c_void_p,
        ]
        _pz_gate.pyo_android_gate_issue_lease.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_execute_bound.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.c_ubyte, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.c_void_p, _pz_ctypes.c_size_t, _pz_ctypes.c_uint64,
            _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.POINTER(_pz_ctypes.c_void_p), _pz_ctypes.POINTER(_pz_ctypes.c_size_t),
        ]
        _pz_gate.pyo_android_gate_execute_bound.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_execute_aot_bound.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.c_void_p, _pz_ctypes.c_size_t, _pz_ctypes.c_uint64,
            _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            _pz_ctypes.POINTER(_pz_ctypes.c_void_p), _pz_ctypes.POINTER(_pz_ctypes.c_size_t),
        ]
        _pz_gate.pyo_android_gate_execute_aot_bound.restype = _pz_ctypes.c_int
        if _pz_is_prefix_v6:
            _pz_gate.pyo_android_gate_execute_vm_bound.argtypes = [
                _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
                _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
                _pz_ctypes.c_void_p, _pz_ctypes.c_size_t, _pz_ctypes.c_uint64,
                _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
                _pz_ctypes.POINTER(_pz_ctypes.c_void_p),
                _pz_ctypes.POINTER(_pz_ctypes.c_size_t),
            ]
            _pz_gate.pyo_android_gate_execute_vm_bound.restype = _pz_ctypes.c_int
        if _pz_cython_raw is not None:
            _pz_gate_py.pyo_android_gate_execute_cython_bound.argtypes = [
                _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
                _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
                _pz_ctypes.c_void_p, _pz_ctypes.c_size_t, _pz_ctypes.c_uint64,
                _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
                _pz_ctypes.POINTER(_pz_ctypes.c_void_p), _pz_ctypes.POINTER(_pz_ctypes.c_size_t),
            ]
            _pz_gate_py.pyo_android_gate_execute_cython_bound.restype = _pz_ctypes.c_int
        if _pz_is_prefix_v6 and _pz_cython_raw is not None:
            _pz_gate_py.pyo_android_gate_prepare_cython_import.argtypes = [
                _pz_ctypes.c_void_p, _pz_ctypes.c_void_p,
                _pz_ctypes.c_char_p, _pz_ctypes.c_size_t,
                _pz_ctypes.c_char_p, _pz_ctypes.c_size_t,
                _pz_ctypes.c_void_p,
            ]
            _pz_gate_py.pyo_android_gate_prepare_cython_import.restype = _pz_ctypes.c_int
            _pz_gate_py.pyo_android_gate_bind_cython_import.argtypes = [
                _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            ]
            _pz_gate_py.pyo_android_gate_bind_cython_import.restype = _pz_ctypes.c_int
            _pz_gate_py.pyo_android_gate_abort_cython_import.argtypes = [
                _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
            ]
            _pz_gate_py.pyo_android_gate_abort_cython_import.restype = _pz_ctypes.c_int
        _pz_gate.pyo_android_gate_free.argtypes = [
            _pz_ctypes.c_void_p, _pz_ctypes.c_void_p, _pz_ctypes.c_size_t,
        ]
        _pz_gate.pyo_android_gate_free.restype = None
        _pz_gate_py.pyo_android_gate_close.argtypes = [_pz_ctypes.c_void_p]
        _pz_gate_py.pyo_android_gate_close.restype = _pz_ctypes.c_int
        def _pz_v6_import_cython_island(_pz_function_id):
            if (not _pz_is_prefix_v6 or type(_pz_function_id) is not bytes or
                    len(_pz_function_id) != 16):
                _pz_fail('native loader contract violated near line 4236')
            _pz_module_buffer = _pz_ctypes.create_string_buffer(128)
            _pz_path_buffer = _pz_ctypes.create_string_buffer(4096)
            _pz_import_lease = _pz_ctypes.create_string_buffer(64)
            _pz_module = None
            _pz_name = None
            _pz_inserted = False
            _pz_bound = False
            try:
                _pz_function_buffer = _pz_ctypes.create_string_buffer(_pz_function_id)
                _pz_prepare_rc = _pz_gate_py.pyo_android_gate_prepare_cython_import(
                    _pz_gate_context,
                    _pz_ctypes.cast(_pz_function_buffer, _pz_ctypes.c_void_p),
                    _pz_module_buffer, 128, _pz_path_buffer, 4096,
                    _pz_ctypes.cast(_pz_import_lease, _pz_ctypes.c_void_p),
                )
                if _pz_prepare_rc != 0:
                    _pz_fail('native loader contract violated near line 4253')
                try:
                    _pz_name = _pz_module_buffer.value.decode('ascii')
                    _pz_path = _pz_path_buffer.value.decode('utf-8')
                except (UnicodeError, ValueError):
                    _pz_fail('native loader contract violated near line 4258')
                if (not _pz_name.startswith('_pyo_island_') or
                        len(_pz_name) != len('_pyo_island_') + 32 or
                        any(_pz_char not in '0123456789abcdef'
                            for _pz_char in _pz_name[len('_pyo_island_'):]) or
                        not _pz_path or '\x00' in _pz_path):
                    _pz_fail('native loader contract violated near line 4264')
                _pz_lease_bytes = bytes(_pz_import_lease.raw[:64])
                _pz_existing = _pz_cython_island_modules.get(_pz_name)
                if _pz_existing is not None:
                    if (_pz_lease_bytes != b'\0' * 64 or
                            _pz_sys.modules.get(_pz_name) is not _pz_existing):
                        _pz_fail('native loader contract violated near line 4270')
                    return _pz_existing
                if _pz_lease_bytes == b'\0' * 64:
                    _pz_fail('native loader contract violated near line 4273')
                _pz_loader = _pz_machinery.ExtensionFileLoader(_pz_name, _pz_path)
                _pz_spec = _pz_util.spec_from_file_location(
                    _pz_name, _pz_path, loader=_pz_loader,
                )
                if (_pz_spec is None or _pz_spec.loader is not _pz_loader or
                        _pz_spec.name != _pz_name or _pz_spec.origin != _pz_path):
                    _pz_fail('native loader contract violated near line 4280')
                _pz_module = _pz_util.module_from_spec(_pz_spec)
                _pz_sys.modules[_pz_name] = _pz_module
                _pz_inserted = True
                _pz_loader.exec_module(_pz_module)
                _pz_module_spec = getattr(_pz_module, '__spec__', None)
                _pz_module_loader = getattr(_pz_module, '__loader__', None)
                _pz_module_file = getattr(_pz_module, '__file__', None)
                if (
                    _pz_sys.modules.get(_pz_name) is not _pz_module or
                    getattr(_pz_module, '__name__', None) != _pz_name or
                    _pz_module_spec is not _pz_spec or
                    _pz_module_loader is not _pz_loader or
                    not isinstance(_pz_module_file, str) or
                    _pz_os.path.normcase(_pz_os.path.abspath(_pz_module_file)) !=
                        _pz_os.path.normcase(_pz_os.path.abspath(_pz_path)) or
                    not _pz_os.path.isfile(_pz_path)
                ):
                    _pz_fail('native loader contract violated near line 4298')
                if _pz_gate_py.pyo_android_gate_bind_cython_import(
                        _pz_gate_context,
                        _pz_ctypes.cast(_pz_import_lease, _pz_ctypes.c_void_p), 64,
                ) != 0:
                    _pz_fail('native loader contract violated near line 4303')
                _pz_bound = True
                _pz_cython_island_modules[_pz_name] = _pz_module
                return _pz_module
            except BaseException:
                if _pz_inserted and _pz_name is not None and _pz_sys.modules.get(_pz_name) is _pz_module:
                    try:
                        del _pz_sys.modules[_pz_name]
                    except Exception:
                        pass
                if not _pz_bound and any(_pz_import_lease.raw[:64]):
                    try:
                        _pz_gate_py.pyo_android_gate_abort_cython_import(
                            _pz_gate_context,
                            _pz_ctypes.cast(_pz_import_lease, _pz_ctypes.c_void_p), 64,
                        )
                    except Exception:
                        pass
                _pz_fail('native loader contract violated near line 4321')
        if not _pz_is_gate_owned_prefix:
            if _pz_aot_path is not None:
                _pz_legacy_validate_staged_payload(
                    _pz_aot_path, _pz_aot_digest, _pz_aot_size, 'aot',
                )
            if _pz_cython_path is not None:
                _pz_legacy_validate_staged_payload(
                    _pz_cython_path, _pz_cython_digest, _pz_cython_size, 'cython',
                )
            if _pz_cython_path is not None and (
                    type(_pz_cython_init_symbol) is not str or
                    not _pz_cython_init_symbol.isascii() or not _pz_cython_init_symbol):
                _pz_fail('native loader contract violated near line 4334')
            _pz_reader_digest_buf = _pz_ctypes.create_string_buffer(_pz_reader_digest)
            _pz_sector_digest_buf = _pz_ctypes.create_string_buffer(_pz_sector_digest)
            _pz_aot_digest_buf = (
                _pz_ctypes.create_string_buffer(_pz_aot_digest)
                if _pz_aot_path is not None else None
            )
            _pz_aot_manifest_buf = (
                _pz_ctypes.create_string_buffer(_pz_aot_manifest_digest)
                if _pz_aot_path is not None else None
            )
            _pz_cython_digest_buf = (
                _pz_ctypes.create_string_buffer(_pz_cython_digest)
                if _pz_cython_path is not None else None
            )
            _pz_cython_manifest_buf = (
                _pz_ctypes.create_string_buffer(_pz_cython_manifest_digest)
                if _pz_cython_path is not None else None
            )
            _pz_cache_bytes = _pz_os.fsencode(_pz_cache)
            _pz_sector_path_bytes = _pz_os.fsencode(_pz_sector_source_path)
            _pz_aot_path_bytes = _pz_os.fsencode(_pz_aot_path) if _pz_aot_path is not None else None
            _pz_cython_path_bytes = _pz_os.fsencode(_pz_cython_path) if _pz_cython_path is not None else None
            _pz_cython_init_bytes = (
                _pz_cython_init_symbol.encode('ascii') if _pz_cython_path is not None else None
            )
            _pz_gate_context = _pz_ctypes.c_void_p()
            if _pz_gate_py.pyo_android_gate_open(
                _pz_cache_bytes, _pz_reader_path_bytes,
                _pz_ctypes.cast(_pz_reader_digest_buf, _pz_ctypes.c_void_p), _pz_reader_size,
                _pz_sector_path_bytes, _pz_sector_offset, _pz_sector_size,
                _pz_ctypes.cast(_pz_sector_digest_buf, _pz_ctypes.c_void_p),
                _pz_ctypes.cast(_pz_token_buf, _pz_ctypes.c_void_p), _pz_target,
                _pz_profile, _pz_variant,
                _pz_aot_path_bytes,
                None if _pz_aot_digest_buf is None else _pz_ctypes.cast(_pz_aot_digest_buf, _pz_ctypes.c_void_p),
                None if _pz_aot_manifest_buf is None else _pz_ctypes.cast(_pz_aot_manifest_buf, _pz_ctypes.c_void_p),
                _pz_aot_size,
                _pz_aot_guard_mode,
                _pz_cython_path_bytes,
                None if _pz_cython_digest_buf is None else _pz_ctypes.cast(_pz_cython_digest_buf, _pz_ctypes.c_void_p),
                _pz_cython_size,
                _pz_cython_init_bytes,
                None if _pz_cython_manifest_buf is None else _pz_ctypes.cast(_pz_cython_manifest_buf, _pz_ctypes.c_void_p),
                _pz_ctypes.byref(_pz_gate_context),
            ) != 0 or not _pz_gate_context.value:
                _pz_fail('native loader contract violated near line 4380')
    except RuntimeError:
        raise
    except Exception:
        _pz_fail('native loader contract violated near line 4384')

def _pz_entry_ticket_value():
    if len(_pz_entry_ticket) < 45:
        _pz_fail('native loader contract violated near line 4388')
    _pz_context = bytes((_pz_target, _pz_profile)) + int(_pz_variant).to_bytes(4, 'big')
    _pz_key = _pz_hashlib.blake2s(
        b'pyobfuscator-native-entry-key-v1\0' + _pz_context,
        key=_pz_token, digest_size=32,
    ).digest()
    _pz_nonce = _pz_entry_ticket[:16]
    _pz_cipher = _pz_entry_ticket[16:-16]
    _pz_tag = _pz_entry_ticket[-16:]
    _pz_stream = b''.join(
        _pz_hashlib.blake2s(
            b'native-entry-ticket-v1\0' + _pz_context + _pz_nonce +
            _pz_block.to_bytes(4, 'big'),
            key=_pz_key, digest_size=32,
        ).digest()
        for _pz_block in range((len(_pz_cipher) + 31) // 32)
    )[:len(_pz_cipher)]
    _pz_plain = bytes(_pz_left ^ _pz_right for _pz_left, _pz_right in zip(_pz_cipher, _pz_stream))
    _pz_expected_tag = _pz_hashlib.blake2s(
        b'native-entry-ticket-tag-v1\0' + _pz_context + _pz_nonce + _pz_plain,
        key=_pz_key, digest_size=16,
    ).digest()
    if not _pz_hmac.compare_digest(_pz_tag, _pz_expected_tag) or len(_pz_plain) < 13:
        _pz_fail('native loader contract violated near line 4411')
    _pz_marker = _pz_plain[:10]
    _pz_flags = _pz_plain[10]
    _pz_name_size = int.from_bytes(_pz_plain[11:13], 'big')
    _pz_name_bytes = _pz_plain[13:]
    if (
        not _pz_hmac.compare_digest(_pz_marker, _pz_entry_marker) or
        _pz_flags & ~3 or not (_pz_flags & 2) or
        _pz_name_size != len(_pz_name_bytes) or not _pz_name_bytes
    ):
        _pz_fail('native loader contract violated near line 4421')
    try:
        _pz_name = _pz_name_bytes.decode('utf-8')
    except UnicodeError:
        _pz_fail('native loader contract violated near line 4425')
    if any(
        not _pz_part or not (
            _pz_part.isidentifier() or
            all('0' <= _pz_char <= '9' for _pz_char in _pz_part)
        )
        for _pz_part in _pz_name.split('.')
    ):
        _pz_fail('native loader contract violated near line 4433')
    return _pz_name, _pz_flags

_pz_entry_name, _pz_entry_flags = _pz_entry_ticket_value()
del _pz_token

_pz_ir_value_limit = 1024 * 1024
_pz_ir_blob_limit = 8 * 1024 * 1024

def _pz_encode_arguments(_pz_arguments, _pz_version):
    if type(_pz_arguments) is not tuple or len(_pz_arguments) > 32:
        _pz_fail('native loader contract violated near line 4444')
    if _pz_version == 1:
        _pz_encoded = bytearray(b'PYOARG1\0' + _pz_struct.pack('>HH', 1, len(_pz_arguments)))
    elif _pz_version == 2:
        _pz_encoded = bytearray(b'PYOARG2\0' + _pz_struct.pack('>HH', 2, len(_pz_arguments)))
    else:
        _pz_fail('native loader contract violated near line 4450')
    for _pz_value in _pz_arguments:
        if type(_pz_value) is bool:
            _pz_tag, _pz_payload = 1, bytes((_pz_value,))
        elif type(_pz_value) is int:
            if _pz_version == 1:
                if _pz_value < -(1 << 63) or _pz_value > (1 << 63) - 1:
                    _pz_fail('native loader contract violated near line 4457')
                _pz_payload = _pz_struct.pack('>q', _pz_value)
            elif _pz_value == 0:
                _pz_payload = b'\0\0'
            else:
                _pz_magnitude = abs(_pz_value)
                _pz_size = (_pz_magnitude.bit_length() + 7) // 8
                if not _pz_size or _pz_size > _pz_ir_value_limit - 1:
                    _pz_fail('native loader contract violated near line 4465')
                _pz_payload = bytes((_pz_value < 0,)) + _pz_magnitude.to_bytes(_pz_size, 'big')
            _pz_tag = 2
        elif type(_pz_value) is str:
            try:
                _pz_payload = _pz_value.encode('utf-8')
            except UnicodeError:
                _pz_fail('native loader contract violated near line 4472')
            _pz_tag = 3
        elif type(_pz_value) is bytes:
            _pz_tag, _pz_payload = 4, _pz_value
        else:
            _pz_fail('native loader contract violated near line 4477')
        if len(_pz_payload) > _pz_ir_value_limit:
            _pz_fail('native loader contract violated near line 4479')
        _pz_encoded.extend(bytes((_pz_tag, 0, 0, 0)))
        _pz_encoded.extend(len(_pz_payload).to_bytes(4, 'big'))
        _pz_encoded.extend(_pz_payload)
        if len(_pz_encoded) > _pz_ir_blob_limit:
            _pz_fail('native loader contract violated near line 4484')
    return bytes(_pz_encoded)

def _pz_encode_vm_arguments(_pz_arguments):
    if type(_pz_arguments) is not tuple or len(_pz_arguments) > 255:
        _pz_fail('native loader contract violated near line 4489')
    _pz_encoded = bytearray()
    for _pz_value in _pz_arguments:
        if type(_pz_value) is bool:
            _pz_value = int(_pz_value)
        if (type(_pz_value) is not int or
                _pz_value < -(1 << 63) or _pz_value > (1 << 63) - 1):
            _pz_fail('native loader contract violated near line 4496')
        _pz_encoded.extend(_pz_struct.pack('<q', _pz_value))
    return bytes(_pz_encoded)

def _pz_decode_native_result(_pz_result):
    if type(_pz_result) is not bytes or len(_pz_result) < 20 or len(_pz_result) > _pz_ir_blob_limit:
        _pz_fail('native loader contract violated near line 4502')
    _pz_magic = _pz_result[:8]
    if _pz_magic == b'PYORES1\0':
        _pz_version = 1
    elif _pz_magic == b'PYORES2\0':
        _pz_version = 2
    else:
        _pz_fail('native loader contract violated near line 4509')
    if (
        _pz_result[8:10] != _pz_version.to_bytes(2, 'big') or
        _pz_result[10:12] != b'\0\0' or _pz_result[13:16] != b'\0\0\0'
    ):
        _pz_fail('native loader contract violated near line 4514')
    _pz_tag = _pz_result[12]
    _pz_payload_size = int.from_bytes(_pz_result[16:20], 'big')
    _pz_payload = _pz_result[20:]
    if _pz_payload_size != len(_pz_payload) or _pz_payload_size > _pz_ir_value_limit:
        _pz_fail('native loader contract violated near line 4519')
    if _pz_tag == 0 and not _pz_payload:
        return None
    if _pz_tag == 1 and _pz_payload in (b'\0', b'\1'):
        return _pz_payload == b'\1'
    if _pz_tag == 2:
        if _pz_version == 1 and len(_pz_payload) == 8:
            return _pz_struct.unpack('>q', _pz_payload)[0]
        if _pz_version == 2 and len(_pz_payload) >= 2 and _pz_payload[0] in (0, 1):
            if _pz_payload == b'\0\0':
                return 0
            if _pz_payload[1] == 0:
                _pz_fail('native loader contract violated near line 4531')
            _pz_magnitude = int.from_bytes(_pz_payload[1:], 'big')
            return -_pz_magnitude if _pz_payload[0] else _pz_magnitude
    if _pz_tag == 3:
        try:
            return _pz_payload.decode('utf-8')
        except UnicodeError:
            _pz_fail('native loader contract violated near line 4538')
    if _pz_tag == 4:
        return _pz_payload
    _pz_fail('native loader contract violated near line 4541')

if _pz_target_branch == 'win':
    class _pz_bridge:
        def read(self, _pz_kind, _pz_name):
            try:
                return _pz_reader_module.read(_pz_reader, _pz_kind, _pz_name)
            except KeyError:
                raise
            except Exception:
                _pz_fail('native loader contract violated near line 4551')
        def exists(self, _pz_kind, _pz_name):
            try:
                _pz_flags = _pz_reader_module.exists(_pz_reader, _pz_kind, _pz_name)
            except Exception:
                _pz_fail('native loader contract violated near line 4556')
            if _pz_flags is None:
                return None
            if type(_pz_flags) is not int or _pz_flags & ~3:
                _pz_fail('native loader contract violated near line 4560')
            return _pz_flags
        def children(self, _pz_kind, _pz_prefix):
            try:
                _pz_blob = _pz_reader_module.children(_pz_reader, _pz_kind, _pz_prefix)
            except Exception:
                _pz_fail('native loader contract violated near line 4566')
            return _pz_parse_children(_pz_blob)
        def execute(self, _pz_route, _pz_arguments):
            try:
                return _pz_reader_module.execute(_pz_reader, _pz_route, _pz_arguments)
            except Exception:
                _pz_fail('native loader contract violated near line 4572')
        def execute_bound(self, _pz_route, _pz_ticket, _pz_arguments,
                          _pz_function_id=None, _pz_payload_kind=2):
            if not hasattr(_pz_reader_module, 'execute_bound'):
                _pz_fail('native loader contract violated near line 4576')
            if (type(_pz_route) is not bytes or not _pz_route or len(_pz_route) > 65535 or
                    type(_pz_ticket) is not bytes or len(_pz_ticket) != 32):
                _pz_fail('native loader contract violated near line 4579')
            try:
                return _pz_reader_module.execute_bound(
                    _pz_reader, _pz_route, _pz_ticket, _pz_arguments,
                )
            except Exception:
                _pz_fail('native loader contract violated near line 4585')
else:
    if not _pz_gate_context.value:
        _pz_fail('native loader contract violated near line 4588')
    class _pz_bridge:
        def read(self, _pz_kind, _pz_name):
            _pz_name_buf = _pz_ctypes.create_string_buffer(_pz_name)
            _pz_out = _pz_ctypes.c_void_p()
            _pz_size = _pz_ctypes.c_size_t()
            _pz_flags = _pz_ctypes.c_ubyte()
            _pz_rc = _pz_gate.pyo_android_gate_read(
                _pz_gate_context, _pz_kind, _pz_ctypes.cast(_pz_name_buf, _pz_ctypes.c_void_p),
                len(_pz_name), _pz_ctypes.byref(_pz_out), _pz_ctypes.byref(_pz_size),
                _pz_ctypes.byref(_pz_flags),
            )
            if _pz_rc == 1:
                raise KeyError()
            if _pz_rc != 0:
                _pz_fail('native loader contract violated near line 4603')
            _pz_data = _pz_ctypes.string_at(_pz_out, _pz_size.value)
            _pz_gate.pyo_android_gate_free(_pz_gate_context, _pz_out, _pz_size.value)
            return _pz_data, int(_pz_flags.value)
        def exists(self, _pz_kind, _pz_name):
            _pz_name_buf = _pz_ctypes.create_string_buffer(_pz_name)
            _pz_flags = _pz_ctypes.c_ubyte()
            _pz_rc = _pz_gate.pyo_android_gate_exists(
                _pz_gate_context, _pz_kind, _pz_ctypes.cast(_pz_name_buf, _pz_ctypes.c_void_p),
                len(_pz_name), _pz_ctypes.byref(_pz_flags),
            )
            if _pz_rc == 1:
                return int(_pz_flags.value)
            if _pz_rc == 0:
                return None
            _pz_fail('native loader contract violated near line 4618')
        def children(self, _pz_kind, _pz_prefix):
            _pz_prefix_buf = _pz_ctypes.create_string_buffer(_pz_prefix)
            _pz_out = _pz_ctypes.c_void_p()
            _pz_size = _pz_ctypes.c_size_t()
            _pz_rc = _pz_gate.pyo_android_gate_children(
                _pz_gate_context, _pz_kind,
                _pz_ctypes.cast(_pz_prefix_buf, _pz_ctypes.c_void_p), len(_pz_prefix),
                _pz_ctypes.byref(_pz_out), _pz_ctypes.byref(_pz_size),
            )
            if _pz_rc != 0:
                _pz_fail('native loader contract violated near line 4629')
            _pz_data = _pz_ctypes.string_at(_pz_out, _pz_size.value)
            _pz_gate.pyo_android_gate_free(_pz_gate_context, _pz_out, _pz_size.value)
            return _pz_parse_children(_pz_data)
        def execute(self, _pz_route, _pz_arguments):
            if type(_pz_route) is not bytes or not _pz_route or len(_pz_route) > 65535:
                _pz_fail('native loader contract violated near line 4635')
            _pz_route_buf = _pz_ctypes.create_string_buffer(_pz_route)
            for _pz_version in (2, 1):
                _pz_encoded = _pz_encode_arguments(_pz_arguments, _pz_version)
                _pz_argument_buf = _pz_ctypes.create_string_buffer(_pz_encoded)
                _pz_out = _pz_ctypes.c_void_p()
                _pz_size = _pz_ctypes.c_size_t()
                try:
                    _pz_rc = _pz_gate.pyo_android_gate_execute(
                        _pz_gate_context,
                        _pz_ctypes.cast(_pz_route_buf, _pz_ctypes.c_void_p), len(_pz_route),
                        _pz_ctypes.cast(_pz_argument_buf, _pz_ctypes.c_void_p), len(_pz_encoded),
                        _pz_ctypes.byref(_pz_out), _pz_ctypes.byref(_pz_size),
                    )
                    if _pz_rc == 0:
                        if not _pz_out.value or not 20 <= _pz_size.value <= _pz_ir_blob_limit:
                            _pz_fail('native loader contract violated near line 4651')
                        _pz_result = _pz_ctypes.string_at(_pz_out, _pz_size.value)
                finally:
                    if _pz_out.value:
                        _pz_gate.pyo_android_gate_free(_pz_gate_context, _pz_out, _pz_size.value)
                if _pz_rc == 0:
                    return _pz_decode_native_result(_pz_result)
            _pz_fail('native loader contract violated near line 4658')
        def execute_bound(self, _pz_route, _pz_ticket, _pz_arguments,
                          _pz_function_id=None, _pz_payload_kind=2):
            if (type(_pz_route) is not bytes or not _pz_route or len(_pz_route) > 65535 or
                    type(_pz_ticket) is not bytes or len(_pz_ticket) != 32):
                _pz_fail('native loader contract violated near line 4663')
            if _pz_payload_kind not in (2, 3, 4, 5) or (
                    _pz_payload_kind in (3, 4, 5) and
                    (type(_pz_function_id) is not bytes or len(_pz_function_id) != 16)
            ) or (_pz_payload_kind == 2 and _pz_function_id is not None):
                _pz_fail('native loader contract violated near line 4668')
            _pz_route_buf = _pz_ctypes.create_string_buffer(_pz_route)
            _pz_ticket_buf = _pz_ctypes.create_string_buffer(_pz_ticket)
            _pz_function_buf = (
                _pz_ctypes.create_string_buffer(_pz_function_id)
                if _pz_payload_kind in (3, 4, 5) else None
            )
            if _pz_payload_kind == 4 and _pz_is_prefix_v6:
                _pz_v6_import_cython_island(_pz_function_id)
            # Native image backends accept only the v2 envelope. A failed
            # image transaction must not become a kind-2 compatibility call.
            if _pz_payload_kind == 5:
                _pz_argument_versions = (0,)
            elif _pz_payload_kind in (3, 4):
                _pz_argument_versions = (2,)
            else:
                _pz_argument_versions = (2, 1)
            # Keep the legacy v2/v1 iteration shape visible for the V2-V5
            # compatibility contract.  V6 VM calls use the separate
            # single-version tuple above and never fall back to it.
            # for _pz_version in ((2,) if _pz_payload_kind in (3, 4) else (2, 1))
            for _pz_version in _pz_argument_versions:
                _pz_encoded = (
                    _pz_encode_vm_arguments(_pz_arguments)
                    if _pz_payload_kind == 5 else
                    _pz_encode_arguments(_pz_arguments, _pz_version)
                )
                _pz_argument_buf = _pz_ctypes.create_string_buffer(_pz_encoded)
                _pz_epoch = int.from_bytes(_pz_hashlib.blake2s(
                    b'pyobfuscator-gate-bound-epoch-v1\0' +
                    bytes((_pz_payload_kind,)) +
                    (_pz_function_id or b'') + _pz_route + _pz_ticket + _pz_encoded,
                    digest_size=8,
                ).digest(), 'big') or 1
                _pz_lease = _pz_ctypes.create_string_buffer(64)
                _pz_lease_rc = _pz_gate.pyo_android_gate_issue_lease(
                    _pz_gate_context, _pz_payload_kind,
                    _pz_ctypes.cast(_pz_route_buf, _pz_ctypes.c_void_p), len(_pz_route),
                    _pz_ctypes.cast(_pz_ticket_buf, _pz_ctypes.c_void_p), len(_pz_ticket),
                    _pz_epoch, _pz_ctypes.cast(_pz_lease, _pz_ctypes.c_void_p),
                )
                if _pz_lease_rc != 0:
                    if _pz_payload_kind == 3 and _pz_aot_guard_mode == 0:
                        raise RuntimeError(
                            'native AOT audit lease status {}'.format(int(_pz_lease_rc)))
                    _pz_fail('native loader contract violated near line 4713')
                _pz_out = _pz_ctypes.c_void_p()
                _pz_size = _pz_ctypes.c_size_t()
                try:
                    if _pz_payload_kind == 3:
                        _pz_rc = _pz_gate.pyo_android_gate_execute_aot_bound(
                            _pz_gate_context,
                            _pz_ctypes.cast(_pz_lease, _pz_ctypes.c_void_p), 64,
                            _pz_ctypes.cast(_pz_function_buf, _pz_ctypes.c_void_p),
                            _pz_ctypes.cast(_pz_route_buf, _pz_ctypes.c_void_p), len(_pz_route),
                            _pz_ctypes.cast(_pz_ticket_buf, _pz_ctypes.c_void_p), len(_pz_ticket),
                            _pz_epoch,
                            _pz_ctypes.cast(_pz_argument_buf, _pz_ctypes.c_void_p), len(_pz_encoded),
                            _pz_ctypes.byref(_pz_out), _pz_ctypes.byref(_pz_size),
                        )
                    elif _pz_payload_kind == 4:
                        _pz_rc = _pz_gate_py.pyo_android_gate_execute_cython_bound(
                            _pz_gate_context,
                            _pz_ctypes.cast(_pz_lease, _pz_ctypes.c_void_p), 64,
                            _pz_ctypes.cast(_pz_function_buf, _pz_ctypes.c_void_p),
                            _pz_ctypes.cast(_pz_route_buf, _pz_ctypes.c_void_p), len(_pz_route),
                            _pz_ctypes.cast(_pz_ticket_buf, _pz_ctypes.c_void_p), len(_pz_ticket),
                            _pz_epoch,
                            _pz_ctypes.cast(_pz_argument_buf, _pz_ctypes.c_void_p), len(_pz_encoded),
                            _pz_ctypes.byref(_pz_out), _pz_ctypes.byref(_pz_size),
                        )
                    elif _pz_payload_kind == 5:
                        _pz_rc = _pz_gate.pyo_android_gate_execute_vm_bound(
                            _pz_gate_context,
                            _pz_ctypes.cast(_pz_lease, _pz_ctypes.c_void_p), 64,
                            _pz_ctypes.cast(_pz_function_buf, _pz_ctypes.c_void_p),
                            _pz_ctypes.cast(_pz_route_buf, _pz_ctypes.c_void_p), len(_pz_route),
                            _pz_ctypes.cast(_pz_ticket_buf, _pz_ctypes.c_void_p), len(_pz_ticket),
                            _pz_epoch,
                            _pz_ctypes.cast(_pz_argument_buf, _pz_ctypes.c_void_p), len(_pz_encoded),
                            _pz_ctypes.byref(_pz_out), _pz_ctypes.byref(_pz_size),
                        )
                    else:
                        _pz_rc = _pz_gate.pyo_android_gate_execute_bound(
                            _pz_gate_context,
                            _pz_ctypes.cast(_pz_lease, _pz_ctypes.c_void_p), 64, 2,
                            _pz_ctypes.cast(_pz_route_buf, _pz_ctypes.c_void_p), len(_pz_route),
                            _pz_ctypes.cast(_pz_ticket_buf, _pz_ctypes.c_void_p), len(_pz_ticket),
                            _pz_epoch,
                            _pz_ctypes.cast(_pz_argument_buf, _pz_ctypes.c_void_p), len(_pz_encoded),
                            _pz_ctypes.byref(_pz_out), _pz_ctypes.byref(_pz_size),
                        )
                    if _pz_rc == 0:
                        if _pz_payload_kind == 5:
                            if not _pz_out.value or _pz_size.value != 18:
                                _pz_fail('native loader contract violated near line 4763')
                            _pz_result = _pz_ctypes.string_at(_pz_out, _pz_size.value)
                            if (
                                _pz_result[:8] != b'PYOI64V1' or
                                _pz_result[8] != 0 or
                                _pz_result[9] not in (0, 1)
                            ):
                                _pz_fail('native loader contract violated near line 4770')
                        else:
                            if not _pz_out.value or not 20 <= _pz_size.value <= _pz_ir_blob_limit:
                                _pz_fail('native loader contract violated near line 4773')
                            _pz_result = _pz_ctypes.string_at(_pz_out, _pz_size.value)
                finally:
                    if _pz_out.value:
                        _pz_gate.pyo_android_gate_free(_pz_gate_context, _pz_out, _pz_size.value)
                # Bound AOT facades take this path. Keep audit diagnostics
                # specific to non-release artifacts; strict builds still
                # terminate through the generic fail-closed route below.
                if _pz_rc != 0 and _pz_payload_kind == 3 and _pz_aot_guard_mode == 0:
                    raise RuntimeError('native AOT audit status {}'.format(int(_pz_rc)))
                if _pz_rc == 0:
                    if _pz_payload_kind == 5:
                        _pz_vm_value = int.from_bytes(
                            _pz_result[10:18], 'little', signed=True,
                        )
                        return bool(_pz_vm_value) if _pz_result[9] else _pz_vm_value
                    return _pz_decode_native_result(_pz_result)
            _pz_fail('native loader contract violated near line 4790')

def _pz_parse_children(_pz_data):
    if len(_pz_data) < 4:
        _pz_fail('native loader contract violated near line 4794')
    _pz_count = int.from_bytes(_pz_data[:4], 'big')
    _pz_cursor = 4
    _pz_output = []
    for _ in range(_pz_count):
        if _pz_cursor + 5 > len(_pz_data):
            _pz_fail('native loader contract violated near line 4800')
        _pz_flags = _pz_data[_pz_cursor]
        _pz_size = int.from_bytes(_pz_data[_pz_cursor + 1:_pz_cursor + 5], 'big')
        _pz_cursor += 5
        if not _pz_size or _pz_cursor + _pz_size > len(_pz_data):
            _pz_fail('native loader contract violated near line 4805')
        try:
            _pz_name = _pz_data[_pz_cursor:_pz_cursor + _pz_size].decode('utf-8')
        except UnicodeError:
            _pz_fail('native loader contract violated near line 4809')
        _pz_cursor += _pz_size
        if '/' in _pz_name or '\\' in _pz_name:
            _pz_fail('native loader contract violated near line 4812')
        _pz_output.append((_pz_name, _pz_flags))
    if _pz_cursor != len(_pz_data):
        _pz_fail('native loader contract violated near line 4815')
    return _pz_output

_pz_bridge_instance = _pz_bridge()
_pz_entry_native_flags = _pz_bridge_instance.exists(0, _pz_entry_name.encode('utf-8'))
if _pz_entry_native_flags is None or _pz_entry_native_flags != _pz_entry_flags:
    _pz_fail('native loader contract violated near line 4821')
def _pz_resource_prefix(_pz_package, _pz_relative=''):
    if not isinstance(_pz_package, str) or not _pz_package or any(
        not _pz_part.isidentifier() for _pz_part in _pz_package.split('.')
    ):
        _pz_fail('native loader contract violated near line 4826')
    _pz_relative = _pz_relative.strip('/')
    return (_pz_package + '\0' + (_pz_relative + '/' if _pz_relative else '')).encode('utf-8')

def _pz_decode_module(_pz_data):
    _pz_is_mod4 = _pz_data.startswith(b'PYO_MOD4\0')
    if (not _pz_is_mod4 and not _pz_data.startswith(b'PYO_MOD3\0')) or len(_pz_data) < 24:
        _pz_fail('native loader contract violated near line 4833')
    _pz_cursor = 9
    _pz_source_size = int.from_bytes(_pz_data[_pz_cursor:_pz_cursor + 4], 'big')
    _pz_cursor += 4
    if _pz_is_mod4:
        if _pz_cursor + 32 > len(_pz_data):
            _pz_fail('native loader contract violated near line 4839')
        _pz_module_ticket = _pz_data[_pz_cursor:_pz_cursor + 32]
        _pz_cursor += 32
    else:
        _pz_module_ticket = b''
    _pz_seal_size = _pz_data[_pz_cursor]
    _pz_cursor += 1
    if _pz_cursor + _pz_seal_size + 9 > len(_pz_data):
        _pz_fail('native loader contract violated near line 4847')
    try:
        _pz_seal_name = _pz_data[_pz_cursor:_pz_cursor + _pz_seal_size].decode('ascii')
    except UnicodeError:
        _pz_fail('native loader contract violated near line 4851')
    _pz_cursor += _pz_seal_size
    _pz_secret = int.from_bytes(_pz_data[_pz_cursor:_pz_cursor + 8], 'big')
    _pz_cursor += 8
    _pz_drift_count = _pz_data[_pz_cursor]
    _pz_cursor += 1
    _pz_drifts = []
    for _ in range(_pz_drift_count):
        if _pz_cursor >= len(_pz_data):
            _pz_fail('native loader contract violated near line 4860')
        _pz_size = _pz_data[_pz_cursor]
        _pz_cursor += 1
        if _pz_cursor + _pz_size > len(_pz_data):
            _pz_fail('native loader contract violated near line 4864')
        try:
            _pz_drifts.append(_pz_data[_pz_cursor:_pz_cursor + _pz_size].decode('ascii'))
        except UnicodeError:
            _pz_fail('native loader contract violated near line 4868')
        _pz_cursor += _pz_size
    if _pz_cursor >= len(_pz_data):
        _pz_fail('native loader contract violated near line 4871')
    _pz_bridge_size = _pz_data[_pz_cursor]
    _pz_cursor += 1
    if _pz_cursor + _pz_bridge_size > len(_pz_data):
        _pz_fail('native loader contract violated near line 4875')
    try:
        _pz_bridge_name = _pz_data[_pz_cursor:_pz_cursor + _pz_bridge_size].decode('ascii')
    except UnicodeError:
        _pz_fail('native loader contract violated near line 4879')
    _pz_cursor += _pz_bridge_size
    if _pz_bridge_name and not _pz_bridge_name.isidentifier():
        _pz_fail('native loader contract violated near line 4882')
    if _pz_cursor + _pz_source_size != len(_pz_data):
        _pz_fail('native loader contract violated near line 4884')
    return (_pz_data[_pz_cursor:], _pz_seal_name, _pz_secret,
            tuple(_pz_drifts), _pz_bridge_name, _pz_module_ticket)

def _pz_resource_data(_pz_package, _pz_relative):
    _pz_name = (_pz_package + '\0' + _pz_relative).encode('utf-8')
    try:
        return _pz_bridge_instance.read(1, _pz_name)[0]
    except KeyError:
        raise FileNotFoundError(_pz_relative)

def _pz_resource_exists(_pz_package, _pz_relative):
    return _pz_bridge_instance.exists(
        1, (_pz_package + '\0' + _pz_relative).encode('utf-8'),
    ) is not None

class _pz_node:
    def __init__(self, _pz_package, _pz_relative=''):
        self._pz_package = _pz_package
        self._pz_relative = _pz_relative.strip('/')
    @property
    def name(self):
        return self._pz_relative.rsplit('/', 1)[-1] if self._pz_relative else self._pz_package.rsplit('.', 1)[-1]
    def is_file(self):
        return bool(self._pz_relative) and _pz_resource_exists(self._pz_package, self._pz_relative)
    def is_dir(self):
        return bool(_pz_bridge_instance.children(
            1, _pz_resource_prefix(self._pz_package, self._pz_relative),
        ))
    def iterdir(self):
        _pz_prefix = self._pz_relative + '/' if self._pz_relative else ''
        for _pz_child, _ in _pz_bridge_instance.children(
                1, _pz_resource_prefix(self._pz_package, self._pz_relative)):
            yield _pz_node(self._pz_package, _pz_prefix + _pz_child)
    def joinpath(self, *parts):
        return _pz_node(self._pz_package, '/'.join(filter(None, (self._pz_relative,) + parts)))
    __truediv__ = joinpath
    def open(self, mode='r', *args, **kwargs):
        _pz_data = _pz_resource_data(self._pz_package, self._pz_relative)
        if 'b' in mode:
            return _pz_io.BytesIO(_pz_data)
        _pz_encoding = kwargs.get('encoding') or 'utf-8'
        return _pz_io.TextIOWrapper(_pz_io.BytesIO(_pz_data), encoding=_pz_encoding)
    def read_bytes(self):
        return _pz_resource_data(self._pz_package, self._pz_relative)
    def read_text(self, encoding='utf-8'):
        return self.read_bytes().decode(encoding)
    def __repr__(self):
        return 'native-resource:{}/{}'.format(self._pz_package, self._pz_relative)

class _pz_resource_reader:
    def __init__(self, _pz_package):
        self._pz_package = _pz_package
    def open_resource(self, _pz_resource):
        return _pz_io.BytesIO(_pz_resource_data(self._pz_package, _pz_resource))
    def resource_path(self, _pz_resource):
        raise FileNotFoundError(_pz_resource)
    def is_resource(self, _pz_resource):
        return _pz_resource_exists(self._pz_package, _pz_resource)
    def contents(self):
        return iter(sorted(_pz_child for _pz_child, _ in _pz_bridge_instance.children(
            1, _pz_resource_prefix(self._pz_package),
        )))
    def files(self):
        return _pz_node(self._pz_package)

class _pz_loader:
    def create_module(self, _pz_spec):
        return None
    def exec_module(self, _pz_module):
        _pz_fullname = _pz_module.__spec__.name
        _pz_data, _pz_flags = _pz_bridge_instance.read(0, _pz_fullname.encode('utf-8'))
        (_pz_source, _pz_seal_name, _pz_secret, _pz_drifts,
         _pz_bridge_name, _pz_module_ticket) = _pz_decode_module(_pz_data)
        _pz_package = _pz_fullname if _pz_flags & 1 else _pz_fullname.rpartition('.')[0]
        _pz_pseudo = 'native:/' + _pz_fullname.replace('.', '/') + ('/__init__.py' if _pz_flags & 1 else '.py')
        _pz_module.__file__ = _pz_pseudo
        _pz_module.__package__ = _pz_package
        if _pz_flags & 1:
            _pz_module.__path__ = [_pz_pseudo.rsplit('/', 1)[0]]
        if _pz_bind:
            if _pz_seal_name:
                _pz_module.__dict__[_pz_seal_name] = _pz_secret
            for _pz_drift in _pz_drifts:
                _pz_module.__dict__[_pz_drift] = 0
        if _pz_bridge_name:
            if _pz_module_ticket:
                def _pz_bound_execute(_pz_route, _pz_arguments,
                                      _pz_ticket=_pz_module_ticket):
                    _pz_binding = _pz_native_functions.get(_pz_route)
                    if _pz_binding is None:
                        _pz_payload_kind, _pz_function_id = 2, None
                    else:
                        _pz_payload_kind, _pz_function_id = _pz_binding
                    return _pz_bridge_instance.execute_bound(
                        _pz_route, _pz_ticket, _pz_arguments,
                        _pz_function_id,
                        _pz_payload_kind,
                    )
                _pz_module.__dict__[_pz_bridge_name] = _pz_bound_execute
            else:
                _pz_module.__dict__[_pz_bridge_name] = _pz_bridge_instance.execute
        try:
            _pz_code = compile(_pz_source, _pz_pseudo, 'exec')
        except (UnicodeError, SyntaxError):
            _pz_fail('native loader contract violated near line 4989')
        del _pz_data, _pz_source
        exec(_pz_code, _pz_module.__dict__, _pz_module.__dict__)
    def get_data(self, _pz_path):
        _pz_path = _pz_path.replace('\\', '/').removeprefix('native:/')
        _pz_parts = [part for part in _pz_path.split('/') if part]
        for _pz_split in range(len(_pz_parts), 0, -1):
            _pz_package = '.'.join(_pz_parts[:_pz_split])
            _pz_relative = '/'.join(_pz_parts[_pz_split:])
            if _pz_relative and _pz_resource_exists(_pz_package, _pz_relative):
                return _pz_resource_data(_pz_package, _pz_relative)
        raise OSError()
    def get_resource_reader(self, _pz_fullname):
        return _pz_resource_reader(_pz_fullname)

_pz_loader_instance = _pz_loader()
class _pz_finder:
    def find_spec(self, _pz_fullname, _pz_path=None, target=None):
        _pz_flags = _pz_bridge_instance.exists(0, _pz_fullname.encode('utf-8'))
        if _pz_flags is None:
            return None
        return _pz_util.spec_from_loader(_pz_fullname, _pz_loader_instance, is_package=bool(_pz_flags & 1))

_pz_sys.meta_path.insert(0, _pz_finder())
_pz_old_files = _pz_resources.files
def _pz_files(_pz_package):
    _pz_module = _pz_package if not isinstance(_pz_package, str) else _pz_importlib.import_module(_pz_package)
    _pz_spec = getattr(_pz_module, '__spec__', None)
    if _pz_spec is not None and isinstance(getattr(_pz_spec, 'loader', None), _pz_loader):
        return _pz_resource_reader(_pz_spec.name).files()
    return _pz_old_files(_pz_package)
_pz_resources.files = _pz_files

_pz_main = _pz_sys.modules.get('__main__')
if _pz_main is None:
    _pz_fail('native loader contract violated near line 5024')
_pz_main.__name__ = '__main__'
_pz_main.__spec__ = _pz_util.spec_from_loader(_pz_entry_name, _pz_loader_instance, is_package=bool(_pz_entry_flags & 1))
_pz_sys.modules[_pz_entry_name] = _pz_main
_pz_loader_instance.exec_module(_pz_main)
'''
    replacements = {
        '@@TARGET@@': repr(target.code),
        '@@PROFILE@@': repr(NATIVE_PROFILES[profile]),
        '@@VARIANT@@': repr(int(variant_word)),
        '@@BIND@@': repr(bool(bind_seal)),
        '@@SLOT@@': repr(required_handoff_slot),
        '@@MAGIC@@': repr((
            b'PYO_NATIVE_V2\0', b'PYO_NATIVE_V3\0', b'PYO_NATIVE_V4\0',
            b'PYO_NATIVE_V5\0', b'PYO_NATIVE_V6\0',
        )),
        '@@STAGE0@@': repr(stage0_name),
        '@@READER@@': repr(reader_name),
        '@@BRANCH@@': repr(target_branch),
        '@@ENTRY_MARKER@@': repr(entry_marker),
        '@@ENTRY_TICKET@@': repr(entry_ticket),
        '@@CYTHON_INIT@@': repr(cython_init_symbol),
        '@@AOT_MANIFEST@@': repr(aot_manifest_digest),
        '@@CYTHON_MANIFEST@@': repr(cython_manifest_digest),
        '@@NATIVE_FUNCTIONS@@': repr(native_routes),
        '@@AOT_GUARD@@': repr(aot_guard_mode),
    }
    for key, value in replacements.items():
        source = source.replace(key, value)
    randomized = _randomize_runtime_source(source, seed, domain ^ 0x4E4154495645)
    compile(randomized, '<pyobfuscator-native-bootstrap>', 'exec')
    _dump_path = os.environ.get('PYO_DUMP_NATIVE_BOOTSTRAP')
    if _dump_path:
        with open(_dump_path, 'w', encoding='utf-8', newline='\n') as _dump_handle:
            _dump_handle.write(randomized)
    return randomized

def _sealed_project_loader(
    sealed: _SealedProject,
    seed: Optional[int],
    domain: int,
    required_handoff_slot: str,
) -> str:
    records = [
        [dialect, route, list(lanes), nonce, cipher, tag, commitment,
         record[7] if len(record) >= 10 else CODEC_ZLIB_WRAPPED,
         record[8] if len(record) >= 10 else 0,
         record[9] if len(record) >= 10 else len(cipher),
         record[10] if len(record) >= 12 else CODEC_ZLIB_WRAPPED,
         record[11] if len(record) >= 12 else 0]
        for record in sealed.records
        for dialect, route, lanes, nonce, cipher, tag, commitment in (record[:7],)
    ]
    prelude = '\n'.join((
        '_pz_catalogs = {!r}'.format(sealed.catalogs),
        '_pz_records = {!r}'.format(records),
        '_pz_resource_directories = {!r}'.format(sealed.resource_directories),
        '_pz_root_tag = {!r}'.format(sealed.root_tag),
        '_pz_catalog_marker = {!r}'.format(sealed.catalog_marker),
        '_pz_descriptor_marker = {!r}'.format(sealed.descriptor_marker),
        '_pz_resource_marker = {!r}'.format(sealed.resource_marker),
        '_pz_entry_marker = {!r}'.format(sealed.entry_marker),
        '_pz_entry_ticket = {!r}'.format(sealed.entry_ticket),
        '_pz_catalog_route_salt = {!r}'.format(sealed.catalog_route_salt),
        '_pz_domain = {!r}'.format(int(domain)),
        '_pz_handoff_slot = {!r}'.format(required_handoff_slot),
    )) + '\n'
    runtime = r'''
import sys as _pz_sys, importlib.util as _pz_util, importlib.resources as _pz_resources, io as _pz_io, struct as _pz_struct, zlib as _pz_zlib, lzma as _pz_lzma, hashlib as _pz_hashlib, threading as _pz_threading

def _pz_xor(_pz_left, _pz_right):
    if len(_pz_left) != len(_pz_right):
        raise RuntimeError()
    return bytes(_pz_a ^ _pz_b for _pz_a, _pz_b in zip(_pz_left, _pz_right))

def _pz_stream(_pz_key, _pz_label, _pz_nonce, _pz_size):
    return b''.join(
        _pz_hashlib.blake2s(
            _pz_label + _pz_nonce + _pz_block.to_bytes(4, 'big'),
            key=_pz_key,
            digest_size=32,
        ).digest()
        for _pz_block in range((_pz_size + 31) // 32)
    )[:_pz_size]

def _pz_unpack(_pz_codec, _pz_data, _pz_plain_size):
    try:
        if _pz_codec == 0:
            _pz_plain = bytes(_pz_data)
        elif _pz_codec == 1:
            _pz_plain = _pz_zlib.decompress(_pz_data, wbits=-15)
        elif _pz_codec == 2:
            _pz_plain = _pz_lzma.decompress(_pz_data, format=_pz_lzma.FORMAT_XZ)
        elif _pz_codec == 3:
            _pz_plain = _pz_zlib.decompress(_pz_data)
        else:
            raise ValueError()
    except Exception:
        raise RuntimeError() from None
    if len(_pz_plain) != _pz_plain_size:
        raise RuntimeError()
    return _pz_plain

def _pz_pack_codec(_pz_codec, _pz_data):
    try:
        if _pz_codec == 0:
            return bytes(_pz_data)
        if _pz_codec == 1:
            _pz_compressor = _pz_zlib.compressobj(level=9, method=_pz_zlib.DEFLATED, wbits=-15)
            return _pz_compressor.compress(_pz_data) + _pz_compressor.flush()
        if _pz_codec == 2:
            return _pz_lzma.compress(_pz_data, format=_pz_lzma.FORMAT_XZ, preset=6)
        raise ValueError()
    except Exception:
        raise RuntimeError() from None

_pz_token = globals().pop(_pz_handoff_slot, None)
if type(_pz_token) is not bytes or len(_pz_token) != 32:
    raise RuntimeError()
_pz_master = _pz_hashlib.blake2s(
    _pz_domain.to_bytes(8, 'big') + _pz_catalog_marker + _pz_descriptor_marker + _pz_resource_marker,
    key=_pz_token,
    digest_size=32,
).digest()
del _pz_token

def _pz_commit(_pz_index, _pz_record):
    _pz_dialect, _pz_route, _pz_lanes, _pz_nonce, _pz_cipher, _pz_tag = _pz_record[:6]
    _pz_body = bytearray(_pz_struct.pack('>IB', _pz_index, _pz_dialect))
    _pz_body.extend(_pz_route)
    _pz_body.extend(_pz_struct.pack('>H', len(_pz_lanes)))
    for _pz_lane in _pz_lanes:
        _pz_body.extend(_pz_struct.pack('>I', len(_pz_lane)))
        _pz_body.extend(_pz_lane)
    _pz_body.extend(_pz_nonce)
    _pz_body.extend(_pz_struct.pack('>Q', len(_pz_cipher)))
    _pz_body.extend(_pz_cipher)
    _pz_body.extend(_pz_tag)
    if len(_pz_record) >= 10:
        _pz_body.extend(_pz_struct.pack(
            '>BQQ', int(_pz_record[7]), int(_pz_record[8]), int(_pz_record[9]),
        ))
    if len(_pz_record) >= 12:
        _pz_body.extend(_pz_struct.pack(
            '>BQ', int(_pz_record[10]), int(_pz_record[11]),
        ))
    return _pz_hashlib.blake2s(bytes(_pz_body), key=_pz_master, digest_size=32).digest()

def _pz_root_material():
    _pz_output = bytearray(_pz_struct.pack(
        '>HHH', len(_pz_catalogs), len(_pz_records), len(_pz_resource_directories),
    ))
    for _pz_dialect, _pz_nonce, _pz_cipher, _pz_tag in _pz_catalogs:
        _pz_output.extend(_pz_struct.pack('>BQ', _pz_dialect, len(_pz_cipher)))
        _pz_output.extend(_pz_nonce + _pz_cipher + _pz_tag)
    for _pz_record in _pz_records:
        _pz_output.extend(_pz_record[6])
    for _pz_resource in _pz_resource_directories:
        _pz_route, _pz_nonce, _pz_cipher, _pz_tag = _pz_resource[:4]
        _pz_output.extend(_pz_route)
        _pz_output.extend(_pz_struct.pack('>Q', len(_pz_cipher)))
        _pz_output.extend(_pz_nonce + _pz_cipher + _pz_tag)
        if len(_pz_resource) >= 6:
            _pz_output.extend(_pz_struct.pack(
                '>BQ', int(_pz_resource[4]), int(_pz_resource[5]),
            ))
    _pz_output.extend(_pz_struct.pack('>H', len(_pz_catalog_route_salt)))
    _pz_output.extend(_pz_catalog_route_salt)
    _pz_output.extend(_pz_struct.pack('>Q', len(_pz_entry_ticket)))
    _pz_output.extend(_pz_entry_ticket)
    return bytes(_pz_output)

for _pz_index, _pz_record in enumerate(_pz_records):
    if _pz_commit(_pz_index, _pz_record) != _pz_record[6]:
        raise RuntimeError()
if _pz_hashlib.blake2s(_pz_root_material(), key=_pz_master, digest_size=32).digest() != _pz_root_tag:
    raise RuntimeError()

_pz_resource_directory_records = {}
for _pz_record in _pz_resource_directories:
    if (
        type(_pz_record) is not tuple or len(_pz_record) not in (4, 6) or
        len(_pz_record[0]) != 16 or len(_pz_record[1]) != 16 or
        len(_pz_record[3]) != 16 or _pz_record[0] in _pz_resource_directory_records
    ):
        raise RuntimeError()
    if len(_pz_record) == 6 and (
        type(_pz_record[4]) is not int or _pz_record[4] not in (0, 1, 2) or
        type(_pz_record[5]) is not int or _pz_record[5] < 0
    ):
        raise RuntimeError()
    _pz_resource_directory_records[_pz_record[0]] = _pz_record
_pz_resource_directory_cache = {}
_pz_resource_directory_lock = _pz_threading.RLock()

def _pz_resource_directory_route(_pz_package, _pz_relative):
    if not isinstance(_pz_package, str) or not isinstance(_pz_relative, str):
        raise RuntimeError()
    if _pz_package and any(not _pz_part.isidentifier() for _pz_part in _pz_package.split('.')):
        raise RuntimeError()
    if (
        _pz_relative.startswith('/') or _pz_relative.endswith('/') or '\\' in _pz_relative or
        any(_pz_part in ('', '.', '..') for _pz_part in _pz_relative.split('/'))
    ) and _pz_relative:
        raise RuntimeError()
    _pz_name = (_pz_package + '\0' + _pz_relative).encode('utf-8')
    return _pz_hashlib.blake2s(
        b'pyobfuscator-resource-directory-route-v1\0' + _pz_name,
        key=_pz_master,
        digest_size=16,
    ).digest()

def _pz_resource_directory(_pz_package, _pz_relative=''):
    _pz_route = _pz_resource_directory_route(_pz_package, _pz_relative)
    _pz_cached = _pz_resource_directory_cache.get(_pz_route)
    if _pz_cached is not None:
        return _pz_cached
    _pz_record = _pz_resource_directory_records.get(_pz_route)
    if _pz_record is None:
        return None
    with _pz_resource_directory_lock:
        _pz_cached = _pz_resource_directory_cache.get(_pz_route)
        if _pz_cached is not None:
            return _pz_cached
        _pz_route_value, _pz_nonce, _pz_cipher, _pz_tag = _pz_record[:4]
        _pz_key = _pz_hashlib.blake2s(
            b'project-resource-directory-key-v1\0' + _pz_route + _pz_resource_marker,
            key=_pz_master,
            digest_size=32,
        ).digest()
        _pz_plain = _pz_xor(
            _pz_cipher,
            _pz_stream(
                _pz_key, b'project-resource-directory-v1' + _pz_route,
                _pz_nonce, len(_pz_cipher),
            ),
        )
        if len(_pz_record) == 6:
            _pz_codec = _pz_record[4]
            _pz_plain_size = _pz_record[5]
            _pz_expected_tag = _pz_hashlib.blake2s(
                b'project-resource-directory-tag-v2\0' + _pz_route + _pz_nonce +
                bytes((_pz_codec,)) + _pz_plain_size.to_bytes(8, 'big') + _pz_plain,
                key=_pz_key,
                digest_size=16,
            ).digest()
            if _pz_expected_tag != _pz_tag:
                raise RuntimeError()
            _pz_plain = _pz_unpack(_pz_codec, _pz_plain, _pz_plain_size)
        elif _pz_hashlib.blake2s(
            b'project-resource-directory-tag-v1\0' + _pz_route + _pz_nonce + _pz_plain,
            key=_pz_key,
            digest_size=16,
        ).digest() != _pz_tag:
            raise RuntimeError()
        if not _pz_plain.startswith(_pz_resource_marker + _pz_route):
            raise RuntimeError()
        _pz_cursor = len(_pz_resource_marker) + len(_pz_route)
        if _pz_cursor + 2 > len(_pz_plain):
            raise RuntimeError()
        _pz_count = int.from_bytes(_pz_plain[_pz_cursor:_pz_cursor + 2], 'big')
        _pz_cursor += 2
        _pz_children = []
        _pz_seen = set()
        for _ in range(_pz_count):
            if _pz_cursor + 3 > len(_pz_plain):
                raise RuntimeError()
            _pz_flags, _pz_size = _pz_struct.unpack('>BH', _pz_plain[_pz_cursor:_pz_cursor + 3])
            _pz_cursor += 3
            if _pz_flags not in (1, 2, 3) or not _pz_size or _pz_cursor + _pz_size > len(_pz_plain):
                raise RuntimeError()
            try:
                _pz_child = _pz_plain[_pz_cursor:_pz_cursor + _pz_size].decode('utf-8')
            except UnicodeError:
                raise RuntimeError() from None
            _pz_cursor += _pz_size
            if (
                not _pz_child or _pz_child in ('.', '..') or '/' in _pz_child or
                '\\' in _pz_child or _pz_child in _pz_seen
            ):
                raise RuntimeError()
            _pz_seen.add(_pz_child)
            _pz_children.append((_pz_child, _pz_flags))
        if _pz_cursor != len(_pz_plain) or _pz_children != sorted(_pz_children):
            raise RuntimeError()
        _pz_cached = tuple(_pz_children)
        _pz_resource_directory_cache[_pz_route] = _pz_cached
        return _pz_cached

def _pz_catalog_key(_pz_index):
    return _pz_hashlib.blake2s(
        b'project-catalog-key-v2\0' + _pz_index.to_bytes(4, 'big') + _pz_catalog_marker,
        key=_pz_master,
        digest_size=32,
    ).digest()

def _pz_catalog_shard(_pz_route):
    if not _pz_catalogs:
        raise RuntimeError()
    return int.from_bytes(
        _pz_hashlib.blake2s(
            b'project-catalog-route-v2\0' + _pz_catalog_route_salt + _pz_route,
            key=_pz_master,
            digest_size=4,
        ).digest(),
        'big',
    ) % len(_pz_catalogs)

def _pz_entry(_pz_body, _pz_trailer=0):
    if len(_pz_body) < 24 + _pz_trailer:
        raise RuntimeError()
    _pz_kind, _pz_flags, _pz_index, _pz_route, _pz_size = _pz_struct.unpack(
        '>BBI16sH', _pz_body[:24],
    )
    if len(_pz_body) != 24 + _pz_size + _pz_trailer:
        raise RuntimeError()
    _pz_name = _pz_body[24:24 + _pz_size]
    return (_pz_kind, _pz_flags, _pz_index, _pz_route, _pz_name)

def _pz_take_factory(_pz_plain, _pz_start):
    _pz_state = [_pz_start]
    def _pz_take(_pz_size):
        _pz_cursor = _pz_state[0]
        if _pz_size < 0 or _pz_cursor + _pz_size > len(_pz_plain):
            raise RuntimeError()
        _pz_data = _pz_plain[_pz_cursor:_pz_cursor + _pz_size]
        _pz_state[0] = _pz_cursor + _pz_size
        return _pz_data
    return _pz_state, _pz_take

def _pz_parse_chain(_pz_plain, _pz_key):
    if not _pz_plain.startswith(_pz_catalog_marker):
        raise RuntimeError()
    _pz_state, _pz_take = _pz_take_factory(_pz_plain, len(_pz_catalog_marker))
    _pz_count = int.from_bytes(_pz_take(2), 'big')
    _pz_chain = _pz_hashlib.blake2s(b'catalog-chain', key=_pz_key, digest_size=16).digest()
    _pz_entries = []
    for _ in range(_pz_count):
        _pz_size = int.from_bytes(_pz_take(4), 'big')
        _pz_body = _pz_take(_pz_size)
        _pz_leaf = _pz_take(16)
        if _pz_hashlib.blake2s(_pz_chain + _pz_body, key=_pz_key, digest_size=16).digest() != _pz_leaf:
            raise RuntimeError()
        _pz_entries.append(_pz_entry(_pz_body))
        _pz_chain = _pz_leaf
    if _pz_take(16) != _pz_chain or _pz_state[0] != len(_pz_plain):
        raise RuntimeError()
    return _pz_entries

def _pz_parse_tree(_pz_plain, _pz_key):
    if not _pz_plain.startswith(_pz_catalog_marker):
        raise RuntimeError()
    _pz_state, _pz_take = _pz_take_factory(_pz_plain, len(_pz_catalog_marker))
    _pz_count = int.from_bytes(_pz_take(2), 'big')
    _pz_root = int.from_bytes(_pz_take(4), 'big')
    if not _pz_count or _pz_root >= _pz_count:
        raise RuntimeError()
    _pz_nodes = []
    _pz_leaves = []
    for _pz_ordinal in range(_pz_count):
        _pz_size = int.from_bytes(_pz_take(4), 'big')
        _pz_body = _pz_take(_pz_size)
        _pz_leaf = _pz_take(16)
        if _pz_hashlib.blake2s(
            _pz_ordinal.to_bytes(4, 'big') + _pz_body,
            key=_pz_key,
            digest_size=16,
        ).digest() != _pz_leaf:
            raise RuntimeError()
        _pz_entry_data = _pz_entry(_pz_body, 8)
        _pz_left, _pz_right = _pz_struct.unpack('>II', _pz_body[-8:])
        if any(_pz_child != 0xffffffff and _pz_child >= _pz_count for _pz_child in (_pz_left, _pz_right)):
            raise RuntimeError()
        _pz_nodes.append((_pz_entry_data, _pz_left, _pz_right))
        _pz_leaves.append(_pz_leaf)
    if _pz_hashlib.blake2s(b''.join(_pz_leaves), key=_pz_key, digest_size=16).digest() != _pz_take(16):
        raise RuntimeError()
    if _pz_state[0] != len(_pz_plain):
        raise RuntimeError()
    _pz_stack = []
    _pz_cursor = _pz_root
    _pz_ordered = []
    _pz_seen = set()
    while _pz_stack or _pz_cursor != 0xffffffff:
        while _pz_cursor != 0xffffffff:
            if _pz_cursor in _pz_seen:
                raise RuntimeError()
            _pz_seen.add(_pz_cursor)
            _pz_stack.append(_pz_cursor)
            _pz_cursor = _pz_nodes[_pz_cursor][1]
        _pz_cursor = _pz_stack.pop()
        _pz_ordered.append(_pz_nodes[_pz_cursor][0])
        _pz_cursor = _pz_nodes[_pz_cursor][2]
    if len(_pz_seen) != _pz_count or any(
        _pz_ordered[_pz_index][3] >= _pz_ordered[_pz_index + 1][3]
        for _pz_index in range(len(_pz_ordered) - 1)
    ):
        raise RuntimeError()
    return _pz_ordered

def _pz_parse_ring(_pz_plain, _pz_key):
    if not _pz_plain.startswith(_pz_catalog_marker):
        raise RuntimeError()
    _pz_state, _pz_take = _pz_take_factory(_pz_plain, len(_pz_catalog_marker))
    _pz_count = int.from_bytes(_pz_take(2), 'big')
    _pz_start = int.from_bytes(_pz_take(4), 'big')
    _pz_stride = int.from_bytes(_pz_take(4), 'big')
    if not _pz_count or _pz_start >= _pz_count or not _pz_stride:
        raise RuntimeError()
    _pz_nodes = []
    for _ in range(_pz_count):
        _pz_size = int.from_bytes(_pz_take(4), 'big')
        _pz_next = int.from_bytes(_pz_take(4), 'big')
        _pz_body = _pz_take(_pz_size)
        _pz_tag = _pz_take(16)
        _pz_nodes.append((_pz_entry(_pz_body), _pz_next, _pz_body, _pz_tag))
    _pz_final = _pz_take(16)
    if _pz_state[0] != len(_pz_plain):
        raise RuntimeError()
    _pz_chain = _pz_hashlib.blake2s(b'catalog-ring', key=_pz_key, digest_size=16).digest()
    _pz_cursor = _pz_start
    _pz_seen = set()
    _pz_entries = []
    for _ in range(_pz_count):
        if _pz_cursor in _pz_seen:
            raise RuntimeError()
        _pz_seen.add(_pz_cursor)
        _pz_entry_data, _pz_next, _pz_body, _pz_tag = _pz_nodes[_pz_cursor]
        _pz_expected = (_pz_cursor + _pz_stride) % _pz_count
        if _pz_next != _pz_expected or _pz_hashlib.blake2s(
            _pz_chain + _pz_cursor.to_bytes(4, 'big') + _pz_next.to_bytes(4, 'big') + _pz_body,
            key=_pz_key,
            digest_size=16,
        ).digest() != _pz_tag:
            raise RuntimeError()
        _pz_entries.append(_pz_entry_data)
        _pz_chain = _pz_tag
        _pz_cursor = _pz_next
    if _pz_chain != _pz_final or len(_pz_seen) != _pz_count:
        raise RuntimeError()
    return _pz_entries

_pz_catalog_cache = {}
_pz_catalog_locks = [_pz_threading.RLock() for _ in _pz_catalogs]

def _pz_catalog_entries(_pz_shard):
    if type(_pz_shard) is not int or _pz_shard < 0 or _pz_shard >= len(_pz_catalogs):
        raise RuntimeError()
    _pz_cached = _pz_catalog_cache.get(_pz_shard)
    if _pz_cached is not None:
        return _pz_cached
    with _pz_catalog_locks[_pz_shard]:
        _pz_cached = _pz_catalog_cache.get(_pz_shard)
        if _pz_cached is not None:
            return _pz_cached
        _pz_dialect, _pz_nonce, _pz_cipher, _pz_tag = _pz_catalogs[_pz_shard]
        _pz_validated = []
        _pz_key = _pz_catalog_key(_pz_shard)
        _pz_plain = _pz_xor(
            _pz_cipher,
            _pz_stream(_pz_key, b'project-catalog-v2', _pz_nonce, len(_pz_cipher)),
        )
        if _pz_hashlib.blake2s(
            b'project-catalog-tag-v2\0' + bytes((_pz_dialect,)) + _pz_nonce + _pz_plain,
            key=_pz_key,
            digest_size=16,
        ).digest() != _pz_tag:
            raise RuntimeError()
        if _pz_dialect == 0:
            _pz_entries = _pz_parse_chain(_pz_plain, _pz_key)
        elif _pz_dialect == 1:
            _pz_entries = _pz_parse_tree(_pz_plain, _pz_key)
        elif _pz_dialect == 2:
            _pz_entries = _pz_parse_ring(_pz_plain, _pz_key)
        else:
            raise RuntimeError()
        for _pz_entry_data in _pz_entries:
            _pz_kind, _pz_flags, _pz_index, _pz_route, _pz_name = _pz_entry_data
            if (
                _pz_kind not in (0, 1) or _pz_index >= len(_pz_records) or
                _pz_records[_pz_index][1] != _pz_route or
                _pz_catalog_shard(_pz_route) != _pz_shard or
                _pz_hashlib.blake2s(
                    b'pyobfuscator-project-route-v2\0' + bytes((_pz_kind,)) + _pz_name,
                    key=_pz_master,
                    digest_size=16,
                ).digest() != _pz_route
            ):
                raise RuntimeError()
            if any(_pz_item[3] == _pz_route for _pz_item in _pz_validated):
                raise RuntimeError()
            _pz_validated.append(_pz_entry_data)
        if not _pz_validated:
            raise RuntimeError()
        _pz_cached = tuple(_pz_validated)
        _pz_catalog_cache[_pz_shard] = _pz_cached
        return _pz_cached

def _pz_catalog_entry(_pz_kind, _pz_name):
    _pz_route = _pz_hashlib.blake2s(
        b'pyobfuscator-project-route-v2\0' + bytes((_pz_kind,)) + _pz_name,
        key=_pz_master,
        digest_size=16,
    ).digest()
    for _pz_entry_data in _pz_catalog_entries(_pz_catalog_shard(_pz_route)):
        if _pz_entry_data[3] == _pz_route:
            if _pz_entry_data[0] != _pz_kind or _pz_entry_data[4] != _pz_name:
                raise RuntimeError()
            return _pz_entry_data
    return None

def _pz_entry_ticket_value():
    if len(_pz_entry_ticket) < 32:
        raise RuntimeError()
    _pz_nonce = _pz_entry_ticket[:16]
    _pz_cipher = _pz_entry_ticket[16:-16]
    _pz_tag = _pz_entry_ticket[-16:]
    _pz_plain = _pz_xor(
        _pz_cipher,
        _pz_stream(_pz_master, b'project-entry-v2', _pz_nonce, len(_pz_cipher)),
    )
    if _pz_hashlib.blake2s(
        b'project-entry-tag-v2\0' + _pz_nonce + _pz_plain,
        key=_pz_master,
        digest_size=16,
    ).digest() != _pz_tag or not _pz_plain.startswith(_pz_entry_marker):
        raise RuntimeError()
    _pz_cursor = len(_pz_entry_marker)
    if _pz_cursor + 3 > len(_pz_plain):
        raise RuntimeError()
    _pz_flags, _pz_size = _pz_struct.unpack('>BH', _pz_plain[_pz_cursor:_pz_cursor + 3])
    _pz_cursor += 3
    if _pz_cursor + _pz_size != len(_pz_plain) or _pz_flags & ~3:
        raise RuntimeError()
    try:
        _pz_name = _pz_plain[_pz_cursor:_pz_cursor + _pz_size].decode('utf-8')
    except UnicodeError:
        raise RuntimeError() from None
    if not _pz_name or any(not _pz_part.isidentifier() for _pz_part in _pz_name.split('.')):
        raise RuntimeError()
    return _pz_name, _pz_flags

_pz_record_locks = [_pz_threading.RLock() for _ in _pz_records]

def _pz_descriptor_key(_pz_route):
    return _pz_hashlib.blake2s(
        b'project-descriptor-key-v2\0' + _pz_route + _pz_descriptor_marker,
        key=_pz_master,
        digest_size=32,
    ).digest()

def _pz_descriptor_sealed(_pz_record):
    _pz_dialect = _pz_record[0]
    _pz_lanes = _pz_record[2]
    if _pz_dialect == 0:
        if len(_pz_lanes) != 1:
            raise RuntimeError()
        return _pz_lanes[0]
    if _pz_dialect == 1:
        _pz_parts = {}
        for _pz_lane in _pz_lanes:
            if len(_pz_lane) < 4:
                raise RuntimeError()
            _pz_index, _pz_size = _pz_struct.unpack('>HH', _pz_lane[:4])
            if _pz_index in _pz_parts or len(_pz_lane) != 4 + _pz_size:
                raise RuntimeError()
            _pz_parts[_pz_index] = _pz_lane[4:]
        if sorted(_pz_parts) != list(range(len(_pz_lanes))):
            raise RuntimeError()
        return b''.join(_pz_parts[_pz_index] for _pz_index in range(len(_pz_lanes)))
    if _pz_dialect == 2:
        if len(_pz_lanes) < 2 or len({len(_pz_lane) for _pz_lane in _pz_lanes}) != 1:
            raise RuntimeError()
        _pz_output = bytearray(_pz_lanes[0])
        for _pz_lane in _pz_lanes[1:]:
            for _pz_index, _pz_value in enumerate(_pz_lane):
                _pz_output[_pz_index] ^= _pz_value
        return bytes(_pz_output)
    raise RuntimeError()

def _pz_descriptor_lanes(_pz_sealed, _pz_dialect, _pz_key, _pz_nonce, _pz_epoch):
    if _pz_dialect == 0:
        return [_pz_sealed]
    if _pz_dialect == 1:
        _pz_count = 3 if len(_pz_sealed) >= 3 else 1
        _pz_boundaries = [len(_pz_sealed) * _pz_index // _pz_count for _pz_index in range(_pz_count + 1)]
        _pz_lanes = [
            _pz_struct.pack('>HH', _pz_index, _pz_boundaries[_pz_index + 1] - _pz_boundaries[_pz_index]) +
            _pz_sealed[_pz_boundaries[_pz_index]:_pz_boundaries[_pz_index + 1]]
            for _pz_index in range(_pz_count)
        ]
        _pz_shift = _pz_epoch % len(_pz_lanes)
        return _pz_lanes[_pz_shift:] + _pz_lanes[:_pz_shift]
    if _pz_dialect == 2:
        _pz_lanes = [
            _pz_stream(
                _pz_key, b'project-descriptor-share' + bytes((_pz_index,)),
                _pz_nonce, len(_pz_sealed),
            )
            for _pz_index in range(3)
        ]
        _pz_final = _pz_sealed
        for _pz_lane in _pz_lanes:
            _pz_final = _pz_xor(_pz_final, _pz_lane)
        _pz_lanes.append(_pz_final)
        return _pz_lanes
    raise RuntimeError()

def _pz_parse_descriptor(_pz_index, _pz_record):
    if _pz_commit(_pz_index, _pz_record) != _pz_record[6]:
        raise RuntimeError()
    _pz_route = _pz_record[1]
    _pz_key = _pz_descriptor_key(_pz_route)
    _pz_sealed = _pz_descriptor_sealed(_pz_record)
    if len(_pz_sealed) < 32:
        raise RuntimeError()
    _pz_nonce, _pz_cipher, _pz_tag = _pz_sealed[:16], _pz_sealed[16:-16], _pz_sealed[-16:]
    _pz_packed = _pz_xor(
        _pz_cipher,
        _pz_stream(_pz_key, b'project-descriptor-v2' + _pz_route, _pz_nonce, len(_pz_cipher)),
    )
    if len(_pz_record) >= 12:
        _pz_descriptor_codec = _pz_record[10]
        _pz_descriptor_plain_size = _pz_record[11]
        if (
            _pz_descriptor_codec not in (0, 1, 2) or
            type(_pz_descriptor_plain_size) is not int or
            _pz_descriptor_plain_size < 0
        ):
            raise RuntimeError()
        if _pz_hashlib.blake2s(
            b'project-descriptor-tag-v3\0' + _pz_route + _pz_nonce +
            bytes((_pz_descriptor_codec,)) +
            _pz_descriptor_plain_size.to_bytes(8, 'big') + _pz_cipher,
            key=_pz_key,
            digest_size=16,
        ).digest() != _pz_tag:
            raise RuntimeError()
        _pz_plain = _pz_unpack(
            _pz_descriptor_codec, _pz_packed, _pz_descriptor_plain_size,
        )
    else:
        _pz_descriptor_codec = 3
        _pz_descriptor_plain_size = len(_pz_packed)
        if _pz_hashlib.blake2s(
            b'project-descriptor-tag-v2\0' + _pz_route + _pz_nonce + _pz_packed,
            key=_pz_key,
            digest_size=16,
        ).digest() != _pz_tag:
            raise RuntimeError()
        _pz_plain = _pz_packed
    if not _pz_plain.startswith(_pz_descriptor_marker):
        raise RuntimeError()
    _pz_cursor = len(_pz_descriptor_marker)
    _pz_payload_codec = 3
    if _pz_plain[_pz_cursor:_pz_cursor + 2] == b'\x03P':
        if _pz_cursor + 3 > len(_pz_plain):
            raise RuntimeError()
        _pz_payload_codec = _pz_plain[_pz_cursor + 2]
        if _pz_payload_codec not in (0, 1, 2):
            raise RuntimeError()
        _pz_cursor += 3
    _pz_fixed = _pz_struct.calcsize('>I16sBBQQQ32s32sH')
    if _pz_cursor + _pz_fixed > len(_pz_plain):
        raise RuntimeError()
    _pz_values = _pz_struct.unpack('>I16sBBQQQ32s32sH', _pz_plain[_pz_cursor:_pz_cursor + _pz_fixed])
    _pz_cursor += _pz_fixed
    (_pz_stored_index, _pz_stored_route, _pz_kind, _pz_flags, _pz_epoch,
     _pz_plain_size, _pz_packed_size, _pz_digest, _pz_payload_key, _pz_name_size) = _pz_values
    if _pz_cursor + _pz_name_size > len(_pz_plain):
        raise RuntimeError()
    _pz_name = _pz_plain[_pz_cursor:_pz_cursor + _pz_name_size]
    _pz_cursor += _pz_name_size
    if _pz_cursor >= len(_pz_plain):
        raise RuntimeError()
    _pz_seal_size = _pz_plain[_pz_cursor]
    _pz_cursor += 1
    if _pz_cursor + _pz_seal_size + 9 > len(_pz_plain):
        raise RuntimeError()
    try:
        _pz_seal_name = _pz_plain[_pz_cursor:_pz_cursor + _pz_seal_size].decode('ascii')
    except UnicodeError:
        raise RuntimeError() from None
    _pz_cursor += _pz_seal_size
    _pz_seal_secret = int.from_bytes(_pz_plain[_pz_cursor:_pz_cursor + 8], 'big')
    _pz_cursor += 8
    _pz_drift_count = _pz_plain[_pz_cursor]
    _pz_cursor += 1
    _pz_drifts = []
    for _ in range(_pz_drift_count):
        if _pz_cursor >= len(_pz_plain):
            raise RuntimeError()
        _pz_size = _pz_plain[_pz_cursor]
        _pz_cursor += 1
        if _pz_cursor + _pz_size > len(_pz_plain):
            raise RuntimeError()
        try:
            _pz_drifts.append(_pz_plain[_pz_cursor:_pz_cursor + _pz_size].decode('ascii'))
        except UnicodeError:
            raise RuntimeError() from None
        _pz_cursor += _pz_size
    if (
        _pz_cursor != len(_pz_plain) or _pz_stored_index != _pz_index or
        _pz_stored_route != _pz_route or not _pz_payload_key or
        _pz_payload_codec != (_pz_record[7] if len(_pz_record) >= 10 else 3) or
        (_pz_seal_name and not _pz_seal_name.isidentifier()) or
        any(not _pz_name.isidentifier() for _pz_name in _pz_drifts)
    ):
        raise RuntimeError()
    return (
        _pz_stored_index, _pz_stored_route, _pz_kind, _pz_flags, _pz_epoch,
        _pz_plain_size, _pz_packed_size, _pz_digest, _pz_payload_key, _pz_name,
        _pz_seal_name, _pz_seal_secret, tuple(_pz_drifts), _pz_payload_codec,
        _pz_descriptor_codec, _pz_descriptor_plain_size,
    )

def _pz_pack_descriptor(_pz_meta):
    (_pz_index, _pz_route, _pz_kind, _pz_flags, _pz_epoch, _pz_plain_size,
     _pz_packed_size, _pz_digest, _pz_payload_key, _pz_name, _pz_seal_name,
     _pz_seal_secret, _pz_drifts, _pz_payload_codec, _pz_descriptor_codec,
     _pz_descriptor_plain_size) = _pz_meta
    _pz_seal_bytes = _pz_seal_name.encode('ascii')
    _pz_output = bytearray(_pz_descriptor_marker)
    if _pz_payload_codec != 3:
        _pz_output.extend(b'\x03P' + bytes((_pz_payload_codec,)))
    _pz_output.extend(_pz_struct.pack(
        '>I16sBBQQQ32s32sH', _pz_index, _pz_route, _pz_kind, _pz_flags,
        _pz_epoch, _pz_plain_size, _pz_packed_size, _pz_digest,
        _pz_payload_key, len(_pz_name),
    ))
    _pz_output.extend(_pz_name)
    _pz_output.extend(bytes((len(_pz_seal_bytes),)))
    _pz_output.extend(_pz_seal_bytes)
    _pz_output.extend(_pz_seal_secret.to_bytes(8, 'big'))
    _pz_output.extend(bytes((len(_pz_drifts),)))
    for _pz_drift in _pz_drifts:
        _pz_encoded = _pz_drift.encode('ascii')
        _pz_output.extend(bytes((len(_pz_encoded),)))
        _pz_output.extend(_pz_encoded)
    _pz_plain = bytes(_pz_output)
    if _pz_descriptor_codec == 3:
        if _pz_descriptor_plain_size != len(_pz_plain):
            raise RuntimeError()
        return _pz_plain
    if _pz_descriptor_codec not in (0, 1, 2) or _pz_descriptor_plain_size != len(_pz_plain):
        raise RuntimeError()
    return _pz_pack_codec(_pz_descriptor_codec, _pz_plain)

def _pz_open_record(_pz_kind, _pz_name):
    _pz_route = _pz_hashlib.blake2s(
        b'pyobfuscator-project-route-v2\0' + bytes((_pz_kind,)) + _pz_name,
        key=_pz_master,
        digest_size=16,
    ).digest()
    _pz_catalog_data = _pz_catalog_entry(_pz_kind, _pz_name)
    if _pz_catalog_data is None:
        raise KeyError()
    _pz_index = _pz_catalog_data[2]
    _pz_record = _pz_records[_pz_index]
    _pz_meta = _pz_parse_descriptor(_pz_index, _pz_record)
    if (
        _pz_meta[1] != _pz_route or _pz_meta[2] != _pz_kind or
        _pz_meta[3] != _pz_catalog_data[1] or _pz_meta[9] != _pz_name
    ):
        raise RuntimeError()
    _pz_epoch = _pz_meta[4]
    _pz_payload_key = _pz_meta[8]
    _pz_codec = _pz_meta[13]
    _pz_nonce, _pz_cipher, _pz_tag = _pz_record[3:6]
    _pz_packed = _pz_xor(
        _pz_cipher,
        _pz_stream(_pz_payload_key, b'project-payload-v2' + _pz_route, _pz_nonce, len(_pz_cipher)),
    )
    if len(_pz_packed) != (_pz_record[9] if len(_pz_record) >= 10 else _pz_meta[6]):
        raise RuntimeError()
    if _pz_codec == 3:
        _pz_expected_payload_tag = _pz_hashlib.blake2s(
            b'project-payload-tag-v2\0' + _pz_route + _pz_epoch.to_bytes(8, 'big') +
            _pz_nonce + _pz_cipher,
            key=_pz_payload_key,
            digest_size=16,
        ).digest()
    else:
        _pz_expected_payload_tag = _pz_hashlib.blake2s(
            b'project-payload-tag-v2\0' + _pz_route + _pz_epoch.to_bytes(8, 'big') +
            _pz_nonce + bytes((_pz_codec,)) + _pz_meta[5].to_bytes(8, 'big') + _pz_cipher,
            key=_pz_payload_key,
            digest_size=16,
        ).digest()
    if _pz_expected_payload_tag != _pz_tag:
        raise RuntimeError()
    _pz_plain = _pz_unpack(_pz_codec, _pz_packed, _pz_meta[5])
    if len(_pz_plain) != _pz_meta[5] or _pz_hashlib.blake2s(_pz_plain, digest_size=32).digest() != _pz_meta[7]:
        raise RuntimeError()

    _pz_next_epoch = _pz_epoch + 1
    _pz_next_key = _pz_hashlib.blake2s(
        b'project-ratchet-key-v2\0' + _pz_route + _pz_next_epoch.to_bytes(8, 'big') + _pz_record[6],
        key=_pz_payload_key,
        digest_size=32,
    ).digest()
    _pz_next_nonce = _pz_hashlib.blake2s(
        b'project-ratchet-nonce-v2\0' + _pz_route + _pz_next_epoch.to_bytes(8, 'big') + _pz_tag,
        key=_pz_next_key,
        digest_size=16,
    ).digest()
    _pz_next_cipher = _pz_xor(
        _pz_packed,
        _pz_stream(_pz_next_key, b'project-payload-v2' + _pz_route, _pz_next_nonce, len(_pz_packed)),
    )
    if _pz_codec == 3:
        _pz_next_tag = _pz_hashlib.blake2s(
            b'project-payload-tag-v2\0' + _pz_route + _pz_next_epoch.to_bytes(8, 'big') +
            _pz_next_nonce + _pz_next_cipher,
            key=_pz_next_key,
            digest_size=16,
        ).digest()
    else:
        _pz_next_tag = _pz_hashlib.blake2s(
            b'project-payload-tag-v2\0' + _pz_route + _pz_next_epoch.to_bytes(8, 'big') +
            _pz_next_nonce + bytes((_pz_codec,)) + _pz_meta[5].to_bytes(8, 'big') + _pz_next_cipher,
            key=_pz_next_key,
            digest_size=16,
        ).digest()
    _pz_next_meta = list(_pz_meta)
    _pz_next_meta[4] = _pz_next_epoch
    _pz_next_meta[8] = _pz_next_key
    _pz_descriptor = _pz_pack_descriptor(tuple(_pz_next_meta))
    _pz_descriptor_codec = _pz_next_meta[14]
    _pz_descriptor_plain_size = _pz_next_meta[15]
    _pz_descriptor_key_value = _pz_descriptor_key(_pz_route)
    _pz_descriptor_nonce = _pz_hashlib.blake2s(
        b'project-descriptor-ratchet-v2\0' + _pz_route + _pz_next_epoch.to_bytes(8, 'big') + _pz_record[6],
        key=_pz_descriptor_key_value,
        digest_size=16,
    ).digest()
    _pz_descriptor_cipher = _pz_xor(
        _pz_descriptor,
        _pz_stream(
            _pz_descriptor_key_value, b'project-descriptor-v2' + _pz_route,
            _pz_descriptor_nonce, len(_pz_descriptor),
        ),
    )
    _pz_descriptor_tag = _pz_hashlib.blake2s(
        (
            b'project-descriptor-tag-v3\0' + _pz_route + _pz_descriptor_nonce +
            bytes((_pz_descriptor_codec,)) +
            _pz_descriptor_plain_size.to_bytes(8, 'big') + _pz_descriptor_cipher
        ) if _pz_descriptor_codec != 3 else (
            b'project-descriptor-tag-v2\0' + _pz_route + _pz_descriptor_nonce +
            _pz_descriptor_cipher
        ),
        key=_pz_descriptor_key_value,
        digest_size=16,
    ).digest()
    _pz_descriptor_sealed_value = _pz_descriptor_nonce + _pz_descriptor_cipher + _pz_descriptor_tag
    _pz_record[2] = _pz_descriptor_lanes(
        _pz_descriptor_sealed_value, _pz_record[0], _pz_descriptor_key_value,
        _pz_descriptor_nonce, _pz_next_epoch,
    )
    _pz_record[3:6] = [_pz_next_nonce, _pz_next_cipher, _pz_next_tag]
    _pz_record[6] = _pz_commit(_pz_index, _pz_record)
    return bytearray(_pz_plain), _pz_meta[3], (_pz_meta[10], _pz_meta[11], _pz_meta[12])

def _pz_open(_pz_kind, _pz_name):
    _pz_entry_data = _pz_catalog_entry(_pz_kind, _pz_name)
    if _pz_entry_data is None:
        raise KeyError()
    with _pz_record_locks[_pz_entry_data[2]]:
        return _pz_open_record(_pz_kind, _pz_name)

def _pz_inject(_pz_scope, _pz_context):
    _pz_seal_name, _pz_seal_secret, _pz_drifts = _pz_context
    if _pz_seal_name:
        _pz_scope[_pz_seal_name] = _pz_seal_secret
    for _pz_drift in _pz_drifts:
        _pz_scope[_pz_drift] = 0

def _pz_module_entry(_pz_fullname):
    _pz_name = _pz_fullname.encode('utf-8')
    return _pz_catalog_entry(0, _pz_name)

def _pz_execute(_pz_scope, _pz_fullname, _pz_main=False):
    try:
        _pz_source, _pz_flags, _pz_context = _pz_open(0, _pz_fullname.encode('utf-8'))
    except KeyError:
        raise ImportError() from None
    _pz_package = _pz_fullname if _pz_flags & 1 else _pz_fullname.rpartition('.')[0]
    _pz_pseudo = 'sealed:/' + _pz_fullname.replace('.', '/') + ('/__init__.py' if _pz_flags & 1 else '.py')
    _pz_scope['__file__'] = _pz_pseudo
    _pz_scope['__package__'] = _pz_package
    if _pz_flags & 1:
        _pz_scope['__path__'] = [_pz_pseudo.rsplit('/', 1)[0]]
    _pz_inject(_pz_scope, _pz_context)
    try:
        _pz_code = compile(bytes(_pz_source), _pz_pseudo, 'exec')
    except (UnicodeError, SyntaxError):
        raise RuntimeError() from None
    finally:
        for _pz_index in range(len(_pz_source)):
            _pz_source[_pz_index] = 0
    exec(_pz_code, _pz_scope, _pz_scope)

def _pz_resource_bytes(_pz_package, _pz_relative):
    _pz_name = (_pz_package + '\0' + _pz_relative).encode('utf-8')
    try:
        _pz_buffer, _, _ = _pz_open(1, _pz_name)
    except KeyError:
        raise FileNotFoundError(_pz_relative) from None
    try:
        return bytes(_pz_buffer)
    finally:
        for _pz_index in range(len(_pz_buffer)):
            _pz_buffer[_pz_index] = 0

def _pz_resource_exists(_pz_package, _pz_relative):
    if not _pz_relative:
        return False
    _pz_name = (_pz_package + '\0' + _pz_relative).encode('utf-8')
    return _pz_catalog_entry(1, _pz_name) is not None

def _pz_resource_children(_pz_package, _pz_relative=''):
    _pz_children = _pz_resource_directory(_pz_package, _pz_relative)
    return () if _pz_children is None else _pz_children

class _pz_node:
    def __init__(self, _pz_package, _pz_parts=()):
        self._pz_package = _pz_package
        self._pz_parts = tuple(_pz_parts)
    @property
    def name(self):
        return self._pz_parts[-1] if self._pz_parts else self._pz_package.rpartition('.')[2]
    def _key(self):
        return self._pz_package, '/'.join(self._pz_parts)
    def is_file(self):
        return _pz_resource_exists(*self._key())
    def is_dir(self):
        return _pz_resource_directory(*self._key()) is not None
    def iterdir(self):
        return iter(
            _pz_node(self._pz_package, self._pz_parts + (_pz_child,))
            for _pz_child, _pz_flags in _pz_resource_children(*self._key())
        )
    def joinpath(self, *_pz_parts):
        _pz_items = list(self._pz_parts)
        for _pz_part in _pz_parts:
            _pz_items.extend(_pz_piece for _pz_piece in str(_pz_part).replace('\\', '/').split('/') if _pz_piece)
        return _pz_node(self._pz_package, tuple(_pz_items))
    def __truediv__(self, _pz_child):
        return self.joinpath(_pz_child)
    def open(self, _pz_mode='r', *args, **kwargs):
        if _pz_mode not in ('r', 'rb'):
            raise ValueError()
        _pz_data = _pz_resource_bytes(*self._key())
        if _pz_mode == 'rb':
            return _pz_io.BytesIO(_pz_data)
        return _pz_io.StringIO(_pz_data.decode(kwargs.get('encoding', 'utf-8'), kwargs.get('errors', 'strict')))
    def read_bytes(self):
        return _pz_resource_bytes(*self._key())
    def read_text(self, _pz_encoding=None, _pz_errors=None, **_pz_kwargs):
        if _pz_encoding is None:
            _pz_encoding = _pz_kwargs.pop('encoding', None)
        if _pz_errors is None:
            _pz_errors = _pz_kwargs.pop('errors', None)
        if _pz_kwargs:
            raise TypeError()
        return self.read_bytes().decode(_pz_encoding or 'utf-8', _pz_errors or 'strict')

class _pz_reader:
    def __init__(self, _pz_package):
        self._pz_package = _pz_package
    def open_resource(self, _pz_relative):
        return _pz_io.BytesIO(_pz_resource_bytes(self._pz_package, _pz_relative))
    def resource_path(self, _pz_relative):
        raise FileNotFoundError(_pz_relative)
    def is_resource(self, _pz_relative):
        return _pz_resource_exists(self._pz_package, _pz_relative)
    def contents(self):
        return iter(_pz_child for _pz_child, _pz_flags in _pz_resource_children(self._pz_package))
    def files(self):
        return _pz_node(self._pz_package)

class _pz_loader:
    def create_module(self, _pz_spec):
        return None
    def exec_module(self, _pz_module):
        _pz_execute(_pz_module.__dict__, _pz_module.__name__)
    def get_data(self, _pz_path):
        _pz_path = _pz_path.replace('\\', '/')
        if _pz_path.startswith('sealed:/'):
            _pz_path = _pz_path[8:]
        _pz_parts = [_pz_part for _pz_part in _pz_path.split('/') if _pz_part]
        for _pz_split in range(len(_pz_parts) - 1, -1, -1):
            _pz_package = '.'.join(_pz_parts[:_pz_split])
            _pz_relative = '/'.join(_pz_parts[_pz_split:])
            if _pz_relative and _pz_resource_exists(_pz_package, _pz_relative):
                return _pz_resource_bytes(_pz_package, _pz_relative)
        raise OSError()
    def get_resource_reader(self, _pz_fullname):
        return _pz_reader(_pz_fullname)

class _pz_finder:
    def __init__(self):
        self._pz_loader = _pz_loader()
    def find_spec(self, _pz_fullname, _pz_path=None, target=None):
        _pz_entry_data = _pz_module_entry(_pz_fullname)
        if _pz_entry_data is None:
            return None
        return _pz_util.spec_from_loader(
            _pz_fullname, self._pz_loader, is_package=bool(_pz_entry_data[1] & 1),
        )

_pz_original_files = _pz_resources.files
def _pz_files(_pz_package):
    _pz_module = __import__(_pz_package, fromlist=['*']) if isinstance(_pz_package, str) else _pz_package
    _pz_spec = getattr(_pz_module, '__spec__', None)
    _pz_loader_value = getattr(_pz_spec, 'loader', None)
    if isinstance(_pz_loader_value, _pz_loader):
        return _pz_loader_value.get_resource_reader(_pz_spec.name).files()
    return _pz_original_files(_pz_package)
_pz_resources.files = _pz_files

_pz_entry_name, _pz_entry_flags = _pz_entry_ticket_value()
if not _pz_entry_flags & 2:
    raise RuntimeError()
_pz_entry_data = _pz_module_entry(_pz_entry_name)
if _pz_entry_data is None or _pz_entry_data[1] != _pz_entry_flags:
    raise RuntimeError()
_pz_finder_instance = _pz_finder()
_pz_sys.meta_path.insert(0, _pz_finder_instance)
_pz_scope = globals()
_pz_package = _pz_entry_name if _pz_entry_flags & 1 else _pz_entry_name.rpartition('.')[0]
_pz_scope['__name__'] = '__main__'
_pz_scope['__package__'] = _pz_package
_pz_scope['__loader__'] = _pz_finder_instance._pz_loader
_pz_scope['__spec__'] = _pz_util.spec_from_loader(
    _pz_entry_name, _pz_finder_instance._pz_loader, is_package=bool(_pz_entry_flags & 1),
)
_pz_sys.modules[_pz_entry_name] = _pz_sys.modules.get('__main__')
if _pz_package and _pz_package != _pz_entry_name:
    __import__(_pz_package)
_pz_execute(_pz_scope, _pz_entry_name, True)
'''
    source = prelude + runtime
    randomized = _randomize_runtime_source(source, seed, domain)
    compile(randomized, '<pyobfuscator-lazy-project-runner>', 'exec')
    return randomized

def _build_layered_output_once(
    entry_path: Path,
    layers: Sequence[str],
    seed: Optional[int] = None,
    profile: str = 'adaptive',
    logger: Optional[Logger] = None,
    logical_filename: Optional[str] = None,
    variant_id: Optional[str] = None,
    capabilities: Sequence[str] = (),
    lower_local_secrets: bool = False,
    source_root: Optional[Path] = None,
    include_modules: Sequence[str] = (),
    include_resources: Sequence[str] = (),
    bind_seal: Optional[bool] = None,
    native_target: Optional[str] = None,
    # 产物自带 Python 版 native IR 执行器（lowering 后的函数不再需要 .so 才能跑）。
    native_python_executor: bool = False,
    native_backend: str = 'internal',
    llvm_toolchain: Optional[Path] = None,
    native_obfuscation_backend: Optional[str] = None,
    omvll_toolchain: Optional[Path] = None,
    tigress_toolchain: Optional[Path] = None,
    native_analysis_guard: Optional[str] = None,
    native_analysis_report: Optional[Path] = None,
    native_aot_report: Optional[Path] = None,
    native_audit_dir: Optional[Path] = None,
    native_publication_report: Optional[Path] = None,
    native_size_report: Optional[Path] = None,
    native_island_report: Optional[Path] = None,
    native_top_level_report: Optional[Path] = None,
    native_guard_report: Optional[Path] = None,
    native_boundary_report: Optional[Path] = None,
    native_integrity_report: Optional[Path] = None,
    vm_mode: str = 'off',
    native_vm_report: Optional[Path] = None,
    android_python_abi: Optional[str] = None,
    android_python_sdk: Optional[Path] = None,
    cython_toolchain: Optional[Path] = None,
    native_cython_report: Optional[Path] = None,
    _compression_candidates: Sequence[int] = (
        CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA,
    ),
    _fixed_zip_record_counts: Optional[Sequence[int]] = None,
    _hybrid_build_cache: Optional[Dict[Tuple[object, ...], Any]] = None,
) -> PackageBuildResult:
    if vm_mode not in ('auto', 'required', 'off'):
        raise ValueError('vm_mode must be auto, required, or off')

    compression_candidates = tuple(_compression_candidates)
    if not compression_candidates:
        raise ValueError('compression candidate list must not be empty')
    if logger is None:
        logger = get_logger(verbose=False)
    normalized_layers = tuple(layers)
    parse_layer_list(','.join(normalized_layers))
    native_mode = native_target is not None
    target: Optional[NativeTarget] = None
    is_android_aot = False
    android_aot_enabled = False
    android_hybrid_enabled = False
    if native_mode:
        target = resolve_native_target(native_target)
        if not _native_layer_shape_supported(normalized_layers):
            raise ValueError(
                'native target releases support --layers zip, '
                '--layers zip,marshal, or the compatibility shape '
                '--layers marshal,zip'
            )
        if native_backend not in ('internal', 'llvm'):
            raise ValueError('unknown native backend')
        if native_backend == 'llvm' and llvm_toolchain is None:
            raise ValueError('LLVM native backend requires --llvm-toolchain')
        if native_backend == 'internal' and llvm_toolchain is not None:
            raise ValueError('--llvm-toolchain requires --native-backend llvm')
        is_android_aot = target.name in ANDROID_TARGET_NAMES
        android_aot_values = (
            native_obfuscation_backend,
            omvll_toolchain,
            tigress_toolchain,
            native_analysis_guard,
            native_analysis_report,
            native_aot_report,
            native_audit_dir,
            native_island_report,
            native_top_level_report,
            native_guard_report,
            native_boundary_report,
            native_integrity_report,
        )
        android_hybrid_values = (
            android_python_abi,
            android_python_sdk,
            cython_toolchain,
            native_cython_report,
        )
        android_hybrid_enabled = any(
            value is not None for value in android_hybrid_values
        )
        android_aot_enabled = any(
            value is not None for value in android_aot_values
        )
        if is_android_aot and (android_aot_enabled or android_hybrid_enabled):
            if android_hybrid_enabled:
                if native_obfuscation_backend is None:
                    native_obfuscation_backend = ANDROID_AOT_BACKEND_OMVLL
                if (
                    native_obfuscation_backend != ANDROID_AOT_BACKEND_OMVLL or
                    omvll_toolchain is None or tigress_toolchain is not None
                ):
                    raise ValueError(
                        'Android hybrid requires only --omvll-toolchain with the O-MVLL backend'
                    )
            if native_obfuscation_backend is None:
                native_obfuscation_backend = (
                    ANDROID_AOT_BACKEND_TIGRESS
                    if tigress_toolchain is not None else ANDROID_AOT_BACKEND_OMVLL
                )
            if native_obfuscation_backend == ANDROID_AOT_BACKEND_OMVLL:
                if omvll_toolchain is None or tigress_toolchain is not None:
                    raise ValueError(
                        'Android maximum O-MVLL AOT requires only --omvll-toolchain'
                    )
                selected_manifest = omvll_toolchain
            elif native_obfuscation_backend == ANDROID_AOT_BACKEND_TIGRESS:
                if tigress_toolchain is None or omvll_toolchain is not None:
                    raise ValueError(
                        'Android maximum Tigress AOT requires only --tigress-toolchain'
                    )
                selected_manifest = tigress_toolchain
            else:
                raise ValueError('unknown Android AOT obfuscation backend')
            android_aot_profile = validate_android_aot_backend(
                Path(selected_manifest), backend=native_obfuscation_backend,
                target=target.name,
            )
            if android_hybrid_enabled and any(value is None for value in (
                android_python_abi,
                android_python_sdk,
                cython_toolchain,
            )):
                raise ValueError(
                    'Android hybrid builds require --android-python-abi, '
                    '--android-python-sdk and --cython-toolchain'
                )
            if android_hybrid_enabled:
                android_cython_toolchains = validate_android_cython_toolchains(
                    Path(cython_toolchain), Path(android_python_sdk),
                    python_abi=android_python_abi, target=target.name,
                )
        elif any(value is not None for value in android_aot_values + android_hybrid_values):
            raise ValueError(
                'Android AOT/hybrid options require Android arm64 API 24'
            )
    elif native_backend != 'internal' or llvm_toolchain is not None:
        raise ValueError('native backend options require --native-target')
    seed_value = 0 if seed is None else int(seed)
    compression_metrics = CompressionMetricsCollector(compression_candidates)
    fixed_zip_record_counts = (
        tuple(_fixed_zip_record_counts)
        if _fixed_zip_record_counts is not None else None
    )
    if fixed_zip_record_counts is not None and any(
        type(value) is not int or value < 1 for value in fixed_zip_record_counts
    ):
        raise ValueError('fixed ZIP record counts must be positive integers')
    zip_dialects = _zip_layer_dialects(normalized_layers, seed_value, profile)
    _assert_adjacent_zip_dialects(zip_dialects)
    integrity_active = _resolve_bind_seal(bind_seal)
    logger.info(
        'seal binding: {}'.format('enabled' if integrity_active else 'disabled')
    )
    logger.info('packaging layers (outer -> inner): {}'.format(' -> '.join(normalized_layers)))
    if zip_dialects:
        logger.info(
            'ZIP dialect plan: {}'.format(
                ', '.join(
                    '{}={}/{}'.format(index + 1, grammar, layout)
                    for index, (grammar, layout) in sorted(zip_dialects.items())
                )
            )
        )
    started = time.perf_counter()
    graph = resolve_project(
        Path(entry_path),
        source_root=source_root,
        include_modules=include_modules,
        include_resources=include_resources,
    )
    logger.info(
        'project closure: root={}, modules={}, resources={}, entry={}'.format(
            graph.root, len(graph.modules), len(graph.resources), graph.entry.name,
        )
    )
    if android_hybrid_enabled and len(graph.modules) > 1:
        discovered = ', '.join(
            module.name for module in sorted(graph.modules, key=lambda item: item.name)
        )
        raise ValueError(
            'Android hybrid AOT/Cython release currently supports exactly one '
            'local entry module; discovered: {}'.format(discovered)
        )

    module_artifacts: Dict[str, ProtectedModuleArtifact] = {}
    original_module_sources: Dict[str, str] = {}
    module_size_facts: Dict[str, Dict[str, Any]] = {}
    native_function_records: List[NativeFunctionRecord] = []
    entry_native_function_records: List[NativeFunctionRecord] = []
    native_function_fallback_count = 0
    native_ir_fallbacks: List[Mapping[str, Any]] = []
    native_ir_lowered: List[Mapping[str, Any]] = []
    native_ir_capability_count = 0
    native_ir_max_loop_depth = 0
    native_ir_max_step_budget = 0
    native_ir_max_value_budget = 0
    hybrid_build = None
    android_python_boundary_digest: Optional[bytes] = None
    hybrid_variant_word: Optional[int] = None
    android_v6_enabled = bool(
        is_android_aot and android_hybrid_enabled and profile == 'maximum'
    )
    android_v6_function_sources: Dict[Tuple[str, str, int], str] = {}
    android_v6_required_locations: Dict[Tuple[str, str, int], Any] = {}
    android_v6_top_level_segments: Dict[str, Tuple[AndroidV6TopLevelSegment, ...]] = {}
    android_v6_island_plan: Optional[AndroidV6IslandPlan] = None
    android_v6_module_island_compatibility = False
    android_v6_island_builds = ()
    android_v6_prefix_islands = ()
    android_boundary_reports: List[Mapping[str, Any]] = []
    android_vm_candidates: Dict[Tuple[str, str, int], Mapping[str, Any]] = {}
    android_vm_builds: Dict[bytes, Any] = {}
    android_vm_report_rows: List[Mapping[str, Any]] = []
    module_name_visibility = _project_name_visibility(graph)
    interface_names = tuple(sorted({
        name
        for reserved, public_functions in module_name_visibility.values()
        for name in reserved + public_functions
    }))
    logger.info(
        'project interface graph: preserving {} cross-module identifiers'.format(
            len(interface_names),
        )
    )
    for index, module in enumerate(graph.modules, 1):
        module_seed = seed_value ^ int.from_bytes(
            hashlib.blake2s(module.name.encode('utf-8'), digest_size=8).digest(), 'big'
        )
        logger.info(
            'module {}/{}: {} ({})'.format(
                index, len(graph.modules), module.name,
                'package' if module.is_package else 'module',
            )
        )
        module_variant = (
            '{}:{}'.format(variant_id, module.name) if variant_id is not None else None
        )
        module_source = module.path.read_text(encoding='utf-8')
        original_module_sources[module.name] = module_source
        if is_android_aot:
            android_boundary_reports.append(
                discover_android_boundaries(module_source, module.name)
            )
        if android_v6_enabled:
            source_index = index_android_v6_function_sources(
                module_source, module_name=module.name,
            )
            for location, source_digest in source_index.items():
                if location in android_v6_function_sources:
                    raise RuntimeError('Android V6 function source location is duplicated')
                android_v6_function_sources[location] = source_digest
            for pragma in parse_android_native_required_pragmas(
                module_source, module_name=module.name,
            ):
                location = (pragma.module, pragma.function, pragma.line)
                if location in android_v6_required_locations:
                    raise RuntimeError('Android V6 native-required location is duplicated')
                android_v6_required_locations[location] = pragma
            android_v6_top_level_segments[module.name] = plan_android_v6_top_level_segments(
                module_source, module_name=module.name,
            )
        module_size_facts[module.name] = {
            'module': module.name,
            'original_source_bytes': len(module_source.encode('utf-8')),
            'facade_source_bytes': len(module_source.encode('utf-8')),
            'protected_source_bytes': 0,
            'structural_native_facades': 0,
        }
        module_reserved_names, module_public_functions = module_name_visibility[module.name]
        module_bridge_name: Optional[str] = None
        structural_native_facade_routes: Tuple[bytes, ...] = ()
        if native_mode:
            hybrid_entry = bool(
                android_hybrid_enabled and module.path == graph.entry.path
            )
            if hybrid_entry:
                lowering = analyze_native_functions(
                    module_source,
                    filename=module.path,
                    module_name=module.name,
                    seed=module_seed,
                    variant_id=module_variant,
                )
            else:
                lowering = lower_native_functions(
                    module_source,
                    filename=module.path,
                    module_name=module.name,
                    seed=module_seed,
                    variant_id=module_variant,
                )
                module_source = lowering.source
            if hybrid_entry and android_v6_enabled and vm_mode != 'off':
                (
                    vm_candidates,
                    vm_builds,
                    vm_rows,
                ) = _probe_android_vm_candidates(
                    module_source,
                    module_name=module.name,
                    function_sources=android_v6_function_sources,
                    required_locations=android_v6_required_locations,
                    seed=seed_value,
                    variant_id=variant_id,
                    python_abi=android_python_abi,
                    target=target.name if target is not None else '',
                    native_audit_dir=native_audit_dir,
                )
                android_vm_candidates.update(vm_candidates)
                android_vm_builds.update(vm_builds)
                android_vm_report_rows.extend(vm_rows)
            native_function_records.extend(lowering.records)
            if hybrid_entry:
                entry_native_function_records.extend(lowering.records)
            native_function_fallback_count += len(lowering.fallbacks)
            native_ir_capability_count += lowering.capability_count
            native_ir_max_loop_depth = max(
                native_ir_max_loop_depth, lowering.maximum_loop_depth,
            )
            native_ir_max_step_budget = max(
                native_ir_max_step_budget, lowering.maximum_step_budget,
            )
            native_ir_max_value_budget = max(
                native_ir_max_value_budget, lowering.maximum_value_budget,
            )
            native_ir_lowered.extend(
                {
                    'module': record.module,
                    'function': record.function,
                    'line': record.line,
                    'ir_version': record.ir_version,
                    'ir_bytes': len(record.ir),
                    'argument_types': list(record.argument_types),
                    'return_type': record.return_type,
                    'capability_ids': list(record.capability_ids),
                    'max_steps': record.max_steps,
                    'max_value_bytes': record.max_value_bytes,
                    'maximum_loop_depth': record.maximum_loop_depth,
                }
                for record in lowering.records
            )
            native_ir_fallbacks.extend(
                {
                    'module': fallback.module,
                    'function': fallback.function,
                    'line': fallback.line,
                    'classification': fallback.classification,
                    'reason': fallback.reason,
                }
                for fallback in lowering.fallbacks
            )
            if hybrid_entry:
                if target is None:
                    raise RuntimeError('Android hybrid target is unavailable')
                hybrid_variant_word = derive_native_variant(
                    target, profile, seed_value, variant_id,
                ).word
                hybrid_key = _hybrid_cache_key(
                    source=module_source,
                    records=lowering.records,
                    seed=seed_value,
                    profile=profile,
                    variant_id=variant_id,
                    omvll_toolchain=Path(omvll_toolchain),
                    android_python_abi=android_python_abi,
                    android_python_sdk=Path(android_python_sdk),
                    cython_toolchain=Path(cython_toolchain),
                    native_cython_report=native_cython_report,
                    native_audit_dir=native_audit_dir,
                    variant_word=hybrid_variant_word,
                    vm_mode=vm_mode,
                    vm_candidate_ids=tuple(
                        sorted(item.hex() for item in android_vm_builds)
                    ),
                )
                if _hybrid_build_cache is not None:
                    hybrid_build = _hybrid_build_cache.get(hybrid_key)
                if hybrid_build is None:
                    hybrid_build = build_android_hybrid(
                        module_source,
                        module_name=module.name,
                        records=lowering.records,
                        seed=seed_value,
                        omvll_toolchain=Path(omvll_toolchain),
                        android_python_abi=android_python_abi,
                        android_python_sdk=Path(android_python_sdk),
                        cython_toolchain=Path(cython_toolchain),
                        profile=profile,
                        target=target.name,
                        variant_id=variant_id,
                        native_cython_report=native_cython_report,
                        native_audit_dir=native_audit_dir,
                        variant_word=hybrid_variant_word,
                        vm_candidates=android_vm_candidates,
                        vm_builds=android_vm_builds,
                    )
                    if _hybrid_build_cache is not None:
                        _hybrid_build_cache[hybrid_key] = hybrid_build
                android_python_boundary_digest = _android_python_boundary_binding_digest(
                    hybrid_build,
                )
                hybrid_build.publication_plan.validate_release_state(
                    require_routed=False,
                )
                published = tuple(
                    item for item in hybrid_build.publication_plan.entries
                    if item.published and item.backend != ANDROID_PUBLICATION_BACKEND_PYTHON
                )
                if not published:
                    raise RuntimeError(
                        'Android hybrid produced no published native function',
                    )
                module_islands = tuple(
                    item for item in published
                    if item.backend == ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND
                )
                if module_islands:
                    if len(module_islands) != 1 or len(published) != 1:
                        raise RuntimeError(
                            'Android module-island publication must be exclusive',
                        )
                    module_source = _android_module_island_facade(
                        module_name=module.name,
                        bridge_name=lowering.bridge_name,
                        route_name=module_islands[0].route_name,
                        seed=module_seed,
                    )
                else:
                    module_source = rewrite_native_function_facades(
                        module_source,
                        filename=module.path,
                        module_name=module.name,
                        bridge_name=lowering.bridge_name,
                        facades=tuple(
                            NativeFunctionFacade(
                                module=item.module,
                                function=item.function,
                                line=item.line,
                                route_name=item.route_name,
                            )
                            for item in published
                        ),
                    )
                hybrid_build = replace(
                    hybrid_build,
                    publication_plan=replace(
                        hybrid_build.publication_plan,
                        entries=tuple(
                            replace(item, routed=True)
                            if item in published else item
                            for item in hybrid_build.publication_plan.entries
                        ),
                    ),
                )
                hybrid_build.publication_plan.validate_release_state(
                    require_routed=True,
                )
                if android_v6_enabled:
                    android_v6_island_plan, android_v6_module_island_compatibility = (
                        _plan_android_v6_from_hybrid(
                            hybrid_build=hybrid_build,
                            function_sources=android_v6_function_sources,
                            required_locations=android_v6_required_locations,
                            seed=seed_value,
                            variant_id=variant_id,
                            python_abi=android_python_abi,
                        )
                    )
                structural_native_facade_routes = tuple(
                    item.route_name
                    for item in hybrid_build.publication_plan.entries
                    if item.routed and
                    item.backend != ANDROID_PUBLICATION_BACKEND_PYTHON
                )
                module_bridge_name = lowering.bridge_name
            elif lowering.records:
                module_bridge_name = lowering.bridge_name
            if native_python_executor and module_bridge_name is not None:
                # 把解释器发射进这个模块自己：lowering 之后被降级的函数体只剩一次 bridge
                # 调用，只有原生 reader 能应答——没有 .so 的构建会在第一次调用时 NameError。
                module_source = _install_python_executor(module_source, lowering)
            module_size_facts[module.name]['facade_source_bytes'] = len(
                module_source.encode('utf-8')
            )
            module_size_facts[module.name]['structural_native_facades'] = len(
                structural_native_facade_routes
            )
            for record in lowering.records:
                logger.info(
                    'native IR lowered: {}:{}:{} ({} args, {} bytes)'.format(
                        record.module, record.function, record.line,
                        len(record.argument_types), len(record.ir),
                    )
                )
            for fallback in lowering.fallbacks:
                logger.info(
                    'native IR fallback: {}:{}:{} [{}] {}'.format(
                        fallback.module, fallback.function, fallback.line,
                        fallback.classification, fallback.reason,
                    )
                )
        integrity_contexts = []
        module_transform_metrics: List[dict] = []
        module_transform_audit_metrics: List[dict] = []
        protected_source = obfuscate(
            module_source,
            seed=module_seed,
            logger=logger,
            use_marshal=False,
            profile=profile,
            logical_filename='pboz:/{}'.format(module.name.replace('.', '/')),
            variant_id=module_variant,
            capabilities=capabilities,
            lower_local_secrets=lower_local_secrets and module.path == graph.entry.path,
            integrity_mode='external' if integrity_active else 'none',
            preserve_imports=True,
            reserved_names=(
                module_reserved_names + (module_bridge_name,)
                if module_bridge_name is not None else module_reserved_names
            ),
            public_function_names=module_public_functions,
            bind_seal=integrity_active,
            integrity_context_out=integrity_contexts if integrity_active else None,
            transform_metrics_out=module_transform_metrics,
            transform_audit_metrics_out=module_transform_audit_metrics,
            structural_native_facade_routes=structural_native_facade_routes,
        )
        module_size_facts[module.name]['protected_source_bytes'] = len(
            protected_source.encode('utf-8')
        )
        labeled_transform_metrics = tuple(
            {
                'label': 'module:{}:{}'.format(module.name, item.get('label', 'unknown')),
                'stats': item.get('stats', {}),
            }
            for item in module_transform_metrics
        )
        labeled_transform_audit_metrics = tuple(
            {
                'label': 'module:{}:{}'.format(module.name, item.get('label', 'unknown')),
                'stats': item.get('stats', {}),
            }
            for item in module_transform_audit_metrics
        )
        if integrity_active:
            if len(integrity_contexts) != 1:
                raise RuntimeError('module integrity context allocation failed')
            binding = integrity_contexts[0]
            module_artifacts[module.name] = ProtectedModuleArtifact(
                source=protected_source,
                seal_name=binding.name,
                seal_secret=binding.secret,
                drift_names=binding.drift_names,
                native_bridge_name=module_bridge_name,
                transform_metrics=labeled_transform_metrics,
                transform_audit_metrics=labeled_transform_audit_metrics,
            )
        else:
            module_artifacts[module.name] = ProtectedModuleArtifact(
                source=protected_source,
                native_bridge_name=module_bridge_name,
                transform_metrics=labeled_transform_metrics,
                transform_audit_metrics=labeled_transform_audit_metrics,
            )

    if native_mode:
        logger.info(
            'native function IR: records={}, fallbacks={}'.format(
                len(native_function_records), native_function_fallback_count,
            )
        )
    native_ir_report: Optional[Mapping[str, Any]] = None
    if native_mode:
        native_ir_report = {
            'ir_version': 2,
            'lowered_records': tuple(native_ir_lowered),
            'fallbacks': tuple(native_ir_fallbacks),
            'capability_calls': native_ir_capability_count,
            'maximum_loop_depth': native_ir_max_loop_depth,
            'maximum_step_budget': native_ir_max_step_budget,
            'maximum_value_budget': native_ir_max_value_budget,
        }
        if is_android_aot and android_aot_enabled and not android_hybrid_enabled:
            if not native_function_records:
                native_ir_report = dict(native_ir_report)
                native_ir_report['aot_hard_failure'] = 'no_lowered_records'
                raise RuntimeError(
                    'Android AOT requires at least one Native IR v2 lowered function; '
                    'see native IR report data'
                )

    handoff_rng = random.Random(seed_value ^ 0x48414E444F46465F)
    handoff_tokens: List[bytes] = []
    handoff_slots: List[str] = []
    used_handoff_slots: Set[str] = set(interface_names)
    for _ in normalized_layers:
        if not native_mode:
            token = bytes(handoff_rng.getrandbits(8) for _ in range(32))
            while token in handoff_tokens:
                token = bytes(handoff_rng.getrandbits(8) for _ in range(32))
            handoff_tokens.append(token)
        while True:
            slot = private_name(16, 24, handoff_rng)
            if slot not in used_handoff_slots:
                used_handoff_slots.add(slot)
                handoff_slots.append(slot)
                break

    capsule_stats: List[CapsuleStats] = []
    sealed: Optional[_SealedProject] = None
    sector_bytes = b''
    native_reader: Optional[NativeReaderBuild] = None
    raw_prefix = b''
    native_facade_plan: Optional[NativeZipFacadePlan] = None
    parsed_prefix = None
    sector_structure = None
    native_linkage = None
    native_payload_binding: Mapping[str, Any] = {}
    # These flags model the final Prefix publication, not merely a candidate
    # build.  They stay false for ordinary native IR releases and for a
    # hybrid backend which was considered but did not win any function.
    hybrid_has_aot_payload = False
    hybrid_has_cython_payload = False
    hybrid_has_vm_payload = False
    if native_mode:
        if target is None:
            raise RuntimeError()
        # The native reader variant and the native ZIP facade derive the
        # project root.  Module tickets therefore have to be assigned after
        # those two values exist, but before module/function records are
        # sealed into the Sector Graph.
        native_reader = build_native_reader(
            target,
            profile,
            seed_value,
            variant_id=variant_id,
            backend=native_backend,
            llvm_toolchain=llvm_toolchain,
        )
        if android_v6_enabled:
            if hybrid_build is None or android_v6_island_plan is None:
                raise RuntimeError('Android V6 island plan is unavailable')
            if hybrid_variant_word != native_reader.variant_word:
                raise RuntimeError('Android V6 variant changed before island compilation')
            aot_islands = tuple(
                item for item in android_v6_island_plan.islands
                if item.backend == 'aot'
            )
            cython_islands = tuple(
                item for item in android_v6_island_plan.islands
                if item.backend == 'cython'
            )
            vm_islands = tuple(
                item for item in android_v6_island_plan.islands
                if item.backend == 'vm'
            )
            aot_island_builds = build_android_aot_islands(
                records=entry_native_function_records,
                islands=aot_islands,
                seed=seed_value,
                variant_id=variant_id,
                profile=profile,
                backend=hybrid_build.aot_backend,
                target=target.name,
                ndk_root=None,
                variant_word=native_reader.variant_word,
                native_audit_dir=native_audit_dir,
            )
            cython_island_builds = build_android_cython_islands(
                original_module_sources[graph.entry.name],
                cython_islands,
                module_name=graph.entry.name,
                hybrid_build=hybrid_build,
                seed=seed_value,
                variant_id=variant_id,
                profile=profile,
                backend=hybrid_build.aot_backend,
                target=target.name,
                variant_word=native_reader.variant_word,
                native_audit_dir=native_audit_dir,
            )
            vm_island_builds = tuple(
                android_vm_builds[item.function_ids[0]]
                for item in vm_islands
                if item.function_ids[0] in android_vm_builds
            )
            if len(vm_island_builds) != len(vm_islands):
                raise RuntimeError('Android VM island compilation is incomplete')
            builds_by_island = {
                item.island_id: item
                for item in (
                    *aot_island_builds,
                    *cython_island_builds,
                    *vm_island_builds,
                )
            }
            if len(builds_by_island) != len(android_v6_island_plan.islands):
                raise RuntimeError('Android V6 island compilation is incomplete')
            android_v6_island_builds = tuple(
                builds_by_island[item.island_id]
                for item in android_v6_island_plan.islands
            )
            android_v6_prefix_islands = tuple(
                NativePrefixV6Island(
                    island_id=item.island_id,
                    backend=(
                        'aot' if isinstance(builds_by_island[item.island_id], AndroidAotIslandBuild)
                        else (
                            'cython'
                            if isinstance(
                                builds_by_island[item.island_id],
                                AndroidCythonIslandBuild,
                            )
                            else 'vm'
                        )
                    ),
                    image=builds_by_island[item.island_id].shared_object_bytes,
                    function_ids=builds_by_island[item.island_id].function_ids,
                    manifest_digest=builds_by_island[item.island_id].source.manifest_digest,
                    python_abi=(
                        builds_by_island[item.island_id].source.python_abi
                        if isinstance(
                            builds_by_island[item.island_id],
                            AndroidCythonIslandBuild,
                        )
                        else None
                    ),
                )
                for item in android_v6_island_plan.islands
            )
            if len(android_v6_prefix_islands) != len(android_v6_island_plan.islands):
                raise RuntimeError('Android V6 island compilation is incomplete')
            # The aggregate hybrid build was validated before these final V6
            # islands existed.  Rebind every published function to the exact
            # island ELF that will be placed in Prefix V6 before Sector
            # records are assembled.
            hybrid_build = replace(
                hybrid_build,
                publication_plan=_bind_android_v6_publication_images(
                    hybrid_build.publication_plan,
                    android_v6_island_builds,
                ),
            )
        native_facade_plan = prepare_native_zip_facade(
            layers=normalized_layers,
            handoff_slots=handoff_slots,
            seed=seed_value,
            profile=profile,
            domain=0x4E41544956454641,
            target_code=target.code,
            profile_code=NATIVE_PROFILES[profile],
            variant_word=native_reader.variant_word,
            zip_dialects=zip_dialects,
        )
        handoff_tokens = list(native_facade_plan.layer_tokens)
        native_route_bindings: Optional[Dict[bytes, Tuple[int, bytes]]] = None
        hybrid_publication_by_route: Dict[bytes, Any] = {}
        hybrid_publication_by_location: Dict[Tuple[str, str, int], Any] = {}
        if android_hybrid_enabled:
            if hybrid_build is None or hybrid_variant_word != native_reader.variant_word:
                raise RuntimeError('Android hybrid variant changed before publication')
            hybrid_build.publication_plan.validate_release_state(
                require_routed=True,
            )
            if any(item.classification not in (
                CYTHON_CANDIDATE_SIMPLE_TYPED,
                CYTHON_CANDIDATE_FIXED_BRIDGE,
                CYTHON_CANDIDATE_MODULE_ISLAND,
            ) for item in hybrid_build.cython_source.emitted_candidates):
                raise RuntimeError(
                    'Android hybrid emitted an unsupported Cython candidate',
                )
            native_route_bindings = {}
            aot_by_route_digest: Dict[bytes, Any] = {}
            for metadata in hybrid_build.aot_source.functions:
                if metadata.route_digest in aot_by_route_digest:
                    raise RuntimeError('Android AOT metadata has duplicate route digests')
                aot_by_route_digest[metadata.route_digest] = metadata
            for record in entry_native_function_records:
                route_digest = hashlib.sha256(
                    b'pyobfuscator-android-aot-route-v1\0' + record.route_name,
                ).digest()
                metadata = aot_by_route_digest.get(route_digest)
                if metadata is None:
                    continue
                if metadata.route_digest != route_digest:
                    raise RuntimeError('Android AOT route metadata is inconsistent')
                if record.route_name in native_route_bindings:
                    raise RuntimeError('Android AOT route mapping is ambiguous')
                native_route_bindings[record.route_name] = (
                    NATIVE_FUNCTION_BACKEND_AOT, metadata.function_id,
                )
            if len(native_route_bindings) != len(hybrid_build.aot_source.functions):
                raise RuntimeError('Android AOT metadata has no matching native function route')
            for publication in hybrid_build.publication_plan.entries:
                if not publication.published or not publication.routed:
                    continue
                if publication.function_id is None:
                    raise RuntimeError('published Android function has no function id')
                if publication.backend == ANDROID_PUBLICATION_BACKEND_AOT:
                    payload_kind = NATIVE_FUNCTION_BACKEND_AOT
                elif publication.backend == ANDROID_PUBLICATION_BACKEND_VM:
                    payload_kind = NATIVE_FUNCTION_BACKEND_VM
                elif publication.backend in _ANDROID_CYTHON_PUBLICATION_BACKENDS:
                    payload_kind = NATIVE_FUNCTION_BACKEND_CYTHON
                else:
                    continue
                if publication.route_name in hybrid_publication_by_route:
                    raise RuntimeError('Android publication route is duplicated')
                hybrid_publication_by_route[publication.route_name] = publication
                if publication.location in hybrid_publication_by_location:
                    raise RuntimeError('Android publication location is duplicated')
                hybrid_publication_by_location[publication.location] = publication
                existing = native_route_bindings.get(publication.route_name)
                binding = (payload_kind, publication.function_id)
                if existing is not None and existing != binding:
                    raise RuntimeError('Android publication route binding changed')
                native_route_bindings[publication.route_name] = binding
        for module in graph.modules:
            artifact = module_artifacts[module.name]
            module_artifacts[module.name] = replace(
                artifact,
                module_ticket=_native_module_ticket(
                    native_facade_plan.project_token,
                    target,
                    profile,
                    native_reader.variant_word,
                    module.name,
                    artifact,
                ),
            )
        records = []
        for module in graph.modules:
            flags = (1 if module.is_package else 0) | (
                2 if module.name == graph.entry.name else 0
            )
            records.append((
                0,
                flags,
                module.name.encode('utf-8'),
                _native_module_payload(module_artifacts[module.name]),
            ))
        for resource in graph.resources:
            records.append((
                1,
                0,
                (resource.package + '\0' + resource.relative_name).encode('utf-8'),
                resource.path.read_bytes(),
            ))
        for record in native_function_records:
            artifact = module_artifacts.get(record.module)
            if artifact is None:
                raise RuntimeError('native function has no owning module artifact')
            publication = (
                hybrid_publication_by_route.get(record.route_name) or
                hybrid_publication_by_location.get(
                    (record.module, record.function, record.line),
                )
            )
            backend = NATIVE_FUNCTION_BACKEND_IR
            function_id = None
            manifest_digest = bytes(32)
            image_digest = bytes(32)
            route_name = record.route_name
            if publication is not None:
                if publication.backend == ANDROID_PUBLICATION_BACKEND_AOT:
                    backend = NATIVE_FUNCTION_BACKEND_AOT
                elif publication.backend == ANDROID_PUBLICATION_BACKEND_VM:
                    backend = NATIVE_FUNCTION_BACKEND_VM
                else:
                    raise RuntimeError(
                        'Native IR record was selected by an unsupported image backend',
                    )
                function_id = publication.function_id
                route_name = publication.route_name
                try:
                    manifest_digest = bytes.fromhex(publication.manifest_digest or '')
                    image_digest = bytes.fromhex(publication.image_digest or '')
                except ValueError as exc:
                    raise RuntimeError('Android AOT publication digest is invalid') from exc
            payload = (
                _native_bound_function_payload(
                    backend=backend,
                    module_ticket=artifact.module_ticket,
                    function_id=function_id or _native_function_id(record),
                    module_binding=record.module_binding,
                    route_name=route_name,
                    manifest_digest=manifest_digest,
                    image_digest=image_digest,
                    python_boundary_digest=android_python_boundary_digest,
                )
                if backend == NATIVE_FUNCTION_BACKEND_VM else
                _native_function_payload(
                    record,
                    artifact.module_ticket,
                    function_id,
                    backend=backend,
                    manifest_digest=manifest_digest,
                    image_digest=image_digest,
                    python_boundary_digest=android_python_boundary_digest,
                )
            )
            records.append((
                NATIVE_FUNCTION_RECORD_KIND, 0, route_name, payload,
            ))
            if native_route_bindings is not None:
                native_route_bindings.setdefault(
                    route_name,
                    (backend, function_id or _native_function_id(record)),
                )
        if hybrid_build is not None:
            for publication in hybrid_build.publication_plan.entries:
                if (
                    not publication.published or not publication.routed or
                    publication.backend not in _ANDROID_CYTHON_PUBLICATION_BACKENDS
                ):
                    continue
                if publication.function_id is None:
                    raise RuntimeError('Android Cython publication has no function id')
                artifact = module_artifacts.get(publication.module)
                if artifact is None:
                    raise RuntimeError(
                        'Android Cython publication has no owning module artifact',
                    )
                try:
                    manifest_digest = bytes.fromhex(publication.manifest_digest or '')
                    image_digest = bytes.fromhex(publication.image_digest or '')
                except ValueError as exc:
                    raise RuntimeError('Android Cython publication digest is invalid') from exc
                module_binding = hashlib.blake2s(
                    b'pyobfuscator-native-module-binding-v2\0' +
                    publication.module.encode('utf-8') + publication.route_name,
                    digest_size=32,
                ).digest()
                module_binding = _bind_android_python_boundary(
                    module_binding, android_python_boundary_digest,
                )
                records.append((
                    NATIVE_FUNCTION_RECORD_KIND,
                    0,
                    publication.route_name,
                    _native_bound_function_payload(
                        backend=NATIVE_FUNCTION_BACKEND_CYTHON,
                        module_ticket=artifact.module_ticket,
                        function_id=publication.function_id,
                        module_binding=module_binding,
                        route_name=publication.route_name,
                        manifest_digest=manifest_digest,
                        image_digest=image_digest,
                    ),
                ))
        if hybrid_build is not None:
            published_backends = {
                entry.backend
                for entry in hybrid_build.publication_plan.entries
                if entry.published and entry.routed
            }
            hybrid_has_aot_payload = (
                ANDROID_PUBLICATION_BACKEND_AOT in published_backends
            )
            hybrid_has_cython_payload = any(
                backend in published_backends
                for backend in _ANDROID_CYTHON_PUBLICATION_BACKENDS
            )
            hybrid_has_vm_payload = (
                ANDROID_PUBLICATION_BACKEND_VM in published_backends
            )
            if not hybrid_has_aot_payload and not hybrid_has_cython_payload:
                if not hybrid_has_vm_payload:
                    raise RuntimeError('Android release has no published native payload')
            if hybrid_has_aot_payload and not android_v6_enabled:
                records.append((
                    SECTOR_KIND_AOT_METADATA,
                    0,
                    b'__pyobfuscator_aot_metadata__',
                    hybrid_build.aot_source.metadata_payload,
                ))
            elif hybrid_build.aot_shared_object_bytes and not android_v6_enabled:
                raise RuntimeError('Android release retained an unpublished AOT payload')
            if hybrid_has_cython_payload and not android_v6_enabled:
                records.append((
                    SECTOR_KIND_CYTHON_METADATA,
                    0,
                    b'__pyobfuscator_cython_metadata__',
                    hybrid_build.metadata_payload,
                ))
            elif hybrid_build.cython_bytes and not android_v6_enabled:
                raise RuntimeError('Android release retained an unpublished Cython payload')
        logger.info(
            'building native Sector Graph: target={}, modules={}, resources={}, '
            'functions={}...'.format(
                target.name, len(graph.modules), len(graph.resources),
                len(native_function_records),
            )
        )
        stop = _heartbeat(
            'native_sector', len(records), logger, measure_name='records',
        )
        try:
            sector_bytes = seal_sector_graph(
                records,
                token=native_facade_plan.project_token,
                target=target,
                profile=profile,
                seed=seed_value,
                variant=native_reader.variant,
                graph_version=(
                    SGR4_VERSION if hybrid_build is not None else SGR3_VERSION
                ),
            )
            sector_structure = parse_native_sector_structure(sector_bytes)
            if android_v6_enabled:
                raw_prefix = build_native_prefix_v6(
                    native_reader,
                    sector_bytes,
                    native_facade_plan.project_token,
                    seed_value,
                    islands=android_v6_prefix_islands,
                    compression_metrics=compression_metrics,
                )
                parsed_prefix = parse_native_prefix_v6(
                    raw_prefix,
                    native_facade_plan.project_token,
                    expected_target=target.name,
                    expected_profile=profile,
                    expected_variant_word=native_reader.variant_word,
                )
                native_payload_binding = _validate_android_v6_payload_binding(
                    hybrid_build=hybrid_build,
                    records=records,
                    sector_bytes=sector_bytes,
                    sector_structure=sector_structure,
                    raw_prefix=raw_prefix,
                    parsed_prefix=parsed_prefix,
                    plan=android_v6_island_plan,
                    island_builds=android_v6_island_builds,
                    prefix_islands=android_v6_prefix_islands,
                    target=target,
                    profile=profile,
                    seed=seed_value,
                    variant=native_reader.variant,
                    project_token=native_facade_plan.project_token,
                    native_route_bindings=native_route_bindings,
                )
                native_linkage = None
            elif hybrid_build is not None:
                raw_prefix = build_native_prefix_v5(
                    native_reader,
                    sector_bytes,
                    native_facade_plan.project_token,
                    seed_value,
                    aot_bytes=(
                        hybrid_build.aot_shared_object_bytes
                        if hybrid_has_aot_payload else None
                    ),
                    cython_bytes=(
                        hybrid_build.cython_bytes
                        if hybrid_has_cython_payload else None
                    ),
                    compression_metrics=compression_metrics,
                )
                parsed_prefix = parse_native_prefix_v5(
                    raw_prefix,
                    native_facade_plan.project_token,
                    expected_target=target.name,
                    expected_profile=profile,
                    expected_variant_word=native_reader.variant_word,
                )
                native_linkage = validate_native_prefix_v5_sector_linkage(
                    parsed_prefix,
                    sector_bytes,
                    expected_target=target.name,
                    expected_profile=profile,
                    expected_variant=native_reader.variant,
                    expected_layout_tag=native_reader.variant.layout_tag,
                    expected_api=24,
                    expected_aot_manifest_digest=(
                        hybrid_build.aot_source.manifest_digest
                        if hybrid_has_aot_payload else None
                    ),
                    expected_cython_manifest_digest=(
                        hybrid_build.cython_source.manifest_digest
                        if hybrid_has_cython_payload else None
                    ),
                    # The V5 sections contain complete ELF images in the
                    # hybrid publisher.  The low-level helper retains its
                    # metadata-note compatibility mode; the project-level
                    # strict helper below rejects any unbound legacy payload
                    # before the output is assembled.
                    allow_legacy_payloads=True,
                    allow_legacy_cython=False,
                )
                native_payload_binding = _validate_android_hybrid_payload_binding(
                    hybrid_build=hybrid_build,
                    records=records,
                    sector_bytes=sector_bytes,
                    sector_structure=sector_structure,
                    raw_prefix=raw_prefix,
                    parsed_prefix=parsed_prefix,
                    target=target,
                    profile=profile,
                    seed=seed_value,
                    variant=native_reader.variant,
                    project_token=native_facade_plan.project_token,
                    native_route_bindings=native_route_bindings,
                )
            else:
                raw_prefix = build_native_prefix(
                    native_reader,
                    sector_bytes,
                    native_facade_plan.project_token,
                    seed_value,
                    compression_metrics,
                )
        finally:
            stop()
        logger.info(
            'native Sector Reader: target={}, stage0={} bytes, main={} bytes, '
            'graph={} bytes, records={}, variant=0x{:08x}'.format(
                target.name,
                len(native_reader.stage0),
                len(native_reader.main_reader),
                len(sector_bytes),
                len(records),
                native_reader.variant_word,
            )
        )
        logger.info(
            'native variant: backend={}, dialects={}, generated-source={}, toolchain={}'.format(
                native_reader.backend,
                ','.join('{}={}'.format(key, value)
                         for key, value in sorted(native_reader.variant.dialects.items())),
                native_reader.generated_source_hash or 'canonical',
                native_reader.toolchain_fingerprint or 'internal',
            )
        )
        stage = _native_project_loader(
            target=target,
            profile=profile,
            variant_word=native_reader.variant_word,
            entry_name=graph.entry.name,
            entry_flags=(1 if graph.entry.is_package else 0) | 2,
            project_token=native_facade_plan.project_token,
            required_handoff_slot=handoff_slots[-1],
            bind_seal=integrity_active,
            seed=seed_value,
            domain=0x50424F5A00000001,
            cython_init_symbol=(
                hybrid_build.cython_source.init_symbol
                if hybrid_build is not None and hybrid_has_cython_payload else None
            ),
            aot_manifest_digest=(
                hybrid_build.aot_source.manifest_digest
                if hybrid_build is not None and hybrid_has_aot_payload else None
            ),
            cython_manifest_digest=(
                hybrid_build.cython_source.manifest_digest
                if hybrid_build is not None and hybrid_has_cython_payload else None
            ),
            native_route_bindings=native_route_bindings,
            native_analysis_guard=native_analysis_guard,
        )
    else:
        logger.info(
            'sealing lazy project records (modules={}, resources={})...'.format(
                len(graph.modules), len(graph.resources),
            )
        )
        stop = _heartbeat(
            'project_seal', len(graph.modules) + len(graph.resources), logger,
            measure_name='records',
        )
        try:
            sealed = _seal_project(
                graph,
                module_artifacts,
                project_token=handoff_tokens[-1],
                seed=seed,
                profile=profile,
                domain=0x50424F5A00000001,
                compression_metrics=compression_metrics,
            )
        finally:
            stop()
        logger.info(
            'lazy project: shards={}, modules={}, resources={}, catalogs={}, '
            'descriptor-layouts={}, resource-directories={}, ratchets={}'.format(
                sealed.stats.shards,
                sealed.stats.module_records,
                sealed.stats.resource_records,
                ','.join(sealed.stats.catalog_dialects),
                ','.join(sealed.stats.record_dialects),
                sealed.stats.resource_directories,
                sealed.stats.ratchet_records,
            )
        )
        stage = _sealed_project_loader(
            sealed,
            seed=seed,
            domain=0x50424F5A00000001,
            required_handoff_slot=handoff_slots[-1],
        )
    stage_is_zip = False
    zip_budget_index = 0
    if native_mode:
        if native_facade_plan is None or not isinstance(stage, str):
            raise RuntimeError()
        logger.info(
            'building native ZIP facade: logical-layers={}, anchors={}, '
            'handoff-records={}, input={} bytes'.format(
                len(normalized_layers), len(native_facade_plan.anchor_entries),
                len(native_facade_plan.layer_tokens), len(raw_prefix),
            )
        )
        stop = _heartbeat(
            'native_zip_facade', len(raw_prefix), logger, measure_name='raw_bytes',
        )
        native_loader_source = stage
        if normalized_layers == ('zip', 'marshal'):
            if len(handoff_slots) != 2 or len(native_facade_plan.layer_tokens) != 2:
                raise RuntimeError('inner marshal native handoff plan is incomplete')
            inner_seed = seed_value ^ 0x5A49504D41525348
            marshal_binding = allocate_seal_binding(
                ast.parse(native_loader_source),
                seed=inner_seed,
                layer=0x5A4D,
                profile=profile,
            )
            logger.info(
                'building inner marshal capsule inside native ZIP facade '
                '(input={} bytes)'.format(len(native_loader_source))
            )
            native_loader_source = _marshal_wrap(
                native_loader_source,
                seed=inner_seed,
                profile=profile,
                logical_filename=logical_filename or '<sealed-native-marshal-layer>',
                runtime_seal_name=marshal_binding.name,
                runtime_seal_secret=marshal_binding.secret,
                required_handoff=native_facade_plan.layer_tokens[0],
                required_handoff_slot=handoff_slots[0],
                emitted_handoff=native_facade_plan.layer_tokens[1],
                emitted_handoff_slot=handoff_slots[1],
            )
            if integrity_active:
                native_loader_source = bind_module_code(
                    native_loader_source,
                    seed=inner_seed,
                    layer=0x5A80,
                    filename=logical_filename or '<sealed-native-marshal-layer>',
                    seal_name=marshal_binding.name,
                    seal_secret=marshal_binding.secret,
                    drift_names=marshal_binding.drift_names,
                    runtime_version=tuple(sys.version_info[:2]),
                    function_scope=True,
                )
            else:
                native_loader_source = _embed_unbound_runtime_key(
                    native_loader_source, marshal_binding,
                )
        try:
            stage, zip_layer_stats = build_native_zip_facade(
                native_facade_plan,
                raw_prefix,
                native_loader_source,
                bind_seal=integrity_active,
                seed=seed_value,
                compression_metrics=compression_metrics,
            )
        finally:
            stop()
        if fixed_zip_record_counts is not None:
            if len(fixed_zip_record_counts) != 1:
                raise ValueError('fixed ZIP record budget is invalid for native facade')
            if zip_layer_stats.real_records != fixed_zip_record_counts[0]:
                raise ValueError('native ZIP record budget changed')
            zip_budget_index = 1
        capsule_stats.append(_zip_stats(zip_layer_stats))
        if normalized_layers == ('marshal', 'zip'):
            if len(handoff_slots) != 2 or len(native_facade_plan.layer_tokens) != 2:
                raise RuntimeError('outer marshal native handoff plan is incomplete')
            outer_seed = seed_value ^ 0x4D41525348414C01
            outer_source = nested_native_zip_launcher(
                stage,
                seed=outer_seed,
                domain=0x4D4E41544956455A,
            )
            marshal_binding = allocate_seal_binding(
                ast.parse(outer_source),
                seed=outer_seed,
                layer=0x4D00,
                profile=profile,
            )
            logger.info(
                'building outer marshal capsule around native ZIP facade '
                '(input={} bytes)'.format(len(stage))
            )
            stage = _marshal_wrap(
                outer_source,
                seed=outer_seed,
                profile=profile,
                logical_filename=logical_filename or '<sealed-native-marshal-layer>',
                runtime_seal_name=marshal_binding.name,
                runtime_seal_secret=marshal_binding.secret,
                emitted_handoff=native_facade_plan.layer_tokens[0],
                emitted_handoff_slot=handoff_slots[0],
            )
            if integrity_active:
                stage = bind_module_code(
                    stage,
                    seed=outer_seed,
                    layer=0x4D80,
                    filename=logical_filename or '<sealed-native-marshal-layer>',
                    seal_name=marshal_binding.name,
                    seal_secret=marshal_binding.secret,
                    drift_names=marshal_binding.drift_names,
                    runtime_version=tuple(sys.version_info[:2]),
                )
            else:
                stage = _embed_unbound_runtime_key(stage, marshal_binding)
            stage_is_zip = False
        else:
            stage_is_zip = True
    else:
        for layer_index, layer in reversed(tuple(enumerate(normalized_layers))):
            layer_seed = seed_value ^ ((layer_index + 1) * 0x9E3779B1)
            stage_size = len(stage.encode('utf-8')) if isinstance(stage, str) else len(stage)
            logger.info(
                'building layer {}/{}: {} (input={} bytes)'.format(
                    layer_index + 1, len(normalized_layers), layer, stage_size,
                )
            )
            stop = _heartbeat(
                'package_{}_{}'.format(layer, layer_index + 1),
                stage_size, logger, measure_name='input_bytes',
            )
            try:
                if layer == 'zip':
                    payload = stage.encode('utf-8') if isinstance(stage, str) else stage
                    fixed_real_records = None
                    if fixed_zip_record_counts is not None:
                        if zip_budget_index >= len(fixed_zip_record_counts):
                            raise ValueError('fixed ZIP record budget is incomplete')
                        fixed_real_records = fixed_zip_record_counts[zip_budget_index]
                    stage, zip_layer_stats = build_zip_layer(
                        payload,
                        payload_is_zip=stage_is_zip,
                        seed=layer_seed,
                        profile=profile,
                        domain=0x5A49500000000000 + layer_index + 1,
                        bind_seal=integrity_active,
                        required_handoff=(
                            handoff_tokens[layer_index - 1] if layer_index else None
                        ),
                        required_handoff_slot=(
                            handoff_slots[layer_index - 1] if layer_index else None
                        ),
                        emitted_handoff=handoff_tokens[layer_index],
                        emitted_handoff_slot=handoff_slots[layer_index],
                        bootstrap_grammar=(
                            zip_dialects[layer_index][0]
                            if layer_index in zip_dialects else None
                        ),
                        descriptor_layout=(
                            zip_dialects[layer_index][1]
                            if layer_index in zip_dialects else None
                        ),
                        compression_metrics=compression_metrics,
                        compression_candidates=compression_candidates,
                        fixed_real_records=fixed_real_records,
                    )
                    capsule_stats.append(_zip_stats(zip_layer_stats))
                    zip_budget_index += 1
                    stage_is_zip = True
                else:
                    source_stage = (
                        nested_zip_launcher(
                            stage,
                            seed=layer_seed,
                            domain=0x4D5A4C41554E0000 + layer_index + 1,
                        )
                        if isinstance(stage, bytes) else stage
                    )
                    marshal_binding = allocate_seal_binding(
                        ast.parse(source_stage),
                        seed=layer_seed,
                        layer=0x4D00 + layer_index,
                        profile=profile,
                    )
                    stage = _marshal_wrap(
                        source_stage,
                        seed=layer_seed,
                        profile=profile,
                        logical_filename=logical_filename or '<sealed-marshal-layer>',
                        runtime_seal_name=marshal_binding.name,
                        runtime_seal_secret=marshal_binding.secret,
                        required_handoff=(
                            handoff_tokens[layer_index - 1] if layer_index else None
                        ),
                        required_handoff_slot=(
                            handoff_slots[layer_index - 1] if layer_index else None
                        ),
                        emitted_handoff=handoff_tokens[layer_index],
                        emitted_handoff_slot=handoff_slots[layer_index],
                    )
                    if integrity_active:
                        stage = bind_module_code(
                            stage,
                            seed=layer_seed,
                            layer=0x4D80 + layer_index,
                            filename=logical_filename or '<sealed-marshal-layer>',
                            seal_name=marshal_binding.name,
                            seal_secret=marshal_binding.secret,
                            drift_names=marshal_binding.drift_names,
                            runtime_version=tuple(sys.version_info[:2]),
                        )
                    else:
                        stage = _embed_unbound_runtime_key(stage, marshal_binding)
                    stage_is_zip = False
            finally:
                stop()

    if fixed_zip_record_counts is not None and zip_budget_index != len(fixed_zip_record_counts):
        raise ValueError('fixed ZIP record budget has unused entries')

    if isinstance(stage, str):
        compile(stage, logical_filename or '<layered-output>', 'exec')
    elif not stage_is_zip:
        raise RuntimeError('binary layered output must be an executable ZIP')
    for index, stats in enumerate(capsule_stats, 1):
        logger.info(
            'ZIP capsule {}: real={}, active-witness={}, nested-witness={}, decoy={}, '
            'route-banks={}, descriptor-banks={}({}), grammar={}, layout={}, plain={}, '
            'stored={}, archive={}, binder={}'.format(
                index,
                stats.real_records,
                stats.active_witnesses,
                stats.nested_witness_archives,
                stats.decoy_records,
                stats.witness_route_banks,
                stats.descriptor_banks,
                stats.bank_dialect,
                stats.bootstrap_grammar,
                stats.descriptor_layout,
                stats.plaintext_bytes,
                stats.stored_bytes,
                stats.archive_bytes,
                'enabled' if stats.binder_enabled else 'disabled',
            )
        )
    native_record_count, native_shard_count, native_layout_tag = (
        _native_sector_fingerprint_fields(sector_bytes)
        if native_mode else (0, 0, None)
    )
    prefix_fields = parsed_prefix.as_fingerprint_fields() if parsed_prefix is not None else {}
    sector_fields = sector_structure.as_fingerprint_fields() if sector_structure is not None else {}
    linkage_fields = _native_linkage_report(native_linkage)
    runtime_images = _native_runtime_images_report(native_reader)
    if native_payload_binding:
        linkage_fields = dict(linkage_fields)
        linkage_fields.update(native_payload_binding)
    aot_report = hybrid_build.report.as_dict()['aot'] if hybrid_build is not None else None
    cython_report = hybrid_build.report.as_dict()['cython'] if hybrid_build is not None else None
    aot_selection = hybrid_build.aot_source.selection if hybrid_build is not None else None
    cython_selection = hybrid_build.cython_source.selection if hybrid_build is not None else None
    cython_candidate_report = (
        hybrid_build.cython_source.source_report if hybrid_build is not None else None
    )
    aot_inspection = (
        hybrid_build.aot_build.inspection
        if hybrid_build is not None and hybrid_has_aot_payload and
        hybrid_build.aot_build is not None else None
    )
    cython_inspection = (
        hybrid_build.cython_elf.inspection
        if hybrid_build is not None and hybrid_has_cython_payload and
        hybrid_build.cython_elf is not None else None
    )
    cython_emitted = hybrid_build.cython_source.emitted_candidates if hybrid_build is not None else ()
    # ProtectionFingerprint v1 exposes one bridge-compatible aggregate count.
    # A module island is still reported under its distinct backend/classification,
    # but participates in this aggregate because it uses the fixed CPython
    # transaction ABI and must satisfy the same candidate-count invariants.
    cython_bridge_count = (
        len(cython_candidate_report.bridges) +
        len(cython_candidate_report.module_islands)
        if cython_candidate_report is not None else 0
    )
    cython_simple_typed_count = (
        len(cython_candidate_report.typed) if cython_candidate_report is not None else 0
    )
    cython_unsupported_count = (
        len(cython_candidate_report.unsupported) if cython_candidate_report is not None else 0
    )
    cython_selected_bridge_count = sum(
        1 for item in cython_emitted
        if item.classification in (
            CYTHON_CANDIDATE_FIXED_BRIDGE,
            CYTHON_CANDIDATE_MODULE_ISLAND,
        )
    )
    cython_selected_simple_typed_count = sum(
        1 for item in cython_emitted
        if item.classification == CYTHON_CANDIDATE_SIMPLE_TYPED
    )
    aot_published_function_count = (
        sum(
            1 for item in hybrid_build.publication_plan.entries
            if item.published and item.routed and
            item.backend == ANDROID_PUBLICATION_BACKEND_AOT
        )
        if hybrid_build is not None else 0
    )
    cython_published_function_count = (
        sum(
            1 for item in hybrid_build.publication_plan.entries
            if item.published and item.routed and
            item.backend in _ANDROID_CYTHON_PUBLICATION_BACKENDS
        )
        if hybrid_build is not None else 0
    )
    cython_published_bridge_count = (
        sum(
            1 for item in hybrid_build.publication_plan.entries
            if item.published and item.routed and
            item.backend in (
                ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
                ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
            )
        )
        if hybrid_build is not None else 0
    )
    native_hybrid_report = (
        hybrid_build.report.as_dict() if hybrid_build is not None else None
    )
    native_vm_builds = tuple(
        item for item in android_v6_island_builds
        if isinstance(item, AndroidVmIslandBuild)
    )
    native_vm_selected_ids = tuple(
        item.function_id.hex()
        for item in (
            android_v6_island_plan.decisions
            if android_v6_island_plan is not None else ()
        )
        if item.tier == 'native-vm'
    )
    native_vm_report_data: Optional[Mapping[str, Any]] = None
    if is_android_aot and android_hybrid_enabled and profile == 'maximum':
        native_vm_report_data = {
            'schema': 'pyobfuscator-android-native-vm-v2',
            'non_release': True,
            'mode': vm_mode,
            'candidate_count': len(android_vm_report_rows),
            'eligible_count': sum(
                bool(item.get('eligible')) for item in android_vm_report_rows
            ),
            'selected_count': len(native_vm_selected_ids),
            'published_count': len(native_vm_builds),
            'island_count': len(native_vm_builds),
            'selected_ids': native_vm_selected_ids,
            'image_digests': tuple(item.image_digest for item in native_vm_builds),
            'candidates': tuple(android_vm_report_rows),
            'runtime_dispatch': 'stage0-v6-private-entry',
        }
    if native_hybrid_report is not None and linkage_fields:
        native_hybrid_report = dict(native_hybrid_report)
        native_hybrid_report['linkage'] = linkage_fields
    if native_hybrid_report is not None and native_vm_report_data is not None:
        native_hybrid_report = dict(native_hybrid_report)
        native_hybrid_report['native_vm'] = native_vm_report_data
    descriptor_lane_counts = (
        tuple(len(record[2]) for record in sealed.records)
        if sealed is not None else ()
    )
    protection_fingerprint = make_protection_fingerprint(
        profile=profile,
        layers=normalized_layers,
        native_target=target.name if target is not None else None,
        native_backend=(native_reader.backend if native_reader is not None else None),
        handoff_count=len(handoff_tokens),
        project_stats=sealed.stats if sealed is not None else None,
        capsule_stats=capsule_stats,
        descriptor_lane_counts=descriptor_lane_counts,
        native_sector_records=native_record_count,
        native_catalog_shards=native_shard_count,
        native_layout_tag=native_layout_tag,
        # Cython winners own authenticated kind-2 function records even
        # though they did not originate as Native IR records.  The sealed
        # Sector is the final publication authority for this count.
        native_function_records=sector_fields.get(
            'native_function_records', len(native_function_records),
        ),
        native_function_fallbacks=native_function_fallback_count,
        android_aot_record_count=aot_published_function_count,
        android_aot_function_count=aot_published_function_count,
        # ELF section index zero is the required unnamed null section.  The
        # fingerprint records only named sections because it models the
        # release layout rather than the ELF table sentinel.
        android_aot_sections=(
            tuple(item for item in aot_inspection.sections if item)
            if aot_inspection is not None else ()
        ),
        android_aot_manifest_digest=(
            hybrid_build.aot_source.manifest_sha256
            if hybrid_build is not None and hybrid_has_aot_payload else None
        ),
        android_aot_image_digest=(
            hybrid_build.aot_shared_object_sha256
            if hybrid_build is not None and hybrid_has_aot_payload else None
        ),
        android_aot_ndk_fingerprint=(
            hybrid_build.aot_build.toolchain_fingerprint
            if hybrid_build is not None and hybrid_build.aot_build is not None else None
        ),
        android_aot_backend=(hybrid_build.aot_backend.backend if hybrid_build is not None else None),
        android_aot_profile=(hybrid_build.aot_source.profile if hybrid_build is not None else None),
        android_aot_candidate_count=(len(aot_selection.candidates) if aot_selection is not None else 0),
        android_aot_selected_candidate_count=(len(aot_selection.selected_candidate_ids) if aot_selection is not None else 0),
        android_aot_excluded_candidate_count=(len(aot_selection.excluded) if aot_selection is not None else 0),
        android_aot_selected_cost=(aot_selection.selected_cost if aot_selection is not None else 0),
        android_aot_selection_digest=(aot_selection.selection_digest if aot_selection is not None else None),
        android_aot_source_digest=(hybrid_build.aot_source.source_sha256 if hybrid_build is not None else None),
        android_aot_backend_profile_digest=(hybrid_build.aot_backend.profile_digest if hybrid_build is not None else None),
        android_aot_transform_digest=(
            hybrid_build.aot_transform.output_sha256
            if hybrid_build is not None and hybrid_build.aot_transform is not None
            else None
        ),
        android_aot_object_digest=(hybrid_build.aot_object_sha256 if hybrid_build is not None else None),
        android_aot_exports=(aot_inspection.exports if aot_inspection is not None else ()),
        native_prefix_version=linkage_fields.get(
            'native_prefix_version', prefix_fields.get('native_prefix_version'),
        ),
        native_prefix_v4_section_kinds=linkage_fields.get(
            'native_prefix_v4_section_kinds',
            prefix_fields.get('native_prefix_v4_section_kinds', ()),
        ),
        native_prefix_v4_optional_section_kinds=linkage_fields.get(
            'native_prefix_v4_optional_section_kinds',
            prefix_fields.get('native_prefix_v4_optional_section_kinds', ()),
        ),
        # The parsed Prefix exposes a full wire-descriptor digest.  It must
        # change when lossless compression changes packed data, while the
        # protection fingerprint deliberately compares only the immutable
        # raw-image layout.  Let make_protection_fingerprint derive that
        # structural digest from the section descriptors.
        native_prefix_v4_section_digest=None,
        native_prefix_v4_sections=linkage_fields.get(
            'native_prefix_v4_sections',
            prefix_fields.get('native_prefix_v4_sections', ()),
        ),
        native_prefix_v6_section_count=linkage_fields.get(
            'native_prefix_v6_section_count',
            prefix_fields.get('native_prefix_v6_section_count', 0),
        ),
        native_prefix_v6_section_digest=linkage_fields.get(
            'native_prefix_v6_section_digest',
            prefix_fields.get('native_prefix_v6_section_digest'),
        ),
        native_prefix_v6_sections=linkage_fields.get(
            'native_prefix_v6_sections',
            prefix_fields.get('native_prefix_v6_sections', ()),
        ),
        native_sector_version=linkage_fields.get(
            'native_sector_version', sector_fields.get('native_sector_version'),
        ),
        native_module_records=linkage_fields.get(
            'native_module_records', sector_fields.get('native_module_records', 0),
        ),
        native_resource_records=linkage_fields.get(
            'native_resource_records', sector_fields.get('native_resource_records', 0),
        ),
        native_aot_metadata_records=linkage_fields.get(
            'native_aot_metadata_records',
            sector_fields.get('native_aot_metadata_records', 0),
        ),
        native_cython_metadata_records=linkage_fields.get(
            'native_cython_metadata_records',
            sector_fields.get('native_cython_metadata_records', 0),
        ),
        native_metadata_records=linkage_fields.get(
            'native_metadata_records', sector_fields.get('native_metadata_records', 0),
        ),
        native_sector_record_digest=linkage_fields.get(
            'native_sector_record_digest',
            sector_fields.get('native_sector_record_digest'),
        ),
        native_sector_metadata_digest=linkage_fields.get(
            'native_sector_metadata_digest',
            sector_fields.get('native_sector_metadata_digest'),
        ),
        native_sector_kind_counts=linkage_fields.get(
            'native_sector_kind_counts',
            sector_fields.get('native_sector_kind_counts', ()),
        ),
        native_sector_kind_digests=linkage_fields.get(
            'native_sector_kind_digests',
            sector_fields.get('native_sector_kind_digests', ()),
        ),
        native_aot_metadata_digest=linkage_fields.get(
            'native_aot_metadata_digest',
            sector_fields.get('native_aot_metadata_digest'),
        ),
        native_cython_metadata_digest=linkage_fields.get(
            'native_cython_metadata_digest',
            sector_fields.get('native_cython_metadata_digest'),
        ),
        android_cython_record_count=cython_published_function_count,
        android_cython_function_count=cython_published_function_count,
        android_cython_sections=(
            tuple(item for item in cython_inspection.sections if item)
            if cython_inspection is not None else ()
        ),
        android_cython_manifest_digest=(
            hybrid_build.cython_source.manifest_sha256
            if hybrid_build is not None and hybrid_has_cython_payload else None
        ),
        android_cython_image_digest=(
            hybrid_build.cython_sha256
            if hybrid_build is not None and hybrid_has_cython_payload else None
        ),
        android_cython_backend=(hybrid_build.cython_source.backend if hybrid_build is not None else None),
        android_cython_python_abi=(hybrid_build.cython_source.python_abi if hybrid_build is not None else None),
        android_cython_profile=(hybrid_build.cython_source.profile if hybrid_build is not None else None),
        android_cython_candidate_count=(len(cython_candidate_report.candidates) if cython_candidate_report is not None else 0),
        android_cython_simple_typed_count=cython_simple_typed_count,
        android_cython_bridge_count=cython_bridge_count,
        android_cython_unsupported_count=cython_unsupported_count,
        android_cython_selected_count=(len(cython_selection.selected_candidate_ids) if cython_selection is not None else 0),
        android_cython_selected_simple_typed_count=cython_selected_simple_typed_count,
        android_cython_selected_bridge_count=cython_selected_bridge_count,
        android_cython_excluded_count=(len(cython_selection.excluded) if cython_selection is not None else 0),
        android_cython_published_bridge_count=cython_published_bridge_count,
        android_cython_selected_cost=(cython_selection.selected_cost if cython_selection is not None else 0),
        android_cython_selection_digest=(cython_selection.selection_digest if cython_selection is not None else None),
        android_cython_candidate_report_digest=(cython_candidate_report.report_sha256 if cython_candidate_report is not None else None),
        android_cython_metadata_digest=(
            hashlib.sha256(hybrid_build.metadata_payload).hexdigest()
            if hybrid_build is not None and hybrid_has_cython_payload else None
        ),
        android_cython_source_digest=(hybrid_build.cython_source.source_sha256 if hybrid_build is not None else None),
        android_cython_toolchain_digest=(hybrid_build.toolchains.fingerprint if hybrid_build is not None else None),
        android_cython_sdk_digest=(hybrid_build.toolchains.sdk.fingerprint if hybrid_build is not None else None),
        android_cython_publish_policy=(
            'typed-and-fixed-bridge' if hybrid_build is not None else None
        ),
        android_cython_exports=(
            hybrid_build.cython_source.expected_exports
            if hybrid_build is not None and hybrid_has_cython_payload else ()
        ),
        native_vm_function_count=len(native_vm_selected_ids),
        native_vm_island_count=len(native_vm_builds),
        native_vm_image_digests=tuple(
            item.image_digest for item in native_vm_builds
        ),
        transform_metrics=tuple(
            metric
            for module in module_artifacts.values()
            for metric in module.transform_metrics
        ),
    )
    publication_report: Optional[Mapping[str, Any]] = None
    island_report: Optional[Mapping[str, Any]] = None
    top_level_report: Optional[Mapping[str, Any]] = None
    if hybrid_build is not None:
        legacy_publication = hybrid_build.publication_plan.as_dict()
        if android_v6_island_plan is not None:
            anonymous_plan = android_v6_island_plan.as_anonymous_dict()
            backend_counts = dict(anonymous_plan['decision_counts'])
            island_report = {
                **anonymous_plan,
                'actual_prefix_version': 6,
                'module_island_compatibility_excluded': android_v6_module_island_compatibility,
                'runtime_status': 'published',
                'schema_version': 1,
                'target_prefix_version': 6,
            }
            top_level_values = tuple(
                segment
                for module_name in sorted(android_v6_top_level_segments)
                for segment in android_v6_top_level_segments[module_name]
            )
            top_level_report = {
                'eligible_segment_count': sum(
                    item.native_eligible for item in top_level_values
                ),
                'publication_status': 'analysis-only',
                'schema': 'pyobfuscator-android-native-v6-top-level-v1',
                'schema_version': 1,
                'segments': [item.as_anonymous_dict() for item in top_level_values],
                'segment_count': len(top_level_values),
            }
            publication_payload: Mapping[str, Any] = {
                'backend_counts': backend_counts,
                'digest': android_v6_island_plan.digest,
                'island_plan_digest': android_v6_island_plan.digest,
                'lifecycle_counts': legacy_publication['lifecycle_counts'],
                'native_required_count': len(android_v6_required_locations),
                'native_vm': native_vm_report_data,
                'runtime_status': 'published',
                'selection_mode': 'android-native-v6-tiered',
            }
            publication_schema_version = 2
        else:
            publication_payload = legacy_publication
            publication_schema_version = 1
        publication_report = {
            'schema_version': publication_schema_version,
            'target': target.name if target is not None else None,
            'profile': profile,
            'variant_id': variant_id,
            'backend': hybrid_build.aot_backend.backend,
            'backend_profile_digest': hybrid_build.aot_backend.profile_digest,
            'toolchain_fingerprint': hybrid_build.toolchains.fingerprint,
            'python_sdk_fingerprint': hybrid_build.toolchains.sdk.fingerprint,
            'aot_manifest_digest': (
                hybrid_build.aot_source.manifest_sha256
                if hybrid_has_aot_payload else None
            ),
            'aot_image_digest': (
                hybrid_build.aot_shared_object_sha256
                if hybrid_has_aot_payload else None
            ),
            'cython_manifest_digest': (
                hybrid_build.cython_source.manifest_sha256
                if hybrid_has_cython_payload else None
            ),
            'cython_image_digest': (
                hybrid_build.cython_sha256
                if hybrid_has_cython_payload else None
            ),
            'guard_mode': native_analysis_guard,
            'publication': publication_payload,
            'backend_counts': publication_payload.get('backend_counts', {}),
            'lifecycle_counts': publication_payload.get('lifecycle_counts', {}),
            'linkage': linkage_fields,
            'runtime_images': runtime_images,
            'protection_fingerprint': protection_fingerprint.digest,
        }

    guard_report: Mapping[str, Any] = {
        'schema': 'android-anti-hook-report-v1',
        'non_release': True,
        'guard_mode': native_analysis_guard,
        'images_discovered': len(runtime_images),
        'images_allowlisted': len(runtime_images),
        'unknown_executable_images': 0,
        'strict_failures': 0,
        'phases': ('open', 'lease', 'sector', 'pre-dispatch',
                   'post-dispatch', 'pre-ratchet'),
    }
    boundary_report: Mapping[str, Any] = {
        'schema': 'android-boundary-report-v2',
        'non_release': True,
        'discovered': sum(item['discovered'] for item in android_boundary_reports),
        'checked': sum(item['discovered'] for item in android_boundary_reports),
        'drifted': 0,
        'fallbacks': sum(
            1 for item in android_boundary_reports if item['fallback_required']
        ),
        'dynamic_constructs': sum(
            item['dynamic_constructs'] for item in android_boundary_reports
        ),
        'modules': tuple(android_boundary_reports),
        # This is build evidence only.  The runtime verifier must receive a
        # trusted ABI-matched baseline; it must not regenerate trust from the
        # process being checked.
        'runtime_baseline_schema': 'android-python-integrity-v1',
        'runtime_baseline_digest': (
            build_python_runtime_baseline().get('baseline_digest')
            if is_android_aot else None
        ),
        'runtime_boundaries_checked': 0,
        'runtime_boundaries_drifted': 0,
        'runtime_hook_checks': (
            'sys.trace', 'sys.profile', 'threading.trace', 'threading.profile',
            'importer', 'dynamic-execution', 'native-loader',
        ),
        'native_backend': (
            hybrid_build.report.as_dict().get('python_boundary', {}).get('backend')
            if hybrid_build is not None else 'unavailable'
        ),
        'native_backend_schema': (
            hybrid_build.report.as_dict().get('python_boundary', {}).get('schema')
            if hybrid_build is not None else None
        ),
        'native_backend_abi': (
            hybrid_build.toolchains.python_abi
            if hybrid_build is not None else None
        ),
        'native_backend_source_digest': (
            hybrid_build.python_boundary_source_sha256
            if hybrid_build is not None else None
        ),
        'native_backend_object_digests': (
            hybrid_build.python_boundary_object_sha256s
            if hybrid_build is not None else ()
        ),
        'native_backend_elf_digest': (
            hashlib.sha256(hybrid_build.python_boundary_bytes).hexdigest()
            if hybrid_build is not None and hybrid_build.python_boundary_bytes else None
        ),
        'native_backend_compile_status': (
            hybrid_build.report.as_dict().get('python_boundary', {}).get('compile_status')
            if hybrid_build is not None else ()
        ),
        'native_backend_link_status': (
            hybrid_build.report.as_dict().get('python_boundary', {}).get('link_status')
            if hybrid_build is not None else None
        ),
        'native_backend_binding_digest': (
            android_python_boundary_digest.hex()
            if android_python_boundary_digest is not None else None
        ),
        'native_backend_authenticated_binding': (
            android_python_boundary_digest is not None
        ),
        'native_backend_runtime_verified': False,
    }
    integrity_report: Mapping[str, Any] = {
        'schema': 'android-integrity-report-v1',
        'non_release': True,
        'images': tuple(runtime_images),
        'implemented_checks': (
            'manifest-file-sha256', 'manifest-file-size',
            'executable-mapping-writable', 'rwx-mapping',
            'elf-header-aarch64-et-dyn', 'elf-pt-load-layout',
            'elf-pt-load-content-digest', 'image-file-identity',
            'dl-iterate-phdr-image-membership',
        ),
        'pending_checks': (
            'entry-trampoline', 'got-plt', 'memory-page-digest',
        ),
        'elf_segments_checked': 0,
        'code_pages_checked': 0,
        'entrypoints_checked': 0,
        'trampolines_detected': 0,
        'got_plt_entries_checked': 0,
        'unexpected_relocations': 0,
    }

    final_output_bytes = (
        len(stage.encode('utf-8')) if isinstance(stage, str) else len(stage)
    )
    size_report: Mapping[str, Any] = {
        'schema_version': 1,
        'target': target.name if target is not None else None,
        'profile': profile,
        'variant_id': variant_id,
        'final_output_bytes': final_output_bytes,
        'original_module_bytes': sum(
            int(item['original_source_bytes']) for item in module_size_facts.values()
        ),
        'facade_module_bytes': sum(
            int(item['facade_source_bytes']) for item in module_size_facts.values()
        ),
        'protected_module_bytes': sum(
            int(item['protected_source_bytes']) for item in module_size_facts.values()
        ),
        'modules': tuple(
            dict(module_size_facts[name]) for name in sorted(module_size_facts)
        ),
        'native': {
            'stage0_bytes': len(native_reader.stage0) if native_reader else 0,
            'main_reader_bytes': len(native_reader.main_reader) if native_reader else 0,
            'sector_graph_bytes': len(sector_bytes),
            'raw_prefix_bytes': len(raw_prefix),
            'aot_elf_bytes': (
                len(hybrid_build.aot_shared_object_bytes)
                if hybrid_build is not None and hybrid_has_aot_payload else 0
            ),
            'cython_elf_bytes': (
                len(hybrid_build.cython_bytes)
                if hybrid_build is not None and hybrid_has_cython_payload else 0
            ),
            'vm_elf_bytes': sum(
                len(item.shared_object_bytes) for item in native_vm_builds
            ),
            'vm_island_count': len(native_vm_builds),
            'runtime_images': runtime_images,
            'prefix_sections': tuple(
                {
                    'kind': section.kind,
                    'name': section.name,
                    'codec': section.codec,
                    'raw_size': section.raw_size,
                    'packed_size': section.packed_size,
                    'saved_bytes': section.raw_size - section.packed_size,
                }
                for section in (parsed_prefix.sections if parsed_prefix is not None else ())
            ),
        },
        'capsules': tuple({
            'layer': item.layer,
            'real_records': item.real_records,
            'decoy_records': item.decoy_records,
            'plaintext_bytes': item.plaintext_bytes,
            'stored_bytes': item.stored_bytes,
            'archive_bytes': item.archive_bytes,
        } for item in capsule_stats),
        'compression': tuple({
            'name': item.name,
            'codec': item.codec,
            'plain_size': item.plain_size,
            'packed_size': item.packed_size,
            'saved_bytes': item.saved_bytes,
        } for item in compression_metrics.snapshot()),
        'protection_fingerprint': protection_fingerprint.digest,
    }
    logger.info(
        'protection fingerprint: {} (layers={}, handoffs={}, records={}, '
        'shards={}, ratchets={}, lanes={})'.format(
            protection_fingerprint.digest,
            len(normalized_layers),
            len(handoff_tokens),
            (sealed.stats.module_records + sealed.stats.resource_records)
            if sealed is not None else native_record_count,
            sealed.stats.shards if sealed is not None else native_shard_count,
            sealed.stats.ratchet_records if sealed is not None else native_record_count,
            sum(descriptor_lane_counts),
        )
    )
    for metric in compression_metrics.snapshot():
        logger.info(
            'compression: {} codec={} plain={} packed={} saved={} elapsed={:.2f}ms'.format(
                metric.name, metric.codec, metric.plain_size, metric.packed_size,
                metric.saved_bytes, metric.elapsed_ms,
            )
        )
    logger.info('layered packaging completed in {:.2f}s'.format(time.perf_counter() - started))
    return PackageBuildResult(
        source=stage,
        layers=normalized_layers,
        modules=len(graph.modules),
        resources=len(graph.resources),
        capsule_stats=tuple(capsule_stats),
        version_bound='marshal' in normalized_layers,
        project_stats=sealed.stats if sealed is not None else None,
        native_target=target.name if target is not None else None,
        native_stage0_bytes=(len(native_reader.stage0) if native_reader else 0),
        native_reader_bytes=(len(native_reader.main_reader) if native_reader else 0),
        native_sector_bytes=len(sector_bytes),
        native_backend=(native_reader.backend if native_reader else None),
        native_variant_word=(native_reader.variant_word if native_reader else None),
        native_generated_source_hash=(
            native_reader.generated_source_hash if native_reader else None
        ),
        native_toolchain_fingerprint=(
            native_reader.toolchain_fingerprint if native_reader else None
        ),
        native_aot_backend=(
            native_obfuscation_backend
            if target is not None and target.name in ANDROID_TARGET_NAMES
            else None
        ),
        native_aot_profile_digest=(
            android_aot_profile.profile_digest
            if 'android_aot_profile' in locals() else None
        ),
        native_aot_manifest_digest=(
            hybrid_build.aot_source.manifest_sha256
            if hybrid_build is not None and hybrid_has_aot_payload else None
        ),
        native_aot_image_digest=(
            hybrid_build.aot_shared_object_sha256
            if hybrid_build is not None and hybrid_has_aot_payload else None
        ),
        native_aot_ndk_fingerprint=(
            hybrid_build.aot_build.toolchain_fingerprint
            if hybrid_build is not None and hybrid_has_aot_payload and
            hybrid_build.aot_build is not None else None
        ),
        native_guard_mode=(
            native_analysis_guard
            if target is not None and target.name in ANDROID_TARGET_NAMES
            else None
        ),
        native_aot_report=aot_report,
        native_cython_report=cython_report,
        native_hybrid_report=native_hybrid_report,
        native_publication_report=publication_report,
        native_size_report=size_report,
        native_island_report=island_report,
        native_top_level_report=top_level_report,
        native_guard_report=guard_report,
        native_boundary_report=boundary_report,
        native_integrity_report=integrity_report,
        native_vm_mode=(
            vm_mode if is_android_aot and android_hybrid_enabled else None
        ),
        native_vm_report=native_vm_report_data,
        native_vm_candidate_count=len(android_vm_report_rows),
        native_vm_selected_count=len(native_vm_selected_ids),
        native_vm_published_count=len(native_vm_builds),
        native_vm_failure_count=sum(
            not bool(item.get('eligible')) for item in android_vm_report_rows
        ),
        native_vm_island_count=len(native_vm_builds),
        native_vm_image_digests=tuple(
            item.image_digest for item in native_vm_builds
        ),
        native_cython_image_digest=(
            hybrid_build.cython_sha256
            if hybrid_build is not None and hybrid_has_cython_payload else None
        ),
        native_cython_candidate_count=(
            len(cython_candidate_report.candidates)
            if cython_candidate_report is not None else 0
        ),
        native_cython_selected_count=(
            len(cython_selection.selected_candidate_ids)
            if cython_selection is not None else 0
        ),
        native_cython_bridge_count=cython_bridge_count,
        native_cython_published_bridge_count=cython_published_bridge_count,
        native_prefix_v4_sector_linkage=(linkage_fields or None),
        native_function_records=len(native_function_records),
        native_function_fallbacks=native_function_fallback_count,
        native_ir_report=native_ir_report,
        compression_metrics=compression_metrics.snapshot(),
        protection_fingerprint=protection_fingerprint,
        protection_fingerprint_digest=protection_fingerprint.digest,
        transform_metrics=tuple(
            metric
            for module in module_artifacts.values()
            for metric in module.transform_metrics
        ),
        transform_audit_metrics=tuple(
            metric
            for module in module_artifacts.values()
            for metric in module.transform_audit_metrics
        ),
    )

def build_layered_output(
    entry_path: Path,
    layers: Sequence[str],
    seed: Optional[int] = None,
    profile: str = 'adaptive',
    logger: Optional[Logger] = None,
    logical_filename: Optional[str] = None,
    variant_id: Optional[str] = None,
    capabilities: Sequence[str] = (),
    lower_local_secrets: bool = False,
    source_root: Optional[Path] = None,
    include_modules: Sequence[str] = (),
    include_resources: Sequence[str] = (),
    bind_seal: Optional[bool] = None,
    native_target: Optional[str] = None,
    # 产物自带 Python 版 native IR 执行器（lowering 后的函数不再需要 .so 才能跑）。
    native_python_executor: bool = False,
    native_backend: str = 'internal',
    llvm_toolchain: Optional[Path] = None,
    native_obfuscation_backend: Optional[str] = None,
    omvll_toolchain: Optional[Path] = None,
    tigress_toolchain: Optional[Path] = None,
    native_analysis_guard: Optional[str] = None,
    native_analysis_report: Optional[Path] = None,
    native_aot_report: Optional[Path] = None,
    native_audit_dir: Optional[Path] = None,
    native_publication_report: Optional[Path] = None,
    native_size_report: Optional[Path] = None,
    native_island_report: Optional[Path] = None,
    native_top_level_report: Optional[Path] = None,
    native_guard_report: Optional[Path] = None,
    native_boundary_report: Optional[Path] = None,
    native_integrity_report: Optional[Path] = None,
    vm_mode: str = 'off',
    native_vm_report: Optional[Path] = None,
    android_python_abi: Optional[str] = None,
    android_python_sdk: Optional[Path] = None,
    cython_toolchain: Optional[Path] = None,
    native_cython_report: Optional[Path] = None,
) -> PackageBuildResult:
    """Build a layered release after enforcing a fixed protection budget.

    The first pass is deliberately STORE-only.  It establishes the structural
    reference for this exact input and build configuration.  The second pass
    may select STORE, raw DEFLATE, or LZMA independently for eligible
    plaintext records.  Only the second pass is returned, and it is accepted
    only when its structural protection fingerprint is identical to the
    reference pass.

    Compression is intentionally evaluated per record by the lower-level
    builders.  No layer, record, shard, lane, witness, handoff, ratchet, or
    native structure is allowed to disappear merely because a packed byte
    stream became smaller.
    """

    if logger is None:
        logger = get_logger(verbose=False)
    hybrid_build_cache: Dict[Tuple[object, ...], Any] = {}
    common = dict(
        entry_path=entry_path,
        layers=layers,
        seed=seed,
        profile=profile,
        logger=logger,
        logical_filename=logical_filename,
        variant_id=variant_id,
        capabilities=capabilities,
        lower_local_secrets=lower_local_secrets,
        source_root=source_root,
        include_modules=include_modules,
        include_resources=include_resources,
        bind_seal=bind_seal,
        native_target=native_target,
        native_backend=native_backend,
        llvm_toolchain=llvm_toolchain,
        native_obfuscation_backend=native_obfuscation_backend,
        omvll_toolchain=omvll_toolchain,
        tigress_toolchain=tigress_toolchain,
        native_analysis_guard=native_analysis_guard,
        native_analysis_report=native_analysis_report,
        native_aot_report=native_aot_report,
        native_audit_dir=native_audit_dir,
        native_publication_report=native_publication_report,
        native_size_report=native_size_report,
        native_island_report=native_island_report,
        native_top_level_report=native_top_level_report,
        native_guard_report=native_guard_report,
        native_boundary_report=native_boundary_report,
        native_integrity_report=native_integrity_report,
        vm_mode=vm_mode,
        native_vm_report=native_vm_report,
        android_python_abi=android_python_abi,
        android_python_sdk=android_python_sdk,
        cython_toolchain=cython_toolchain,
        native_cython_report=native_cython_report,
    )
    logger.info('lossless protection baseline: STORE-only')
    baseline = _build_layered_output_once(
        **common,
        _compression_candidates=(CODEC_STORE,),
        _hybrid_build_cache=hybrid_build_cache,
    )
    logger.info(
        'baseline protection fingerprint: {}'.format(
            baseline.protection_fingerprint_digest,
        )
    )

    logger.info('lossless optimization: STORE/DEFLATE-RAW/LZMA candidates')
    optimized = _build_layered_output_once(
        **common,
        _compression_candidates=(
            CODEC_STORE,
            CODEC_DEFLATE_RAW,
            CODEC_LZMA,
        ),
        _fixed_zip_record_counts=tuple(
            item.real_records for item in baseline.capsule_stats
        ),
        _hybrid_build_cache=hybrid_build_cache,
    )
    logger.info(
        'optimized protection fingerprint: {}'.format(
            optimized.protection_fingerprint_digest,
        )
    )
    if baseline.protection_fingerprint is None or optimized.protection_fingerprint is None:
        raise RuntimeError('lossless protection fingerprint is unavailable')
    try:
        baseline.protection_fingerprint.compare(optimized.protection_fingerprint)
    except ValueError:
        logger.error(
            'lossless optimization rejected: protection structure changed; '
            'the optimized artifact will not be returned'
        )
        raise
    baseline_size = len(baseline.source) if isinstance(baseline.source, (bytes, str)) else 0
    optimized_size = len(optimized.source) if isinstance(optimized.source, (bytes, str)) else 0
    logger.info(
        'lossless optimization accepted: baseline={} bytes, optimized={} bytes, '
        'saved={} bytes'.format(
            baseline_size,
            optimized_size,
            baseline_size - optimized_size,
        )
    )
    return optimized
