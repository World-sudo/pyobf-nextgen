"""Deterministic Android AOT-first hybrid build orchestration.

This module composes the existing Android AOT and Cython primitives without
providing a second command runner or a synthetic ELF fallback.  A hybrid
build is accepted only after the pinned O-MVLL backend has been validated,
the AOT transform has produced a real object, the typed-only Cython winner
has been built by all three pinned commands, and the resulting shared object
has passed the Android ELF contract.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Tuple

from .android_islands import AndroidV6PayloadIsland

from .android_aot import (
    ANDROID_AOT_BACKEND_OMVLL,
    ANDROID_AOT_TARGET,
    AndroidAotBackendProfile,
    AndroidAotBuildResult,
    AndroidAotSource,
    AndroidAotTransformResult,
    AndroidElfInspectionError,
    build_android_aot_shared_object_from_object,
    build_android_aot_transform_command,
    execute_android_aot_transform,
    generate_android_aot_source,
    inspect_android_aot_elf,
    validate_android_aot_backend,
)
from .android_cython import (
    ANDROID_CYTHON_ABIS,
    ANDROID_CYTHON_AGGREGATE_REPORT_FIELDS,
    ANDROID_CYTHON_BACKEND,
    ANDROID_CYTHON_TARGET,
    CYTHON_CANDIDATE_FIXED_BRIDGE,
    CYTHON_CANDIDATE_MODULE_ISLAND,
    CYTHON_CANDIDATE_SIMPLE_TYPED,
    CYTHON_STRONG_REQUIRED_PASSES,
    ANDROID_CYTHON_STRONG_DIAGNOSTICS_SCHEMA,
    AndroidCythonCandidate,
    AndroidCythonCandidateReport,
    AndroidCythonBuildCommands,
    AndroidCythonCommand,
    AndroidCythonCommandResult,
    AndroidCythonElfInspection,
    AndroidCythonSource,
    AndroidCythonToolchains,
    compose_android_cython_commands,
    build_android_cython_link_command,
    build_android_cython_sanitize_command,
    analyze_android_cython_module_island,
    classify_android_cython_candidates,
    execute_android_cython_command,
    generate_android_cython_source,
    generate_android_cython_module_island_source,
    inspect_android_cython_elf,
    inspect_android_python_boundary_elf,
    build_android_python_boundary_compile_commands,
    build_android_python_boundary_link_command,
    validate_android_cython_toolchains,
)
from .android_targets import ANDROID_TARGET_NAMES
from .android_vm import (
    ANDROID_VM_SCHEMA,
    ANDROID_VM_TARGET,
    AndroidVmBuildError,
    AndroidVmBuildResult,
    AndroidVmSource,
    AndroidVmUnsupported,
    build_android_vm_shared_object,
    generate_android_vm_source,
)
from .native_function_ir import NativeFunctionRecord

ANDROID_HYBRID_TARGET = ANDROID_AOT_TARGET
ANDROID_HYBRID_PROFILES = ("adaptive", "maximum")
ANDROID_HYBRID_REPORT_SCHEMA_VERSION = 2
ANDROID_HYBRID_SELECTION_MODE = "publication-plan"
ANDROID_OMVLL_AUDIT_FILES = (
    "pre_transform.ll",
    "post_transform.ll",
    "transformed.s",
    "omvll-diagnostics.json",
)

# The legacy complete-module island still uses the CP39 compatibility path.
# Function-level V6 Cython islands use the gate-owned PEP 489 importer and are
# valid for both supported CPython ABIs.  Keep the legacy restriction separate
# so a CP313 function candidate is never silently demoted to Python.
ANDROID_CYTHON_DIRECT_INIT_UNSUPPORTED_ABIS = frozenset()
ANDROID_CYTHON_LEGACY_MODULE_ISLAND_ABIS = frozenset(("cp39",))
ANDROID_CYTHON_DIRECT_INIT_FALLBACK_REASON = (
    "legacy complete-module Cython island requires the CP39 direct-init path"
)

ANDROID_PUBLICATION_BACKEND_AOT = "aot"
ANDROID_PUBLICATION_BACKEND_VM = "native-vm"
ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED = "cython-typed"
ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE = "cython-fixed-bridge"
ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND = "cython-module-island"
ANDROID_PUBLICATION_BACKEND_IR = "ir"
ANDROID_PUBLICATION_BACKEND_PYTHON = "python"
ANDROID_PUBLICATION_BACKENDS = (
    ANDROID_PUBLICATION_BACKEND_AOT,
    ANDROID_PUBLICATION_BACKEND_VM,
    ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED,
    ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
    ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
    ANDROID_PUBLICATION_BACKEND_IR,
    ANDROID_PUBLICATION_BACKEND_PYTHON,
)
ANDROID_PUBLICATION_LIFECYCLE = (
    "eligible", "compiled", "validated", "selected", "published", "routed",
)

class AndroidHybridError(RuntimeError):
    """Base class for deterministic Android hybrid build failures."""

class AndroidHybridContractError(AndroidHybridError):
    """The requested hybrid inputs violate the release contract."""

@dataclass(frozen=True)
class AndroidNativePublicationEntry:
    """Canonical winner and lifecycle facts for one source function."""

    module: str
    function: str
    line: int
    backend: str
    route_name: bytes
    candidate_id: Optional[bytes] = None
    function_id: Optional[bytes] = None
    reason: Optional[str] = None
    eligible: bool = True
    compiled: bool = False
    validated: bool = False
    selected: bool = True
    published: bool = False
    routed: bool = False
    image_digest: Optional[str] = None
    manifest_digest: Optional[str] = None
    python_abi: Optional[str] = None

    def __post_init__(self) -> None:
        if self.backend not in ANDROID_PUBLICATION_BACKENDS:
            raise AndroidHybridContractError("Android publication backend is invalid")
        if (
            not self.module or not self.function or self.line <= 0 or
            type(self.route_name) is not bytes or len(self.route_name) > 65535
        ):
            raise AndroidHybridContractError("Android publication entry is invalid")
        if self.backend == ANDROID_PUBLICATION_BACKEND_PYTHON:
            if self.route_name:
                raise AndroidHybridContractError(
                    "Python fallback publication cannot own a native route",
                )
        elif not self.route_name:
            raise AndroidHybridContractError(
                "Native publication entry requires a route",
            )
        if self.candidate_id is not None and len(self.candidate_id) != 16:
            raise AndroidHybridContractError("Android publication candidate id is invalid")
        if self.function_id is not None and len(self.function_id) != 16:
            raise AndroidHybridContractError("Android publication function id is invalid")
        states = (
            self.eligible, self.compiled, self.validated, self.selected,
            self.published, self.routed,
        )
        if any(type(value) is not bool for value in states):
            raise AndroidHybridContractError("Android publication state is invalid")
        if self.compiled and (not self.eligible or not self.selected):
            raise AndroidHybridContractError(
                "Android publication compilation requires an eligible winner",
            )
        # ``selected`` is a build decision and may be known before the
        # candidate has been compiled.  Execution lifecycle states remain
        # strictly ordered once compilation starts.
        if self.validated and not self.compiled:
            raise AndroidHybridContractError(
                "Android publication validation precedes compilation",
            )
        if self.published and not self.validated:
            raise AndroidHybridContractError(
                "Android publication publication precedes validation",
            )
        if self.published and not self.selected:
            raise AndroidHybridContractError(
                "Android publication publication requires selection",
            )
        if self.routed and not self.published:
            raise AndroidHybridContractError(
                "Android publication routing precedes publication",
            )
        if self.backend == ANDROID_PUBLICATION_BACKEND_PYTHON and any((
            self.compiled, self.validated, self.selected, self.published,
            self.routed, self.function_id is not None, self.image_digest is not None,
            self.manifest_digest is not None, self.python_abi is not None,
        )):
            raise AndroidHybridContractError(
                "Python fallback cannot carry native publication state",
            )

    @property
    def location(self) -> Tuple[str, str, int]:
        return (self.module, self.function, self.line)

    @property
    def state(self) -> str:
        for label, enabled in reversed(tuple(zip(
            ANDROID_PUBLICATION_LIFECYCLE,
            (
                self.eligible, self.compiled, self.validated, self.selected,
                self.published, self.routed,
            ),
        ))):
            if enabled:
                return label
        return "ineligible"

    def as_dict(self) -> Mapping[str, object]:
        return {
            "backend": self.backend,
            "candidate_id": (
                self.candidate_id.hex() if self.candidate_id is not None else None
            ),
            "compiled": self.compiled,
            "eligible": self.eligible,
            "function": self.function,
            "function_id": (
                self.function_id.hex() if self.function_id is not None else None
            ),
            "image_digest": self.image_digest,
            "line": self.line,
            "manifest_digest": self.manifest_digest,
            "module": self.module,
            "published": self.published,
            "python_abi": self.python_abi,
            "reason": self.reason,
            "route_sha256": (
                hashlib.sha256(self.route_name).hexdigest()
                if self.route_name else None
            ),
            "routed": self.routed,
            "selected": self.selected,
            "state": self.state,
            "validated": self.validated,
        }

@dataclass(frozen=True)
class AndroidNativePublicationPlan:
    """One authoritative, duplicate-free backend decision per function."""

    entries: Tuple[AndroidNativePublicationEntry, ...]
    cython_report: AndroidCythonCandidateReport
    digest: str

    def __post_init__(self) -> None:
        locations = tuple(item.location for item in self.entries)
        if len(set(locations)) != len(locations):
            raise AndroidHybridContractError(
                "Android publication plan contains duplicate source functions",
            )
        routes = tuple(item.route_name for item in self.entries if item.selected)
        if len(set(routes)) != len(routes):
            raise AndroidHybridContractError(
                "Android publication plan contains duplicate routes",
            )

    @property
    def selected(self) -> Tuple[AndroidNativePublicationEntry, ...]:
        return tuple(item for item in self.entries if item.selected)

    @property
    def aot(self) -> Tuple[AndroidNativePublicationEntry, ...]:
        return tuple(
            item for item in self.selected
            if item.backend == ANDROID_PUBLICATION_BACKEND_AOT
        )

    @property
    def cython(self) -> Tuple[AndroidNativePublicationEntry, ...]:
        return tuple(
            item for item in self.selected if item.backend in (
                ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED,
                ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
                ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
            )
        )

    @property
    def vm(self) -> Tuple[AndroidNativePublicationEntry, ...]:
        return tuple(
            item for item in self.selected
            if item.backend == ANDROID_PUBLICATION_BACKEND_VM
        )

    def as_dict(self) -> Mapping[str, object]:
        counts = {
            backend: sum(1 for item in self.entries if item.backend == backend)
            for backend in ANDROID_PUBLICATION_BACKENDS
        }
        lifecycle = {
            state: sum(1 for item in self.entries if getattr(item, state))
            for state in ANDROID_PUBLICATION_LIFECYCLE
        }
        return {
            "backend_counts": counts,
            "digest": self.digest,
            "entries": [item.as_dict() for item in self.entries],
            "lifecycle_counts": lifecycle,
            "selection_mode": ANDROID_HYBRID_SELECTION_MODE,
        }

    def validate_release_state(self, *, require_routed: bool) -> None:
        """Reject publication claims that do not have the full native lifecycle."""

        for item in self.entries:
            if item.backend == ANDROID_PUBLICATION_BACKEND_PYTHON:
                continue
            if item.backend == ANDROID_PUBLICATION_BACKEND_VM and not item.published:
                raise AndroidHybridContractError(
                    "Android VM publication is incomplete",
                )
            required = (
                item.eligible, item.compiled, item.validated, item.selected,
                item.published,
            )
            if not all(required):
                raise AndroidHybridContractError(
                    "Android native publication is incomplete at {}:{}:{}".format(
                        item.module, item.function, item.line,
                    ),
                )
            if require_routed and not item.routed:
                raise AndroidHybridContractError(
                    "Android native publication is not routed at {}:{}:{}".format(
                        item.module, item.function, item.line,
                    ),
                )
            if not require_routed and item.routed:
                raise AndroidHybridContractError(
                    "Android native publication was routed before facade rewrite",
                )
            if item.function_id is None or not item.image_digest or not item.manifest_digest:
                raise AndroidHybridContractError(
                    "Android native publication lacks authenticated backend metadata",
                )

def _publication_route(
    module: str,
    function: str,
    line: int,
    *,
    seed: int,
    variant_id: Optional[str],
    source_digest: str,
) -> bytes:
    material = json.dumps({
        "function": function,
        "line": line,
        "module": module,
        "seed": int(seed),
        "source_digest": source_digest,
        "variant_id": variant_id,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.blake2s(
        b"pyobfuscator-android-publication-route-v1\0" + material,
        digest_size=24,
    ).digest()

def plan_android_native_publication(
    source: str,
    *,
    module_name: str,
    records: Sequence[NativeFunctionRecord],
    seed: int,
    variant_id: Optional[str] = None,
    python_abi: str = "cp39",
    vm_candidates: Optional[Mapping[Tuple[str, str, int], Mapping[str, Any]]] = None,
) -> AndroidNativePublicationPlan:
    """Choose one backend per function before any facade rewrite occurs.

    Native IR records are valid AOT candidates and therefore win first.
    Cython then receives only eligible module-level functions not already
    claimed by AOT.  Unsupported functions remain Python and are reported,
    but do not receive a native route.  The historical complete-module island
    is restricted to CP39; function-level candidates use the V6 gate-owned
    importer on both CP39 and CP313.
    """

    if python_abi not in ANDROID_CYTHON_ABIS:
        raise AndroidHybridContractError("Android publication Python ABI is invalid")
    report = classify_android_cython_candidates(source, module_name=module_name)
    vm_candidates = dict(vm_candidates or {})
    for location, candidate in vm_candidates.items():
        if (
            not isinstance(location, tuple) or len(location) != 3 or
            location[0] != module_name or not isinstance(candidate, Mapping) or
            type(candidate.get("function_id")) is not bytes or
            len(candidate.get("function_id")) != 16 or
            type(candidate.get("candidate_id", candidate.get("function_id"))) is not bytes or
            len(candidate.get("candidate_id", candidate.get("function_id"))) != 16 or
            not isinstance(candidate.get("source_sha256"), str) or
            len(candidate.get("source_sha256")) != 64 or
            type(candidate.get("estimated_raw_elf_bytes", 0)) is not int or
            candidate.get("estimated_raw_elf_bytes", 0) <= 0
        ):
            raise AndroidHybridContractError("Android VM candidate metadata is invalid")
    if any(item.module != module_name for item in records):
        raise AndroidHybridContractError(
            "Android publication records must belong to the hybrid source module",
        )
    record_by_location = {
        (item.module, item.function, item.line): item for item in records
    }
    if len(record_by_location) != len(records):
        raise AndroidHybridContractError("Android AOT records contain duplicate locations")
    candidate_by_location = {
        (item.module, item.function, item.line): item for item in report.candidates
    }
    locations = sorted(
        set(record_by_location) | set(candidate_by_location) | set(vm_candidates),
        key=lambda item: (item[2], item[1], item[0]),
    )
    entries = []
    for location in locations:
        module, function, line = location
        record = record_by_location.get(location)
        candidate = candidate_by_location.get(location)
        vm_candidate = vm_candidates.get(location)
        if vm_candidate is not None:
            function_id = vm_candidate["function_id"]
            candidate_id = vm_candidate.get("candidate_id", function_id)
            entries.append(AndroidNativePublicationEntry(
                module=module,
                function=function,
                line=line,
                backend=ANDROID_PUBLICATION_BACKEND_VM,
                route_name=_publication_route(
                    module, function, line,
                    seed=seed,
                    variant_id=variant_id,
                    source_digest=vm_candidate["source_sha256"],
                ),
                candidate_id=candidate_id,
                function_id=function_id,
                reason=vm_candidate.get(
                    "reason", "verified-native-vm-candidate",
                ),
                eligible=True,
                compiled=False,
                validated=False,
                selected=True,
                published=False,
                routed=False,
                python_abi=None,
            ))
            continue
        if record is not None:
            entries.append(AndroidNativePublicationEntry(
                module=module,
                function=function,
                line=line,
                backend=ANDROID_PUBLICATION_BACKEND_AOT,
                route_name=record.route_name,
                candidate_id=(candidate.candidate_id if candidate is not None else None),
                reason="Native IR v2 candidate has highest publication precedence",
            ))
            continue
        if candidate is not None and candidate.eligible:
            if python_abi in ANDROID_CYTHON_DIRECT_INIT_UNSUPPORTED_ABIS:
                entries.append(AndroidNativePublicationEntry(
                    module=module,
                    function=function,
                    line=line,
                    backend=ANDROID_PUBLICATION_BACKEND_PYTHON,
                    route_name=b"",
                    candidate_id=candidate.candidate_id,
                    reason=ANDROID_CYTHON_DIRECT_INIT_FALLBACK_REASON,
                    eligible=False,
                    selected=False,
                ))
                continue
            backend = (
                ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED
                if candidate.classification == CYTHON_CANDIDATE_SIMPLE_TYPED
                else ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE
            )
            entries.append(AndroidNativePublicationEntry(
                module=module,
                function=function,
                line=line,
                backend=backend,
                route_name=_publication_route(
                    module, function, line,
                    seed=seed,
                    variant_id=variant_id,
                    source_digest=candidate.source_sha256,
                ),
                candidate_id=candidate.candidate_id,
                reason="eligible Cython candidate outside the AOT winner set",
            ))
            continue
        if candidate is not None:
            # Python fallback entries are report-only and intentionally own
            # no route, function id, ticket, record, or image reference.
            entries.append(AndroidNativePublicationEntry(
                module=module,
                function=function,
                line=line,
                backend=ANDROID_PUBLICATION_BACKEND_PYTHON,
                route_name=b"",
                candidate_id=candidate.candidate_id,
                reason=candidate.reason,
                eligible=False,
                selected=False,
            ))
    # A full entry-module island is deliberately a last resort.  It is used
    # only when neither a static AOT record nor an ordinary per-function
    # Cython candidate won.  The single transaction compiles the complete
    # CP39 entry module and has no relationship to a generic callable bridge.
    if (
        python_abi in ANDROID_CYTHON_LEGACY_MODULE_ISLAND_ABIS and
        not any(
            item.selected and item.backend != ANDROID_PUBLICATION_BACKEND_PYTHON
            for item in entries
        )
    ):
        island = analyze_android_cython_module_island(
            source, module_name=module_name,
        )
        if island is not None:
            entries.append(AndroidNativePublicationEntry(
                module=module_name,
                function=island.function,
                line=island.line,
                backend=ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
                route_name=_publication_route(
                    module_name, island.function, island.line,
                    seed=seed,
                    variant_id=variant_id,
                    source_digest=island.source_sha256,
                ),
                candidate_id=island.candidate_id,
                reason=island.reason,
            ))
            report = AndroidCythonCandidateReport(
                module=report.module,
                source_sha256=report.source_sha256,
                candidates=tuple(report.candidates) + (island,),
            )
    digest_material = json.dumps(
        [
            {
                "backend": item.backend,
                "candidate_id": (
                    item.candidate_id.hex() if item.candidate_id is not None else None
                ),
                "function": item.function,
                "line": item.line,
                "module": item.module,
                "route": item.route_name.hex(),
                "selected": item.selected,
            }
            for item in entries
        ],
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    digest = hashlib.sha256(
        b"pyobfuscator-android-publication-plan-v1\0" + digest_material,
    ).hexdigest()
    return AndroidNativePublicationPlan(tuple(entries), report, digest)

@dataclass(frozen=True)
class AndroidHybridReport:
    """JSON-ready facts from one fully verified hybrid build."""

    target: str
    profile: str
    seed: int
    variant_id: Optional[str]
    aot: Mapping[str, object]
    cython: Mapping[str, object]
    metadata: Mapping[str, object]
    schema_version: int = ANDROID_HYBRID_REPORT_SCHEMA_VERSION
    python_boundary: Mapping[str, object] = ()

    def as_dict(self) -> Mapping[str, object]:
        return {
            "aot": _canonicalize_json_value(self.aot),
            "cython": _canonicalize_json_value(self.cython),
            "metadata": _canonicalize_json_value(self.metadata),
            "python_boundary": _canonicalize_json_value(self.python_boundary),
            "profile": self.profile,
            "schema_version": self.schema_version,
            "seed": self.seed,
            "target": self.target,
            "variant_id": self.variant_id,
        }

    def to_bytes(self) -> bytes:
        return json.dumps(
            self.as_dict(),
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    @property
    def digest(self) -> str:
        return self.sha256

@dataclass(frozen=True)
class AndroidHybridBuild:
    """Retained output of a verified AOT-first hybrid build."""

    target: str
    profile: str
    seed: int
    variant_id: Optional[str]
    aot_backend: AndroidAotBackendProfile
    aot_source: AndroidAotSource
    aot_transform: Optional[AndroidAotTransformResult]
    aot_object_bytes: bytes
    toolchains: AndroidCythonToolchains
    cython_source: AndroidCythonSource
    cython_commands: AndroidCythonBuildCommands
    # Cython evidence contains the cythonize/link/sanitize command results
    # plus the O-MVLL transform result for the generated C.  The latter is a
    # distinct result type and is intentionally retained in the evidence
    # tuple instead of being hidden behind an inaccurate annotation.
    cython_results: Tuple[object, ...]
    cython_elf: Optional[AndroidCythonElfInspection]
    cython_bytes: bytes
    metadata_payload: bytes
    report: AndroidHybridReport
    aot_build: Optional[AndroidAotBuildResult] = None
    cython_omvll_transform: Optional[AndroidAotTransformResult] = None
    aot_shared_object_bytes: bytes = b''
    publication_plan: Optional[AndroidNativePublicationPlan] = None
    python_boundary_bytes: bytes = b''
    python_boundary_elf: Optional[object] = None
    python_boundary_source_sha256: Optional[str] = None
    python_boundary_object_sha256s: Tuple[str, ...] = ()
    python_boundary_commands: Tuple[AndroidCythonCommand, ...] = ()

    @property
    def aot_object_sha256(self) -> str:
        return hashlib.sha256(self.aot_object_bytes).hexdigest()

    @property
    def aot_shared_object_sha256(self) -> str:
        return hashlib.sha256(self.aot_shared_object_bytes).hexdigest()

    @property
    def cython_sha256(self) -> str:
        return hashlib.sha256(self.cython_bytes).hexdigest()

@dataclass(frozen=True)
class AndroidAotIslandBuild:
    """One independently compiled AOT payload island.

    The aggregate AOT build remains available as a candidate-validation
    artifact, but V6 publication must bind each catalog island to the ELF
    produced from exactly that island's records.  Keeping this evidence as a
    separate immutable value prevents callers from accidentally reusing the
    aggregate image digest for a per-island catalog entry.
    """

    island_id: bytes
    function_ids: Tuple[bytes, ...]
    source: AndroidAotSource
    transform: AndroidAotTransformResult
    build: AndroidAotBuildResult
    object_bytes: bytes
    shared_object_bytes: bytes
    pass_hits: Mapping[str, object]

    def __post_init__(self) -> None:
        if (
            type(self.island_id) is not bytes or len(self.island_id) != 16 or
            not any(self.island_id) or not self.function_ids or
            any(type(item) is not bytes or len(item) != 16 for item in self.function_ids) or
            len(set(self.function_ids)) != len(self.function_ids) or
            not isinstance(self.source, AndroidAotSource) or
            not isinstance(self.transform, AndroidAotTransformResult) or
            not isinstance(self.build, AndroidAotBuildResult) or
            type(self.object_bytes) is not bytes or not self.object_bytes or
            type(self.shared_object_bytes) is not bytes or not self.shared_object_bytes or
            not isinstance(self.pass_hits, Mapping)
        ):
            raise AndroidHybridContractError("Android AOT island build is invalid")
        source_ids = tuple(item.function_id for item in self.source.functions)
        if source_ids != tuple(sorted(source_ids)) or source_ids != self.function_ids:
            raise AndroidHybridContractError(
                "Android AOT island source does not match canonical function IDs",
            )
        if self.build.output_sha256 != hashlib.sha256(self.shared_object_bytes).hexdigest():
            raise AndroidHybridContractError(
                "Android AOT island image digest is not bound to the build",
            )

    @property
    def image_digest(self) -> str:
        return hashlib.sha256(self.shared_object_bytes).hexdigest()

    @property
    def manifest_digest(self) -> bytes:
        return self.source.manifest_digest

@dataclass(frozen=True)
class AndroidCythonIslandBuild:
    """One independently compiled Cython V6 payload island.

    The aggregate Cython image remains a compatibility/reporting artifact.
    V6 binds each island to the exact generated source, command results and
    inspected ELF returned by this value, so a caller cannot accidentally
    publish the aggregate image for a per-function catalog entry.
    """

    island_id: bytes
    function_ids: Tuple[bytes, ...]
    source: AndroidCythonSource
    commands: AndroidCythonBuildCommands
    # The second entry is an AndroidAotTransformResult because O-MVLL owns
    # the generated-C-to-object step for V6 Cython islands.  Keeping the
    # complete four-stage evidence here prevents callers from treating a
    # Cythonized source file as a published native payload.
    results: Tuple[object, ...]
    elf: AndroidCythonElfInspection
    shared_object_bytes: bytes

    def __post_init__(self) -> None:
        if (
            type(self.island_id) is not bytes or len(self.island_id) != 16 or
            not any(self.island_id) or not self.function_ids or
            any(type(item) is not bytes or len(item) != 16 for item in self.function_ids) or
            len(set(self.function_ids)) != len(self.function_ids) or
            tuple(self.function_ids) != tuple(sorted(self.function_ids)) or
            not isinstance(self.source, AndroidCythonSource) or
            self.source.module_island or
            not isinstance(self.commands, AndroidCythonBuildCommands) or
            not isinstance(self.elf, AndroidCythonElfInspection) or
            type(self.shared_object_bytes) is not bytes or
            not self.shared_object_bytes
        ):
            raise AndroidHybridContractError("Android Cython island build is invalid")
        source_ids = tuple(item.function_id for item in self.source.functions)
        if tuple(sorted(source_ids)) != self.function_ids:
            raise AndroidHybridContractError(
                "Android Cython island source does not match canonical function IDs",
            )
        if not self.source.functions or any(
            item.candidate.classification == CYTHON_CANDIDATE_MODULE_ISLAND
            for item in self.source.functions
        ):
            raise AndroidHybridContractError(
                "Android Cython module-island candidate cannot enter V6",
            )
        if self.elf.python_abi != self.source.python_abi:
            raise AndroidHybridContractError(
                "Android Cython island ELF ABI is not bound to its source",
            )
        if self.elf.manifest_digest != self.source.manifest_digest:
            raise AndroidHybridContractError(
                "Android Cython island ELF manifest is not bound to its source",
            )
        if self.elf.sha256 != hashlib.sha256(self.shared_object_bytes).hexdigest():
            raise AndroidHybridContractError(
                "Android Cython island image digest is not bound to the ELF",
            )
        if self.source.python_abi not in ANDROID_CYTHON_ABIS:
            raise AndroidHybridContractError("Android Cython island ABI is invalid")
        if len(self.results) != 4 or (
            not isinstance(self.results[0], AndroidCythonCommandResult) or
            not isinstance(self.results[1], AndroidAotTransformResult) or
            not isinstance(self.results[2], AndroidCythonCommandResult) or
            not isinstance(self.results[3], AndroidCythonCommandResult)
        ):
            raise AndroidHybridContractError(
                "Android Cython island must retain cythonize, transform, link and sanitize results",
            )

    @property
    def image_digest(self) -> str:
        return hashlib.sha256(self.shared_object_bytes).hexdigest()

    @property
    def manifest_digest(self) -> bytes:
        return self.source.manifest_digest

@dataclass(frozen=True)
class AndroidVmIslandBuild:
    """Evidence for one function-specific native VM island.

    A VM island is deliberately stricter than the AOT/Cython aggregate paths:
    it can contain exactly one function and its source must have passed the
    independent semantic-lowering gate before the compiler is invoked.
    """

    island_id: bytes
    function_ids: Tuple[bytes, ...]
    source: AndroidVmSource
    build: AndroidVmBuildResult
    shared_object_bytes: bytes

    def __post_init__(self) -> None:
        if (
            type(self.island_id) is not bytes or len(self.island_id) != 16 or
            not any(self.island_id) or self.function_ids != (self.source.function_id,) or
            len(self.function_ids) != 1 or
            not isinstance(self.source, AndroidVmSource) or
            not isinstance(self.build, AndroidVmBuildResult) or
            type(self.shared_object_bytes) is not bytes or not self.shared_object_bytes or
            self.build.elf_sha256 != hashlib.sha256(self.shared_object_bytes).hexdigest()
        ):
            raise AndroidHybridContractError("Android VM island build is invalid")
        if self.build.manifest_digest != self.source.manifest_digest:
            raise AndroidHybridContractError("Android VM island manifest is not bound")

    @property
    def image_digest(self) -> str:
        return hashlib.sha256(self.shared_object_bytes).hexdigest()

    @property
    def manifest_digest(self) -> bytes:
        return self.source.manifest_digest

def _canonicalize_json_value(value: object) -> object:
    """Convert nested tuples to JSON arrays while preserving stable ordering."""

    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("Android hybrid report mapping keys must be strings")
        return {
            key: _canonicalize_json_value(value[key])
            for key in sorted(value)
        }
    if isinstance(value, (tuple, list)):
        return [_canonicalize_json_value(item) for item in value]
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    raise TypeError("Android hybrid report contains a non-JSON value")

def _require_path(value: object, label: str) -> Path:
    if value is None:
        raise AndroidHybridContractError("{} is required".format(label))
    try:
        path = Path(value)
    except (TypeError, ValueError):
        raise AndroidHybridContractError("{} is invalid".format(label)) from None
    if not path.name:
        raise AndroidHybridContractError("{} is invalid".format(label))
    return path

def _validate_report_destination(value: Optional[Path]) -> None:
    if value is None:
        return
    destination = _require_path(value, "Android hybrid report path")
    if not destination.parent.is_dir() or destination.is_dir():
        raise AndroidHybridContractError(
            "Android hybrid report directory is unavailable",
        )

def _validate_audit_directory(value: Optional[Path]) -> Optional[Path]:
    """Accept an explicit, pre-created build-evidence directory only."""

    if value is None:
        return None
    directory = _require_path(value, "Android native audit directory")
    if not directory.is_absolute() or not directory.is_dir():
        raise AndroidHybridContractError(
            "Android native audit directory is unavailable",
        )
    return directory.resolve()

def _audit_unit_directory(
    root: Path,
    *,
    kind: str,
    source_sha256: str,
    manifest_digest: bytes,
    reuse_existing: bool = False,
) -> Path:
    """Create one opaque, empty destination for a compiler evidence unit."""

    if kind not in ("aot", "cython", "vm"):
        raise AndroidHybridContractError("Android native audit kind is invalid")
    material = (
        b"pyobfuscator-native-audit-unit-v1\0" + kind.encode("ascii") + b"\0" +
        source_sha256.encode("ascii") + b"\0" + manifest_digest
    )
    directory = root / hashlib.sha256(material).hexdigest()
    try:
        directory.mkdir()
    except FileExistsError:
        if reuse_existing and directory.is_dir():
            return directory
        raise AndroidHybridContractError(
            "Android native audit unit already exists; use an empty audit directory",
        ) from None
    except OSError:
        raise AndroidHybridContractError(
            "Android native audit unit cannot be created",
        ) from None
    return directory

def _redact_audit_text(value: str, replacements: Mapping[str, str]) -> str:
    """Remove host-local absolute paths from build-only evidence."""

    result = value
    for original, replacement in sorted(
        ((key, item) for key, item in replacements.items() if key),
        key=lambda item: len(item[0]), reverse=True,
    ):
        result = result.replace(original, replacement)
        result = result.replace(original.replace("\\", "/"), replacement)
    return result

def _audit_replacements(
    command: Any,
    *,
    work: Path,
) -> Mapping[str, str]:
    replacements = {
        str(Path(command.source_path).resolve()): "$SRC",
        str(Path(command.output_path).resolve()): "$OUT",
        str(work.resolve()): "$WORK",
    }
    if command.audit_dir is not None:
        replacements[str(Path(command.audit_dir).resolve())] = "$AUDIT"
    for label, path_text, _ in command.toolchain_inputs:
        replacements[path_text] = "$" + label.upper()
    return replacements

def _audit_write_bytes(path: Path, content: bytes) -> None:
    temporary = path.with_name("." + path.name + ".tmp")
    try:
        temporary.write_bytes(content)
        os.replace(str(temporary), str(path))
    except OSError:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise AndroidHybridError("Android native audit artifact cannot be written") from None

def _audit_write_json(path: Path, value: Mapping[str, object]) -> None:
    _audit_write_bytes(
        path,
        json.dumps(
            _canonicalize_json_value(value),
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii"),
    )

def _read_audit_file(directory: Path, name: str) -> bytes:
    path = directory / name
    try:
        value = path.read_bytes()
    except OSError:
        raise AndroidHybridError(
            "Android native audit artifact is missing: {}".format(name),
        ) from None
    if not value:
        raise AndroidHybridError(
            "Android native audit artifact is empty: {}".format(name),
        )
    return value

def _aot_symbol_digests(source: AndroidAotSource) -> Tuple[str, ...]:
    """Return only hashed AOT symbols for external pass evidence matching."""

    return tuple(
        hashlib.sha256(
            "pyo_aot_tx_{}_{}".format(item.function_id.hex(), index).encode("ascii"),
        ).hexdigest()
        for index, item in enumerate(source.functions)
    )

def _parse_omvll_diagnostics(
    raw: bytes,
    *,
    expected_pass: Optional[str],
    expected_schema: Optional[int],
    expected_symbols: Sequence[str],
    required: bool,
    required_passes: Sequence[str] = (),
    expected_business_regions: Optional[Mapping[str, str]] = None,
) -> Mapping[str, object]:
    """Validate anonymous custom-pass evidence before release publication."""

    try:
        payload = json.loads(raw.decode("utf-8", "strict"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AndroidHybridError("O-MVLL diagnostics are not valid JSON") from None
    if not isinstance(payload, dict):
        raise AndroidHybridError("O-MVLL diagnostics must be a JSON object")
    if required:
        if (
            payload.get("schema_version") != expected_schema or
            payload.get("pass") != expected_pass or
            not isinstance(payload.get("functions"), list)
        ):
            raise AndroidHybridError(
                "O-MVLL authenticated-business pass diagnostics are invalid",
            )
        observed = {}
        for row in payload["functions"]:
            if not isinstance(row, dict):
                raise AndroidHybridError("O-MVLL custom pass row is invalid")
            digest = row.get("symbol_digest")
            if (
                not isinstance(digest, str) or
                len(digest) != 64 or
                any(character not in "0123456789abcdef" for character in digest)
            ):
                raise AndroidHybridError("O-MVLL custom pass symbol digest is invalid")
            if digest in observed:
                raise AndroidHybridError("O-MVLL custom pass diagnostics are duplicate")
            if any(key in row for key in ("symbol", "function", "route", "path")):
                raise AndroidHybridError("O-MVLL custom pass diagnostics leak identifiers")
            if (
                row.get("eligible") is not True or row.get("hit") is not True or
                row.get("skip_reason") is not None or
                not isinstance(row.get("basic_blocks_before"), int) or
                not isinstance(row.get("basic_blocks_after"), int) or
                row["basic_blocks_before"] < 0 or row["basic_blocks_after"] < 0
            ):
                raise AndroidHybridError(
                    "O-MVLL authenticated-business pass did not hit a published AOT function",
                )
            observed[digest] = {
                "basic_blocks_after": row["basic_blocks_after"],
                "basic_blocks_before": row["basic_blocks_before"],
                "eligible": True,
                "hit": True,
                "skip_reason": None,
                "symbol_digest": digest,
            }
        expected = tuple(expected_symbols)
        if set(observed) != set(expected):
            raise AndroidHybridError(
                "O-MVLL custom pass diagnostics do not cover every published AOT function",
            )
        return {
            "custom_pass": expected_pass,
            "custom_pass_required": True,
            "forced_pass_hit_count": len(expected),
            "functions": [observed[item] for item in expected],
        }
    observed_pass = payload.get("pass")
    # Schema v2 is the only accepted evidence for a strong Cython business
    # helper.  A report may also contain ordinary compiler rows, but every
    # expected helper must have a complete, anonymous row and glue must be
    # explicitly excluded.
    if expected_business_regions and payload.get("schema_version") == ANDROID_CYTHON_STRONG_DIAGNOSTICS_SCHEMA:
        if (
            payload.get("schema_version") != ANDROID_CYTHON_STRONG_DIAGNOSTICS_SCHEMA or
            payload.get("pass") != "O-MVLL-CythonBusinessProfile" or
            not isinstance(payload.get("functions"), list)
        ):
            raise AndroidHybridError(
                "O-MVLL strong-Cython diagnostics are unavailable",
            )
        observed = {}
        for row in payload["functions"]:
            if not isinstance(row, dict):
                raise AndroidHybridError("O-MVLL strong-Cython row is invalid")
            digest = row.get("symbol_digest")
            if not isinstance(digest, str) or not _is_digest(digest):
                raise AndroidHybridError("O-MVLL strong-Cython symbol digest is invalid")
            if digest in observed or any(key in row for key in ("symbol", "function", "path", "route")):
                raise AndroidHybridError("O-MVLL strong-Cython diagnostics leak or duplicate identifiers")
            if row.get("business_region_digest") != expected_business_regions.get(digest):
                raise AndroidHybridError("O-MVLL business-region binding is invalid")
            if row.get("eligible") is not True or row.get("hit") is not True:
                raise AndroidHybridError("O-MVLL strong-Cython helper was not transformed")
            hits = row.get("pass_hits")
            if not isinstance(hits, dict):
                raise AndroidHybridError("O-MVLL strong-Cython pass evidence is missing")
            for pass_name in required_passes:
                if hits.get(pass_name) is not True:
                    raise AndroidHybridError("O-MVLL strong-Cython required pass did not hit")
            if row.get("glue_excluded") is not True or not _is_digest(row.get("glue_exclusion_digest")):
                raise AndroidHybridError("O-MVLL Cython glue exclusion evidence is missing")
            for field in ("cfg_before", "cfg_after"):
                if not isinstance(row.get(field), str) or not _is_digest(row[field]):
                    raise AndroidHybridError("O-MVLL strong-Cython CFG evidence is invalid")
            observed[digest] = row
        if set(observed) != set(expected_business_regions):
            raise AndroidHybridError("O-MVLL strong-Cython diagnostics do not cover every helper")
        return {
            "custom_pass": "O-MVLL-CythonBusinessProfile",
            "custom_pass_required": True,
            "strong_cython": True,
            "forced_pass_hit_count": len(observed) * len(tuple(required_passes)),
            "functions": [observed[key] for key in sorted(observed)],
        }
    if expected_business_regions:
        # A pinned plugin may still emit the legacy compatibility report.  It
        # is valid evidence for baseline compilation, never for strong tier.
        return {
            "custom_pass": "unavailable",
            "custom_pass_required": False,
            "strong_cython": False,
            "forced_pass_hit_count": 0,
            "functions": [],
        }
    if expected_pass is None:
        # Cython compatibility islands may carry diagnostics emitted by the
        # same pinned plugin, but they are deliberately not counted as the
        # required AOT business-pass evidence.
        if observed_pass not in ("unavailable", None) and not isinstance(observed_pass, str):
            raise AndroidHybridError("O-MVLL diagnostics pass identity is invalid")
        return {
            "custom_pass": "unavailable",
            "custom_pass_required": False,
            "forced_pass_hit_count": 0,
            "functions": [],
            "strong_cython": False,
        }
    # The pinned O-MVLL plugin currently reports its legacy pass identity
    # even when compiling a baseline Cython image.  That image is never
    # promoted to strong-Cython because the schema-v2 business-region branch
    # above is the only path that can set ``strong_cython=True``.  Accepting
    # the legacy identity here keeps baseline compilation compatible without
    # weakening the strong-profile proof.
    legacy_baseline_passes = (
        "PYOAuthenticatedBusinessDispatch",
    ) if expected_pass == "O-MVLL-CythonBusinessProfile" else ()
    if observed_pass not in ("unavailable", expected_pass, None, *legacy_baseline_passes):
        raise AndroidHybridError("O-MVLL diagnostics pass identity is invalid")
    return {
        "custom_pass": "unavailable",
        "custom_pass_required": False,
        "forced_pass_hit_count": 0,
        "functions": [],
        "strong_cython": False,
    }

def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and
        all(char in "0123456789abcdef" for char in value)
    )

def _write_omvll_audit(
    directory: Path,
    *,
    command: Any,
    source_bytes: bytes,
    work: Path,
    pass_hits: Mapping[str, object],
) -> None:
    """Sanitize compiler evidence in place after the wrapper has completed."""

    replacements = _audit_replacements(command, work=work)
    try:
        source_text = source_bytes.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise AndroidHybridError("Android native audit source is not UTF-8") from None
    _audit_write_bytes(
        directory / "source.c",
        _redact_audit_text(source_text, replacements).encode("utf-8"),
    )
    for name in ANDROID_OMVLL_AUDIT_FILES[:-1]:
        try:
            text = _read_audit_file(directory, name).decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise AndroidHybridError(
                "Android native audit artifact is not UTF-8: {}".format(name),
            ) from None
        _audit_write_bytes(
            directory / name,
            _redact_audit_text(text, replacements).encode("utf-8"),
        )
    _audit_write_json(directory / "pass-hits.json", pass_hits)
    command_json = {
        "argv": [
            _redact_audit_text(value, replacements) for value in command.argv
        ],
        "backend": command.backend,
        "input_kind": command.input_kind,
        "manifest_digest": command.manifest_digest.hex(),
        "output_kind": command.output_kind,
        "profile_digest": command.profile_digest,
        "source_sha256": command.source_sha256,
    }
    _audit_write_json(directory / "compiler-command.json", command_json)
    hashes = {
        name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
        for name in (
            "source.c", "pre_transform.ll", "post_transform.ll",
            "transformed.s", "omvll-diagnostics.json", "pass-hits.json",
            "compiler-command.json",
        )
    }
    _audit_write_json(directory / "hashes.json", hashes)

def _write_aot_elf_audit(
    directory: Path,
    build: AndroidAotBuildResult,
) -> None:
    inspection = build.inspection
    _audit_write_json(directory / "elf-inspection.json", {
        "api_level": inspection.api_level,
        "bind_now": inspection.bind_now,
        "elf_type": inspection.elf_type,
        "exports": list(inspection.exports),
        "has_relro": inspection.has_relro,
        "machine": inspection.machine,
        "needed_libraries": list(inspection.needed_libraries),
        "non_executable_stack": inspection.non_executable_stack,
        "sha256": inspection.sha256,
        "toolchain_fingerprint": build.toolchain_fingerprint,
    })

def _validate_inputs(
    *,
    target: str,
    profile: str,
    source: str,
    module_name: str,
    records: Sequence[NativeFunctionRecord],
    seed: int,
    variant_id: Optional[str],
    omvll_toolchain: Path,
    android_python_abi: str,
    android_python_sdk: Path,
    cython_toolchain: Path,
    native_cython_report: Optional[Path],
    native_audit_dir: Optional[Path],
    ndk_root: Optional[Path],
) -> Tuple[NativeFunctionRecord, ...]:
    if target not in ANDROID_TARGET_NAMES:
        raise AndroidHybridContractError(
            "Android hybrid target is unsupported",
        )
    if profile not in ANDROID_HYBRID_PROFILES:
        raise AndroidHybridContractError(
            "Android hybrid profile must be adaptive or maximum",
        )
    if not isinstance(source, str):
        raise AndroidHybridContractError("Android hybrid source must be text")
    if not isinstance(module_name, str) or not module_name or "\0" in module_name:
        raise AndroidHybridContractError("Android hybrid module name is invalid")
    try:
        ordered_records = tuple(records)
    except TypeError:
        raise AndroidHybridContractError("Android AOT records must be iterable") from None
    if any(not isinstance(item, NativeFunctionRecord) for item in ordered_records):
        raise AndroidHybridContractError(
            "Android hybrid records must be NativeFunctionRecord entries",
        )
    if type(seed) is not int:
        raise AndroidHybridContractError("Android hybrid seed must be an integer")
    if variant_id is not None and (
        not isinstance(variant_id, str) or "\0" in variant_id
    ):
        raise AndroidHybridContractError("Android hybrid variant_id is invalid")
    _require_path(omvll_toolchain, "--omvll-toolchain")
    _require_path(android_python_sdk, "--android-python-sdk")
    _require_path(cython_toolchain, "--cython-toolchain")
    if ndk_root is not None:
        _require_path(ndk_root, "--android-ndk")
    _validate_report_destination(native_cython_report)
    _validate_audit_directory(native_audit_dir)
    if (
        not isinstance(android_python_abi, str)
        or android_python_abi not in ANDROID_CYTHON_ABIS
    ):
        raise AndroidHybridContractError(
            "Android hybrid Python ABI must be {}".format(
                " or ".join(ANDROID_CYTHON_ABIS),
            ),
        )
    return ordered_records

def _aot_report(
    backend: AndroidAotBackendProfile,
    source: AndroidAotSource,
    result: Optional[AndroidAotTransformResult],
    object_bytes: bytes,
    shared_object_bytes: Optional[bytes] = None,
    build: Optional[AndroidAotBuildResult] = None,
    pass_hits: Optional[Mapping[str, object]] = None,
) -> Mapping[str, object]:
    selection = source.selection
    custom = dict(pass_hits or {
        "custom_pass": "not_applicable" if not source.functions else "unavailable",
        "custom_pass_required": False,
        "forced_pass_hit_count": 0,
        "functions": [],
    })
    if result is None:
        return {
            "backend": backend.backend,
            "aot_candidate_count": len(source.functions),
            "candidate_count": len(selection.candidates) if selection is not None else 0,
            **custom,
            "disabled": True,
            "manifest_sha256": source.manifest_sha256,
            "profile_digest": backend.profile_digest,
            "selected_candidate_count": 0,
            "selection_digest": (
                selection.selection_digest if selection is not None else None
            ),
            "source_sha256": source.source_sha256,
        }
    return {
        "backend": backend.backend,
        "aot_candidate_count": len(source.functions),
        "candidate_count": len(selection.candidates) if selection is not None else 0,
        **custom,
        "object_sha256": hashlib.sha256(object_bytes).hexdigest(),
        "so_sha256": (
            hashlib.sha256(shared_object_bytes).hexdigest()
            if shared_object_bytes is not None else None
        ),
        "elf_type": build.inspection.elf_type if build is not None else None,
        "machine": build.inspection.machine if build is not None else None,
        "api_level": build.inspection.api_level if build is not None else None,
        "exports": list(build.inspection.exports) if build is not None else [],
        "needed_libraries": list(build.inspection.needed_libraries) if build is not None else [],
        "has_relro": build.inspection.has_relro if build is not None else None,
        "bind_now": build.inspection.bind_now if build is not None else None,
        "non_executable_stack": build.inspection.non_executable_stack if build is not None else None,
        "manifest_digest": (
            build.inspection.manifest_digest.hex()
            if build is not None and build.inspection.manifest_digest is not None else None
        ),
        "ndk_fingerprint": build.toolchain_fingerprint if build is not None else None,
        "link_command_sha256": (
            build.link_result.output_sha256 if build is not None and build.link_result is not None else None
        ),
        "output_sha256": result.output_sha256,
        "profile_digest": backend.profile_digest,
        "selected_candidate_count": (
            len(selection.selected_candidate_ids) if selection is not None else 0
        ),
        "selected_cost": selection.selected_cost if selection is not None else 0,
        "selection_digest": (
            selection.selection_digest if selection is not None else None
        ),
        "source_sha256": source.source_sha256,
        "manifest_sha256": source.manifest_sha256,
        "report": source.report_dict,
    }

def _cython_report(
    toolchains: AndroidCythonToolchains,
    source: AndroidCythonSource,
    elf: AndroidCythonElfInspection,
    cython_bytes: bytes,
    pass_hits: Optional[Mapping[str, object]] = None,
) -> Mapping[str, object]:
    selection = source.selection
    candidate_report = source.source_report
    inspection = elf.inspection
    selected = tuple(source.emitted_candidates)
    generated_report = source.report_dict
    report_fields = {
        key: generated_report[key]
        for key in ANDROID_CYTHON_AGGREGATE_REPORT_FIELDS
    }
    if report_fields != ANDROID_CYTHON_AGGREGATE_REPORT_FIELDS:
        raise AndroidHybridContractError(
            'Cython aggregate ELF report fields are incomplete or inconsistent',
        )
    evidence = dict(pass_hits or {
        "custom_pass": "unavailable",
        "custom_pass_required": False,
        "strong_cython": False,
        "forced_pass_hit_count": 0,
        "functions": [],
    })
    strong_count = sum(
        1 for item in selected if item.strong_eligible
    ) if evidence.get("strong_cython") is True else 0
    report = {
        **report_fields,
        "backend": source.backend,
        "business_region_omvll_proof": (
            "schema-v2-verified" if evidence.get("strong_cython") is True
            else "unavailable"
        ),
        "candidate_report_sha256": candidate_report.report_sha256,
        "candidate_count": len(candidate_report.candidates),
        "cython_manifest_fingerprint": toolchains.cython.fingerprint,
        "elf_sha256": elf.sha256,
        "expected_exports": list(source.expected_exports),
        "extension_module": source.extension_module,
        "metadata_sha256": source.report.metadata_sha256,
        "metadata_payload_sha256": hashlib.sha256(source.metadata_payload).hexdigest(),
        "observed_exports": list(inspection.exports),
        "needed_libraries": list(inspection.needed_libraries),
        "publish_policy": ANDROID_HYBRID_SELECTION_MODE,
        "python_abi": source.python_abi,
        "sdk_fingerprint": toolchains.sdk.fingerprint,
        "selected_candidate_count": len(selection.selected_candidate_ids),
        "selected_cost": selection.selected_cost,
        "selection_digest": selection.selection_digest,
        "selection_mode": ANDROID_HYBRID_SELECTION_MODE,
        "source_sha256": source.source_sha256,
        "so_sha256": hashlib.sha256(cython_bytes).hexdigest(),
        "toolchain_fingerprint": toolchains.fingerprint,
        "toolchain_manifest": str(toolchains.cython.manifest_path.name),
        "sdk_manifest": str(toolchains.sdk.manifest_path.name),
        "generated_report": generated_report,
        "native_role": "compatibility-module-island" if source.module_island else "cython-candidate-extension",
        "published_candidate_ids": [item.candidate_id.hex() for item in selected],
        "cython_business_helper_transformed": strong_count > 0,
        "cython_generic_glue_transformed": False,
        "cython_glue_excluded": True,
        "strong_cython_candidate_count": sum(
            1 for item in selected if item.strong_eligible
        ),
        "strong_cython_published_count": strong_count,
        "omvll_diagnostics": evidence,
    }
    if report['payload_model'] != 'aggregate-elf':
        raise AndroidHybridContractError(
            'Cython payload model must be aggregate-elf',
        )
    if len(report['published_candidate_ids']) != report['selected_candidate_count']:
        raise AndroidHybridContractError(
            'Cython aggregate ELF candidate count is inconsistent',
        )
    return report

def _metadata_report(source: AndroidCythonSource, payload: bytes) -> Mapping[str, object]:
    report = {
        **ANDROID_CYTHON_AGGREGATE_REPORT_FIELDS,
        "encoding": "ascii-json",
        "length": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "selection_mode": ANDROID_HYBRID_SELECTION_MODE,
        "source_sha256": source.source_sha256,
    }
    if report['payload_model'] != 'aggregate-elf':
        raise AndroidHybridContractError(
            'Cython metadata report must describe aggregate-elf',
        )
    return report

def write_android_hybrid_report(path: Path, report: AndroidHybridReport) -> None:
    """Atomically write one canonical ASCII JSON report."""

    if not isinstance(report, AndroidHybridReport):
        raise TypeError("Android hybrid report is invalid")
    destination = _require_path(path, "Android hybrid report path")
    parent = destination.parent
    if not parent.is_dir():
        raise AndroidHybridContractError(
            "Android hybrid report directory is unavailable",
        )
    temporary_path: Optional[Path] = None
    descriptor: Optional[int] = None
    try:
        descriptor, raw_path = tempfile.mkstemp(
            prefix=".android-hybrid-report-",
            suffix=".tmp",
            dir=str(parent),
        )
        temporary_path = Path(raw_path)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(report.to_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temporary_path), str(destination))
        temporary_path = None
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

def _build_cython_omvll_compiler_args(
    work: Path,
    toolchains: AndroidCythonToolchains,
) -> Tuple[str, ...]:
    """Return the fixed O-MVLL compile arguments for generated Cython C."""

    build_directory = Path(work).resolve()
    return (
        "-fno-semantic-interposition",
        "-O2",
        "-DNDEBUG",
        "-ffile-prefix-map={}={}".format(build_directory, "."),
        "-fdebug-prefix-map={}={}".format(build_directory, "."),
        "-I{}".format(toolchains.sdk.python_include),
        *toolchains.sdk.compile_args,
    )

def build_android_hybrid(
    source: str,
    *,
    module_name: str,
    records: Sequence[NativeFunctionRecord],
    seed: int,
    omvll_toolchain: Path,
    android_python_abi: str,
    android_python_sdk: Path,
    cython_toolchain: Path,
    profile: str = "maximum",
    target: str = ANDROID_HYBRID_TARGET,
    variant_id: Optional[str] = None,
    native_cython_report: Optional[Path] = None,
    native_audit_dir: Optional[Path] = None,
    timeout: Optional[float] = 300,
    cython_runner: Optional[Any] = None,
    aot_runner: Optional[Any] = None,
    ndk_root: Optional[Path] = None,
    variant_word: Optional[int] = None,
    publication_plan: Optional[AndroidNativePublicationPlan] = None,
    vm_candidates: Optional[Mapping[Tuple[str, str, int], Mapping[str, Any]]] = None,
    vm_builds: Optional[Mapping[bytes, Any]] = None,
) -> AndroidHybridBuild:
    """Build the native payloads selected by one publication plan.

    Candidate source and metadata remain deterministic for audit purposes,
    but only selected AOT and Cython winners are transformed, linked, and
    retained in the release artifact.
    """

    # The project packager normally keeps module sources as text, but a
    # lossless/cache boundary can hand this entry point UTF-8 bytes.  Cython
    # candidate classification is deliberately text-only because it parses
    # Python syntax and binds source locations.  Normalize that boundary here
    # instead of weakening the classifier or silently decoding elsewhere.
    if isinstance(source, bytes):
        try:
            source = source.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AndroidHybridContractError(
                "Android hybrid source is not valid UTF-8",
            ) from exc
    if not isinstance(source, str):
        raise AndroidHybridContractError("Android hybrid source must be text")

    ordered_records = _validate_inputs(
        target=target,
        profile=profile,
        source=source,
        module_name=module_name,
        records=records,
        seed=seed,
        variant_id=variant_id,
        omvll_toolchain=omvll_toolchain,
        android_python_abi=android_python_abi,
        android_python_sdk=android_python_sdk,
        cython_toolchain=cython_toolchain,
        native_cython_report=native_cython_report,
        native_audit_dir=native_audit_dir,
        ndk_root=ndk_root,
    )
    if publication_plan is None:
        publication_plan = plan_android_native_publication(
            source,
            module_name=module_name,
            records=ordered_records,
            seed=seed,
            variant_id=variant_id,
            python_abi=android_python_abi,
            vm_candidates=vm_candidates,
        )
    if vm_candidates:
        built_by_function = dict(vm_builds or {})
        finalized_entries = []
        for entry in publication_plan.entries:
            if entry.backend != ANDROID_PUBLICATION_BACKEND_VM:
                finalized_entries.append(entry)
                continue
            build = built_by_function.get(entry.function_id)
            if build is None:
                raise AndroidHybridContractError(
                    "Android VM publication has no independently built island",
                )
            if (
                getattr(build, "island_id", None) is None or
                entry.function_id not in tuple(getattr(build, "function_ids", ())) or
                not getattr(build, "shared_object_bytes", b"") or
                not getattr(build, "source", None)
            ):
                raise AndroidHybridContractError(
                    "Android VM publication island binding is invalid",
                )
            finalized_entries.append(replace(
                entry,
                compiled=True,
                validated=True,
                published=True,
                image_digest=str(build.image_digest),
                manifest_digest=bytes(build.manifest_digest).hex(),
            ))
        publication_plan = AndroidNativePublicationPlan(
            entries=tuple(finalized_entries),
            cython_report=publication_plan.cython_report,
            digest=publication_plan.digest,
        )
    if publication_plan.cython_report.module != module_name:
        raise AndroidHybridContractError(
            "Android publication plan module does not match the hybrid source",
        )
    aot_locations = {
        item.location for item in publication_plan.aot
    }
    aot_records = tuple(
        item for item in ordered_records
        if (item.module, item.function, item.line) in aot_locations
    )
    if not aot_records and not publication_plan.cython and not publication_plan.vm:
        raise AndroidHybridContractError(
            "Android hybrid publication plan contains no native winner",
        )
    cython_ids = tuple(
        item.candidate_id for item in publication_plan.cython
        if item.candidate_id is not None
    )

    # O-MVLL is mandatory for the Android release path.  No backend inference
    # or Tigress fallback is allowed here.
    aot_backend = validate_android_aot_backend(
        Path(omvll_toolchain),
        backend=ANDROID_AOT_BACKEND_OMVLL,
        target=target,
    )
    if aot_backend.backend != ANDROID_AOT_BACKEND_OMVLL:
        raise AndroidHybridContractError("Android hybrid requires O-MVLL")
    toolchains = validate_android_cython_toolchains(
        Path(cython_toolchain),
        Path(android_python_sdk),
        python_abi=android_python_abi,
        target=target,
    )
    if toolchains.backend != ANDROID_CYTHON_BACKEND:
        raise AndroidHybridContractError("Android hybrid requires the Cython backend")
    audit_root = _validate_audit_directory(native_audit_dir)

    with tempfile.TemporaryDirectory(prefix="pyobf-android-hybrid-") as directory:
        work = Path(directory)

        # Build the ABI-specific Python boundary helper as an ordinary native
        # extension.  It is deliberately independent from the AOT/Cython
        # business winners: its job is only to provide the CPython object
        # snapshot/verify backend.  Keeping it in the build result makes its
        # provenance auditable without counting it as business coverage.
        boundary_source_root = Path(__file__).resolve().parents[2] / "native"
        boundary_source_names = (
            "pyo_python_boundary.c", "pyo_python_boundary.h",
            "pyo_sha256.c", "pyo_sha256.h",
        )
        boundary_sources = []
        boundary_compile_sources = []
        boundary_objects = []
        boundary_source_hash = hashlib.sha256()
        for name in boundary_source_names:
            boundary_source = boundary_source_root / name
            if not boundary_source.is_file():
                raise AndroidHybridError(
                    "Android Python boundary source is unavailable: {}".format(name),
                )
            target_source = work / name
            try:
                shutil.copyfile(str(boundary_source), str(target_source))
                source_bytes = target_source.read_bytes()
            except OSError:
                raise AndroidHybridError(
                    "Android Python boundary source cannot be materialized",
                ) from None
            boundary_source_hash.update(name.encode("ascii") + b"\0")
            boundary_source_hash.update(hashlib.sha256(source_bytes).digest())
            boundary_sources.append(target_source)
            if target_source.suffix == ".c":
                boundary_compile_sources.append(target_source)
                boundary_objects.append(work / (Path(name).stem + ".o"))
        boundary_so = work / "_pyo_pyboundary.so"
        boundary_compile_commands = build_android_python_boundary_compile_commands(
            toolchains.sdk, tuple(boundary_compile_sources), tuple(boundary_objects),
        )
        boundary_results = tuple(
            execute_android_cython_command(
                command, timeout=timeout, runner=cython_runner,
            )
            for command in boundary_compile_commands
        )
        boundary_link = build_android_python_boundary_link_command(
            toolchains.sdk, tuple(boundary_objects), boundary_so,
        )
        boundary_link_result = execute_android_cython_command(
            boundary_link, timeout=timeout, runner=cython_runner,
        )
        boundary_sanitize = build_android_cython_sanitize_command(
            toolchains.sdk, boundary_so,
        )
        boundary_sanitize_result = execute_android_cython_command(
            boundary_sanitize, timeout=timeout, runner=cython_runner,
        )
        try:
            boundary_bytes = boundary_so.read_bytes()
        except OSError:
            raise AndroidHybridError(
                "Android Python boundary shared object cannot be retained",
            ) from None
        if not boundary_bytes:
            raise AndroidHybridError("Android Python boundary shared object is empty")
        try:
            boundary_elf = inspect_android_python_boundary_elf(
                boundary_so, toolchains.sdk,
            )
        except Exception as exc:
            raise AndroidHybridError(
                "Android Python boundary ELF inspection failed: {}".format(exc),
            ) from exc
        if boundary_elf.sha256 != hashlib.sha256(boundary_bytes).hexdigest():
            raise AndroidHybridError(
                "Android Python boundary digest changed during inspection",
            )
        boundary_object_hashes = tuple(
            result.output_sha256 for result in boundary_results
        )
        boundary_source_sha256 = boundary_source_hash.hexdigest()
        boundary_report = {
            "backend": "native",
            "schema": "android-python-native-boundary-v1",
            "abi": toolchains.python_abi,
            "source_sha256": boundary_source_sha256,
            "source_names": boundary_source_names,
            "object_sha256s": boundary_object_hashes,
            "elf_sha256": boundary_elf.sha256,
            "compile_status": tuple(result.returncode for result in boundary_results),
            "link_status": boundary_link_result.returncode,
            "sanitize_status": boundary_sanitize_result.returncode,
            "loaded_runtime_verified": False,
            "business_payload": False,
        }

        # AOT is generated, materialized, composed, and executed before any
        # Cython source or build command is created.
        aot_source = generate_android_aot_source(
            aot_records,
            seed=seed,
            variant_id=variant_id,
            profile=profile,
            target=target,
        )
        if aot_records and not aot_source.functions:
            raise AndroidHybridContractError(
                "Android hybrid AOT selection produced no functions",
            )
        if variant_word is None:
            variant_word = int.from_bytes(
                hashlib.sha256(
                    "{}:{}:{}".format(seed, profile, variant_id or "").encode("utf-8"),
                ).digest()[:4], "big",
            ) or 1
        if type(variant_word) is not int or not 1 <= variant_word <= 0xFFFFFFFF:
            raise AndroidHybridContractError(
                "Android hybrid variant_word must be a non-zero uint32",
            )
        aot_transform = None
        aot_object_bytes = b''
        aot_build = None
        aot_shared_object_bytes = b''
        aot_pass_hits: Mapping[str, object] = {
            "custom_pass": "not_applicable" if not aot_records else "unavailable",
            "custom_pass_required": False,
            "forced_pass_hit_count": 0,
            "functions": [],
        }
        if aot_records:
            aot_source_path = work / "generated_android_aot.c"
            aot_object_path = work / "android_aot.o"
            # Path.write_text gained its newline parameter after Python 3.9.
            # The release builder itself supports CP39, so write explicitly here.
            with aot_source_path.open("w", encoding="utf-8", newline="") as handle:
                handle.write(aot_source.source)
            custom_pass_required = bool(
                getattr(aot_backend.toolchain, "custom_pass_required_for_aot", False),
            )
            if audit_root is not None:
                aot_audit_dir = _audit_unit_directory(
                    audit_root,
                    kind="aot",
                    source_sha256=aot_source.source_sha256,
                    manifest_digest=aot_source.manifest_digest,
                    reuse_existing=True,
                )
            elif custom_pass_required:
                aot_audit_dir = work / "aot-pass-evidence"
                aot_audit_dir.mkdir()
            else:
                aot_audit_dir = None
            aot_command = build_android_aot_transform_command(
                aot_source,
                aot_backend,
                aot_source_path,
                aot_object_path,
                audit_dir=aot_audit_dir,
            )
            aot_transform = execute_android_aot_transform(
                aot_command,
                timeout=timeout,
                runner=aot_runner,
            )
            if aot_transform.command.output_kind != "object":
                raise AndroidHybridContractError(
                    "Android hybrid AOT backend did not produce an object",
                )
            try:
                aot_object_bytes = aot_object_path.read_bytes()
            except OSError:
                raise AndroidHybridError("Android AOT object cannot be retained") from None
            if not aot_object_bytes:
                raise AndroidHybridError("Android AOT backend produced an empty object")
            if (
                hashlib.sha256(aot_object_bytes).hexdigest()
                != aot_transform.output_sha256
            ):
                raise AndroidHybridError("Android AOT object digest changed after transform")
            if aot_audit_dir is not None:
                aot_diagnostics = _read_audit_file(
                    aot_audit_dir, "omvll-diagnostics.json",
                )
                aot_pass_hits = _parse_omvll_diagnostics(
                    aot_diagnostics,
                    expected_pass=getattr(aot_backend.toolchain, "custom_pass_name", None),
                    expected_schema=getattr(
                        aot_backend.toolchain,
                        "custom_pass_diagnostics_schema",
                        None,
                    ),
                    expected_symbols=_aot_symbol_digests(aot_source),
                    required=custom_pass_required,
                )
                if audit_root is not None:
                    _write_omvll_audit(
                        aot_audit_dir,
                        command=aot_command,
                        source_bytes=aot_source.source.encode("utf-8"),
                        work=work,
                        pass_hits=aot_pass_hits,
                    )
            elif custom_pass_required:
                raise AndroidHybridError(
                    "O-MVLL custom AOT pass requires compiler diagnostics",
                )
            aot_so_path = work / "libpyo_aot.so"
            aot_build = build_android_aot_shared_object_from_object(
                aot_source,
                ndk_root,
                aot_object_path,
                aot_so_path,
                variant_word=variant_word,
                timeout=timeout,
                runner=aot_runner,
            )
            try:
                final_aot_inspection = inspect_android_aot_elf(
                    aot_so_path,
                    expected_target=target,
                    expected_manifest_digest=aot_source.manifest_digest,
                    # Routes are opaque, per-function values.  Their complete
                    # absence from the final image is safe to require without
                    # treating generic Python identifiers as leaked business
                    # plaintext.
                    forbidden_plaintexts=tuple(
                        item.route_name for item in aot_records
                    ),
                )
            except AndroidElfInspectionError as exc:
                raise AndroidHybridError(str(exc)) from exc
            if final_aot_inspection.sha256 != aot_build.output_sha256:
                raise AndroidHybridError(
                    "Android AOT shared object changed during final inspection",
                )
            try:
                aot_shared_object_bytes = aot_so_path.read_bytes()
            except OSError:
                raise AndroidHybridError("Android AOT shared object cannot be retained") from None
            if not aot_shared_object_bytes:
                raise AndroidHybridError("Android AOT backend produced an empty shared object")
            if hashlib.sha256(aot_shared_object_bytes).hexdigest() != aot_build.output_sha256:
                raise AndroidHybridError("Android AOT shared object digest changed after publication")
            if audit_root is not None and aot_audit_dir is not None:
                _write_aot_elf_audit(aot_audit_dir, aot_build)

        island_entries = tuple(
            item for item in publication_plan.cython
            if item.backend == ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND
        )
        if len(island_entries) > 1:
            raise AndroidHybridContractError(
                "Android hybrid publication selected multiple module islands",
            )
        if island_entries:
            if len(publication_plan.cython) != 1 or aot_records:
                raise AndroidHybridContractError(
                    "Android Cython module island cannot coexist with other native winners",
                )
            if toolchains.python_abi != "cp39":
                raise AndroidHybridContractError(
                    "Android Cython module island requires the CP39 direct-init ABI",
                )
            cython_source = generate_android_cython_module_island_source(
                source,
                module_name=module_name,
                python_abi=toolchains.python_abi,
                profile=profile,
                target=target,
                variant_word=variant_word,
                variant_id=variant_id,
            )
        else:
            cython_source = generate_android_cython_source(
                source,
                module_name=module_name,
                python_abi=toolchains.python_abi,
                profile=profile,
                target=target,
                typed_only=False,
                selected_candidate_ids=cython_ids,
                variant_word=variant_word,
                variant_id=variant_id,
            )
        cython_pass_hits: Mapping[str, object] = {
            "custom_pass": "unavailable",
            "custom_pass_required": False,
            "strong_cython": False,
            "forced_pass_hit_count": 0,
            "functions": [],
        }
        expected_cython_ids = frozenset(cython_ids)
        actual_cython_ids = frozenset(
            item.candidate_id for item in cython_source.emitted_candidates
        )
        if actual_cython_ids != expected_cython_ids:
            raise AndroidHybridContractError(
                "Android Cython source does not match the publication plan",
            )

        cython_path = work / (cython_source.extension_module + ".pyx")
        c_path = work / (cython_source.extension_module + ".c")
        object_path = work / (cython_source.extension_module + ".o")
        so_path = work / (cython_source.extension_module + ".so")
        with cython_path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(cython_source.source)
        cython_commands = compose_android_cython_commands(
            cython_source,
            toolchains,
            cython_path,
            c_path,
            object_path,
            so_path,
        )
        if cython_ids:
            cythonize_result = execute_android_cython_command(
                cython_commands.cythonize, timeout=timeout, runner=cython_runner,
            )
            if audit_root is not None:
                cython_audit_dir = _audit_unit_directory(
                    audit_root,
                    kind="cython",
                    source_sha256=cython_source.source_sha256,
                    manifest_digest=cython_source.manifest_digest,
                    reuse_existing=True,
                )
            else:
                cython_audit_dir = None
            cython_omvll_command = build_android_aot_transform_command(
                aot_source,
                aot_backend,
                c_path,
                object_path,
                input_kind="cython-source",
                compiler_args=_build_cython_omvll_compiler_args(work, toolchains),
                audit_dir=cython_audit_dir,
                transform_seed=(
                    int.from_bytes(
                        hashlib.blake2s(
                            b"pyobfuscator-cython-transform-v5\0" +
                            str(seed).encode("ascii") + b"\0" +
                            (variant_id or "").encode("utf-8") + b"\0" +
                            cython_source.manifest_digest +
                            hashlib.sha256(c_path.read_bytes()).digest(),
                            digest_size=8,
                        ).digest(),
                        "big",
                    ) or 1
                ),
                transform_manifest_digest=cython_source.manifest_digest,
            )
            cython_omvll_transform = execute_android_aot_transform(
                cython_omvll_command, timeout=timeout, runner=aot_runner,
            )
            if cython_audit_dir is not None:
                expected_regions = {
                    item.business_symbol_digest: item.business_region_digest
                    for item in cython_source.emitted_candidates
                    if item.strong_eligible and item.business_symbol_digest and
                    item.business_region_digest
                }
                cython_pass_hits = _parse_omvll_diagnostics(
                    _read_audit_file(cython_audit_dir, "omvll-diagnostics.json"),
                    expected_pass="O-MVLL-CythonBusinessProfile",
                    expected_schema=ANDROID_CYTHON_STRONG_DIAGNOSTICS_SCHEMA,
                    expected_symbols=tuple(expected_regions),
                    required=False,
                    required_passes=CYTHON_STRONG_REQUIRED_PASSES,
                    expected_business_regions=expected_regions,
                )
            cython_link_result = execute_android_cython_command(
                cython_commands.link, timeout=timeout, runner=cython_runner,
            )
            cython_sanitize_result = execute_android_cython_command(
                build_android_cython_sanitize_command(toolchains.sdk, so_path),
                timeout=timeout,
                runner=cython_runner,
            )
            cython_results = (
                cythonize_result, cython_omvll_transform,
                cython_link_result, cython_sanitize_result,
            )
            try:
                cython_bytes = so_path.read_bytes()
            except OSError:
                raise AndroidHybridError("Android Cython shared object cannot be retained") from None
            if not cython_bytes:
                raise AndroidHybridError("Android Cython backend produced an empty shared object")
            cython_elf = inspect_android_cython_elf(
                so_path,
                cython_source,
                sdk=toolchains.sdk,
                require_python_library=True,
                # Cython's generated CPython glue has no reason to retain
                # original module/function identifiers, the build directory,
                # or facade routes.  Treat every such occurrence as a release
                # failure instead of publishing a superficially native ELF
                # that still exposes its Python source map.
                # A full Cython module necessarily contains CPython glue for
                # source-level names and literals.  Its isolation is supplied
                # by the encrypted image, authenticated route, and mandatory
                # O-MVLL pass; ordinary per-function payloads keep the
                # stricter plaintext rejection.  Build this tuple explicitly:
                # passing ``(plaintexts,)`` would make the inspector see a
                # nested tuple instead of individual bytes values.
                forbidden_plaintexts=(
                    (() if cython_source.module_island else tuple(
                        value for value in (
                            module_name.encode("utf-8"),
                        *(
                            item.candidate.function.encode("utf-8")
                            for item in cython_source.functions
                        ),
                        ) if len(value) >= 4
                    ))
                    + tuple(
                        entry.route_name
                        for entry in publication_plan.entries
                        if entry.backend in (
                            ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED,
                            ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
                            ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
                        ) and entry.route_name
                    )
                ),
            )
            if cython_elf.sha256 != hashlib.sha256(cython_bytes).hexdigest():
                raise AndroidHybridError("Android Cython shared object digest changed after inspection")
            if cython_audit_dir is not None:
                # Preserve schema-v2 business evidence collected immediately
                # after the transform.  The later audit write must not
                # downgrade a verified strong helper to a compatibility
                # report merely because the same diagnostics file is being
                # sanitized.
                if cython_pass_hits.get("strong_cython") is not True:
                    cython_pass_hits = _parse_omvll_diagnostics(
                        _read_audit_file(cython_audit_dir, "omvll-diagnostics.json"),
                        expected_pass=None,
                        expected_schema=None,
                        expected_symbols=(),
                        required=False,
                    )
                _write_omvll_audit(
                    cython_audit_dir,
                    command=cython_omvll_command,
                    source_bytes=c_path.read_bytes(),
                    work=work,
                    pass_hits=cython_pass_hits,
                )
                _audit_write_json(cython_audit_dir / "elf-inspection.json", {
                    "exports": list(cython_elf.inspection.exports),
                    "needed_libraries": list(cython_elf.inspection.needed_libraries),
                    "python_abi": cython_source.python_abi,
                    "sha256": cython_elf.sha256,
                })
        else:
            cython_results = ()
            cython_omvll_transform = None
            cython_bytes = b''
            cython_elf = None

    aot_function_ids = {
        item.route_digest: item.function_id for item in aot_source.functions
    }
    cython_function_ids = {
        item.candidate.candidate_id: item.function_id
        for item in cython_source.functions
    }
    aot_image_digest = (
        hashlib.sha256(aot_shared_object_bytes).hexdigest()
        if aot_shared_object_bytes else None
    )
    cython_image_digest = (
        hashlib.sha256(cython_bytes).hexdigest() if cython_bytes else None
    )
    published_entries = []
    for entry in publication_plan.entries:
        if entry.backend == ANDROID_PUBLICATION_BACKEND_AOT:
            route_digest = hashlib.sha256(
                b'pyobfuscator-android-aot-route-v1\0' + entry.route_name,
            ).digest()
            function_id = aot_function_ids.get(route_digest)
            if function_id is None or aot_build is None:
                raise AndroidHybridContractError(
                    "Android AOT winner was not published",
                )
            published_entries.append(replace(
                entry,
                function_id=function_id,
                compiled=True,
                validated=True,
                published=True,
                image_digest=aot_image_digest,
                manifest_digest=aot_source.manifest_digest.hex(),
            ))
        elif entry.backend in (
            ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED,
            ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE,
            ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND,
        ):
            function_id = cython_function_ids.get(entry.candidate_id)
            if function_id is None or cython_elf is None:
                raise AndroidHybridContractError(
                    "Android Cython winner was not published",
                )
            published_entries.append(replace(
                entry,
                function_id=function_id,
                compiled=True,
                validated=True,
                published=True,
                image_digest=cython_image_digest,
                manifest_digest=cython_source.manifest_digest.hex(),
                python_abi=cython_source.python_abi,
            ))
        else:
            published_entries.append(entry)
    publication_plan = AndroidNativePublicationPlan(
        entries=tuple(published_entries),
        cython_report=publication_plan.cython_report,
        digest=publication_plan.digest,
    )
    publication_plan.validate_release_state(require_routed=False)

    report = AndroidHybridReport(
        target=target,
        profile=profile,
        seed=seed,
        variant_id=variant_id,
        aot=_aot_report(
            aot_backend, aot_source, aot_transform, aot_object_bytes,
            aot_shared_object_bytes, aot_build, aot_pass_hits,
        ),
        cython=(
            _cython_report(
                toolchains, cython_source, cython_elf, cython_bytes,
                pass_hits=cython_pass_hits,
            )
            if cython_ids else {
                "backend": ANDROID_CYTHON_BACKEND,
                "candidate_count": len(cython_source.source_report.candidates),
                "published_candidate_ids": [],
                "selection_mode": ANDROID_HYBRID_SELECTION_MODE,
                "payload_model": "aggregate-elf",
                "disabled": True,
            }
        ),
        metadata=_metadata_report(cython_source, cython_source.metadata_payload),
        python_boundary=boundary_report,
    )
    if native_cython_report is not None:
        write_android_hybrid_report(native_cython_report, report)
    return AndroidHybridBuild(
        target=target,
        profile=profile,
        seed=seed,
        variant_id=variant_id,
        aot_backend=aot_backend,
        aot_source=aot_source,
        aot_transform=aot_transform,
        aot_object_bytes=aot_object_bytes,
        toolchains=toolchains,
        cython_source=cython_source,
        cython_commands=cython_commands,
        cython_results=cython_results,
        cython_elf=cython_elf,
        cython_bytes=cython_bytes,
        metadata_payload=cython_source.metadata_payload,
        report=report,
        aot_shared_object_bytes=aot_shared_object_bytes,
        aot_build=aot_build,
        cython_omvll_transform=cython_omvll_transform,
        publication_plan=publication_plan,
        python_boundary_bytes=boundary_bytes,
        python_boundary_elf=boundary_elf,
        python_boundary_source_sha256=boundary_source_sha256,
        python_boundary_object_sha256s=boundary_object_hashes,
        python_boundary_commands=(
            *boundary_compile_commands,
            boundary_link,
            boundary_sanitize,
        ),
    )

def build_android_aot_islands(
    records: Sequence[NativeFunctionRecord],
    islands: Sequence[AndroidV6PayloadIsland],
    *,
    seed: int,
    variant_id: Optional[str],
    profile: str,
    backend: AndroidAotBackendProfile,
    ndk_root: Optional[Path],
    variant_word: int,
    target: str = ANDROID_AOT_TARGET,
    native_audit_dir: Optional[Path] = None,
    timeout: Optional[float] = 300,
    aot_runner: Optional[Any] = None,
) -> Tuple[AndroidAotIslandBuild, ...]:
    """Compile and validate the final AOT V6 islands independently.

    ``build_android_hybrid`` deliberately keeps its aggregate build for
    candidate validation and legacy reporting.  This function is the V6
    publication boundary: every island is regenerated from its exact record
    subset and receives its own O-MVLL proof and ELF manifest digest.
    """

    if not isinstance(records, (tuple, list)):
        raise AndroidHybridContractError("Android AOT island records are invalid")
    if not islands:
        return ()
    if not isinstance(backend, AndroidAotBackendProfile):
        raise AndroidHybridContractError("Android AOT island backend is invalid")
    if backend.backend != ANDROID_AOT_BACKEND_OMVLL:
        raise AndroidHybridContractError("Android V6 AOT islands require O-MVLL")
    if type(variant_word) is not int or not 1 <= variant_word <= 0xFFFFFFFF:
        raise AndroidHybridContractError("Android AOT island variant word is invalid")
    audit_root = _validate_audit_directory(native_audit_dir)

    record_by_function_id = {}
    for record in records:
        if not isinstance(record, NativeFunctionRecord):
            raise AndroidHybridContractError("Android AOT island record is invalid")
        probe = generate_android_aot_source(
            (record,), seed=seed, variant_id=variant_id,
            profile=profile, target=target,
        )
        if len(probe.functions) != 1:
            raise AndroidHybridContractError(
                "Android AOT record did not lower to exactly one function",
            )
        function_id = probe.functions[0].function_id
        if function_id in record_by_function_id:
            raise AndroidHybridContractError("Android AOT function ID is duplicated")
        record_by_function_id[function_id] = record

    output = []
    seen_function_ids = set()
    seen_island_ids = set()
    for island in tuple(islands):
        if not isinstance(island, AndroidV6PayloadIsland):
            raise AndroidHybridContractError("Android AOT island plan entry is invalid")
        if island.backend != "aot":
            raise AndroidHybridContractError(
                "Android AOT island builder received a non-AOT island",
            )
        if island.island_id in seen_island_ids:
            raise AndroidHybridContractError("Android AOT island ID is duplicated")
        seen_island_ids.add(island.island_id)
        if any(item in seen_function_ids for item in island.function_ids):
            raise AndroidHybridContractError("Android AOT island function is published twice")

        island_records = []
        for function_id in island.function_ids:
            record = record_by_function_id.get(function_id)
            if record is None:
                raise AndroidHybridContractError(
                    "Android AOT island function is not backed by a Native IR record",
                )
            island_records.append(record)
        if len({item.route_name for item in island_records}) != len(island_records):
            raise AndroidHybridContractError("Android AOT island route membership is ambiguous")
        seen_function_ids.update(island.function_ids)

        island_source = generate_android_aot_source(
            tuple(island_records), seed=seed, variant_id=variant_id,
            profile=profile, target=target,
        )
        actual_ids = tuple(item.function_id for item in island_source.functions)
        if actual_ids != tuple(sorted(island.function_ids)):
            raise AndroidHybridContractError(
                "Android AOT island source membership changed during lowering",
            )
        with tempfile.TemporaryDirectory(prefix="pyobf-android-aot-island-") as directory:
            work = Path(directory)
            source_path = work / "generated.c"
            object_path = work / "transformed.o"
            # Path.write_text(newline=...) is not available on every CPython
            # version supported by the Android build matrix, including CP39.
            with source_path.open("w", encoding="utf-8", newline="") as handle:
                handle.write(island_source.source)
            custom_pass_required = bool(
                getattr(backend.toolchain, "custom_pass_required_for_aot", False),
            )
            if audit_root is not None:
                audit_dir = _audit_unit_directory(
                    audit_root,
                    kind="aot",
                    source_sha256=island_source.source_sha256,
                    manifest_digest=hashlib.sha256(
                        island_source.manifest_digest + island.island_id,
                    ).digest(),
                    reuse_existing=True,
                )
            elif custom_pass_required:
                audit_dir = work / "pass-evidence"
                audit_dir.mkdir()
            else:
                audit_dir = None
            command = build_android_aot_transform_command(
                island_source, backend, source_path, object_path,
                audit_dir=audit_dir,
            )
            transform = execute_android_aot_transform(
                command, timeout=timeout, runner=aot_runner,
            )
            try:
                object_bytes = object_path.read_bytes()
            except OSError:
                raise AndroidHybridError("Android AOT island object cannot be retained") from None
            if not object_bytes or hashlib.sha256(object_bytes).hexdigest() != transform.output_sha256:
                raise AndroidHybridError("Android AOT island object digest changed")
            if audit_dir is None and custom_pass_required:
                raise AndroidHybridError("Android AOT island custom pass evidence is unavailable")
            pass_hits = {"custom_pass": "not_applicable", "functions": []}
            if audit_dir is not None:
                pass_hits = _parse_omvll_diagnostics(
                    _read_audit_file(audit_dir, "omvll-diagnostics.json"),
                    expected_pass=getattr(backend.toolchain, "custom_pass_name", None),
                    expected_schema=getattr(backend.toolchain, "custom_pass_diagnostics_schema", None),
                    expected_symbols=_aot_symbol_digests(island_source),
                    required=custom_pass_required,
                )
                if audit_root is not None:
                    _write_omvll_audit(
                        audit_dir, command=command,
                        source_bytes=island_source.source.encode("utf-8"),
                        work=work, pass_hits=pass_hits,
                    )
            so_path = work / "libpyo_aot.so"
            build = build_android_aot_shared_object_from_object(
                island_source, ndk_root, object_path, so_path,
                variant_word=variant_word, timeout=timeout, runner=aot_runner,
            )
            image = so_path.read_bytes()
            if not image or hashlib.sha256(image).hexdigest() != build.output_sha256:
                raise AndroidHybridError("Android AOT island image digest changed")
            if audit_root is not None and audit_dir is not None:
                _write_aot_elf_audit(audit_dir, build)
        output.append(AndroidAotIslandBuild(
            island_id=island.island_id,
            function_ids=tuple(sorted(island.function_ids)),
            source=island_source,
            transform=transform,
            build=build,
            object_bytes=object_bytes,
            shared_object_bytes=image,
            pass_hits=pass_hits,
        ))
    if seen_function_ids != {
        function_id for island in islands for function_id in island.function_ids
    }:
        raise AndroidHybridContractError("Android AOT island membership is incomplete")
    return tuple(output)

def build_android_cython_islands(
    source: str,
    islands: Sequence[AndroidV6PayloadIsland],
    *,
    module_name: str,
    hybrid_build: AndroidHybridBuild,
    seed: int,
    variant_id: Optional[str],
    profile: str,
    backend: AndroidAotBackendProfile,
    variant_word: int,
    target: str = ANDROID_CYTHON_TARGET,
    native_audit_dir: Optional[Path] = None,
    timeout: Optional[float] = 300,
    cython_runner: Optional[Any] = None,
    aot_runner: Optional[Any] = None,
) -> Tuple[AndroidCythonIslandBuild, ...]:
    """Build the selected business-Cython V6 islands independently.

    The aggregate Cython image is retained by ``build_android_hybrid`` for
    candidate validation and legacy V5 reporting.  V6 publication uses this
    function instead: each island receives an opaque extension name, its own
    Cython source, its own O-MVLL transform seed, and a four-stage evidence
    chain (Cythonize, transform, link, sanitize).

    This builder intentionally accepts only per-function candidates.  The
    historical full-module compatibility island is rejected at this boundary
    rather than being silently presented as a business helper island.
    """

    if not isinstance(source, str) or not source:
        raise AndroidHybridContractError("Android Cython island source is invalid")
    if not isinstance(hybrid_build, AndroidHybridBuild):
        raise AndroidHybridContractError("Android Cython island hybrid build is invalid")
    if backend.backend != ANDROID_AOT_BACKEND_OMVLL:
        raise AndroidHybridContractError("Android Cython V6 islands require O-MVLL")
    if hybrid_build.toolchains.python_abi not in ANDROID_CYTHON_ABIS:
        raise AndroidHybridContractError("Android Cython island ABI is invalid")
    if type(seed) is not int or type(variant_word) is not int or not 1 <= variant_word <= 0xFFFFFFFF:
        raise AndroidHybridContractError("Android Cython island build identity is invalid")
    audit_root = _validate_audit_directory(native_audit_dir)

    aggregate_by_function_id = {
        item.function_id: item
        for item in hybrid_build.cython_source.functions
        if item.candidate.classification != CYTHON_CANDIDATE_MODULE_ISLAND
    }
    if len(aggregate_by_function_id) != len(tuple(
        item for item in hybrid_build.cython_source.functions
        if item.candidate.classification != CYTHON_CANDIDATE_MODULE_ISLAND
    )):
        raise AndroidHybridContractError("Android Cython aggregate function IDs are duplicated")

    output = []
    seen_islands = set()
    seen_functions = set()
    for island in tuple(islands):
        if not isinstance(island, AndroidV6PayloadIsland) or island.backend != "cython":
            raise AndroidHybridContractError(
                "Android Cython island builder received a non-Cython island",
            )
        if island.island_id in seen_islands:
            raise AndroidHybridContractError("Android Cython island ID is duplicated")
        if any(item in seen_functions for item in island.function_ids):
            raise AndroidHybridContractError("Android Cython island function is published twice")
        if any(item not in aggregate_by_function_id for item in island.function_ids):
            raise AndroidHybridContractError(
                "Android Cython island function is absent from the publication source",
            )
        seen_islands.add(island.island_id)
        seen_functions.update(island.function_ids)

        selected_candidate_ids = tuple(
            aggregate_by_function_id[item].candidate_id
            for item in sorted(island.function_ids)
        )
        extension_module = "_pyo_island_{}".format(island.island_id.hex())
        island_source = generate_android_cython_source(
            source,
            module_name=module_name,
            python_abi=hybrid_build.toolchains.python_abi,
            profile=profile,
            target=target,
            selected_candidate_ids=selected_candidate_ids,
            extension_module_name=extension_module,
            variant_word=variant_word,
            variant_id=variant_id,
        )
        actual_ids = tuple(sorted(item.function_id for item in island_source.functions))
        if actual_ids != tuple(sorted(island.function_ids)):
            raise AndroidHybridContractError(
                "Android Cython island source membership changed during lowering",
            )
        if island_source.module_island:
            raise AndroidHybridContractError(
                "Android Cython module-island candidate cannot enter V6",
            )

        with tempfile.TemporaryDirectory(prefix="pyobf-android-cython-island-") as directory:
            work = Path(directory)
            pyx_path = work / (island_source.extension_module + ".pyx")
            c_path = work / (island_source.extension_module + ".c")
            object_path = work / (island_source.extension_module + ".o")
            so_path = work / (island_source.extension_module + ".so")
            with pyx_path.open("w", encoding="utf-8", newline="") as handle:
                handle.write(island_source.source)
            commands = compose_android_cython_commands(
                island_source,
                hybrid_build.toolchains,
                pyx_path,
                c_path,
                object_path,
                so_path,
            )
            cythonize_result = execute_android_cython_command(
                commands.cythonize, timeout=timeout, runner=cython_runner,
            )
            audit_dir = None
            if audit_root is not None:
                audit_dir = _audit_unit_directory(
                    audit_root,
                    kind="cython",
                    source_sha256=island_source.source_sha256,
                    manifest_digest=hashlib.sha256(
                        island_source.manifest_digest + island.island_id,
                    ).digest(),
                    reuse_existing=True,
                )
            transform_seed = int.from_bytes(
                hashlib.blake2s(
                    b"pyobfuscator-cython-transform-v6\0" +
                    str(seed).encode("ascii") + b"\0" +
                    (variant_id or "").encode("utf-8") + b"\0" +
                    island.island_id + hashlib.sha256(c_path.read_bytes()).digest(),
                    digest_size=8,
                ).digest(),
                "big",
            ) or 1
            transform_command = build_android_aot_transform_command(
                hybrid_build.aot_source,
                backend,
                c_path,
                object_path,
                input_kind="cython-source",
                compiler_args=_build_cython_omvll_compiler_args(work, hybrid_build.toolchains),
                audit_dir=audit_dir,
                transform_seed=transform_seed,
                transform_manifest_digest=island_source.manifest_digest,
            )
            transform_result = execute_android_aot_transform(
                transform_command, timeout=timeout, runner=aot_runner,
            )
            link_result = execute_android_cython_command(
                commands.link, timeout=timeout, runner=cython_runner,
            )
            sanitize_result = execute_android_cython_command(
                build_android_cython_sanitize_command(
                    hybrid_build.toolchains.sdk, so_path,
                ),
                timeout=timeout,
                runner=cython_runner,
            )
            image = so_path.read_bytes()
            if not image:
                raise AndroidHybridError("Android Cython island produced an empty shared object")
            forbidden = tuple(
                item.candidate.function.encode("utf-8")
                for item in island_source.functions
                if len(item.candidate.function.encode("utf-8")) >= 4
            ) + (str(work).encode("utf-8"),)
            elf = inspect_android_cython_elf(
                so_path,
                island_source,
                sdk=hybrid_build.toolchains.sdk,
                require_python_library=True,
                forbidden_plaintexts=forbidden,
            )
            if elf.sha256 != hashlib.sha256(image).hexdigest():
                raise AndroidHybridError("Android Cython island ELF digest changed")
            if audit_dir is not None:
                pass_hits = _parse_omvll_diagnostics(
                    _read_audit_file(audit_dir, "omvll-diagnostics.json"),
                    expected_pass=None,
                    expected_schema=None,
                    expected_symbols=(),
                    required=False,
                )
                _write_omvll_audit(
                    audit_dir,
                    command=transform_command,
                    source_bytes=c_path.read_bytes(),
                    work=work,
                    pass_hits=pass_hits,
                )
                _audit_write_json(audit_dir / "elf-inspection.json", {
                    "exports": list(elf.inspection.exports),
                    "needed_libraries": list(elf.inspection.needed_libraries),
                    "python_abi": island_source.python_abi,
                    "sha256": elf.sha256,
                })
            else:
                pass_hits = {
                    "custom_pass": "not-applicable",
                    "custom_pass_required": False,
                    "forced_pass_hit_count": 0,
                    "functions": [],
                }
        output.append(AndroidCythonIslandBuild(
            island_id=island.island_id,
            function_ids=tuple(sorted(island.function_ids)),
            source=island_source,
            commands=commands,
            results=(cythonize_result, transform_result, link_result, sanitize_result),
            elf=elf,
            shared_object_bytes=image,
        ))
    expected = {
        item.function_id for item in hybrid_build.cython_source.functions
        if item.candidate.classification != CYTHON_CANDIDATE_MODULE_ISLAND
    }
    if seen_functions != expected:
        raise AndroidHybridContractError("Android Cython island membership is incomplete")
    return tuple(output)

def build_android_vm_islands(
    source: str,
    islands: Sequence[AndroidV6PayloadIsland],
    *,
    module_name: str,
    function_nodes: Mapping[bytes, ast.FunctionDef],
    seed: int,
    variant_id: Optional[str],
    python_abi: str,
    target: str = ANDROID_VM_TARGET,
    ndk_root: Optional[Path] = None,
    native_audit_dir: Optional[Path] = None,
    timeout: Optional[float] = 300,
    vm_runner: Optional[Any] = None,
    require_semantic_verified: bool = True,
) -> Tuple[AndroidVmIslandBuild, ...]:
    """Build function-private VM islands from already authenticated nodes.

    The source generator is intentionally a hard semantic gate.  A VM source
    that only contains an instruction-looking byte array is not a valid
    winner, so this function never turns an unverified source into a native
    artifact.  Callers that use ``auto`` can treat ``AndroidVmUnsupported`` or
    ``AndroidVmBuildError`` as a candidate failure and continue with the
    normal AOT/Cython/Python selection chain.
    """

    if not isinstance(source, str) or not source:
        raise AndroidHybridContractError("Android VM source is invalid")
    if not isinstance(module_name, str) or not module_name:
        raise AndroidHybridContractError("Android VM module name is invalid")
    if python_abi not in ("cp39", "cp313"):
        raise AndroidHybridContractError("Android VM Python ABI is invalid")
    if not isinstance(function_nodes, Mapping):
        raise AndroidHybridContractError("Android VM function node map is invalid")
    audit_root = _validate_audit_directory(native_audit_dir)
    try:
        ast.parse(source, filename=module_name)
    except SyntaxError as exc:
        raise AndroidHybridContractError("Android VM source is not parseable") from exc

    output = []
    seen_islands = set()
    seen_functions = set()
    for island in tuple(islands):
        if not isinstance(island, AndroidV6PayloadIsland) or island.backend != "vm":
            raise AndroidHybridContractError(
                "Android VM island builder received a non-VM island",
            )
        if island.island_id in seen_islands or len(island.function_ids) != 1:
            raise AndroidHybridContractError("Android VM island identity is invalid")
        function_id = island.function_ids[0]
        if function_id in seen_functions:
            raise AndroidHybridContractError("Android VM function is published twice")
        node = function_nodes.get(function_id)
        if not isinstance(node, ast.FunctionDef) or node.name.startswith("<"):
            raise AndroidVmUnsupported("function-node-binding")
        seen_islands.add(island.island_id)
        seen_functions.add(function_id)

        island_source = generate_android_vm_source(
            node,
            function_id=function_id,
            seed=seed,
            python_abi=python_abi,
            variant_id=variant_id,
        )
        if require_semantic_verified and not island_source.semantic_verified:
            raise AndroidVmBuildError("Android VM semantic lowering is not verified")

        audit_dir = None
        if audit_root is not None:
            audit_dir = _audit_unit_directory(
                audit_root,
                kind="vm",
                source_sha256=island_source.source_sha256,
                manifest_digest=hashlib.sha256(
                    island_source.manifest_digest + island.island_id,
                ).digest(),
                reuse_existing=True,
            )
            _audit_write_json(audit_dir / "vm-source.json", {
                "schema": ANDROID_VM_SCHEMA,
                "module_digest": hashlib.sha256(module_name.encode("utf-8")).hexdigest(),
                "function_id": function_id.hex(),
                "island_id": island.island_id.hex(),
                "source": island_source.as_anonymous_dict(),
                "semantic_verified": island_source.semantic_verified,
            })

        with tempfile.TemporaryDirectory(prefix="pyobf-android-vm-island-") as directory:
            work = Path(directory)
            output_path = work / ("libpyo_vm_{}.so".format(island.island_id.hex()))
            build = build_android_vm_shared_object(
                island_source,
                ndk_root=ndk_root,
                output_path=output_path,
                target=target,
                timeout=timeout,
                runner=vm_runner,
            )
            image = bytes(build.shared_object_bytes)
            if not image or hashlib.sha256(image).hexdigest() != build.elf_sha256:
                raise AndroidVmBuildError("Android VM island image digest changed")
            if audit_dir is not None:
                _audit_write_json(audit_dir / "vm-build.json", build.as_anonymous_dict())
        output.append(AndroidVmIslandBuild(
            island_id=island.island_id,
            function_ids=(function_id,),
            source=island_source,
            build=build,
            shared_object_bytes=image,
        ))
    return tuple(output)

build_android_hybrid_artifact = build_android_hybrid
orchestrate_android_hybrid = build_android_hybrid

__all__ = (
    "ANDROID_HYBRID_PROFILES",
    "ANDROID_HYBRID_REPORT_SCHEMA_VERSION",
    "ANDROID_HYBRID_SELECTION_MODE",
    "ANDROID_HYBRID_TARGET",
    "AndroidHybridBuild",
    "AndroidHybridContractError",
    "AndroidHybridError",
    "AndroidHybridReport",
    "AndroidAotIslandBuild",
    "AndroidCythonIslandBuild",
    "AndroidVmIslandBuild",
    "ANDROID_PUBLICATION_BACKEND_AOT",
    "ANDROID_PUBLICATION_BACKEND_VM",
    "ANDROID_PUBLICATION_BACKEND_CYTHON_FIXED_BRIDGE",
    "ANDROID_PUBLICATION_BACKEND_CYTHON_MODULE_ISLAND",
    "ANDROID_PUBLICATION_BACKEND_CYTHON_TYPED",
    "ANDROID_PUBLICATION_BACKEND_PYTHON",
    "build_android_hybrid",
    "build_android_aot_islands",
    "build_android_cython_islands",
    "build_android_vm_islands",
    "build_android_hybrid_artifact",
    "orchestrate_android_hybrid",
    "write_android_hybrid_report",
)
