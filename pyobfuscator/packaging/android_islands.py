"""Deterministic Android Native V6 publication policy and island planning.

This module deliberately contains no compiler invocation or loader code.  It
captures the build-time contract which must be decided before AST facade
rewriting changes source names: exact ``# pyo:native-required`` pragmas,
native tier eligibility, and the deterministic payload-island layout.

Keeping this policy separate from the V5 aggregate payload implementation is
important.  A compiler candidate is not a published native function until its
selected tier and island are both recorded here.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import tokenize
from dataclasses import dataclass
from typing import Dict, Iterable, Mapping, Optional, Sequence, Tuple

ANDROID_V6_PRAGMA = "# pyo:native-required"
ANDROID_V6_TIERS = (
    "native-vm",
    "aot",
    "strong-cython",
    "baseline-cython",
    "python-fallback",
)
ANDROID_V6_NATIVE_TIERS = frozenset(("native-vm", "aot", "strong-cython", "baseline-cython"))
ANDROID_V6_REQUIRED_TIERS = frozenset(("native-vm", "aot", "strong-cython"))
ANDROID_V6_ISLAND_MAX_FUNCTIONS = 2
ANDROID_V6_ISLAND_MAX_RAW_ELF_BYTES = 192 * 1024

class AndroidV6PolicyError(RuntimeError):
    """The source or native V6 publication plan violates a hard contract."""

@dataclass(frozen=True)
class AndroidNativeRequiredPragma:
    """A native-required marker bound to original, pre-rewrite source facts."""

    module: str
    function: str
    line: int
    source_sha256: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.module, str) or not self.module or
            not isinstance(self.function, str) or not self.function or
            type(self.line) is not int or self.line <= 1 or
            not _is_sha256(self.source_sha256)
        ):
            raise AndroidV6PolicyError("invalid Android native-required pragma")

    @property
    def location_digest(self) -> str:
        return _digest_json(
            b"pyobfuscator-android-v6-native-required-location-v1\0",
            {
                "function": self.function,
                "line": self.line,
                "module": self.module,
                "source_sha256": self.source_sha256,
            },
        )

    def as_anonymous_dict(self) -> Mapping[str, object]:
        """Return report-safe facts without source identifiers or pragma text."""

        return {
            "location_digest": self.location_digest,
            "line": self.line,
            "source_sha256": self.source_sha256,
        }

@dataclass(frozen=True)
class AndroidV6FunctionDecision:
    """One final V6 candidate decision before image compilation."""

    module: str
    function: str
    line: int
    source_sha256: str
    tier: str
    function_id: bytes
    native_required: bool = False
    reason: Optional[str] = None
    python_abi: Optional[str] = None
    estimated_raw_elf_bytes: int = 0

    def __post_init__(self) -> None:
        if (
            not isinstance(self.module, str) or not self.module or
            not isinstance(self.function, str) or not self.function or
            type(self.line) is not int or self.line <= 0 or
            not _is_sha256(self.source_sha256) or self.tier not in ANDROID_V6_TIERS or
            type(self.function_id) is not bytes or len(self.function_id) != 16 or
            type(self.native_required) is not bool or
            type(self.estimated_raw_elf_bytes) is not int or
            self.estimated_raw_elf_bytes < 0
        ):
            raise AndroidV6PolicyError("invalid Android V6 function decision")
        if self.python_abi is not None and self.python_abi not in ("cp39", "cp313"):
            raise AndroidV6PolicyError("invalid Android V6 function ABI")
        if self.tier == "python-fallback":
            if self.python_abi is not None or self.estimated_raw_elf_bytes:
                raise AndroidV6PolicyError(
                    "Python fallback cannot own native image metadata",
                )
        elif self.estimated_raw_elf_bytes <= 0:
            raise AndroidV6PolicyError(
                "native Android V6 candidate requires a positive image estimate",
            )
        if self.native_required and self.tier not in ANDROID_V6_REQUIRED_TIERS:
            raise AndroidV6PolicyError(
                "native-required function was not selected for AOT or strong Cython",
            )

    @property
    def location(self) -> Tuple[str, str, int]:
        return self.module, self.function, self.line

    @property
    def backend(self) -> Optional[str]:
        if self.tier == "native-vm":
            return "vm"
        if self.tier == "aot":
            return "aot"
        if self.tier in ("strong-cython", "baseline-cython"):
            return "cython"
        return None

    @property
    def anonymous_id(self) -> str:
        return _digest_json(
            b"pyobfuscator-android-v6-publication-entry-v1\0",
            {
                "function_id": self.function_id.hex(),
                "line": self.line,
                "module": self.module,
                "source_sha256": self.source_sha256,
            },
        )

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {
            "candidate_id": self.anonymous_id,
            "estimated_raw_elf_bytes": self.estimated_raw_elf_bytes,
            "function_id": self.function_id.hex(),
            "native_required": self.native_required,
            "python_abi": self.python_abi,
            "reason": self.reason,
            "source_sha256": self.source_sha256,
            "tier": self.tier,
        }

@dataclass(frozen=True)
class AndroidV6PayloadIsland:
    """One deterministic V6 image island independent of loader details."""

    island_id: bytes
    backend: str
    python_abi: Optional[str]
    function_ids: Tuple[bytes, ...]
    estimated_raw_elf_bytes: int
    singleton_required: bool = False
    singleton_over_limit: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.island_id) is not bytes or len(self.island_id) != 16 or
            not any(self.island_id) or self.backend not in ("vm", "aot", "cython") or
            not self.function_ids or len(self.function_ids) > ANDROID_V6_ISLAND_MAX_FUNCTIONS or
            any(type(item) is not bytes or len(item) != 16 for item in self.function_ids) or
            len(set(self.function_ids)) != len(self.function_ids) or
            type(self.estimated_raw_elf_bytes) is not int or
            self.estimated_raw_elf_bytes <= 0 or
            type(self.singleton_required) is not bool or
            type(self.singleton_over_limit) is not bool
        ):
            raise AndroidV6PolicyError("invalid Android V6 payload island")
        if self.backend in ("vm", "aot") and self.python_abi is not None:
            raise AndroidV6PolicyError("AOT island cannot claim a CPython ABI")
        if self.backend == "cython" and self.python_abi not in ("cp39", "cp313"):
            raise AndroidV6PolicyError("Cython island requires an explicit CPython ABI")
        if self.backend == "vm" and len(self.function_ids) != 1:
            raise AndroidV6PolicyError("VM island must contain exactly one function")
        if (self.singleton_required or self.singleton_over_limit) and len(self.function_ids) != 1:
            raise AndroidV6PolicyError("singleton island contains multiple functions")
        if (
            self.estimated_raw_elf_bytes > ANDROID_V6_ISLAND_MAX_RAW_ELF_BYTES and
            not self.singleton_over_limit
        ):
            raise AndroidV6PolicyError("oversized Android V6 island was not marked")

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {
            "backend": self.backend,
            "estimated_raw_elf_bytes": self.estimated_raw_elf_bytes,
            "function_ids": [item.hex() for item in self.function_ids],
            "island_id": self.island_id.hex(),
            "python_abi": self.python_abi,
            "singleton_over_limit": self.singleton_over_limit,
            "singleton_required": self.singleton_required,
        }

@dataclass(frozen=True)
class AndroidV6IslandPlan:
    """The complete, one-winner-per-function V6 publication layout."""

    decisions: Tuple[AndroidV6FunctionDecision, ...]
    islands: Tuple[AndroidV6PayloadIsland, ...]
    digest: str

    def __post_init__(self) -> None:
        locations = tuple(item.location for item in self.decisions)
        identifiers = tuple(item.function_id for item in self.decisions)
        if len(set(locations)) != len(locations) or len(set(identifiers)) != len(identifiers):
            raise AndroidV6PolicyError("Android V6 plan has duplicate functions")
        native_ids = {
            item.function_id for item in self.decisions
            if item.tier in ANDROID_V6_NATIVE_TIERS
        }
        island_ids = tuple(
            function_id for island in self.islands for function_id in island.function_ids
        )
        if len(set(item.island_id for item in self.islands)) != len(self.islands):
            raise AndroidV6PolicyError("Android V6 plan has duplicate island identifiers")
        if set(island_ids) != native_ids or len(island_ids) != len(set(island_ids)):
            raise AndroidV6PolicyError("Android V6 island membership does not match winners")

    def as_anonymous_dict(self) -> Mapping[str, object]:
        counts = {
            tier: sum(item.tier == tier for item in self.decisions)
            for tier in ANDROID_V6_TIERS
        }
        return {
            "decision_counts": counts,
            "decisions": [item.as_anonymous_dict() for item in self.decisions],
            "digest": self.digest,
            "islands": [item.as_anonymous_dict() for item in self.islands],
            "schema": "pyobfuscator-android-native-v6-islands-v1",
        }

@dataclass(frozen=True)
class AndroidV6TopLevelSegment:
    """One contiguous, report-only top-level segment classification.

    The initial V6 integration deliberately separates semantic eligibility
    from runtime publication.  An eligible segment is not described as
    native until the shadow-globals transaction compiler and gate commit path
    have both validated it.
    """

    native_eligible: bool
    start_line: int
    end_line: int
    statement_count: int
    source_sha256: str
    boundary_reason: Optional[str] = None

    def __post_init__(self) -> None:
        if (
            type(self.native_eligible) is not bool or
            type(self.start_line) is not int or self.start_line <= 0 or
            type(self.end_line) is not int or self.end_line < self.start_line or
            type(self.statement_count) is not int or self.statement_count <= 0 or
            not _is_sha256(self.source_sha256)
        ):
            raise AndroidV6PolicyError("invalid Android V6 top-level segment")

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {
            "boundary_reason": self.boundary_reason,
            "end_line": self.end_line,
            "native_eligible": self.native_eligible,
            "source_sha256": self.source_sha256,
            "start_line": self.start_line,
            "statement_count": self.statement_count,
        }

def parse_android_native_required_pragmas(
    source: str,
    *,
    module_name: str,
) -> Tuple[AndroidNativeRequiredPragma, ...]:
    """Parse exact, immediately-adjacent V6 native-required pragmas.

    The parser intentionally works from ``tokenize`` plus the original AST.
    An AST-only implementation loses comments, while a token-only
    implementation cannot distinguish module-level definitions from nested
    ones.  Errors remain hard failures because an ignored required marker
    would make a ``maximum`` release claim a guarantee it did not deliver.
    """

    if not isinstance(source, str):
        raise AndroidV6PolicyError("Android V6 pragma source must be text")
    if not isinstance(module_name, str) or not module_name or "\0" in module_name:
        raise AndroidV6PolicyError("Android V6 pragma module name is invalid")
    try:
        tree = ast.parse(source, filename=module_name)
        tokens = tuple(tokenize.generate_tokens(io.StringIO(source).readline))
    except (SyntaxError, tokenize.TokenError, UnicodeError, ValueError):
        raise AndroidV6PolicyError("Android V6 pragma source is invalid") from None

    markers = tuple(
        token.start[0] for token in tokens
        if token.type == tokenize.COMMENT and token.string.strip() == ANDROID_V6_PRAGMA
    )
    if not markers:
        return ()
    if len(markers) != len(set(markers)):
        raise AndroidV6PolicyError("duplicate Android native-required pragma")

    parents: Dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent
    definitions = {
        node.lineno: node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    results = []
    used_lines = set()
    for marker_line in markers:
        node = definitions.get(marker_line + 1)
        if node is None:
            raise AndroidV6PolicyError(
                "native-required pragma must be immediately followed by a def",
            )
        if marker_line in used_lines:
            raise AndroidV6PolicyError("duplicate Android native-required pragma")
        used_lines.add(marker_line)
        if parents.get(id(node)) is not tree:
            raise AndroidV6PolicyError(
                "native-required pragma cannot target a nested function",
            )
        if isinstance(node, ast.AsyncFunctionDef):
            raise AndroidV6PolicyError(
                "native-required pragma cannot target an asynchronous function",
            )
        if _contains_yield(node):
            raise AndroidV6PolicyError(
                "native-required pragma cannot target a generator function",
            )
        source_digest = _function_source_digest(node)
        results.append(AndroidNativeRequiredPragma(
            module=module_name,
            function=node.name,
            line=node.lineno,
            source_sha256=source_digest,
        ))
    return tuple(results)

def index_android_v6_function_sources(
    source: str,
    *,
    module_name: str,
) -> Mapping[Tuple[str, str, int], str]:
    """Index original module-level functions before facade/name rewriting."""

    if not isinstance(source, str):
        raise AndroidV6PolicyError("Android V6 function source must be text")
    if not isinstance(module_name, str) or not module_name or "\0" in module_name:
        raise AndroidV6PolicyError("Android V6 function module name is invalid")
    try:
        tree = ast.parse(source, filename=module_name)
    except (SyntaxError, UnicodeError, ValueError):
        raise AndroidV6PolicyError("Android V6 function source is invalid") from None
    indexed: Dict[Tuple[str, str, int], str] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        location = (module_name, node.name, node.lineno)
        if location in indexed:
            raise AndroidV6PolicyError("duplicate Android V6 function location")
        indexed[location] = _function_source_digest(node)
    return indexed

def plan_android_v6_top_level_segments(
    source: str,
    *,
    module_name: str,
) -> Tuple[AndroidV6TopLevelSegment, ...]:
    """Classify conservative contiguous top-level segments.

    This planner intentionally accepts only side-effect-free scalar state
    operations.  Calls, imports, definitions, reflection, containers and I/O
    remain Python boundaries until a fixed capability schema and atomic gate
    commit implementation exist.
    """

    if not isinstance(source, str):
        raise AndroidV6PolicyError("Android V6 top-level source must be text")
    if not isinstance(module_name, str) or not module_name or "\0" in module_name:
        raise AndroidV6PolicyError("Android V6 top-level module name is invalid")
    try:
        tree = ast.parse(source, filename=module_name)
    except (SyntaxError, UnicodeError, ValueError):
        raise AndroidV6PolicyError("Android V6 top-level source is invalid") from None
    if not tree.body:
        return ()

    groups = []
    current = []
    current_eligible = None
    current_reason = None
    for statement in tree.body:
        eligible, reason = _top_level_statement_eligibility(statement)
        if current and eligible != current_eligible:
            groups.append((bool(current_eligible), current_reason, tuple(current)))
            current = []
        if not current:
            current_eligible = eligible
            current_reason = reason
        elif not eligible and current_reason != reason:
            # Python boundaries retain the first deterministic reason for the
            # contiguous segment.  Per-node source digests still bind every
            # statement in that segment.
            current_reason = current_reason or reason
        current.append(statement)
    if current:
        groups.append((bool(current_eligible), current_reason, tuple(current)))

    results = []
    for eligible, reason, statements in groups:
        start_line = min(item.lineno for item in statements)
        end_line = max(getattr(item, "end_lineno", item.lineno) for item in statements)
        digest_payload = "\n".join(
            ast.dump(item, annotate_fields=True, include_attributes=False)
            for item in statements
        ).encode("utf-8")
        results.append(AndroidV6TopLevelSegment(
            native_eligible=eligible,
            start_line=start_line,
            end_line=end_line,
            statement_count=len(statements),
            source_sha256=hashlib.sha256(digest_payload).hexdigest(),
            boundary_reason=None if eligible else reason,
        ))
    return tuple(results)

def make_android_v6_island_plan(
    decisions: Sequence[AndroidV6FunctionDecision],
    *,
    seed: int,
    variant_id: Optional[str],
) -> AndroidV6IslandPlan:
    """Validate winner tiers and deterministically partition native islands."""

    if type(seed) is not int:
        raise AndroidV6PolicyError("Android V6 island seed is invalid")
    decisions = tuple(decisions)
    if not decisions:
        raise AndroidV6PolicyError("Android V6 publication plan has no functions")
    if any(not isinstance(item, AndroidV6FunctionDecision) for item in decisions):
        raise TypeError("Android V6 decisions are invalid")
    # Source order is part of the semantic publication order.  Function IDs
    # give a deterministic tie breaker without leaking names into reports.
    ordered = tuple(sorted(
        decisions,
        key=lambda item: (item.line, item.function_id, item.source_sha256),
    ))
    if any(item.native_required and item.tier not in ANDROID_V6_REQUIRED_TIERS for item in ordered):
        raise AndroidV6PolicyError("native-required function has no strong native winner")

    pending: Dict[Tuple[str, Optional[str]], list] = {}
    islands = []
    for decision in ordered:
        if decision.backend is None:
            continue
        key = (decision.backend, decision.python_abi)
        singleton = decision.native_required or decision.backend == "vm"
        oversized = decision.estimated_raw_elf_bytes > ANDROID_V6_ISLAND_MAX_RAW_ELF_BYTES
        if singleton or oversized:
            islands.append(_make_island(
                (decision,), seed=seed, variant_id=variant_id,
                singleton_required=singleton, singleton_over_limit=oversized,
            ))
            continue
        bucket = pending.setdefault(key, [])
        if (
            bucket and (
                len(bucket) >= ANDROID_V6_ISLAND_MAX_FUNCTIONS or
                sum(item.estimated_raw_elf_bytes for item in bucket) +
                decision.estimated_raw_elf_bytes > ANDROID_V6_ISLAND_MAX_RAW_ELF_BYTES
            )
        ):
            islands.append(_make_island(tuple(bucket), seed=seed, variant_id=variant_id))
            bucket[:] = []
        bucket.append(decision)
    for key in sorted(pending):
        bucket = pending[key]
        if bucket:
            islands.append(_make_island(tuple(bucket), seed=seed, variant_id=variant_id))
    islands.sort(key=lambda item: (item.backend, item.python_abi or "", item.function_ids))
    digest = _digest_json(
        b"pyobfuscator-android-v6-island-plan-v1\0",
        {
            "decisions": [item.as_anonymous_dict() for item in ordered],
            "islands": [item.as_anonymous_dict() for item in islands],
            "seed": seed,
            "variant_id": variant_id,
        },
    )
    return AndroidV6IslandPlan(ordered, tuple(islands), digest)

def _make_island(
    decisions: Tuple[AndroidV6FunctionDecision, ...],
    *,
    seed: int,
    variant_id: Optional[str],
    singleton_required: bool = False,
    singleton_over_limit: bool = False,
) -> AndroidV6PayloadIsland:
    if not decisions:
        raise AndroidV6PolicyError("empty Android V6 island")
    backend = decisions[0].backend
    python_abi = decisions[0].python_abi
    if any(item.backend != backend or item.python_abi != python_abi for item in decisions):
        raise AndroidV6PolicyError("Android V6 island crosses backend or ABI boundaries")
    function_ids = tuple(item.function_id for item in decisions)
    material = json.dumps(
        {
            "backend": backend,
            "function_ids": [item.hex() for item in function_ids],
            "python_abi": python_abi,
            "seed": seed,
            "variant_id": variant_id,
        },
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    island_id = hashlib.blake2s(
        b"pyobfuscator-android-v6-island-id-v1\0" + material,
        digest_size=16,
    ).digest()
    return AndroidV6PayloadIsland(
        island_id=island_id,
        backend=backend or "",
        python_abi=python_abi,
        function_ids=function_ids,
        estimated_raw_elf_bytes=sum(item.estimated_raw_elf_bytes for item in decisions),
        singleton_required=singleton_required,
        singleton_over_limit=singleton_over_limit,
    )

def _contains_yield(node: ast.FunctionDef) -> bool:
    class Visitor(ast.NodeVisitor):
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

    visitor = Visitor()
    visitor.visit(node)
    return visitor.found

def _function_source_digest(node: ast.AST) -> str:
    return hashlib.sha256(
        ast.dump(node, annotate_fields=True, include_attributes=False).encode("utf-8"),
    ).hexdigest()

def _top_level_statement_eligibility(node: ast.stmt) -> Tuple[bool, Optional[str]]:
    if isinstance(node, ast.Assign):
        if not node.targets or any(not isinstance(target, ast.Name) for target in node.targets):
            return False, "non-scalar-assignment-target"
        return (
            (True, None) if _is_static_scalar_expression(node.value)
            else (False, "dynamic-assignment-expression")
        )
    if isinstance(node, ast.AnnAssign):
        if not isinstance(node.target, ast.Name) or node.value is None:
            return False, "non-scalar-annotated-assignment"
        return (
            (True, None) if _is_static_scalar_expression(node.value)
            else (False, "dynamic-assignment-expression")
        )
    if isinstance(node, ast.AugAssign):
        if not isinstance(node.target, ast.Name) or not _is_static_scalar_expression(node.value):
            return False, "dynamic-augmented-assignment"
        return True, None
    if isinstance(node, ast.If):
        if (
            _is_static_scalar_expression(node.test) and
            all(_top_level_statement_eligibility(item)[0] for item in node.body) and
            all(_top_level_statement_eligibility(item)[0] for item in node.orelse)
        ):
            return True, None
        return False, "dynamic-if"
    if isinstance(node, ast.While):
        if (
            _is_static_scalar_expression(node.test) and node.body and
            all(_loop_statement_is_safe(item) for item in node.body) and
            all(_loop_statement_is_safe(item) for item in node.orelse)
        ):
            return True, None
        return False, "dynamic-while"
    if isinstance(node, ast.For):
        if (
            isinstance(node.target, ast.Name) and _is_static_range_call(node.iter) and
            node.body and all(_loop_statement_is_safe(item) for item in node.body) and
            all(_loop_statement_is_safe(item) for item in node.orelse)
        ):
            return True, None
        return False, "dynamic-for"
    if isinstance(node, ast.Pass):
        return True, None
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return False, "import-boundary"
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return False, "definition-boundary"
    return False, "unsupported-top-level-statement"

def _loop_statement_is_safe(node: ast.stmt) -> bool:
    if isinstance(node, (ast.Break, ast.Continue, ast.Pass)):
        return True
    return _top_level_statement_eligibility(node)[0]

def _is_static_range_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and
        node.func.id == "range" and not node.keywords and 1 <= len(node.args) <= 3 and
        all(_is_static_scalar_expression(item) for item in node.args)
    )

def _is_static_scalar_expression(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return node.value is None or type(node.value) in (bool, int, str, bytes)
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.UnaryOp):
        return isinstance(node.op, (ast.Not, ast.UAdd, ast.USub, ast.Invert)) and (
            _is_static_scalar_expression(node.operand)
        )
    if isinstance(node, ast.BinOp):
        return isinstance(node.op, (
            ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod,
            ast.BitAnd, ast.BitOr, ast.BitXor, ast.LShift, ast.RShift,
        )) and _is_static_scalar_expression(node.left) and (
            _is_static_scalar_expression(node.right)
        )
    if isinstance(node, ast.BoolOp):
        return isinstance(node.op, (ast.And, ast.Or)) and all(
            _is_static_scalar_expression(item) for item in node.values
        )
    if isinstance(node, ast.Compare):
        return (
            _is_static_scalar_expression(node.left) and
            all(isinstance(item, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)) for item in node.ops) and
            all(_is_static_scalar_expression(item) for item in node.comparators)
        )
    return False

def _digest_json(label: bytes, value: Mapping[str, object]) -> str:
    payload = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha256(label + payload).hexdigest()

def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

__all__ = (
    "ANDROID_V6_ISLAND_MAX_FUNCTIONS",
    "ANDROID_V6_ISLAND_MAX_RAW_ELF_BYTES",
    "ANDROID_V6_NATIVE_TIERS",
    "ANDROID_V6_PRAGMA",
    "ANDROID_V6_REQUIRED_TIERS",
    "ANDROID_V6_TIERS",
    "AndroidNativeRequiredPragma",
    "AndroidV6FunctionDecision",
    "AndroidV6IslandPlan",
    "AndroidV6PayloadIsland",
    "AndroidV6PolicyError",
    "AndroidV6TopLevelSegment",
    "index_android_v6_function_sources",
    "make_android_v6_island_plan",
    "parse_android_native_required_pragmas",
    "plan_android_v6_top_level_segments",
)
