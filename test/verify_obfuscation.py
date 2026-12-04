#!/usr/bin/env python3

from __future__ import annotations

import argparse
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pyobfuscator.transforms.secret_verifier import LocalSecretVerifierLowering

_AUDIT_SCOPE_CACHE: Optional[Dict[int, List[ast.AST]]] = None
_AUDIT_ALL_NODES_CACHE: Optional[Dict[int, List[ast.AST]]] = None
_AUDIT_SHAPE_CACHE: Optional[Dict[Tuple[object, ...], object]] = None
_CACHE_MISS = object()

def _cached_audit_shape(key: Tuple[object, ...], build):
    cache = _AUDIT_SHAPE_CACHE
    if cache is None:
        return build()
    cached = cache.get(key, _CACHE_MISS)
    if cached is not _CACHE_MISS:
        return cached
    value = build()
    cache[key] = value
    return value

def _all_nodes(root: ast.AST) -> List[ast.AST]:
    cache = _AUDIT_ALL_NODES_CACHE
    if cache is not None:
        cached = cache.get(id(root))
        if cached is not None:
            return cached
    nodes = list(ast.walk(root))
    if cache is not None:
        cache[id(root)] = nodes
    return nodes

@dataclass
class ProcessResult:
    returncode: Optional[int]
    stdout: str
    stderr: str
    elapsed: float
    timed_out: bool = False

@dataclass
class AuditResult:
    source: Path
    passed: bool = True
    failures: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    metrics: List[str] = field(default_factory=list)

    def fail(self, message: str) -> None:
        self.passed = False
        self.failures.append(message)

def _wait_process(
    process: subprocess.Popen,
    timeout: float,
    label: str,
) -> ProcessResult:
    start = time.perf_counter()
    deadline = start + timeout
    next_report = start + 2.0
    while True:
        now = time.perf_counter()
        remaining = deadline - now
        if remaining <= 0:
            process.kill()
            stdout, stderr = process.communicate()
            return ProcessResult(
                None, stdout or '', stderr or '', time.perf_counter() - start, True
            )
        wait_for = min(remaining, max(0.01, next_report - now))
        try:
            stdout, stderr = process.communicate(timeout=wait_for)
            return ProcessResult(
                process.returncode,
                stdout or '',
                stderr or '',
                time.perf_counter() - start,
            )
        except subprocess.TimeoutExpired:
            now = time.perf_counter()
            if now >= next_report:
                _progress(
                    '{} still running ({:.1f}s/{:.1f}s)'.format(
                        label, now - start, timeout,
                    )
                )
                next_report = now + 2.0

def _run_file(path: Path, timeout: float, cwd: Optional[Path] = None) -> ProcessResult:
    process = subprocess.Popen(
        [sys.executable, str(path)],
        cwd=str(cwd or path.parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding='utf-8',
        errors='backslashreplace',
    )
    return _wait_process(process, timeout, 'execution {}'.format(path.name))

def _run_program(
    source: Path,
    logical_path: Path,
    timeout: float,
    cwd: Path,
    stdin_text: Optional[str] = None,
) -> ProcessResult:

    runner = (
        "import pathlib,sys;"
        "source=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8');"
        "logical=sys.argv[2];"
        "project=str(pathlib.Path(sys.argv[3]));"
        "sys.argv[:]=[logical];"
        "sys.path[0]=str(pathlib.Path(logical).parent);"
        "sys.path.insert(1,project) if project not in sys.path else None;"
        "space={'__name__':'__main__','__file__':logical,'__package__':None,'__cached__':None};"
        "exec(compile(source,logical,'exec'),space,space)"
    )
    process = subprocess.Popen(
        [sys.executable, '-c', runner, str(source), str(logical_path), str(cwd)],
        cwd=str(cwd),
        stdin=subprocess.PIPE if stdin_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding='utf-8',
        errors='backslashreplace',
    )
    if stdin_text is not None:

        if process.stdin is None:
            raise RuntimeError('failed to create verifier stdin pipe')
        process.stdin.write(stdin_text)
        process.stdin.close()
        process.stdin = None
    return _wait_process(process, timeout, 'execution {}'.format(source.name))

def _run_obfuscator(
    source: Path,
    output: Path,
    seed: int,
    profile: str,
    timeout: float,
    live_logs: bool = True,
    use_marshal: bool = False,
    capabilities: Sequence[str] = (),
    lower_local_secrets: bool = False,
) -> ProcessResult:

    command = [
        sys.executable,
        '-u',
        str(ROOT / 'obfuscator.py'),
        str(source),
        '-o',
        str(output),
        '-s',
        str(seed),
        '--profile',
        profile,
    ]
    if use_marshal:
        command.append('-m')
    if lower_local_secrets:
        command.append('--lower-local-secrets')
    for capability in capabilities:
        command.extend(('--capability', capability))
    if not live_logs:
        command.append('-q')
    process = subprocess.Popen(
        command,
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=None if live_logs else subprocess.PIPE,
        text=True,
        encoding='utf-8',
        errors='backslashreplace',
    )
    return _wait_process(
        process, timeout, 'obfuscation profile={} seed={}'.format(profile, seed)
    )

def _node_count(tree: ast.AST) -> int:
    return len(_all_nodes(tree))

def _progress(message: str) -> None:
    print('[verify] {}'.format(message), file=sys.stderr, flush=True)

class _CurrentScopeNodes(ast.NodeVisitor):

    def __init__(self, root: ast.AST) -> None:
        self.root = root
        self.nodes: List[ast.AST] = []

    def generic_visit(self, node: ast.AST) -> None:
        self.nodes.append(node)
        super().generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node is self.root:
            self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        if node is self.root:
            self.generic_visit(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

def _scope_nodes(root: ast.AST) -> List[ast.AST]:
    cache = _AUDIT_SCOPE_CACHE
    cacheable = isinstance(
        root,
        (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.While, ast.With),
    )
    if cache is not None and cacheable:
        cached = cache.get(id(root))
        if cached is not None:
            return cached
    collector = _CurrentScopeNodes(root)
    collector.visit(root)
    if cache is not None and cacheable:
        cache[id(root)] = collector.nodes
    return collector.nodes

def _assignment_targets(node: ast.AST, identifier: str) -> List[ast.Assign]:
    return [
        child for child in _scope_nodes(node)
        if isinstance(child, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == identifier for target in child.targets)
    ]

def _phase_tag_constant(node: ast.AST, phase_name: Optional[str]) -> Optional[int]:

    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if not phase_name or not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.BitXor):
        return None
    for constant, phase in ((node.left, node.right), (node.right, node.left)):
        if (
            isinstance(constant, ast.Constant)
            and isinstance(constant.value, int)
            and isinstance(phase, ast.Name)
            and phase.id == phase_name
        ):
            return constant.value
    return None

def _dispatch_case_id(
    test: ast.AST, dispatch_name: str, phase_name: Optional[str] = None,
) -> Optional[int]:
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return None
    if not isinstance(test.ops[0], ast.Eq):
        return None
    left, comparator = test.left, test.comparators[0]
    if isinstance(comparator, ast.Name) and comparator.id == dispatch_name:
        left, comparator = comparator, left
    if not isinstance(left, ast.Name) or left.id != dispatch_name:
        return None
    return _phase_tag_constant(comparator, phase_name)

def _dispatch_case_ids(
    nodes: Iterable[ast.AST], dispatch_name: str, phase_name: Optional[str] = None,
) -> Tuple[Set[int], List[ast.If]]:
    result: Set[int] = set()
    cases: List[ast.If] = []
    seen: Set[int] = set()
    for node in nodes:
        for child in _scope_nodes(node):
            identity = id(child)
            if identity in seen:
                continue
            seen.add(identity)
            if isinstance(child, ast.If):
                state_id = _dispatch_case_id(child.test, dispatch_name, phase_name)
                if state_id is not None:
                    result.add(state_id)
                    cases.append(child)
    return result, cases

def _load_names(node: ast.AST) -> Set[str]:
    return {
        child.id for child in _scope_nodes(node)
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load)
    }

def _integer_constants(node: ast.AST) -> Set[int]:
    return {
        child.value for child in _scope_nodes(node)
        if isinstance(child, ast.Constant)
        and isinstance(child.value, int)
        and not isinstance(child.value, bool)
    }

def _table_store_assignments(root: ast.AST, table_name: str) -> List[ast.Assign]:

    result: List[ast.Assign] = []
    for node in _scope_nodes(root):
        if not isinstance(node, ast.Assign):
            continue
        if any(
            isinstance(target, ast.Subscript)
            and _subscript_root(target) == table_name
            for target in node.targets
        ):
            result.append(node)
    return result

def _table_load_targets(root: ast.AST, table_name: str) -> Set[str]:

    result: Set[str] = set()
    for node in _scope_nodes(root):
        if not isinstance(node, ast.Assign):
            continue
        if not any(
            isinstance(value, ast.Subscript)
            and _subscript_root(value) == table_name
            and isinstance(value.ctx, ast.Load)
            for value in _scope_nodes(node.value)
        ):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                result.add(target.id)
    return result

def _name_is_deleted(root: ast.AST, identifier: str) -> bool:
    return any(
        isinstance(target, ast.Name) and target.id == identifier
        for node in _scope_nodes(root)
        if isinstance(node, ast.Delete)
        for target in node.targets
    )

def _same_ast(left: ast.AST, right: ast.AST) -> bool:
    return ast.dump(left, include_attributes=False) == ast.dump(right, include_attributes=False)

def _is_int_constant(node: ast.AST, value: int) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
        and node.value == value
    )

def _has_canceling_xor(node: ast.BinOp) -> bool:
    if not isinstance(node.op, ast.BitXor):
        return False
    if _same_ast(node.left, node.right):
        return True
    if isinstance(node.left, ast.BinOp) and isinstance(node.left.op, ast.BitXor):
        if _same_ast(node.left.left, node.right) or _same_ast(node.left.right, node.right):
            return True
    if isinstance(node.right, ast.BinOp) and isinstance(node.right.op, ast.BitXor):
        if _same_ast(node.right.left, node.left) or _same_ast(node.right.right, node.left):
            return True
    return False

def _division_product(node: ast.AST) -> Optional[Tuple[ast.AST, ast.AST]]:
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Mult):
        return None
    for quotient, multiplier in ((node.left, node.right), (node.right, node.left)):
        if (
            isinstance(quotient, ast.BinOp)
            and isinstance(quotient.op, ast.FloorDiv)
            and _same_ast(quotient.right, multiplier)
        ):
            return quotient.left, quotient.right
    return None

def _has_modulo_recomposition(node: ast.BinOp) -> bool:
    if not isinstance(node.op, ast.Add):
        return False
    for remainder, product in ((node.left, node.right), (node.right, node.left)):
        divided = _division_product(product)
        if (
            isinstance(remainder, ast.BinOp)
            and isinstance(remainder.op, ast.Mod)
            and divided is not None
            and _same_ast(remainder.left, divided[0])
            and _same_ast(remainder.right, divided[1])
        ):
            return True
    return False

def _simple_cosmetic_value(node: ast.AST) -> bool:
    if isinstance(node, (ast.Constant, ast.Name)):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_simple_cosmetic_value(item) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (key is None or _simple_cosmetic_value(key)) and _simple_cosmetic_value(value)
            for key, value in zip(node.keys, node.values)
        )
    return False

def _cosmetic_try_statement(node: ast.stmt) -> bool:
    if isinstance(node, ast.Pass):
        return True
    if isinstance(node, ast.Expr):
        return _simple_cosmetic_value(node.value)
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        value = node.value
        return value is not None and _simple_cosmetic_value(value)
    return False

def _has_bare_reraise(handler: ast.ExceptHandler) -> bool:
    return any(
        isinstance(node, ast.Raise) and node.exc is None
        for statement in handler.body for node in ast.walk(statement)
    )

def _mechanical_expression_counts(tree: ast.AST) -> Dict[str, int]:
    counts = {
        'zero multiplication': 0,
        'canceling XOR': 0,
        'neutral arithmetic': 0,
        'modulo recomposition': 0,
        'cosmetic try': 0,
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mult) and (
                _is_int_constant(node.left, 0) or _is_int_constant(node.right, 0)
            ):
                counts['zero multiplication'] += 1
            if _has_canceling_xor(node):
                counts['canceling XOR'] += 1
            if (
                isinstance(node.op, (ast.Add, ast.BitOr, ast.BitXor))
                and (_is_int_constant(node.left, 0) or _is_int_constant(node.right, 0))
            ) or (
                isinstance(node.op, (ast.Sub, ast.LShift, ast.RShift))
                and _is_int_constant(node.right, 0)
            ) or (
                isinstance(node.op, (ast.Mult, ast.FloorDiv))
                and (_is_int_constant(node.left, 1) or _is_int_constant(node.right, 1))
            ) or (
                isinstance(node.op, ast.Pow) and _is_int_constant(node.left, 1)
            ):
                counts['neutral arithmetic'] += 1
            if _has_modulo_recomposition(node):
                counts['modulo recomposition'] += 1
        elif isinstance(node, ast.Try):
            body_is_cosmetic = bool(node.body) and all(
                _cosmetic_try_statement(statement) for statement in node.body
            )
            handler_preserves_error = bool(node.handlers) and all(
                _has_bare_reraise(handler) for handler in node.handlers
            )
            if body_is_cosmetic and not handler_preserves_error:
                counts['cosmetic try'] += 1
    return counts

def _input_runtime_requirements(
    tree: ast.AST,
    capability_names: Iterable[str] = (),
) -> Tuple[bool, Set[str]]:
    sensitive = {'print', 'input', 'open'} | set(capability_names)
    bound = {
        node.id for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del))
    }
    bound.update(
        node.arg for node in ast.walk(tree) if isinstance(node, ast.arg)
    )
    bound.update(
        node.name for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            bound.update(alias.asname or alias.name.split('.')[0] for alias in node.names)
    called = {
        node.func.id for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in sensitive
    }
    needs_namespace = any(
        isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id == '__name__'
        for node in ast.walk(tree)
    )
    return needs_namespace, called - bound

def _is_constant_pool_join_call(node: ast.Call) -> bool:

    return (
        isinstance(node.func, ast.Name)
        and node.func.id == 'sum'
        and not node.keywords
        and len(node.args) == 2
        and isinstance(node.args[0], ast.Tuple)
        and bool(node.args[0].elts)
        and all(isinstance(element, ast.Name) for element in node.args[0].elts)
        and isinstance(node.args[1], ast.List)
        and not node.args[1].elts
    )

def _generated_runtime_intrinsic_call_ids(tree: ast.AST) -> Set[int]:

    allowed: Set[int] = set()
    for binder in _source_token_binding_shapes(tree):
        for node in _scope_nodes(binder):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == 'len'
            ):
                allowed.add(id(node))

    allowed.update(_generated_module_vault_mesh_len_call_ids(tree))

    if isinstance(tree, ast.Module):
        for node in _scope_nodes(tree):
            if isinstance(node, ast.Call) and _is_constant_pool_join_call(node):
                allowed.add(id(node))
    return allowed

def _check_runtime_indirection(
    tree: ast.AST,
    result: AuditResult,
    needs_namespace: bool,
    indirect_builtins: Set[str],
) -> None:
    nodes = _all_nodes(tree)
    direct_name = sum(
        1 for node in nodes
        if isinstance(node, ast.Name) and node.id == '__name__'
    )
    if direct_name:
        result.fail('runtime indirection: direct __name__ identifier remains')
    exposed_literals = {
        node.value for node in nodes
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value in (
            {'__name__', '__main__', '__builtins__'} | set(indirect_builtins)
        )
    }
    if exposed_literals:
        result.fail('runtime indirection: sensitive lookup literals remain: {}'.format(
            ', '.join(sorted(exposed_literals))))

    generated_intrinsics = _generated_runtime_intrinsic_call_ids(tree)
    for builtin in sorted(indirect_builtins):
        if any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == builtin
            and id(node) not in generated_intrinsics
            for node in nodes
        ):
            result.fail('runtime indirection: direct {}(...) call remains'.format(builtin))

def _input_has_top_level_main_guard(tree: ast.AST) -> bool:

    if not isinstance(tree, ast.Module):
        return False
    for statement in tree.body:
        if not isinstance(statement, ast.If):
            continue
        test = statement.test
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            continue
        if not isinstance(test.ops[0], ast.Eq) or len(test.comparators) != 1:
            continue
        left, right = test.left, test.comparators[0]
        if (
            isinstance(left, ast.Name) and left.id == '__name__'
            and isinstance(right, ast.Constant) and right.value == '__main__'
        ) or (
            isinstance(right, ast.Name) and right.id == '__name__'
            and isinstance(left, ast.Constant) and left.value == '__main__'
        ):
            return True
    return False

def _module_entry_fsm_issues(tree: ast.AST) -> List[str]:

    if not isinstance(tree, ast.Module):
        return ['entry FSM: output is not a module']

    assignments: Dict[str, ast.AST] = {}
    for statement in tree.body:
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
        ):
            assignments[statement.targets[0].id] = statement.value

    statements: List[ast.stmt] = []

    def collect(items: Sequence[ast.stmt]) -> None:
        for item in items:
            statements.append(item)
            if isinstance(item, ast.Try):
                collect(item.body)
                collect(item.orelse)
                collect(item.finalbody)

    collect(tree.body)
    for statement in statements:
        if not isinstance(statement, ast.While):
            continue
        test = statement.test
        if not (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.NotEq)
            and len(test.comparators) == 1
            and isinstance(test.left, ast.Name)
        ):
            continue
        state_name = test.left.id
        initial = assignments.get(state_name)
        if not (
            isinstance(initial, ast.Subscript)
            and isinstance(initial.value, ast.Name)
        ):
            continue
        route_name = initial.value.id
        route = assignments.get(route_name)
        if not (isinstance(route, ast.Tuple) and len(route.elts) == 2):
            continue
        selector_names = _load_names(initial.slice)
        selectors = [
            assignments.get(name) for name in selector_names
            if isinstance(assignments.get(name), ast.Compare)
        ]
        if not any(
            isinstance(selector, ast.Compare) and len(selector.ops) == 1
            for selector in selectors
        ):
            continue

        reads_state = any(
            isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
            and node.id == state_name
            for node in ast.walk(statement)
        )
        writes_state = any(
            isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
            and node.id == state_name
            for node in ast.walk(statement)
        )
        dispatches_state = any(
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Compare)
            and any(
                isinstance(part, ast.Name) and isinstance(part.ctx, ast.Load)
                and part.id == state_name
                for part in ast.walk(node.test)
            )
            for node in ast.walk(statement)
        )
        if reads_state and writes_state and dispatches_state:
            return []
    return [
        'entry FSM: missing selector -> route -> state -> dynamic dispatcher '
        'with a live state rewrite'
    ]

def _check_module_entry_fsm(
    tree: ast.AST,
    result: AuditResult,
    requires_entry_fsm: bool,
) -> None:
    if not requires_entry_fsm:
        return
    issues = _module_entry_fsm_issues(tree)
    result.metrics.append('entry-fsm-issues={}'.format(len(issues)))
    for issue in issues:
        result.fail(issue)

def _subscript_root(node: ast.AST) -> Optional[str]:

    current = node
    while isinstance(current, ast.Subscript):
        current = current.value
    return current.id if isinstance(current, ast.Name) else None

def _subscript_depth(node: ast.AST) -> int:
    depth = 0
    current = node
    while isinstance(current, ast.Subscript):
        depth += 1
        current = current.value
    return depth

def _subscript_indices(node: ast.Subscript) -> Set[str]:

    result: Set[str] = set()
    current: ast.AST = node
    while isinstance(current, ast.Subscript):
        result.update(_load_names(current.slice))
        current = current.value
    return result

def _record_slot_names(node: ast.Subscript) -> Set[str]:

    result: Set[str] = set()
    current: ast.AST = node.value
    while isinstance(current, ast.Subscript):
        result.update(_load_names(current.slice))
        current = current.value
    return result

def _target_uses_descriptor_slot(target: ast.AST, table: str, slot: str) -> bool:
    return (
        isinstance(target, ast.Subscript)
        and _subscript_root(target) == table
        and slot in _subscript_indices(target)
    )

def _module_literal_collections(
    tree: ast.AST,
) -> Tuple[Dict[str, ast.List], Dict[str, Tuple[str, ...]]]:

    lists: Dict[str, ast.List] = {}
    tuples: Dict[str, Tuple[str, ...]] = {}
    if not isinstance(tree, ast.Module):
        return lists, tuples
    for statement in tree.body:
        if (
            not isinstance(statement, ast.Assign)
            or len(statement.targets) != 1
            or not isinstance(statement.targets[0], ast.Name)
        ):
            continue
        target = statement.targets[0].id
        if isinstance(statement.value, ast.List):
            lists[target] = statement.value
        elif (
            isinstance(statement.value, ast.Tuple)
            and all(isinstance(item, ast.Name) for item in statement.value.elts)
        ):
            tuples[target] = tuple(item.id for item in statement.value.elts)
    return lists, tuples

def _collection_accesses(
    root: ast.AST, collection: str,
) -> Tuple[List[ast.Subscript], List[ast.Subscript]]:
    loads: List[ast.Subscript] = []
    stores: List[ast.Subscript] = []
    for node in _scope_nodes(root):
        if not isinstance(node, ast.Subscript) or _subscript_root(node) != collection:
            continue
        if isinstance(node.ctx, ast.Store):
            stores.append(node)
        elif isinstance(node.ctx, ast.Load):
            loads.append(node)
    return loads, stores

def _store_assignments_for_root(root: ast.AST, collection: str) -> List[ast.Assign]:
    result: List[ast.Assign] = []
    for statement in _scope_nodes(root):
        if not isinstance(statement, ast.Assign):
            continue
        if any(
            isinstance(target, ast.Subscript)
            and _subscript_root(target) == collection
            for target in statement.targets
        ):
            result.append(statement)
    return result

def _append_calls(root: ast.AST) -> List[ast.Call]:
    return [
        node for node in _scope_nodes(root)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == 'append'
        and len(node.args) == 1
    ]

def _is_power_of_two(value: int) -> bool:
    return value > 0 and not value & (value - 1)

def _assignment_value_dependencies(
    assignment: ast.Assign,
    graph: Dict[str, Set[str]],
) -> Set[str]:
    return _expanded_dependencies(assignment.value, graph)

@dataclass
class _VaultShape:

    function: ast.FunctionDef
    lock_table: str
    lock_index: ast.AST
    codebooks: Tuple[str, str]
    descriptor_bundle: str
    descriptor_tables: Tuple[str, ...]
    metadata_tables: Tuple[str, ...]
    payload_bundle: str
    payload_epoch_bundle: str
    fields: str
    output: str
    recovered: str

def _vault_function_shape(
    tree: ast.AST,
    function: ast.FunctionDef,
    lists: Dict[str, ast.List],
    tuples: Dict[str, Tuple[str, ...]],
) -> Tuple[Optional[_VaultShape], List[str]]:

    label = _function_label(function)
    issues: List[str] = []

    if len(function.args.args) != 5 or function.args.defaults:
        return None, issues
    decode_calls = [
        node for node in _scope_nodes(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == 'decode'
    ]
    if not decode_calls:
        return None, issues

    graph = _assignment_graph(function)
    positional_args = {argument.arg for argument in function.args.args}
    lock_matches: List[Tuple[ast.With, str, ast.AST]] = []
    for node in _scope_nodes(function):
        if not isinstance(node, ast.With) or not node.items:
            continue
        expression = node.items[0].context_expr
        if not isinstance(expression, ast.Subscript):
            continue
        lock_table = _subscript_root(expression)
        if lock_table not in lists:
            continue
        entries = lists[lock_table].elts
        if entries and all(
            isinstance(entry, ast.Call)
            and isinstance(entry.func, ast.Attribute)
            and entry.func.attr == 'RLock'
            for entry in entries
        ):
            lock_matches.append((node, lock_table, expression.slice))
    if not lock_matches:

        return None, issues

    descriptor_transactions: List[
        Tuple[int, ast.With, str, ast.AST, str, Tuple[str, ...]]
    ] = []
    for candidate, candidate_lock, candidate_index in lock_matches:
        for bundle, members in tuples.items():
            if not members or any(member not in lists for member in members):
                continue
            _, bundle_stores = _collection_accesses(candidate, bundle)
            sizes = {len(lists[member].elts) for member in members}
            if bundle_stores and len(sizes) == 1:
                descriptor_transactions.append((
                    sum(len(lists[member].elts) for member in members),
                    candidate,
                    candidate_lock,
                    candidate_index,
                    bundle,
                    members,
                ))
    if not descriptor_transactions:
        return None, issues + [
            '{} vault decoder lacks a mutable descriptor transaction'.format(label)
        ]
    _, transaction, lock_table, lock_index, descriptor_bundle, descriptor_members = max(
        descriptor_transactions, key=lambda candidate: candidate[0],
    )
    direct_loads: Dict[str, List[ast.Subscript]] = {}
    direct_stores: Dict[str, List[ast.Subscript]] = {}
    for name in lists:
        loads, stores = _collection_accesses(transaction, name)
        direct_loads[name] = loads
        direct_stores[name] = stores

    descriptor_tables = tuple(descriptor_members)
    if any(not direct_loads[table] for table in descriptor_tables):
        issues.append('{} vault does not read every descriptor share'.format(label))

    descriptor_store_assignments = _store_assignments_for_root(
        transaction, descriptor_bundle,
    )
    required_store_forms = 1 if len(descriptor_tables) == 1 else 2
    if len(descriptor_store_assignments) < required_store_forms:
        issues.append(
            '{} vault does not rewrite every descriptor-share form'.format(label)
        )

    metadata = tuple(
        name for name in lists
        if name not in descriptor_tables
        and name != lock_table
        and direct_loads[name]
        and direct_stores[name]
    )
    if len(metadata) < 3:
        issues.append(
            '{} vault lacks mutable bank/epoch/turn metadata'.format(label)
        )

    payload_candidates: List[str] = []
    for bundle, members in tuples.items():
        if bundle == descriptor_bundle or not members or any(
            member not in lists for member in members
        ):
            continue
        bundle_loads, bundle_stores = _collection_accesses(function, bundle)
        xor_rewrites = [
            assignment for assignment in _store_assignments_for_root(function, bundle)
            if isinstance(assignment.value, ast.BinOp)
            and isinstance(assignment.value.op, ast.BitXor)
        ]
        if (
            any(_subscript_depth(access) >= 2 for access in bundle_loads)
            and any(_subscript_depth(access) >= 2 for access in bundle_stores)
            and xor_rewrites
        ):
            payload_candidates.append(bundle)
    if len(payload_candidates) != 1:
        issues.append('{} vault has no all-lane XOR-rewritten payload tuple'.format(label))
        payload_bundle = ''
    else:
        payload_bundle = payload_candidates[0]

    payload_epoch_bundle = ''
    if payload_bundle:
        payload_members = tuples[payload_bundle]
        epoch_candidates: List[str] = []
        for bundle, members in tuples.items():
            if bundle in {descriptor_bundle, payload_bundle} or len(members) != len(payload_members):
                continue
            if any(member not in lists for member in members):
                continue
            if any(
                len(lists[left].elts) != len(lists[right].elts)
                for left, right in zip(payload_members, members)
            ):
                continue
            bundle_loads, bundle_stores = _collection_accesses(function, bundle)
            if not (
                any(_subscript_depth(access) >= 2 for access in bundle_loads)
                and any(_subscript_depth(access) >= 2 for access in bundle_stores)
            ):
                continue

            paired_transactions = [
                candidate for candidate, _, _ in lock_matches
                if _collection_accesses(candidate, payload_bundle)[0]
                and _collection_accesses(candidate, payload_bundle)[1]
                and _collection_accesses(candidate, bundle)[0]
                and _collection_accesses(candidate, bundle)[1]
            ]
            if not paired_transactions:
                continue
            if any(
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.BinOp)
                and isinstance(node.value.op, ast.BitXor)
                and payload_bundle in _expanded_dependencies(node.value, graph)
                and bundle in _expanded_dependencies(node.value, graph)
                for candidate in paired_transactions
                for node in _scope_nodes(candidate)
            ):
                epoch_candidates.append(bundle)
        if len(epoch_candidates) != 1:
            issues.append(
                '{} vault payload cells lack a paired mutable epoch lane'.format(label)
            )
        else:
            payload_epoch_bundle = epoch_candidates[0]

    excluded = set(descriptor_tables) | set(metadata) | {lock_table}
    codebook_candidates = [
        name for name, values in lists.items()
        if name not in excluded
        and len(values.elts) >= 64
        and _is_power_of_two(len(values.elts))
        and direct_loads[name]
        and not direct_stores[name]
    ]
    pairs: List[Tuple[str, str]] = []
    for offset, first in enumerate(codebook_candidates):
        for second in codebook_candidates[offset + 1:]:
            if len(lists[first].elts) == len(lists[second].elts):
                pairs.append((first, second))
    if not pairs:
        return None, issues + ['{} vault lacks a live dual codebook'.format(label)]
    codebooks = max(pairs, key=lambda pair: len(lists[pair[0]].elts))

    field_candidates: List[str] = []
    for append in _append_calls(transaction):
        if not isinstance(append.func.value, ast.Name):
            continue
        dependencies = _expanded_dependencies(append.args[0], graph)
        if set(descriptor_tables).issubset(dependencies) and set(codebooks).issubset(dependencies):
            field_candidates.append(append.func.value.id)
    if not field_candidates:
        return None, issues + [
            '{} descriptor shares/codebooks do not feed a decoded field'.format(label)
        ]
    fields = field_candidates[0]

    rewrite_ok = any(
        fields in _assignment_value_dependencies(store, graph)
        and set(codebooks).issubset(_assignment_value_dependencies(store, graph))
        for store in descriptor_store_assignments
    )
    if not rewrite_ok:
        issues.append(
            '{} vault descriptor rewrite is detached from decoded fields/codebooks'.format(
                label,
            )
        )

    decode_argument_deps: Set[str] = set()
    for append in _append_calls(transaction):
        if isinstance(append.func.value, ast.Name) and append.func.value.id == fields:
            decode_argument_deps.update(
                _expanded_dependencies(append.args[0], graph)
            )
    rewrite_argument_deps: Set[str] = set()
    for store in descriptor_store_assignments:
        rewrite_argument_deps.update(
            _assignment_value_dependencies(store, graph)
        )
    if not positional_args.issubset(decode_argument_deps):
        issues.append(
            '{} vault decode is not bound to every decoder argument'.format(label)
        )
    if not positional_args.issubset(rewrite_argument_deps):
        issues.append(
            '{} vault rewrite is not bound to every decoder argument'.format(label)
        )

    descriptor_last_line = max(
        (getattr(store, 'lineno', -1) for store in descriptor_store_assignments),
        default=-1,
    )
    metadata_stores: List[ast.Assign] = []
    for table in metadata:
        stores = _store_assignments_for_root(transaction, table)
        if not stores:
            continue
        metadata_stores.extend(stores)
        if not any(
            table in _assignment_value_dependencies(store, graph)
            for store in stores
        ):
            issues.append(
                '{} vault metadata table {} is not rolling'.format(label, table)
            )
    if len(metadata_stores) < 3:
        issues.append('{} vault does not publish all metadata lanes'.format(label))
    elif any(getattr(store, 'lineno', -1) <= descriptor_last_line for store in metadata_stores):
        issues.append('{} vault publishes metadata before descriptor rewrite'.format(label))

    output_names = {
        target.id
        for node in _scope_nodes(function)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id == 'bytearray'
        for target in node.targets if isinstance(target, ast.Name)
    }
    output_candidates: List[Tuple[str, str]] = []
    for append in _append_calls(function):
        if (
            isinstance(append.func.value, ast.Name)
            and append.func.value.id in output_names
            and isinstance(append.args[0], ast.Name)
        ):
            output_candidates.append((append.func.value.id, append.args[0].id))
    if not output_candidates:
        return None, issues + ['{} vault has no bytearray recovery output'.format(label)]
    output, recovered = output_candidates[0]
    if not any(
        isinstance(node, ast.Return)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute)
        and node.value.func.attr == 'decode'
        and isinstance(node.value.func.value, ast.Name)
        and node.value.func.value.id == output
        for node in _scope_nodes(function)
    ):
        issues.append('{} vault does not decode its recovered bytearray'.format(label))

    previous_names = {
        target.id
        for node in _scope_nodes(function)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Name)
        and node.value.id == recovered
        for target in node.targets if isinstance(target, ast.Name)
    }

    if not previous_names or not any(
        previous in _load_names(node.value)
        and set(codebooks).issubset(_load_names(node.value))
        for node in _scope_nodes(function)
        if isinstance(node, ast.Assign)
        for previous in previous_names
    ):
        issues.append('{} vault byte recovery lacks previous-byte feedback'.format(label))

    state_names = {
        target.id
        for node in _scope_nodes(function)
        if isinstance(node, ast.Assign)
        and recovered in _load_names(node.value)
        and set(codebooks).issubset(_load_names(node.value))
        for target in node.targets if isinstance(target, ast.Name)
    }
    payload_loads = [
        node for node in _scope_nodes(function)
        if isinstance(node, ast.Subscript)
        and payload_bundle
        and _subscript_root(node) == payload_bundle
        and _subscript_depth(node) >= 2
    ]
    if not state_names or not any(
        state in _expanded_dependencies(access, graph)
        for state in state_names for access in payload_loads
    ):
        issues.append('{} vault byte recovery lacks rolling state feedback'.format(label))

    return _VaultShape(
        function=function,
        lock_table=lock_table,
        lock_index=lock_index,
        codebooks=codebooks,
        descriptor_bundle=descriptor_bundle,
        descriptor_tables=descriptor_tables,
        metadata_tables=metadata,
        payload_bundle=payload_bundle,
        payload_epoch_bundle=payload_epoch_bundle,
        fields=fields,
        output=output,
        recovered=recovered,
    ), issues

def _vault_shapes_uncached(tree: ast.AST) -> Tuple[List[_VaultShape], List[str]]:
    lists, tuples = _module_literal_collections(tree)
    shapes: List[_VaultShape] = []
    issues: List[str] = []
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef):
            continue
        shape, local_issues = _vault_function_shape(tree, function, lists, tuples)
        issues.extend(local_issues)
        if shape is not None:
            shapes.append(shape)
    return shapes, issues

def _vault_shapes(tree: ast.AST) -> Tuple[List[_VaultShape], List[str]]:
    return _cached_audit_shape(
        ('vault-shapes', id(tree)),
        lambda: _vault_shapes_uncached(tree),
    )

@dataclass
class _ModuleVaultTransactionShape:

    function: ast.FunctionDef
    decoder_call: ast.Call
    current_binding: str
    next_binding: str
    current_arg: int
    next_arg: int
    records: str
    epochs: str
    codebooks: Tuple[str, str]
    turn_table: str
    next_turn: str
    lock: str
    value: str
    state_tables: Tuple[str, ...]
    rewritten_tables: Tuple[str, ...]

@dataclass
class _ModuleVaultMeshShape:

    function: ast.FunctionDef
    route_call: ast.Call
    route_table: str
    route: str
    phase: str
    epoch: str
    value: str
    packet: str
    packet_seed: str
    packet_proof: str
    expected_proof: str
    entry_material_tables: Tuple[str, str]
    proof: str
    records: str
    epochs: str
    codebooks: Tuple[str, str]
    turn_table: str
    next_turn: str
    facades: Tuple[str, ...]
    state_tables: Tuple[str, ...]
    lock: str
    route_assignment: ast.Assign
    commit_assignments: Tuple[ast.Assign, ...]

@dataclass
class _ModuleVaultMeshEntryFacadeShape:

    function: ast.FunctionDef
    core_call: ast.Call
    core: str
    public_args: Tuple[str, ...]
    canonical_args: Tuple[str, str, str]
    proof: str
    phase: str
    epoch: str
    packet: str
    packet_seed: str
    lock: str

def _module_rlock_names(tree: ast.AST) -> Set[str]:

    result: Set[str] = set()
    if not isinstance(tree, ast.Module):
        return result
    for statement in tree.body:
        if not (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Attribute)
            and statement.value.func.attr == 'RLock'
        ):
            continue
        result.add(statement.targets[0].id)
    return result

def _module_vault_transaction_shapes_uncached(
    tree: ast.AST,
    decoder_names: Set[str],
    drift_names: Iterable[str] = (),
) -> Tuple[List[_ModuleVaultTransactionShape], List[str]]:

    lists, _ = _module_literal_collections(tree)
    lock_names = _module_rlock_names(tree)
    required_drifts = tuple(drift_names)
    shapes: List[_ModuleVaultTransactionShape] = []
    issues: List[str] = []
    if not isinstance(tree, ast.Module):
        return shapes, issues

    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        scoped = _scope_nodes(function)
        decoder_calls = [
            node for node in scoped
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in decoder_names
        ]
        if not decoder_calls:
            continue

        if (
            len(function.args.args) != 3
            or function.args.vararg is not None
            or function.args.kwarg is not None
        ):
            continue
        label = _function_label(function)
        if len(decoder_calls) != 1:
            issues.append(
                '{} module Vault facade has {} decoder calls'.format(
                    label, len(decoder_calls),
                )
            )
            continue
        decoder_call = decoder_calls[0]
        if len(decoder_call.args) != 5 or not all(
            isinstance(argument, ast.Name) for argument in decoder_call.args
        ):
            issues.append(
                '{} module Vault facade lacks named current/next decoder bindings'.format(
                    label,
                )
            )
            continue

        graph = _assignment_graph(function)
        table_accesses = {
            table: _collection_accesses(function, table)
            for table in lists
        }
        mutable_tables = tuple(
            table for table, (loads, stores) in table_accesses.items()
            if loads and stores
        )
        if len(mutable_tables) < 5:
            issues.append(
                '{} module Vault facade lacks a mutable record/epoch/codebook ring'.format(
                    label,
                )
            )
            continue

        active_locks = [
            node for node in scoped
            if isinstance(node, ast.With)
            and node.items
            and isinstance(node.items[0].context_expr, ast.Name)
            and node.items[0].context_expr.id in lock_names
            and any(child is decoder_call for child in _scope_nodes(node))
        ]
        if not active_locks:
            issues.append(
                '{} module Vault facade lacks an RLock transaction'.format(label)
            )
            continue
        lock = active_locks[0].items[0].context_expr.id

        turn_candidates: List[Tuple[str, str]] = []
        for table in mutable_tables:
            if len(lists[table].elts) != 1:
                continue
            load_names = {
                target.id
                for assignment in scoped
                if isinstance(assignment, ast.Assign)
                and any(
                    isinstance(access, ast.Subscript)
                    and _subscript_root(access) == table
                    and isinstance(access.ctx, ast.Load)
                    for access in _scope_nodes(assignment.value)
                )
                for target in assignment.targets
                if isinstance(target, ast.Name)
            }
            for assignment in _store_assignments_for_root(function, table):
                if not isinstance(assignment.value, ast.Name):
                    continue
                next_turn = assignment.value.id
                if not load_names.intersection(
                    _expanded_dependencies(assignment.value, graph)
                ):

                    if not load_names.intersection(_dependency_closure(next_turn, graph)):
                        continue
                turn_candidates.append((table, next_turn))
        if len(turn_candidates) != 1:
            issues.append(
                '{} module Vault facade lacks one rolling turn publication'.format(
                    label,
                )
            )
            continue
        turn_table, next_turn = turn_candidates[0]
        turn_load_names = {
            target.id
            for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and any(
                isinstance(access, ast.Subscript)
                and _subscript_root(access) == turn_table
                and isinstance(access.ctx, ast.Load)
                for access in _scope_nodes(assignment.value)
            )
            for target in assignment.targets
            if isinstance(target, ast.Name)
        }
        if not turn_load_names or not turn_load_names.intersection(
            _dependency_closure(next_turn, graph)
        ):
            issues.append(
                '{} module Vault next turn is detached from its current turn'.format(
                    label,
                )
            )
            continue

        state_tables = tuple(table for table in mutable_tables if table != turn_table)
        if len(state_tables) != 4:
            issues.append(
                '{} module Vault facade needs exactly record/epoch/two-codebook lanes'.format(
                    label,
                )
            )
            continue

        call_names = [argument.id for argument in decoder_call.args]
        assignments_by_name: Dict[str, List[ast.Assign]] = {}
        for assignment in scoped:
            if not isinstance(assignment, ast.Assign):
                continue
            for target in assignment.targets:
                if isinstance(target, ast.Name):
                    assignments_by_name.setdefault(target.id, []).append(assignment)

        current_candidates: List[Tuple[str, str]] = []
        for name in call_names:
            for assignment in assignments_by_name.get(name, ()):
                direct_tables = {
                    _subscript_root(access)
                    for access in _scope_nodes(assignment.value)
                    if isinstance(access, ast.Subscript)
                    and _subscript_root(access) in state_tables
                    and isinstance(access.slice, ast.Name)
                    and access.slice.id in turn_load_names
                }
                if len(direct_tables) == 1:
                    current_candidates.append((name, next(iter(direct_tables))))
        if len(current_candidates) != 1:
            issues.append(
                '{} module Vault facade lacks a record-derived current binding'.format(
                    label,
                )
            )
            continue
        current_binding, records = current_candidates[0]

        next_candidates: List[str] = []
        for name in call_names:
            if name == current_binding:
                continue
            dependencies = _expanded_dependencies(ast.Name(id=name, ctx=ast.Load()), graph)
            if current_binding not in dependencies or not set(state_tables).issubset(dependencies):
                continue
            direct_rewrites = {
                table for table in state_tables
                if any(
                    name in _load_names(assignment.value)
                    for assignment in _store_assignments_for_root(function, table)
                )
            }
            if len(direct_rewrites) >= 3:
                next_candidates.append(name)
        if len(next_candidates) != 1:
            issues.append(
                '{} module Vault facade lacks a committed next binding'.format(label)
            )
            continue
        next_binding = next_candidates[0]

        rewritten_tables = tuple(
            table for table in state_tables
            if any(
                next_binding in _assignment_value_dependencies(assignment, graph)
                for assignment in _store_assignments_for_root(function, table)
            )
        )
        if set(rewritten_tables) != set(state_tables):
            issues.append(
                '{} module Vault facade does not rewrite every state lane from the next binding'.format(
                    label,
                )
            )
            continue
        next_turn_tables = tuple(
            table for table in state_tables
            if any(
                next_turn in _subscript_indices(target)
                for assignment in _store_assignments_for_root(function, table)
                for target in assignment.targets
                if isinstance(target, ast.Subscript)
            )
        )
        if records not in next_turn_tables or len(next_turn_tables) != 2:
            issues.append(
                '{} module Vault facade lacks record/epoch next-turn rewrites'.format(
                    label,
                )
            )
            continue
        epochs = next(table for table in next_turn_tables if table != records)
        codebooks = tuple(table for table in state_tables if table not in {records, epochs})
        if len(codebooks) != 2:
            issues.append('{} module Vault facade lacks a dual mutable codebook'.format(label))
            continue

        current_dependencies = _expanded_dependencies(
            ast.Name(id=current_binding, ctx=ast.Load()), graph,
        )
        required_current_inputs = {records, epochs, *codebooks, *turn_load_names}
        if not required_current_inputs.issubset(current_dependencies):
            issues.append(
                '{} module Vault current binding is detached from its record/epoch/codebook ring'.format(
                    label,
                )
            )
            continue

        value_names = {
            target.id
            for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and assignment.value is decoder_call
            for target in assignment.targets
            if isinstance(target, ast.Name)
        }
        if len(value_names) != 1:
            issues.append('{} module Vault facade does not retain the decoded value'.format(label))
            continue
        value = next(iter(value_names))
        if not any(
            isinstance(node, ast.Return)
            and isinstance(node.value, ast.Name)
            and node.value.id == value
            for node in scoped
        ):
            issues.append('{} module Vault facade does not return the decoded value'.format(label))
            continue

        decoder_line = getattr(decoder_call, 'lineno', -1)
        commit_stores = [
            assignment
            for table in (*state_tables, turn_table)
            for assignment in _store_assignments_for_root(function, table)
        ]
        if any(getattr(assignment, 'lineno', -1) <= decoder_line for assignment in commit_stores):
            issues.append(
                '{} module Vault facade commits state before decode succeeds'.format(label)
            )
            continue

        for drift in required_drifts:
            decode_dependencies = set()
            for argument in decoder_call.args:
                decode_dependencies.update(_expanded_dependencies(argument, graph))
            if drift not in decode_dependencies:
                issues.append(
                    '{} module Vault facade decode is detached from drift {}'.format(
                        label, drift,
                    )
                )
                break
            if any(
                not any(
                    drift in _assignment_value_dependencies(assignment, graph)
                    for assignment in _store_assignments_for_root(function, table)
                )
                for table in state_tables
            ):
                issues.append(
                    '{} module Vault facade rewrite is detached from drift {}'.format(
                        label, drift,
                    )
                )
                break
        else:
            shapes.append(_ModuleVaultTransactionShape(
                function=function,
                decoder_call=decoder_call,
                current_binding=current_binding,
                next_binding=next_binding,
                current_arg=call_names.index(current_binding),
                next_arg=call_names.index(next_binding),
                records=records,
                epochs=epochs,
                codebooks=(codebooks[0], codebooks[1]),
                turn_table=turn_table,
                next_turn=next_turn,
                lock=lock,
                value=value,
                state_tables=state_tables,
                rewritten_tables=rewritten_tables,
            ))
    return shapes, issues

def _module_vault_transaction_shapes(
    tree: ast.AST,
    decoder_names: Set[str],
    drift_names: Iterable[str] = (),
) -> Tuple[List[_ModuleVaultTransactionShape], List[str]]:
    drift_key = tuple(drift_names)
    return _cached_audit_shape(
        ('module-vault-transactions', id(tree), tuple(sorted(decoder_names)), drift_key),
        lambda: _module_vault_transaction_shapes_uncached(
            tree, decoder_names, drift_key,
        ),
    )

def _check_module_vault_transactions(
    tree: ast.AST,
    result: AuditResult,
    decoder_names: Set[str],
    requires_vault: bool,
    drift_names: Iterable[str] = (),
) -> List[_ModuleVaultTransactionShape]:

    shapes, issues = _module_vault_transaction_shapes(
        tree, decoder_names, drift_names,
    )
    result.metrics.append('module-vault-transactions={}'.format(len(shapes)))
    if requires_vault and not shapes:
        result.fail('string vault: no rolling module transaction facade found')
    for issue in issues:
        result.fail('string vault: ' + issue)
    if not shapes:
        return shapes

    capability_shapes, _ = _capability_transaction_shapes(tree)
    allowed_decoder_calls = {
        id(shape.decoder_call) for shape in shapes
    }
    allowed_decoder_calls.update(
        id(call)
        for shape in capability_shapes
        for call in shape.vault_calls
    )
    direct_decoder_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in decoder_names
    ]
    for call in direct_decoder_calls:
        if len(call.args) != 5:
            result.fail('string vault: decoder ABI is no longer five-argument')
        if id(call) not in allowed_decoder_calls:
            result.fail('string vault: direct decoder call escaped a live transaction')

    facade_names = {shape.function.name for shape in shapes}
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in facade_names
        ):
            continue
        if id(node) in allowed_decoder_calls:
            continue
        if len(node.args) != 3:
            result.fail('string vault: module facade call lacks the public triplet')
    return shapes

def _module_vault_mesh_shapes_uncached(
    tree: ast.AST,
    transaction_shapes: Sequence[_ModuleVaultTransactionShape],
    drift_names: Iterable[str] = (),
) -> Tuple[List[_ModuleVaultMeshShape], List[str]]:

    lists, tuples = _module_literal_collections(tree)
    lock_names = _module_rlock_names(tree)
    required_drifts = tuple(drift_names)
    facade_names = {shape.function.name for shape in transaction_shapes}
    shapes: List[_ModuleVaultMeshShape] = []
    issues: List[str] = []
    if not isinstance(tree, ast.Module) or not facade_names:
        return shapes, issues

    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        if (
            len(function.args.args) != 4
            or function.args.vararg is not None
            or function.args.kwarg is not None
        ):
            continue
        label = _function_label(function)
        scoped = _scope_nodes(function)
        candidate_calls = []
        for node in scoped:
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Subscript):
                continue
            route_table = _subscript_root(node.func)
            route_items = tuples.get(route_table, ())
            if len(route_items) < 2 or not set(route_items).issubset(facade_names):
                continue
            if not isinstance(node.func.slice, ast.Name):
                issues.append(
                    '{} Vault mesh route lacks a dynamic table index'.format(label)
                )
                continue
            candidate_calls.append((node, route_table, route_items))
        if not candidate_calls:
            continue
        if len(candidate_calls) != 1:
            issues.append(
                '{} Vault mesh has {} callable-table routes'.format(
                    label, len(candidate_calls),
                )
            )
            continue

        route_call, route_table, route_items = candidate_calls[0]
        route = route_call.func.slice.id
        parameter_names = tuple(argument.arg for argument in function.args.args)
        canonical_names = parameter_names[:3]
        proof = parameter_names[3]
        if (
            len(route_call.args) != 3
            or not all(isinstance(argument, ast.Name) for argument in route_call.args)
            or {argument.id for argument in route_call.args} != set(canonical_names)
        ):
            issues.append(
                '{} Vault mesh route does not forward the public triplet'.format(label)
            )
            continue

        route_assignments = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == route
                for target in assignment.targets
            )
        ]
        if len(route_assignments) != 1:
            issues.append(
                '{} Vault mesh route has no unique dynamic assignment'.format(label)
            )
            continue
        route_assignment = route_assignments[0]

        value_assignments = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and assignment.value is route_call
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
        ]
        if len(value_assignments) != 1:
            issues.append('{} Vault mesh does not retain its routed value'.format(label))
            continue
        value_assignment = value_assignments[0]
        value = value_assignment.targets[0].id

        active_locks = [
            node for node in scoped
            if isinstance(node, ast.With)
            and node.items
            and isinstance(node.items[0].context_expr, ast.Name)
            and node.items[0].context_expr.id in lock_names
            and any(child is route_call for child in _scope_nodes(node))
        ]
        if len(active_locks) != 1:
            issues.append('{} Vault mesh lacks one RLock transaction'.format(label))
            continue
        lock_node = active_locks[0]
        lock = lock_node.items[0].context_expr.id
        try:
            route_statement_index = lock_node.body.index(value_assignment)
        except ValueError:
            issues.append(
                '{} Vault mesh route is not a direct locked transaction step'.format(label)
            )
            continue

        graph = _assignment_graph(function)
        mutable_tables = tuple(
            table for table in lists
            if all(_collection_accesses(function, table))
        )
        if len(mutable_tables) != 5:
            issues.append(
                '{} Vault mesh needs exactly record/epoch/two-codebook/turn state'.format(
                    label,
                )
            )
            continue

        turn_candidates: List[Tuple[str, str, Set[str]]] = []
        for table in mutable_tables:
            if len(lists[table].elts) != 1:
                continue
            turn_load_names = {
                target.id
                for assignment in scoped
                if isinstance(assignment, ast.Assign)
                and any(
                    isinstance(access, ast.Subscript)
                    and _subscript_root(access) == table
                    and isinstance(access.ctx, ast.Load)
                    for access in _scope_nodes(assignment.value)
                )
                for target in assignment.targets
                if isinstance(target, ast.Name)
            }
            for assignment in _store_assignments_for_root(function, table):
                if (
                    isinstance(assignment.value, ast.Name)
                    and turn_load_names.intersection(
                        _dependency_closure(assignment.value.id, graph)
                    )
                ):
                    turn_candidates.append(
                        (table, assignment.value.id, turn_load_names)
                    )
        if len(turn_candidates) != 1:
            issues.append('{} Vault mesh lacks one rolling turn publication'.format(label))
            continue
        turn_table, next_turn, turn_load_names = turn_candidates[0]
        state_tables = tuple(table for table in mutable_tables if table != turn_table)

        phase_candidates: List[Tuple[str, str]] = []
        for assignment in scoped:
            if not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1:
                continue
            if not isinstance(assignment.targets[0], ast.Name):
                continue
            direct_tables = {
                _subscript_root(access)
                for access in _scope_nodes(assignment.value)
                if isinstance(access, ast.Subscript)
                and _subscript_root(access) in state_tables
                and isinstance(access.slice, ast.Name)
                and access.slice.id in turn_load_names
            }
            if len(direct_tables) != 1:
                continue
            phase = assignment.targets[0].id
            dependencies = _expanded_dependencies(
                ast.Name(id=phase, ctx=ast.Load()), graph,
            )
            if set(state_tables).issubset(dependencies) and turn_load_names.issubset(
                dependencies
            ):
                phase_candidates.append((phase, next(iter(direct_tables))))
        if len(phase_candidates) != 1:
            issues.append('{} Vault mesh lacks a record-derived live phase'.format(label))
            continue
        phase, records = phase_candidates[0]

        next_turn_tables = tuple(
            table for table in state_tables
            if any(
                next_turn in _subscript_indices(target)
                for assignment in _store_assignments_for_root(function, table)
                for target in assignment.targets
                if isinstance(target, ast.Subscript)
            )
        )
        if records not in next_turn_tables or len(next_turn_tables) != 2:
            issues.append(
                '{} Vault mesh lacks record/epoch next-turn rewrites'.format(label)
            )
            continue
        epochs = next(table for table in next_turn_tables if table != records)
        codebooks = tuple(table for table in state_tables if table not in {records, epochs})
        if len(codebooks) != 2:
            issues.append('{} Vault mesh lacks a dual mutable codebook'.format(label))
            continue

        epoch_candidates = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and any(
                isinstance(access, ast.Subscript)
                and _subscript_root(access) == epochs
                and isinstance(access.slice, ast.Name)
                and access.slice.id in turn_load_names
                for access in _scope_nodes(assignment.value)
            )
        ]
        if len(epoch_candidates) != 1:
            issues.append('{} Vault mesh lacks one current epoch snapshot'.format(label))
            continue
        epoch = epoch_candidates[0].targets[0].id

        entry_material_candidates: List[Tuple[str, str, str]] = []
        for assignment in scoped:
            if not (
                isinstance(assignment, ast.Assign)
                and len(assignment.targets) == 1
                and isinstance(assignment.targets[0], ast.Name)
                and isinstance(assignment.value, ast.Subscript)
                and isinstance(assignment.value.ctx, ast.Load)
                and isinstance(assignment.value.slice, ast.Name)
            ):
                continue
            table = _subscript_root(assignment.value)
            if table not in lists or table in state_tables:
                continue
            entry_material_candidates.append((
                assignment.targets[0].id,
                table,
                assignment.value.slice.id,
            ))
        if (
            len(entry_material_candidates) != 2
            or len({candidate[1] for candidate in entry_material_candidates}) != 2
            or len({candidate[2] for candidate in entry_material_candidates}) != 1
        ):
            issues.append('{} Vault mesh lacks two entry-indexed proof material tables'.format(
                label,
            ))
            continue
        entry_material_names = {
            candidate[0] for candidate in entry_material_candidates
        }
        expected_proof_candidates = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and entry_material_names.issubset(
                _expanded_dependencies(assignment.value, graph)
            )
            and {phase, epoch, *canonical_names, *codebooks}.issubset(
                _expanded_dependencies(assignment.value, graph)
            )
            and proof not in _expanded_dependencies(assignment.value, graph)
        ]
        if len(expected_proof_candidates) != 1:
            issues.append('{} Vault mesh lacks one table-backed expected proof'.format(
                label,
            ))
            continue
        expected_proof = expected_proof_candidates[0].targets[0].id

        route_dependencies = _expanded_dependencies(
            ast.Name(id=route, ctx=ast.Load()), graph,
        )
        if not {phase, *parameter_names, *codebooks, *turn_load_names}.issubset(
            route_dependencies
        ):
            issues.append(
                '{} Vault mesh route is detached from phase/public/codebook inputs'.format(
                    label,
                )
            )
            continue

        commit_assignments: List[ast.Assign] = []
        commit_ok = True
        for table in (*state_tables, turn_table):
            all_table_stores = _store_assignments_for_root(function, table)
            if any(
                assignment in lock_node.body
                and lock_node.body.index(assignment) < route_statement_index
                for assignment in all_table_stores
            ):
                commit_ok = False
                break
            table_commits = [
                assignment for assignment in all_table_stores
                if assignment in lock_node.body
                and lock_node.body.index(assignment) > route_statement_index
            ]
            if not table_commits:
                commit_ok = False
                break
            commit_assignments.extend(table_commits)
        if not commit_ok:
            issues.append(
                '{} Vault mesh commits state before the routed facade returns'.format(label)
            )
            continue
        state_commits = [
            assignment for assignment in commit_assignments
            if any(
                isinstance(target, ast.Subscript)
                and _subscript_root(target) in state_tables
                for target in assignment.targets
            )
        ]
        if any(
            phase not in _assignment_value_dependencies(assignment, graph)
            or route not in _assignment_value_dependencies(assignment, graph)
            or proof not in _assignment_value_dependencies(assignment, graph)
            for assignment in state_commits
        ):
            issues.append(
                '{} Vault mesh rewrite is detached from the live phase/route/proof'.format(
                    label,
                )
            )
            continue

        drift_failure = None
        for drift in required_drifts:
            phase_dependencies = _expanded_dependencies(
                ast.Name(id=phase, ctx=ast.Load()), graph,
            )
            if drift not in phase_dependencies or drift not in route_dependencies:
                drift_failure = (
                    '{} Vault mesh phase/route is detached from drift {}'.format(
                        label, drift,
                    )
                )
                break
            if any(
                drift not in _assignment_value_dependencies(assignment, graph)
                for assignment in state_commits
            ):
                drift_failure = (
                    '{} Vault mesh rewrite is detached from drift {}'.format(
                        label, drift,
                    )
                )
                break
        if drift_failure is not None:
            issues.append(drift_failure)
            continue

        packet_assignments = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and isinstance(assignment.value, ast.ListComp)
            and value in _load_names(assignment.value)
        ]
        if len(packet_assignments) != 1:
            issues.append('{} Vault mesh does not seal its routed bytes into one packet'.format(label))
            continue
        packet = packet_assignments[0].targets[0].id
        packet_dependencies = _expanded_dependencies(
            ast.Name(id=packet, ctx=ast.Load()), graph,
        )
        if value not in packet_dependencies:
            issues.append('{} Vault mesh packet is detached from the routed value'.format(label))
            continue
        if not any(
            isinstance(node, ast.Return)
            and isinstance(node.value, ast.Name)
            and node.value.id == packet
            for node in scoped
        ):
            issues.append('{} Vault mesh does not return its sealed packet'.format(label))
            continue

        packet_loops = [
            node for node in scoped
            if isinstance(node, ast.While)
            and any(
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == 'len'
                and len(call.args) == 1
                and not call.keywords
                and isinstance(call.args[0], ast.Name)
                and call.args[0].id == packet
                for call in _scope_nodes(node.test)
            )
        ]
        if len(packet_loops) != 1:
            issues.append('{} Vault mesh packet lacks one sealed-byte loop'.format(label))
            continue
        packet_loop = packet_loops[0]
        packet_writes = [
            node for node in _scope_nodes(packet_loop)
            if isinstance(node, ast.AugAssign)
            and isinstance(node.op, ast.BitXor)
            and isinstance(node.target, ast.Subscript)
            and _subscript_root(node.target) == packet
        ]
        if len(packet_writes) != 1:
            issues.append('{} Vault mesh packet is not live-rewritten'.format(label))
            continue
        packet_seed_inputs = _load_names(packet_writes[0].value)
        loop_node_ids = {id(node) for node in _scope_nodes(packet_loop)}
        seed_candidates = [
            assignment for assignment in scoped
            if id(assignment) not in loop_node_ids
            and isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and assignment.targets[0].id in packet_seed_inputs
        ]
        if len(seed_candidates) != 1:
            issues.append('{} Vault mesh packet lacks one pre-loop stream seed'.format(label))
            continue
        packet_seed = seed_candidates[0].targets[0].id

        packet_proof_inputs = _load_names(seed_candidates[0].value)
        packet_proof_candidates = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and assignment.targets[0].id in packet_proof_inputs
            and proof in _expanded_dependencies(assignment.value, graph)
            and expected_proof in _expanded_dependencies(assignment.value, graph)
        ]
        if len(packet_proof_candidates) != 1:
            issues.append('{} Vault mesh packet does not bind supplied and expected proofs'.format(
                label,
            ))
            continue
        packet_proof = packet_proof_candidates[0].targets[0].id
        if not {proof, expected_proof}.issubset(
            _load_names(packet_proof_candidates[0].value)
        ):
            issues.append('{} Vault mesh packet proof has no direct dual-proof closure'.format(
                label,
            ))
            continue
        packet_seed_dependencies = _expanded_dependencies(
            seed_candidates[0].value, graph,
        )
        required_packet_inputs = {
            proof, phase, epoch, *canonical_names,
        }
        if not required_packet_inputs.issubset(packet_seed_dependencies):
            issues.append('{} Vault mesh packet seed is detached from proof/state/public inputs'.format(
                label,
            ))
            continue
        if required_drifts and any(
            drift not in packet_seed_dependencies for drift in required_drifts
        ):
            issues.append('{} Vault mesh packet seed is detached from integrity drift'.format(
                label,
            ))
            continue
        seed_rewrites = [
            assignment for assignment in _scope_nodes(packet_loop)
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and assignment.targets[0].id == packet_seed
            and packet_seed in _load_names(assignment.value)
        ]
        if len(seed_rewrites) != 1:
            issues.append('{} Vault mesh packet stream does not ratchet its seed'.format(label))
            continue

        shapes.append(_ModuleVaultMeshShape(
            function=function,
            route_call=route_call,
            route_table=route_table,
            route=route,
            phase=phase,
            epoch=epoch,
            value=value,
            packet=packet,
            packet_seed=packet_seed,
            packet_proof=packet_proof,
            expected_proof=expected_proof,
            entry_material_tables=(
                entry_material_candidates[0][1],
                entry_material_candidates[1][1],
            ),
            proof=proof,
            records=records,
            epochs=epochs,
            codebooks=(codebooks[0], codebooks[1]),
            turn_table=turn_table,
            next_turn=next_turn,
            facades=tuple(route_items),
            state_tables=state_tables,
            lock=lock,
            route_assignment=route_assignment,
            commit_assignments=tuple(commit_assignments),
        ))

    if shapes:
        routed_facades = {facade for shape in shapes for facade in shape.facades}
        if facade_names.difference(routed_facades):
            issues.append('Vault mesh leaves transaction facades outside a dynamic route')
        if routed_facades.difference(facade_names):
            issues.append('Vault mesh route references an unknown transaction facade')
    return shapes, issues

def _module_vault_mesh_shapes(
    tree: ast.AST,
    transaction_shapes: Sequence[_ModuleVaultTransactionShape],
    drift_names: Iterable[str] = (),
) -> Tuple[List[_ModuleVaultMeshShape], List[str]]:
    drift_key = tuple(drift_names)
    facade_key = tuple(sorted(shape.function.name for shape in transaction_shapes))
    return _cached_audit_shape(
        ('module-vault-meshes', id(tree), facade_key, drift_key),
        lambda: _module_vault_mesh_shapes_uncached(
            tree, transaction_shapes, drift_key,
        ),
    )

def _module_vault_mesh_entry_facade_shapes_uncached(
    tree: ast.AST,
    meshes: Sequence[_ModuleVaultMeshShape],
    drift_names: Iterable[str] = (),
) -> Tuple[List[_ModuleVaultMeshEntryFacadeShape], List[str]]:

    if not isinstance(tree, ast.Module) or not meshes:
        return [], []
    mesh_by_name = {shape.function.name: shape for shape in meshes}
    lock_names = _module_rlock_names(tree)
    required_drifts = tuple(drift_names)
    shapes: List[_ModuleVaultMeshEntryFacadeShape] = []
    issues: List[str] = []

    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        if (
            not 3 <= len(function.args.args) <= 5
            or function.args.vararg is not None
            or function.args.kwarg is not None
        ):
            continue
        scoped = _scope_nodes(function)
        core_calls = [
            node for node in scoped
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in mesh_by_name
        ]
        if not core_calls:
            continue
        label = _function_label(function)
        if len(core_calls) != 1:
            issues.append('{} Vault mesh entry facade has {} core calls'.format(
                label, len(core_calls),
            ))
            continue
        core_call = core_calls[0]
        if len(core_call.args) != 4 or core_call.keywords:
            issues.append('{} Vault mesh entry facade lacks one proof-bound core call'.format(
                label,
            ))
            continue
        if not all(isinstance(argument, ast.Name) for argument in core_call.args):
            issues.append('{} Vault mesh entry facade core call has non-local arguments'.format(
                label,
            ))
            continue
        public_args = tuple(argument.arg for argument in function.args.args)
        canonical_args = tuple(argument.id for argument in core_call.args[:3])
        proof = core_call.args[3].id
        if (
            len(set(canonical_args)) != 3
            or not set(canonical_args).issubset(public_args)
            or proof in public_args
        ):
            issues.append('{} Vault mesh entry facade has no canonical public triplet/proof split'.format(
                label,
            ))
            continue
        mesh = mesh_by_name[core_call.func.id]

        active_locks = [
            node for node in scoped
            if isinstance(node, ast.With)
            and node.items
            and isinstance(node.items[0].context_expr, ast.Name)
            and node.items[0].context_expr.id in lock_names
            and any(child is core_call for child in _scope_nodes(node))
        ]
        if len(active_locks) != 1:
            issues.append('{} Vault mesh entry facade lacks one locked packet transaction'.format(
                label,
            ))
            continue
        lock = active_locks[0].items[0].context_expr.id
        graph = _assignment_graph(function)

        def direct_assignments_from(table: str) -> List[ast.Assign]:
            return [
                assignment for assignment in scoped
                if isinstance(assignment, ast.Assign)
                and len(assignment.targets) == 1
                and isinstance(assignment.targets[0], ast.Name)
                and any(
                    isinstance(access, ast.Subscript)
                    and _subscript_root(access) == table
                    for access in _scope_nodes(assignment.value)
                )
            ]

        epoch_candidates = direct_assignments_from(mesh.epochs)
        if len(epoch_candidates) != 1:
            issues.append('{} Vault mesh entry facade lacks one epoch snapshot'.format(label))
            continue
        epoch = epoch_candidates[0].targets[0].id
        phase_candidates = [
            assignment for assignment in direct_assignments_from(mesh.records)
            if mesh.epochs in _expanded_dependencies(assignment.value, graph)
            and set(mesh.codebooks).issubset(
                _expanded_dependencies(assignment.value, graph)
            )
        ]
        if len(phase_candidates) != 1:
            issues.append('{} Vault mesh entry facade lacks one live phase snapshot'.format(label))
            continue
        phase = phase_candidates[0].targets[0].id

        proof_assignments = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and assignment.targets[0].id == proof
        ]
        if len(proof_assignments) != 1:
            issues.append('{} Vault mesh entry facade lacks one proof definition'.format(label))
            continue
        proof_assignment = proof_assignments[0]
        direct_proof_inputs = _load_names(proof_assignment.value)
        proof_dependencies = _expanded_dependencies(proof_assignment.value, graph)
        required_proof_inputs = {
            *canonical_args, phase, epoch, *mesh.codebooks,
        }
        if not required_proof_inputs.issubset(proof_dependencies):
            issues.append('{} Vault mesh entry proof is detached from public/phase/epoch/codebook inputs'.format(
                label,
            ))
            continue

        local_proof_inputs = direct_proof_inputs.difference(
            set(canonical_args) | {phase, epoch, *mesh.codebooks},
        )
        local_definitions = {
            target.id
            for assignment in scoped
            if isinstance(assignment, ast.Assign)
            for target in assignment.targets
            if isinstance(target, ast.Name)
        }
        if len(local_proof_inputs.intersection(local_definitions)) < 3:
            issues.append('{} Vault mesh entry proof lacks receipt/route/drift inputs'.format(
                label,
            ))
            continue
        if required_drifts and any(
            drift not in proof_dependencies for drift in required_drifts
        ):
            issues.append('{} Vault mesh entry proof is detached from integrity drift'.format(
                label,
            ))
            continue

        packet_assignments = [
            assignment for assignment in scoped
            if isinstance(assignment, ast.Assign)
            and assignment.value is core_call
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
        ]
        if len(packet_assignments) != 1:
            issues.append('{} Vault mesh entry facade does not retain one core packet'.format(label))
            continue
        packet = packet_assignments[0].targets[0].id

        packet_loop = [
            node for node in scoped
            if isinstance(node, ast.While)
            and any(
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == 'len'
                and len(call.args) == 1
                and isinstance(call.args[0], ast.Name)
                and call.args[0].id == packet
                for call in _scope_nodes(node.test)
            )
        ]
        if len(packet_loop) != 1:
            issues.append('{} Vault mesh entry facade lacks one packet loop'.format(label))
            continue
        loop = packet_loop[0]
        packet_writes = [
            node for node in _scope_nodes(loop)
            if isinstance(node, ast.AugAssign)
            and isinstance(node.op, ast.BitXor)
            and isinstance(node.target, ast.Subscript)
            and _subscript_root(node.target) == packet
        ]
        if len(packet_writes) != 1:
            issues.append('{} Vault mesh entry packet is not live-rewritten'.format(label))
            continue
        seed_input_names = _load_names(packet_writes[0].value)
        loop_node_ids = {id(node) for node in _scope_nodes(loop)}
        seed_candidates = [
            assignment for assignment in scoped
            if id(assignment) not in loop_node_ids
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and assignment.targets[0].id in seed_input_names
        ]
        if len(seed_candidates) != 1:
            issues.append('{} Vault mesh entry packet lacks one proof/phase/epoch seed'.format(
                label,
            ))
            continue
        packet_seed = seed_candidates[0].targets[0].id
        packet_seed_dependencies = _expanded_dependencies(
            seed_candidates[0].value, graph,
        )
        if not {
            proof, phase, epoch, *canonical_args,
        }.issubset(packet_seed_dependencies):
            issues.append('{} Vault mesh entry packet seed is detached from proof/state/public inputs'.format(
                label,
            ))
            continue
        if required_drifts and any(
            drift not in packet_seed_dependencies for drift in required_drifts
        ):
            issues.append('{} Vault mesh entry packet seed is detached from integrity drift'.format(
                label,
            ))
            continue
        if packet_seed not in _load_names(packet_writes[0].value):
            issues.append('{} Vault mesh entry packet rewrite is detached from its seed'.format(
                label,
            ))
            continue
        seed_rewrites = [
            assignment for assignment in _scope_nodes(loop)
            if isinstance(assignment, ast.Assign)
            and len(assignment.targets) == 1
            and isinstance(assignment.targets[0], ast.Name)
            and assignment.targets[0].id == packet_seed
            and packet_seed in _load_names(assignment.value)
        ]
        if len(seed_rewrites) != 1:
            issues.append('{} Vault mesh entry packet stream does not ratchet its seed'.format(
                label,
            ))
            continue

        return_nodes = [node for node in scoped if isinstance(node, ast.Return)]
        decoded = False
        for node in return_nodes:
            value = node.value
            if not (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and value.func.attr == 'decode'
                and isinstance(value.func.value, ast.Call)
                and isinstance(value.func.value.func, ast.Name)
                and value.func.value.func.id == 'bytes'
                and len(value.func.value.args) == 1
                and isinstance(value.func.value.args[0], ast.Name)
                and value.func.value.args[0].id == packet
            ):
                continue
            decoded = True
            break
        if not decoded:
            issues.append('{} Vault mesh entry facade does not decode its unwrapped packet'.format(
                label,
            ))
            continue

        shapes.append(_ModuleVaultMeshEntryFacadeShape(
            function=function,
            core_call=core_call,
            core=core_call.func.id,
            public_args=public_args,
            canonical_args=(canonical_args[0], canonical_args[1], canonical_args[2]),
            proof=proof,
            phase=phase,
            epoch=epoch,
            packet=packet,
            packet_seed=packet_seed,
            lock=lock,
        ))
    return shapes, issues

def _module_vault_mesh_entry_facade_shapes(
    tree: ast.AST,
    meshes: Sequence[_ModuleVaultMeshShape],
    drift_names: Iterable[str] = (),
) -> Tuple[List[_ModuleVaultMeshEntryFacadeShape], List[str]]:
    mesh_key = tuple(sorted(shape.function.name for shape in meshes))
    drift_key = tuple(drift_names)
    return _cached_audit_shape(
        ('module-vault-mesh-entry-facades', id(tree), mesh_key, drift_key),
        lambda: _module_vault_mesh_entry_facade_shapes_uncached(
            tree, meshes, drift_key,
        ),
    )

def _check_module_vault_meshes(
    tree: ast.AST,
    result: AuditResult,
    transaction_shapes: Sequence[_ModuleVaultTransactionShape],
    requires_vault: bool,
    drift_names: Iterable[str] = (),
) -> List[_ModuleVaultMeshShape]:

    shapes, issues = _module_vault_mesh_shapes(
        tree, transaction_shapes, drift_names,
    )
    result.metrics.append('module-vault-meshes={}'.format(len(shapes)))
    if requires_vault and transaction_shapes and not shapes:
        result.fail('string vault: no cross-call module mesh found')
    for issue in issues:
        result.fail('string vault: ' + issue)
    if not shapes:
        return shapes

    entry_shapes, entry_issues = _module_vault_mesh_entry_facade_shapes(
        tree, shapes, drift_names,
    )
    result.metrics.append(
        'module-vault-mesh-entry-facades={}'.format(len(entry_shapes))
    )
    if transaction_shapes and not entry_shapes:
        result.fail('string vault: no callsite-owned mesh packet facade found')
    for issue in entry_issues:
        result.fail('string vault: ' + issue)

    facade_names = {shape.function.name for shape in transaction_shapes}
    route_table_names = {shape.route_table for shape in shapes}
    route_call_ids = {id(shape.route_call) for shape in shapes}
    mesh_core_names = {shape.function.name for shape in shapes}
    allowed_core_calls = {id(shape.core_call) for shape in entry_shapes}
    entry_by_name = {shape.function.name: shape for shape in entry_shapes}
    entry_call_ids = {name: [] for name in entry_by_name}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id in facade_names:
            result.fail('string vault: transaction facade bypasses its mesh router')
        elif isinstance(node.func, ast.Name) and node.func.id in mesh_core_names:
            if id(node) not in allowed_core_calls:
                result.fail('string vault: mesh core bypasses a callsite packet facade')
        elif isinstance(node.func, ast.Name) and node.func.id in entry_by_name:
            entry_call_ids[node.func.id].append(node)
            shape = entry_by_name[node.func.id]
            if len(node.args) != len(shape.public_args) or node.keywords:
                result.fail('string vault: entry facade call lacks its physical ABI')
        elif (
            isinstance(node.func, ast.Subscript)
            and _subscript_root(node.func) in route_table_names
            and id(node) not in route_call_ids
        ):
            result.fail('string vault: callable transaction table escaped its mesh router')
    for name, calls in entry_call_ids.items():
        if len(calls) != 1:
            result.fail(
                'string vault: entry facade {} has {} source callsites'.format(
                    name, len(calls),
                )
            )
    return shapes

def _generated_module_vault_mesh_len_call_ids(tree: ast.AST) -> Set[int]:

    vaults, vault_issues = _vault_shapes(tree)
    if vault_issues:
        return set()
    decoder_names = {shape.function.name for shape in vaults}
    transactions, transaction_issues = _module_vault_transaction_shapes(
        tree, decoder_names,
    )
    if transaction_issues:
        return set()
    meshes, mesh_issues = _module_vault_mesh_shapes(tree, transactions)
    if mesh_issues:
        return set()
    entries, entry_issues = _module_vault_mesh_entry_facade_shapes(tree, meshes)
    if entry_issues:
        return set()

    allowed: Set[int] = set()
    for mesh in meshes:
        graph = _assignment_graph(mesh.function)
        commit_dependencies = set()
        for assignment in mesh.commit_assignments:
            commit_dependencies.update(
                _assignment_value_dependencies(assignment, graph)
            )
        for assignment in _scope_nodes(mesh.function):
            if not isinstance(assignment, ast.Assign):
                continue
            for call in _scope_nodes(assignment.value):
                if not (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)
                    and call.func.id == 'len'
                    and len(call.args) == 1
                    and not call.keywords
                    and isinstance(call.args[0], ast.Name)
                    and call.args[0].id == mesh.value
                ):
                    continue
                if assignment in mesh.commit_assignments:
                    allowed.add(id(call))
                    continue
                target_names = {
                    target.id for target in assignment.targets
                    if isinstance(target, ast.Name)
                }
                if target_names.intersection(commit_dependencies):
                    allowed.add(id(call))

        for loop in _scope_nodes(mesh.function):
            if not isinstance(loop, ast.While):
                continue
            for call in _scope_nodes(loop.test):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)
                    and call.func.id == 'len'
                    and len(call.args) == 1
                    and not call.keywords
                    and isinstance(call.args[0], ast.Name)
                    and call.args[0].id == mesh.packet
                ):
                    allowed.add(id(call))

    for entry in entries:
        for loop in _scope_nodes(entry.function):
            if not isinstance(loop, ast.While):
                continue
            for call in _scope_nodes(loop.test):
                if (
                    isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Name)
                    and call.func.id == 'len'
                    and len(call.args) == 1
                    and not call.keywords
                    and isinstance(call.args[0], ast.Name)
                    and call.args[0].id == entry.packet
                ):
                    allowed.add(id(call))
    return allowed

@dataclass
class _CapabilityTransactionShape:

    function: ast.FunctionDef
    current_binding: str
    next_binding: str
    key: str
    key_shares: Tuple[str, ...]
    tables: Tuple[str, ...]
    current_tables: Tuple[str, ...]
    rewritten_tables: Tuple[str, ...]
    turn_table: str
    vault_call: ast.Call
    vault_calls: Tuple[ast.Call, ...]

def _capability_transaction_shapes(
    tree: ast.AST,
) -> Tuple[List[_CapabilityTransactionShape], List[str]]:

    lists, _ = _module_literal_collections(tree)
    shapes: List[_CapabilityTransactionShape] = []
    issues: List[str] = []
    for function in tree.body if isinstance(tree, ast.Module) else ():
        if not isinstance(function, ast.FunctionDef):
            continue
        if function.args.vararg is None or function.args.kwarg is None:
            continue
        scoped = _scope_nodes(function)
        starred_calls = [
            node for node in scoped
            if isinstance(node, ast.Call)
            and any(isinstance(argument, ast.Starred) for argument in node.args)
        ]
        if not starred_calls:
            continue

        graph = _assignment_graph(function)
        table_accesses = {
            table: _collection_accesses(function, table)
            for table in lists
        }
        mutable_tables = tuple(
            table for table, (loads, stores) in table_accesses.items()
            if loads and stores
        )

        vault_calls = [
            node for node in scoped
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and len(node.args) == 5
            and isinstance(node.args[3], ast.Name)
            and isinstance(node.args[4], ast.Name)
        ]
        if not vault_calls:
            if mutable_tables:
                issues.append(
                    '{} capability capsule lacks a current/next Vault binding'.format(
                        _function_label(function),
                    )
                )
            continue

        vault_outputs = {}
        for assignment in scoped:
            if not isinstance(assignment, ast.Assign):
                continue
            if assignment.value not in vault_calls:
                continue
            for target in assignment.targets:
                if isinstance(target, ast.Name):
                    vault_outputs[target.id] = assignment.value

        accepted = False
        candidate_issue = None
        for vault_call in vault_calls:
            current_binding = vault_call.args[3].id
            next_binding = vault_call.args[4].id
            current_dependencies = _expanded_dependencies(
                vault_call.args[3], graph,
            )
            next_dependencies = _expanded_dependencies(
                vault_call.args[4], graph,
            )
            current_tables = tuple(
                table for table in mutable_tables
                if table in current_dependencies
            )

            key_names = tuple(sorted(
                name for name in vault_outputs
                if any(
                    name in _expanded_dependencies(call.func, graph)
                    for call in starred_calls
                )
            ))
            if len(key_names) < 2:
                candidate_issue = (
                    '{} capability lookup does not require multiple Vault '
                    'key shares'.format(_function_label(function))
                )
                continue
            key_name = key_names[0]
            key_vault_calls = tuple(vault_outputs[name] for name in key_names)

            store_dependencies: Dict[str, Set[str]] = {}
            for table in mutable_tables:
                dependencies: Set[str] = set()
                for assignment in _store_assignments_for_root(function, table):
                    dependencies.update(
                        _expanded_dependencies(assignment.value, graph)
                    )
                store_dependencies[table] = dependencies
            rewritten_tables = tuple(
                table for table, dependencies in store_dependencies.items()
                if next_binding in dependencies
            )

            if len(current_tables) < 4 or len(rewritten_tables) < 4:
                candidate_issue = (
                    '{} capability descriptor lacks record/epoch/dual-codebook '
                    'read-rewrite closure'.format(_function_label(function))
                )
                continue
            if not set(current_tables).intersection(rewritten_tables):
                candidate_issue = (
                    '{} capability descriptor does not rewrite a decoded '
                    'binding table'.format(_function_label(function))
                )
                continue
            if len(set(current_tables).intersection(next_dependencies)) < 3:
                candidate_issue = (
                    '{} capability next binding is detached from current '
                    'descriptor lanes'.format(_function_label(function))
                )
                continue

            turn_table = None
            for table in mutable_tables:
                if len(lists[table].elts) != 1:
                    continue
                load_names = {
                    target.id
                    for assignment in scoped
                    if isinstance(assignment, ast.Assign)
                    and any(
                        isinstance(access, ast.Subscript)
                        and _subscript_root(access) == table
                        and isinstance(access.ctx, ast.Load)
                        for access in _scope_nodes(assignment.value)
                    )
                    for target in assignment.targets
                    if isinstance(target, ast.Name)
                }
                next_turn_names = {
                    target.id
                    for assignment in scoped
                    if isinstance(assignment, ast.Assign)
                    and load_names.intersection(
                        _expanded_dependencies(assignment.value, graph)
                    )
                    for target in assignment.targets
                    if isinstance(target, ast.Name)
                }
                if not next_turn_names:
                    continue
                selects_rewrite = any(
                    next_turn_names.intersection(_subscript_indices(target))
                    for rewrite_table in rewritten_tables
                    for assignment in _store_assignments_for_root(
                        function, rewrite_table,
                    )
                    for target in assignment.targets
                    if isinstance(target, ast.Subscript)
                )
                publishes_turn = any(
                    next_turn_names.intersection(
                        _expanded_dependencies(assignment.value, graph)
                    )
                    for assignment in _store_assignments_for_root(function, table)
                )
                if selects_rewrite and publishes_turn:
                    turn_table = table
                    break
            if turn_table is None:
                candidate_issue = (
                    '{} capability descriptor lacks a next-turn rewrite '
                    'and publish chain'.format(_function_label(function))
                )
                continue

            shapes.append(_CapabilityTransactionShape(
                function=function,
                current_binding=current_binding,
                next_binding=next_binding,
                key=key_name,
                key_shares=key_names,
                tables=mutable_tables,
                current_tables=current_tables,
                rewritten_tables=rewritten_tables,
                turn_table=turn_table,
                vault_call=vault_call,
                vault_calls=key_vault_calls,
            ))
            accepted = True
            break
        if not accepted and candidate_issue is not None:
            issues.append(candidate_issue)
    return shapes, issues

def _check_capability_transactions(
    tree: ast.AST,
    result: AuditResult,
    requires_capabilities: bool,
) -> None:
    shapes, issues = _capability_transaction_shapes(tree)
    result.metrics.append('capability-transactions={}'.format(len(shapes)))
    if requires_capabilities and not shapes:
        result.fail('capability transaction: no rolling numeric capsule found')
    for issue in issues:
        result.fail('capability transaction: ' + issue)

def _check_string_vault(
    tree: ast.AST,
    result: AuditResult,
    requires_vault: bool,
    dispatchers: Sequence['_DispatcherShape'],
) -> None:
    direct_legacy = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {'chr', 'ord'}
    ]
    if direct_legacy:
        result.fail('string vault: direct chr/ord reconstruction remains')

    shapes, issues = _vault_shapes(tree)
    if requires_vault and not shapes:
        result.fail('string vault: no context-bound byte vault found')
    for issue in issues:
        result.fail('string vault: ' + issue)
    if not shapes:
        return

    decoder_names = {shape.function.name for shape in shapes}
    drift_names = tuple(
        drift
        for _, drifts in _integrity_context_results(tree)
        for drift in drifts
    )
    transaction_shapes = _check_module_vault_transactions(
        tree, result, decoder_names, requires_vault, drift_names,
    )
    _check_module_vault_meshes(
        tree, result, transaction_shapes, requires_vault, drift_names,
    )
    bound_calls = 0
    for dispatcher in dispatchers:
        graph = _assignment_graph(dispatcher.function)
        for node in _scope_nodes(dispatcher.function):
            if (
                not isinstance(node, ast.Call)
                or not isinstance(node.func, ast.Name)
                or node.func.id not in decoder_names
            ):
                continue
            if len(node.args) < 3:
                result.fail(
                    'string vault: dispatcher call lacks a live witness argument'
                )
                continue
            dependencies = _expanded_dependencies(node.args[2], graph)
            if not {dispatcher.phase, dispatcher.selector, dispatcher.tag}.issubset(
                dependencies
            ):
                result.fail(
                    'string vault: dispatcher witness is detached from phase/selector/tag'
                )
                continue
            bound_calls += 1
    if dispatchers and any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in decoder_names
        for dispatcher in dispatchers for node in _scope_nodes(dispatcher.function)
    ) and not bound_calls:
        result.fail('string vault: no dispatcher-bound vault call found')

def _function_label(function: ast.AST) -> str:
    return getattr(function, 'name', '<function>')

@dataclass
class _DispatcherShape:

    function: ast.AST
    loop: ast.While
    tag: str
    phase: str
    selector: str
    state: str
    next_state: str
    descriptor_slot: str
    descriptor_access_slot: str
    descriptor_tables: Tuple[str, ...]
    descriptor_store_kind: str
    codebooks: Tuple[str, str]
    descriptor_turn_table: Optional[str]
    descriptor_loads: Dict[str, Set[str]]
    codebook_loads: Dict[str, Set[str]]
    choices: Set[str]
    cases: int

@dataclass
class _DataflowWitnessShape:

    dispatcher: _DispatcherShape
    table: str
    witness: str
    carrier: str

def _literal_mutable_tables(root: ast.AST) -> Dict[str, int]:

    result: Dict[str, int] = {}
    for node in _scope_nodes(root):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, (ast.List, ast.Tuple)):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                result[target.id] = max(result.get(target.id, 0), len(node.value.elts))
    return result

def _table_accesses(root: ast.AST, table: str) -> Tuple[List[ast.Subscript], List[ast.Subscript]]:
    loads: List[ast.Subscript] = []
    stores: List[ast.Subscript] = []
    for node in _scope_nodes(root):
        if not isinstance(node, ast.Subscript):
            continue
        if _subscript_root(node) != table:
            continue
        if isinstance(node.ctx, ast.Store):
            stores.append(node)
        elif isinstance(node.ctx, ast.Load):
            loads.append(node)
    return loads, stores

def _access_indices(accesses: Iterable[ast.Subscript]) -> Set[str]:
    indices: Set[str] = set()
    for access in accesses:
        indices.update(_subscript_indices(access))
    return indices

def _table_load_targets_at(root: ast.AST, table: str, index: str) -> Set[str]:
    targets: Set[str] = set()
    for node in _scope_nodes(root):
        if not isinstance(node, ast.Assign):
            continue
        if not any(
            isinstance(subscript, ast.Subscript)
            and _subscript_root(subscript) == table
            and isinstance(subscript.ctx, ast.Load)
            and index in _subscript_indices(subscript)
            for subscript in _scope_nodes(node.value)
        ):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                targets.add(target.id)
    return targets

def _assignment_graph(root: ast.AST) -> Dict[str, Set[str]]:
    graph: Dict[str, Set[str]] = {}
    for node in _scope_nodes(root):
        if isinstance(node, ast.Assign):
            dependencies = _load_names(node.value)
            for target in node.targets:
                if isinstance(target, ast.Name):
                    graph.setdefault(target.id, set()).update(dependencies)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                graph.setdefault(node.target.id, set()).update(
                    _load_names(node.value)
                )
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):

            graph.setdefault(node.target.id, set()).update(_load_names(node.value))
    return graph

def _dependency_closure(identifier: str, graph: Dict[str, Set[str]]) -> Set[str]:
    result: Set[str] = set()
    pending = list(graph.get(identifier, ()))
    while pending:
        current = pending.pop()
        if current in result or current == identifier:
            continue
        result.add(current)
        pending.extend(graph.get(current, ()))
    return result

def _expanded_dependencies(node: ast.AST, graph: Dict[str, Set[str]]) -> Set[str]:
    result = _load_names(node)
    for identifier in tuple(result):
        result.update(_dependency_closure(identifier, graph))
    return result

def _dataflow_witness_shapes(
    tree: ast.AST,
    dispatchers: Optional[Sequence[_DispatcherShape]] = None,
    required_minimum: int = 0,
) -> Tuple[List[_DataflowWitnessShape], List[str]]:

    if dispatchers is None:
        dispatchers, _, _ = _dispatch_shapes(tree)
    vault_shapes, _ = _vault_shapes(tree)
    vault_names = {shape.function.name for shape in vault_shapes}
    shapes: List[_DataflowWitnessShape] = []
    issues: List[str] = []

    for dispatcher in dispatchers:
        function = dispatcher.function
        label = _function_label(function)
        graph = _assignment_graph(function)
        sizes = _literal_mutable_tables(function)
        descriptor_sizes = {
            sizes[table] for table in dispatcher.descriptor_tables
            if table in sizes
        }
        excluded = set(dispatcher.descriptor_tables)
        excluded.update(dispatcher.codebooks)
        if dispatcher.descriptor_turn_table is not None:
            excluded.add(dispatcher.descriptor_turn_table)

        candidates: List[str] = []
        for table, size in sizes.items():
            if table in excluded or size not in descriptor_sizes:
                continue
            loads, stores = _table_accesses(dispatcher.loop, table)
            accesses = loads + stores
            if any(
                dispatcher.descriptor_slot in _subscript_indices(access)
                for access in accesses
            ):
                candidates.append(table)

        for table in candidates:
            loads, stores = _table_accesses(dispatcher.loop, table)
            decode_loads = [
                access for access in loads
                if dispatcher.descriptor_slot in _subscript_indices(access)
            ]
            rewrite_stores = [
                assignment for assignment in _table_store_assignments(
                    dispatcher.loop, table,
                )
                if any(
                    _target_uses_descriptor_slot(
                        target, table, dispatcher.descriptor_slot,
                    )
                    for target in assignment.targets
                )
            ]
            decode_targets = _table_load_targets_at(
                dispatcher.loop, table, dispatcher.descriptor_slot,
            )
            if not decode_loads or dispatcher.next_state not in decode_targets:
                issues.append(
                    '{} dataflow witness table does not feed the decoded successor'.format(
                        label,
                    )
                )
                continue
            if not rewrite_stores:
                issues.append(
                    '{} dataflow witness table is not rewritten at the descriptor slot'.format(
                        label,
                    )
                )
                continue

            witness_names = {
                store.value.id for store in rewrite_stores
                if isinstance(store.value, ast.Name)
            }
            if len(witness_names) != 1:
                issues.append(
                    '{} dataflow witness rewrite lacks one live rolling value'.format(
                        label,
                    )
                )
                continue
            witness = next(iter(witness_names))

            carrier_names: Set[str] = set()
            for update in _assignment_targets(function, witness):
                for dependency in _load_names(update.value) - {witness}:

                    if any(
                        any(
                            isinstance(target, ast.Name)
                            and target.id != dependency
                            and dependency in _expanded_dependencies(
                                assignment.value, graph,
                            )
                            for target in assignment.targets
                        )
                        for assignment in _scope_nodes(function)
                        if isinstance(assignment, ast.Assign)
                    ):
                        carrier_names.add(dependency)
            if not carrier_names:
                issues.append(
                    '{} dataflow witness is detached from a live business carrier'.format(
                        label,
                    )
                )
                continue
            carrier = sorted(carrier_names)[0]

            descriptor_rewrites = [
                assignment
                for descriptor_table in dispatcher.descriptor_tables
                for assignment in _table_store_assignments(
                    dispatcher.loop, descriptor_table,
                )
                if any(
                    _target_uses_descriptor_slot(
                        target, descriptor_table, dispatcher.descriptor_slot,
                    )
                    for target in assignment.targets
                )
            ]
            if not any(
                witness in _expanded_dependencies(assignment.value, graph)
                for assignment in descriptor_rewrites
            ):
                issues.append(
                    '{} dataflow witness does not feed descriptor rewrite'.format(label)
                )
                continue

            vault_calls = [
                node for node in _scope_nodes(function)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in vault_names
            ]
            if vault_calls and not any(
                len(call.args) >= 3
                and witness in _expanded_dependencies(call.args[2], graph)
                for call in vault_calls
            ):
                issues.append(
                    '{} dataflow witness does not bind a vault call'.format(label)
                )
                continue

            shapes.append(_DataflowWitnessShape(
                dispatcher=dispatcher,
                table=table,
                witness=witness,
                carrier=carrier,
            ))

    if len(shapes) < required_minimum:
        issues.append(
            'dataflow witness: {} live shape(s), expected at least {}'.format(
                len(shapes), required_minimum,
            )
        )
    return shapes, issues

def _name_target(node: ast.Assign) -> Optional[str]:
    if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        return node.targets[0].id
    return None

def _exit_lanes(loop: ast.While) -> Tuple[Optional[str], Optional[str]]:
    test = loop.test
    if (
        not isinstance(test, ast.Compare)
        or len(test.ops) != 1
        or not isinstance(test.ops[0], ast.NotEq)
        or len(test.comparators) != 1
    ):
        return None, None
    left, right = test.left, test.comparators[0]
    if isinstance(right, ast.Name) and not isinstance(left, ast.Name):
        left, right = right, left
    if not isinstance(left, ast.Name):
        return None, None
    phase_names = sorted(_load_names(right) - {left.id})
    if len(phase_names) != 1:
        return left.id, None
    return left.id, phase_names[0]

def _same_sized_table_group(
    tables: Iterable[str], sizes: Dict[str, int], minimum: int,
) -> List[str]:
    groups: Dict[int, List[str]] = {}
    for table in tables:
        groups.setdefault(sizes[table], []).append(table)
    candidates = [group for group in groups.values() if len(group) >= minimum]
    if not candidates:
        return []
    return max(candidates, key=lambda group: (len(group), sizes[group[0]]))

def _structural_dispatcher(
    function: ast.AST, loop: ast.While, tables: Dict[str, int],
) -> Tuple[Optional[_DispatcherShape], List[str]]:

    label = _function_label(function)
    issues: List[str] = []
    tag, phase = _exit_lanes(loop)
    if tag is None or phase is None:
        return None, ['{} dispatcher loop lacks a tag/phase dynamic exit'.format(label)]

    live_tables: Dict[str, int] = {}
    table_indices: Dict[str, Set[str]] = {}
    for table, size in tables.items():
        loads, stores = _table_accesses(loop, table)
        if not loads or not stores:
            continue
        live_tables[table] = size
        table_indices[table] = _access_indices(loads).intersection(
            _access_indices(stores)
        )
    if len(live_tables) < 3:
        return None, ['{} dispatcher has fewer than three mutable runtime tables'.format(label)]

    by_index: Dict[str, List[str]] = {}
    for table, indices in table_indices.items():
        for index in indices:
            by_index.setdefault(index, []).append(table)
    descriptor_candidates: List[Tuple[str, Tuple[str, ...], str]] = []
    for index, indexed_tables in by_index.items():
        same_size = _same_sized_table_group(indexed_tables, live_tables, 3)
        if len(same_size) >= 3:
            descriptor_candidates.append((index, tuple(same_size[:3]), 'parallel'))

    for table in live_tables:
        loads, stores = _table_accesses(loop, table)
        nested_loads = [node for node in loads if _subscript_depth(node) >= 2]
        nested_stores = [node for node in stores if _subscript_depth(node) >= 2]
        if not nested_loads or not nested_stores:
            continue
        load_slots: Dict[str, int] = {}
        store_slots: Dict[str, int] = {}
        for node in nested_loads:
            for slot in _record_slot_names(node):
                load_slots[slot] = load_slots.get(slot, 0) + 1
        for node in nested_stores:
            for slot in _record_slot_names(node):
                store_slots[slot] = store_slots.get(slot, 0) + 1
        for slot in set(load_slots).intersection(store_slots):
            decoded_fields = _table_load_targets_at(loop, table, slot)
            if len(decoded_fields) < 3:
                continue
            kind = 'record'
            if any(
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.BinOp)
                and isinstance(node.value.op, ast.BitXor)
                and sum(
                    isinstance(child, ast.Subscript)
                    and _subscript_root(child) == table
                    and _subscript_depth(child) >= 2
                    for child in _scope_nodes(node.value)
                ) >= 2
                for node in _scope_nodes(loop)
            ):
                kind = 'xor-record'
            if any(
                isinstance(node, ast.Assign)
                and _name_target(node) == slot
                and isinstance(node.value, ast.Subscript)
                and _subscript_root(node.value) != table
                and bool(_load_names(node.value.slice))
                for node in _scope_nodes(loop)
            ):
                kind = '{}-ring'.format(kind)
            descriptor_candidates.append((slot, (table,), kind))

    if not descriptor_candidates:
        return None, ['{} has no mutable edge-descriptor store'.format(label)]
    descriptor_slot, descriptor_tables, descriptor_store_kind = max(
        descriptor_candidates,
        key=lambda item: (
            2 if item[2] != 'parallel' else 1,
            len(item[1]),
            sum(live_tables[table] for table in item[1]),
        ),
    )

    remaining = [table for table in live_tables if table not in descriptor_tables]
    codebook_candidates: List[Tuple[int, str, str]] = []
    for offset, first in enumerate(remaining):
        for second in remaining[offset + 1:]:
            size = live_tables[first]
            if size != live_tables[second] or size < 64 or size & (size - 1):
                continue
            shared = table_indices[first].intersection(table_indices[second])
            if shared:
                codebook_candidates.append((size, first, second))
    if not codebook_candidates:
        return None, ['{} has no equal-sized mutable dual codebook'.format(label)]
    _, first_codebook, second_codebook = max(codebook_candidates)
    codebooks = (first_codebook, second_codebook)

    descriptor_loads = {
        table: _table_load_targets_at(loop, table, descriptor_slot)
        for table in descriptor_tables
    }
    if any(not names for names in descriptor_loads.values()):
        issues.append('{} descriptor tables are not decoded through their shared slot'.format(label))
    if descriptor_store_kind != 'parallel' and any(
        len(names) < 3 for names in descriptor_loads.values()
    ):
        issues.append('{} record descriptor does not recover payload/mask/context'.format(label))

    graph = _assignment_graph(loop)
    decode_candidates: Dict[str, int] = {}
    for node in _scope_nodes(loop):
        if not isinstance(node, ast.Assign):
            continue
        target = _name_target(node)
        if target is None:
            continue
        dependencies = _load_names(node.value)
        if all(dependencies.intersection(descriptor_loads[table]) for table in descriptor_tables):
            decode_candidates[target] = decode_candidates.get(target, 0) + 1
    if not decode_candidates:
        return None, issues + [
            '{} descriptor payload/mask/context do not feed a next-state decode'.format(label)
        ]
    next_state = max(decode_candidates, key=decode_candidates.get)

    tag_assignments = _assignment_targets(loop, tag)
    selector_candidates: Dict[str, int] = {}
    for assignment in tag_assignments:
        for identifier in _load_names(assignment.value) - {phase}:
            if identifier in graph:
                selector_candidates[identifier] = selector_candidates.get(identifier, 0) + 1
    if not selector_candidates:
        return None, issues + ['{} keyed tag is not refreshed from a selector'.format(label)]
    selector = max(selector_candidates, key=selector_candidates.get)

    selector_inputs: Set[str] = set()
    for assignment in _assignment_targets(loop, selector):
        selector_inputs.update(_load_names(assignment.value))
    state_candidates = [
        identifier for identifier in selector_inputs - {phase}
        if any(
            next_state in _load_names(assignment.value)
            and phase in _load_names(assignment.value)
            for assignment in _assignment_targets(loop, identifier)
        )
    ]
    if not state_candidates:
        return None, issues + [
            '{} decoded successor does not feed a rolling state/phase encoding'.format(label)
        ]
    state = state_candidates[0]

    case_ids, direct_cases = _dispatch_case_ids(loop.body, tag, phase)
    if len(case_ids) < 2:
        issues.append('{} dispatcher has fewer than two phase-keyed cases'.format(label))
    if len(direct_cases) != len(case_ids):
        issues.append('{} dispatcher has duplicate phase-keyed case tags'.format(label))

    codebook_loads: Dict[str, Set[str]] = {}
    for table in codebooks:
        codebook_loads[table] = _table_load_targets(loop, table)
        if not codebook_loads[table]:
            issues.append('{} codebook is not loaded inside the dispatcher'.format(label))

    choices: Set[str] = set()
    for node in _scope_nodes(loop):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.IfExp):
            continue
        target = _name_target(node)
        if target is None or isinstance(node.value.test, ast.Constant):
            continue
        body = node.value.body
        orelse = node.value.orelse
        if (
            isinstance(body, ast.Constant) and isinstance(body.value, int)
            and isinstance(orelse, ast.Constant) and isinstance(orelse.value, int)
            and {body.value, orelse.value} == {0, 1}
        ):
            choices.add(target)

    slot_closure = _dependency_closure(descriptor_slot, graph)

    if choices:
        if phase not in slot_closure:
            issues.append('{} descriptor selection is independent of the live phase'.format(label))
        for table in codebooks:
            if (
                codebook_loads[table]
                and not slot_closure.intersection(codebook_loads[table])
            ):
                issues.append('{} descriptor selection is independent of one codebook lane'.format(label))

    descriptor_turn_table: Optional[str] = None

    if min(live_tables[table] for table in codebooks) >= 256:
        turn_candidates = [
            table for table in remaining if table not in codebooks
        ]
        for table in turn_candidates:
            if live_tables[table] <= 1:
                continue
            for assignment in _scope_nodes(loop):
                if not isinstance(assignment, ast.Assign):
                    continue
                target = _name_target(assignment)
                value = assignment.value
                if (
                    target is None
                    or not isinstance(value, ast.Subscript)
                    or not isinstance(value.value, ast.Name)
                    or value.value.id != table
                    or target not in slot_closure
                ):
                    continue
                indices = _load_names(value.slice)
                if not indices:
                    continue
                for store in _table_store_assignments(loop, table):
                    matching_targets = [
                        item for item in store.targets
                        if isinstance(item, ast.Subscript)
                        and isinstance(item.value, ast.Name)
                        and item.value.id == table
                        and indices.intersection(_load_names(item.slice))
                    ]
                    if not matching_targets:
                        continue
                    dependencies = _expanded_dependencies(store.value, graph)
                    if target in dependencies and not _same_ast(
                        store.value, ast.Name(id=target, ctx=ast.Load()),
                    ):
                        descriptor_turn_table = table
                        break
                if descriptor_turn_table is not None:
                    break
            if descriptor_turn_table is not None:
                break
        if descriptor_turn_table is None:
            issues.append(
                '{} maximum-profile dispatcher lacks a mutable descriptor-turn lane'.format(label)
            )

    rewrite_dependencies: Set[str] = set()
    for table in descriptor_tables:
        stores = [
            assignment for assignment in _table_store_assignments(loop, table)
            if any(
                _target_uses_descriptor_slot(target, table, descriptor_slot)
                for target in assignment.targets
            )
        ]
        if not stores:
            issues.append('{} descriptor table is not rewritten at the decoded slot'.format(label))
            continue
        for store in stores:
            rewrite_dependencies.update(_expanded_dependencies(store.value, graph))
    if phase not in rewrite_dependencies:
        issues.append('{} descriptor rewrite is independent of the live phase'.format(label))
    for table in codebooks:
        if not rewrite_dependencies.intersection(codebook_loads[table]):
            issues.append('{} descriptor rewrite is independent of one codebook lane'.format(label))

    for choice in choices:
        if choice not in slot_closure:
            issues.append('{} branch result does not select a descriptor slot'.format(label))

    bucket_candidates: Set[str] = set()
    for node in _scope_nodes(loop):
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
            continue
        if isinstance(node.test.left, ast.Name) and node.test.left.id != tag:
            if _integer_constants(node.test.comparators[0]) if node.test.comparators else False:
                bucket_candidates.add(node.test.left.id)
    if not any(tag in _dependency_closure(name, graph) for name in bucket_candidates):
        issues.append('{} dispatcher has no hashed bucket lane derived from its tag'.format(label))

    if _name_is_deleted(function, first_codebook) or _name_is_deleted(function, second_codebook):
        issues.append('{} deletes a live codebook after initialization'.format(label))
    if isinstance(loop.test, ast.Constant) and loop.test.value is True:
        issues.append('{} dispatcher uses an unconditional while True loop'.format(label))

    return _DispatcherShape(
        function=function,
        loop=loop,
        tag=tag,
        phase=phase,
        selector=selector,
        state=state,
        next_state=next_state,
        descriptor_slot=descriptor_slot,
        descriptor_access_slot=descriptor_slot,
        descriptor_tables=descriptor_tables,
        descriptor_store_kind=descriptor_store_kind,
        codebooks=codebooks,
        descriptor_turn_table=descriptor_turn_table,
        descriptor_loads=descriptor_loads,
        codebook_loads=codebook_loads,
        choices=choices,
        cases=len(case_ids),
    ), issues

def _dispatch_shapes(tree: ast.AST) -> Tuple[List[_DispatcherShape], int, List[str]]:
    shapes: List[_DispatcherShape] = []
    nested = 0
    issues: List[str] = []
    for function in _all_nodes(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        tables = _literal_mutable_tables(function)
        candidate_loops: List[ast.While] = []
        for node in _scope_nodes(function):
            if not isinstance(node, ast.While):
                continue
            tag, phase = _exit_lanes(node)
            if tag is None or phase is None:
                continue
            touched_tables = sum(
                bool(_table_accesses(node, table)[0])
                or bool(_table_accesses(node, table)[1])
                for table in tables
            )

            if touched_tables >= 3:
                candidate_loops.append(node)
        if not candidate_loops:
            continue
        if len(candidate_loops) > 1:
            issues.append('{} has multiple mutable-table dispatcher loops'.format(
                _function_label(function)
            ))
        loop = candidate_loops[0]
        shape, local_issues = _structural_dispatcher(function, loop, tables)
        issues.extend(local_issues)
        if shape is not None:
            shapes.append(shape)
        for child in _scope_nodes(loop):
            if child is loop or not isinstance(child, ast.While):
                continue
            child_tag, child_phase = _exit_lanes(child)
            if child_tag is None or child_phase is None:
                continue
            if sum(
                bool(_table_accesses(child, table)[0])
                or bool(_table_accesses(child, table)[1])
                for table in tables
            ) >= 3:
                nested += 1
    if shapes and nested:
        issues.append('nested dispatcher(s) detected; legacy double-flattening may be enabled')
    return shapes, nested, issues

def _dispatch_metrics(tree: ast.AST) -> Tuple[int, int, int, List[str]]:

    shapes, nested, issues = _dispatch_shapes(tree)
    return len(shapes), max((shape.cases for shape in shapes), default=0), nested, issues

def _assignment_target_names(target: ast.AST) -> Set[str]:

    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        result: Set[str] = set()
        for element in target.elts:
            result.update(_assignment_target_names(element))
        return result
    if isinstance(target, ast.Starred):
        return _assignment_target_names(target.value)
    return set()

def _module_call_results(tree: ast.AST) -> Dict[str, Set[str]]:

    results: Dict[str, Set[str]] = {}
    if not isinstance(tree, ast.Module):
        return results
    for statement in tree.body:
        call: Optional[ast.Call] = None
        targets: Sequence[ast.expr] = ()
        if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            call = statement.value
        elif isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Call):
            call = statement.value
            targets = statement.targets
        elif isinstance(statement, ast.AnnAssign) and isinstance(statement.value, ast.Call):
            call = statement.value
            targets = (statement.target,)
        if call is None or not isinstance(call.func, ast.Name):
            continue
        destinations = results.setdefault(call.func.id, set())
        for target in targets:
            destinations.update(_assignment_target_names(target))
    return results

def _sealed_marshal_capsule_issues(tree: ast.AST) -> List[str]:

    bindings = _code_object_binding_shapes(tree)
    calls = _module_call_results(tree)
    seals = {
        target
        for binding in bindings
        for target in calls.get(binding.name, ())
    }
    if not seals:
        return ['marshal capsule: active outer seal assignment is missing']
    if not isinstance(tree, ast.Module):
        return ['marshal capsule: wrapper is not a module']

    graph = _assignment_graph(tree)
    marshal_loads = False
    decompression = False
    capsule_loops: List[ast.For] = []
    for statement in tree.body:
        if isinstance(statement, ast.For) and (
            isinstance(statement.iter, ast.Call)
            and isinstance(statement.iter.func, ast.Name)
            and statement.iter.func.id == 'enumerate'
        ):
            capsule_loops.append(statement)
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr == 'loads':
                marshal_loads = True
            elif node.func.attr == 'decompress':
                decompression = True

    keyed_capsule_loop = False
    for loop in capsule_loops:

        for call in ast.walk(loop):
            if not (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr == 'blake2s'
            ):
                continue
            for keyword in call.keywords:
                if keyword.arg != 'key':
                    continue
                dependencies = _expanded_dependencies(keyword.value, graph)
                if seals.intersection(dependencies):
                    keyed_capsule_loop = True

    version_gate = False
    first_capsule_loop = min(
        (index for index, statement in enumerate(tree.body)
         if statement in capsule_loops),
        default=len(tree.body),
    )
    for index, statement in enumerate(tree.body):
        if index >= first_capsule_loop or not isinstance(statement, ast.If):
            continue
        test = statement.test
        if not (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.NotEq)
            and len(test.comparators) == 1
            and isinstance(test.left, ast.Subscript)
            and isinstance(test.left.value, ast.Attribute)
            and test.left.value.attr == 'version_info'
            and isinstance(test.left.slice, ast.Slice)
            and isinstance(test.left.slice.upper, ast.Constant)
            and test.left.slice.upper.value == 2
            and isinstance(test.comparators[0], ast.Tuple)
            and len(test.comparators[0].elts) == 2
            and all(
                isinstance(value, ast.Constant) and isinstance(value.value, int)
                for value in test.comparators[0].elts
            )
        ):
            continue
        if any(isinstance(node, ast.Raise) for node in ast.walk(statement)):
            version_gate = True
            break

    issues = []
    if not version_gate:
        issues.append('marshal capsule: early Python major/minor version gate is missing')
    if not capsule_loops:
        issues.append('marshal capsule: sequential descriptor loop is missing')
    if not keyed_capsule_loop:
        issues.append('marshal capsule: active seal is absent from capsule ratchet')
    if not decompression:
        issues.append('marshal capsule: compressed payload restoration is missing')
    if not marshal_loads:
        issues.append('marshal capsule: final marshal loads step is missing')
    return issues

def _code_object_binding_shapes(tree: ast.AST) -> List[ast.FunctionDef]:

    result: List[ast.FunctionDef] = []
    module_calls = _module_call_results(tree)
    required_attributes = {
        '_getframe', 'f_code', 'co_code', 'co_consts', 'blake2s',
    }
    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        attributes = {
            node.attr for node in ast.walk(function)
            if isinstance(node, ast.Attribute)
        }
        if (
            required_attributes.issubset(attributes)
            and function.name in module_calls
        ):
            result.append(function)
    return result

def _source_token_binding_shapes(tree: ast.AST) -> List[ast.FunctionDef]:

    result: List[ast.FunctionDef] = []
    module_calls = _module_call_results(tree)
    required_attributes = {
        'open', 'generate_tokens', 'tok_name', 'COMMENT', 'NL', 'blake2s',
    }
    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        attributes = {
            node.attr for node in ast.walk(function)
            if isinstance(node, ast.Attribute)
        }
        has_source_lookup = any(
            isinstance(node, ast.Constant) and node.value == '__file__'
            for node in ast.walk(function)
        )
        has_failure = any(isinstance(node, ast.Raise) for node in ast.walk(function))
        if (
            required_attributes.issubset(attributes)
            and has_source_lookup
            and has_failure
            and function.name in module_calls
        ):
            result.append(function)
    return result

def _integrity_binding_shapes(tree: ast.AST) -> List[ast.FunctionDef]:

    return _code_object_binding_shapes(tree) + _source_token_binding_shapes(tree)

def _ordered_assignment_target_names(target: ast.AST) -> List[str]:

    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        result: List[str] = []
        for element in target.elts:
            result.extend(_ordered_assignment_target_names(element))
        return result
    if isinstance(target, ast.Starred):
        return _ordered_assignment_target_names(target.value)
    return []

def _integrity_context_results(tree: ast.AST) -> List[Tuple[str, Tuple[str, ...]]]:

    binding_names = {binding.name for binding in _integrity_binding_shapes(tree)}
    if not isinstance(tree, ast.Module):
        return []
    result: List[Tuple[str, Tuple[str, ...]]] = []
    for statement in tree.body:
        if not (
            isinstance(statement, ast.Assign)
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and statement.value.func.id in binding_names
            and statement.targets
        ):
            continue
        names = _ordered_assignment_target_names(statement.targets[0])
        if names:
            result.append((names[0], tuple(names[1:])))
    return result

def _capability_drift_consumed(tree: ast.AST, drift: str) -> bool:

    for function in tree.body if isinstance(tree, ast.Module) else ():
        if not isinstance(function, ast.FunctionDef):
            continue

        if function.args.vararg is None or function.args.kwarg is None:
            continue
        graph = _assignment_graph(function)
        has_direct_call = any(
            isinstance(node, ast.Call)
            and any(isinstance(arg, ast.Starred) for arg in node.args)
            for node in _scope_nodes(function)
        )
        if not has_direct_call:
            continue
        for node in _scope_nodes(function):
            if not isinstance(node, ast.Subscript):
                continue
            if drift in _expanded_dependencies(node.slice, graph):
                return True
    return False

def _guard_drift_consumed(tree: ast.AST, drift: str) -> bool:

    if not isinstance(tree, ast.Module):
        return False
    graph = _assignment_graph(tree)
    for statement in tree.body:
        if not isinstance(statement, ast.Assign):
            continue
        if not isinstance(statement.value, ast.Subscript):
            continue
        if drift not in _expanded_dependencies(statement.value.slice, graph):
            continue
        target_names = {
            target.id for target in statement.targets if isinstance(target, ast.Name)
        }
        if not target_names:
            continue
        if any(
            isinstance(loop, ast.While)
            and target_names.intersection(_load_names(loop.test))
            for loop in tree.body
        ):
            return True
    return False

def _seal_as_key_issues(
    tree: ast.AST,
    dispatchers: Optional[Sequence['_DispatcherShape']] = None,
) -> List[str]:

    contexts = _integrity_context_results(tree)
    seals = {seal for seal, _ in contexts}
    if not seals:
        return ['integrity: normalized binder result is not assigned as an active module seal']

    if dispatchers is None:
        dispatchers, _, _ = _dispatch_shapes(tree)
    vaults, _ = _vault_shapes(tree)
    issues: List[str] = []
    for seal in sorted(seals):

        vault_links = []
        for vault in vaults:
            vault_decode = False
            vault_rewrite = False
            graph = _assignment_graph(vault.function)
            for append in _append_calls(vault.function):
                if (
                    isinstance(append.func.value, ast.Name)
                    and append.func.value.id == vault.fields
                    and append.args
                    and seal in _expanded_dependencies(append.args[0], graph)
                ):
                    vault_decode = True
            for store in _store_assignments_for_root(
                vault.function, vault.descriptor_bundle,
            ):
                if seal in _assignment_value_dependencies(store, graph):
                    vault_rewrite = True
            vault_links.append((vault.function.name, vault_decode, vault_rewrite))

        cff_links = []
        for dispatcher in dispatchers:
            cff_decode = False
            cff_rewrite = False
            graph = _assignment_graph(dispatcher.function)
            for assignment in _scope_nodes(dispatcher.loop):
                if not isinstance(assignment, ast.Assign):
                    continue
                if any(
                    isinstance(target, ast.Name)
                    and target.id == dispatcher.next_state
                    for target in assignment.targets
                ) and seal in _assignment_value_dependencies(assignment, graph):
                    cff_decode = True
                if not any(
                    _target_uses_descriptor_slot(
                        target, table, dispatcher.descriptor_slot,
                    )
                    for target in assignment.targets
                    for table in dispatcher.descriptor_tables
                ):
                    continue
                if seal in _assignment_value_dependencies(assignment, graph):
                    cff_rewrite = True
            cff_links.append((dispatcher.function.name, cff_decode, cff_rewrite))

        if not vault_links:
            issues.append('integrity: active seal {} has no Vault descriptor program'.format(seal))
        for function_name, vault_decode, vault_rewrite in vault_links:
            if not vault_decode:
                issues.append(
                    'integrity: active seal {} is absent from Vault descriptor decode in {}'.format(
                        seal, function_name,
                    )
                )
            if not vault_rewrite:
                issues.append(
                    'integrity: active seal {} is absent from Vault descriptor rewrite in {}'.format(
                        seal, function_name,
                    )
                )
        if not cff_links:
            issues.append('integrity: active seal {} has no CFF descriptor program'.format(seal))
        for function_name, cff_decode, cff_rewrite in cff_links:
            if not cff_decode:
                issues.append(
                    'integrity: active seal {} is absent from CFF descriptor decode in {}'.format(
                        seal, function_name,
                    )
                )
            if not cff_rewrite:
                issues.append(
                    'integrity: active seal {} is absent from CFF descriptor rewrite in {}'.format(
                        seal, function_name,
                    )
                )

    for _, drifts in contexts:
        for drift in drifts:
            vault_decode = False
            vault_rewrite = False
            for vault in vaults:
                graph = _assignment_graph(vault.function)
                for append in _append_calls(vault.function):
                    if (
                        isinstance(append.func.value, ast.Name)
                        and append.func.value.id == vault.fields
                        and append.args
                        and drift in _expanded_dependencies(append.args[0], graph)
                    ):
                        vault_decode = True
                for store in _store_assignments_for_root(
                    vault.function, vault.descriptor_bundle,
                ):
                    if drift in _assignment_value_dependencies(store, graph):
                        vault_rewrite = True

            cff_decode = False
            cff_rewrite = False
            for dispatcher in dispatchers:
                graph = _assignment_graph(dispatcher.function)
                for assignment in _scope_nodes(dispatcher.loop):
                    if not isinstance(assignment, ast.Assign):
                        continue
                    if (
                        any(
                            isinstance(target, ast.Name)
                            and target.id == dispatcher.next_state
                            for target in assignment.targets
                        )
                        and drift in _assignment_value_dependencies(assignment, graph)
                    ):
                        cff_decode = True
                    if not any(
                        _target_uses_descriptor_slot(
                            target, table, dispatcher.descriptor_slot,
                        )
                        for target in assignment.targets
                        for table in dispatcher.descriptor_tables
                    ):
                        continue
                    if drift in _assignment_value_dependencies(assignment, graph):
                        cff_rewrite = True

            if not vault_decode:
                issues.append('integrity: drift {} is absent from Vault descriptor decode'.format(drift))
            if not vault_rewrite:
                issues.append('integrity: drift {} is absent from Vault descriptor rewrite'.format(drift))
            if not cff_decode:
                issues.append('integrity: drift {} is absent from CFF descriptor decode'.format(drift))
            if not cff_rewrite:
                issues.append('integrity: drift {} is absent from CFF descriptor rewrite'.format(drift))
            if not (
                _capability_drift_consumed(tree, drift)
                or _guard_drift_consumed(tree, drift)
            ):
                issues.append(
                    'integrity: drift {} is absent from capability/guard routing'.format(
                        drift,
                    )
                )
    return issues

def _legacy_source_slot_binding(tree: ast.AST) -> bool:

    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef):
            continue
        attributes = {
            node.attr for node in ast.walk(function)
            if isinstance(node, ast.Attribute)
        }
        reads_source = any(
            (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == 'open'
                and any(
                    isinstance(child, ast.Name) and child.id == '__file__'
                    for child in ast.walk(node)
                )
            )
            or (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {'read_text', 'read_bytes'}
                and any(
                    isinstance(child, ast.Name) and child.id == '__file__'
                    for child in ast.walk(node)
                )
            )
            for node in ast.walk(function)
        )
        if reads_source and {'blake2s', 'sha256', 'sha512', 'md5'}.intersection(attributes):
            return True
    return False

def _check_normal_source_integrity(
    tree: ast.AST,
    result: AuditResult,
    dispatchers: Sequence['_DispatcherShape'],
) -> None:
    bindings = _source_token_binding_shapes(tree)
    result.metrics.append('source-token-bindings={}'.format(len(bindings)))
    if not bindings:
        result.fail('integrity: no portable source-token binding found')
    seal_issues = _seal_as_key_issues(tree, dispatchers)
    result.metrics.append('active-seal-issues={}'.format(len(seal_issues)))
    for issue in seal_issues:
        result.fail(issue)

def _secret_verifier_shape_issues(tree: ast.AST) -> List[str]:

    issues: List[str] = []
    functions = [
        node for node in _all_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    verifier_functions = []
    for function in functions:
        scrypt_assignments = [
            node for node in _all_nodes(function)
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute)
                and node.value.func.attr == 'scrypt'
            )
        ]
        compare_calls = [
            node for node in _all_nodes(function)
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == 'compare_digest'
            )
        ]
        if scrypt_assignments and compare_calls:
            material_names = {assignment.targets[0].id for assignment in scrypt_assignments}
            if any(material_names & _load_names(call) for call in compare_calls):
                verifier_functions.append(function)
    if not verifier_functions:
        issues.append(
            'local-secret verifier: scrypt material is absent or detached from compare_digest'
        )

    unseal_functions = []
    for function in functions:
        attributes = {
            node.attr for node in _all_nodes(function)
            if isinstance(node, ast.Attribute)
        }
        has_xor = any(
            isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitXor)
            for node in _all_nodes(function)
        )
        if {'blake2s', 'decode'}.issubset(attributes) and has_xor:
            unseal_functions.append(function)
    if not unseal_functions:
        issues.append(
            'local-secret verifier: no BLAKE2s/XOR byte unseal function found'
        )
    return issues

def _check_sealed_marshal_capsule(tree: ast.AST, result: AuditResult) -> None:

    bindings = _code_object_binding_shapes(tree)
    result.metrics.append('code-object-bindings={}'.format(len(bindings)))
    if not bindings:
        result.fail('integrity: no normalized code-object binding found')
    if _legacy_source_slot_binding(tree):
        result.fail('integrity: retired __file__/source-slot self-seal detected')
    capsule_issues = _sealed_marshal_capsule_issues(tree)
    result.metrics.append('sealed-marshal-capsule-issues={}'.format(
        len(capsule_issues),
    ))
    for issue in capsule_issues:
        result.fail(issue)

def _check_ast(
    source: str,
    result: AuditResult,
    input_nodes: int,
    max_nodes: int,
    max_node_growth: float,
    max_cases: int,
    needs_namespace: bool,
    indirect_builtins: Set[str],
    requires_vault: bool,
    requires_entry_fsm: bool,
    use_marshal: bool = False,
    requires_secret_verifier: bool = False,
) -> Optional[ast.AST]:
    try:
        tree = ast.parse(source)
        compile(tree, '<obfuscated>', 'exec')
    except (SyntaxError, TypeError, ValueError) as exc:
        result.fail('syntax/bytecode compilation failed: {}: {}'.format(type(exc).__name__, exc))
        return None

    global _AUDIT_SCOPE_CACHE, _AUDIT_ALL_NODES_CACHE, _AUDIT_SHAPE_CACHE
    previous_scope_cache = _AUDIT_SCOPE_CACHE
    previous_all_nodes_cache = _AUDIT_ALL_NODES_CACHE
    previous_shape_cache = _AUDIT_SHAPE_CACHE
    _AUDIT_SCOPE_CACHE = {}
    _AUDIT_ALL_NODES_CACHE = {}
    _AUDIT_SHAPE_CACHE = {}
    try:
        nodes = _node_count(tree)
        result.metrics.append('AST nodes={}'.format(nodes))
        if nodes > max_nodes:
            result.fail('AST explosion: {} nodes exceeds {}'.format(nodes, max_nodes))
        node_growth = nodes / max(1, input_nodes)
        result.metrics.append('AST growth={:.1f}x'.format(node_growth))
        if node_growth > max_node_growth:
            result.fail('AST explosion: {:.1f}x exceeds {:.1f}x'.format(node_growth, max_node_growth))

        mechanical = _mechanical_expression_counts(tree)
        result.metrics.append('mechanical=' + ', '.join(
            '{}:{}'.format(name, count) for name, count in mechanical.items()
        ))
        for name in (
            'zero multiplication', 'canceling XOR', 'neutral arithmetic',
            'modulo recomposition', 'cosmetic try',
        ):
            if mechanical[name]:
                result.fail('{} detected: {} occurrence(s)'.format(name, mechanical[name]))

        if use_marshal:

            _check_sealed_marshal_capsule(tree, result)
            return tree

        dispatcher_shapes, nested, issues = _dispatch_shapes(tree)
        dispatchers = len(dispatcher_shapes)
        cases = max((shape.cases for shape in dispatcher_shapes), default=0)
        result.metrics.append('dispatchers={}, max_cases={}, nested={}'.format(dispatchers, cases, nested))
        for issue in issues:
            result.fail('dispatcher structure: ' + issue)
        if cases > max_cases:
            result.fail('state budget exceeded: {} cases exceeds {}'.format(cases, max_cases))

        witness_shapes, witness_issues = _dataflow_witness_shapes(
            tree, dispatcher_shapes,
        )
        result.metrics.append('dataflow-witnesses={}'.format(len(witness_shapes)))
        for issue in witness_issues:
            result.fail(issue)

        _check_runtime_indirection(tree, result, needs_namespace, indirect_builtins)
        _check_capability_transactions(tree, result, bool(indirect_builtins))
        _check_module_entry_fsm(tree, result, requires_entry_fsm)
        _check_string_vault(tree, result, requires_vault, dispatcher_shapes)
        _check_normal_source_integrity(tree, result, dispatcher_shapes)
        if requires_secret_verifier:
            secret_verifier_issues = _secret_verifier_shape_issues(tree)
            result.metrics.append(
                'local-secret-verifier-issues={}'.format(
                    len(secret_verifier_issues),
                )
            )
            for issue in secret_verifier_issues:
                result.fail(issue)
        return tree
    finally:
        _AUDIT_SCOPE_CACHE = previous_scope_cache
        _AUDIT_ALL_NODES_CACHE = previous_all_nodes_cache
        _AUDIT_SHAPE_CACHE = previous_shape_cache

def _excerpt(value: str, limit: int = 240) -> str:
    rendered = repr(value)
    return rendered if len(rendered) <= limit else rendered[:limit - 3] + '...'

def _compare_execution(
    baseline: ProcessResult,
    obfuscated: ProcessResult,
    result: AuditResult,
    profile: str,
    seed: int,
) -> None:
    prefix = 'profile={} seed={}: '.format(profile, seed)
    if obfuscated.timed_out:
        result.fail(prefix + 'obfuscated program timed out')
        return
    if baseline.returncode != obfuscated.returncode:
        result.fail(prefix + 'exit code changed: {} -> {}'.format(baseline.returncode, obfuscated.returncode))
    if baseline.stdout != obfuscated.stdout:
        result.fail(prefix + 'stdout changed: {} -> {}'.format(
            _excerpt(baseline.stdout), _excerpt(obfuscated.stdout)))
    if baseline.stderr != obfuscated.stderr:
        result.fail(prefix + 'stderr changed: {} -> {}'.format(
            _excerpt(baseline.stderr), _excerpt(obfuscated.stderr)))

_PROFILE_LIMITS = {
    'adaptive': {
        'max_growth': 3000.0,
        'max_nodes': 1800000,
        'max_node_growth': 5000.0,
        'max_cases': 88,
        'obfuscate_timeout': 180.0,
    },
    'maximum': {

        'max_growth': 30000.0,
        'max_nodes': 4200000,
        'max_node_growth': 25000.0,
        'max_cases': 208,
        'obfuscate_timeout': 600.0,
    },
}

def _profile_limits(
    profile: str,
    max_growth: Optional[float],
    max_nodes: Optional[int],
    max_node_growth: Optional[float],
    max_cases: Optional[int],
) -> Tuple[float, int, float, int]:
    try:
        defaults = _PROFILE_LIMITS[profile]
    except KeyError as exc:
        raise ValueError('unknown verifier profile {!r}'.format(profile)) from exc
    return (
        float(defaults['max_growth'] if max_growth is None else max_growth),
        int(defaults['max_nodes'] if max_nodes is None else max_nodes),
        float(defaults['max_node_growth'] if max_node_growth is None else max_node_growth),
        int(defaults['max_cases'] if max_cases is None else max_cases),
    )

def _profile_obfuscate_timeout(
    profile: str,
    override: Optional[float],
) -> float:

    try:
        default = _PROFILE_LIMITS[profile]['obfuscate_timeout']
    except KeyError as exc:
        raise ValueError('unknown verifier profile {!r}'.format(profile)) from exc
    return float(default if override is None else override)

def _preflight_secret_verifier_count(
    source: str,
    seed: int,
    profile: str,
) -> int:

    transformer = LocalSecretVerifierLowering(seed=seed, profile=profile)
    tree = transformer.visit(ast.parse(source))
    ast.fix_missing_locations(tree)
    return int(transformer.stats['comparisons'])

def audit_source(
    source_path: Path,
    seeds: Iterable[int],
    run_timeout: float = 10.0,
    obfuscate_timeout: Optional[float] = None,
    max_growth: Optional[float] = None,
    max_nodes: Optional[int] = None,
    max_node_growth: Optional[float] = None,
    max_cases: Optional[int] = None,
    check_determinism: bool = True,
    profiles: Iterable[str] = ('adaptive',),
    use_marshal: bool = False,
    capabilities: Iterable[str] = (),
    lower_local_secrets: bool = False,
    stdin_text: Optional[str] = None,
) -> AuditResult:
    source_path = source_path.resolve()
    result = AuditResult(source=source_path)
    original = source_path.read_text(encoding='utf-8')
    if not original.strip():
        result.fail('input is empty')
        return result
    try:
        input_tree = ast.parse(original)
        input_nodes = _node_count(input_tree)
    except SyntaxError as exc:
        result.fail('input syntax error: {}'.format(exc))
        return result
    result.metrics.append('input AST nodes={}'.format(input_nodes))
    result.metrics.append('marshal={}'.format(use_marshal))
    result.metrics.append('lower-local-secrets={}'.format(lower_local_secrets))
    capabilities = tuple(capabilities)
    needs_namespace, indirect_builtins = _input_runtime_requirements(
        input_tree, capabilities,
    )
    requires_entry_fsm = _input_has_top_level_main_guard(input_tree)
    requires_vault = any(
        isinstance(node, ast.Constant) and isinstance(node.value, str)
        for node in ast.walk(input_tree)
    )

    baseline = _run_program(
        source_path, source_path, run_timeout, source_path.parent, stdin_text,
    )
    if baseline.timed_out:
        result.fail('original program timed out; cannot establish a semantic baseline')
        return result
    result.metrics.append('baseline={:.3f}s returncode={}'.format(baseline.elapsed, baseline.returncode))

    with tempfile.TemporaryDirectory(prefix='pyobf-audit-') as temp_dir:
        temporary = Path(temp_dir)
        for profile in profiles:
            limits = _profile_limits(
                profile, max_growth, max_nodes, max_node_growth, max_cases,
            )
            profile_growth, profile_nodes, profile_node_growth, profile_cases = limits
            profile_obfuscate_timeout = _profile_obfuscate_timeout(
                profile, obfuscate_timeout,
            )
            result.metrics.append(
                'profile={} limits growth={:.1f}x nodes={} node-growth={:.1f}x cases={} transform-timeout={:.1f}s'.format(
                    profile, profile_growth, profile_nodes,
                    profile_node_growth, profile_cases, profile_obfuscate_timeout,
                )
            )
            for seed in seeds:
                label = 'profile={} seed={}'.format(profile, seed)
                expected_secret_verifiers = 0
                if lower_local_secrets:
                    expected_secret_verifiers = _preflight_secret_verifier_count(
                        original, seed, profile,
                    )
                    result.metrics.append(
                        '{}: local-secret-verifier-preflight={}'.format(
                            label, expected_secret_verifiers,
                        )
                    )
                candidate = temporary / 'candidate-{}-{}-{}'.format(
                    profile, seed, source_path.name,
                )
                _progress('{}: starting obfuscation'.format(label))
                transformed = _run_obfuscator(
                    source_path, candidate, seed, profile,
                    profile_obfuscate_timeout, live_logs=True, use_marshal=use_marshal,
                    capabilities=capabilities,
                    lower_local_secrets=lower_local_secrets,
                )
                if transformed.timed_out:
                    result.fail('{}: transform timed out after {:.1f}s'.format(
                        label, transformed.elapsed))
                    continue
                if transformed.returncode != 0:
                    result.fail('{}: transform process failed with code {}: {}'.format(
                        label, transformed.returncode,
                        _excerpt(transformed.stderr or transformed.stdout)))
                    continue
                if not candidate.is_file():
                    result.fail('{}: transform produced no output file'.format(label))
                    continue

                try:
                    output = candidate.read_text(encoding='utf-8')
                except (OSError, UnicodeError) as exc:
                    result.fail('{}: cannot read output: {}'.format(label, exc))
                    continue
                duration = transformed.elapsed
                _progress('{}: transform finished in {:.3f}s; checking AST'.format(
                    label, duration))
                result.metrics.append('{}: obfuscate={:.3f}s bytes={}'.format(
                    label, duration, len(output.encode('utf-8'))))
                growth = len(output.encode('utf-8')) / max(
                    1, len(original.encode('utf-8')),
                )
                result.metrics.append('{}: growth={:.1f}x'.format(label, growth))
                if growth > profile_growth:
                    result.fail('{}: source explosion ({:.1f}x > {:.1f}x)'.format(
                        label, growth, profile_growth))

                _check_ast(
                    source=output,
                    result=result,
                    input_nodes=input_nodes,
                    max_nodes=profile_nodes,
                    max_node_growth=profile_node_growth,
                    max_cases=profile_cases,
                    needs_namespace=needs_namespace,
                    indirect_builtins=indirect_builtins,
                    requires_vault=requires_vault,
                    requires_entry_fsm=requires_entry_fsm,
                    use_marshal=use_marshal,
                    requires_secret_verifier=(
                        bool(expected_secret_verifiers) and not use_marshal
                    ),
                )
                if check_determinism:

                    repeated_path = candidate if use_marshal else temporary / (
                        'repeated-{}-{}-{}'.format(profile, seed, source_path.name)
                    )
                    _progress('{}: checking deterministic output'.format(label))
                    repeated_result = _run_obfuscator(
                        source_path, repeated_path, seed, profile,
                        profile_obfuscate_timeout, live_logs=False, use_marshal=use_marshal,
                        capabilities=capabilities,
                        lower_local_secrets=lower_local_secrets,
                    )
                    if repeated_result.timed_out:
                        result.fail('{}: deterministic rerun timed out'.format(label))
                    elif repeated_result.returncode != 0 or not repeated_path.is_file():
                        result.fail('{}: deterministic rerun failed: {}'.format(
                            label, _excerpt(
                                repeated_result.stderr or repeated_result.stdout,
                            )))
                    elif output != repeated_path.read_text(encoding='utf-8'):
                        result.fail('{}: deterministic output check failed'.format(label))

                _progress('{}: executing obfuscated sample'.format(label))
                observed = _run_program(
                    candidate, candidate, run_timeout, source_path.parent, stdin_text,
                )
                _compare_execution(baseline, observed, result, profile, seed)

    return result

SELF_TEST = '''
value = 1
global_total = 0

def sample(n):
    total = 0
    for i in range(n):
        if i == 2:
            continue
        if i == 7:
            break
        total += i
    else:
        total += 100
    return total

def update_global(n):
    global global_total
    while n:
        global_total += n
        n -= 1
    else:
        global_total += 10

def make_counter(start):
    total = start
    def counter(n):
        nonlocal total
        for i in range(n):
            total += i
        return total
    return counter

class Box:
    factor = 3
    def __init__(self, n):
        self.n = n
    def value(self):
        return self.n * self.factor + sample(self.n)

print(Box(5).value())
update_global(3)
print(global_total, make_counter(4)(3))
'''

WEAK_DISPATCHER_SAMPLE = '''
def weak_dispatcher():
    _fc_state_weak = 7
    _fc_key_weak = 3
    _fc_selector_weak = _fc_state_weak ^ _fc_key_weak
    _fc_tag_weak = _fc_selector_weak
    _fc_guard_weak = 0
    _fc_route_weak = 0
    _fc_noise_weak = 0
    _fc_entropy_weak = 0
    _fc_choice_weak = 0
    _fc_next_weak = 0
    _fc_ticket_weak = 0
    _fc_edge_weak = 0
    _fc_relay_weak = 0
    _fc_material_weak = list(range(256))
    while True:
        if _fc_tag_weak == 4:
            if _fc_state_weak ^ _fc_state_weak == 0:
                _fc_state_weak = 4
'''

WEAK_PHASE_DISPATCHER_SAMPLE = '''
def weak_phase_dispatcher():
    _fc_state_fake = 7
    _fc_key_fake = 3
    _fc_phase_fake = 5
    _fc_selector_fake = _fc_state_fake ^ _fc_key_fake ^ _fc_phase_fake
    _fc_tag_fake = _fc_selector_fake
    _fc_guard_fake = 0
    _fc_route_fake = 0
    _fc_noise_fake = 0
    _fc_entropy_fake = 0
    _fc_choice_fake = 0
    _fc_next_fake = 0
    _fc_ticket_fake = 0
    _fc_edge_fake = 0
    _fc_case_fake = 0
    _fc_edge_code_fake = 0
    _fc_bucket_fake = 0
    _fc_relay_fake = 0
    _fc_material_fake = list(range(256))
    _fc_schedule_fake = list(range(256))
    while _fc_tag_fake != 3:
        _fc_phase_fake = 11
        if _fc_tag_fake == 4:
            _fc_state_fake = _fc_next_fake ^ _fc_key_fake ^ _fc_phase_fake
'''

def _structural_self_test() -> Optional[str]:

    for label, source in (
        ('weak dispatcher', WEAK_DISPATCHER_SAMPLE),
        ('weak phase dispatcher', WEAK_PHASE_DISPATCHER_SAMPLE),
    ):
        shapes, _, _ = _dispatch_shapes(ast.parse(source))
        if shapes:
            return '{} was accepted as an edge-descriptor dispatcher'.format(label)
    mechanical = _mechanical_expression_counts(ast.parse(WEAK_DISPATCHER_SAMPLE))
    if mechanical['canceling XOR'] <= 0:
        return 'weak dispatcher fixture no longer exercises self-XOR detection'
    return None

def _parse_seeds(value: str) -> Sequence[int]:
    try:
        return tuple(int(part.strip()) for part in value.split(',') if part.strip())
    except ValueError as exc:
        raise argparse.ArgumentTypeError('seeds must be comma-separated integers') from exc

def _parse_profiles(value: str) -> Sequence[str]:
    profiles = tuple(part.strip().lower() for part in value.split(',') if part.strip())
    if not profiles:
        raise argparse.ArgumentTypeError('profiles must contain at least one profile')
    unknown = tuple(profile for profile in profiles if profile not in _PROFILE_LIMITS)
    if unknown:
        raise argparse.ArgumentTypeError(
            'unknown profile(s): {}; choose from {}'.format(
                ', '.join(unknown), ', '.join(sorted(_PROFILE_LIMITS)),
            )
        )
    return profiles

def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is not None:
            reconfigure(errors='backslashreplace')
    parser = argparse.ArgumentParser(description='Detect PyObfuscator crashes, semantic regressions, and explosion.')
    parser.add_argument('source', type=Path, nargs='?', help='Python source file to audit')
    parser.add_argument('--self-test', action='store_true', help='Audit an embedded control-flow corpus')
    parser.add_argument('--seeds', type=_parse_seeds, default=(1, 17, 42), help='Comma-separated random seeds')
    parser.add_argument(
        '--profiles', type=_parse_profiles, default=('adaptive',),
        help='Comma-separated CFG profiles (adaptive, maximum)',
    )
    parser.add_argument('--run-timeout', type=float, default=10.0, help='Per-program execution timeout in seconds')
    parser.add_argument(
        '--obfuscate-timeout', type=float,
        help='Per-seed transform budget override (default: adaptive 180s, maximum 600s)',
    )
    parser.add_argument('--max-growth', type=float, help='Override maximum output/source byte growth ratio')
    parser.add_argument('--max-nodes', type=int, help='Override absolute generated AST node count')
    parser.add_argument('--max-node-growth', type=float, help='Override generated/input AST node ratio')
    parser.add_argument('--max-cases', type=int, help='Override maximum dispatcher case count')
    parser.add_argument('--skip-determinism', action='store_true', help='Skip same-seed output equality check')
    parser.add_argument('--marshal', action='store_true', help='Audit sealed marshal capsule output')
    parser.add_argument(
        '--stdin-file', type=Path, metavar='FILE',
        help='Feed the same UTF-8 fixture input file to baseline and output execution',
    )
    parser.add_argument(
        '--lower-local-secrets', action='store_true',
        help='Require verifier-only lowering when the source is safely eligible',
    )
    parser.add_argument(
        '--capability', action='append', default=[], metavar='NAME',
        help='Pass a repeatable extra builtin capability to the obfuscator',
    )
    args = parser.parse_args(argv)
    if bool(args.source) == bool(args.self_test):
        parser.error('provide exactly one source path or --self-test')
    stdin_text = None
    if args.stdin_file is not None:
        try:
            stdin_text = args.stdin_file.read_text(encoding='utf-8')
        except (OSError, UnicodeError) as exc:
            parser.error('cannot read --stdin-file {}: {}'.format(args.stdin_file, exc))

    if args.self_test:
        with tempfile.TemporaryDirectory(prefix='pyobf-selftest-') as temp_dir:
            source = Path(temp_dir) / 'self_test.py'
            source.write_text(SELF_TEST, encoding='utf-8')
            audit = audit_source(
                source_path=source,
                seeds=args.seeds,
                run_timeout=args.run_timeout,
                obfuscate_timeout=args.obfuscate_timeout,
                max_growth=args.max_growth,
                max_nodes=args.max_nodes,
                max_node_growth=args.max_node_growth,
                max_cases=args.max_cases,
                check_determinism=not args.skip_determinism,
                profiles=args.profiles,
                use_marshal=args.marshal,
                capabilities=args.capability,
                lower_local_secrets=args.lower_local_secrets,
                stdin_text=stdin_text,
            )
            structural_error = _structural_self_test()
            if structural_error:
                audit.fail(structural_error)
            else:
                audit.metrics.append('weak-dispatcher rejection=self-test passed')
    else:
        audit = audit_source(
            source_path=args.source,
            seeds=args.seeds,
            run_timeout=args.run_timeout,
            obfuscate_timeout=args.obfuscate_timeout,
            max_growth=args.max_growth,
            max_nodes=args.max_nodes,
            max_node_growth=args.max_node_growth,
            max_cases=args.max_cases,
            check_determinism=not args.skip_determinism,
            profiles=args.profiles,
            use_marshal=args.marshal,
            capabilities=args.capability,
            lower_local_secrets=args.lower_local_secrets,
            stdin_text=stdin_text,
        )

    print(('PASS' if audit.passed else 'FAIL') + ': ' + str(audit.source))
    for metric in audit.metrics:
        print('  ' + metric)
    for warning in audit.warnings:
        print('  WARNING: ' + warning)
    for failure in audit.failures:
        print('  ERROR: ' + failure)
    return 0 if audit.passed else 1

if __name__ == '__main__':
    raise SystemExit(main())
