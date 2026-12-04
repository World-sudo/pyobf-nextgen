from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set

@dataclass(frozen=True)
class AuditFinding:
    category: str
    line: int
    column: int
    detail: str

def _static_string(node: ast.AST, names: Dict[str, str]) -> Optional[str]:

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_string(node.left, names)
        right = _static_string(node.right, names)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        values: List[str] = []
        for item in node.values:
            if isinstance(item, ast.Constant) and isinstance(item.value, str):
                values.append(item.value)
                continue
            if isinstance(item, ast.FormattedValue):
                value = _static_string(item.value, names)
                if value is None or item.format_spec is not None:
                    return None
                values.append(value)
                continue
            return None
        return ''.join(values)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == 'format'
    ):
        template = _static_string(node.func.value, names)
        arguments = [_static_string(argument, names) for argument in node.args]
        if template is None or any(argument is None for argument in arguments):
            return None
        if node.keywords:
            return None
        try:
            return template.format(*arguments)
        except (IndexError, KeyError, ValueError):
            return None
    return None

def _bound_static_strings(statements: Iterable[ast.stmt], base: Dict[str, str]) -> Dict[str, str]:
    names = dict(base)
    for statement in statements:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            continue
        target = statement.targets[0]
        if not isinstance(target, ast.Name):
            continue
        value = _static_string(statement.value, names)
        if value is not None:
            names[target.id] = value
        else:
            names.pop(target.id, None)
    return names

def _is_input_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == 'input'
    )

class _LexicalNodes(ast.NodeVisitor):

    def __init__(self) -> None:
        self.nodes: List[ast.AST] = []

    def generic_visit(self, node: ast.AST) -> None:
        self.nodes.append(node)
        super().generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

def _lexical_nodes(statements: Iterable[ast.stmt]) -> List[ast.AST]:
    collector = _LexicalNodes()
    for statement in statements:
        collector.visit(statement)
    return collector.nodes

def _emits_static_string(statements: Iterable[ast.stmt], names: Dict[str, str]) -> bool:
    for node in _lexical_nodes(statements):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Name) or node.func.id != 'print':
            continue
        if any(_static_string(argument, names) is not None for argument in node.args):
            return True
    return False

def _input_bound_names(statements: Iterable[ast.stmt]) -> Set[str]:

    result: Set[str] = set()
    for node in _lexical_nodes(statements):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        if not isinstance(node.targets[0], ast.Name) or not _is_input_call(node.value):
            continue
        result.add(node.targets[0].id)
    return result

def _scope_ifs(statements: Iterable[ast.stmt]) -> Iterable[ast.If]:
    for node in _lexical_nodes(statements):
        if isinstance(node, ast.If):
            yield node

class _AuditVisitor(ast.NodeVisitor):
    def __init__(self, module_strings: Dict[str, str]) -> None:
        self._module_strings = module_strings
        self.findings: List[AuditFinding] = []

    def _audit_scope(self, statements: List[ast.stmt], inherited: Dict[str, str]) -> None:
        strings = _bound_static_strings(statements, inherited)
        input_names = _input_bound_names(statements)
        for statement in _scope_ifs(statements):
            if not isinstance(statement.test, ast.Compare):
                continue
            if len(statement.test.ops) != 1 or not isinstance(statement.test.ops[0], ast.Eq):
                continue
            if len(statement.test.comparators) != 1:
                continue
            left = statement.test.left
            right = statement.test.comparators[0]
            compared = None
            if isinstance(left, ast.Name) and left.id in input_names:
                compared = _static_string(right, strings)
            elif isinstance(right, ast.Name) and right.id in input_names:
                compared = _static_string(left, strings)
            if compared is None:
                continue
            line = getattr(statement.test, 'lineno', getattr(statement, 'lineno', 0))
            column = getattr(statement.test, 'col_offset', getattr(statement, 'col_offset', 0))
            self.findings.append(AuditFinding(
                category='input-compared-to-static-string',
                line=line,
                column=column,
                detail='input result is checked against a source-evaluable string',
            ))
            if _emits_static_string(statement.body, strings):
                self.findings.append(AuditFinding(
                    category='success-branch-emits-static-string',
                    line=line,
                    column=column,
                    detail='the accepted-input branch emits a source-evaluable string',
                ))

    def visit_Module(self, node: ast.Module) -> None:
        self._audit_scope(node.body, self._module_strings)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._audit_scope(node.body, self._module_strings)
        for statement in node.body:
            self.visit(statement)

    visit_AsyncFunctionDef = visit_FunctionDef

def audit_local_secrets(source: str, filename: str = '<source>') -> List[AuditFinding]:

    del filename
    tree = ast.parse(source)
    module_strings = _bound_static_strings(tree.body, {})
    visitor = _AuditVisitor(module_strings)
    visitor.visit(tree)

    unique = {(item.category, item.line, item.column, item.detail): item for item in visitor.findings}
    return sorted(unique.values(), key=lambda item: (item.line, item.column, item.category))
