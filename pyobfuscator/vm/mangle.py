"""Per-build renaming and comment removal for the emitted runtime.

The runtime an artifact carries is *source code*, and until now that source was the same
in every build: the same function names, the same comments, the same docstrings
explaining what each layer does and why.  One reading of one artifact therefore taught a
reader the design of every artifact ever produced, and a search for ``_vm_dispatch`` or
``_vm_unseal`` found the interesting parts immediately.

Two changes remove that:

* comments and docstrings are dropped from the emitted module -- they are notes for
  whoever maintains the *builder*, and the builder's templates keep them;
* every identifier the runtime binds is renamed per build from a seeded map, so the
  dispatch loop, the loader, the frame protocol and the helper layer have no stable
  spelling to search for.

Only the names the runtime ABI *declares* are kept (see
``runtime_abi.ABI_CONSTANT_NAMES``): they are the interface a second interpreter consumes
and the conformance checker reads them by name.

The pass is a syntax-tree rewrite rather than a text substitution, because the things
that must *not* be renamed are exactly the things a text substitution cannot tell apart:

* attribute names (``x.foo``) and every string -- the payload's keys, the
  ``__pyobf_*`` re-export names and the ``vm_*`` trampoline slots are looked up by
  value, not by binding;
* keyword arguments passed to code the runtime does not own, which is why a keyword is
  only renamed when the callee is the module's own -- anything reached through an
  imported module keeps its spelling;
* dunder names, which belong to the object protocol, and the *class-body* names that are
  their non-dunder siblings -- ``send``/``throw``/``close``/``asend``/``athrow``/
  ``aclose`` are recognised structurally by ``collections.abc``, so a class that spells
  them differently stops being a coroutine or an async generator as far as the standard
  library is concerned;
* anything that appears inside the payload, so a renamed helper can never be shadowed
  by a name the virtualized module itself defines.

The rewrite also reformats the module (one statement per line, no blank lines, no
comments), which is a free side effect of going through the tree: an artifact no longer
carries the layout of its source either.
"""

from __future__ import annotations

import ast
import keyword
import random
from typing import Dict, Iterable, Iterator, List, Sequence, Set, Tuple

from .runtime_abi import ABI_CONSTANT_NAMES

# Identifiers are drawn from this alphabet, always after a leading underscore so they
# are valid and cannot collide with a digit-led literal.  Mixed case keeps the artifact
# from looking like a renamed copy of the templates.
_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'

# Prefixes a generated name must not start with: ``_VM_``/``_vm_`` would reintroduce the
# spelling this pass exists to remove, and ``__`` is reserved for the object protocol.
_FORBIDDEN_PREFIXES = ('_VM_', '_vm_', '__')

# ``match`` statement nodes only exist from 3.10 on, and this builder runs under 3.9 as
# well.  Binding them as (possibly empty) tuples keeps one code path for both: ``isinstance``
# against ``()`` is simply always false, which is exactly the right answer there.
_MATCH_AS = getattr(ast, 'MatchAs', ())
_MATCH_STAR = getattr(ast, 'MatchStar', ())
_MATCH_MAPPING = getattr(ast, 'MatchMapping', ())

def _is_dunder(name: str) -> bool:
    return len(name) > 4 and name.startswith('__') and name.endswith('__')

def _target_names(target: ast.AST) -> Iterator[str]:
    """Every ``Name`` a single assignment target binds, including inside a tuple."""

    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            yield from _target_names(element)

def _class_attribute_names(tree: ast.AST) -> Set[str]:
    """Names bound in a class body: the class's own attribute namespace.

    These must keep their spelling even though they are ordinary identifiers.  A class
    attribute is read through attribute access, which this pass never rewrites, and --
    more importantly -- several of them are *protocol* names that the standard library
    looks up structurally rather than by inheritance: ``collections.abc.Coroutine``
    accepts a class as a coroutine exactly when it defines ``send``/``throw``/``close``/
    ``__await__``, and ``collections.abc.AsyncGenerator`` does the same for ``asend``/
    ``athrow``/``aclose``.  Renaming ``send`` to ``_q4`` left an object ``asyncio``
    rejected with "a coroutine was expected", which is exactly the failure this rule
    exists to prevent.  Dunders were never renamed; these are their non-dunder siblings.
    """

    names: Set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for statement in node.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.add(statement.name)
            elif isinstance(statement, ast.Assign):
                for target in statement.targets:
                    names.update(_target_names(target))
            elif isinstance(statement, ast.AnnAssign):
                names.update(_target_names(statement.target))
    return names

def _imported_modules(tree: ast.AST) -> Set[str]:
    """Names that refer to a module rather than to something the runtime defines."""

    modules: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.asname or alias.name.split('.')[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                modules.add(alias.asname or alias.name)
    return modules

def _bound_names(tree: ast.AST) -> Set[str]:
    """Every name the module binds, in any scope.

    A union across scopes is enough because the rename is a bijection on *spellings*:
    whatever a lookup resolved to before still resolves to the same binding after, as
    long as no lookup happens by string.  The one lookup that did -- the class-body
    counter -- is initialised at module level instead (see ``_vm_next_body_index``).
    """

    bound: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bound.update(node.names)
        elif isinstance(node, ast.alias):
            if node.asname:
                bound.add(node.asname)
            else:
                bound.add(node.name.split('.')[0])
        elif isinstance(node, _MATCH_AS) and node.name:
            bound.add(node.name)
        elif isinstance(node, _MATCH_STAR) and node.name:
            bound.add(node.name)
        elif isinstance(node, _MATCH_MAPPING) and node.rest:
            bound.add(node.rest)
    return bound

def _call_root(node: ast.AST) -> ast.AST:
    """The leftmost sub-expression of a call target (``a.b.c`` -> ``a``)."""

    while isinstance(node, ast.Attribute):
        node = node.value
    return node

def _protected_keywords(tree: ast.AST, bound: Set[str], modules: Set[str]) -> Set[str]:
    """Keyword names that must keep their spelling at the call site.

    A keyword is renamed only when the callee is something *this module* binds, because
    only then is the keyword a parameter this pass is also renaming.  A call through an
    imported module (``_json.dumps(..., sort_keys=True)``) and a call to a plain builtin
    (``sorted(rows, key=...)``) both go to code the runtime does not own, so their
    keywords are part of somebody else's API: renaming ``key`` there would turn a working
    sort into "unexpected keyword argument".
    """

    protected: Set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        root = _call_root(node.func)
        internal = (isinstance(root, ast.Name)
                    and root.id in bound and root.id not in modules)
        if internal:
            continue
        for keyword_node in node.keywords:
            if keyword_node.arg:
                protected.add(keyword_node.arg)
    return protected

def payload_strings(payload: object) -> Set[str]:
    """Every string the payload contains, so a generated name cannot shadow one.

    The module the VM executes shares the artifact's globals, so a virtualized module
    that defines a name equal to a renamed helper would overwrite it.  Reserving every
    string in the payload closes that off completely, including the ``__pyobf_*``
    re-export names and the constants the payload restores.
    """

    found: Set[str] = set()
    stack: List[object] = [payload]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.add(item)
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return found

class _Renamer(ast.NodeTransformer):
    """Applies one name map to every binding and reference in the tree."""

    def __init__(self, mapping: Dict[str, str]) -> None:
        self.mapping = mapping

    def _name(self, value: str) -> str:
        return self.mapping.get(value, value)

    def visit_Name(self, node: ast.Name) -> ast.AST:  # noqa: N802
        node.id = self._name(node.id)
        return node

    def visit_arg(self, node: ast.arg) -> ast.AST:  # noqa: N802
        node.arg = self._name(node.arg)
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:  # noqa: N802
        node.name = self._name(node.name)
        self.generic_visit(node)
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:  # noqa: N802
        node.name = self._name(node.name)
        self.generic_visit(node)
        return node

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:  # noqa: N802
        node.name = self._name(node.name)
        self.generic_visit(node)
        return node

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.AST:  # noqa: N802
        if node.name:
            node.name = self._name(node.name)
        self.generic_visit(node)
        return node

    def visit_Global(self, node: ast.Global) -> ast.AST:  # noqa: N802
        node.names = [self._name(name) for name in node.names]
        return node

    def visit_Nonlocal(self, node: ast.Nonlocal) -> ast.AST:  # noqa: N802
        node.names = [self._name(name) for name in node.names]
        return node

    def visit_alias(self, node: ast.alias) -> ast.AST:  # noqa: N802
        if node.asname:
            node.asname = self._name(node.asname)
        return node

    def visit_keyword(self, node: ast.keyword) -> ast.AST:  # noqa: N802
        if node.arg:
            node.arg = self._name(node.arg)
        self.generic_visit(node)
        return node

    def visit_MatchAs(self, node: ast.AST) -> ast.AST:  # noqa: N802
        if node.name:
            node.name = self._name(node.name)
        self.generic_visit(node)
        return node

    def visit_MatchStar(self, node: ast.AST) -> ast.AST:  # noqa: N802
        if node.name:
            node.name = self._name(node.name)
        return node

    def visit_MatchMapping(self, node: ast.AST) -> ast.AST:  # noqa: N802
        if node.rest:
            node.rest = self._name(node.rest)
        self.generic_visit(node)
        return node

def _strip_docstrings(tree: ast.AST) -> int:
    """Drop the first statement of every scope when it is a bare string."""

    holders = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    removed = 0
    for node in ast.walk(tree):
        if not isinstance(node, holders) or not node.body:
            continue
        first = node.body[0]
        if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)):
            node.body.pop(0)
            removed += 1
            if not node.body:
                node.body.append(ast.Pass())
    return removed

def _plan_tree(tree: ast.AST, seed: int, reserved: Iterable[str] = ()) -> Dict[str, str]:
    """The build's rename map, from an already parsed module."""

    modules = _imported_modules(tree)
    bound = _bound_names(tree)
    protected = set(ABI_CONSTANT_NAMES)
    protected.update(_class_attribute_names(tree))
    protected.update(_protected_keywords(tree, bound, modules))
    # Strings the payload holds are *not* protected from renaming -- a runtime binding may
    # well be spelled the same as one of the module's own variables (``index``, ``item``,
    # ``count``), and renaming it anyway is both safe and stronger: the new spelling is a
    # fresh name, so the two can no longer be confused at all.  They are reserved from the
    # *generated* side instead, which is the direction the collision actually hurts: the
    # module the VM executes writes into the artifact's globals, so a helper that took a
    # name the module defines would be overwritten by it.
    reserved_names = {value for value in reserved if isinstance(value, str)}

    # Every name the runtime binds is renamed, including the ``_vm_*``/``_VM_*`` spellings
    # the templates use: those are exactly the ones worth removing.  Only dunders stay,
    # because the object protocol looks them up by name.
    candidates = sorted(
        name for name in bound
        if name not in protected and not keyword.iskeyword(name) and not _is_dunder(name))

    rng = random.Random(int(seed) ^ 0x4D414E474C455F31)
    mapping: Dict[str, str] = {}
    taken: Set[str] = set(protected) | reserved_names
    for name in candidates:
        while True:
            length = rng.choice((2, 3, 3, 4))
            body = ''.join(rng.choice(_ALPHABET) for _ in range(length))
            fresh = '_' + body
            if fresh in taken or keyword.iskeyword(fresh) or _is_dunder(fresh):
                continue
            if fresh.startswith(_FORBIDDEN_PREFIXES):
                continue
            taken.add(fresh)
            break
        mapping[name] = fresh
    return mapping

def plan(source: str, seed: int, reserved: Iterable[str] = ()) -> Dict[str, str]:
    """The build's rename map: ``{original spelling: generated spelling}``.

    Deterministic in ``seed``, and a *bijection*: two different original names never
    receive the same generated name, because merging two spellings would merge two
    bindings that the module keeps apart.
    """

    return _plan_tree(ast.parse(source), seed, reserved)

def apply(source: str, mapping: Dict[str, str], *, drop_docs: bool = True) -> str:
    """Rewrite ``source`` with ``mapping`` applied and comments/docstrings removed."""

    tree = ast.parse(source)
    if drop_docs:
        _strip_docstrings(tree)
    tree = _Renamer(mapping).visit(tree)
    ast.fix_missing_locations(tree)
    return ast.unparse(tree)

def harden(source: str, seed: int, reserved: Iterable[str] = ()) -> Tuple[str, Dict[str, str]]:
    """``plan`` and ``apply`` in one pass, returning the map as well."""

    tree = ast.parse(source)
    mapping = _plan_tree(tree, seed, reserved)
    _strip_docstrings(tree)
    tree = _Renamer(mapping).visit(tree)
    ast.fix_missing_locations(tree)
    return ast.unparse(tree), mapping

def residual_names(source: str) -> List[str]:
    """Names still spelled like the runtime's own, for the evidence test to assert on."""

    tree = ast.parse(source)
    leftovers: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id.startswith(('_vm_', '_VM_')):
            leftovers.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name.startswith(('_vm_', '_VM_')):
                leftovers.add(node.name)
    return sorted(leftovers - set(ABI_CONSTANT_NAMES))
