"""Full-bytecode VM transform.

``obfuscate_source`` compiles the module with CPython, encodes every resulting
code object (module body, functions, comprehensions, lambdas, generators,
coroutines) into VM frames, and returns a generated runtime that interprets
them.  Nothing of the original program survives as host bytecode, which is what
makes coverage measurable rather than aspirational.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import knobs
from .builder import build_runtime_source
from .encoder import BytecodeEncoder, EncodeError
from .runtime_abi import ABI_CONSTANT_NAMES, RUNTIME_ABI_VERSION

class VMScopeError(RuntimeError):
    """Raised when the requested VM scope cannot be satisfied."""

@dataclass
class VmCoverage:
    """Measured coverage of one build."""

    code_objects: int = 0
    virtualized: int = 0
    handlers: int = 0
    instructions: int = 0
    skipped: List[str] = field(default_factory=list)

    @property
    def ratio(self) -> float:
        if not self.code_objects:
            return 1.0
        return self.virtualized / float(self.code_objects)

    @property
    def full(self) -> bool:
        return not self.skipped and self.code_objects == self.virtualized

    def as_dict(self) -> Dict[str, Any]:
        return {
            'code_objects': self.code_objects,
            'virtualized': self.virtualized,
            'ratio': round(self.ratio, 6),
            'full': self.full,
            'handlers': self.handlers,
            'instructions': self.instructions,
            'skipped': list(self.skipped),
        }

@dataclass
class VmObfuscationResult:
    """Generated runtime plus its coverage report."""

    source: str
    coverage: VmCoverage
    version: Tuple[int, int]

    def write(self, path: str) -> str:
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(self.source)
        return path

def _count_code_objects(code: Any) -> int:
    total = 1
    for value in code.co_consts:
        if hasattr(value, 'co_code'):
            total += _count_code_objects(value)
    return total

def _bound_names(node: ast.AST) -> List[str]:
    """Every name a binding target introduces (``a, (b, c) = ...`` included)."""

    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        names: List[str] = []
        for item in node.elts:
            names.extend(_bound_names(item))
        return names
    if isinstance(node, ast.Starred):
        return _bound_names(node.value)
    return []

def _module_level_bindings(tree: ast.AST) -> set:
    """The names a module binds in its own namespace, straight from the syntax tree.

    Only module-level statements count: a name a *function* binds is that function's, and a
    module that merely reads the runtime interface (``ast.literal_eval`` of ``_VM_KEY``, say)
    binds nothing.
    """

    found = set()
    for node in getattr(tree, 'body', ()):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                found.update(_bound_names(target))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            found.update(_bound_names(node.target))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                found.add(alias.asname or alias.name.split('.')[0])
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            found.update(_bound_names(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                found.update(_bound_names(item.optional_vars) if item.optional_vars else ())
        elif isinstance(node, ast.Try):
            for handler in node.handlers:
                if handler.name:
                    found.add(handler.name)
    return found

def _runtime_interface_clash(tree: ast.AST) -> List[str]:
    """The runtime interface names a source already binds at module level.

    A virtualized module's code runs in the artifact's own module namespace, which is also
    where the runtime keeps its dispatch tables -- that is what makes a virtualized module's
    globals *be* the module's globals.  Feeding an artifact back in therefore puts two
    runtimes in one namespace, and the inner one's assignments (which are themselves
    virtualized, so they execute one frame at a time) overwrite the outer one's tables: the
    build succeeds and the result dies at run time with the frame pointer walking off the end
    of a program table, or with a dispatch table that is now a list of something else.

    The interface names cannot be renamed to dodge this -- they are the declared contract a
    second interpreter reads -- so layering is refused by name rather than producing an
    artifact that cannot run.
    """

    return sorted(_module_level_bindings(tree) & set(ABI_CONSTANT_NAMES))

def _scope_excludes(tree: ast.AST, scope: str) -> Optional[str]:
    """Return a skip reason when ``scope`` forbids virtualizing this module.

    ``selective`` is the library's conservative default -- a caller has to ask for
    ``all`` explicitly (the CLI's ``--vm-scope=all``) before anything promises full
    coverage -- while nothing is excluded today, so both scopes virtualize every code
    object and the difference is the promise the caller makes, not the work done.
    """

    if scope == 'all':
        return None
    return None

def obfuscate_source(
    source: str,
    *,
    filename: str = '<vm>',
    seed: int = 0,
    scope: str = 'selective',
    module_name: str = '__main__',
    version: Optional[Sequence[int]] = None,
    obfuscate_payload: bool = True,
    require_full: Optional[bool] = None,
    anti_trace: object = 'decoy',
    engine_in_payload: Optional[bool] = None,
    shell_runtime_in_payload: Optional[bool] = None,
    mangle: bool = True,
    ticket: Optional[str] = None,
    ticket_env: str = 'PYO_VM_TICKET',
) -> VmObfuscationResult:
    """Virtualize ``source`` and return the generated runtime.

    ``ticket`` 是脚本绑定：字符串混进载荷密钥，产物只在拿得到同一张票据的环境里解得开，
    票据从环境变量 ``ticket_env`` 读（默认 ``PYO_VM_TICKET``）。不传就是普通产物。
    """

    if engine_in_payload is None:
        engine_in_payload = bool(getattr(knobs, 'ENGINE_IN_PAYLOAD', True))
    if shell_runtime_in_payload is None:
        shell_runtime_in_payload = bool(getattr(knobs, 'SHELL_RUNTIME_IN_PAYLOAD', True))
    if scope not in ('all', 'selective'):
        raise VMScopeError('unknown vm scope {!r}'.format(scope))

    tree = ast.parse(source, filename=filename)
    clash = _runtime_interface_clash(tree)
    if clash:
        raise VMScopeError(
            'cannot virtualize {}: it already binds the VM runtime interface ({}).  A '
            'virtualized module runs in the artifact\'s own namespace, so a second runtime '
            'there would overwrite the first one\'s dispatch tables and the artifact would '
            'build but not run; layer the source, not the artifact.'.format(
                filename, ', '.join(clash)))
    # ``dont_inherit`` is not optional here: ``compile`` inherits the future
    # statements in effect in *this* module, and this module imports
    # ``from __future__ import annotations``.  Without the flag every artifact was
    # compiled with PEP 563, so ``def f(a: int)`` stored the string ``'int'`` in
    # ``f.__annotations__`` instead of the type -- and any other future flag added
    # here would silently change the meaning of the code being virtualized.
    code = compile(tree, filename, 'exec', dont_inherit=True)

    encoder = BytecodeEncoder(version, seed=seed)  # type: ignore[arg-type]
    try:
        payload = encoder.encode(code, entry_name=module_name)
    except EncodeError as error:
        raise VMScopeError('cannot virtualize {}: {}'.format(filename, error)) from None

    payload['abi'] = RUNTIME_ABI_VERSION
    coverage = VmCoverage(
        code_objects=_count_code_objects(code),
        virtualized=len(payload['frames']),
        handlers=len(payload['handler_keys']),
        instructions=sum(len(frame['program']) for frame in payload['frames']),
    )
    if coverage.code_objects != coverage.virtualized:
        coverage.skipped.append(
            '{} of {} code objects were not virtualized'.format(
                coverage.code_objects - coverage.virtualized, coverage.code_objects)
        )

    runtime = build_runtime_source(
        payload,
        seed=seed,
        obfuscate=obfuscate_payload,
        exception_mode=encoder.exception_mode,
        version=list(encoder.version),
        anti_trace=anti_trace,
        engine_in_payload=engine_in_payload,
        shell_runtime_in_payload=shell_runtime_in_payload,
        mangle=mangle,
        ticket=ticket,
        ticket_env=ticket_env,
    )

    want_full = coverage.full if require_full is None else require_full
    if scope == 'all' and not coverage.full and want_full:
        raise VMScopeError(
            'full virtualization was requested but coverage is {}/{}: {}'.format(
                coverage.virtualized, coverage.code_objects, '; '.join(coverage.skipped))
        )

    return VmObfuscationResult(
        source=runtime,
        coverage=coverage,
        version=tuple(encoder.version),  # type: ignore[arg-type]
    )
