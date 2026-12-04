"""Full-bytecode virtualization front end.

Design baseline
---------------

The full VM path does not reimplement Python semantics.  It takes the code
objects CPython already produced and interprets their instruction stream inside
a generated VM, so every construct CPython compiles (try/except/finally, with,
generators, closures, comprehensions, async, classes, decorators, imports) is
covered by construction.  Coverage is measured, not assumed: the transform
reports how many code objects were virtualized and refuses to claim 100% while
any code object is left as host bytecode.

Two CPython shapes are supported:

``py39``
    Linear bytecode with an explicit block stack (``SETUP_FINALLY``,
    ``SETUP_WITH``, ``POP_BLOCK``, ``BEGIN_FINALLY``, ``END_FINALLY``).

``py313``
    Bytecode with a zero-cost exception table (``co_exceptiontable``) and
    ``PUSH_EXC_INFO`` / ``CHECK_EXC_MATCH`` / ``RERAISE`` / ``POP_EXCEPT``.

The encoder records the frame's exception mode in the payload, so a generated
artifact keeps the control-flow shape it was built from.
"""

from __future__ import annotations

from typing import Any, List

__all__ = [
    'RUNTIME_ABI_VERSION',
    'VMScopeError',
    'VmCoverage',
    'VmObfuscationResult',
    'obfuscate_source',
]

def __getattr__(name: str) -> Any:
    # Kept lazy so lightweight helpers (opcode probes, encoder experiments) can
    # import this package without pulling the whole transform graph.
    if name == 'RUNTIME_ABI_VERSION':
        from .runtime_abi import RUNTIME_ABI_VERSION

        return RUNTIME_ABI_VERSION
    if name in {
        'VMScopeError', 'VmCoverage', 'VmObfuscationResult', 'obfuscate_source',
    }:
        from . import transform

        return getattr(transform, name)
    raise AttributeError(name)
