"""Build-time discovery of Python/native sensitive boundaries.

The output is intentionally anonymous: it is evidence for the authenticated
build, not a runtime hook API and not a list of user-facing symbol names.
"""

from __future__ import annotations

import ast
import hashlib
from typing import Any, Mapping, Optional

_BOUNDARY_PATTERNS = {
    'sys.meta_path', 'sys.path_hooks', 'sys.modules', 'sys.settrace',
    'sys.gettrace', 'sys.setprofile', 'sys.getprofile',
    'builtins.__import__', 'marshal.loads', 'zipimport.zipimporter',
    'requests.Session.request', 'httpx.Client.send',
    'urllib.request', 'socket', 'ssl', '__spec__', '__loader__', '__file__',
}

def _d(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()

def _qualified(node: ast.AST) -> Optional[str]:
    parts: list[str] = []
    cursor = node
    while isinstance(cursor, ast.Attribute):
        parts.append(cursor.attr)
        cursor = cursor.value
    if isinstance(cursor, ast.Name):
        parts.append(cursor.id)
        return '.'.join(reversed(parts))
    return None

def discover_android_boundaries(source: str, module_name: str) -> Mapping[str, Any]:
    tree = ast.parse(source, filename=module_name)
    found: set[str] = set()
    dynamic = 0
    for node in ast.walk(tree):
        qualified = _qualified(node)
        if qualified in _BOUNDARY_PATTERNS:
            found.add(qualified)  # internal only; never emitted below
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {
            'eval', 'exec', 'compile', '__import__', 'getattr', 'setattr',
        }:
            dynamic += 1
    anonymous = tuple(sorted(_d(module_name + ':' + item) for item in found))
    return {
        'module_digest': _d(module_name),
        'boundaries': anonymous,
        'discovered': len(anonymous),
        'dynamic_constructs': dynamic,
        'fallback_required': bool(dynamic),
    }
