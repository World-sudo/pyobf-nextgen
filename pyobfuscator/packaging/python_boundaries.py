"""Dependency-driven Python boundary inventory and drift checking.

The inventory is build metadata.  It records anonymous structural digests and
never exposes a generic hook/unhook API.  Optional libraries are inspected
only when the protected source actually references their boundary.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import importlib
import json
import marshal
import sys
import threading
from types import CodeType, FunctionType, ModuleType
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple

BOUNDARY_SCHEMA = "pyobfuscator-python-boundaries-v2"
_ALWAYS = (
    "sys.meta_path", "sys.path_hooks", "sys.modules",
    "builtins.__import__", "builtins.compile", "builtins.exec", "builtins.eval",
    "marshal.loads", "marshal.load", "sys.gettrace", "sys.getprofile",
    "threading.gettrace", "threading.getprofile",
)
_OPTIONAL = (
    "requests.Session.request", "requests.Session.send", "httpx.Client.send",
    "urllib.request.urlopen", "socket.socket.connect", "socket.socket.send",
    "socket.socket.recv", "ssl.SSLContext.wrap_socket", "ssl.SSLContext.do_handshake",
    "ctypes.CDLL", "ctypes.PyDLL", "ctypes.cdll.LoadLibrary",
)

def _digest(value: Any) -> str:
    if isinstance(value, bytes):
        payload = value
    else:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"),
                             default=str).encode("utf-8", "backslashreplace")
    return hashlib.sha256(payload).hexdigest()

def _code_digest(code: CodeType) -> str:
    constants = tuple(
        ("code", _code_digest(item)) if isinstance(item, CodeType) else
        (type(item).__name__, _digest(repr(item)))
        for item in code.co_consts
    )
    return _digest({
        "bytecode": _digest(code.co_code),
        "names": len(code.co_names), "varnames": len(code.co_varnames),
        "freevars": len(code.co_freevars), "cellvars": len(code.co_cellvars),
        "argcount": code.co_argcount,
        "posonly": getattr(code, "co_posonlyargcount", 0),
        "kwonly": code.co_kwonlyargcount,
        "constants": constants,
    })

def _object_digest(value: Any) -> Mapping[str, Any]:
    typ = type(value)
    result: dict[str, Any] = {
        "type_digest": _digest((typ.__module__, typ.__qualname__)),
        "module_digest": _digest(getattr(value, "__module__", "")),
        "qualname_digest": _digest(getattr(value, "__qualname__", "")),
    }
    if isinstance(value, FunctionType):
        result.update({
            "code_digest": _code_digest(value.__code__),
            "defaults_digest": _digest(repr(value.__defaults__)),
            "kwdefaults_digest": _digest(repr(value.__kwdefaults__)),
            "closure_count": len(value.__closure__ or ()),
            "wrapped": bool(getattr(value, "__wrapped__", None)),
        })
    elif isinstance(value, ModuleType):
        spec = getattr(value, "__spec__", None)
        loader = getattr(value, "__loader__", None)
        result.update({
            "spec_digest": _digest((getattr(spec, "name", None),
                                     bool(getattr(spec, "origin", None)),
                                     getattr(spec, "has_location", None))),
            "loader_digest": _digest((type(loader).__module__, type(loader).__qualname__)),
            "file_present": bool(getattr(value, "__file__", None)),
        })
    elif isinstance(value, (list, tuple, dict, set, frozenset)):
        result.update({
            "size": len(value),
            "contents_digest": _digest(tuple(type(item).__name__ for item in list(value)[:64])),
        })
    return result

def _resolve(path: str) -> Any:
    parts = path.split(".")
    roots = {"sys": sys, "builtins": builtins, "marshal": marshal, "threading": threading}
    root = roots.get(parts[0])
    if root is None:
        try:
            root = importlib.import_module(parts[0])
        except Exception:
            return None
    for part in parts[1:]:
        try:
            root = getattr(root, part)
        except Exception:
            return None
    return root

def _qualified(node: ast.AST) -> Optional[str]:
    parts = []
    cursor = node
    while isinstance(cursor, ast.Attribute):
        parts.append(cursor.attr)
        cursor = cursor.value
    if isinstance(cursor, ast.Name):
        parts.append(cursor.id)
        return ".".join(reversed(parts))
    return None

def discover_boundary_paths(source: str) -> Tuple[str, ...]:
    """Select optional boundaries from the source without importing them."""

    tree = ast.parse(source, filename="<protected-source>")
    qualified = {_qualified(node) for node in ast.walk(tree)}
    imports = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    paths = list(_ALWAYS)
    for path in _OPTIONAL:
        root = path.split(".", 1)[0]
        if root in imports or path in qualified or root in qualified:
            paths.append(path)
    return tuple(dict.fromkeys(paths))

def snapshot_boundaries(paths: Sequence[str]) -> Mapping[str, Any]:
    entries = []
    missing = []
    for path in tuple(dict.fromkeys(paths)):
        value = _resolve(path)
        boundary_id = _digest((BOUNDARY_SCHEMA, path))
        if value is None:
            missing.append(boundary_id)
        else:
            entries.append({"boundary_id": boundary_id, "object": _object_digest(value)})
    entries.sort(key=lambda item: item["boundary_id"])
    payload = {
        "schema": BOUNDARY_SCHEMA,
        "paths": tuple(sorted(paths)),
        "entries": tuple(entries),
        "missing": tuple(sorted(missing)),
        "trace_digest": _digest(_object_digest(sys.gettrace())),
        "profile_digest": _digest(_object_digest(sys.getprofile())),
        "thread_trace_digest": _digest(_object_digest(threading.gettrace())),
        "thread_profile_digest": _digest(_object_digest(threading.getprofile())),
    }
    return {**payload, "baseline_digest": _digest(payload)}

def build_boundary_baseline(source: str, *, paths: Optional[Sequence[str]] = None) -> Mapping[str, Any]:
    selected = tuple(paths) if paths is not None else discover_boundary_paths(source)
    return snapshot_boundaries(selected)

def verify_boundary_baseline(
    baseline: Mapping[str, Any], *,
    paths: Optional[Sequence[str]] = None,
) -> Mapping[str, Any]:
    selected = tuple(paths) if paths is not None else tuple(baseline.get("paths", ()))
    current = snapshot_boundaries(selected)
    expected = {item["boundary_id"]: item for item in baseline.get("entries", ())}
    actual = {item["boundary_id"]: item for item in current.get("entries", ())}
    drift = tuple(sorted(
        key for key in set(expected) | set(actual)
        if expected.get(key) != actual.get(key)
    ))
    hook_drift = tuple(
        name for name in ("trace_digest", "profile_digest", "thread_trace_digest", "thread_profile_digest")
        if baseline.get(name) != current.get(name)
    )
    return {
        "schema": BOUNDARY_SCHEMA,
        "baseline_digest": baseline.get("baseline_digest"),
        "current_digest": current.get("baseline_digest"),
        "checked": len(expected),
        "added": len(set(actual) - set(expected)),
        "missing": len(set(expected) - set(actual)),
        "drifted": len(drift),
        "drift_ids": drift,
        "hook_drift": hook_drift,
        "ok": not drift and not hook_drift and baseline.get("missing", ()) == current.get("missing", ()),
    }

__all__ = (
    "BOUNDARY_SCHEMA", "build_boundary_baseline", "discover_boundary_paths",
    "snapshot_boundaries", "verify_boundary_baseline",
)
