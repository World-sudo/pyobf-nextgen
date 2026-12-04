"""Anonymous Python boundary baselines for Android protected runtimes.

This module is deliberately a small contract layer.  It records structural
properties of selected Python objects, never object addresses or user-facing
names.  A baseline can be generated during a trusted build and checked in the
running process before a protected transaction is dispatched.
"""

from __future__ import annotations

import builtins
import hashlib
import importlib
import inspect
import json
import marshal
import sys
import threading
from types import CodeType, FunctionType, ModuleType
from typing import Any, Iterable, Mapping, Optional, Sequence

try:
    from _pyo_pyboundary import snapshot as _native_snapshot
    from _pyo_pyboundary import verify as _native_verify
except (ImportError, AttributeError):
    _native_snapshot = None
    _native_verify = None

SCHEMA = 'android-python-integrity-v1'

_PATHS = (
    'sys.meta_path', 'sys.path_hooks',
    'builtins.__import__', 'importlib.import_module',
    'sys.gettrace', 'sys.getprofile', 'threading.gettrace',
    'threading.getprofile', 'marshal.loads', 'marshal.load',
    'builtins.compile', 'builtins.exec', 'builtins.eval',
    'ctypes.CDLL', 'ctypes.PyDLL', 'ctypes.cdll.LoadLibrary',
)

_OPTIONAL_PATHS = (
    'requests.Session.request', 'requests.Session.send',
    'httpx.Client.send', 'urllib.request.urlopen',
    'socket.socket.connect', 'socket.socket.send', 'socket.socket.recv',
    'ssl.SSLContext.wrap_socket', 'ssl.SSLContext.do_handshake',
)

def _digest(value: Any) -> str:
    if isinstance(value, bytes):
        data = value
    elif isinstance(value, str):
        data = value.encode('utf-8', 'backslashreplace')
    else:
        data = json.dumps(value, sort_keys=True, separators=(',', ':'),
                          default=str).encode('utf-8')
    return hashlib.sha256(data).hexdigest()

def _code_digest(code: CodeType) -> str:
    """Hash code structure without emitting filenames or symbol names."""
    consts = []
    for item in code.co_consts:
        if isinstance(item, CodeType):
            consts.append(('code', _code_digest(item)))
        elif isinstance(item, bytes):
            consts.append(('bytes', _digest(item)))
        else:
            consts.append((type(item).__name__, _digest(repr(item))))
    payload = {
        'bytecode': _digest(code.co_code),
        'names': len(code.co_names),
        'varnames': len(code.co_varnames),
        'freevars': len(code.co_freevars),
        'cellvars': len(code.co_cellvars),
        'argcount': code.co_argcount,
        'posonly': getattr(code, 'co_posonlyargcount', 0),
        'kwonly': code.co_kwonlyargcount,
        'consts': consts,
    }
    return _digest(payload)

def _object_fingerprint(obj: Any) -> Mapping[str, Any]:
    typ = type(obj)
    result = {
        'type_digest': _digest(typ.__module__ + ':' + typ.__qualname__),
        'module_digest': _digest(getattr(obj, '__module__', '')),
        'qualname_digest': _digest(getattr(obj, '__qualname__', '')),
    }
    if isinstance(obj, FunctionType):
        result['code_digest'] = _code_digest(obj.__code__)
        result['defaults_digest'] = _digest(repr(obj.__defaults__))
        result['kwdefaults_digest'] = _digest(repr(obj.__kwdefaults__))
        result['closure_count'] = len(obj.__closure__ or ())
        result['wrapped'] = bool(getattr(obj, '__wrapped__', None))
    elif isinstance(obj, ModuleType):
        spec = getattr(obj, '__spec__', None)
        result['spec_digest'] = _digest({
            'name': getattr(spec, 'name', None),
            'origin_present': bool(getattr(spec, 'origin', None)),
            'has_location': getattr(spec, 'has_location', None),
        })
        loader = getattr(obj, '__loader__', None)
        result['loader_digest'] = _digest(
            type(loader).__module__ + ':' + type(loader).__qualname__
        )
        result['file_present'] = bool(getattr(obj, '__file__', None))
    elif isinstance(obj, (list, tuple, dict, set)):
        result['size'] = len(obj)
        result['contents_digest'] = _digest(tuple(type(x).__name__ for x in list(obj)[:32]))
    return result

def _resolve(path: str) -> Any:
    parts = path.split('.')
    root = {'sys': sys, 'builtins': builtins, 'importlib': importlib,
            'marshal': marshal, 'threading': threading}.get(parts[0])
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

def discover_runtime_boundaries(paths: Optional[Iterable[str]] = None) -> Mapping[str, Any]:
    """Capture the selected runtime objects as an anonymous baseline."""
    selected = tuple(paths or _PATHS)
    if _native_snapshot is not None:
        try:
            native = _native_snapshot(paths=selected)
            if isinstance(native, Mapping) and native.get('schema'):
                return _normalize_native_snapshot(native)
        except Exception:
            # A mismatched extension must never make the protected process
            # unusable.  The pure Python path remains the compatibility
            # backend and still produces the same anonymous contract shape.
            pass
    entries = []
    missing = 0
    for path in selected:
        obj = _resolve(path)
        if obj is None:
            missing += 1
            continue
        entries.append({
            'boundary_id': _digest(path),
            'object': _object_fingerprint(obj),
        })
    entries.sort(key=lambda item: item['boundary_id'])
    contract = {
        'schema': SCHEMA,
        'entries': entries,
        'missing': missing,
        'trace_digest': _hook_fingerprint(sys.gettrace()),
        'profile_digest': _hook_fingerprint(sys.getprofile()),
    }
    contract['baseline_digest'] = _digest(contract)
    return contract

def _normalize_native_snapshot(native: Mapping[str, Any]) -> Mapping[str, Any]:
    # Keep the exact path set returned by the extension.  The previous
    # implementation referenced the local ``selected`` variable here even
    # though this function receives only the native result, which made every
    # successful native snapshot silently fall back to Python.
    native_paths = native.get('paths', ())
    if isinstance(native_paths, (str, bytes)):
        native_paths = (native_paths,)
    try:
        normalized_paths = tuple(str(item) for item in native_paths)
    except TypeError:
        normalized_paths = ()
    entries = []
    for item in native.get('entries', ()):
        if not isinstance(item, Mapping):
            continue
        object_digest = str(item.get('object_digest', ''))
        code_digest = str(item.get('code_digest', ''))
        entries.append({
            'boundary_id': str(item.get('boundary_id', '')),
            # Keep the native flat representation for the C verifier while
            # exposing the same nested object contract as the Python backend.
            'object_digest': object_digest,
            'code_digest': code_digest,
            'is_function': bool(item.get('is_function', False)),
            'object': {
                'native_object_digest': object_digest,
                'native_code_digest': code_digest,
                'is_function': bool(item.get('is_function', False)),
            },
        })
    entries.sort(key=lambda item: item['boundary_id'])
    contract = {
        'schema': SCHEMA,
        'backend': 'native',
        'paths': normalized_paths,
        'entries': entries,
        'missing': 0,
        'trace_digest': _hook_fingerprint(sys.gettrace()),
        'profile_digest': _hook_fingerprint(sys.getprofile()),
    }
    contract['baseline_digest'] = _digest(contract)
    return contract

def _hook_fingerprint(hook: Any) -> str:
    """Describe a hook structurally without retaining its address or code."""
    if hook is None:
        return _digest('none')
    if isinstance(hook, FunctionType):
        return _digest({
            'kind': 'function',
            'module': getattr(hook, '__module__', ''),
            'qualname': getattr(hook, '__qualname__', ''),
            'code': _code_digest(hook.__code__),
        })
    return _digest({
        'kind': type(hook).__module__ + ':' + type(hook).__qualname__,
        'callable': callable(hook),
    })

def build_python_runtime_baseline(paths: Optional[Iterable[str]] = None) -> Mapping[str, Any]:
    """Build-time named entry point; output remains anonymous."""
    return discover_runtime_boundaries(paths)

def check_python_runtime_boundaries(
    baseline: Mapping[str, Any],
    *,
    paths: Optional[Iterable[str]] = None,
) -> Mapping[str, Any]:
    """Compare a trusted baseline with the current process state."""
    if _native_verify is not None:
        try:
            native_paths = baseline.get('paths')
            if native_paths is None:
                native_paths = paths
            result = _native_verify(
                baseline=baseline,
                paths=tuple(native_paths) if native_paths is not None else None,
            )
            if isinstance(result, Mapping):
                current = discover_runtime_boundaries(paths)
                normalized = dict(result)
                normalized.setdefault('schema', SCHEMA)
                normalized.setdefault('baseline_digest', baseline.get('baseline_digest'))
                normalized.setdefault('current_digest', current.get('baseline_digest'))
                normalized.setdefault('trace_changed', False)
                normalized.setdefault('profile_changed', False)
                return normalized
        except Exception:
            pass
    current = discover_runtime_boundaries(paths)
    expected = {
        item['boundary_id']: item['object']
        for item in baseline.get('entries', ())
    }
    actual = {
        item['boundary_id']: item['object']
        for item in current.get('entries', ())
    }
    drifted = sorted(key for key in set(expected) | set(actual)
                    if expected.get(key) != actual.get(key))
    trace_changed = baseline.get('trace_digest') != current.get('trace_digest')
    profile_changed = baseline.get('profile_digest') != current.get('profile_digest')
    return {
        'schema': SCHEMA,
        'baseline_digest': baseline.get('baseline_digest'),
        'current_digest': current.get('baseline_digest'),
        'checked': len(expected),
        'drifted': len(drifted),
        'drift_ids': tuple(drifted),
        'trace_changed': trace_changed,
        'profile_changed': profile_changed,
        'ok': not drifted and not trace_changed and not profile_changed,
    }

def runtime_boundary_digest(paths: Optional[Sequence[str]] = None) -> str:
    """Return the digest suitable for binding into a native transaction."""
    return str(build_python_runtime_baseline(paths).get('baseline_digest'))
