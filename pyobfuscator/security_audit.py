import sys as _sys

from .core import security_audit as _implementation

_sys.modules[__name__] = _implementation
