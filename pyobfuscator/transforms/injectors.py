import sys as _sys

from .runtime import injectors as _implementation

_sys.modules[__name__] = _implementation
