import sys as _sys

from .security import integrity as _implementation

_sys.modules[__name__] = _implementation
