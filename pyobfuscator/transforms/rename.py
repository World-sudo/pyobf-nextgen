import sys as _sys

from .structure import rename as _implementation

_sys.modules[__name__] = _implementation
