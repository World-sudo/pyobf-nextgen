import sys as _sys

from .data import constant_pool as _implementation

_sys.modules[__name__] = _implementation
