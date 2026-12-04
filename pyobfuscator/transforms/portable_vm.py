import sys as _sys

from .data import portable_vm as _implementation

_sys.modules[__name__] = _implementation
