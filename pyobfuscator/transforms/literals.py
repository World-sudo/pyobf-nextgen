import sys as _sys

from .data import literals as _implementation

_sys.modules[__name__] = _implementation
