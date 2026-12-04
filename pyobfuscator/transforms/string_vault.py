import sys as _sys

from .data import string_vault as _implementation

_sys.modules[__name__] = _implementation
