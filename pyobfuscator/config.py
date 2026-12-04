import sys as _sys

from .core import config as _implementation

_sys.modules[__name__] = _implementation
