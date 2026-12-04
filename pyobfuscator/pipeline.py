import sys as _sys

from .core import pipeline as _implementation

_sys.modules[__name__] = _implementation
