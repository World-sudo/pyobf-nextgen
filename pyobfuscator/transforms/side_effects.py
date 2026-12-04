import sys as _sys

from .runtime import side_effects as _implementation

_sys.modules[__name__] = _implementation
