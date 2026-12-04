import sys as _sys

from .packaging import zip_container as _implementation

_sys.modules[__name__] = _implementation
