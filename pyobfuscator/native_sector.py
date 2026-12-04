import sys as _sys

from .packaging import native_sector as _implementation

_sys.modules[__name__] = _implementation
