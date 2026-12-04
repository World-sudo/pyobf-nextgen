import sys as _sys

from .control_flow import opaque as _implementation

_sys.modules[__name__] = _implementation
