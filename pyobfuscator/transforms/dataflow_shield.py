import sys as _sys

from .data import dataflow_shield as _implementation

_sys.modules[__name__] = _implementation
