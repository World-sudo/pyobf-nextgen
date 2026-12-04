import sys as _sys

from .control_flow import anti_analysis as _implementation

_sys.modules[__name__] = _implementation
