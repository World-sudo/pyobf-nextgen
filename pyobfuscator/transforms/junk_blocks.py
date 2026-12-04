import sys as _sys

from .control_flow import junk_blocks as _implementation

_sys.modules[__name__] = _implementation
