import sys as _sys

from .security import secret_verifier as _implementation

_sys.modules[__name__] = _implementation
