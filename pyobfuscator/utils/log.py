import sys
import time
from typing import Any

_COLORS = {"cyan": "\033[36m", "green": "\033[32m", "yellow": "\033[33m",
           "red": "\033[31m", "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m"}

class Logger:
    def __init__(self, verbose: bool = True, use_color: bool = True):
        self.verbose = verbose
        self._c = use_color
        self._steps: list[dict] = []

    def _p(self, code: str, text: str) -> str:
        return f"{_COLORS.get(code, '')}{text}{_COLORS['reset']}" if self._c else text

    def info(self, msg: str) -> None:
        if self.verbose:
            print(f"  {self._p('dim', '[i]')} {msg}", file=sys.stderr, flush=True)

    def warn(self, msg: str, exc: Any = None) -> None:
        print(f"  {self._p('yellow', '[!]')} {msg}", file=sys.stderr, flush=True)
        if exc and self.verbose: print(f"       {exc}", file=sys.stderr, flush=True)

    def error(self, msg: str, exc: Any = None) -> None:
        print(f"  {self._p('red', '[ERROR]')} {msg}", file=sys.stderr, flush=True)
        if exc: print(f"         {exc}", file=sys.stderr, flush=True)

    def step(self, name: str, changes: int, ms: float) -> None:
        self._steps.append({"name": name, "changes": changes, "ms": ms})
        if self.verbose:
            chg = f"{changes:+d}" if changes else "done"
            print(f"  {self._p('green', '[+]')} {name}... {chg} ({ms:.0f}ms)", file=sys.stderr, flush=True)

    def summary(self) -> None:
        print(f"\n  {self._p('bold', '=== SUMMARY ===')}", file=sys.stderr)
        for s in self._steps:
            print(f"  {s['name']:<25s} {s['changes']:>8d} chg  {s['ms']:>7.0f} ms", file=sys.stderr)

def get_logger(verbose: bool = True, use_color: bool = True) -> Logger:
    return Logger(verbose=verbose, use_color=use_color)
