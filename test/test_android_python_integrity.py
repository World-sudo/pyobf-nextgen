import sys
import unittest

from pyobfuscator.packaging.android_python_integrity import (
    build_python_runtime_baseline,
    check_python_runtime_boundaries,
)

class AndroidPythonIntegrityTests(unittest.TestCase):
    def test_clean_runtime_matches_baseline(self):
        baseline = build_python_runtime_baseline()
        result = check_python_runtime_boundaries(baseline)
        self.assertTrue(result['ok'])
        self.assertEqual(result['drifted'], 0)

    def test_trace_hook_is_reported(self):
        baseline = build_python_runtime_baseline()
        old = sys.gettrace()

        def trace(frame, event, arg):
            return trace

        try:
            sys.settrace(trace)
            result = check_python_runtime_boundaries(baseline)
        finally:
            sys.settrace(old)
        self.assertFalse(result['ok'])
        self.assertTrue(result['trace_changed'])

    def test_object_replacement_is_reported(self):
        baseline = build_python_runtime_baseline(paths=('builtins.__import__',))
        original = __builtins__['__import__'] if isinstance(__builtins__, dict) else __builtins__.__import__

        def replacement(*args, **kwargs):
            return original(*args, **kwargs)

        try:
            if isinstance(__builtins__, dict):
                __builtins__['__import__'] = replacement
            else:
                __builtins__.__import__ = replacement
            result = check_python_runtime_boundaries(
                baseline, paths=('builtins.__import__',)
            )
        finally:
            if isinstance(__builtins__, dict):
                __builtins__['__import__'] = original
            else:
                __builtins__.__import__ = original
        self.assertFalse(result['ok'])
        self.assertEqual(result['drifted'], 1)

if __name__ == '__main__':
    unittest.main()
