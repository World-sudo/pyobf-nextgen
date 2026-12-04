import importlib.util
from pathlib import Path
import unittest

DEMO_PATH = (
    Path(__file__).resolve().parents[1]
    / "examples"
    / "android_native_boundary_demo"
    / "main.py"
)

def _load_demo():
    spec = importlib.util.spec_from_file_location("android_native_boundary_demo", DEMO_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load Android native boundary demo")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class AndroidNativeBoundaryDemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.demo = _load_demo()

    def test_native_friendly_integer_workload(self):
        self.assertEqual(self.demo.native_score(8, 5), 112)
        self.assertEqual(self.demo.native_score(0, 5), 0)

    def test_bytes_workload(self):
        self.assertEqual(self.demo.native_bytes_checksum(b"android-native"), 1429)

    def test_python_fallback_workload(self):
        self.assertEqual(self.demo.python_fallback("boundary"), "fallback:BOUNDARY")

    def test_boundary_status_is_usable_without_native_extension(self):
        # The ordinary host interpreter does not ship the Android extension.
        # A packaged Android build may legitimately return native-verified.
        self.assertIn(self.demo.boundary_status(), {"python-fallback", "native-verified"})

if __name__ == "__main__":
    unittest.main()
