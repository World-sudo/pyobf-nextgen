#!/usr/bin/env python3

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pyobfuscator.packaging import (
    _build_layered_output_once,
    build_layered_output,
)
from pyobfuscator.packaging.lossless_codec import (
    CODEC_DEFLATE_RAW,
    CODEC_LZMA,
    CODEC_STORE,
)
from pyobfuscator.utils.log import get_logger

def _create_layered_package_fixture(root):
    package = root / 'layered_package'
    data = package / 'data'
    data.mkdir(parents=True)
    (package / '__init__.py').write_text(
        "BASE = 20\nfrom .support import sealed_value\n",
        encoding='utf-8',
    )
    (package / 'support.py').write_text(
        "from . import BASE\ndef sealed_value(): return BASE + 1\n",
        encoding='utf-8',
    )
    (package / 'main.py').write_text(
        "import pkgutil\n"
        "from .support import sealed_value\n"
        "print('sealed:{}'.format(sealed_value()))\n"
        "print(pkgutil.get_data(__package__, 'data/message.txt').decode('utf-8'))\n",
        encoding='utf-8',
    )
    (data / 'message.txt').write_text('memory-resource-ok', encoding='utf-8')
    return package / 'main.py'

class LosslessPackagingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory()
        cls.root = Path(cls.fixture.name)
        cls.entry = _create_layered_package_fixture(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.fixture.cleanup()

    @staticmethod
    def _run(path):
        return subprocess.run(
            [sys.executable, str(path)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=180,
        )

    def _common(self, layers=('zip',)):
        return dict(
            entry_path=self.entry,
            layers=layers,
            seed=42,
            profile='adaptive',
            logger=get_logger(verbose=False),
            include_resources=('layered_package/data/message.txt',),
        )

    def test_store_baseline_and_optimized_build_keep_protection_budget(self):
        baseline = _build_layered_output_once(
            **self._common(),
            _compression_candidates=(CODEC_STORE,),
        )
        optimized = _build_layered_output_once(
            **self._common(),
            _compression_candidates=(CODEC_STORE, CODEC_DEFLATE_RAW, CODEC_LZMA),
            _fixed_zip_record_counts=tuple(
                item.real_records for item in baseline.capsule_stats
            ),
        )

        self.assertIsNotNone(baseline.protection_fingerprint)
        self.assertIsNotNone(optimized.protection_fingerprint)
        baseline.protection_fingerprint.compare(optimized.protection_fingerprint)
        self.assertEqual(
            baseline.transform_metrics,
            optimized.transform_metrics,
        )
        self.assertEqual(baseline.layers, optimized.layers)
        self.assertEqual(baseline.modules, optimized.modules)
        self.assertEqual(baseline.resources, optimized.resources)
        self.assertEqual(
            tuple(item.real_records for item in baseline.capsule_stats),
            tuple(item.real_records for item in optimized.capsule_stats),
        )
        self.assertEqual(
            tuple(item.raw_ledger_records for item in baseline.capsule_stats),
            tuple(item.raw_ledger_records for item in optimized.capsule_stats),
        )
        self.assertEqual(
            tuple(item.active_witnesses for item in baseline.capsule_stats),
            tuple(item.active_witnesses for item in optimized.capsule_stats),
        )
        self.assertNotEqual(baseline.source, optimized.source)
        optimized_codecs = {metric.codec for metric in optimized.compression_metrics}
        self.assertTrue(
            {'DEFLATE-RAW', 'LZMA'} & optimized_codecs,
            optimized_codecs,
        )
        self.assertTrue(all(
            metric.codec == 'STORE'
            for metric in baseline.compression_metrics
            if not metric.codec.startswith('ZIP-') and metric.codec != 'ZLIB-WRAPPED(legacy)'
        ))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline_path = root / 'baseline.py'
            optimized_path = root / 'optimized.py'
            baseline_path.write_bytes(baseline.source)
            optimized_path.write_bytes(optimized.source)
            baseline_run = self._run(baseline_path)
            optimized_run = self._run(optimized_path)

        self.assertEqual(baseline_run.returncode, 0, baseline_run.stderr)
        self.assertEqual(optimized_run.returncode, 0, optimized_run.stderr)
        self.assertEqual(baseline_run.stdout, optimized_run.stdout)
        self.assertEqual(optimized_run.stdout, 'sealed:21\nmemory-resource-ok\n')

    def test_public_builder_returns_optimized_artifact_with_equal_fingerprint(self):
        result = build_layered_output(
            **self._common(layers=('zip', 'marshal', 'zip')),
        )
        self.assertEqual(result.layers, ('zip', 'marshal', 'zip'))
        self.assertIsNotNone(result.protection_fingerprint)
        self.assertEqual(
            result.protection_fingerprint_digest,
            result.protection_fingerprint.digest,
        )
        self.assertTrue(result.compression_metrics)
        self.assertTrue(any(
            metric.codec in ('DEFLATE-RAW', 'LZMA')
            for metric in result.compression_metrics
        ))

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'release.py'
            path.write_bytes(result.source)
            completed = self._run(path)

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'sealed:21\nmemory-resource-ok\n')

if __name__ == '__main__':
    unittest.main()
