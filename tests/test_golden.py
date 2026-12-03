"""Compare builds of a generated title with PS5Upload 13.0.19's packages.

The title comes from :mod:`synthetic`, so these byte-for-byte checks run in CI
without any private fixture. The digests were produced by PS5Upload's
``ps5upload-fpkg`` crate at revision bf81fc5b (13.0.19) from the same folder
and the same ZIP time.
"""

from pathlib import Path
import os
import tempfile
import time
import unittest

from ps5_pkgkit import build_package, verify_package

import synthetic

#: Kraken workers: enough to exercise the parallel path and keep the test quick.
JOBS = max(2, min(4, os.cpu_count() or 1))

#: (Kraken block layout, level) -> SHA-256 of PS5Upload 13.0.19's package.
GOLDEN = {
    (True, "balanced"): "47d24dfd5937c13772b30ec68d5b3b2e3821d85a38289b62c9d5c03ebc9eed64",
    (True, "fast"): "f36601c9111e4daec56830826ba7b30f41c57c92081761449e4bcc04ae661f40",
    (True, "smallest"): "e49b4057fff29d9cebe83cd5b044f0114667e9b75fdfecf20ff2dbc46b58ca0f",
    (True, "stored"): "eda168e59280a2acb8069b40712837a75b5130dba0d682f36b877e5ac6072382",
    (False, "balanced"): "7bb5c87d67c8fb3feab24b1c73bbf9fda2efd9df062657226ab8fb8f859ca077",
}


class GoldenPackageTests(unittest.TestCase):
    """Build the synthetic title in every layout and level."""
    @classmethod
    def setUpClass(cls):
        """Generate the title once for every build."""
        cls._directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls._directory.name) / synthetic.TITLE_ID
        synthetic.write_title(cls.root)
        cls.stamp = time.mktime(synthetic.ZIP_TIME + (0, 0, -1))

    @classmethod
    def tearDownClass(cls):
        """Remove the generated title and packages."""
        cls._directory.cleanup()

    def test_every_mode_matches_upstream(self):
        """Match each pinned digest and pass verification."""
        for (kraken, level), expected in GOLDEN.items():
            with self.subTest(kraken=kraken, level=level):
                output = Path(self._directory.name) / f"out-{kraken}-{level}.pkg"
                result = build_package(self.root, output, kraken=kraken, level=level,
                                       timestamp=self.stamp, jobs=JOBS)
                self.assertEqual(result.sha256, expected)
                verify_package(output, expected_sha256=expected)
                output.unlink()

    def test_build_reports_what_it_changed(self):
        """Report the signing, the stamp and the generated size class."""
        output = Path(self._directory.name) / "report.pkg"
        result = build_package(self.root, output, kraken=False, timestamp=self.stamp)
        joined = "\n".join(result.warnings)
        self.assertIn("fake-signing 1 unsigned executable(s): eboot.bin", joined)
        self.assertIn("content id set in 1 already signed executable(s)", joined)
        self.assertIn("leaving out sce_sys/playgo-chunk.dat", joined)
        self.assertEqual(result.title_id, synthetic.TITLE_ID)
        output.unlink()


if __name__ == "__main__":
    unittest.main()
