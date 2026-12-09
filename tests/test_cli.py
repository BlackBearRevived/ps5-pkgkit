"""Exercise the command-line interface's output and exit codes."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import warnings

from ps5_pkgkit.cli import main

import synthetic


def run(*argv: str) -> tuple[int, str, str]:
    """Run the CLI and return its status, standard output and standard error."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = main(list(argv))
    return status, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    """Build, inspect and verify the synthetic title from the command line."""
    @classmethod
    def setUpClass(cls):
        """Generate the title and build its flat package once."""
        cls._directory = tempfile.TemporaryDirectory()
        cls.base = Path(cls._directory.name)
        cls.root = cls.base / synthetic.TITLE_ID
        synthetic.write_title(cls.root)
        cls.package = cls.base / "title.pkg"
        status, out, cls.build_err = run("build", str(cls.root), "-o", str(cls.package),
                                         "--stored")
        assert status == 0, cls.build_err
        cls.build_out = out

    @classmethod
    def tearDownClass(cls):
        """Remove the title and packages."""
        cls._directory.cleanup()

    def test_build_text_report(self):
        """Print the summary to stdout and the warnings to stderr."""
        self.assertIn(f"for {synthetic.TITLE_ID} 01.000.000", self.build_out)
        self.assertIn(f"Content ID: {synthetic.CONTENT_ID}", self.build_out)
        self.assertIn("Application type: game", self.build_out)
        self.assertRegex(self.build_out, r"SHA-256: [0-9a-f]{64}")
        self.assertIn("ps5-pkgkit: warning: fake-signing", self.build_err)

    def test_build_json_report(self):
        """Print the build result as JSON."""
        output = self.base / "json.pkg"
        status, out, err = run("build", str(self.root), "-o", str(output), "--level", "stored",
                               "--content-id", "UP9000-PPSA99772_00-SYNTHETICTITLE02",
                               "--firmware", "5.10", "--language", "all",
                               "--size-firmware", "9.60", "--json")
        self.assertEqual(status, 0, err)
        report = json.loads(out)
        self.assertEqual(report["content_id"], "UP9000-PPSA99772_00-SYNTHETICTITLE02")
        self.assertEqual(report["application_type"], "game")
        self.assertEqual(report["output"], str(output))
        self.assertEqual(err, "")

    def test_inspect_source_text(self):
        """Summarize the staged folder."""
        status, out, _ = run("inspect-source", str(self.root))
        self.assertEqual(status, 0)
        self.assertIn(f"Source verified for {synthetic.TITLE_ID}", out)
        self.assertIn("Application type: game", out)
        self.assertRegex(out, r"Manifest SHA-256: [0-9a-f]{64}")

    def test_verify_text_and_json(self):
        """Confirm a trusted digest in text and report the package as JSON."""
        _, out, _ = run("verify", str(self.package), "--json")
        report = json.loads(out)
        self.assertEqual(report["title_id"], synthetic.TITLE_ID)
        self.assertFalse(report["expected_sha256_verified"])
        status, out, _ = run("verify", str(self.package), "--sha256", report["sha256"])
        self.assertEqual(status, 0)
        self.assertIn("(matches trusted SHA-256)", out)
        self.assertIn("Application type: game", out)
        self.assertIn("Container entries:", out)

    def test_failures_exit_with_one(self):
        """Report handled failures on stderr, as text or JSON."""
        missing = str(self.base / "missing.pkg")
        status, out, err = run("verify", missing)
        self.assertEqual((status, out), (1, ""))
        self.assertTrue(err.startswith("ps5-pkgkit: "))
        status, _, err = run("verify", missing, "--json")
        self.assertEqual(status, 1)
        self.assertIn("error", json.loads(err))
        status, _, err = run("build", str(self.root), "-o", str(self.base / "bad.pkg"),
                             "--stored", "--firmware", "not-a-version")
        self.assertEqual(status, 1)
        self.assertFalse((self.base / "bad.pkg").exists())

    def test_usage_errors_exit_with_two(self):
        """Let argparse reject a bad job count and unknown levels."""
        for argv in (["build", str(self.root), "-o", "x.pkg", "--jobs", "0"],
                     ["build", str(self.root), "-o", "x.pkg", "--level", "max"],
                     []):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    main(argv)
                self.assertEqual(raised.exception.code, 2)

    def test_jobs_default_to_every_available_cpu(self):
        """Pass the CPU count unless --jobs names a number."""
        from ps5_pkgkit import cli
        for argv, expected in (([], cli.available_cpus()), (["--jobs", "3"], 3)):
            with self.subTest(argv=argv), patch.object(cli, "build_package") as build:
                build.return_value.warnings = []
                run("build", str(self.root), "-o", str(self.base / "x.pkg"), *argv)
                self.assertEqual(build.call_args.kwargs["jobs"], expected)

    def test_available_cpus_fallbacks(self):
        """Prefer the process's CPUs, then its affinity, then the machine's."""
        from ps5_pkgkit import cli
        fake = SimpleNamespace(process_cpu_count=lambda: 6, sched_getaffinity=lambda pid: {0, 1},
                               cpu_count=lambda: 8)
        with patch.object(cli, "os", fake):
            self.assertEqual(cli.available_cpus(), 6)
            del fake.process_cpu_count
            self.assertEqual(cli.available_cpus(), 2)
            del fake.sched_getaffinity
            self.assertEqual(cli.available_cpus(), 8)
            fake.cpu_count = lambda: None
            self.assertEqual(cli.available_cpus(), 1)

    def test_module_entry_points(self):
        """Run ``python -m ps5_pkgkit`` and the CLI module as scripts."""
        for module in ("ps5_pkgkit", "ps5_pkgkit.cli"):
            with self.subTest(module=module), warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                argv = [module, "inspect-source", str(self.root)]
                with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        runpy.run_module(module, run_name="__main__")
                self.assertEqual(raised.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
