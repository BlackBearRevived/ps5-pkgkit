"""Exercise source inventory, path validation, and the JSON CLI."""

import hashlib
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from ps5_pkgkit import SourceError, inspect_source
from ps5_pkgkit import source
from ps5_pkgkit.cli import main


PARAM = {
    "titleId": "PPSA99771",
    "contentId": "UP9000-PPSA99771_00-PKGHELLOWORLD001",
    "contentVersion": "01.000.000",
    "applicationCategoryType": 0,
    "applicationDrmType": "free",
}


def make_source(root: Path) -> None:
    """Create the minimum staged-title fixture under an existing root.

    Args:
        root: Temporary directory in which to create the executable and
            metadata.
    """
    (root / "sce_sys").mkdir()
    (root / "eboot.bin").write_bytes(b"ELF fixture")
    (root / "sce_sys" / "param.json").write_text(json.dumps(PARAM), encoding="utf-8")


class SourceTests(unittest.TestCase):
    """Build small staged folders to exercise inspection errors and reports."""
    def test_inspect_source_and_cli_json(self):
        """Compare source inventory and JSON output for a Unicode path."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_source(root)
            (root / "assets").mkdir()
            (root / "assets" / "café.txt").write_text("hello", encoding="utf-8")
            report = inspect_source(root)
            self.assertEqual(report.title_id, PARAM["titleId"])
            self.assertEqual(len(report.files), 3)
            self.assertEqual(report.files[0].path, "assets/café.txt")
            manifest = "".join(f"{item.sha256}  ./{item.path}\n" for item in report.files)
            self.assertEqual(report.manifest_sha256, hashlib.sha256(manifest.encode()).hexdigest())
            self.assertEqual(inspect_source(root), report)
            output = io.StringIO()
            with redirect_stdout(output):
                status = main(["inspect-source", str(root), "--json"])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output.getvalue())["manifest_sha256"], report.manifest_sha256)

    def test_missing_executable_and_invalid_metadata(self):
        """Report a missing executable and malformed metadata separately."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_source(root)
            (root / "eboot.bin").unlink()
            with self.assertRaisesRegex(SourceError, "missing root eboot.bin"):
                inspect_source(root)
            (root / "eboot.bin").write_bytes(b"ELF fixture")
            (root / "sce_sys" / "param.json").write_text("{bad", encoding="utf-8")
            with self.assertRaisesRegex(SourceError, "invalid sce_sys/param.json"):
                inspect_source(root)

    def test_reject_case_collision(self):
        """Reject directory names that differ only by case when supported."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_source(root)
            (root / "ASSETS").mkdir()
            if (root / "assets").exists():
                self.skipTest("filesystem is case insensitive")
            (root / "assets").mkdir()
            with self.assertRaisesRegex(SourceError, "collision"):
                inspect_source(root)

    def test_reject_link(self):
        """Reject a link even when it points inside the staged title."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_source(root)
            try:
                (root / "link").symlink_to(root / "eboot.bin")
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaisesRegex(SourceError, "links"):
                inspect_source(root)

    def test_unportable_names(self):
        """Reject names Windows cannot hold, wherever the scan runs."""
        for name in ("", ".", "..", "name.", "name ", "a:b", 'a"b', "a\x01b"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(SourceError, "unsupported source path"):
                    source._portable_name(name, f"assets/{name}")
        source._portable_name("café.txt", "assets/café.txt")

    def test_folder_must_exist_and_be_a_directory(self):
        """Reject a missing folder and a file given as the folder."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(SourceError, "cannot inspect source folder"):
                inspect_source(root / "missing")
            (root / "file").write_bytes(b"")
            with self.assertRaisesRegex(SourceError, "must be a real directory"):
                inspect_source(root / "file")

    def test_hash_file_checks_the_scan(self):
        """Refuse a file that differs from the scan or cannot be read."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "file.bin"
            path.write_bytes(b"data")
            info = path.stat()
            scanned = SimpleNamespace(st_ino=0, st_dev=0, st_size=info.st_size,
                                      st_mtime_ns=info.st_mtime_ns)
            self.assertEqual(source._hash_file(path, scanned, "file.bin").size, 4)
            scanned.st_size = 5
            with self.assertRaisesRegex(SourceError, "changed during inspection: file.bin"):
                source._hash_file(path, scanned, "file.bin")
            with self.assertRaisesRegex(SourceError, "cannot read source file gone.bin"):
                source._hash_file(Path(directory) / "gone.bin", scanned, "gone.bin")

    def test_metadata_refusals(self):
        """Name each problem with the title's param.json."""
        cases = [
            ("must contain a JSON object", []),
            ("invalid titleId", dict(PARAM, titleId="CUSA00001")),
            ("invalid contentId", dict(PARAM, contentId="UP9000-PPSA99772_00-PKGHELLOWORLD001")),
            ("invalid contentVersion", dict(PARAM, contentVersion="1.0")),
            ("invalid contentVersion", dict(PARAM, contentVersion="100.000.000")),
            ("must be 0 \\(a game\\) or 65536 \\(an app\\), not 1",
             dict(PARAM, applicationCategoryType=1)),
            ("not 65537", dict(PARAM, applicationCategoryType=65537)),
            ("not True", dict(PARAM, applicationCategoryType=True)),
            ("not '65536'", dict(PARAM, applicationCategoryType="65536")),
            ("not 0.0", dict(PARAM, applicationCategoryType=0.0)),
            ("not None", {key: value for key, value in PARAM.items()
                          if key != "applicationCategoryType"}),
            ("applicationDrmType must be \"free\", not 'standard'",
             dict(PARAM, applicationDrmType="standard")),
        ]
        for message, param in cases:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                make_source(root)
                (root / "sce_sys" / "param.json").write_text(json.dumps(param), encoding="utf-8")
                with self.assertRaisesRegex(SourceError, message):
                    inspect_source(root)

    def test_application_types(self):
        """Report a game for category 0 and an app for category 65536."""
        for category, expected in ((0, "game"), (65536, "app")):
            with self.subTest(category=category), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                make_source(root)
                (root / "sce_sys" / "param.json").write_text(
                    json.dumps(dict(PARAM, applicationCategoryType=category)), encoding="utf-8")
                self.assertEqual(inspect_source(root).application_type, expected)
        self.assertEqual(source.APPLICATION_TYPES, {0: "game", 65536: "app"})

    def test_missing_and_oversized_metadata(self):
        """Require param.json and cap its size."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_source(root)
            metadata = root / "sce_sys" / "param.json"
            metadata.write_bytes(b" " * ((1 << 20) + 1))
            with self.assertRaisesRegex(SourceError, "exceeds the supported size"):
                inspect_source(root)
            metadata.unlink()
            with self.assertRaisesRegex(SourceError, "missing sce_sys/param.json"):
                inspect_source(root)


class HelloWorldSourceTests(unittest.TestCase):
    """Compare inventory facts against the captured staged title."""
    def test_reference_source_manifest(self):
        """Confirm the canonical manifest digest, file count, and title ID."""
        default = Path(__file__).resolve().parents[1] / ".artifacts" / "hello-world"
        root = Path(os.environ.get("PS5_PKGKIT_REFERENCE", default)) / "PPSA99771"
        if not root.is_dir():
            self.skipTest("local Hello World staged folder unavailable")
        report = inspect_source(root)
        self.assertEqual(report.manifest_sha256, "faf30c49f4f06010340ed7f0596149c7f21dd923293787c6bd6cc0b5412cac4e")
        self.assertEqual(len(report.files), 8)
        self.assertEqual(report.title_id, "PPSA99771")


if __name__ == "__main__":
    unittest.main()
