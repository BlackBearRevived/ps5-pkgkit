"""Exercise the build pipeline's choices and refusals with small titles."""

import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from ps5_pkgkit import BuildError, VerificationError, build_package
from ps5_pkgkit import build as build_module
from ps5_pkgkit.format import ampr_index, fself, kraken_compress, package_limit
from ps5_pkgkit.format.selfrepair import LEGACY_MAGIC

import synthetic


def packaged_param(package: Path) -> dict:
    """Return the param.json the package's container carries."""
    data = package.read_bytes()
    container, = struct.unpack_from("<Q", data, 0x58)
    count, table = struct.unpack_from(">I4xI", data, container + 0x10)
    for index in range(count):
        entry_id, offset, length = struct.unpack_from(">I12xII", data,
                                                      container + table + index * 32)
        if entry_id == 0x2000:
            return json.loads(data[container + offset:container + offset + length])
    raise AssertionError("no param.json entry")


class BuildTests(unittest.TestCase):
    """Build flat packages of a minimal title with one change each."""
    def setUp(self):
        """Stage a minimal title in a fresh directory."""
        self._directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._directory.cleanup)
        self.base = Path(self._directory.name)
        self.root = self.base / "title"
        (self.root / "sce_sys").mkdir(parents=True)
        (self.root / "eboot.bin").write_bytes(synthetic.make_elf(b"code"))
        self.write_param(synthetic.PARAM)
        self.output = self.base / "out.pkg"

    def write_param(self, param: dict) -> None:
        """Write the title's param.json."""
        (self.root / "sce_sys" / "param.json").write_text(json.dumps(param, indent=2),
                                                          encoding="utf-8")

    def build(self, **options):
        """Build the flat layout with a fixed timestamp."""
        return build_package(self.root, self.output, kraken=False, timestamp=0, **options)

    def assert_refused(self, message: str, **options) -> None:
        """Check that a build fails with ``message`` and leaves no file behind."""
        with self.assertRaisesRegex(BuildError, message):
            self.build(**options)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.output.with_name(self.output.name + ".partial").exists())

    def test_option_refusals(self):
        """Refuse bad job counts, content IDs and firmware versions."""
        for jobs in (0, True, 1.0):
            with self.subTest(jobs=jobs):
                self.assert_refused("jobs must be a positive integer", jobs=jobs)
        self.assert_refused("content id must be 36 characters", content_id="UP9000-SHORT")
        self.assert_refused("content id must be 36", content_id="UP9000-PPSA99772_00-SYNTHETICTITL€")
        self.assert_refused("'5' is not a firmware version", firmware="5")
        self.assert_refused("'x' is not a firmware version", size_firmware="x")

    def test_source_errors_become_build_errors(self):
        """Report an invalid source as a build error."""
        (self.root / "eboot.bin").unlink()
        self.assert_refused("missing root eboot.bin")

    def test_metadata_is_rewritten(self):
        """Apply the content ID, firmware and DRM rewrites to the packaged copy."""
        param = dict(synthetic.PARAM, versionFileUri="http://example.invalid/v.xml")
        self.write_param(param)
        result = self.build(content_id="UP9000-PPSA99772_00-SYNTHETICTITLE09", firmware="5.10")
        packaged = packaged_param(self.output)
        self.assertEqual(packaged["contentId"], result.content_id)
        self.assertEqual(packaged["requiredSystemSoftwareVersion"], "0x0510000000000000")
        self.assertEqual(packaged["applicationDrmType"], "standard")
        self.assertEqual(packaged["versionFileUri"], "")
        self.assertEqual(packaged["attributePub"], 0)
        source = json.loads((self.root / "sce_sys" / "param.json").read_text(encoding="utf-8"))
        self.assertEqual(source, param)

    def test_app_package(self):
        """Build an app as content type 0x26 and leave its size class alone."""
        self.write_param(dict(synthetic.PARAM, applicationCategoryType=65536))
        result = self.build()
        self.assertEqual(result.application_type, "app")
        packaged = packaged_param(self.output)
        self.assertEqual(packaged["applicationCategoryType"], 65536)
        self.assertEqual(packaged["applicationDrmType"], "standard")
        # Size classes apply to games only, as in PS5Upload.
        self.assertNotIn("attributePub", packaged)
        self.assertFalse(any(w.startswith("size class") for w in result.warnings))
        data = self.output.read_bytes()
        container, = struct.unpack_from("<Q", data, 0x58)
        self.assertEqual(struct.unpack_from(">II", data, container + 0x74), (0x26, 0x06020000))

    def test_game_package_content_type(self):
        """Build a game as content type 0x20."""
        result = self.build()
        self.assertEqual(result.application_type, "game")
        data = self.output.read_bytes()
        container, = struct.unpack_from("<Q", data, 0x58)
        self.assertEqual(struct.unpack_from(">II", data, container + 0x74), (0x20, 0x02020000))

    def test_one_digit_major_version(self):
        """Build and verify a title versioned without a leading zero."""
        self.write_param(dict(synthetic.PARAM, contentVersion="1.000.200"))
        result = self.build()
        self.assertEqual(result.content_version, "1.000.200")
        self.assertEqual(packaged_param(self.output)["contentVersion"], "1.000.200")
        # The header and manifest carry the padded version.
        self.assertIn(b"<contentVersion>01.000.200</contentVersion>", self.output.read_bytes())

    def test_executable_warnings(self):
        """Report refused, unconfirmed and repaired executables."""
        modules = self.root / "sce_module"
        modules.mkdir()
        bad = bytearray(synthetic.make_elf(b"code"))
        bad[4] = 1
        (modules / "bad.prx").write_bytes(bad)
        newer = bytearray(fself.sign(synthetic.make_elf(b"code")))
        newer[4:8] = bytes([0x10, 0x01, 0x01, 0x12])
        struct.pack_into("<I", newer, 8, 0x1000_0101)
        (modules / "newer.prx").write_bytes(newer)
        legacy = LEGACY_MAGIC + bytes(0x40)
        (self.root / "data.self").write_bytes(legacy)
        warnings = "\n".join(self.build().warnings)
        self.assertIn("can't sign sce_module/bad.prx: not a 64-bit little-endian ELF", warnings)
        self.assertIn("make_fself's newer header: sce_module/newer.prx", warnings)
        self.assertIn("repairing data.self: older signature rewritten", warnings)

    def test_asset_packed_title_keeps_its_index(self):
        """Keep a packed title's index and point it at the signed sizes."""
        (self.root / "ampr_assets.index").write_bytes(b"AMPRPAK4" + bytes(8))
        self.assert_refused("lz4 asset packs but no readable ampr_emu.index")
        eboot_size = (self.root / "eboot.bin").stat().st_size
        index = ampr_index.build([("eboot.bin", eboot_size), ("ampr_assets.index", 16)], 0)
        (self.root / ampr_index.NAME).write_bytes(index)
        warnings = "\n".join(self.build().warnings)
        self.assertIn("keeping the lz4-packed title's ampr_emu.index", warnings)
        self.assertIn("ampr_emu.index: 1 record(s) set to the signed sizes", warnings)

    def test_size_refusal_and_notes(self):
        """Refuse a package past its ceiling and pass notes on as warnings."""
        refusal = package_limit.Fit(package_limit.Firmware(13, 0), None, "too large", None)
        with patch.object(package_limit, "check", return_value=refusal):
            self.assert_refused("too large")
        note = package_limit.Fit(package_limit.Firmware(13, 0), None, None, "a note")
        with patch.object(package_limit, "check", return_value=note), \
                patch.object(package_limit, "index_note", return_value="an index note"):
            warnings = self.build().warnings
        self.assertIn("a note", warnings)
        self.assertIn("an index note", warnings)

    def test_stored_level_starts_no_workers(self):
        """Keep raw blocks in this process however many jobs are allowed."""
        with patch.object(kraken_compress, "ProcessPoolExecutor") as pool:
            build_package(self.root, self.output, level="stored", jobs=8, timestamp=0)
        pool.assert_not_called()

    def test_failed_verification_removes_the_partial_file(self):
        """Delete the partial package when its own check fails."""
        with patch.object(build_module, "verify_package", side_effect=VerificationError("broken")):
            self.assert_refused("the built package failed verification: broken")


if __name__ == "__main__":
    unittest.main()
