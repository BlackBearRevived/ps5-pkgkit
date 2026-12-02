"""Exercise the firmware fake-package size ceilings."""

import unittest

from ps5_pkgkit.format import package_limit
from ps5_pkgkit.format.package_limit import GIB, Firmware, Limit, ParamSizes


class FirmwareTests(unittest.TestCase):
    """Parse and format firmware versions."""
    def test_parse(self):
        """Accept dotted versions and BCD words, and refuse the rest."""
        self.assertEqual(Firmware.parse("13.60"), Firmware(13, 60))
        self.assertEqual(Firmware.parse("5.1"), Firmware(5, 10))
        self.assertEqual(Firmware.parse("0x0550000000000000"), Firmware(5, 50))
        for bad in ("thirteen", "0x0A00000000000000", "0x05A0000000000000", "0.50"):
            with self.subTest(version=bad):
                self.assertIsNone(Firmware.parse(bad))
        self.assertEqual(str(Firmware(5, 1)), "5.01")
        self.assertLess(Firmware(9, 60), Firmware(13, 0))

    def test_required_firmware(self):
        """Read the title's own requirement when it is a string."""
        self.assertEqual(package_limit.required_firmware(
            b'{"requiredSystemSoftwareVersion": "0x0960000000000000"}'), Firmware(9, 60))
        self.assertIsNone(package_limit.required_firmware(b"[]"))
        self.assertIsNone(package_limit.required_firmware(b'{"requiredSystemSoftwareVersion": 1}'))


class SizeTests(unittest.TestCase):
    """Read reserved sizes and format byte counts."""
    def test_param_sizes(self):
        """Find sizes at any depth, as numbers or digit strings."""
        self.assertEqual(package_limit.param_sizes(b'[{"x": {"acSizeInGib": 5}}]'),
                         ParamSizes(5, None))
        self.assertEqual(package_limit.param_sizes(
            b'{"acSizeInGib": true, "kernel": {"acSizeInGib": -1}, "appSizeInGib": " 300 "}'),
            ParamSizes(None, 300))
        self.assertEqual(package_limit.param_sizes(b"{"), ParamSizes())

    def test_gib_and_index_note(self):
        """Drop a trailing .0 and warn about an unmeasured index size."""
        self.assertEqual(package_limit.gib(3 * GIB), "3")
        self.assertEqual(package_limit.gib(3 * GIB + GIB // 2), "3.5")
        self.assertEqual(Limit("x", 10, 20).max_package, 0)
        self.assertIsNone(package_limit.index_note(package_limit.LARGEST_MEASURED_INDEX))
        self.assertIn("51.0 MiB", package_limit.index_note(51 << 20))


class CheckTests(unittest.TestCase):
    """Choose the firmware to check and explain the outcome."""
    def test_bands(self):
        """Apply each firmware line's ceiling."""
        sizes = ParamSizes(app_gib=200)
        self.assertEqual(package_limit.limit_for(Firmware(6, 2), sizes).cap,
                         package_limit.FW550_CAP)
        self.assertEqual(package_limit.limit_for(Firmware(12, 0), sizes).cap, 256 * GIB)

    def test_the_titles_requirement_is_used_from_13(self):
        """Check against a required 13.x firmware without a note."""
        fit = package_limit.check(250 * GIB, None, Firmware(13, 60), ParamSizes())
        self.assertEqual(fit.firmware, Firmware(13, 60))
        self.assertIsNone(fit.note)
        older = package_limit.check(250 * GIB, None, Firmware(9, 0), ParamSizes())
        self.assertEqual(older.firmware, Firmware(13, 0))
        self.assertIsNotNone(older.note)

    def test_refusal_names_the_reserved_space(self):
        """Count the title's add-on reservation against the 13.x ceiling."""
        fit = package_limit.check(445 * GIB, None, None, ParamSizes(ac_gib=10))
        self.assertIn("including the add-on space this title reserves (10 GiB)", fit.refusal)
        self.assertIsNone(fit.note)

    def test_notes_above_256_gib(self):
        """Explain which older lines cannot open a large package."""
        def note(package, app):
            """Return the note for a package size and declared app size."""
            return package_limit.check(package * GIB, None, None, ParamSizes(app_gib=app)).note

        self.assertIn("13.x but not on 7.xx to 12.xx (256 GiB at most) or", note(280, None))
        self.assertIn("not on 7.xx to 10.xx (256 GiB at most)", note(280, 300))
        self.assertIn("300 GiB for this title on 11.xx and 12.xx", note(310, 300))
        self.assertIsNone(note(100, None))


if __name__ == "__main__":
    unittest.main()
