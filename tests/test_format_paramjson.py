"""Exercise byte-preserving ``param.json`` edits and the packaging rules."""

import json
import unittest

from ps5_pkgkit.format import paramjson, sdkrules


class ParseAndSpanTests(unittest.TestCase):
    """Decode metadata and locate quoted values."""
    def test_parse_accepts_a_byte_order_mark_and_rejects_bad_input(self):
        """Return the value for valid JSON and None for anything else."""
        self.assertEqual(paramjson.parse(b"\xef\xbb\xbf{\"a\": 1}"), {"a": 1})
        self.assertIsNone(paramjson.parse(b"{"))
        self.assertIsNone(paramjson.parse(b"\xff\xfe"))

    def test_string_value_span(self):
        """Find the value between its quotes, or None when it is not a string."""
        text = '{"name": "value"}'
        start, end = paramjson.string_value_span(text, '"name"')
        self.assertEqual(text[start:end], "value")
        self.assertIsNone(paramjson.string_value_span(text, '"other"'))
        self.assertIsNone(paramjson.string_value_span('"name"', '"name"'))
        self.assertIsNone(paramjson.string_value_span('{"name": 1}', '"name"'))
        self.assertIsNone(paramjson.string_value_span('{"name": "open', '"name"'))

    def test_set_string_value_keeps_the_rest_of_the_file(self):
        """Change only the value's bytes."""
        data = b'{\n  "a": "x",\n  "b": "y"\n}'
        self.assertEqual(paramjson.set_string_value(data, '"b"', "long value"),
                         b'{\n  "a": "x",\n  "b": "long value"\n}')
        self.assertIsNone(paramjson.set_string_value(data, '"c"', "z"))


class InsertTests(unittest.TestCase):
    """Insert fields in the object's own style."""
    def test_indented_lf(self):
        """Follow the first member's indentation with LF newlines."""
        data = b'{\n  "a": 1\n}'
        out = paramjson.insert_field(data, "n", "v")
        self.assertEqual(out, b'{\n  "n": "v",\n  "a": 1\n}')
        self.assertEqual(json.loads(out), {"n": "v", "a": 1})

    def test_indented_crlf(self):
        """Follow tab indentation with CRLF newlines."""
        data = b'{\r\n\t"a": 1\r\n}'
        self.assertEqual(paramjson.insert_raw_field(data, "n", "2"),
                         b'{\r\n\t"n": 2,\r\n\t"a": 1\r\n}')

    def test_compact(self):
        """Insert without spaces into a single-line object."""
        self.assertEqual(paramjson.insert_raw_field(b'{"a":1}', "n", "2"), b'{"n":2,"a":1}')

    def test_no_object(self):
        """Refuse input without an opening brace."""
        self.assertIsNone(paramjson.insert_raw_field(b"[]", "n", "2"))


class RewriteTests(unittest.TestCase):
    """Rewrite the packaged metadata's fields."""
    def test_drm_rewrite(self):
        """Set the DRM type to standard unless it already is."""
        out = paramjson.drm_rewrite(b'{"applicationDrmType": "free"}')
        self.assertEqual(json.loads(out)["applicationDrmType"], "standard")
        self.assertIsNone(paramjson.drm_rewrite(b'{"applicationDrmType": "Standard"}'))
        self.assertIsNone(paramjson.drm_rewrite(b'{"titleId": "PPSA00000"}'))

    def test_launch_rewrite_clears_launch_fields(self):
        """Blank the version URI and sharing IDs and drop the patch versions."""
        data = json.dumps({
            "originContentVersion": "01.000.000",
            "versionFileUri": "http://example.invalid/version.xml",
            "serviceIdForSharing": ["AB1234_00", "CD5678_00"],
            "targetContentVersion": "01.000.000",
            "titleId": "PPSA00000",
        }, indent=2).encode()
        out = paramjson.launch_rewrite(data)
        parsed = json.loads(out)
        self.assertEqual(parsed["versionFileUri"], "")
        self.assertNotIn("originContentVersion", parsed)
        self.assertNotIn("targetContentVersion", parsed)
        self.assertEqual(parsed["serviceIdForSharing"], [" " * 9, " " * 9])
        self.assertEqual(parsed["titleId"], "PPSA00000")
        self.assertIsNone(paramjson.launch_rewrite(out))

    def test_remove_string_field(self):
        """Remove a field with the comma on either side, or refuse."""
        self.assertEqual(paramjson.remove_string_field(b'{"k": "v", "a": 1}', '"k"'),
                         b'{"a": 1}')
        self.assertEqual(paramjson.remove_string_field(b'{"a": 1, "k": "v"}', '"k"'),
                         b'{"a": 1}')
        self.assertIsNone(paramjson.remove_string_field(b'{"k": "v"}', '"k"'))
        self.assertIsNone(paramjson.remove_string_field(b'{"k": 1}', '"k"'))
        self.assertIsNone(paramjson.remove_string_field(b'{"a": 1}', '"k"'))

    def test_blank_string_array(self):
        """Blank strings in place, or refuse when nothing changes."""
        self.assertEqual(paramjson.blank_string_array(b'{"k": ["ab", "c"]}', '"k"'),
                         b'{"k": ["  ", " "]}')
        self.assertIsNone(paramjson.blank_string_array(b'{"k": ["  "]}', '"k"'))
        self.assertIsNone(paramjson.blank_string_array(b'{"a": []}', '"k"'))
        self.assertIsNone(paramjson.blank_string_array(b'{"k": 1}', '"k"'))
        self.assertIsNone(paramjson.blank_string_array(b'{"k": ["a"', '"k"'))

    def test_title_id_from_content_id(self):
        """Take the segment between the first dash and underscore."""
        self.assertEqual(paramjson.title_id_from_content_id(
            "UP9000-PPSA00000_00-ABCDEFGHIJKLMNOP"), "PPSA00000")
        self.assertIsNone(paramjson.title_id_from_content_id("UP9000"))
        self.assertIsNone(paramjson.title_id_from_content_id("UP9000-PPSA00000"))
        self.assertIsNone(paramjson.title_id_from_content_id("UP9000-_00"))

    def test_content_id_rewrite(self):
        """Replace or insert the content and title IDs."""
        content_id = "UP9000-PPSA11111_00-ABCDEFGHIJKLMNOP"
        data = b'{\n  "contentId": "UP9000-PPSA00000_00-ABCDEFGHIJKLMNOP"\n}'
        parsed = json.loads(paramjson.content_id_rewrite(data, content_id))
        self.assertEqual(parsed, {"contentId": content_id, "titleId": "PPSA11111"})
        same = json.dumps({"contentId": content_id, "titleId": "PPSA11111"}).encode()
        self.assertEqual(paramjson.content_id_rewrite(same, content_id), same)
        self.assertIsNone(paramjson.content_id_rewrite(b"{", content_id))
        self.assertIsNone(paramjson.content_id_rewrite(same, "no-title"))

    def test_firmware_word(self):
        """Encode dotted versions and accept exact hexadecimal words."""
        self.assertEqual(paramjson.firmware_word("5.10"), "0x0510000000000000")
        self.assertEqual(paramjson.firmware_word(" 9.6 "), "0x0960000000000000")
        self.assertEqual(paramjson.firmware_word("0x0123456789abcdef"), "0x0123456789ABCDEF")
        for bad in ("0x12", "0x012345678zabcdef", "5", ".10", "5.", "123.1", "5.123",
                    "a.b", "5.²"):
            with self.subTest(version=bad):
                self.assertIsNone(paramjson.firmware_word(bad))

    def test_firmware_rewrite(self):
        """Replace the required system software version."""
        data = b'{"requiredSystemSoftwareVersion": "0x0000000000000000"}'
        out = paramjson.firmware_rewrite(data, "0x0510000000000000")
        self.assertEqual(json.loads(out)["requiredSystemSoftwareVersion"], "0x0510000000000000")

    def test_content_version_word(self):
        """Pack eight digits as BCD, or refuse anything else."""
        self.assertEqual(paramjson.content_version_word(b'{"contentVersion": "01.020.300"}'),
                         0x01020300)
        self.assertIsNone(paramjson.content_version_word(b"{"))
        self.assertIsNone(paramjson.content_version_word(b'{"contentVersion": 1}'))
        self.assertIsNone(paramjson.content_version_word(b'{"contentVersion": "1.0"}'))
        # A one-digit major version is read with its leading zero.
        self.assertEqual(paramjson.content_version_word(b'{"contentVersion": "1.000.200"}'),
                         0x01000200)


class ExclusionTests(unittest.TestCase):
    """Leave generated and auxiliary files out of the package."""
    def test_excluded(self):
        """Name a reason for each excluded path and None for the rest."""
        cases = {
            "sce_suppl/file.bin": "reserved/SDK-generated directory",
            "project.GP5": "build-project file",
            "title.playgo-scenario.json": "build-project scenario sidecar",
            "sce_sys/param.sfo": "generated by packaging; a stale copy",
            "sce_sys/eboot.bin.auth_info": "decryption sidecar from an extraction",
        }
        for path, reason in cases.items():
            with self.subTest(path=path):
                self.assertEqual(sdkrules.excluded(path), reason)
        for path in ("eboot.bin", "sce_sc", "sce_sys/about/param.sfo", "sce_sys/param.json"):
            with self.subTest(path=path):
                self.assertIsNone(sdkrules.excluded(path))


class SizeClassTests(unittest.TestCase):
    """Choose the size class and add-on mount level."""
    def test_classes_by_size(self):
        """Move to larger classes as the estimate grows."""
        small = sdkrules.choose_size_class(10 * 1024, 3, 0)
        self.assertEqual((small.attribute, small.mount_level), (0, 0))
        self.assertEqual(small.estimated, 10 * 1024 + 512 * sdkrules.MIB + 3 * 4096)
        self.assertEqual(sdkrules.choose_size_class(170_000_000_000, 1, 0).attribute, 1)
        self.assertEqual(sdkrules.choose_size_class(200_000_000_000, 1, 0).attribute, 2)

    def test_mount_level_steps_down(self):
        """Lower the mount level when the estimate exceeds its limit."""
        self.assertEqual(sdkrules.choose_size_class(50_000_000_000, 1, 2).mount_level, 2)
        stepped = sdkrules.choose_size_class(150_000_000_000, 1, 2)
        self.assertEqual((stepped.attribute, stepped.mount_level), (0, 1))
        dropped = sdkrules.choose_size_class(200_000_000_000, 1, 2)
        self.assertEqual((dropped.attribute, dropped.mount_level), (2, 0))

    def test_refusals(self):
        """Refuse an unknown mount level and too many files for class 2."""
        with self.assertRaisesRegex(ValueError, "must be 0, 1 or 2"):
            sdkrules.choose_size_class(0, 1, 3)
        with self.assertRaisesRegex(ValueError, "at most 500000 files"):
            sdkrules.choose_size_class(200_000_000_000, 600_000, 0)

    def test_size_class_rewrite(self):
        """Insert or update attributePub and lower the mount level."""
        self.assertIsNone(sdkrules.size_class_rewrite(b"{", 0, 1))
        self.assertIsNone(sdkrules.size_class_rewrite(b'{"applicationCategoryType": 1}', 0, 1))
        self.assertIsNone(sdkrules.size_class_rewrite(
            b'{"applicationCategoryType": 0, "attributePub": 0}', 0, 1))
        data, summary = sdkrules.size_class_rewrite(b'{"applicationCategoryType": 0}', 0, 1)
        self.assertEqual(json.loads(data)["attributePub"], 0)
        self.assertIn("attributePub=0", summary)
        data, _ = sdkrules.size_class_rewrite(
            b'{"applicationCategoryType": 0, "attributePub": 1}', 0, 1)
        self.assertEqual(json.loads(data)["attributePub"], 0)
        data, summary = sdkrules.size_class_rewrite(
            b'{"applicationCategoryType": 0, "attributePub": 0, '
            b'"kernel": {"addcontMountLevel": 2}}', 150_000_000_000, 1)
        self.assertEqual(json.loads(data)["kernel"]["addcontMountLevel"], 1)
        self.assertIn("kernel.addcontMountLevel 2 -> 1", summary)

    def test_size_class_rewrite_refuses_unwritable_fields(self):
        """Refuse when a parsed field cannot be found in the text."""
        with self.assertRaisesRegex(ValueError, "attributePub could not be rewritten"):
            sdkrules.size_class_rewrite(
                b'{"applicationCategoryType": 0, "attribute\\u0050ub": 1}', 0, 1)
        with self.assertRaisesRegex(ValueError, "addcontMountLevel could not be rewritten"):
            sdkrules.size_class_rewrite(
                b'{"applicationCategoryType": 0, "attributePub": 0, '
                b'"kernel": {"addcont\\u004dountLevel": 2}}', 150_000_000_000, 1)


if __name__ == "__main__":
    unittest.main()
