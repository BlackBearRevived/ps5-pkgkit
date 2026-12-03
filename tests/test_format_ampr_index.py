"""Exercise the ``ampr_emu.index`` writer, reader and module scan."""

import struct
import unittest

from ps5_pkgkit.format import ampr_index
from ps5_pkgkit.format.ampr_index import HEADER, SCAN_LIMIT


def program(segments: list[tuple[int, int, int]], size: int) -> bytearray:
    """Return an ELF of ``size`` bytes with (type, offset, size) program headers."""
    data = bytearray(size)
    data[:4] = b"\x7fELF"
    struct.pack_into("<Q", data, 0x20, 0x40)
    struct.pack_into("<HH", data, 0x36, 0x38, len(segments))
    for index, (kind, offset, length) in enumerate(segments):
        struct.pack_into("<IIQQQQ", data, 0x40 + index * 0x38, kind, 4, offset, 0, 0, length)
    return data


def wrapped(elf: bytes, load_index: int, at: int, size: int) -> bytes:
    """Return ``elf`` behind a one-segment SELF header naming ``load_index``."""
    head = bytearray(0x40)
    head[:4] = b"\x54\x14\xF5\xEE"
    struct.pack_into("<H", head, 0x18, 1)
    struct.pack_into("<QQQ", head, 0x20, load_index << 20, at, size)
    return bytes(head) + elf


class PathTests(unittest.TestCase):
    """Apply the runtime's path rules."""
    def test_problems(self):
        """Name each reason the runtime refuses a path."""
        cases = {
            b"/app0/" + b"a/" * 600: "paths under 1024 bytes",
            b"/app0/" + b"a" * 300: "longer than 255 bytes",
            b"/data/file": "does not start with /app0/",
            b"/app0/a\0b": "NUL byte",
            b"/app0/a\\b": "backslash",
            b"/app0/a//b": "empty",
            b"/app0/./a": '"."',
        }
        for path, message in cases.items():
            with self.subTest(path=path[:24]):
                self.assertIn(message, ampr_index.path_problem(path))
        self.assertIsNone(ampr_index.path_problem(b"/APP0/Data/file.bin"))

    def test_hash_folds_case_and_separators(self):
        """Hash a path's key, never zero."""
        self.assertEqual(ampr_index.path_hash("/app0/A\\B"), ampr_index.path_hash("/app0/a/b"))
        self.assertGreaterEqual(ampr_index.path_hash(""), 1)


class BuildParseTests(unittest.TestCase):
    """Write an index and read it back."""
    def test_every_path_is_found_through_its_slot(self):
        """Probe the slot table as the runtime does, for many paths."""
        files = [(f"data/file{index:03d}.bin", index) for index in range(40)]
        data = ampr_index.build(files, -5)
        entries = ampr_index.parse(data)
        self.assertEqual(sorted((e.path, e.size, e.mtime) for e in entries),
                         sorted((path, size, -5) for path, size in files))
        slots_at, = struct.unpack_from("<Q", data, 0x20)
        count, = struct.unpack_from("<I", data, 0x2C)
        self.assertEqual(count, 128)
        for number, entry in enumerate(entries):
            value = ampr_index.path_hash("/app0/" + entry.path)
            at = value & (count - 1)
            while True:
                stored, index, _ = struct.unpack_from("<QII", data, slots_at + at * 16)
                self.assertNotEqual(index, 0, entry.path)
                if stored == value and index == number + 1:
                    break
                at = (at + 1) % count
        self.assertEqual(ampr_index.size_at(3), HEADER + 3 * 24 + 8)

    def test_refusals(self):
        """Refuse an empty list and a path the runtime would refuse."""
        with self.assertRaisesRegex(ValueError, "would list no file"):
            ampr_index.build([], 0)
        with self.assertRaisesRegex(ValueError, "backslash"):
            ampr_index.build([("a\\b", 1)], 0)

    def test_malformed_indexes(self):
        """Return None for each kind of damage."""
        good = ampr_index.build([("file.bin", 1)], 0)

        def changed(offset, data):
            """Return the index with bytes replaced at ``offset``."""
            out = bytearray(good)
            out[offset:offset + len(data)] = data
            return bytes(out)

        path_at = HEADER + 24
        cases = {
            "version": changed(8, (4).to_bytes(4, "little")),
            "record size": changed(12, (16).to_bytes(4, "little")),
            "paths cut short": good[:path_at + 4],
            "length past paths": changed(HEADER + 4, (99).to_bytes(4, "little")),
            "no terminator": changed(HEADER + 4, (5).to_bytes(4, "little")),
            "utf-8": changed(path_at + 6, b"\xff"),
            "root": changed(path_at + 1, b"b"),
            "short": good[:16],
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.assertIsNone(ampr_index.parse(data))


class PackedKindTests(unittest.TestCase):
    """Detect asset-pack indexes."""
    def test_packed_kind(self):
        """Name the compression of a recognized pack index."""
        heads = {"ampr_assets.index": b"AMPRPAK4\0", "AMPR_ZSTD.INDEX": b"AMPRZPK1\0",
                 "ampr_zstd.index": b"WRONGMAG\0"}
        read = heads.__getitem__
        self.assertEqual(ampr_index.packed_kind({"ampr_assets.index": 9}, read), "lz4")
        self.assertEqual(ampr_index.packed_kind({"AMPR_ZSTD.INDEX": 9}, read), "zstd")
        self.assertIsNone(ampr_index.packed_kind({"ampr_zstd.index": 9}, read))
        self.assertIsNone(ampr_index.packed_kind({"ampr_assets.index": 4}, read))


class ModuleScanTests(unittest.TestCase):
    """Find libSceAmpr through a module's dynamic segment."""
    def test_dynamic_segment_of_an_elf(self):
        """Return the load segment that holds the dynamic section."""
        elf = program([(1, 0x100, 0x80), (2, 0x140, 0x10)], 0x200)
        self.assertEqual(ampr_index._dynamic_segment(bytes(elf)), (0x100, 0x80))
        self.assertIsNone(ampr_index._dynamic_segment(bytes(program([(1, 0x100, 0x80)], 0x200))))
        self.assertIsNone(ampr_index._dynamic_segment(
            bytes(program([(1, 0x100, 0x10), (2, 0x140, 0x10)], 0x200))))
        self.assertIsNone(ampr_index._dynamic_segment(b"MZ" + bytes(0x100)))
        self.assertIsNone(ampr_index._dynamic_segment(b"\x7fELF" + bytes(0x10)))
        broken = program([(1, 0x100, 0x80), (2, 0x140, 0x10)], 0x200)
        struct.pack_into("<Q", broken, 0x20, 0x1_0000)
        self.assertIsNone(ampr_index._dynamic_segment(bytes(broken)))

    def test_dynamic_segment_of_a_self(self):
        """Map the ELF's load segment to the SELF segment that stores it."""
        elf = bytes(program([(1, 0x100, 0x80), (2, 0x140, 0x10)], 0x200))
        self.assertEqual(ampr_index._dynamic_segment(wrapped(elf, 0, 0x400, 0x80)), (0x400, 0x80))
        self.assertIsNone(ampr_index._dynamic_segment(wrapped(elf, 1, 0x400, 0x80)))
        self.assertIsNone(ampr_index._dynamic_segment(wrapped(b"junk" + elf[4:], 0, 0x400, 0x80)))
        self.assertIsNone(ampr_index._dynamic_segment(b"\x54\x14\xF5\xEE" + bytes(0x10)))

    def test_imports_past_the_scan_window(self):
        """Search the dynamic segment, or the tail when there are no headers."""
        name = ampr_index.AMPR_LIB
        elf = program([(1, SCAN_LIMIT + 0x100, 0x100), (2, SCAN_LIMIT + 0x100, 0x10)],
                      SCAN_LIMIT + 0x400)
        elf[SCAN_LIMIT + 0x180:SCAN_LIMIT + 0x180 + len(name)] = name
        self.assertTrue(ampr_index.imports_ampr(bytes(elf)))
        moved = bytearray(elf)
        moved[SCAN_LIMIT + 0x180:SCAN_LIMIT + 0x180 + len(name)] = bytes(len(name))
        moved[SCAN_LIMIT + 0x300:SCAN_LIMIT + 0x300 + len(name)] = name
        self.assertFalse(ampr_index.imports_ampr(bytes(moved)))
        headerless = bytes(SCAN_LIMIT + 0x100) + name
        self.assertTrue(ampr_index.imports_ampr(headerless))
        self.assertFalse(ampr_index.imports_ampr(bytes(0x100) + b"libSceAmp"))


if __name__ == "__main__":
    unittest.main()
