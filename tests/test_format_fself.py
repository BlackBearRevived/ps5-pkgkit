"""Exercise fake signing's refusals, header kinds and warnings."""

import struct
import unittest

from ps5_pkgkit.format import fself

from synthetic import make_elf

PREFIX = b"UP9000-PPSA99772_00"


def elf_with(segments: list[tuple[int, int, int]], size: int, *, phoff: int = 0x40) -> bytearray:
    """Return an unsigned ELF of ``size`` bytes with the given segments.

    Args:
        segments: (type, offset, file size) for each program header.
        size: Total file size.
        phoff: Offset of the program header table.
    """
    data = bytearray(make_elf(b"")[:0x40])
    data += bytes(size - len(data))
    struct.pack_into("<Q", data, 0x20, phoff)
    struct.pack_into("<H", data, 0x38, len(segments))
    for index, (kind, offset, length) in enumerate(segments):
        struct.pack_into("<IIQQQQQQ", data, phoff + index * 0x38,
                         kind, 4, offset, 0, 0, length, length, 0x10)
    for _, offset, length in segments:
        data[offset:offset + length] = bytes((offset + i) & 0xFF for i in range(length))
    return data


class SignRefusalTests(unittest.TestCase):
    """Refuse ELFs that make_fself does not accept."""
    def test_header_refusals(self):
        """Name the header field that is wrong."""
        def changed(offset, fmt, value):
            """Return make_elf's output with one field packed."""
            data = bytearray(make_elf(b"payload"))
            struct.pack_into(fmt, data, offset, value)
            return bytes(data)

        cases = {
            "not a 64-bit little-endian ELF": changed(4, "B", 1),
            "not an x86-64 ELF version 1": changed(0x12, "<H", 0x28),
            "unsupported header entry size": changed(0x36, "<H", 0x20),
            "program headers past the end": changed(0x38, "<H", 50),
            "segment 0 runs past the end": changed(0x40 + 0x20, "<Q", 1 << 20),
        }
        for message, data in cases.items():
            with self.subTest(message=message):
                with self.assertRaisesRegex(fself.FselfError, message):
                    fself.sign(data)

    def test_headers_too_large(self):
        """Refuse a program header table that pushes the header past 64 KiB."""
        data = elf_with([(fself.PT_LOAD, 0x100, 0x10)], 0x10100, phoff=0x10000)
        with self.assertRaisesRegex(fself.FselfError, "headers too large"):
            fself.sign(bytes(data))

    def test_version_segment_is_appended(self):
        """Append the SCE version segment after the copied segments."""
        data = elf_with([(fself.PT_LOAD, 0x100, 0x40), (fself.PT_SCE_VERSION, 0x140, 0x20)],
                        0x160)
        signed = fself.sign(bytes(data), PREFIX)
        file_size = int.from_bytes(signed[0x10:0x18], "little")
        self.assertEqual(len(signed), file_size + 0x20)
        self.assertEqual(signed[file_size:], bytes(data[0x140:0x160]))

    def test_names_without_extension(self):
        """Treat a name without an extension as data."""
        self.assertFalse(fself.executable("bin/Makefile"))
        self.assertTrue(fself.executable("sce_module/EBOOT2.BIN"))


class HeaderKindTests(unittest.TestCase):
    """Classify fake SELF headers."""
    def setUp(self):
        """Sign a small ELF."""
        self.signed = bytearray(fself.sign(make_elf(b"payload"), PREFIX))

    def test_kinds(self):
        """Recognise the known and newer layouts and refuse the rest."""
        size = len(self.signed)
        self.assertEqual(fself.header_kind(bytes(self.signed), size)[0], "known")
        self.assertEqual(fself.header_kind(b"\x7fELF" + bytes(12), size), ("none", 0))
        small = bytearray(self.signed)
        struct.pack_into("<H", small, 0xC, 0x20)
        self.assertEqual(fself.header_kind(bytes(small), size), ("none", 0))
        newer = bytearray(self.signed)
        newer[4:8] = bytes([0x10, 0x01, 0x01, 0x12])
        struct.pack_into("<I", newer, 8, 0x1000_0101)
        self.assertEqual(fself.header_kind(bytes(newer), size), ("unconfirmed", 0))
        wrong_key = bytearray(self.signed)
        struct.pack_into("<I", wrong_key, 8, 0x202)
        self.assertEqual(fself.header_kind(bytes(wrong_key), size), ("none", 0))
        self.assertIsNone(fself.content_id_at(bytes(wrong_key), size))

    def test_content_id_needs_a_fake_program_type(self):
        """Refuse a known header whose program type is not the fake one."""
        header_size = int.from_bytes(self.signed[0xC:0xE], "little")
        block = header_size - fself.NPDRM_BLOCK
        struct.pack_into("<Q", self.signed, block - fself.EX_INFO + 8, 2)
        self.assertIsNone(fself.content_id_at(bytes(self.signed), len(self.signed)))
        self.assertIsNone(fself.restamp(bytes(self.signed), PREFIX))


class SigningReportTests(unittest.TestCase):
    """Describe every kind of signing change."""
    def test_describe(self):
        """List at most ten names and report the other changes."""
        report = fself.Signing(
            signed=[f"m{index}.prx" for index in range(12)],
            refused=[("bad.elf", "not a 64-bit little-endian ELF")],
            restamped=["eboot.bin"],
            unconfirmed=["new.prx"],
            resized=2)
        lines = report.describe()
        self.assertIn("fake-signing 12 unsigned executable(s)", lines[0])
        self.assertTrue(lines[0].endswith("m9.prx and 2 more"))
        self.assertEqual(lines[1], "ampr_emu.index: 2 record(s) set to the signed sizes")
        self.assertIn("content id set in 1 already signed executable(s): eboot.bin", lines[2])
        self.assertEqual(lines[3], "can't sign bad.elf: not a 64-bit little-endian ELF, "
                                   "left as it is")
        self.assertIn("make_fself's newer header: new.prx", lines[4])
        self.assertEqual(fself.Signing().describe(), [])


if __name__ == "__main__":
    unittest.main()
