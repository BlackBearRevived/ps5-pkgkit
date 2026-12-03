"""Exercise the behaviour ported from PS5Upload 13.0.19's package builder.

Covers fake signing and content ID stamps, the raw stored Kraken level,
``ampr_emu.index``, chunk-table languages, size ceilings and empty
directories, with synthetic inputs only.
"""

import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from ps5_pkgkit import build_package, inspect_source, verify_package
from ps5_pkgkit.format import ampr_index, fself, kraken, package_limit, plan, scenario

PARAM = {
    "titleId": "PPSA99771",
    "contentId": "UP9000-PPSA99771_00-PKGHELLOWORLD001",
    "contentVersion": "01.000.000",
    "applicationCategoryType": 0,
    "applicationDrmType": "free",
    "localizedParameters": {"defaultLanguage": "en-US",
                            "en-US": {"titleName": "Parity"}},
    "requiredSystemSoftwareVersion": "0x0000000000000000",
}
PREFIX = b"UP9000-PPSA99771_00"


def make_elf(payload: bytes = b"\xC3" * 0x300, *, imports: bytes = b"") -> bytes:
    """Return a minimal PS5 executable ELF with one load segment.

    Args:
        payload: Segment bytes.
        imports: Optional bytes appended to the segment, such as a library
            name.
    """
    body = payload + imports
    ehdr = bytearray(0x40)
    ehdr[:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<HHI", ehdr, 0x10, fself.ET_SCE_EXEC_ASLR, 0x3E, 1)
    struct.pack_into("<QQQ", ehdr, 0x18, 0, 0x40, 0)
    struct.pack_into("<HHHHHH", ehdr, 0x34, 0x40, 0x38, 1, 0x40, 0, 0)
    offset = 0x100
    phdr = struct.pack("<IIQQQQQQ", fself.PT_LOAD, 5, offset, 0, 0, len(body), len(body), 0x4000)
    data = bytearray(ehdr + phdr)
    data += bytes(offset - len(data))
    return bytes(data + body)


def make_source(root: Path, eboot: bytes) -> None:
    """Create a staged title with the given executable."""
    (root / "sce_sys").mkdir(parents=True)
    (root / "eboot.bin").write_bytes(eboot)
    (root / "sce_sys" / "param.json").write_text(json.dumps(PARAM), encoding="utf-8")


class FselfTests(unittest.TestCase):
    """Sign raw ELFs and stamp content IDs into fake SELFs."""
    def test_sign_writes_the_fake_self_layout(self):
        """Check the header, digest, NPDRM prefix and copied segment."""
        elf = make_elf()
        signed = fself.sign(elf, PREFIX)
        self.assertEqual(signed[:8], bytes([0x4F, 0x15, 0x3D, 0x1D, 0, 1, 1, 0x12]))
        header_size = int.from_bytes(signed[0xC:0xE], "little")
        at = fself.content_id_at(signed[:header_size], len(signed))
        self.assertIsNotNone(at)
        self.assertEqual(signed[at:at + 19], PREFIX)
        self.assertIn(hashlib.sha256(elf).digest(), signed[:header_size])
        self.assertIn(elf[0x100:], signed)
        self.assertEqual(int.from_bytes(signed[0x10:0x18], "little"), len(signed))

    def test_sign_without_prefix_leaves_zeros(self):
        """Check that an unknown content ID leaves the NPDRM field zero."""
        signed = fself.sign(make_elf())
        at = fself.content_id_at(signed[:0x1000], len(signed))
        self.assertEqual(signed[at:at + 19], bytes(19))

    def test_restamp_only_changes_a_different_prefix(self):
        """Restamp a fake SELF and leave a matching one alone."""
        signed = fself.sign(make_elf())
        stamped = fself.restamp(signed, PREFIX)
        self.assertEqual(len(stamped), len(signed))
        self.assertEqual(sum(a != b for a, b in zip(signed, stamped)), 19)
        self.assertIsNone(fself.restamp(stamped, PREFIX))

    def test_non_executables_and_bad_elves_are_refused(self):
        """Reject a truncated ELF and recognise executables by name."""
        with self.assertRaises(fself.FselfError):
            fself.sign(make_elf()[:0x40])
        self.assertTrue(fself.executable("eboot.bin"))
        self.assertTrue(fself.executable("sce_module/libc.PRX"))
        self.assertFalse(fself.executable("assets/data.bin"))
        self.assertIsNone(fself.content_id_prefix("short"))


class StoredLevelTests(unittest.TestCase):
    """Keep every block raw at the stored level."""
    def test_stored_level_keeps_raw_halves(self):
        """Check that a full block becomes two raw halves that decode back."""
        block = bytes(range(256)) * 1024
        halves = kraken.encode_block_at(block, "stored")
        self.assertEqual([half.kind for half in halves], ["raw", "raw"])
        self.assertEqual(kraken.decode_block(halves, len(block)), block)


class AmprIndexTests(unittest.TestCase):
    """Build, parse and validate AMPRIDX3 tables."""
    def test_round_trip_and_rules(self):
        """Round-trip records and refuse case collisions and bad paths."""
        data = ampr_index.build([("eboot.bin", 10), ("Assets/A.bin", 3)], 7)
        self.assertEqual(data[:8], b"AMPRIDX3")
        entries = ampr_index.parse(data)
        self.assertEqual({(e.path, e.size, e.mtime) for e in entries},
                         {("eboot.bin", 10, 7), ("Assets/A.bin", 3, 7)})
        with self.assertRaises(ValueError):
            ampr_index.build([("a.bin", 1), ("A.bin", 1)], 0)
        with self.assertRaises(ValueError):
            ampr_index.build([("a/../b", 1)], 0)
        self.assertIsNone(ampr_index.parse(b"nope"))

    def test_imports_ampr_scans_the_module(self):
        """Find the library name in a module's bytes."""
        self.assertTrue(ampr_index.imports_ampr(make_elf(imports=b"libSceAmpr.sprx")))
        self.assertFalse(ampr_index.imports_ampr(make_elf()))


class LanguageTests(unittest.TestCase):
    """Resolve PlayGo languages from a stale chunk table."""
    def test_chunk_mask_languages(self):
        """Read fr-FR and de-DE from the mask and honour the param default."""
        chunk = bytearray(0x40)
        chunk[:4] = b"plgx"
        chunk[0x38:0x40] = ((1 << 61) | (1 << 59)).to_bytes(8, "little")
        param = json.dumps(PARAM).encode()
        game = scenario.game_languages(b"", param, bytes(chunk))
        self.assertEqual(game.supported, ("fr-FR", "de-DE"))
        self.assertEqual(game.default, "fr-FR")
        self.assertEqual(scenario.languages_of_mask(0xFFFF_FFFF_FFFF_FFFF), ())
        everything = json.loads(scenario.build(b"", param, "all", bytes(chunk)))
        self.assertEqual(len(everything["chunkSupportedLanguages"]), 31)
        self.assertEqual(everything["chunkDefaultLanguage"], "fr-FR")


class PackageLimitTests(unittest.TestCase):
    """Apply each firmware line's fake-package ceiling."""
    def test_ceilings(self):
        """Check the bands, the add-on reservation and the refusal text."""
        gib = package_limit.GIB
        sizes = package_limit.ParamSizes(ac_gib=10, app_gib=300)
        self.assertIsNone(package_limit.limit_for(package_limit.Firmware(5, 10), sizes))
        self.assertEqual(package_limit.limit_for(package_limit.Firmware(9, 60), sizes).cap, 256 * gib)
        self.assertEqual(package_limit.limit_for(package_limit.Firmware(11, 0), sizes).cap, 300 * gib)
        self.assertEqual(package_limit.limit_for(package_limit.Firmware(13, 60), sizes).max_package,
                         440 * gib)
        refused = package_limit.check(300 * gib, package_limit.Firmware(9, 60), None, sizes)
        self.assertIn("256 GiB", refused.refusal)
        noted = package_limit.check(250 * gib, None, None, package_limit.ParamSizes())
        self.assertIsNone(noted.refusal)
        self.assertIn("5.50 to 6.xx", noted.note)
        self.assertEqual(package_limit.Firmware.parse("0x1360000000000000"),
                         package_limit.Firmware(13, 60))
        self.assertEqual(package_limit.param_sizes(b'{"kernel":{"appSizeInGib":"300"}}').app_gib, 300)


class BuildIntegrationTests(unittest.TestCase):
    """Build synthetic titles that exercise the ported steps end to end."""
    def test_raw_elf_is_signed_and_empty_dirs_are_kept(self):
        """Sign a raw eboot, regenerate the AMPR index and keep empty folders."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "PPSA99771"
            make_source(root, make_elf(imports=b"libSceAmpr.sprx"))
            (root / "data" / "empty").mkdir(parents=True)
            self.assertEqual(inspect_source(root).empty_dirs, ("data/empty",))
            output = Path(directory) / "out.pkg"
            # A pre-1980 timestamp is clamped to the DOS epoch, not rejected.
            result = build_package(root, output, level="stored", timestamp=0)
            joined = "\n".join(result.warnings)
            self.assertIn("fake-signing 1 unsigned executable(s): eboot.bin", joined)
            self.assertIn("generating ampr_emu.index", joined)
            verify_package(output, expected_sha256=result.sha256)

    def test_size_firmware_must_parse(self):
        """Reject a size firmware that is not a version."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "PPSA99771"
            make_source(root, make_elf())
            with self.assertRaises(ValueError):
                build_package(root, Path(directory) / "out.pkg", size_firmware="nope")

    def test_empty_dirs_reach_the_plan(self):
        """Give an empty directory its own inode in the planned tree."""
        with_dir = plan.build_tree([("eboot.bin", 1)], ["data/empty"])
        without = plan.build_tree([("eboot.bin", 1)])
        self.assertEqual(with_dir.content_inodes, without.content_inodes + 2)


if __name__ == "__main__":
    unittest.main()
