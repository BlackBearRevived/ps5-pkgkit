"""Exercise executable normalization and PlayGo language resolution."""

import json
import unittest

from ps5_pkgkit.format import scenario, selfrepair
from ps5_pkgkit.format.selfrepair import LEGACY_MAGIC, PROSPERO_MAGIC, SelfRepair


def record(name: bytes, version: bytes = b"01.00.00") -> bytes:
    """Return one ``.sceversion`` record for a library name."""
    payload = len(name) + 17
    return b"\0\0" + payload.to_bytes(2, "little") + b"\x08" + name + version + version


def executable(magic: bytes, body: bytes, marker: int) -> bytes:
    """Return a 0x20-byte SELF header pointing at ``marker``, then ``body``."""
    header = bytearray(0x20)
    header[:4] = magic
    header[0x10:0x18] = marker.to_bytes(8, "little")
    return bytes(header) + body


def plan(data: bytes) -> SelfRepair | None:
    """Plan a repair for in-memory executable bytes."""
    return selfrepair.plan(data[:0x20], len(data), lambda at, size: data[at:at + size])


class VersionRecordTests(unittest.TestCase):
    """Recognize complete version-record trailers."""
    def test_valid_records(self):
        """Accept one or more well-formed records."""
        self.assertTrue(selfrepair.is_version_records(record(b"libc:")))
        self.assertTrue(selfrepair.is_version_records(record(b"libc:") + record(b"libkernel:")))

    def test_invalid_records(self):
        """Reject empty, short or malformed trailers."""
        good = record(b"libc:")
        cases = {
            "empty": b"",
            "short": good[:4],
            "not zero": b"\x01" + good[1:],
            "type": good[:4] + b"\x09" + good[5:],
            "too long": good[:2] + (100).to_bytes(2, "little") + good[4:],
            "no colon": record(b"libc;"),
            "unprintable": record(b"li\x01c:"),
            "halves": good[:-1] + b"X",
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.assertFalse(selfrepair.is_version_records(data))


class PlanTests(unittest.TestCase):
    """Plan header and trailer repairs."""
    def test_not_an_executable(self):
        """Ignore short files and other magics."""
        self.assertIsNone(selfrepair.plan(b"\0" * 8, 8, lambda at, size: b""))
        self.assertIsNone(plan(executable(b"\x7fELF", bytes(0x40), 0x20)))

    def test_aligned_prospero_executable_needs_nothing(self):
        """Leave a PS5 executable whose records start at the marker."""
        trailer = record(b"libc:")
        data = executable(PROSPERO_MAGIC, bytes(0x20) + trailer, 0x40)
        self.assertIsNone(plan(data))

    def test_prospero_without_records(self):
        """Leave a PS5 executable whose marker names no records."""
        self.assertIsNone(plan(executable(PROSPERO_MAGIC, bytes(0x40), 0x30)))
        self.assertIsNone(plan(executable(PROSPERO_MAGIC, bytes(0x40), 0x10)))

    def test_shifted_records_are_realigned(self):
        """Insert padding so records start at the marker again."""
        trailer = record(b"libc:")
        data = executable(PROSPERO_MAGIC, bytes(0x20) + trailer, 0x43)
        repair = plan(data)
        self.assertEqual(repair, SelfRepair(False, 0x40, 3))
        self.assertEqual(repair.new_size(len(data)), len(data) + 3)
        self.assertIn("+3 bytes at 0x40", repair.describe())
        repaired = selfrepair.read_repaired(data, repair)
        self.assertEqual(repaired[:0x40], data[:0x40])
        self.assertEqual(repaired[0x40:0x43], b"\0\0\0")
        self.assertEqual(repaired[0x43:], trailer)
        self.assertIsNone(plan(repaired))

    def test_legacy_magic_is_rewritten(self):
        """Rewrite the legacy magic, with or without realignment."""
        trailer = record(b"libc:")
        aligned = executable(LEGACY_MAGIC, bytes(0x20) + trailer, 0x40)
        self.assertEqual(plan(aligned), SelfRepair(True, 0x40, 0))
        no_records = executable(LEGACY_MAGIC, bytes(0x40), 0x10)
        repair = plan(no_records)
        self.assertEqual(repair, SelfRepair(True, len(no_records), 0))
        self.assertEqual(repair.describe(), "older signature rewritten to the PS5 one")
        repaired = selfrepair.read_repaired(no_records, repair)
        self.assertEqual(repaired, PROSPERO_MAGIC + no_records[4:])
        shifted = executable(LEGACY_MAGIC, bytes(0x20) + trailer, 0x42)
        repair = plan(shifted)
        self.assertEqual(repair, SelfRepair(True, 0x40, 2))
        self.assertIn(", version records", repair.describe())
        self.assertEqual(selfrepair.read_repaired(shifted, repair)[:4], PROSPERO_MAGIC)

    def test_short_read_keeps_only_the_magic_repair(self):
        """Fall back to the magic rewrite when the trailer cannot be read."""
        data = executable(LEGACY_MAGIC, bytes(0x20) + record(b"libc:"), 0x40)
        repair = selfrepair.plan(data[:0x20], len(data), lambda at, size: b"")
        self.assertEqual(repair, SelfRepair(True, len(data), 0))


class LanguageTests(unittest.TestCase):
    """Resolve the PlayGo scenario's languages."""
    PARAM = json.dumps({"localizedParameters": {"defaultLanguage": "de-DE"}}).encode()

    def test_mask_helpers(self):
        """Name masked languages and read the chunk table's mask."""
        self.assertEqual(scenario.languages_of_mask(1 << 63 | 1 << 61), ("ja-JP", "fr-FR"))
        self.assertEqual(scenario.languages_of_mask((1 << 64) - 1), ())
        self.assertIsNone(scenario.chunk_mask(b"plgx"))
        self.assertIsNone(scenario.chunk_mask(b"xxxx" + bytes(0x40)))

    def test_stale_scenario_comes_first(self):
        """Keep known, unique codes and the scenario's supported default."""
        stale = json.dumps({
            "chunkSupportedLanguages": ["xx-XX", "fr-FR", "fr-FR", "de-DE", 3],
            "chunkDefaultLanguage": "it-IT",
            "scenarioDefaultLanguage": "de-DE",
        }).encode()
        self.assertEqual(scenario.game_languages(stale, self.PARAM),
                         scenario.GameLanguages(("fr-FR", "de-DE"), "de-DE"))
        first = json.dumps({"chunkSupportedLanguages": ["es-ES", "en-GB"]}).encode()
        self.assertEqual(scenario.game_languages(first, b"{}").default, "es-ES")

    def test_chunk_mask_then_metadata(self):
        """Fall back to the chunk table, then to every language."""
        table = b"plgx" + bytes(0x34) + (1 << 62 | 1 << 59).to_bytes(8, "little")
        self.assertEqual(scenario.game_languages(b"", self.PARAM, table),
                         scenario.GameLanguages(("en-US", "de-DE"), "de-DE"))
        self.assertEqual(scenario.game_languages(b"", b"{}", table).default, "en-US")
        empty = json.dumps({"chunkSupportedLanguages": []}).encode()
        resolved = scenario.game_languages(empty, self.PARAM)
        self.assertEqual(resolved, scenario.GameLanguages(scenario.LANGUAGES, "de-DE"))
        self.assertIsNone(scenario.game_languages(b"", b"[]"))
        self.assertIsNone(scenario.game_languages(
            b"", b'{"localizedParameters": {"defaultLanguage": "xx-XX"}}'))

    def test_build(self):
        """Honour a single language, all languages, or the fallbacks."""
        single = json.loads(scenario.build(b"", self.PARAM, "fr-FR"))
        self.assertEqual(single["chunkSupportedLanguages"], ["fr-FR"])
        everything = json.loads(scenario.build(b"", self.PARAM, scenario.ALL))
        self.assertEqual(len(everything["chunkSupportedLanguages"]), 31)
        self.assertEqual(everything["chunkDefaultLanguage"], "de-DE")
        unknown = json.loads(scenario.build(b"", b"{}", scenario.ALL))
        self.assertEqual(unknown["scenarioDefaultLanguage"], "en-US")
        fallback = json.loads(scenario.build(b"", b"{}", "xx-XX"))
        self.assertEqual(fallback["chunkDefaultLanguage"], "en-US")
        self.assertEqual(fallback["scenarios"][0]["en-US"]["title"], "Scenario #0")


if __name__ == "__main__":
    unittest.main()
