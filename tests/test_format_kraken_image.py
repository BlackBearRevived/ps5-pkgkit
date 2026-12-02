"""Decode a built Kraken image through its layout descriptor."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ps5_pkgkit import build_package
from ps5_pkgkit.format import kraken_compress, kraken_image

import synthetic


class DecodeBuiltImageTests(unittest.TestCase):
    """Build a small title and read its inner image back."""
    @classmethod
    def setUpClass(cls):
        """Capture the compressed image and descriptor a fast build writes."""
        cls.records = synthetic.text(0x50000)
        captured = {}
        real = kraken_compress.layout

        def spy(image, starts):
            """Record the image and the descriptor serialized for it."""
            captured["image"] = image
            captured["blob"] = real(image, starts)
            return captured["blob"]

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "title"
            (root / "sce_sys").mkdir(parents=True)
            (root / "eboot.bin").write_bytes(b"not an executable")
            (root / "sce_sys" / "param.json").write_text(
                json.dumps(synthetic.PARAM), encoding="utf-8")
            (root / "records.txt").write_bytes(cls.records)
            with patch.object(kraken_compress, "layout", spy):
                build_package(root, Path(directory) / "out.pkg", level="fast", timestamp=0)
        cls.image = captured["image"]
        cls.blob = captured["blob"]

    def test_descriptor_matches_the_stored_blocks(self):
        """Describe every block where the compressor stored it."""
        described = kraken_image.describe(self.blob)
        self.assertEqual(
            [(block.logical, block.length, block.stored_at, block.stored_len)
             for block in described],
            [(block.logical, block.length, block.stored_at, block.stored_len)
             for block in self.image.blocks])

    def test_image_decodes_to_the_mount(self):
        """Reconstruct the whole mount, including the file's bytes."""
        mount = kraken_image.decode_image(self.image.image, self.blob)
        self.assertEqual(len(mount), self.image.mount_size)
        self.assertGreaterEqual(mount.find(self.records), 0)

    def test_truncated_descriptors_are_rejected(self):
        """Refuse a descriptor shorter than its header or records."""
        with self.assertRaisesRegex(ValueError, "too short"):
            kraken_image.describe(b"\0" * 8)
        with self.assertRaisesRegex(ValueError, "shorter than its records"):
            kraken_image.describe(self.blob[:24])

    def test_block_geometry_is_checked(self):
        """Refuse impossible lengths and spans past the image."""
        block = kraken_image.describe(self.blob)[0]
        cases = {
            "not a Kraken block length": dict(length=0),
            "not a Kraken block span": dict(stored_len=3 * kraken_image.WINDOW),
            "runs past the image": dict(stored_at=len(self.image.image)),
        }
        for message, changes in cases.items():
            with self.subTest(message=message):
                fields = {name: getattr(block, name) for name in block.__slots__}
                fields.update(changes)
                with self.assertRaisesRegex(ValueError, message):
                    kraken_image.decode_described(self.image.image,
                                                  kraken_image.DescribedBlock(**fields))


class DeshuffleTests(unittest.TestCase):
    """Undo the field interleaving of a shuffled block."""
    def test_two_fields(self):
        """Interleave two four-byte fields back into eight-byte vectors."""
        data = bytearray(b"AAAAaaaaBBBBbbbb")
        kraken_image.deshuffle(data, 1)
        self.assertEqual(data, bytearray(b"AAAABBBBaaaabbbb"))

    def test_no_shuffle_and_unknown_patterns(self):
        """Leave data alone for pattern zero and refuse unknown ones."""
        data = bytearray(b"unchanged")
        kraken_image.deshuffle(data, 0)
        self.assertEqual(data, bytearray(b"unchanged"))
        with self.assertRaisesRegex(ValueError, "not one of the known ones"):
            kraken_image.deshuffle(data, len(kraken_image.SHUFFLES))


if __name__ == "__main__":
    unittest.main()
