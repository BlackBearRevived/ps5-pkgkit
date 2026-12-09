"""Check structural rejection, integrity checks, and reference identity."""

import hashlib
import os
from pathlib import Path
import shutil
import struct
import tempfile
import unittest

from ps5_pkgkit import VerificationError, build_package, verify_package

import synthetic


class MalformedPackageTests(unittest.TestCase):
    """Exercise bounds checks using short synthetic packages."""
    def test_truncated_header(self):
        """Report a truncated finalized-image header after reading its magic."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "truncated.pkg"
            path.write_bytes(b"\x7fFIH")
            with self.assertRaisesRegex(VerificationError, "finalized-image header"):
                verify_package(path)

    def test_out_of_file_container_rejected_before_read(self):
        """Reject a declared container offset beyond the end of the file."""
        header = bytearray(256)
        header[:4] = b"\x7fFIH"
        struct.pack_into("<H", header, 6, 3)
        struct.pack_into("<QQ", header, 16, 256, 256)
        struct.pack_into("<Q", header, 88, (1 << 64) - 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "out-of-range.pkg"
            path.write_bytes(header)
            with self.assertRaisesRegex(VerificationError, "container header"):
                verify_package(path)


def _reseal(data: bytearray) -> None:
    """Recompute the container's body and header SHA3-256 digests in place."""
    container, = struct.unpack_from("<Q", data, 0x58)
    body, size = struct.unpack_from(">QQ", data, container + 0x20)
    start = container + body
    data[container + 0x160:container + 0x180] = hashlib.sha3_256(data[start:start + size]).digest()
    data[container + 0xFE0:container + 0x1000] = hashlib.sha3_256(
        data[container:container + 0xFE0]).digest()


def _entries(data: bytes) -> list[tuple[int, int, int, int]]:
    """Return (table position, entry id, file offset, length) for each entry."""
    container, = struct.unpack_from("<Q", data, 0x58)
    count, = struct.unpack_from(">I", data, container + 0x10)
    table, = struct.unpack_from(">I", data, container + 0x18)
    entries = []
    for index in range(count):
        at = container + table + index * 32
        entry_id, offset, length = struct.unpack_from(">I12xII", data, at)
        entries.append((at, entry_id, container + offset, length))
    return entries


def _replace_in_param(data: bytearray, old: bytes, new: bytes) -> None:
    """Replace bytes of the same length inside the packaged param.json."""
    assert len(old) == len(new)
    _, _, offset, length = next(item for item in _entries(data) if item[1] == 0x2000)
    region = bytes(data[offset:offset + length])
    assert old in region, old
    data[offset:offset + length] = region.replace(old, new)


class TamperedPackageTests(unittest.TestCase):
    """Reject each structural or metadata defect in a synthetic package."""
    @classmethod
    def setUpClass(cls):
        """Build the synthetic title's flat package once."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / synthetic.TITLE_ID
            synthetic.write_title(root)
            output = Path(directory) / "title.pkg"
            build_package(root, output, kraken=False, timestamp=0)
            cls.package = output.read_bytes()
        cls.container, = struct.unpack_from("<Q", cls.package, 0x58)

    def _verify(self, data: bytes, **options):
        """Verify package bytes written to a temporary file."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tampered.pkg"
            path.write_bytes(data)
            return verify_package(path, **options)

    def test_untampered_package_verifies(self):
        """Accept the package and a trusted digest in either case."""
        digest = hashlib.sha256(self.package).hexdigest()
        result = self._verify(self.package, expected_sha256=digest.upper())
        self.assertTrue(result.expected_sha256_verified)
        self.assertEqual(result.content_id, synthetic.CONTENT_ID)

    def test_content_type_must_match_the_category(self):
        """Refuse an unknown content type or one the param.json contradicts."""
        cnt = self.container
        self.assertEqual(self._verify(self.package).application_type, "game")
        cases = [
            ("unsupported content container type 0x99", (0x99, 0x02020000)),
            ("content container type 0x26 \\(flags 0x06020000\\) contradicts "
             "applicationCategoryType 0", (0x26, 0x06020000)),
            ("contradicts applicationCategoryType 0", (0x20, 0x06020000)),
        ]
        for message, (content_type, flags) in cases:
            with self.subTest(message=message):
                data = bytearray(self.package)
                struct.pack_into(">II", data, cnt + 0x74, content_type, flags)
                _reseal(data)
                with self.assertRaisesRegex(VerificationError, message):
                    self._verify(bytes(data))

    def test_content_type_without_a_category(self):
        """Name the content type when the param.json has no integer category."""
        data = bytearray(self.package)
        _replace_in_param(data, b'"applicationCategoryType"', b'"applicationCategoryTypX"')
        struct.pack_into(">II", data, self.container + 0x74, 0x21, 0x0A020000)
        _reseal(data)
        self.assertEqual(self._verify(bytes(data)).application_type, "additional content")

    def test_malformed_expected_digest(self):
        """Refuse a trusted digest that is not 64 hexadecimal digits."""
        with self.assertRaisesRegex(VerificationError, "exactly 64 hexadecimal digits"):
            self._verify(self.package, expected_sha256="abc")

    def test_structure_defects(self):
        """Name each damaged header field or entry."""
        cnt = self.container

        def poke(offset, value=0):
            """Return a mutation that sets one byte."""
            def mutate(data):
                data[offset] = value
            return mutate

        def pack(offset, fmt, value, reseal=False):
            """Return a mutation that packs a field, optionally resealing."""
            def mutate(data):
                struct.pack_into(fmt, data, offset, value)
                if reseal:
                    _reseal(data)
            return mutate

        def entry(index, field, value):
            """Return a mutation that rewrites one entry-table field."""
            def mutate(data):
                at = _entries(data)[index][0]
                struct.pack_into(">I", data, at + {"id": 0, "offset": 16}[field], value)
            return mutate

        def overlap(data):
            """Point the second sized entry at the first one's offset."""
            sized = sorted((item for item in _entries(data) if item[3]), key=lambda item: item[2])
            struct.pack_into(">I", data, sized[1][0] + 16, sized[0][2] - cnt)

        def flip_body(data):
            """Flip the container body's last byte."""
            body, size = struct.unpack_from(">QQ", data, cnt + 0x20)
            data[cnt + body + size - 1] ^= 1

        def truncate(data):
            """Cut the package short inside the container body."""
            body, size = struct.unpack_from(">QQ", data, cnt + 0x20)
            data[cnt + body + size - 1:] = b""

        first_id = _entries(self.package)[0][1]
        cases = [
            ("unrecognized PS5 finalized-image header", poke(0)),
            ("unsupported PS5 finalized-image version 4", pack(6, "<H", 4)),
            ("filesystem image has an invalid range", pack(0x18, "<Q", 0)),
            ("unrecognized PS5 content container header", poke(cnt + 1)),
            ("content container header SHA3-256 mismatch", poke(cnt + 0x200, 1)),
            ("content container body has an invalid range", pack(cnt + 0x28, ">Q", 0, True)),
            ("unsupported content container entry count 0", pack(cnt + 0x10, ">I", 0, True)),
            ("entry table lies outside the body", pack(cnt + 0x18, ">I", 0, True)),
            ("duplicate content container entry", entry(1, "id", first_id)),
            ("lies outside the body", entry(0, "offset", 0)),
            ("content container entries overlap", overlap),
            ("content container body SHA3-256 mismatch", flip_body),
            ("content container body has an invalid range", truncate),
        ]
        for message, mutate in cases:
            with self.subTest(message=message, mutation=mutate.__name__):
                data = bytearray(self.package)
                mutate(data)
                with self.assertRaisesRegex(VerificationError, message):
                    self._verify(bytes(data))

    def test_metadata_defects(self):
        """Name each inconsistent identifier in the container or param.json."""
        content_id = synthetic.CONTENT_ID.encode()
        other_title = content_id.replace(b"PPSA99772", b"PPSA99773")

        def param(old, new):
            """Return a mutation of param.json bytes."""
            def mutate(data):
                _replace_in_param(data, old, new)
            return mutate

        def container_id(value):
            """Return a mutation of the container's content ID field."""
            def mutate(data):
                data[self.container + 0x40:self.container + 0x40 + len(value)] = value
            return mutate

        def no_param(data):
            """Renumber the param.json entry."""
            at = next(item[0] for item in _entries(data) if item[1] == 0x2000)
            struct.pack_into(">I", data, at, 0x2FFF)

        def wrong_title(data):
            """Name another title in both content IDs."""
            param(content_id, other_title)(data)
            container_id(other_title)(data)

        cases = {
            "package lacks supported title metadata": no_param,
            "invalid content ID or title metadata encoding": param(b"{", b"["),
            "invalid PS5 application content ID": container_id(content_id.lower()),
            "title metadata content ID differs": param(content_id, content_id[:-1] + b"2"),
            "invalid PS5 application title ID": param(b'"PPSA99772"', b'"PPSA9977X"'),
            "invalid PS5 application content version": param(b'"01.000.000"', b'"01.000.00X"'),
            "content ID does not identify the declared title": wrong_title,
        }
        for message, mutate in cases.items():
            with self.subTest(message=message):
                data = bytearray(self.package)
                mutate(data)
                _reseal(data)
                with self.assertRaisesRegex(VerificationError, message):
                    self._verify(bytes(data))


class HelloWorldReferenceTests(unittest.TestCase):
    """Verification checks using the reference and corrupted copies.

    Attributes:
        reference: Path to the verified Hello World package fixture.
    """
    expected_sha256 = "f4746fdf4c66f4e8f664ae5f50bd1ecdca2b741bc9e8647c7ca1070664abae09"

    @classmethod
    def setUpClass(cls):
        """Resolve the verified reference package or skip the fixture tests."""
        default = Path(__file__).resolve().parents[1] / ".artifacts" / "hello-world"
        fixture = Path(os.environ.get("PS5_PKGKIT_REFERENCE", default))
        cls.reference = fixture / "PS5-PKG-Hello-World.pkg"
        if not cls.reference.is_file():
            raise unittest.SkipTest("set PS5_PKGKIT_REFERENCE to the verified Hello World fixture directory")

    def test_verify_title_and_digest(self):
        """Match the trusted digest, title metadata, and entry count."""
        result = verify_package(self.reference, expected_sha256=self.expected_sha256)
        self.assertTrue(result.expected_sha256_verified)
        self.assertEqual(result.title_id, "PPSA99771")
        self.assertEqual(result.content_version, "01.000.000")
        self.assertEqual(result.container_entries, 19)

    def test_reject_container_body_corruption(self):
        """Detect a flipped byte in a copy of the content container."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "corrupt.pkg"
            shutil.copyfile(self.reference, path)
            with path.open("r+b") as package:
                header = package.read(256)
                container, = struct.unpack_from("<Q", header, 88)
                package.seek(container + 32)
                body, body_size = struct.unpack(">QQ", package.read(16))
                position = container + body + body_size - 1
                package.seek(position)
                original = package.read(1)
                package.seek(position)
                package.write(bytes([original[0] ^ 1]))
            with self.assertRaisesRegex(VerificationError, "container body SHA3-256 mismatch"):
                verify_package(path)

    def test_reject_wrong_expected_digest(self):
        """Reject a well-formed SHA-256 belonging to different bytes."""
        other_sha256 = hashlib.sha256(b"other package").hexdigest()
        with self.assertRaisesRegex(VerificationError, "package SHA-256 mismatch"):
            verify_package(self.reference, expected_sha256=other_sha256)
