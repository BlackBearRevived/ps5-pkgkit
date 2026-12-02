"""Fake-signed SELFs for unsigned PS5 executables.

The console's loader refuses a plain ELF, so a title whose ``eboot.bin`` or
modules are unsigned PS5 ELFs (``e_type`` ``0xFE10`` or ``0xFE18``) never
starts. :func:`sign` wraps such an ELF the way PS5Upload's ``fself`` module
does, which in turn writes what ampr-emu-ng's ``tools/make_fself.py --ptype
fake`` writes with its defaults: a header, an entry pair per copied segment
(zero digests, then the segment's bytes), the ELF and program headers, an
extended info block with the ELF's SHA-256, an NPDRM block carrying the
package's content ID prefix at ``+0x10``, zero meta blocks, a footer and
signature, then the segments and any ``PT_SCE_VERSION`` bytes.

:func:`restamp` writes the same content ID prefix into an executable that is
already fake-signed in that layout, as make_fself's ``--content-id`` repair
does. Sony-signed executables are never touched: their extended info names a
program type other than fake.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import struct

from . import constants as c

ET_SCE_EXEC_ASLR = 0xFE10
ET_SCE_DYNAMIC = 0xFE18
PT_LOAD = 1
PT_SCE_DYNLIBDATA = 0x6100_0000
PT_SCE_RELRO = 0x6100_0010
PT_SCE_COMMENT = 0x6FFF_FF00
PT_SCE_VERSION = 0x6FFF_FF01
COPIED = (PT_LOAD, PT_SCE_RELRO, PT_SCE_DYNLIBDATA, PT_SCE_COMMENT)
PHDR = 0x38
DIGEST_BLOCK = 0x4000
PAID = 0x3100_0000_0000_0002
PTYPE_FAKE = 1
EXTENSIONS = ("bin", "elf", "self", "prx", "sprx")
MAX_EXECUTABLES = 4096
CONTENT_ID_PREFIX = 0x13
NPDRM_BLOCK = 0x30
NPDRM_TYPE = 3
NPDRM_CONTENT_ID_AT = 0x10
EX_INFO = 0x40

_KNOWN_VERSION = bytes([0x00, 0x01, 0x01, 0x12])
_NEWER_VERSION = bytes([0x10, 0x01, 0x01, 0x12])


class FselfError(ValueError):
    """An unsigned executable that cannot be wrapped as a fake SELF."""


def _u16(data: bytes, at: int) -> int | None:
    """Read a little-endian u16, or None past the end."""
    return int.from_bytes(data[at:at + 2], "little") if at + 2 <= len(data) else None


def _u32(data: bytes, at: int) -> int | None:
    """Read a little-endian u32, or None past the end."""
    return int.from_bytes(data[at:at + 4], "little") if at + 4 <= len(data) else None


def _u64(data: bytes, at: int) -> int | None:
    """Read a little-endian u64, or None past the end."""
    return int.from_bytes(data[at:at + 8], "little") if at + 8 <= len(data) else None


def _align16(value: int) -> int:
    """Round up to a multiple of 16."""
    return (value + 15) & ~15


def content_id_prefix(content_id: str) -> bytes | None:
    """Return the 19-byte content ID prefix an NPDRM block holds.

    Args:
        content_id: Package content identifier.

    Returns:
        The prefix, such as ``UP9000-PPSA99771_00``, or None when the ID is
        shorter or not printable ASCII.
    """
    raw = content_id.encode("ascii", "replace")[:CONTENT_ID_PREFIX]
    if len(raw) != CONTENT_ID_PREFIX or not all(0x21 <= b <= 0x7E for b in raw):
        return None
    return raw


def executable(path: str) -> bool:
    """Whether a path names an executable by extension.

    A ``.bin`` counts only when its name starts with ``eboot``, because titles
    hold many data ``.bin`` files.
    """
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return False
    ext = name.rsplit(".", 1)[1].lower()
    if ext == "bin":
        return name[:5].lower() == "eboot"
    return ext in EXTENSIONS


def is_unsigned(head: bytes) -> bool:
    """Whether the leading bytes are an unsigned PS5 executable ELF."""
    return head[:4] == c.RAW_ELF and _u16(head, 0x10) in (ET_SCE_EXEC_ASLR, ET_SCE_DYNAMIC)


def sign(elf: bytes, prefix: bytes | None = None) -> bytes:
    """Wrap an unsigned PS5 ELF as a fake-signed SELF.

    Args:
        elf: Complete ELF bytes.
        prefix: Optional 19-byte content ID prefix for the NPDRM block.

    Returns:
        The fake SELF bytes.

    Raises:
        FselfError: The ELF is not one make_fself accepts.
    """
    size = len(elf)
    h = elf[:0x40]
    if len(h) < 0x40 or not is_unsigned(h):
        raise FselfError("not a whole PS5 ELF header")
    if h[4] != 2 or h[5] != 1:
        raise FselfError("not a 64-bit little-endian ELF")
    if _u16(h, 0x12) != 0x3E or _u32(h, 0x14) != 1:
        raise FselfError("not an x86-64 ELF version 1")
    shentsize = _u16(h, 0x3A)
    if _u16(h, 0x36) != PHDR or shentsize not in (0, 0x40):
        raise FselfError("unsupported header entry size")
    phoff = _u64(h, 0x20)
    ehsize = _u16(h, 0x34)
    phnum = _u16(h, 0x38)
    table = elf[phoff:phoff + phnum * PHDR] if phnum else b""
    if len(table) != phnum * PHDR:
        raise FselfError("program headers past the end of the file")
    phdrs = [(i, _u32(table, i * PHDR), _u64(table, i * PHDR + 8),
              _u64(table, i * PHDR + 0x20)) for i in range(phnum)]
    copied = [p for p in phdrs if p[1] in COPIED]
    versions = [p for p in phdrs if p[1] == PT_SCE_VERSION]
    version = versions[-1] if versions else None
    for p in copied + ([version] if version else []):
        if p[3] > 0 and p[2] + p[3] > size:
            raise FselfError(f"segment {p[0]} runs past the end of the file")
    n = len(copied) * 2
    span = max(phoff + phnum * PHDR, ehsize)
    elf_at = 0x20 + 0x20 * n
    elf_hs = _align16(span)
    header_size = elf_hs + elf_at + 0x40 + 0x30
    meta_size = 0x50 * n + 0x50 + 0x100
    if header_size > 0xFFFF or n > 0xFFFF or meta_size > 0xFFFF:
        raise FselfError("headers too large for a SELF")
    head = bytearray(header_size + meta_size)

    def put(at: int, data: bytes) -> None:
        """Write bytes into the header region."""
        head[at:at + len(data)] = data

    def entry(props: int, at: int, length: int) -> bytes:
        """Pack one SELF segment entry."""
        return struct.pack("<QQQQ", props, at, length, length)

    offset = header_size + meta_size
    copies: list[tuple[int, int, int]] = []
    for j, p in enumerate(copied):
        k = 2 * j
        digests = -(-p[3] // DIGEST_BLOCK) * 0x20
        meta = (1 << 2) | (1 << 16) | ((k + 1) << 20)
        data = (1 << 2) | (1 << 11) | (2 << 12) | (p[0] << 20)
        put(0x20 + 0x20 * k, entry(meta, offset, digests))
        offset = _align16(offset + digests)
        put(0x20 + 0x20 * (k + 1), entry(data, offset, p[3]))
        copies.append((offset, p[2], p[3]))
        offset = _align16(offset + p[3])
    file_size = offset
    put(0, bytes([0x4F, 0x15, 0x3D, 0x1D]) + _KNOWN_VERSION)
    put(8, struct.pack("<IHHQHH", 0x101, header_size, meta_size, file_size, n, 0x22))
    ehdr = bytearray(h)
    ehdr[6] = 1
    ehdr[9:15] = bytes(6)
    ehdr[0x3C:0x3E] = bytes(2)
    put(elf_at, bytes(ehdr))
    for i in range(phnum):
        put(elf_at + phoff + i * PHDR, table[i * PHDR:(i + 1) * PHDR])
    info = elf_at + elf_hs
    put(info, struct.pack("<QQQQ", PAID, PTYPE_FAKE, 0, 0))
    put(info + 0x20, hashlib.sha256(elf).digest())
    put(info + 0x40, struct.pack("<H", NPDRM_TYPE))
    if prefix is not None:
        put(info + 0x40 + NPDRM_CONTENT_ID_AT, prefix)
    footer = info + 0x70 + 0x50 * n
    put(footer + 48, struct.pack("<I", 0x10000))

    total = file_size
    if version is not None:
        copies.append((file_size, version[2], version[3]))
        total = file_size + version[3]
    out = bytearray(total)
    out[:len(head)] = head
    for at, source, length in copies:
        out[at:at + length] = elf[source:source + length]
    return bytes(out)


def header_kind(head: bytes, size: int) -> tuple[str, int]:
    """Classify a possible fake SELF header.

    Args:
        head: Leading bytes of the file, at least 0x10.
        size: File size in bytes.

    Returns:
        ``("known", header_size)`` for the layout :func:`sign` writes,
        ``("unconfirmed", 0)`` for make_fself's newer header, or
        ``("none", 0)`` otherwise.
    """
    if head[:4] not in (c.SELF_PS4, c.SELF_PS5) or len(head) < 0x10:
        return "none", 0
    key_type = _u32(head, 8)
    header_size = _u16(head, 0xC)
    if header_size < NPDRM_BLOCK + EX_INFO or header_size > size:
        return "none", 0
    if head[4:8] == _KNOWN_VERSION and key_type == 0x101:
        return "known", header_size
    if head[4:8] == _NEWER_VERSION and key_type == 0x1000_0101:
        return "unconfirmed", 0
    return "none", 0


def content_id_at(head: bytes, size: int) -> int | None:
    """Return where a fake SELF's NPDRM content ID sits, or None.

    Args:
        head: The whole SELF header.
        size: File size in bytes.
    """
    kind, header_size = header_kind(head, size)
    if kind != "known":
        return None
    block = header_size - NPDRM_BLOCK
    if block < EX_INFO:
        return None
    if _u64(head, block - EX_INFO + 8) != PTYPE_FAKE or _u16(head, block) != NPDRM_TYPE:
        return None
    return block + NPDRM_CONTENT_ID_AT


@dataclass(slots=True)
class Signing:
    """What signing did to a title's executables.

    Attributes:
        signed: Unsigned executables wrapped as fake SELFs.
        refused: Unsigned executables left unchanged, with the reason.
        restamped: Fake-signed executables whose content ID was set.
        unconfirmed: Executables in make_fself's newer header, left unchanged.
        resized: AMPR index records set to the signed sizes.
    """
    signed: list[str] = field(default_factory=list)
    refused: list[tuple[str, str]] = field(default_factory=list)
    restamped: list[str] = field(default_factory=list)
    unconfirmed: list[str] = field(default_factory=list)
    resized: int = 0

    def describe(self) -> list[str]:
        """Return one warning line per kind of change, or none."""
        lines: list[str] = []
        if self.signed:
            shown = ", ".join(self.signed[:10])
            more = f" and {len(self.signed) - 10} more" if len(self.signed) > 10 else ""
            lines.append(f"fake-signing {len(self.signed)} unsigned executable(s): {shown}{more}")
        if self.resized:
            lines.append(f"ampr_emu.index: {self.resized} record(s) set to the signed sizes")
        if self.restamped:
            lines.append(f"content id set in {len(self.restamped)} already signed "
                         f"executable(s): {', '.join(self.restamped[:10])}")
        for path, why in self.refused:
            lines.append(f"can't sign {path}: {why}, left as it is")
        if self.unconfirmed:
            lines.append("content id left as it is in make_fself's newer header: "
                         + ", ".join(self.unconfirmed[:10]))
        return lines


def restamp(data: bytes, prefix: bytes) -> bytes | None:
    """Return a fake SELF with its NPDRM content ID set to ``prefix``.

    Args:
        data: Complete executable bytes.
        prefix: The 19-byte content ID prefix.

    Returns:
        The stamped bytes, or None when the file is not a fake SELF in the
        known layout or already carries the prefix.
    """
    at = content_id_at(data[:0x10000], len(data))
    if at is None or data[at:at + CONTENT_ID_PREFIX] == prefix:
        return None
    return data[:at] + prefix + data[at + CONTENT_ID_PREFIX:]
