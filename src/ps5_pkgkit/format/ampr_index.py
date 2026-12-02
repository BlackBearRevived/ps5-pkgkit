"""``ampr_emu.index``: the file table AMPR emulation reads from the image root.

A title built against libSceAmpr resolves its files through AMPR; on a
backported console that is ``ampr_emu``, which looks every ``/app0`` path up in
this index. The format is ``AMPRIDX3``, as PS5Upload writes it::

    header   "AMPRIDX3", u32 3, u32 record size (24), u64 records,
             u64 path bytes, u64 slot table offset, u32 slot size (16),
             u32 slot count                                       (0x30 bytes)
    records  {u32 path offset, u32 path length, u64 size, i64 mtime},
             sorted by key
    paths    "/app0/..." strings, each NUL-terminated
    slots    {u64 hash, u32 record index + 1, u32 flags}, 16-aligned; open
             addressing from hash & (count - 1), count the least power of two
             at least twice the records

The key is the path with ``\\`` as ``/`` and ASCII letters lowered; the hash is
64-bit FNV-1a of the key from the offset basis 1469598103934665603, the one the
runtime computes (0 is stored as 1). Flag 1 marks a slot whose hash another
path shares.
"""

from __future__ import annotations

from dataclasses import dataclass

NAME = "ampr_emu.index"
MAGIC = b"AMPRIDX3"
RECORD = 24
SLOT = 16
HEADER = 0x30
DUPLICATE = 1
BASIS = 1_469_598_103_934_665_603
PATH_MAX = 1024
NAME_MAX = 255

#: Asset-pack indexes and their magic: a packed title keeps its own index.
PACK_INDEXES = (
    ("ampr_assets.index", b"AMPRPAK4", "lz4"),
    ("ampr_zstd.index", b"AMPRZPK1", "zstd"),
)
AMPR_LIB = b"libSceAmpr"
SCAN_LIMIT = 16 * 1024 * 1024
SEGMENT_LIMIT = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class Entry:
    """One index record: a path inside the image, its size and mtime."""
    path: str
    size: int
    mtime: int


def _fold(byte: int) -> int:
    """Fold one key byte: backslash as slash, ASCII uppercase lowered."""
    if byte == 0x5C:
        return 0x2F
    if 0x41 <= byte <= 0x5A:
        return byte + 0x20
    return byte


def _key(path: str) -> bytes:
    """Return the lookup key of a path."""
    return bytes(_fold(b) for b in path.encode("utf-8"))


def path_hash(path: str) -> int:
    """Return the format's FNV-1a hash of a path's key."""
    value = BASIS
    for byte in path.encode("utf-8"):
        value = ((value ^ _fold(byte)) * 0x0100_0000_01B3) & 0xFFFF_FFFF_FFFF_FFFF
    return max(value, 1)


def path_problem(path: bytes) -> str | None:
    """Return why the runtime would refuse an index path, or None."""
    if len(path) >= PATH_MAX:
        return f"the path is {len(path)} bytes long; the AMPR runtime takes paths under {PATH_MAX} bytes"
    if any(len(part) > NAME_MAX for part in path.split(b"/")):
        return f"a name in the path is longer than {NAME_MAX} bytes"
    if not (len(path) > 6 and path[0:1] == b"/" and path[5:6] == b"/"
            and bytes(_fold(b) for b in path[1:5]) == b"app0"):
        return "the path does not start with /app0/"
    if b"\x00" in path:
        return "the path holds a NUL byte"
    if b"\\" in path:
        return "the path holds a backslash"
    if any(part in (b"", b".", b"..") for part in path[6:].split(b"/")):
        return 'the path has an empty, "." or ".." part'
    return None


def build(files: list[tuple[str, int]], mtime: int) -> bytes:
    """Build an index listing files at their sizes, each with ``mtime``.

    Args:
        files: Pairs of image path (without ``/app0/``) and size in bytes.
        mtime: Modification time recorded for every entry.

    Returns:
        The index bytes.

    Raises:
        ValueError: The list is empty, a path breaks the runtime's rules, or
            two paths differ only in case.
    """
    if not files:
        raise ValueError(f"{NAME} would list no file, which the AMPR runtime refuses")
    rows = []
    for path, size in files:
        full = "/app0/" + path.lstrip("/")
        rows.append((_key(full), full, size))
    for _, full, _ in rows:
        problem = path_problem(full.encode("utf-8"))
        if problem:
            raise ValueError(f"{full}: {problem}, and one such file makes the runtime "
                             f"refuse the whole {NAME}; rename the file or leave it out")
    rows.sort(key=lambda row: row[0])
    for first, second in zip(rows, rows[1:]):
        if first[0] == second[0]:
            raise ValueError(f"{first[1]} and {second[1]} differ only in case, which "
                             f"{NAME} cannot tell apart; rename one")
    records = bytearray()
    paths = bytearray()
    for _, full, size in rows:
        encoded = full.encode("utf-8")
        records += len(paths).to_bytes(4, "little") + len(encoded).to_bytes(4, "little")
        records += size.to_bytes(8, "little") + (mtime & 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little")
        paths += encoded + b"\x00"
    count = max(1 << (len(rows) * 2 - 1).bit_length(), 2)
    mask = count - 1
    slots = [[0, 0, 0] for _ in range(count)]
    for index, (_, full, _) in enumerate(rows):
        value = path_hash(full)
        at = value & mask
        shared = False
        while slots[at][1] != 0:
            if slots[at][0] == value:
                slots[at][2] |= DUPLICATE
                shared = True
            at = (at + 1) & mask
        slots[at] = [value, index + 1, DUPLICATE if shared else 0]
    slots_at = -(-(HEADER + len(records) + len(paths)) // SLOT) * SLOT
    out = bytearray(MAGIC)
    out += (3).to_bytes(4, "little") + RECORD.to_bytes(4, "little")
    out += len(rows).to_bytes(8, "little") + len(paths).to_bytes(8, "little")
    out += slots_at.to_bytes(8, "little") + SLOT.to_bytes(4, "little")
    out += count.to_bytes(4, "little")
    out += records + paths
    out += bytes(slots_at - len(out))
    for value, index, flags in slots:
        out += value.to_bytes(8, "little") + index.to_bytes(4, "little") + flags.to_bytes(4, "little")
    return bytes(out)


def parse(data: bytes) -> list[Entry] | None:
    """Return an index's records in file-id order, or None if malformed."""
    if data[:8] != MAGIC or len(data) < HEADER:
        return None
    if int.from_bytes(data[8:12], "little") != 3 or int.from_bytes(data[12:16], "little") != RECORD:
        return None
    count = int.from_bytes(data[0x10:0x18], "little")
    path_bytes = int.from_bytes(data[0x18:0x20], "little")
    paths_at = HEADER + count * RECORD
    paths = data[paths_at:paths_at + path_bytes]
    if len(paths) != path_bytes:
        return None
    entries = []
    for index in range(count):
        at = HEADER + index * RECORD
        offset = int.from_bytes(data[at:at + 4], "little")
        length = int.from_bytes(data[at + 4:at + 8], "little")
        if offset + length >= len(paths) or paths[offset + length] != 0:
            return None
        try:
            path = paths[offset:offset + length].decode("utf-8").replace("\\", "/")
        except UnicodeDecodeError:
            return None
        if path[:6].lower() != "/app0/":
            return None
        entries.append(Entry(path[6:], int.from_bytes(data[at + 8:at + 16], "little"),
                             int.from_bytes(data[at + 16:at + 24], "little", signed=True)))
    return entries


def size_at(index: int) -> int:
    """Return where record ``index``'s size sits in an index."""
    return HEADER + index * RECORD + 8


def packed_kind(files: dict[str, int], read_head) -> str | None:
    """Return ``lz4`` or ``zstd`` when the title keeps its files in asset packs.

    Args:
        files: Packaged file sizes keyed by path.
        read_head: Callable returning the first bytes of a path.
    """
    for name, magic, kind in PACK_INDEXES:
        path = next((p for p, size in files.items()
                     if p.lower() == name and size >= 8), None)
        if path is not None and read_head(path)[:8] == magic:
            return kind
    return None


def _dynamic_segment(data: bytes) -> tuple[int, int] | None:
    """Return the (offset, length) of the load segment holding the dynamic section."""
    head = data[:0x10000]

    def u(at: int, size: int) -> int | None:
        """Read a little-endian unsigned value from the header window."""
        return int.from_bytes(head[at:at + size], "little") if 0 <= at and at + size <= len(head) else None

    magic = head[:4]
    if magic in (b"\x54\x14\xF5\xEE", b"\x4F\x15\x3D\x1D"):
        count = u(0x18, 2)
        if count is None:
            return None
        elf, self_segments = 0x20 + count * 0x20, count
    elif magic == b"\x7fELF":
        elf, self_segments = 0, 0
    else:
        return None
    if head[elf:elf + 4] != b"\x7fELF":
        return None
    phoff, phentsize, phnum = u(elf + 0x20, 8), u(elf + 0x36, 2), u(elf + 0x38, 2)
    if phoff is None or phentsize is None or phnum is None:
        return None
    headers = []
    for index in range(phnum):
        at = elf + phoff + index * phentsize
        kind, offset, size = u(at, 4), u(at + 8, 8), u(at + 0x20, 8)
        if kind is None or offset is None or size is None:
            return None
        headers.append((kind, offset, size))
    dynamic = next((h for h in headers if h[0] == 2), None)
    if dynamic is None:
        return None
    load = next((i for i, (kind, offset, size) in enumerate(headers)
                 if kind == 1 and offset <= dynamic[1] < offset + size), None)
    if load is None:
        return None
    if self_segments == 0:
        return headers[load][1], headers[load][2]
    for k in range(self_segments):
        at = 0x20 + k * 0x20
        props, offset, size = u(at, 8), u(at + 8, 8), u(at + 0x10, 8)
        if props is not None and (props >> 20) & 0xFFF == load and size == headers[load][2]:
            return offset, size
    return None


def imports_ampr(data: bytes) -> bool:
    """Whether a module's bytes import libSceAmpr.

    The front of the module is scanned, then the load segment holding its
    dynamic section, or its last 64 MiB when the headers cannot be read.
    """
    if AMPR_LIB in data[:SCAN_LIMIT]:
        return True
    segment = _dynamic_segment(data)
    if segment is None:
        if len(data) <= SCAN_LIMIT:
            return False
        start = max(len(data) - SEGMENT_LIMIT, SCAN_LIMIT)
        length = len(data) - start
    else:
        start, length = segment
    return AMPR_LIB in data[start:start + min(length, SEGMENT_LIMIT)]
