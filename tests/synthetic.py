"""Deterministic synthetic titles for tests that need no private fixtures.

Every byte comes from fixed text or SHAKE-256 streams, so a title generated
here is identical on every platform and Python version.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct

from ps5_pkgkit.format import fself

TITLE_ID = "PPSA99772"
CONTENT_ID = "UP9000-PPSA99772_00-SYNTHETICTITLE01"
#: Local ZIP date and time the golden packages were built with.
ZIP_TIME = (2026, 11, 25, 12, 34, 56)

PARAM = {
    "applicationCategoryType": 0,
    "applicationDrmType": "free",
    "contentId": CONTENT_ID,
    "contentVersion": "01.000.000",
    "localizedParameters": {
        "defaultLanguage": "de-DE",
        "de-DE": {"titleName": "Synthetic"},
        "en-US": {"titleName": "Synthetic"},
    },
    "requiredSystemSoftwareVersion": "0x0000000000000000",
    "titleId": TITLE_ID,
}


def noise(label: str, size: int) -> bytes:
    """Return ``size`` incompressible bytes derived from ``label``."""
    return hashlib.shake_256(label.encode("utf-8")).digest(size)


def text(size: int) -> bytes:
    """Return ``size`` bytes of compressible, structured text."""
    lines = []
    index = 0
    while sum(map(len, lines)) < size:
        lines.append(f"record {index:06d}: value={index * 7919 % 10007} flag={index % 3}\n")
        index += 1
    return "".join(lines).encode("ascii")[:size]


def make_elf(payload: bytes, *, imports: bytes = b"") -> bytes:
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


def chunk_table(languages: tuple[int, ...]) -> bytes:
    """Return a stale ``playgo-chunk.dat`` naming languages by index."""
    data = bytearray(0x100)
    data[:4] = b"plgx"
    mask = 0
    for index in languages:
        mask |= 1 << (63 - index)
    data[0x38:0x40] = mask.to_bytes(8, "little")
    return bytes(data)


#: ``applicationCategoryType`` of a non-game application, such as a media app.
APP_CATEGORY = 65536


def write_title(root: Path, *, category: int = 0) -> None:
    """Write the synthetic title under ``root``, which must not exist.

    ``category`` is the title's ``applicationCategoryType``: 0 for a game,
    :data:`APP_CATEGORY` for an app.

    The title has an unsigned ``eboot.bin`` that the build fake-signs, a
    module fake-signed without a content ID that the build stamps, a stale
    chunk table naming fr-FR and de-DE, compressible and incompressible
    assets spanning several Kraken blocks, a Unicode path and an empty
    directory.
    """
    (root / "sce_sys").mkdir(parents=True)
    (root / "sce_module").mkdir()
    (root / "assets" / "ünï").mkdir(parents=True)
    (root / "data" / "empty").mkdir(parents=True)
    (root / "eboot.bin").write_bytes(make_elf(text(0x9000) + noise("eboot", 0x2000)))
    (root / "sce_module" / "libsynthetic.prx").write_bytes(
        fself.sign(make_elf(noise("module", 0x3000))))
    # Bytes, not text: text mode would write CRLF newlines on Windows.
    (root / "sce_sys" / "param.json").write_bytes(
        (json.dumps(dict(PARAM, applicationCategoryType=category), indent=2, sort_keys=True)
         + "\n").encode("utf-8"))
    (root / "sce_sys" / "icon0.png").write_bytes(b"\x89PNG\r\n\x1a\n" + noise("icon", 0x800))
    (root / "sce_sys" / "playgo-chunk.dat").write_bytes(chunk_table((2, 4)))
    (root / "assets" / "records.txt").write_bytes(text(0x14000))
    (root / "assets" / "noise.bin").write_bytes(noise("assets", 0x30000))
    (root / "assets" / "ünï" / "çode.txt").write_bytes(b"unicode path\n")
