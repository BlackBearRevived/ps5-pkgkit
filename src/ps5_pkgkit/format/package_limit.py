"""Whether a PS5 can open a fake package of a given size.

The console checks a fake package's size when it mounts it, and each firmware
line has its own ceiling, as PS5Upload records them (from a firmware analysis,
not measured here):

* 5.50 to 6.xx: 242.551 GiB at most. 5.10 has no such check.
* 7.00 to 10.xx: 256 GiB at most.
* 11.00 to 12.xx: the title's ``appSizeInGib`` when it is 256 to 320, else
  256 GiB.
* 13.00 and later: the package plus the add-on space the title reserves
  (``acSizeInGib``) at most 450 GiB.

A package past its ceiling installs and then never starts, so a build refuses
it. The layout index (``naps_pkg_layout.dat``) is loaded whole before the
mount; one larger than any measured package draws a warning.
"""

from __future__ import annotations

from dataclasses import dataclass
import json

from . import paramjson

GIB = 1 << 30
FW550_CAP = 260_436_918_272
LARGEST_MEASURED_INDEX = 50_380_176


@dataclass(frozen=True, order=True, slots=True)
class Firmware:
    """A firmware version such as 13.60, as decimal major and minor."""
    major: int
    minor: int

    @classmethod
    def parse(cls, text: str) -> "Firmware | None":
        """Parse ``13.60``, ``5.1`` or a ``0x1360000000000000`` word."""
        word = paramjson.firmware_word(text)
        if word is None:
            return None
        value = int(word[2:], 16)

        def digit(byte: int) -> int | None:
            """Decode one BCD byte."""
            high, low = byte >> 4, byte & 0xF
            return high * 10 + low if high < 10 and low < 10 else None

        major, minor = digit((value >> 56) & 0xFF), digit((value >> 48) & 0xFF)
        if major is None or minor is None or major == 0:
            return None
        return cls(major, minor)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor:02d}"


@dataclass(frozen=True, slots=True)
class ParamSizes:
    """The add-on and application sizes a ``param.json`` reserves, in GiB."""
    ac_gib: int | None = None
    app_gib: int | None = None


@dataclass(frozen=True, slots=True)
class Limit:
    """The largest fake package one firmware line opens."""
    band: str
    cap: int
    reserved: int

    @property
    def max_package(self) -> int:
        """The largest package that fits, in bytes."""
        return max(self.cap - self.reserved, 0)


def _find(value, key: str) -> int | None:
    """Find a non-negative integer field anywhere in parsed JSON."""
    if isinstance(value, dict):
        found = value.get(key)
        if isinstance(found, int) and not isinstance(found, bool) and found >= 0:
            return found
        if isinstance(found, str) and found.strip().isdigit():
            return int(found.strip())
        for child in value.values():
            nested = _find(child, key)
            if nested is not None:
                return nested
    elif isinstance(value, list):
        for child in value:
            nested = _find(child, key)
            if nested is not None:
                return nested
    return None


def param_sizes(param_json: bytes) -> ParamSizes:
    """Return the sizes a ``param.json`` declares."""
    try:
        parsed = json.loads(param_json.decode("utf-8-sig"))
    except (UnicodeError, ValueError, RecursionError):
        return ParamSizes()
    return ParamSizes(_find(parsed, "acSizeInGib"), _find(parsed, "appSizeInGib"))


def required_firmware(param_json: bytes) -> Firmware | None:
    """Return the title's ``requiredSystemSoftwareVersion`` as a firmware."""
    parsed = paramjson.parse(param_json)
    raw = parsed.get("requiredSystemSoftwareVersion") if isinstance(parsed, dict) else None
    return Firmware.parse(raw) if isinstance(raw, str) else None


def limit_for(firmware: Firmware, sizes: ParamSizes) -> Limit | None:
    """Return the ceiling for a console on ``firmware``, or None below 5.50."""
    major, minor = firmware.major, firmware.minor
    if major < 5 or (major == 5 and minor < 50):
        return None
    if major <= 6:
        return Limit("5.50 to 6.xx", FW550_CAP, 0)
    if major <= 10:
        return Limit("7.xx to 10.xx", 256 * GIB, 0)
    if major <= 12:
        app = sizes.app_gib if sizes.app_gib is not None and 256 <= sizes.app_gib <= 320 else 256
        return Limit("11.xx and 12.xx", app * GIB, 0)
    return Limit("13.x", 450 * GIB, (sizes.ac_gib or 0) * GIB)


def gib(value: int) -> str:
    """Format a byte count in GiB as the messages show it."""
    text = f"{value / GIB:.1f}"
    return text[:-2] if text.endswith(".0") else text


@dataclass(frozen=True, slots=True)
class Fit:
    """The outcome of a size check."""
    firmware: Firmware
    limit: Limit | None
    refusal: str | None
    note: str | None


def check(package: int, target: Firmware | None, required: Firmware | None,
          sizes: ParamSizes) -> Fit:
    """Check a package size against a firmware's ceiling.

    Args:
        package: Package size in bytes.
        target: Firmware the user asked the package for, if any.
        required: The title's own required firmware, if known.
        sizes: Sizes the title's metadata reserves.

    Returns:
        The ceiling checked, a refusal when the package is too large, and a
        note when no firmware was named and an older line would not open it.
    """
    fw13 = Firmware(13, 0)
    if target is not None:
        firmware, assumed = target, False
    elif required is not None and required >= fw13:
        firmware, assumed = required, False
    else:
        firmware, assumed = fw13, True
    limit = limit_for(firmware, sizes)
    refusal = None
    if limit is not None and package > limit.max_package:
        reserved = (f" including the add-on space this title reserves ({gib(limit.reserved)} GiB)"
                    if limit.reserved else "")
        refusal = (f"this package would be {gib(package)} GiB; PS5 firmware {limit.band} can't "
                   f"open a fake package larger than {gib(limit.cap)} GiB{reserved}: it would "
                   f"install but never start")
    note = None
    if assumed and refusal is None:
        if FW550_CAP < package <= 256 * GIB:
            note = (f"at {gib(package)} GiB, this package opens on PS5 firmware 7.xx and later "
                    f"but not on 5.50 to 6.xx ({gib(FW550_CAP)} GiB at most)")
        elif package > 256 * GIB:
            app = sizes.app_gib if sizes.app_gib is not None and 257 <= sizes.app_gib <= 320 else None
            if app is not None and package <= app * GIB:
                older = "7.xx to 10.xx (256 GiB at most)"
            elif app is not None:
                older = f"7.xx to 12.xx (256 GiB at most; {app} GiB for this title on 11.xx and 12.xx)"
            else:
                older = "7.xx to 12.xx (256 GiB at most)"
            note = (f"at {gib(package)} GiB, this package opens on PS5 firmware 13.x but not on "
                    f"{older} or 5.50 to 6.xx")
    return Fit(firmware, limit, refusal, note)


def index_note(length: int) -> str | None:
    """Return a warning for a layout index larger than any measured one."""
    if length <= LARGEST_MEASURED_INDEX:
        return None
    return (f"this package's layout index is {length / (1 << 20):.1f} MiB, more than any package "
            f"measured so far ({LARGEST_MEASURED_INDEX / (1 << 20):.1f} MiB); the PS5 loads it "
            f"whole before it starts the title")
