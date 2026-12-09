"""Build a console-installable PS5 package from a staged title folder.

The writer lays the files out itself; every structure is the measured template
the reference packages carry. The inner image is Kraken-compressed by default,
in the block layout the console's decoder expects; ``kraken=False`` stores it
instead, and a Python Kraken encoder reproduces the reference builder's blocks
byte for byte.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import time as _time

from .format import (
    ampr_index,
    cnt,
    constants as c,
    crypto,
    fih,
    fself,
    inner,
    license,
    manifest,
    naps,
    outer,
    package_limit,
    paramjson,
    plan as plan_module,
    playgo,
    scenario,
    sdkrules,
    selfrepair,
    si,
)
from .source import SourceError, inspect_source
from .verification import VerificationError, verify_package


class BuildError(ValueError):
    """An invalid build input or a package that failed verification."""


@dataclass(slots=True)
class BuildResult:
    """The path, identity, and digest of a successful package build.

    Attributes:
        output: Destination path.
        size: Size of the completed package in bytes.
        sha256: Hexadecimal SHA-256 digest of the package.
        content_id: Content identifier written to the package.
        title_id: Title identifier in the packaged metadata.
        content_version: Content version in the packaged metadata.
        file_count: Number of files in the planned inner image.
        warnings: Notices about exclusions, repairs, or the selected size class.
        application_type: ``"game"`` or ``"app"``, from the title's
            ``applicationCategoryType``; it sets the container's content type.
    """
    output: Path
    size: int
    sha256: str
    content_id: str
    title_id: str
    content_version: str
    file_count: int
    warnings: list[str] = field(default_factory=list)
    application_type: str = "game"


def _read(path: Path) -> bytes:
    """Read the entire file at the given path."""
    return path.read_bytes()


def _read_head(path: Path, length: int) -> bytes:
    """Read at most ``length`` leading bytes of a file."""
    with path.open("rb") as stream:
        return stream.read(length)


def _is_fakelib(path: str) -> bool:
    """Whether a path lies in a backport's ``fakelib/`` or ``fakelib2/`` folder.

    Those libraries are used exactly as shipped, so they are never repaired.
    """
    return path.split("/", 1)[0].lower() in {"fakelib", "fakelib2"}


def _sign_executables(root: Path, files: list[tuple[str, int]],
                      content_id: str) -> tuple[dict[str, bytes], fself.Signing]:
    """Fake-sign unsigned executables and stamp the content ID into signed ones.

    Args:
        root: Root of the staged title.
        files: Source-relative paths paired with their sizes in bytes.
        content_id: Content identifier the package is built under.

    Returns:
        Replacement bytes keyed by path, and what was changed.
    """
    prefix = fself.content_id_prefix(content_id)
    signing = fself.Signing()
    served: dict[str, bytes] = {}
    candidates = [(path, size) for path, size in files
                  if size >= 0x20 and fself.executable(path)][:fself.MAX_EXECUTABLES]
    original_sizes: dict[str, int] = {}
    for path, size in candidates:
        head = _read_head(root / path, 0x10000)
        if size >= 0x40 and fself.is_unsigned(head[:0x12]):
            try:
                served[path] = fself.sign(_read(root / path), prefix)
                original_sizes[path] = size
                signing.signed.append(path)
            except fself.FselfError as error:
                signing.refused.append((path, str(error)))
            continue
        if prefix is None:
            continue
        kind, _ = fself.header_kind(head, size)
        if kind == "unconfirmed":
            signing.unconfirmed.append(path)
        elif kind == "known" and fself.content_id_at(head, size) is not None:
            stamped = fself.restamp(_read(root / path), prefix)
            if stamped is not None:
                served[path] = stamped
                signing.restamped.append(path)

    # An asset-packed title keeps its own index: point its records at the
    # signed sizes the runtime will now see.
    index_path = next((path for path, _ in files if path == ampr_index.NAME), None)
    if original_sizes and index_path is not None:
        data = bytearray(_read(root / index_path))
        entries = ampr_index.parse(bytes(data))
        if entries is not None:
            for number, item in enumerate(entries):
                match = next((path for path in original_sizes
                              if path.lower() == item.path.lower()), None)
                if match is not None and original_sizes[match] == item.size:
                    at = ampr_index.size_at(number)
                    data[at:at + 8] = len(served[match]).to_bytes(8, "little")
                    signing.resized += 1
            if signing.resized:
                served[index_path] = bytes(data)
    return served, signing


def _repair_map(root: Path, files: list[tuple[str, int]],
                served: dict[str, bytes] | None = None) -> dict[str, selfrepair.SelfRepair]:
    """Identify repairs needed for staged executable files.

    Every file of at least 32 bytes is checked, except a backport's
    ``fakelib/`` libraries; only files with a SELF signature can need repair.

    Args:
        root: Root of the staged title.
        files: Source-relative paths paired with their sizes in bytes.
        served: Replacement bytes, such as fake-signed executables, keyed by
            path.

    Returns:
        Repairs keyed by source-relative path. Only files needing repair appear.
    """
    served = served or {}
    repairs: dict[str, selfrepair.SelfRepair] = {}
    for relative, size in files:
        if size < 0x20 or _is_fakelib(relative):
            continue
        if relative in served:
            data = served[relative]
        else:
            if _read_head(root / relative, 4) not in (selfrepair.PROSPERO_MAGIC,
                                                      selfrepair.LEGACY_MAGIC):
                continue
            data = _read(root / relative)

        def read(offset: int, length: int) -> bytes:
            """Read a byte range from the current executable."""
            return data[offset:offset + length]

        repair = selfrepair.plan(data[:0x20], len(data), read)
        if repair is not None:
            repairs[relative] = repair
    return repairs


def _virtual_reader(root: Path, repairs: dict[str, selfrepair.SelfRepair],
                    param_json: bytes, served: dict[str, bytes] | None = None,
                    generated: dict[str, bytes] | None = None):
    """Create a cached reader for the payloads that will be packaged.

    Args:
        root: Root of the staged title.
        repairs: Executable repairs keyed by source-relative path.
        param_json: Rewritten title metadata to serve in place of the source
            copy.
        served: Replacement source bytes, such as fake-signed executables,
            read in place of the staged file before any repair.
        generated: Files the build creates, such as ``ampr_emu.index``, served
            exactly as given. The dictionary may gain entries later.

    Returns:
        Callable that accepts a source-relative path and returns its packaged
        bytes.
    """
    cache: dict[str, bytes] = {}
    served = served if served is not None else {}
    generated = generated if generated is not None else {}

    def read(relative: str) -> bytes:
        """Read the packaged bytes for a path, applying any scheduled repair.

        Args:
            relative: Slash-separated path relative to the staged title root.

        Returns:
            Rewritten metadata, repaired executable bytes, or the original file
            bytes.
        """
        if relative == "sce_sys/param.json":
            return param_json
        if relative in generated:
            return generated[relative]
        if relative in cache:
            return cache[relative]
        data = served[relative] if relative in served else _read(root / relative)
        repair = repairs.get(relative)
        if repair is not None:
            data = selfrepair.read_repaired(data, repair)
        cache[relative] = data
        return data

    return read


def _zip_time(stamp: float | None) -> tuple[int, int, int, int, int, int]:
    """Convert a Unix timestamp to a ZIP date tuple in local time.

    Args:
        stamp: Seconds since the Unix epoch, or None to use the current time.

    Returns:
        Year, month, day, hour, minute, and second in that order.
    """
    moment = _time.localtime(stamp if stamp is not None else _time.time())
    return (moment.tm_year, moment.tm_mon, moment.tm_mday,
            moment.tm_hour, moment.tm_min, moment.tm_sec)


def build_package(source_dir: str | Path, output_path: str | Path, *,
                  content_id: str | None = None,
                  firmware: str | None = None,
                  language: str | None = None,
                  passcode: str = crypto.DEFAULT_PASSCODE,
                  timestamp: float | None = None,
                  kraken: bool = True,
                  level: str = "balanced",
                  jobs: int = 1,
                  size_firmware: str | None = None) -> BuildResult:
    """Build and verify a PS5 package from a staged base application.

    The staged files are read in place. The package is written to a sibling
    partial file and moved into place after verification.

    Args:
        source_dir: Staged title directory containing eboot.bin and
            sce_sys/param.json.
        output_path: Destination for the completed package.
        content_id: Optional 36-character ASCII content identifier override.
        firmware: Optional minimum system software version, such as 5.10.
        language: Optional language code to use for the PlayGo scenario, or
            ``all`` to declare every language.
        passcode: Passcode used to derive package-format values.
        timestamp: Optional Unix timestamp for the install-metadata ZIP and
            any generated ``ampr_emu.index``.
        kraken: Whether to use the Kraken block layout for the inner image.
            False selects the older flat layout.
        level: Kraken preset: fast, balanced, smallest, or stored (every
            block raw in the block layout).
        jobs: Maximum number of Kraken workers. One compresses serially.
            Flat builds and the stored level skip compression and always
            run in the calling process.
        size_firmware: Optional console firmware, such as 9.60, whose
            fake-package size ceiling the package must fit. By default the
            13.x ceiling applies, or the title's own required firmware when
            that is 13.00 or later.

    Returns:
        Output path, package identifiers, digest, size, file count, and
        warnings.

    Raises:
        BuildError: The inputs are invalid, a Kraken worker exits unexpectedly,
            or the finished package fails verification.
        OSError: A source file cannot be read or the destination cannot be
            written.
        ValueError: An input cannot be represented by the selected package
            layout.
    """
    if isinstance(jobs, bool) or not isinstance(jobs, int) or jobs < 1:
        raise BuildError("jobs must be a positive integer")
    root = Path(source_dir)
    output = Path(output_path)
    try:
        inspection = inspect_source(root)
    except SourceError as error:
        raise BuildError(str(error)) from error
    warnings: list[str] = []

    chosen_id = content_id or inspection.content_id
    if len(chosen_id) != 36 or not chosen_id.isascii() or not all(
            char.isalnum() or char in "-_" for char in chosen_id):
        raise BuildError("content id must be 36 characters of letters, digits, - and _")
    size_target = None
    if size_firmware is not None:
        size_target = package_limit.Firmware.parse(size_firmware)
        if size_target is None:
            raise BuildError(f"{size_firmware!r} is not a firmware version")

    # Inventory: exclusions, fake signing and executable repairs.
    files: list[tuple[str, int]] = []
    for item in inspection.files:
        if sdkrules.excluded(item.path):
            warnings.append(f"leaving out {item.path}")
            continue
        files.append((item.path, item.size))
    served, signing = _sign_executables(root, files, chosen_id)
    warnings.extend(signing.describe())
    files = [(path, len(served[path]) if path in served else size) for path, size in files]
    repairs = _repair_map(root, files, served)
    for relative, repair in repairs.items():
        warnings.append(f"repairing {relative}: {repair.describe()}")
        files = [(path, size + (repair.padding if path == relative else 0))
                 for path, size in files]


    # param.json: the packaged copy is a rewrite, never the user's file.
    original_param = _read(root / "sce_sys/param.json")
    packaged_param = paramjson.drm_rewrite(original_param) or original_param
    packaged_param = paramjson.launch_rewrite(packaged_param) or packaged_param
    rewritten = paramjson.content_id_rewrite(packaged_param, chosen_id)
    if rewritten is not None:
        packaged_param = rewritten
    if firmware is not None:
        word = paramjson.firmware_word(firmware)
        if word is None:
            raise BuildError(f"{firmware!r} is not a firmware version")
        packaged_param = paramjson.firmware_rewrite(packaged_param, word) or packaged_param
    unpacked = sum(size for path, size in files if path != "sce_sys/param.json")
    sized = sdkrules.size_class_rewrite(packaged_param, unpacked, len(files))
    if sized is not None:
        packaged_param, what = sized
        warnings.append(f"size class: {what}")
    files = [(path, len(packaged_param) if path == "sce_sys/param.json" else size)
             for path, size in files]

    generated: dict[str, bytes] = {}
    read = _virtual_reader(root, repairs, packaged_param, served, generated)

    # Container extras: presentation files, the license, the scenario.
    extras: list[cnt.ExtraEntry] = []
    carried: set[str] = set()
    packaged = {path for path, _ in files}

    def add_extra(entry_id: int, relative: str, name: str,
                  key_index: int | None = None) -> None:
        """Add a nonempty staged asset to the container extras.

        Args:
            entry_id: Numeric container entry identifier.
            relative: Path of the staged asset relative to the title root.
            name: Filename to record in the container.
            key_index: Optional key slot for the entry.
        """
        path = root / relative
        if relative not in packaged or not path.is_file() or path.stat().st_size == 0:
            return
        extras.append(cnt.ExtraEntry(entry_id, name, _read(path), key_index))
        carried.add(relative)

    for entry_id, relative, name in cnt.PRESENTATION:
        add_extra(entry_id, relative, name)
    for entry_id, relative, name, key_index in cnt.PROTECTED:
        add_extra(entry_id, relative, name, key_index)
    extras.append(cnt.ExtraEntry(0x0400, "license.dat", license.license_dat(chosen_id), 3))
    extras.append(cnt.ExtraEntry(0x0401, "license.info", license.license_info(chosen_id), 4))

    stale_scenario = root / "sce_sys/playgo-scenario.json"
    stale_chunks = root / "sce_sys/playgo-chunk.dat"
    scenario_bytes = scenario.build(
        _read(stale_scenario) if stale_scenario.is_file() else b"",
        packaged_param, language,
        _read(stale_chunks) if stale_chunks.is_file() else b"")
    extras.append(cnt.ExtraEntry(0x3000, "playgo-scenario.json", scenario_bytes))

    icon_png = _read(root / "sce_sys/icon0.png") \
        if (root / "sce_sys/icon0.png").is_file() else b""
    icon_dds = _read(root / "sce_sys/icon0.dds") \
        if (root / "sce_sys/icon0.dds").is_file() else b""
    if icon_png:
        carried.add("sce_sys/icon0.png")
    if icon_dds:
        carried.add("sce_sys/icon0.dds")

    # What the container carries is left out of the image.
    files = [(path, size) for path, size in files
             if not (path in cnt.CONTAINER_ONLY and path in carried)]

    # ampr_emu.index: a libSceAmpr title looks its files up through it, so it
    # is generated from exactly the files packaged. An asset-packed title's
    # index lists the files inside the packs and is kept as it is.
    sizes = dict(files)
    index_path = next((path for path in sizes if path.lower() == ampr_index.NAME), None)
    packs = ampr_index.packed_kind(sizes, lambda path: read(path)[:8])
    if packs is not None:
        if index_path is None or ampr_index.parse(read(index_path)) is None:
            raise BuildError(f"the source holds {packs} asset packs but no readable "
                             f"{ampr_index.NAME}, the one list of the files inside them")
        warnings.append(f"keeping the {packs}-packed title's {ampr_index.NAME}: "
                        "it has to match the packs")
    elif index_path is not None or ampr_index.imports_ampr(read("eboot.bin")):
        files = [(path, size) for path, size in files if path.lower() != ampr_index.NAME]
        listed = list(files)
        if not any(path == c.KEYSTONE for path, _ in files):
            listed.append((c.KEYSTONE, c.KEYSTONE_LEN))
        mtime = int(timestamp if timestamp is not None else _time.time())
        try:
            index = ampr_index.build(listed, mtime)
        except ValueError as error:
            raise BuildError(str(error)) from error
        verb = "regenerating" if index_path is not None else "generating"
        warnings.append(f"{verb} {ampr_index.NAME} for libSceAmpr ({len(listed)} files)")
        generated[ampr_index.NAME] = index
        files.append((ampr_index.NAME, len(index)))

    built_plan = plan_module.build_tree(files, inspection.empty_dirs, spread=kraken)
    magic = (c.SELF_PS5, c.SELF_PS4, c.SIGNED_SELF, c.RAW_ELF)
    built_plan.mark_modules(lambda path: read(path)[:4] in magic)

    mount_size = built_plan.ndblock * c.BLOCK
    compressed = None
    if kraken:
        from concurrent.futures.process import BrokenProcessPool

        from .format import kraken_compress
        metadata_plain = inner.metadata_region(built_plan, (0, 0))

        def read_range(path: str, offset: int, length: int) -> bytes:
            """Read a range from a file as it will appear in the package.

            Args:
                path: Source-relative file path.
                offset: Starting byte offset in the packaged file.
                length: Number of bytes requested.

            Returns:
                The requested slice of the packaged payload.
            """
            return read(path)[offset:offset + length]

        try:
            compressed = kraken_compress.compress(
                built_plan, metadata_plain, inner.keystone(passcode), read_range, level,
                jobs=1 if level == "stored" else jobs)
        except BrokenProcessPool as error:
            raise BuildError("a Kraken worker exited unexpectedly") from error
        layout = kraken_compress.layout(
            compressed,
            [built_plan.files[index].logical_offset for index in built_plan.afid_order])
        outer_image = outer.write(compressed.image, layout, c.PLAINTEXT_MARKER,
                                  mount_size=mount_size)
    else:
        image = inner.write_stored(built_plan, passcode, read)
        layout = naps.build(len(image.image), built_plan.ndblock, image.afid_files,
                            built_plan.data_end, built_plan.meta_base)
        outer_image = outer.write(image.image, layout, c.PLAINTEXT_MARKER)
    inner_blocks = compressed.disk_blocks if compressed is not None else image.disk_blocks
    superblock_at = outer_image.superblock_block * c.BLOCK
    game_digest = outer_image.plaintext_digests[outer_image.superblock_block]
    cnt_offset = c.BLOCK + len(outer_image.image)
    content_version = paramjson.content_version_word(packaged_param) or 0
    header = fih.write(fih.FihParams(
        outer_size=len(outer_image.image),
        superblock_block=outer_image.superblock_block,
        game_digest=game_digest,
        cnt_offset=cnt_offset,
        naps=layout,
        inner_size=mount_size,
        meta_base=built_plan.meta_base,
        inner_blocks=inner_blocks,
        content_inodes=built_plan.content_inodes,
        content_version=content_version,
        app_file_count=built_plan.app_file_count,
        flt_count=int(bool(built_plan.flt_apr)) + 1,
    ))
    mount_files = built_plan.mount_files()
    tables = playgo.build(chosen_id, mount_files, cnt_offset, playgo.DEFAULT_CHUNKS)
    content_type, content_flags = cnt.content_class(packaged_param,
                                                    built_plan.has_eboot())
    container = cnt.write(cnt.CntParams(
        content_id=chosen_id,
        param_json=packaged_param,
        icon_png=icon_png,
        icon_dds=icon_dds,
        extras=extras,
        playgo_chunk=tables.chunk_dat,
        playgo_hash_table=tables.hash_table,
        playgo_ficm=tables.ficm,
        imagedigs=outer_image.plaintext_digests,
        game_digest=game_digest,
        fih_block=header,
        outer_size=len(outer_image.image),
        cnt_offset=cnt_offset,
        seed=c.PLAINTEXT_MARKER,
        passcode=passcode,
        content_type=content_type,
        drm_type=cnt.LICENSED_DRM_TYPE,
        content_flags=content_flags,
        inner_size=built_plan.ndblock * c.BLOCK,
    ))
    si_offset = cnt_offset + container.facts.container_size
    manifest_bytes = manifest.build(manifest.ManifestParams(
        facts=container.facts,
        content_id=chosen_id,
        content_type=content_type,
        param_json=packaged_param,
        content_version=content_version,
        cnt_offset=cnt_offset,
        si_offset=si_offset,
        outer_size=len(outer_image.image),
        inner_size=built_plan.ndblock * c.BLOCK,
        seed=c.PLAINTEXT_MARKER,
        game_digest=game_digest,
        icv=outer.superblock_icv(outer_image.image[superblock_at:superblock_at + c.BLOCK]),
        playgo=tables,
        outer=outer_image.layout,
        naps_len=len(layout),
        plan=built_plan,
    ))
    if compressed is not None:
        meta_blob = si.kraken_meta_18(compressed, mount_size, metadata_plain,
                                      built_plan.inner_files(), game_digest)
    else:
        block_digests = [crypto.sha3(image.image[at:at + c.BLOCK])
                         for at in range(0, len(image.image), c.BLOCK)]
        file_digests = [crypto.sha3(image.image[on_disk:on_disk + size])
                        for _, on_disk, size in image.afid_files]
        meta_blob = si.naps_meta_18(
            len(image.image), mount_size, block_digests,
            file_digests, image.metadata, built_plan.inner_files(),
            built_plan.data_end, built_plan.meta_base, game_digest)
    mount = header + outer_image.image + container.bytes
    members = [
        ("common/etc/naps_meta_18.dat", meta_blob),
        ("common/etc/naps_meta_300.dat", si.naps_meta_300(built_plan.ndblock * c.BLOCK)),
        ("common/etc/naps_meta_301.dat", si.naps_meta_300(built_plan.ndblock * c.BLOCK)),
        ("common/etc/naps_meta_302.dat", si.naps_meta_300(built_plan.ndblock * c.BLOCK)),
        ("common/etc/naps_meta_308.dat", si.naps_meta_300(built_plan.ndblock * c.BLOCK)),
        ("common/etc/pfsimage.xml", manifest_bytes),
        ("common/etc/playgo-chunk.dat", tables.chunk_dat),
        (f"config/{chosen_id}/playgo-chunk.crc", si.chunk_crc(mount)),
    ]
    segment = si.zip_members(members, _zip_time(timestamp))

    # A package past its firmware's size ceiling installs and never starts.
    total = len(header) + len(outer_image.image) + len(container.bytes) + len(segment)
    fit = package_limit.check(total, size_target,
                              package_limit.required_firmware(original_param),
                              package_limit.param_sizes(original_param))
    if fit.refusal is not None:
        raise BuildError(fit.refusal)
    for note in (fit.note, package_limit.index_note(len(layout))):
        if note is not None:
            warnings.append(note)

    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(output.name + ".partial")
    try:
        with partial.open("wb") as stream:
            stream.write(header)
            stream.write(outer_image.image)
            stream.write(container.bytes)
            stream.write(segment)
            stream.flush()
            os.fsync(stream.fileno())
        digest = hashlib.sha256(partial.read_bytes()).hexdigest()
        try:
            verify_package(partial)
        except VerificationError as error:
            raise BuildError(f"the built package failed verification: {error}") from error
        os.replace(partial, output)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise

    title_id = paramjson.parse(packaged_param)["titleId"]
    version = paramjson.parse(packaged_param)["contentVersion"]
    return BuildResult(
        output=output,
        size=output.stat().st_size,
        sha256=digest,
        content_id=chosen_id,
        title_id=title_id,
        content_version=version,
        file_count=len(built_plan.files),
        warnings=warnings,
        application_type=inspection.application_type,
    )
