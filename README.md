<div align="center">

# PS5 PKG Kit

Build, inspect, and verify PlayStation 5 homebrew packages from staged title
folders in pure Python.

[![Build](https://github.com/BlackBearRevived/ps5-pkgkit/actions/workflows/ci.yml/badge.svg)](https://github.com/BlackBearRevived/ps5-pkgkit/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/BlackBearRevived/ps5-pkgkit)](https://github.com/BlackBearRevived/ps5-pkgkit/releases/latest)
[![License: GPL v3+](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

</div>

> [!NOTE]
> The Hello World reference package was installed and launched on PS5 hardware.
> See the [reference record](docs/HELLO_WORLD_BASELINE.md) for the hardware and
> host checks. Report problems through
> [GitHub issues](https://github.com/BlackBearRevived/ps5-pkgkit/issues).

## Project foundations

PS5 PKG Kit implements the reference debug-package format in Python, including
the content container, filesystem images, install metadata, and Kraken
compression. The runtime uses only the Python standard library. The first
tested inputs were the Hello World folder and reference package from the
[PS5 Native App Boilerplate](https://github.com/BlackBearRevived/ps5-native-app-boilerplate).

## Features

- Build a package from a staged base-app folder with one command.
- Package games (`applicationCategoryType` 0) and non-game apps such as media
  apps (`applicationCategoryType` 65536). The type comes from the title's
  `sce_sys/param.json` and sets the content container's type: 0x20 for a game,
  0x26 for an app, as in Publishing Tools packages.
- Inspect the source without modifying it and report a deterministic SHA-256
  inventory of its files.
- Compress the inner image with Kraken by default, keep its blocks raw with
  `--level stored`, or use the older flat layout with `--stored`.
- Fake-sign unsigned PS5 executables and write the package's content ID into
  every fake-signed executable, as current signing tools do.
- Keep empty directories, and generate `ampr_emu.index` for titles that
  import libSceAmpr.
- Refuse a package larger than the target firmware can open.
- Override the content ID, minimum firmware version, or PlayGo language.
- Verify package structure, container checksums, and title metadata, and
  that the container's type matches the title's category. Supply a trusted
  SHA-256 to verify the whole file.
- Build, inspect, and verify directly from the `ps5_pkgkit` Python API.

## How it works

1. **Inspect.** Check the base-app identity and relative paths, then hash the
   staged files. The manifest hashes sorted `sha256  ./relative/path` lines.
2. **Prepare.** Select files for the package, normalize affected executables,
   and rewrite the packaged copy of `sce_sys/param.json`. The staged files
   stay intact.
3. **Assemble.** Plan the inner filesystem image, optionally compress it, and
   write the outer image, finalized-image header, content container, and
   install-metadata ZIP.
4. **Verify and write.** Write to a `.partial` file and verify it before
   moving it into place. The builder removes the partial file on failure.

See the [implementation plan](IMPLEMENTATION_PLAN.md) for format and build
details.

## Install or run

The CLI supports Python 3.11 or newer on Windows, Linux, and macOS (CI tests Windows and Linux). Sign in to
the GitHub CLI with an account that can access the repository, then download
the wheel and release checksums.

```bash
gh release download v0.3.0 -R BlackBearRevived/ps5-pkgkit -p '*.whl' -p SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
```

The build examples use a staged title folder named `PPSA99771`.

### Run once with uvx

```bash
uvx --from ./ps5_pkgkit-0.3.0-py3-none-any.whl ps5-pkgkit build PPSA99771 -o HelloWorld.pkg
```

### Install with uv

```bash
uv tool install ./ps5_pkgkit-0.3.0-py3-none-any.whl
ps5-pkgkit build PPSA99771 -o HelloWorld.pkg
```

### Install with pip

Create a virtual environment with `python -m venv .venv`. Activate it with
`source .venv/bin/activate` on Linux or macOS, or
`.\.venv\Scripts\Activate.ps1` in Windows PowerShell.

```bash
python -m pip install ./ps5_pkgkit-0.3.0-py3-none-any.whl
ps5-pkgkit build PPSA99771 -o HelloWorld.pkg
```

You can also install from a local checkout with `python -m pip install .`.

### Download and run the zipapp

```bash
gh release download v0.3.0 -R BlackBearRevived/ps5-pkgkit -p ps5-pkgkit.pyz -p SHA256SUMS.txt --skip-existing
sha256sum -c --ignore-missing SHA256SUMS.txt
python ps5-pkgkit.pyz build PPSA99771 -o HelloWorld.pkg
```

From a clone of this repository, `python ps5pkgkit.py` runs the same command.
After installation, `python -m ps5_pkgkit` also works.

## Options

| Command | Option | Default | Purpose |
| --- | --- | --- | --- |
| `build`, `inspect-source` | `SOURCE` | required | Staged title folder containing `eboot.bin` and `sce_sys/param.json`. |
| `build` | `-o`, `--output FILE` | required | Destination package. |
| `build` | `--content-id ID` | source metadata | Override the package content ID. |
| `build` | `--firmware VERSION` | source metadata | Set the minimum firmware version, for example `5.10`. |
| `build` | `--language CODE` | title metadata or fallback | Select a single PlayGo language, or `all` for all 31. |
| `build` | `--stored` | off | Use the older flat inner-image layout instead of the Kraken block layout. |
| `build` | `--level LEVEL` | `balanced` | Choose `fast`, `balanced`, or `smallest` for Kraken compression, or `stored` to keep every block raw in the block layout. |
| `build` | `--size-firmware VERSION` | 13.x or the title's requirement | Check the package size against this console firmware's fake-package ceiling, for example `9.60`. |
| `build` | `--jobs N` | all available CPUs | Use up to N worker processes for Kraken compression. One runs serially. Flat and `stored` builds need no compression work and use one process. |
| `verify` | `PACKAGE` | required | Package file to verify. |
| `verify` | `--sha256 SHA256` | none | Compare the whole file with a trusted SHA-256. |
| All subcommands | `--json` | off | Print a machine-readable report. |

```bash
ps5-pkgkit inspect-source PPSA99771 --json
ps5-pkgkit build PPSA99771 -o HelloWorld.pkg --jobs 2
ps5-pkgkit verify HelloWorld.pkg
ps5-pkgkit verify HelloWorld.pkg --sha256 "$EXPECTED_SHA256" --json
```

The CLI exits with status 1 for a build, inspection, or verification failure
and status 2 for a usage error. Python callers can use `build_package()`,
`inspect_source()`, and `verify_package()` from `ps5_pkgkit` and catch
`BuildError`, `SourceError`, or `VerificationError`, respectively.
`build_package()` compresses serially unless you pass `jobs`. For parallel
builds from a Python script, call `build_package(..., jobs=4)` inside an
`if __name__ == "__main__":` guard so worker processes can import the script.

## Validation

- **Reference parity.** Builds match PS5Upload 13.0.19 byte for byte in every
  layout and level when given the same timestamp, for a game and for an app.
  The test suite pins its digests for a generated title, built both ways, in CI
  and for the Hello World source when that fixture is present. The hardware-tested reference package
  came from an earlier PS5Upload revision and differs only in the content ID
  now written into each fake-signed executable. The default CLI uses the
  current time for the install-metadata timestamps.
- **Package integrity.** The verifier checks the finalized-image and content
  container structure, header and body checksums, and title metadata. It
  reports the whole-file SHA-256 and compares it when given a trusted digest.
- **Hardware.** The [Hello World reference record](docs/HELLO_WORLD_BASELINE.md)
  documents installation, launch, and checks against the mounted files. An app
  package (category 65536), ProsperoRadio PPSA99001, was also installed and
  launched on PS5 hardware.

## Source layout

| Path | Purpose |
| --- | --- |
| `ps5pkgkit.py` | Command-line entry point from a checkout. |
| `src/ps5_pkgkit/cli.py` | CLI commands and argument handling. |
| `src/ps5_pkgkit/build.py` | Package build pipeline and output verification. |
| `src/ps5_pkgkit/source.py` | Staged folder validation and file inventory. |
| `src/ps5_pkgkit/verification.py` | Package structure and integrity checks. |
| `src/ps5_pkgkit/format/` | Package, filesystem, and compression format code. |
| `tests/` | Unit, reference parity, and end-to-end build tests. |
| `tools/` | Reference comparison and inspection tools. |
| `docs/` | Reference package and hardware validation records. |

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests
```

The suite needs no private files. It generates a synthetic title and checks
its packages byte for byte against digests that PS5Upload 13.0.19 produced for
the same title in every layout and level. It also covers each format module,
the build's refusals and warnings, tampered packages, and the CLI. To measure
branch coverage as CI does, install `coverage` and run:

```bash
python -m coverage run -m unittest discover -s tests
python -m coverage report
```

CI fails if branch coverage drops below 90%.

For the Hello World reference tests, put `PPSA99771/` and
`PS5-PKG-Hello-World.pkg` in `.artifacts/hello-world/` or set
`PS5_PKGKIT_REFERENCE` to their directory.
Build a wheel and source distribution with `python -m build` after installing
the `build` package.

## Releases

GitHub Actions runs the unit tests and a build-and-verify smoke test on Windows
and Linux, and enforces the coverage floor on Linux. Version tags such as `v0.3.0` publish the wheel, source
distribution, source ZIP, zipapp, and `SHA256SUMS.txt`. See the
[latest release](https://github.com/BlackBearRevived/ps5-pkgkit/releases/latest).

## Limitations

- The builder targets staged PS5 base applications with `applicationCategoryType`
  set to `0` (a game) or `65536` (an app) and `applicationDrmType` set to `free`
  in the source metadata. Size classes (`attributePub`, `addcontMountLevel`)
  are chosen for games only, as PS5Upload does; an app's are left as staged.
- Kraken compression prioritizes reference parity. The Hello World inner image
  takes about half a minute to compress serially in CPython. The CLI
  compresses blocks on every available CPU; `--jobs N` sets the number, and
  `--level stored` or `--stored` skips compression.
- The builder holds the package in memory while it writes it, so peak memory
  grows with the title's size.
- Host verification checks package integrity. Hardware results are recorded
  separately in the reference record.

## Credits

Thanks to phantomptr for [PS5Upload](https://github.com/phantomptr/ps5upload).
Its package builder inspired this Python implementation and provided the
reference used to check its output.

The upstream revision, ported components, and their licenses are documented in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

Copyright (C) 2026 BlackBearReloaded. PS5 PKG Kit is licensed under
GPL-3.0-or-later. See [LICENSE](LICENSE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Disclaimer

PS5 PKG Kit is an independent homebrew project. PlayStation and PS5 are
trademarks of Sony Interactive Entertainment. The software is provided as is
under the GPL's warranty terms.

## AI assistance

OpenAI Codex assisted with development and documentation.
