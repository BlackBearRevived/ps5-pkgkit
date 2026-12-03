"""``playgo-scenario.json``: the PlayGo scenario document the container carries.

Without it the console logs a missing scenario at launch and games that wait on
PlayGo can sit on a black screen. The generated document names every language
the game supports, in the reference order, with its declared default.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import paramjson

LANGUAGES = (
    "ja-JP", "en-US", "fr-FR", "es-ES", "de-DE", "it-IT", "nl-NL", "pt-PT",
    "ru-RU", "ko-KR", "zh-Hant", "zh-Hans", "fi-FI", "sv-SE", "da-DK", "no-NO",
    "pl-PL", "pt-BR", "en-GB", "tr-TR", "es-419", "ar-AE", "fr-CA", "cs-CZ",
    "hu-HU", "el-GR", "ro-RO", "th-TH", "vi-VN", "id-ID", "uk-UA",
)


@dataclass(frozen=True, slots=True)
class GameLanguages:
    """The supported languages and default for a PlayGo scenario.

    Attributes:
        supported: Supported language codes in scenario order.
        default: Default language code among the supported languages.
    """
    supported: tuple[str, ...]
    default: str


def _known(code: str | None) -> str | None:
    """Return a recognized language code, or None for any other value."""
    return code if code in LANGUAGES else None


def languages_of_mask(mask: int) -> tuple[str, ...]:
    """Return the languages a chunk-table language mask names.

    Bit 63 is ``ja-JP``, bit 62 ``en-US``, and so on in :data:`LANGUAGES`
    order. A mask with every bit set names no language.
    """
    if mask == 0xFFFF_FFFF_FFFF_FFFF:
        return ()
    return tuple(code for index, code in enumerate(LANGUAGES) if mask & (1 << (63 - index)))


def chunk_mask(chunk_dat: bytes) -> int | None:
    """Return the language mask of a ``playgo-chunk.dat``, or None."""
    if chunk_dat[:4] != b"plgx" or len(chunk_dat) < 0x40:
        return None
    return int.from_bytes(chunk_dat[0x38:0x40], "little")


def _param_default(param_json: bytes) -> str | None:
    """Return the metadata's known default language, if any."""
    params = paramjson.parse(param_json)
    if isinstance(params, dict):
        localized = params.get("localizedParameters")
        if isinstance(localized, dict) and isinstance(localized.get("defaultLanguage"), str):
            return _known(localized["defaultLanguage"])
    return None


def game_languages(scenario: bytes, param_json: bytes,
                   chunk_dat: bytes = b"") -> GameLanguages | None:
    """Resolve a title's PlayGo languages and default from its metadata.

    The sources, in order: the stale scenario's language list, the stale
    chunk table's language mask (starting in the metadata default when the
    mask holds it), then every language with the metadata default.

    Args:
        scenario: Existing scenario JSON, or empty bytes if absent.
        param_json: Title metadata used as a fallback.
        chunk_dat: Existing ``playgo-chunk.dat``, or empty bytes if absent.

    Returns:
        The resolved languages, or None if no source supplies a known
        language.
    """
    parsed = paramjson.parse(scenario) if scenario else None
    if isinstance(parsed, dict):
        supported: list[str] = []
        listed = parsed.get("chunkSupportedLanguages")
        if isinstance(listed, list):
            for code in listed:
                known = _known(code) if isinstance(code, str) else None
                if known and known not in supported:
                    supported.append(known)
        if supported:
            default = supported[0]
            for key in ("chunkDefaultLanguage", "scenarioDefaultLanguage"):
                candidate = _known(parsed.get(key)) if isinstance(parsed.get(key), str) else None
                if candidate and candidate in supported:
                    default = candidate
                    break
            return GameLanguages(tuple(supported), default)
    param_default = _param_default(param_json)
    mask = chunk_mask(chunk_dat)
    masked = languages_of_mask(mask) if mask is not None else ()
    if masked:
        default = param_default if param_default in masked else masked[0]
        return GameLanguages(masked, default)
    if param_default:
        return GameLanguages(LANGUAGES, param_default)
    return None


def scenario_json(supported: tuple[str, ...], default: str) -> bytes:
    """Serialize a single-scenario PlayGo document.

    Args:
        supported: Supported language codes in the desired order.
        default: Default language code to record.

    Returns:
        The UTF-8 JSON document.
    """
    names = ",".join(
        f'"{code}":{{"title":"Scenario #0","description":"Scenario #0"}}'
        for code in supported)
    languages = ",".join(f'"{code}"' for code in supported)
    text = (
        f'{{"scenarioCount":1,"scenarioDefaultId":0,'
        f'"scenarioDefaultLanguage":"{default}",'
        f'"scenarios":[{{"id":0,"type":"playmode",{names}}}],'
        f'"chunkDefaultLanguage":"{default}",'
        f'"chunkSupportedLanguages":[{languages}]}}'
    )
    return text.encode("utf-8")


#: The language option that declares every language.
ALL = "all"


def build(scenario: bytes, param_json: bytes, language: str | None = None,
          chunk_dat: bytes = b"") -> bytes:
    """Build a PlayGo scenario for the packaged title.

    Args:
        scenario: Existing scenario JSON, or empty bytes if absent.
        param_json: Packaged title metadata.
        language: Optional known language to use as the only supported
            language, or ``all`` for every language starting in the title's
            default.
        chunk_dat: Existing ``playgo-chunk.dat``, or empty bytes if absent.

    Returns:
        Scenario JSON using the requested language, the title's languages, or
        all known languages with en-US as the fallback default.
    """
    game = game_languages(scenario, param_json, chunk_dat)
    if language == ALL:
        return scenario_json(LANGUAGES, game.default if game is not None else "en-US")
    chosen = _known(language)
    if chosen:
        return scenario_json((chosen,), chosen)
    if game is not None:
        return scenario_json(game.supported, game.default)
    return scenario_json(LANGUAGES, "en-US")
