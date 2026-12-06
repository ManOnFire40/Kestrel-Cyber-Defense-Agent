"""IOC handling: refang, type detection, normalisation and extraction."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from kestrel.models import Observable, ObsType

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bhxxp(s?)", re.I), r"http\1"),
    (re.compile(r"\bfxp\b", re.I), "ftp"),
    (re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.I), "@"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
]

_HASH_TYPES = {32: ObsType.MD5, 40: ObsType.SHA1, 64: ObsType.SHA256}
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$",
    re.I,
)
_EMAIL = re.compile(r"^[a-z0-9._%+'-]+@([a-z0-9.-]+\.[a-z]{2,})$", re.I)

# Common file extensions that look like TLDs in free text (evil.exe, run.ps1).
_FILE_EXT_TLDS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "py", "sh",
    "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "conf",
    "zip", "rar", "7z", "gz", "tar", "iso", "img", "lnk", "tmp", "dat", "bin",
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf",
    "png", "jpg", "jpeg", "gif", "html", "htm", "php", "asp", "aspx",
}


class IocError(ValueError):
    pass


def refang(text: str) -> str:
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


def _normalise_url(value: str) -> str:
    parts = urlsplit(value)
    if not parts.scheme or not parts.netloc:
        raise IocError(f"not a URL: {value!r}")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, parts.fragment))


def parse(value: str) -> Observable:
    """Detect the type of a single indicator and return it normalised."""
    v = refang(value.strip()).strip("'\"<>").rstrip(",;")
    if not v:
        raise IocError("empty indicator")

    if _HEX.match(v) and len(v) in _HASH_TYPES:
        return Observable(type=_HASH_TYPES[len(v)], value=v.lower())

    try:
        ip = ipaddress.ip_address(v.strip("[]"))
        kind = ObsType.IPV4 if ip.version == 4 else ObsType.IPV6
        return Observable(type=kind, value=ip.compressed)
    except ValueError:
        pass

    if re.match(r"^[a-z][a-z0-9+.-]*://", v, re.I):
        return Observable(type=ObsType.URL, value=_normalise_url(v))

    if _EMAIL.match(v):
        return Observable(type=ObsType.EMAIL, value=v.lower())

    d = v.rstrip(".").lower()
    if _DOMAIN.match(d):
        return Observable(type=ObsType.DOMAIN, value=d)

    raise IocError(f"unrecognised indicator: {value!r}")


_EXTRACT_PATTERNS: list[tuple[ObsType | None, re.Pattern[str]]] = [
    (ObsType.URL, re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()\[\]{}]+", re.I)),
    (ObsType.EMAIL, re.compile(r"\b[a-z0-9._%+'-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.I)),
    (None, re.compile(r"\b[0-9a-f]{64}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{32}\b", re.I)),
    (ObsType.IPV4, re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    (ObsType.IPV6, re.compile(r"(?<![:\w])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}(?![:\w])", re.I)),
    (ObsType.DOMAIN, re.compile(r"\b(?:[a-z0-9_](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b", re.I)),
]


def extract(text: str) -> list[Observable]:
    """Extract unique indicators from free text (reports, emails, logs).

    Text matched as a URL or email is masked, so its domain is not also
    reported separately. Filenames such as ``evil.exe`` are not domains.
    """
    buf = refang(text)
    found: dict[Observable, None] = {}
    for kind, pattern in _EXTRACT_PATTERNS:
        for m in pattern.finditer(buf):
            raw = m.group(0).rstrip(".,;:")
            if kind is ObsType.DOMAIN and raw.rsplit(".", 1)[-1].lower() in _FILE_EXT_TLDS:
                continue
            try:
                obs = parse(raw)
            except IocError:
                continue
            if kind is not None and obs.type is not kind:
                continue
            found.setdefault(obs, None)
            if kind in (ObsType.URL, ObsType.EMAIL):
                buf = buf[: m.start()] + " " * (m.end() - m.start()) + buf[m.end():]
    return list(found)


def is_internal(obs: Observable, internal_domains: list[str] | None = None) -> bool:
    """True for indicators that must never be sent to an external service:
    private/reserved IPs and your own internal domains."""
    internal_domains = [d.lower().lstrip(".") for d in (internal_domains or [])]
    if obs.type in (ObsType.IPV4, ObsType.IPV6):
        ip = ipaddress.ip_address(obs.value)
        return not ip.is_global
    host = None
    if obs.type is ObsType.DOMAIN:
        host = obs.value
    elif obs.type is ObsType.URL:
        host = (urlsplit(obs.value).hostname or "").lower()
        try:
            return not ipaddress.ip_address(host).is_global
        except ValueError:
            pass
    elif obs.type is ObsType.EMAIL:
        host = obs.value.rsplit("@", 1)[-1]
    if host:
        return any(host == d or host.endswith("." + d) for d in internal_domains)
    return False
