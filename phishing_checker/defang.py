import re
from urllib.parse import urlparse

from phishing_checker.domain_utils import to_ascii_host

# Defanging makes indicators non-clickable in report viewers, chat tools and ticket systems
# that auto-link URLs, while keeping them readable for an analyst

_SCHEME_REPLACEMENTS = {
    "http": "hxxp",
    "https": "hxxps",
    "ftp": "fxp",
}

_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]*):", re.IGNORECASE)
# An address inside the path or query of a URL: "https://www.google.com/url?q=https://evil.ru/".
_EMBEDDED_URL_RE = re.compile(r"(?:https?|ftp)://[^\s&#]+", re.IGNORECASE)


def defang_domain(domain: str) -> str:
    return (domain or "").replace(".", "[.]")


def defang_url(url: str) -> str:
    if not url:
        return ""

    match = _SCHEME_RE.match(url)
    if not match:
        return defang_domain(url)

    scheme = match.group(1)
    rest = url[match.end():]

    if rest.startswith("//"):
        authority_end = len(rest)
        for separator in "/?#":
            position = rest.find(separator, 2)
            if position != -1:
                authority_end = min(authority_end, position)
        authority = rest[2:authority_end].replace(".", "[.]")
        new_scheme = _SCHEME_REPLACEMENTS.get(scheme.lower(), scheme)
        tail = _EMBEDDED_URL_RE.sub(lambda match: defang_url(match.group(0)), rest[authority_end:])
        return f"{new_scheme}://{authority}{tail}"

    return f"{scheme}[:]{rest}"


def _url_host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""

def format_indicator(indicator: str, kind: str = "text") -> str:
    if not indicator:
        return ""
    if kind == "url":
        shown, host = defang_url(indicator), _url_host(indicator)
    elif kind in ("domain", "ip"):
        shown, host = defang_domain(indicator), indicator
    else:
        return indicator

    if host and not host.isascii():
        shown += f" ({defang_domain(to_ascii_host(host))})"
    return shown
