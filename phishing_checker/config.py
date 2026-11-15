from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

DEFAULT_THRESHOLD = 50

DEFAULT_SIGNAL_SEVERITY = {
    "hard": 3,
    "medium": 2,
    "soft": 1,
}

DEFAULT_URGENT_KEYWORDS = [
    "urgent",
    "immediately",
    "action required",
    "verify now",
    "within 24 hours",
    "suspend",
    "locked",
    "pay now",
    "security alert",
    "critical",
    "final notice",
]

DEFAULT_RISKY_EXTENSIONS = {
    ".exe",
    ".js",
    ".jar",
    ".bat",
    ".scr",
    ".msi",
    ".vbs",
    ".cmd",
    ".lnk",
    ".docm",
    ".xlsm",
    ".zip",
}

DEFAULT_SHORT_URL_HOSTS = {
    "bit.ly",
    "goo.gl",
    "tinyurl.com",
    "t.co",
    "ow.ly",
    "is.gd",
    "tiny.cc",
}

def _load_rule_list(filename: str, fallback: list[str]) -> list[str]:
    path = DATA_DIR / filename
    if not path.exists():
        return fallback

    loaded = []
    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        loaded.append(value)

    return loaded or fallback


URGENT_KEYWORDS = _load_rule_list("urgency_keywords.txt", DEFAULT_URGENT_KEYWORDS)
RISKY_EXTENSIONS = set(
    _load_rule_list("risky_extensions.txt", sorted(DEFAULT_RISKY_EXTENSIONS))
)
SHORT_URL_HOSTS = set(
    _load_rule_list("short_url_hosts.txt", sorted(DEFAULT_SHORT_URL_HOSTS))
)

__all__ = [
    "DEFAULT_THRESHOLD",
    "DEFAULT_SIGNAL_SEVERITY",
    "URGENT_KEYWORDS",
    "RISKY_EXTENSIONS",
    "SHORT_URL_HOSTS",
]
