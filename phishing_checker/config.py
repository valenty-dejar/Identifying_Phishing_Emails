from importlib.resources import files

DATA_DIR = files("phishing_checker") / "data"

# One rule per line; blank lines and "#" comments are skipped.
# A missing or empty file is an error.
def _load_rule_list(filename: str) -> list[str]:
    path = DATA_DIR / filename
    loaded = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if value and not value.startswith("#"):
                loaded.append(value)

    if not loaded:
        raise RuntimeError(f"Rule file is missing or empty: {path}")
    return loaded


# Extensions are normalized to ".ext" so "zip" in the data file cannot match "report.gzip".
def _load_extensions(filename: str) -> set[str]:
    return {"." + ext.lower().lstrip(".") for ext in _load_rule_list(filename)}


# Urgency phrases per language: urgency/<language code>.txt -> {"en": [...], "ru": [...]}.
# Every file in the folder is loaded, so adding a language needs no code change.
def _load_urgency_keywords() -> dict[str, list[str]]:
    folder = DATA_DIR / "urgency"
    names = sorted(entry.name for entry in folder.iterdir() if entry.name.endswith(".txt")) if folder.is_dir() else []
    if not names:
        raise RuntimeError(f"No urgency phrase files found in {folder}")
    return {name[: -len(".txt")]: _load_rule_list(f"urgency/{name}") for name in names}


URGENCY_KEYWORDS = _load_urgency_keywords()
# Hard signal: files that run code when opened.
RISKY_EXTENSIONS = _load_extensions("risky_extensions.txt")
# Medium signal: containers and web pages that are common in phishing but also in normal mail.
SUSPICIOUS_EXTENSIONS = _load_extensions("suspicious_extensions.txt") - RISKY_EXTENSIONS
SHORT_URL_HOSTS = set(_load_rule_list("short_url_hosts.txt"))
# Public Suffix List from https://publicsuffix.org/list/public_suffix_list.dat, used to find organizational domains.
PUBLIC_SUFFIX_LIST = DATA_DIR / "public_suffix_list.dat"
if not PUBLIC_SUFFIX_LIST.is_file():
    raise RuntimeError(f"Public Suffix List is missing: {PUBLIC_SUFFIX_LIST}")

__all__ = [
    "URGENCY_KEYWORDS",
    "RISKY_EXTENSIONS",
    "SUSPICIOUS_EXTENSIONS",
    "SHORT_URL_HOSTS",
    "PUBLIC_SUFFIX_LIST",
]
