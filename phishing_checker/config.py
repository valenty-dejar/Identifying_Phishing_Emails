from importlib.resources import files

# Rule files ship inside the package, so they are found however the project is run or installed.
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


URGENT_KEYWORDS = _load_rule_list("urgency_keywords.txt")
# Hard signal: files that run code when opened.
RISKY_EXTENSIONS = _load_extensions("risky_extensions.txt")
# Medium signal: containers and web pages that are common in phishing but also in normal mail.
SUSPICIOUS_EXTENSIONS = _load_extensions("suspicious_extensions.txt") - RISKY_EXTENSIONS
SHORT_URL_HOSTS = set(_load_rule_list("short_url_hosts.txt"))

__all__ = [
    "URGENT_KEYWORDS",
    "RISKY_EXTENSIONS",
    "SUSPICIOUS_EXTENSIONS",
    "SHORT_URL_HOSTS",
]
