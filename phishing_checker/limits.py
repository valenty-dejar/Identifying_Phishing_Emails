from dataclasses import dataclass
from typing import Any, Dict, Optional

MB = 1024 * 1024


# Upper bounds that keep one crafted message (or a huge folder) from stalling the analyzer.
# Anything below a limit is analyzed in full. Exceeding a limit is always reported to the analyst.
@dataclass(frozen=True)
class AnalysisLimits:
    max_files: int = 20
    max_file_size: int = 50 * MB
    max_text_part_size: int = 5 * MB
    max_urls: int = 1000
    max_url_length: int = 2048
    max_mime_parts: int = 500
    max_vt_domains_per_email: int = 10
    max_external_seconds: float = 30.0
    vt_max_requests: int = 4
    vt_requests_per_minute: int = 4
    vt_wait: bool = False


DEFAULT_LIMITS = AnalysisLimits()

# limit name -> (label shown to the analyst, unit, how to change it)
LIMIT_INFO = {
    "max_files": ("Files per run", "count", "raise with --max-files"),
    "max_file_size": ("File size", "bytes", "raise with --max-size"),
    "max_text_part_size": ("Text part size", "bytes", "raise with --max-text-part-size"),
    "max_urls": ("Links", "count", "raise with --max-urls"),
    "max_url_length": ("URL length", "chars", "raise with --max-url-length"),
    "max_mime_parts": ("MIME parts", "count", "raise with --max-mime-parts"),
    "max_vt_domains_per_email": ("VirusTotal domains per email", "count", "raise with --max-vt-domains"),
    "max_external_seconds": ("External check time", "seconds", "raise with --max-external-seconds"),
    "vt_max_requests": ("VirusTotal requests per run", "count", "use --vt-wait to check all domains"),
}

# Limits whose excess means part of the message content was not analyzed.
CONTENT_LIMITS = {"max_text_part_size", "max_urls", "max_url_length", "max_mime_parts"}


def limit_exceeded(limit: str, value: Optional[float], maximum: float, action: str, detail: str = "") -> Dict[str, Any]:
    label, unit, hint = LIMIT_INFO[limit]
    return {
        "limit": limit,
        "label": label,
        "unit": unit,
        "value": value,
        "max": maximum,
        "detail": detail,
        "action": action,
        "hint": hint,
    }


def format_amount(amount: Optional[float], unit: str) -> str:
    if amount is None:
        return ""
    if unit == "bytes":
        return f"{amount / MB:.1f} MB"
    if unit == "seconds":
        return f"{amount:g} s"
    if unit == "chars":
        return f"{int(amount)} characters"
    return str(int(amount))


# "Links: 15000 found, limit 1000 - only the first 1000 were checked (raise with --max-urls)"
def describe_limit(record: Dict[str, Any]) -> str:
    unit = record.get("unit", "count")
    label = record.get("label", record.get("limit", "Limit"))
    if record.get("detail"):
        label = f"{label}, {record['detail']}"
    maximum = format_amount(record.get("max"), unit)
    value = format_amount(record.get("value"), unit)
    measured = f"{value} found, limit {maximum}" if value else f"limit {maximum} reached"
    return f"{label}: {measured} - {record.get('action', '')} ({record.get('hint', '')})"
