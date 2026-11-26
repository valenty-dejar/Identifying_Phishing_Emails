import unicodedata

from phishing_checker.defang import defang_domain, format_indicator
from phishing_checker.limits import describe_limit
from phishing_checker.analysis import INDICATOR_LEVELS

REPORT_LEVELS = INDICATOR_LEVELS + ("note",)

# Longest value (URL, file name, header) shown in a report; analysis always uses the full value.
MAX_VALUE_LENGTH = 300

# How many skipped file names are listed in a report before "... and N more".
MAX_LISTED_SKIPPED_FILES = 10

# Control characters, invisible format characters (text-direction overrides, zero-width),
# line/paragraph separators and lone surrogates are shown as escapes.
_ESCAPED_CATEGORIES = {"Cc", "Cf", "Zl", "Zp", "Cs"}
_NAMED_ESCAPES = {"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape_char(char: str) -> str:
    if char in _NAMED_ESCAPES:
        return _NAMED_ESCAPES[char]
    if unicodedata.category(char) not in _ESCAPED_CATEGORIES:
        return char
    code = ord(char)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


# Make a value from an email safe to print as one report line:
# - newlines cannot start fake report lines and escape sequences cannot control a terminal
#   ("\n" -> "\\n", ESC -> "\\x1b");
# - text-direction overrides and zero-width characters become visible ("\\u202e");
# - backslashes are doubled, so a literal "\u202e" typed in an email cannot pass for an escape;
# - values longer than `limit` characters are cut: "data[:]text/html;base64,PHNj… [+48210 chars]".
def sanitize(value, limit=MAX_VALUE_LENGTH) -> str:
    text = "" if value is None else str(value)
    pieces = []
    length = 0
    for index, char in enumerate(text):
        piece = _escape_char(char)
        if limit is not None and length + len(piece) > limit:
            return "".join(pieces) + f"… [+{len(text) - index} chars]"
        pieces.append(piece)
        length += len(piece)
    return "".join(pieces)


def _signal_text(signal: dict) -> str:
    # Messages are written by the analyzer; only the indicator comes from the email and is truncated.
    text = sanitize(signal.get("message", ""), limit=None)
    indicator = signal.get("indicator")
    if indicator:
        text += ": " + sanitize(format_indicator(indicator, signal.get("kind", "text")))
    return text


# Sanitized lines per level ("hard", "medium", "soft", "note").
# Results with raw "signals" are rendered from them; otherwise the prepared strings are sanitized.
def _summary(result: dict) -> dict:
    signals = result.get("signals")
    if isinstance(signals, list):
        return {
            level: [_signal_text(signal) for signal in signals if signal.get("level") == level]
            for level in REPORT_LEVELS
        }
    signal_summary = result.get("signal_summary", {})
    return {level: [sanitize(item) for item in signal_summary.get(level, [])] for level in REPORT_LEVELS}


def _received_at(result: dict) -> str:
    return sanitize(result.get("received_at") or result.get("date") or "unknown")


def _counts_text(summary: dict) -> str:
    return ", ".join(f"{len(summary[level])} {level}" for level in INDICATOR_LEVELS)


# "indicators found (1 hard, 0 medium, 2 soft)", "clean - no indicators found" or "not analyzed".
def _status_text(result: dict, summary: dict) -> str:
    status = result.get("status")
    if status == "error":
        return "not analyzed"
    if status == "clean":
        return "clean - no indicators found"
    return f"indicators found ({_counts_text(summary)})"


# Limit warnings for one message, e.g.
# "- Links: 15000 found, limit 1000 - only the first 1000 were checked (raise with --max-urls)".
def _limit_lines(result: dict) -> list:
    records = result.get("limits_exceeded") or []
    lines = []
    if result.get("error"):
        lines.append(f"Error: {sanitize(result['error'])}")
    if records:
        lines.append("LIMITS EXCEEDED (analysis is incomplete):")
        lines.extend(f"- {sanitize(describe_limit(record), limit=None)}" for record in records)
    return lines


def _indicator_lines(result: dict, summary: dict) -> list:
    lines = ["Indicators:"]
    if result.get("status") == "clean":
        lines.append("- None: every check passed, the message is clean.")
    else:
        for level in INDICATOR_LEVELS:
            lines.append(f"{level.capitalize()}:")
            items = summary[level] or ["None"]
            lines.extend(f"- {item}" for item in items)
    if summary["note"]:
        lines += ["", "Notes (about the analysis, not the message):"]
        lines.extend(f"- {item}" for item in summary["note"])
    return lines


def _listed(title: str, values: list, kind: str) -> list:
    if not values:
        return [f"{title}: none"]
    lines = [f"{title} ({len(values)}):"]
    lines.extend(f"- {sanitize(format_indicator(value, kind))}" for value in values)
    return lines


# Everything extracted from the message, defanged and sanitized, whether or not it raised an indicator.
def _artifact_lines(artifacts: dict) -> list:
    if not artifacts:
        return []

    def address(value: str, domain: str) -> str:
        if not value:
            return "none"
        shown = sanitize(defang_domain(value))
        return f"{shown} (domain {sanitize(format_indicator(domain, 'domain'))})" if domain else shown

    auth = artifacts.get("authentication") or {}
    sender_ip = artifacts.get("sender_ip")
    lines = [
        "Artifacts:",
        f"Subject: {sanitize(artifacts.get('subject')) or 'none'}",
        f"From: {address(artifacts.get('from', ''), artifacts.get('sender_domain', ''))}",
        f"Reply-To: {address(artifacts.get('reply_to', ''), artifacts.get('reply_to_domain', ''))}",
        f"Sending server IP: {sanitize(format_indicator(sender_ip, 'ip')) if sender_ip else 'unknown'}",
        "Authentication: " + ", ".join(f"{method.upper()} {sanitize(result)}" for method, result in auth.items()),
    ]
    lines += _listed("Links", artifacts.get("urls", []), "url")
    lines += _listed("Link domains", artifacts.get("link_domains", []), "domain")
    if artifacts.get("link_ips"):
        lines += _listed("IP addresses in links", artifacts["link_ips"], "ip")
    attachments = artifacts.get("attachments", [])
    lines += _listed("Attachments", [f'"{name}"' for name in attachments], "text")
    return lines


# The block for one message, without the "File:" line.
def _message_lines(result: dict) -> list:
    summary = _summary(result)
    lines = [
        f"Received at: {_received_at(result)}",
        f"Result: {_status_text(result, summary)}",
    ]
    limit_lines = _limit_lines(result)
    if limit_lines:
        lines += [""] + limit_lines
    if result.get("status") == "error":
        # Nothing was analyzed: an empty indicator list must not read as "clean".
        return lines
    lines += [""] + _indicator_lines(result, summary)
    artifact_lines = _artifact_lines(result.get("artifacts") or {})
    if artifact_lines:
        lines += [""] + artifact_lines
    return lines


# Render a human-readable report for one message.
def render_report(result: dict) -> str:
    lines = [f"File: {sanitize(result.get('file', 'unknown'))}"] + _message_lines(result)
    return "\n".join(lines)


# Render a consolidated report for multiple email files in one batch run.
# run_limits: limits exceeded by the run itself (too many files); skipped_files: files not analyzed.
def render_batch_report(results: list, run_limits: list = None, skipped_files: list = None) -> str:
    run_limits = run_limits or []
    skipped_files = skipped_files or []
    groups = {"indicators": [], "clean": [], "error": []}
    for item in results:
        groups.get(item.get("status"), groups["indicators"]).append(item)
    with_limits = sum(1 for item in results if item.get("limits_exceeded"))

    lines = [
        "Phishing Email Analysis Report",
        "=" * 32,
        f"Total emails processed: {len(results)}",
        f"With indicators: {len(groups['indicators'])}",
        f"Clean: {len(groups['clean'])}",
    ]
    if groups["error"]:
        lines.append(f"Not analyzed: {len(groups['error'])}")
    if with_limits:
        lines.append(f"Limits exceeded: {with_limits}")

    if groups["indicators"]:
        lines += ["", "Emails with indicators:"]
        lines += [
            f"- {sanitize(item.get('file', 'unknown'))} ({_counts_text(_summary(item))})"
            for item in groups["indicators"]
        ]
    if groups["clean"]:
        lines += ["", "Clean emails:"]
        lines += [f"- {sanitize(item.get('file', 'unknown'))}" for item in groups["clean"]]
    if groups["error"]:
        lines += ["", "Not analyzed:"]
        lines += [f"- {sanitize(item.get('file', 'unknown'))}" for item in groups["error"]]

    if run_limits:
        lines += ["", "LIMITS EXCEEDED FOR THIS RUN:"]
        lines += [f"- {sanitize(describe_limit(record), limit=None)}" for record in run_limits]
        if skipped_files:
            lines.append("  Files not analyzed:")
            for name in skipped_files[:MAX_LISTED_SKIPPED_FILES]:
                lines.append(f"    - {sanitize(name)}")
            if len(skipped_files) > MAX_LISTED_SKIPPED_FILES:
                lines.append(f"    ... and {len(skipped_files) - MAX_LISTED_SKIPPED_FILES} more")

    lines += ["", "Detailed results:"]
    for item in results:
        lines.append(f"- File: {sanitize(item.get('file', 'unknown'))}")
        lines.extend(f"  {line}" if line else "" for line in _message_lines(item))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
