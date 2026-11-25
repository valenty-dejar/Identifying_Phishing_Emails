import unicodedata

from phishing_checker.defang import format_indicator
from phishing_checker.limits import describe_limit

SEVERITY_LEVELS = ("hard", "medium", "soft")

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


# Summary lines per severity and the ordered findings, all sanitized.
# Results with raw "signals" are rendered from them; otherwise the prepared strings are sanitized.
def _report_lines(result: dict):
    signals = result.get("signals")
    if isinstance(signals, list):
        summary = {
            level: [_signal_text(signal) for signal in signals if signal.get("level") == level]
            for level in SEVERITY_LEVELS
        }
        findings = [_signal_text(signal) for signal in signals]
        return summary, findings

    signal_summary = result.get("signal_summary", {})
    summary = {level: [sanitize(item) for item in signal_summary.get(level, [])] for level in SEVERITY_LEVELS}
    findings = [sanitize(reason) for reason in result.get("reasons", [])]
    return summary, findings


def _received_at(result: dict) -> str:
    return sanitize(result.get("received_at") or result.get("date") or "unknown")


def risk_level_from_verdict(verdict: str) -> str:
    mapping = {
        "phishing": "High",
        "suspicious": "Medium",
        "clean": "Low",
        "error": "Not analyzed",
    }
    return mapping.get(str(verdict).lower(), "Unknown")


def _verdict_text(result: dict) -> str:
    verdict = sanitize(result.get("verdict", "unknown"))
    return f"{verdict} (not analyzed)" if verdict == "error" else verdict


# Limit warnings for one message, e.g.
# "- Links: 15000 found, limit 1000 - only the first 1000 were checked (raise with --max-urls)".
def _limit_lines(result: dict, indent: str = "") -> list:
    records = result.get("limits_exceeded") or []
    lines = []
    if result.get("error"):
        lines.append(f"{indent}Error: {sanitize(result['error'])}")
    if records:
        lines.append(f"{indent}LIMITS EXCEEDED (analysis is incomplete):")
        lines.extend(f"{indent}- {sanitize(describe_limit(record), limit=None)}" for record in records)
    return lines


# Render a human-readable summary of the scoring result for CLI output.
def render_report(result: dict) -> str:
    verdict = result.get("verdict", "unknown")
    lines = [
        f"File: {sanitize(result.get('file', 'unknown'))}",
        f"Received at: {_received_at(result)}",
        f"Verdict: {_verdict_text(result)}",
        f"Risk level: {risk_level_from_verdict(verdict)}",
    ]
    limit_lines = _limit_lines(result)
    if limit_lines:
        lines += [""] + limit_lines
    if str(verdict).lower() == "error":
        # Nothing was analyzed: an empty findings list must not read as "no indicators".
        return "\n".join(lines)
    lines += ["", "Severity summary:"]

    summary, findings = _report_lines(result)
    for level in SEVERITY_LEVELS:
        lines.append(f"{level.capitalize()} signals:")
        items = summary[level]
        if not items:
            lines.append("- None")
        else:
            for item in items:
                lines.append(f"- {item}")

    lines.append("")
    lines.append("Findings:")

    if not findings:
        lines.append("- No phishing indicators detected.")
    else:
        for finding in findings:
            lines.append(f"- {finding}")

    return "\n".join(lines)


# Render a consolidated report for multiple email files in one batch run.
# run_limits: limits exceeded by the run itself (too many files); skipped_files: files not analyzed.
def render_batch_report(results: list, run_limits: list = None, skipped_files: list = None) -> str:
    run_limits = run_limits or []
    skipped_files = skipped_files or []
    total = len(results)
    counts = {"phishing": 0, "suspicious": 0, "clean": 0, "error": 0}
    for item in results:
        verdict = str(item.get("verdict", "unknown")).lower()
        if verdict in counts:
            counts[verdict] += 1
    with_limits = sum(1 for item in results if item.get("limits_exceeded"))

    lines = [
        "Phishing Email Analysis Report",
        "=" * 32,
        f"Total emails processed: {total}",
        f"phishing: {counts['phishing']}",
        f"suspicious: {counts['suspicious']}",
        f"clean: {counts['clean']}",
    ]
    if counts["error"]:
        lines.append(f"error (not analyzed): {counts['error']}")
    if with_limits:
        lines.append(f"limits exceeded: {with_limits}")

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
        verdict = item.get("verdict", "unknown")
        lines.append(f"- File: {sanitize(item.get('file', 'unknown'))}")
        lines.append(f"  Received at: {_received_at(item)}")
        lines.append(f"  Verdict: {_verdict_text(item)}")
        lines.append(f"  Risk level: {risk_level_from_verdict(verdict)}")
        lines.extend(_limit_lines(item, indent="  "))
        if str(verdict).lower() == "error":
            lines.append("")
            continue

        summary, findings = _report_lines(item)
        for level in SEVERITY_LEVELS:
            if summary[level]:
                lines.append(f"  {level.capitalize()} signals:")
                for entry in summary[level]:
                    lines.append(f"    - {entry}")

        if not findings:
            lines.append("  Findings: - No phishing indicators detected.")
        else:
            lines.append("  Findings:")
            for finding in findings:
                lines.append(f"    - {finding}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
