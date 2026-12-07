import unicodedata

from phishing_checker.defang import defang_domain, format_indicator
from phishing_checker.limits import describe_limit
from phishing_checker.techniques import technique_label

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
    # The message is analyzer text, sometimes with a domain taken from the email; it is sanitized in full.
    # The indicator is the raw value from the email; it is sanitized, defanged and truncated.
    text = sanitize(signal.get("message", ""), limit=None)
    indicator = signal.get("indicator")
    if indicator:
        text += ": " + sanitize(format_indicator(indicator, signal.get("kind", "text")))
    return text


# Indicators sorted by ATT&CK technique, those without a technique last:
# [{"technique": "T1566.002 Spearphishing Link", "text": "URL points to..."}, ...].
def _indicators(result: dict) -> list:
    signals = sorted(
        result.get("signals") or [],
        key=lambda signal: (not signal.get("technique"), signal.get("technique", "").lstrip("~")),
    )
    return [
        {"technique": technique_label(signal.get("technique", "")), "text": _signal_text(signal)}
        for signal in signals
    ]


# ATT&CK techniques the indicators of a message match, sorted: ["~T1027", "T1566.002", "T1684.002"].
def _techniques(result: dict) -> list:
    techniques = {signal["technique"] for signal in result.get("signals") or [] if signal.get("technique")}
    return sorted(techniques, key=lambda technique: technique.lstrip("~"))


# "3 indicators: T1566.002, T1684.002" for the list of messages in a report for several files.
def _counts_text(result: dict) -> str:
    count = len(result.get("signals") or [])
    text = f"{count} indicator" + ("" if count == 1 else "s")
    techniques = _techniques(result)
    return f"{text}: {', '.join(techniques)}" if techniques else text


# "indicators found (3)", "clean - no indicators found" or "not analyzed".
def _status_text(result: dict) -> str:
    status = result.get("status")
    if status == "error":
        return "not analyzed"
    if status == "clean":
        return "clean - no indicators found"
    return f"indicators found ({len(result.get('signals') or [])})"


# Artifacts as (title, value) pairs: a string for single values, a list for listed ones.
def _artifact_entries(artifacts: dict) -> list:
    if not artifacts:
        return []

    def address(value: str, domain: str) -> str:
        if not value:
            return "none"
        shown = sanitize(defang_domain(value))
        return f"{shown} (domain {sanitize(format_indicator(domain, 'domain'))})" if domain else shown

    def listed(values: list, kind: str) -> list:
        return [sanitize(format_indicator(value, kind)) for value in values]

    auth = artifacts.get("authentication") or {}
    sender_ip = artifacts.get("sender_ip")
    entries = [
        ("Subject", sanitize(artifacts.get("subject")) or "none"),
        ("From", address(artifacts.get("from", ""), artifacts.get("sender_domain", ""))),
        ("Reply-To", address(artifacts.get("reply_to", ""), artifacts.get("reply_to_domain", ""))),
        ("Sending server IP", sanitize(format_indicator(sender_ip, "ip")) if sender_ip else "unknown"),
        ("Authentication", ", ".join(f"{method.upper()} {sanitize(result)}" for method, result in auth.items())),
        ("Links", listed(artifacts.get("urls", []), "url")),
        ("Link domains", listed(artifacts.get("link_domains", []), "domain")),
    ]
    if artifacts.get("link_ips"):
        entries.append(("IP addresses in links", listed(artifacts["link_ips"], "ip")))
    entries.append(("Attachments", [sanitize(f'"{name}"') for name in artifacts.get("attachments", [])]))
    return entries


# What a report shows for one message, every value already sanitized and defanged.
# Shared by the text and PDF reports, so both always show the same content.
def message_view(result: dict) -> dict:
    return {
        "file": sanitize(result.get("file", "unknown")),
        "received_at": sanitize(result.get("received_at") or "unknown"),
        "status": result.get("status"),
        "status_text": _status_text(result),
        "counts_text": _counts_text(result),
        "error": sanitize(result["error"]) if result.get("error") else "",
        "limits": [sanitize(describe_limit(record), limit=None) for record in result.get("limits_exceeded") or []],
        "indicators": _indicators(result),
        "techniques": _techniques(result),
        "artifacts": _artifact_entries(result.get("artifacts") or {}),
    }


# What a report for several files shows before the per-message details.
def batch_view(results: list, run_limits: list = None, skipped_files: list = None) -> dict:
    run_limits = run_limits or []
    skipped_files = skipped_files or []
    messages = [message_view(item) for item in results]
    groups = {"indicators": [], "clean": [], "error": []}
    for view in messages:
        groups.get(view["status"], groups["indicators"]).append(view)
    return {
        "total": len(messages),
        "groups": groups,
        "with_limits": sum(1 for item in results if item.get("limits_exceeded")),
        "run_limits": [sanitize(describe_limit(record), limit=None) for record in run_limits],
        "skipped_files": [sanitize(name) for name in skipped_files[:MAX_LISTED_SKIPPED_FILES]],
        "more_skipped": max(0, len(skipped_files) - MAX_LISTED_SKIPPED_FILES),
        "messages": messages,
    }


# --- Text rendering ---

def _artifact_lines(entries: list) -> list:
    if not entries:
        return []
    lines = ["Artifacts:"]
    for title, value in entries:
        if isinstance(value, str):
            lines.append(f"{title}: {value}")
        elif not value:
            lines.append(f"{title}: none")
        else:
            lines.append(f"{title} ({len(value)}):")
            lines.extend(f"- {item}" for item in value)
    return lines


# The block for one message, without the "File:" line.
def _message_lines(view: dict) -> list:
    lines = [f"Received at: {view['received_at']}", f"Result: {view['status_text']}"]
    limit_lines = []
    if view["error"]:
        limit_lines.append(f"Error: {view['error']}")
    if view["limits"]:
        limit_lines.append("LIMITS EXCEEDED (analysis is incomplete):")
        limit_lines.extend(f"- {line}" for line in view["limits"])
    if limit_lines:
        lines += [""] + limit_lines
    if view["status"] == "error":
        # Nothing was analyzed: an empty indicator list must not read as "clean".
        return lines

    lines += ["", "Indicators:"]
    if view["status"] == "clean":
        lines.append("- None: every check passed, the message is clean.")
    else:
        lines.extend(f"- {item['text']} | {item['technique']}" for item in view["indicators"])

    artifact_lines = _artifact_lines(view["artifacts"])
    if artifact_lines:
        lines += [""] + artifact_lines
    return lines


# Render a human-readable report for one message.
def render_report(result: dict) -> str:
    view = message_view(result)
    return "\n".join([f"File: {view['file']}"] + _message_lines(view))


# Render a consolidated report for multiple email files in one batch run.
# run_limits: limits exceeded by the run itself (too many files); skipped_files: files not analyzed.
def render_batch_report(results: list, run_limits: list = None, skipped_files: list = None) -> str:
    view = batch_view(results, run_limits, skipped_files)
    groups = view["groups"]
    lines = [
        "Phishing Email Analysis Report",
        "=" * 32,
        f"Total emails processed: {view['total']}",
        f"With indicators: {len(groups['indicators'])}",
        f"Clean: {len(groups['clean'])}",
    ]
    if groups["error"]:
        lines.append(f"Not analyzed: {len(groups['error'])}")
    if view["with_limits"]:
        lines.append(f"Limits exceeded: {view['with_limits']}")

    if groups["indicators"]:
        lines += ["", "Emails with indicators:"]
        lines += [f"- {message['file']} ({message['counts_text']})" for message in groups["indicators"]]
    if groups["clean"]:
        lines += ["", "Clean emails:"]
        lines += [f"- {message['file']}" for message in groups["clean"]]
    if groups["error"]:
        lines += ["", "Not analyzed:"]
        lines += [f"- {message['file']}" for message in groups["error"]]

    if view["run_limits"]:
        lines += ["", "LIMITS EXCEEDED FOR THIS RUN:"]
        lines += [f"- {line}" for line in view["run_limits"]]
        if view["skipped_files"]:
            lines.append("  Files not analyzed:")
            lines += [f"    - {name}" for name in view["skipped_files"]]
            if view["more_skipped"]:
                lines.append(f"    ... and {view['more_skipped']} more")

    lines += ["", "Detailed results:"]
    for message in view["messages"]:
        lines.append(f"- File: {message['file']}")
        lines.extend(f"  {line}" if line else "" for line in _message_lines(message))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
