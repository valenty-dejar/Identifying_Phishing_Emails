import re
from typing import Any

AUTH_METHODS = ("spf", "dkim", "dmarc")

# Non-standard result names some servers write, mapped to their standard name.
# Unknown results are kept as-is and reported like any result other than "pass".
_RESULT_ALIASES = {"hardfail": "fail"}

_RESINFO_RE = re.compile(r"^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)

# Remove comments in parentheses from a header value, nested ones included: "a (b (c) d) e" -> "a   e".
# One pass with a depth counter. Quoted strings and backslash escapes are respected; an unclosed comment runs to the end of the value.
def _strip_comments(value: str) -> str:
    output = []
    depth = 0
    in_quotes = False
    escaped = False
    for char in value:
        if escaped:
            escaped = False
            if depth == 0:
                output.append(char)
            continue
        if char == "\\":
            escaped = True
            if depth == 0:
                output.append(char)
            continue
        if depth == 0 and char == '"':
            in_quotes = not in_quotes
            output.append(char)
            continue
        if in_quotes:
            output.append(char)
            continue
        if char == "(":
            depth += 1
            continue
        if char == ")" and depth > 0:
            depth -= 1
            if depth == 0:
                output.append(" ")
            continue
        if depth == 0:
            output.append(char)
    return "".join(output)


def _normalize_result(result: str) -> str:
    result = result.lower()
    return _RESULT_ALIASES.get(result, result)


# Parse one Authentication-Results header value.
def parse_authentication_results(value: str) -> dict[str, str]:
    if not value:
        return {}

    parts = _strip_comments(str(value)).split(";")
    found: dict[str, list[str]] = {}

    # Usually the first part is the server name, but Microsoft 365 starts right with "spf=...", so every part is checked. 
    # A server name has no "=" and is never read as a result.
    for resinfo in parts:
        match = _RESINFO_RE.match(resinfo)
        if match:
            method = match.group(1).lower()
            found.setdefault(method, []).append(_normalize_result(match.group(2)))

    results: dict[str, str] = {}

    for method, values in found.items():
        results[method] = "pass" if "pass" in values else values[0]
    return results


# Received-SPF
def parse_received_spf(value: str) -> str | None:
    if not value:
        return None
    match = re.match(r"\s*([a-z]+)", str(value), re.IGNORECASE)
    return _normalize_result(match.group(1)) if match else None


# Read SPF/DKIM/DMARC results from the topmost Authentication-Results header (SPF from Received-SPF if missing).
# Lower headers are ignored, as the sender could have forged them. The topmost one is genuine only if
# the receiving server adds its own; otherwise it can be forged too.
def parse_auth_results(message: Any) -> dict[str, str]:
    results = {method: "missing" for method in AUTH_METHODS}

    auth_headers = message.get_all("Authentication-Results") or []
    if auth_headers:
        results.update(parse_authentication_results(auth_headers[0]))

    if results["spf"] == "missing":
        spf_headers = message.get_all("Received-SPF") or []
        if spf_headers:
            spf = parse_received_spf(spf_headers[0])
            if spf:
                results["spf"] = spf

    return results
