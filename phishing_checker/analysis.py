from typing import Any

from phishing_checker.auth_checks import AUTH_METHODS
from phishing_checker.content_checks import (
    analyze_attachments,
    find_risky_attachments,
    visible_name,
)
from phishing_checker.defang import defang_domain, format_indicator
from phishing_checker.domain_utils import (
    analyze_address_header,
    check_reply_to_mismatch,
    display_name_foreign_domains,
    extract_domain,
    is_public_domain,
    normalize_ip,
    numeric_ipv4,
    registered_domain,
    same_organization,
    to_ascii_host,
    to_unicode_host,
)
from phishing_checker.limits import CONTENT_LIMITS, DEFAULT_LIMITS, AnalysisLimits, limit_exceeded
from phishing_checker.reputation import check_abuseipdb, check_external_reputation, start_email_budget
from phishing_checker.url_checks import classify_url, link_text_mismatch, web_host
from phishing_checker.urgency import find_urgency_phrases

# How each SPF/DKIM/DMARC result recorded by the receiving server maps to a severity.
# "pass" produces no signal; results not listed here are treated as soft.
AUTH_RESULT_SEVERITY = {
    "fail": "hard",
    "softfail": "medium",
    "permerror": "medium",
    "none": "soft",
    "neutral": "soft",
    "policy": "soft",
    "temperror": "soft",
    "missing": "soft",
}

# External statuses for link domains (VirusTotal) that produce a signal.
EXTERNAL_DOMAIN_SIGNALS = {
    "malicious": ("hard", "VirusTotal flagged the domain as malicious"),
    "suspicious": ("medium", "VirusTotal flagged the domain as suspicious"),
    "not_found": ("soft", "VirusTotal has no report for the domain"),
}
# Service-level statuses: reported once per message as a note, without an indicator.
EXTERNAL_SERVICE_SIGNALS = {
    "not_configured": "External intel unavailable",
    "unavailable": "External intel unavailable",
    "rate_limited": "VirusTotal rate limit reached; remaining domains were not checked",
    "unauthorized": "VirusTotal rejected the API key; domains were not checked",
}

ATTACHMENT_EXTENSION_MESSAGES = {
    "hard": "Risky attachment",
    "medium": "Attachment type often used in phishing",
}

SENDER_IP_SIGNALS = {
    "malicious": ("hard", "Sending server IP is reported to AbuseIPDB as malicious"),
    "suspicious": ("medium", "Sending server IP is reported to AbuseIPDB as suspicious"),
    "rate_limited": ("note", "AbuseIPDB rate limit reached; sending IP was not checked"),
    "unauthorized": ("note", "AbuseIPDB rejected the API key; sending IP was not checked"),
    "unavailable": ("note", "AbuseIPDB unavailable; sending IP was not checked"),
}

# Indicator levels describe the message. The extra "note" level describes the analysis itself
# (missing API keys, quotas, time limits) and never makes a message unclean.
INDICATOR_LEVELS = ("hard", "medium", "soft")


# Order in which link domains are sent to VirusTotal when the request budget is limited:
# domains that already look suspicious locally go first.
_VT_PRIORITY = {"medium": 0, "soft": 1, None: 2}


# Link domains eligible for a VirusTotal lookup, most suspicious first, one entry per
# organizational domain: [(url, domain), ...]. Links that are already a hard signal,
# non-web links, internal names and over-long URLs are excluded, and so is the sender's
# own domain when the message passed DMARC. url_signals reuses local URL results
# already computed by the caller.
def vt_candidates(
    email_data: dict[str, Any],
    limits: AnalysisLimits = DEFAULT_LIMITS,
    url_signals: dict[str, Any] | None = None,
) -> list[tuple[str, str]]:
    sender_domain = extract_domain(str(email_data.get("from") or ""))
    dmarc_passed = str(email_data.get("dmarc") or "").lower() == "pass"
    ranked = []
    for position, url in enumerate(email_data.get("urls", [])):
        if len(url) > limits.max_url_length:
            continue
        signal = url_signals[url] if url_signals is not None and url in url_signals else classify_url(url, sender_domain)
        level = signal[0] if signal else None
        if level == "hard":
            continue
        host = to_ascii_host(web_host(url))
        if not host or not is_public_domain(host):
            continue
        if dmarc_passed and sender_domain and same_organization(host, sender_domain):
            continue
        ranked.append((_VT_PRIORITY.get(level, 2), position, url, registered_domain(host)))

    candidates, seen = [], set()
    for _, _, url, domain in sorted(ranked):
        if domain not in seen:
            seen.add(domain)
            candidates.append((url, domain))
    return candidates


def _auth_message(method: str, result: str) -> str:
    label = method.upper()
    if result == "fail":
        return f"{label} failed"
    if result == "missing":
        return f"{label} result missing from Authentication-Results"
    return f"{label} result: {result}"


# Everything the analyst may want to look up, whether or not it raised an indicator.
# Values stay raw; report.py sanitizes and defangs them.
def collect_artifacts(email_data: dict[str, Any]) -> dict[str, Any]:
    urls = list(email_data.get("urls", []))
    hosts, ips = [], []
    for url in urls:
        host = web_host(url)
        if not host:
            continue
        ip = normalize_ip(host) or numeric_ipv4(host)
        if ip:
            ips.append(ip)
        else:
            hosts.append(to_unicode_host(host))
    from_value = str(email_data.get("from") or "")
    reply_to = str(email_data.get("reply_to") or "")
    return {
        "subject": str(email_data.get("subject") or ""),
        "from": from_value,
        "sender_domain": extract_domain(from_value),
        "reply_to": reply_to,
        "reply_to_domain": extract_domain(reply_to),
        "sender_ip": str(email_data.get("sender_ip") or ""),
        "authentication": {method: str(email_data.get(method) or "missing").lower() for method in AUTH_METHODS},
        "urls": urls,
        "link_domains": list(dict.fromkeys(hosts)),
        "link_ips": list(dict.fromkeys(ips)),
        "attachments": list(email_data.get("attachments", [])),
    }


# Main analysis function: collect indicators by severity, plus the message artifacts.
# There is no verdict: the status is "clean" only when no indicator of any level was found,
# otherwise "indicators". external_checks=False disables every network lookup (offline mode).
def analyze_email(
    email_data: dict[str, Any],
    external_checks: bool = True,
    limits: AnalysisLimits = DEFAULT_LIMITS,
) -> dict[str, Any]:
    signals: list[dict[str, str]] = []
    signal_summary = {"hard": [], "medium": [], "soft": [], "note": []}
    seen: set[str] = set()
    exceeded: list[dict[str, Any]] = list(email_data.get("limits_exceeded", []))

    def add_signal(level: str, message: str, indicator: str = "", kind: str = "text") -> None:
        # The indicator stays raw in result["signals"]; signal_summary shows it defanged.
        shown = format_indicator(indicator, kind)
        line = f"{message}: {shown}" if shown else message
        if line in seen:
            return
        seen.add(line)
        normalized_level = level if level in signal_summary else "soft"
        signal_summary[normalized_level].append(line)
        signals.append({"level": normalized_level, "message": message, "indicator": indicator, "kind": kind})

    # Authentication verdicts recorded by the receiving server (Authentication-Results).
    auth = {method: str(email_data.get(method) or "missing").lower() for method in AUTH_METHODS}
    if all(result == "missing" for result in auth.values()):
        # Common for saved samples; it is a gap in evidence, not evidence of phishing.
        add_signal("soft", "No SPF/DKIM/DMARC results in headers")
    else:
        for method, result in auth.items():
            if result != "pass":
                add_signal(AUTH_RESULT_SEVERITY.get(result, "soft"), _auth_message(method, result))

    # Sender header checks. A From header that cannot be parsed must raise a signal:
    # otherwise every check that depends on the sender domain is silently skipped.
    from_value = str(email_data.get("from") or "")
    if int(email_data.get("from_header_count", 1) or 0) > 1:
        add_signal("hard", "Message has more than one From header")

    if not from_value.strip():
        add_signal("medium", "From header is missing")
    else:
        sender = analyze_address_header(from_value)
        if sender["malformed"]:
            add_signal("medium", "From header cannot be parsed reliably", visible_name(from_value))
        elif len(sender["addresses"]) > 1:
            add_signal("medium", "From header contains more than one address", visible_name(from_value))
        else:
            display_name, real_domain = sender["addresses"][0]
            for foreign in display_name_foreign_domains(display_name, real_domain):
                add_signal(
                    "medium",
                    f"From display name shows a different domain than the real address {defang_domain(real_domain)}",
                    foreign,
                    "domain",
                )

    reply_to_value = str(email_data.get("reply_to") or "")
    if reply_to_value.strip() and analyze_address_header(reply_to_value)["malformed"]:
        add_signal("soft", "Reply-To header cannot be parsed reliably", visible_name(reply_to_value))

    if check_reply_to_mismatch(from_value, reply_to_value):
        add_signal("hard", "From and Reply-To domains do not match")

    if external_checks:
        start_email_budget(limits.max_external_seconds)
    time_budget_skips = 0

    # Reputation of the server that delivered the message (AbuseIPDB, public IPs only).
    sender_ip = email_data.get("sender_ip")
    if external_checks and sender_ip:
        ip_result = check_abuseipdb(sender_ip)
        if ip_result["status"] == "time_budget":
            time_budget_skips += 1
        elif ip_result["status"] in SENDER_IP_SIGNALS:
            level, message = SENDER_IP_SIGNALS[ip_result["status"]]
            add_signal(level, message, sender_ip, "ip")

    # URL checks: local heuristics for every link (over-long URLs are not parsed).
    sender_domain = extract_domain(from_value)
    long_urls = 0
    url_signals: dict[str, Any] = {}
    for url in email_data.get("urls", []):
        if len(url) > limits.max_url_length:
            long_urls += 1
            add_signal("medium", "Abnormally long URL was not analyzed", url, "url")
            continue
        url_signal = url_signals[url] = classify_url(url, sender_domain)
        if url_signal:
            level, message, indicator = url_signal
            add_signal(level, message, indicator, "url")
    # Link text that shows one domain while the link opens another.
    for text, href in email_data.get("anchors", []):
        if len(href) > limits.max_url_length:
            continue
        mismatch = link_text_mismatch(text, href)
        if mismatch:
            level, message, indicator = mismatch
            add_signal(level, message, indicator, "url")

    # Forms and password fields: a legitimate email never asks for credentials in its body.
    if email_data.get("password_field"):
        add_signal("hard", "Email asks for a password in an HTML form")
    for action in email_data.get("forms", []):
        if action:
            add_signal("medium", "Email contains an HTML form that submits data to", action, "url")
        else:
            add_signal("medium", "Email contains an HTML form")

    if long_urls:
        exceeded.append(limit_exceeded(
            "max_url_length", None, limits.max_url_length,
            f"{long_urls} link(s) longer than the limit were not analyzed",
        ))

    # Domain-only reputation lookups (VirusTotal), most suspicious domains first.
    if external_checks:
        candidates = vt_candidates(email_data, limits, url_signals)
        selected = candidates[:limits.max_vt_domains_per_email]
        if len(candidates) > len(selected):
            exceeded.append(limit_exceeded(
                "max_vt_domains_per_email", len(candidates), limits.max_vt_domains_per_email,
                f"{len(candidates) - len(selected)} domain(s) were not checked in VirusTotal",
            ))
            add_signal("note", "VirusTotal domain limit per email reached; some domains were not checked")

        budget_skips = 0
        for url, domain in selected:
            ext_result = check_external_reputation(url)
            status = ext_result["status"]
            if status in EXTERNAL_DOMAIN_SIGNALS:
                level, message = EXTERNAL_DOMAIN_SIGNALS[status]
                add_signal(level, message, ext_result.get("domain", domain), "domain")
            elif status in EXTERNAL_SERVICE_SIGNALS:
                add_signal("note", EXTERNAL_SERVICE_SIGNALS[status])
            elif status == "budget_exhausted":
                budget_skips += 1
            elif status == "time_budget":
                time_budget_skips += 1

        if budget_skips:
            exceeded.append(limit_exceeded(
                "vt_max_requests", None, limits.vt_max_requests,
                f"{budget_skips} domain(s) of this email were not checked in VirusTotal",
            ))
            add_signal("note", "VirusTotal request limit per run reached; some domains were not checked")

    if time_budget_skips:
        exceeded.append(limit_exceeded(
            "max_external_seconds", None, limits.max_external_seconds,
            f"{time_budget_skips} external lookup(s) were skipped",
        ))
        add_signal("note", "External checks stopped by the time limit; some lookups were skipped")

    # Pressure phrases are a common lure but not malicious by themselves.
    for language, phrases in find_urgency_phrases(email_data.get("body_text", "")).items():
        add_signal("medium", f"Urgency keywords found ({language})", ", ".join(phrases))

    # Attachments: risky file types and names disguised with hidden characters.
    attachments = email_data.get("attachments", [])
    for level, name in find_risky_attachments(attachments):
        message = ATTACHMENT_EXTENSION_MESSAGES[level]
        add_signal(level, message, visible_name(name))
    for level, message, shown_name in analyze_attachments(attachments):
        add_signal(level, message, shown_name)

    # Content that was not analyzed because of a limit can hide anything: such a message
    # is never reported as clean.
    for record in exceeded:
        if record["limit"] in CONTENT_LIMITS and record["limit"] != "max_url_length":
            add_signal("medium", f"Analysis incomplete: {record['label']} limit exceeded")

    found = any(signal_summary[level] for level in INDICATOR_LEVELS)

    return {
        "status": "indicators" if found else "clean",
        "signal_summary": signal_summary,
        # Raw indicators (not defanged, not sanitized); render them through report.py.
        "signals": signals,
        "artifacts": collect_artifacts(email_data),
        "limits_exceeded": exceeded,
    }
