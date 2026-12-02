import re
import unicodedata
from typing import Any

from phishing_checker.auth_checks import AUTH_METHODS
from phishing_checker.content_checks import (
    analyze_attachments,
    content_mismatch,
    find_risky_attachments,
    visible_name,
)
from phishing_checker.defang import defang_domain, format_indicator
from phishing_checker.domain_utils import (
    analyze_address_header,
    check_reply_to_mismatch,
    display_name_brands,
    display_name_foreign_domains,
    extract_domain,
    normalize_ip,
    numeric_ipv4,
    to_unicode_host,
)
from phishing_checker.limits import CONTENT_LIMITS, DEFAULT_LIMITS, AnalysisLimits, limit_exceeded
from phishing_checker.url_checks import classify_url, link_text_mismatch, redirect_target, web_host
from phishing_checker.urgency import find_request_phrases, find_urgency_phrases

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

ATTACHMENT_EXTENSION_MESSAGES = {
    "hard": "Risky attachment",
    "medium": "Attachment type often used in phishing",
}

INDICATOR_LEVELS = ("hard", "medium", "soft")

# A message with images and fewer words of text than this is treated as mostly images.
MIN_TEXT_WORDS = 30


def _auth_message(method: str, result: str) -> str:
    label = method.upper()
    if result == "fail":
        return f"{label} failed"
    if result == "missing":
        return f"{label} result missing from Authentication-Results"
    return f"{label} result: {result}"


# Collect the artifacts from the message.
# Values are kept as in the email; report.py defangs them for output.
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


# Check the message for phishing indicators: SPF/DKIM/DMARC results, From and Reply-To headers, links and redirects,
# HTML forms, password fields and hidden text, image-only messages, urgency and request phrases, attachments,
# and content skipped by a limit.
# The status is "clean" only when no indicator was found, otherwise "indicators".
def analyze_email(email_data: dict[str, Any], limits: AnalysisLimits = DEFAULT_LIMITS) -> dict[str, Any]:
    signals: list[dict[str, str]] = []
    signal_summary = {level: [] for level in INDICATOR_LEVELS}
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
            for brand in display_name_brands(display_name, real_domain):
                add_signal("medium", f"From display name shows the brand '{brand}' but the address is on {defang_domain(real_domain)}")
        if any(unicodedata.category(char) in ("Cf", "Cc") for char in from_value):
            add_signal("soft", "From header contains invisible characters (shown as escapes in the From artifact)")

    reply_to_value = str(email_data.get("reply_to") or "")
    if reply_to_value.strip() and analyze_address_header(reply_to_value)["malformed"]:
        add_signal("soft", "Reply-To header cannot be parsed reliably", visible_name(reply_to_value))

    if check_reply_to_mismatch(from_value, reply_to_value):
        add_signal("hard", "From and Reply-To domains do not match")

    # URL checks. Over-long URLs are not parsed.
    sender_domain = extract_domain(from_value)
    long_urls = 0
    for url in email_data.get("urls", []):
        if len(url) > limits.max_url_length:
            long_urls += 1
            add_signal("medium", "Abnormally long URL was not analyzed", url, "url")
            continue
        url_signal = classify_url(url, sender_domain)
        if url_signal:
            level, message, indicator = url_signal
            add_signal(level, message, indicator, "url")
        target = redirect_target(url)
        if target:
            add_signal("soft", f"URL forwards through {defang_domain(web_host(url))} to another address", target, "url")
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

    # Text hidden with HTML styles: the reader does not see it, filters do (preview text of newsletters is hidden too).
    hidden_text = email_data.get("hidden_text", [])
    if hidden_text:
        add_signal("soft", "HTML contains hidden text", " | ".join(hidden_text))

    # Text inside images (and QR codes) is not read, so a message that is mostly images cannot be checked.
    body_text = email_data.get("body_text", "")
    if email_data.get("image_count") and len(re.findall(r"\w+", body_text)) < MIN_TEXT_WORDS:
        add_signal("medium", "Message is mostly images: text or a QR code inside them was not analyzed")

    # Pressure and request phrases are common lures but not malicious by themselves.
    for language, phrases in find_urgency_phrases(body_text).items():
        add_signal("medium", f"Urgency keywords found ({language})", ", ".join(phrases))
    for language, phrases in find_request_phrases(body_text).items():
        add_signal("medium", f"Request for payment, data or a call found ({language})", ", ".join(phrases))

    # Attachments: risky file types, names disguised with hidden characters, content that does not match the name.
    attachments = email_data.get("attachments", [])
    for level, name in find_risky_attachments(attachments):
        message = ATTACHMENT_EXTENSION_MESSAGES[level]
        add_signal(level, message, visible_name(name))
    for level, message, shown_name in analyze_attachments(attachments):
        add_signal(level, message, shown_name)
    for name, file_type in zip(attachments, email_data.get("attachment_types", [])):
        mismatch = content_mismatch(name, file_type)
        if mismatch:
            add_signal(*mismatch)

    # Content that was not analyzed because of a limit can hide anything: such a message is never reported as clean.
    for record in exceeded:
        if record["limit"] in CONTENT_LIMITS and record["limit"] != "max_url_length":
            add_signal("medium", f"Analysis incomplete: {record['label']} limit exceeded")

    found = any(signal_summary[level] for level in INDICATOR_LEVELS)

    return {
        "status": "indicators" if found else "clean",
        "signal_summary": signal_summary,
        "signals": signals,
        "artifacts": collect_artifacts(email_data),
        "limits_exceeded": exceeded,
    }
