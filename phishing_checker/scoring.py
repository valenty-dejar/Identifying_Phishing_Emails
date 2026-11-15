from phishing_checker.config import DEFAULT_SIGNAL_SEVERITY
from phishing_checker.content_checks import find_risky_attachments, find_urgency_keywords
from phishing_checker.dependencies import Any, Dict, List
from phishing_checker.dns_checks import extract_domain
from phishing_checker.reputation import check_external_reputation
from phishing_checker.url_checks import is_suspicious_url

# Main scoring function: aggregate phishing indicators by their severity level.
# The verdict is determined by how critical the signal is, not by numeric weights on each rule.
def score_email(email_data: Dict[str, Any], threshold: int = 50) -> Dict[str, Any]:
    score = 0
    reasons: List[str] = []
    signal_summary = {"hard": [], "medium": [], "soft": []}

    def add_signal(level: str, reason: str) -> None:
        nonlocal score
        normalized_level = level if level in signal_summary else "soft"
        signal_summary[normalized_level].append(reason)
        reasons.append(reason)
        score += DEFAULT_SIGNAL_SEVERITY.get(normalized_level, 1)

    # Hard signals: strong evidence that the message is malicious or spoofed.
    if email_data.get("spf") == "fail":
        add_signal("hard", "SPF failed")
    elif email_data.get("spf") in {"missing", "unknown"}:
        add_signal("hard", "SPF missing or unknown")

    if email_data.get("dkim") in {"missing", "fail", "unknown"}:
        add_signal("hard", "DKIM missing or invalid")

    if email_data.get("dmarc") in {"missing", "fail", "unknown"}:
        add_signal("hard", "DMARC missing or invalid")

    if email_data.get("reply_to") and email_data.get("from"):
        from_domain = extract_domain(email_data.get("from", ""))
        reply_domain = extract_domain(email_data.get("reply_to", ""))
        if from_domain and reply_domain and from_domain != reply_domain:
            add_signal("hard", "From and Reply-To domains do not match")

    # URL checks: local heuristics run first, then external data for the remaining normal-looking links.
    sender_domain = extract_domain(email_data.get("from", ""))
    for url in email_data.get("urls", []):
        if is_suspicious_url(url, sender_domain):
            add_signal("hard", f"Suspicious URL detected: {url}")
            continue

        ext_result = check_external_reputation(url)
        if ext_result["status"] == "malicious":
            add_signal("hard", f"External intel flagged malicious: {url}")
        elif ext_result["status"] == "suspicious":
            add_signal("medium", f"External intel flagged suspicious: {url}")
        elif ext_result["status"] == "unavailable":
            add_signal("soft", "External intel unavailable")

    # Medium signals: common lures that are suspicious but not always malicious by themselves.
    urgency_matches = find_urgency_keywords(email_data.get("body_text", ""))
    if urgency_matches:
        add_signal("medium", f"Urgency keywords found: {', '.join(urgency_matches)}")

    risky_attachments = find_risky_attachments(email_data.get("attachments", []))
    if risky_attachments:
        add_signal("hard", f"Risky attachments found: {', '.join(risky_attachments)}")

    # Additional flags added by earlier parsing layers.
    for flag in email_data.get("flags", []):
        if flag == "reply_to_mismatch":
            if "From and Reply-To domains do not match" not in reasons:
                add_signal("hard", "From and Reply-To domains do not match")
        elif flag == "urgency_keyword":
            if not urgency_matches:
                add_signal("medium", "Urgency keyword detected")
        elif flag == "suspicious_attachment":
            if not risky_attachments:
                add_signal("hard", "Suspicious attachment detected")

    hard_count = len(signal_summary["hard"])
    medium_count = len(signal_summary["medium"])

    # Verdict policy is based on the strongest signal category present.
    # A hard signal is decisive evidence of phishing, medium indicates suspicious behavior,
    # and soft-only evidence stays low-risk.
    if hard_count >= 1:
        verdict = "phishing"
    elif medium_count >= 1:
        verdict = "suspicious"
    else:
        verdict = "clean"

    result = {
        "total_score": score,
        "verdict": verdict,
        "threshold": threshold,
        "reasons": reasons,
        "signal_summary": signal_summary,
    }

    return result
