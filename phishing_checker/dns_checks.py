from phishing_checker.dependencies import dns, re

# Extract the mail domain from an email address
def extract_domain(email_address: str) -> str:
    if not email_address:
        return ""
    match = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$", email_address.strip())
    if match:
        return match.group(1).lower()
    return ""

# Check SPF for the sender domain.
def check_spf(domain: str) -> str:
    if not domain:
        return "missing"
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for record in answers:
            text = record.to_text()
            if "v=spf1" in text.lower():
                return "pass" if "redirect=" not in text.lower() else "neutral"
        return "fail"
    except dns.resolver.NoAnswer:
        return "missing"
    except dns.resolver.NXDOMAIN:
        return "missing"
    except Exception:
        return "unknown"

# Check DKIM for a given domain and selector.
def check_dkim(domain: str, selector: str = "default") -> str:
    if not domain:
        return "missing"
    try:
        answers = dns.resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
        for record in answers:
            text = record.to_text().lower()
            if "v=dkim1" in text:
                return "pass"
        return "fail"
    except dns.resolver.NoAnswer:
        return "missing"
    except dns.resolver.NXDOMAIN:
        return "missing"
    except Exception:
        return "unknown"

# Check DMARC for the sender domain.
def check_dmarc(domain: str) -> str:
    if not domain:
        return "missing"
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        for record in answers:
            text = record.to_text().lower()
            if "v=dmarc1" in text:
                return "pass"
        return "fail"
    except dns.resolver.NoAnswer:
        return "missing"
    except dns.resolver.NXDOMAIN:
        return "missing"
    except Exception:
        return "unknown"

# Compare From and Reply-To domains.
def check_reply_to_mismatch(from_address: str, reply_to_address: str) -> bool:
    from_domain = extract_domain(from_address)
    reply_domain = extract_domain(reply_to_address)
    if not from_domain or not reply_domain:
        return False
    return from_domain != reply_domain

# Collect DNS metadata and attach it to the parsed email structure.
def enrich_dns_metadata(email_data: dict) -> dict:
    from_domain = extract_domain(email_data.get("from", ""))
    reply_domain = extract_domain(email_data.get("reply_to", ""))

    email_data["from_domain"] = from_domain
    email_data["reply_to_domain"] = reply_domain

    if from_domain:
        email_data["spf"] = check_spf(from_domain)
        email_data["dkim"] = check_dkim(from_domain)
        email_data["dmarc"] = check_dmarc(from_domain)

    if check_reply_to_mismatch(email_data.get("from", ""), email_data.get("reply_to", "")):
        email_data["flags"].append("reply_to_mismatch")

    return email_data
