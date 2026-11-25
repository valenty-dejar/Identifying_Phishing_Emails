import dns.resolver

from phishing_checker.domain_utils import extract_domain, is_public_domain, registered_domain

DNS_TIMEOUT_SECONDS = 3.0


def _has_dmarc_record(domain: str) -> str:
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=DNS_TIMEOUT_SECONDS)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return "missing"
    except Exception:
        return "unknown"

    for record in answers:
        if "v=dmarc1" in record.to_text().lower():
            return "present"
    return "missing"


# Check whether the sender's organization publishes a DMARC policy.
def check_dmarc_policy(domain: str) -> str:
    if not is_public_domain(domain):
        return "unknown"
    return _has_dmarc_record(registered_domain(domain))


# Add DNS-based metadata to the parsed email. Only queried when the message carries no DMARC verdict of its own, and never in offline mode.
def enrich_dns_metadata(email_data: dict, offline: bool = False) -> dict:
    if offline or email_data.get("dmarc", "missing") != "missing":
        return email_data

    from_domain = extract_domain(email_data.get("from", ""))
    if from_domain:
        email_data["dmarc_policy"] = check_dmarc_policy(from_domain)
    return email_data
