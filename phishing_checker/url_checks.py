from difflib import SequenceMatcher
from typing import Optional, Tuple
from urllib.parse import urlparse

from phishing_checker.config import SHORT_URL_HOSTS
from phishing_checker.domain_utils import is_ip, normalize_host, organization_label, registered_domain

# Schemes that can execute code or embed content directly in the link.
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
# Non-web schemes that are normal in email and say nothing about phishing.
IGNORED_SCHEMES = {"mailto", "tel", "sms", "cid"}
WEB_SCHEMES = {"http", "https"}

# Brand names shorter than this ("ab", "abc") match too many unrelated domains.
MIN_BRAND_LABEL_LENGTH = 4

# (severity, message, indicator). The indicator is the raw URL; the scorer defangs it for reports.
UrlSignal = Optional[Tuple[str, str, str]]

def is_same_or_subdomain(host: str, domain: str) -> bool:
    host = normalize_host(host)
    domain = normalize_host(domain)
    return bool(domain) and (host == domain or host.endswith("." + domain))

# Compare two registrable domains to catch typosquatting.
def looks_like_similar_domain(domain_a: str, domain_b: str) -> bool:
    a = normalize_host(domain_a)
    b = normalize_host(domain_b)
    if not a or not b or a == b:
        return False
    return SequenceMatcher(None, a, b).ratio() > 0.8

def is_shortened_host(host: str) -> bool:
    return any(is_same_or_subdomain(host, candidate) for candidate in SHORT_URL_HOSTS)


# Host of an http(s) URL, or "" for any other kind of link (mailto:, tel:, "#top", javascript:).
# Only links with a web host are eligible for external reputation lookups.
def web_host(url: str) -> str:
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() not in WEB_SCHEMES:
            return ""
        return normalize_host(parsed.hostname or "")
    except ValueError:
        return ""


# Sender domain used as a prefix of a foreign host: paypal.com.evil.ru
def _embeds_domain(host: str, domain: str) -> bool:
    return f".{domain}." in f".{host}."


# Classify a URL. Returns (severity, message, url) or None when the link looks normal.
def classify_url(url: str, sender_domain: str = "") -> UrlSignal:
    try:
        parsed = urlparse(url.strip())
        hostname = parsed.hostname
    except ValueError:
        # e.g. an invalid IPv6 literal "http://[zz]/"
        return "medium", "Malformed URL", url
    scheme = parsed.scheme.lower()

    if scheme in DANGEROUS_SCHEMES:
        return "hard", f"Dangerous URL scheme '{scheme}'", url
    if scheme in IGNORED_SCHEMES or not scheme:
        # No scheme means a relative link ("#", "/unsubscribe"); nothing to check.
        return None
    if scheme not in WEB_SCHEMES:
        return "medium", f"Unusual URL scheme '{scheme}'", url

    host = normalize_host(hostname or "")
    if not host:
        return "medium", "Malformed URL without a host", url

    if is_ip(host):
        return "hard", "URL points to a raw IP address", url
    if is_shortened_host(host):
        return "medium", "URL shortener hides the destination", url

    if not sender_domain:
        return None

    sender_org = registered_domain(sender_domain)
    host_org = registered_domain(host)
    if sender_org == host_org:
        return None

    if _embeds_domain(host, sender_org):
        return "hard", f"URL imitates the sender domain {sender_org}", url
    if looks_like_similar_domain(host_org, sender_org):
        return "hard", f"URL uses a lookalike of the sender domain {sender_org}", url

    brand = organization_label(sender_org)
    if len(brand) >= MIN_BRAND_LABEL_LENGTH and brand in host:
        return "medium", f"URL uses the sender brand '{brand}' on a foreign domain", url

    return "soft", "URL points to a different domain than the sender", url
