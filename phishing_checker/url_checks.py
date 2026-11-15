from phishing_checker.config import SHORT_URL_HOSTS
from phishing_checker.dependencies import SequenceMatcher, re, urlparse

# Normalize a domain for comparison.
def normalize_domain(domain: str) -> str:
    return domain.lower().replace("www.", "").strip(".")

# Compare two domains using similarity ratio to catch typosquatting like bank-example.com vs bankexample.com.
def looks_like_similar_domain(domain_a: str, domain_b: str) -> bool:
    if not domain_a or not domain_b:
        return False
    a = normalize_domain(domain_a)
    b = normalize_domain(domain_b)
    if a == b:
        return False
    return SequenceMatcher(None, a, b).ratio() > 0.8

# Detect URL shorteners.
def is_shortened_url(url: str) -> bool:
    host = urlparse(url).netloc.lower()
    if not host:
        return False

    # Match exact host or subdomains such as "track.example.com".
    for candidate in SHORT_URL_HOSTS:
        normalized = candidate.lower().strip(".")
        if host == normalized or host.endswith(f".{normalized}"):
            return True

    return False

# Check if the URL host is a raw IPv4 address. Direct IP hosts are often used in phishing.
def is_ip_url(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host))

# Main rule-based check: warn on obviously suspicious links before calling external reputation services.
def is_suspicious_url(url: str, sender_domain: str = "") -> bool:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host:
        return False

    # Only HTTP/HTTPS are considered normal web links; other schemes are suspicious by default.
    if parsed.scheme.lower() not in {"http", "https"}:
        return True
    # IP-based URLs are suspicious.
    if is_ip_url(url):
        return True
    # URL shorteners hide the destination and are commonly abused.
    if is_shortened_url(url):
        return True

    # If we know the sender domain, compare it with the link host.
    if sender_domain:
        sender = normalize_domain(sender_domain)
        host_norm = normalize_domain(host)
        if sender not in host_norm and not host_norm.endswith(sender):
            if looks_like_similar_domain(host_norm, sender):
                return True
            # Microsoft-owned domains are a special benign case and should not be flagged automatically.
            if host_norm.endswith(".onmicrosoft.com"):
                return False
            return True

    return False
