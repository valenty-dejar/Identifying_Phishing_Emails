import re
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, unquote, urlparse

from phishing_checker.config import SHORT_URL_HOSTS
from phishing_checker.defang import defang_domain
from phishing_checker.domain_utils import (
    display_name_foreign_domains,
    has_mixed_script,
    is_public_domain,
    normalize_host,
    normalize_ip,
    numeric_ipv4,
    organization_label,
    registered_domain,
    to_ascii_host,
    to_unicode_host,
)

# Schemes that can execute code or embed content directly in the link.
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
# Non-web schemes that are normal in email and say nothing about phishing.
IGNORED_SCHEMES = {"mailto", "tel", "sms", "cid"}
WEB_SCHEMES = {"http", "https"}

# Brand names shorter than this ("ab", "abc") match too many unrelated domains.
MIN_BRAND_LABEL_LENGTH = 4

# (ATT&CK technique, message, indicator). The indicator is the raw URL, reports show it defanged.
UrlSignal = tuple[str, str, str] | None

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
def web_host(url: str) -> str:
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() not in WEB_SCHEMES:
            return ""
        return normalize_host(parsed.hostname or "")
    except ValueError:
        return ""


# Link-protection services that rewrite every link of a message and keep the original address inside it.
LINK_PROTECTION_HOSTS = ("safelinks.protection.outlook.com", "urldefense.com", "urldefense.proofpoint.com")
_WEB_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


# http(s) address carried inside a link: in a query parameter ("?url=", "?q=", "?u=")
# or in Proofpoint formats ("/v3/__https://...__;", "/v2/url?u=https-3A__..."). "" when there is none.
def embedded_url(url: str) -> str:
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() not in WEB_SCHEMES:
            return ""
        host = normalize_host(parsed.hostname or "")
    except ValueError:
        return ""
    if host == "urldefense.com" and parsed.path.startswith("/v3/__"):
        inner = url.strip().split("/v3/__", 1)[1].split("__;", 1)[0]
        return inner if _WEB_URL_RE.match(inner) else ""
    for name, value in parse_qsl(parsed.query):
        value = value.strip()
        if host == "urldefense.proofpoint.com" and name == "u":
            value = unquote(value.replace("-", "%").replace("_", "/"))
        if _WEB_URL_RE.match(value):
            return value
    return ""


def is_link_protection(url: str) -> bool:
    return any(is_same_or_subdomain(web_host(url), host) for host in LINK_PROTECTION_HOSTS)


# The original address of a link rewritten by a link-protection service; other links are returned unchanged.
def unwrap_link(url: str) -> str:
    for _ in range(3):  # a link can be wrapped more than once
        inner = embedded_url(url) if is_link_protection(url) else ""
        if not inner:
            break
        url = inner
    return url


# Address another site forwards to: "https://www.google.com/url?q=https://evil.ru/" -> "https://evil.ru/".
# "" when the link carries no address or carries one of its own organization.
def redirect_target(url: str) -> str:
    inner = embedded_url(url)
    target = web_host(inner)
    if not target or registered_domain(to_unicode_host(target)) == registered_domain(to_unicode_host(web_host(url))):
        return ""
    return inner


# Sender domain used as a prefix of a foreign host: paypal.com.evil.ru
def _embeds_domain(host: str, domain: str) -> bool:
    return f".{domain}." in f".{host}."


# Classify a URL. Returns (technique, message, url) or None when the link looks normal.
def classify_url(url: str, sender_domain: str = "") -> UrlSignal:
    try:
        parsed = urlparse(url.strip())
        hostname = parsed.hostname
    except ValueError:
        # e.g. an invalid IPv6 literal "http://[zz]/"
        return "T1566.002", "Malformed URL", url
    scheme = parsed.scheme.lower()

    if scheme in DANGEROUS_SCHEMES:
        return "T1566.002", f"Dangerous URL scheme '{scheme}'", url
    if scheme in IGNORED_SCHEMES or not scheme:
        # No scheme means a relative link ("#", "/unsubscribe"); nothing to check.
        return None
    if scheme not in WEB_SCHEMES:
        return "T1566.002", f"Unusual URL scheme '{scheme}'", url

    host = normalize_host(hostname or "")
    if not host:
        return "T1566.002", "Malformed URL without a host", url

    if normalize_ip(host):
        return "T1566.002", "URL points to a raw IP address", url
    hidden_ip = numeric_ipv4(host)
    if hidden_ip:
        return "T1566.002", f"URL hides the IP address {defang_domain(hidden_ip)} in a numeric notation", url

    # "https://paypal.com@evil.ru/" opens evil.ru: everything before "@" is a user name.
    if "@" in parsed.netloc:
        userinfo = unquote(parsed.netloc.rpartition("@")[0])
        if display_name_foreign_domains(userinfo, host):
            return "T1566.002", "URL shows a fake domain before '@'; the real destination is after it", url
        return "T1566.002", "URL contains a user name before the host", url

    if is_shortened_host(host):
        return "T1566.002", "URL shortener hides the destination", url

    # Punycode is compared in its readable form, so xn--pple-43d.com is seen as "аpple.com".
    shown_host = to_unicode_host(host)
    sender_org = registered_domain(to_unicode_host(sender_domain)) if sender_domain else ""
    host_org = registered_domain(shown_host)
    if sender_org:
        if sender_org == host_org:
            return None
        if _embeds_domain(shown_host, sender_org):
            return "T1583.001", f"URL imitates the sender domain {defang_domain(sender_org)}", url
        if looks_like_similar_domain(host_org, sender_org):
            return "T1583.001", f"URL uses a lookalike of the sender domain {defang_domain(sender_org)}", url

    if has_mixed_script(shown_host):
        return "T1583.001", f"URL domain mixes Latin with Cyrillic or Greek letters: {defang_domain(shown_host)}", url

    if not sender_org:
        return None

    brand = organization_label(sender_org)
    if len(brand) >= MIN_BRAND_LABEL_LENGTH and brand in shown_host:
        return "T1583.001", f"URL uses the sender brand '{brand}' on a foreign domain", url

    return "~T1566.002", "URL points to a different domain than the sender", url


# Unicode-aware, so "аpple.com" with a Cyrillic "а" is read whole, not as "pple.com".
_SHOWN_DOMAIN_RE = re.compile(r"(?:[\w-]+\.)+[^\W\d_]{2,}")


# Domain that the visible text of a link presents as its destination: "https://bank.com/login",
# "www.bank.com" or "bank.com". Only single-token texts count; "Visit our site" shows no domain.
def shown_link_domain(text: str) -> str:
    text = (text or "").strip()
    if not text or any(char.isspace() for char in text):
        return ""
    if text.lower().startswith("www."):
        text = "http://" + text
    host = web_host(text)
    if not host:
        match = _SHOWN_DOMAIN_RE.search(text)
        host = normalize_host(match.group(0)) if match else ""
    return host if is_public_domain(to_ascii_host(host)) else ""


# Link whose visible text shows one domain while the link opens another organization:
# <a href="https://evil.ru/x">https://bank.com/login</a>.
def link_text_mismatch(text: str, href: str) -> UrlSignal:
    target = web_host(href or "")
    shown = shown_link_domain(text)
    if not target or not shown:
        return None
    if registered_domain(to_unicode_host(shown)) == registered_domain(to_unicode_host(target)):
        return None
    return "T1566.002", f"Link text shows {defang_domain(shown)} but the link opens another domain", href
