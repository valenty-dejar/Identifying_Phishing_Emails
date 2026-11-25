import ipaddress
import re
import warnings
from email import policy
from email.utils import parseaddr
from typing import Any, Dict, List, Tuple

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import tldextract

# Offline extractor: uses the Public Suffix List snapshot bundled with tldextract, never downloads anything and never writes a cache to disk.
_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True,
)

_DOMAIN_RE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")

def normalize_host(host: str) -> str:
    return (host or "").strip().strip(".").lower()


# ASCII form of an internationalized host: аpple.com -> xn--pple-43d.com.
# ASCII hosts are returned unchanged; a label that cannot be encoded is kept as is.
def to_ascii_host(host: str) -> str:
    labels = []
    for label in normalize_host(host).split("."):
        if label.isascii():
            labels.append(label)
            continue
        try:
            labels.append("xn--" + label.encode("punycode").decode("ascii"))
        except UnicodeError:
            labels.append(label)
    return ".".join(labels)

# Extract the mail domain from an address header value.
# Handles display names: 'PayPal <security@paypal.com>' -> 'paypal.com'
# and the quoted-address trick: '"security@paypal.com" <x@evil.ru>' -> 'evil.ru'.
def extract_domain(address: str) -> str:
    if not address:
        return ""
    _, addr = parseaddr(address)
    if "@" not in addr:
        return ""
    domain = normalize_host(addr.rsplit("@", 1)[1])
    return domain if _DOMAIN_RE.match(domain) else ""


# Canonical form of an IP address ("2001:DB8::5" -> "2001:db8::5"), or "" if the value is not an IP.
def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return ""


def is_ip(host: str) -> bool:
    return bool(normalize_ip(host))


# Split a host into (organization label, suffix).
# Reserved or private TLDs (.example, .test, .local, .corp) are not in the Public Suffix List,
# so for them the last label is treated as the suffix: mail.bank.example -> ("bank", "example").
# IPs and single-label hosts have no organization: ("10.0.0.1", "").
def _split_organization(host: str) -> Tuple[str, str]:
    ext = _EXTRACT(host)
    if ext.domain and ext.suffix:
        return ext.domain, ext.suffix
    labels = host.split(".")
    if is_ip(host) or len(labels) < 2:
        return host, ""
    return labels[-2], labels[-1]

# Registrable ("organizational") domain: mail.paypal.com -> paypal.com, bank.co.uk -> bank.co.uk.
# IPs and single-label hosts (localhost) are returned unchanged.
def registered_domain(host: str) -> str:
    host = normalize_host(host)
    if not host:
        return ""
    label, suffix = _split_organization(host)
    return f"{label}.{suffix}" if suffix else label

# The organization label of a domain without its suffix: paypal.com -> paypal.
# Empty for IPs and single-label hosts.
def organization_label(host: str) -> str:
    host = normalize_host(host)
    if not host:
        return ""
    label, suffix = _split_organization(host)
    return label if suffix else ""


# True only for names under a real public suffix (paypal.com, bank.co.uk, attacker.github.io).
# Internal names (intranet.corp, host.local, bank.example), single labels and IPs are not public and must never be sent to external services.
def is_public_domain(host: str) -> bool:
    host = normalize_host(host)
    if not host or is_ip(host) or not _DOMAIN_RE.match(host):
        return False
    ext = _EXTRACT(host)
    return bool(ext.domain and ext.suffix)


_DISPLAY_DOMAIN_RE = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)


# Parse an address header (From, Reply-To) with the standard header registry. 
# "malformed" is True when the parser reported defects. 
# The parsed addresses are then not trusted and not returned: for 'security@paypal.com <attacker@evil.ru>' 
# the parser will report a defect and the result will be {"addresses": [], "malformed": True}.
def analyze_address_header(value: str) -> Dict[str, Any]:
    if not value or not str(value).strip():
        return {"addresses": [], "malformed": False}

    try:
        header = policy.default.header_factory("From", str(value))
        addresses: List[Tuple[str, str]] = [
            (address.display_name or "", normalize_host(address.domain or ""))
            for address in header.addresses
        ]
        malformed = bool(header.defects)
    except Exception:
        return {"addresses": [], "malformed": True}

    if malformed or not addresses or any(not domain for _, domain in addresses):
        return {"addresses": [], "malformed": True}
    return {"addresses": addresses, "malformed": False}


# Domains shown in a display name that belong to another organization than the real address:
# '"security@paypal.com" <attacker@evil.ru>' or 'paypal.com Support <help@evil.ru>' -> ['paypal.com'].
def display_name_foreign_domains(display_name: str, real_domain: str) -> List[str]:
    found = []
    for candidate in _DISPLAY_DOMAIN_RE.findall(display_name or ""):
        candidate = normalize_host(candidate)
        if is_public_domain(candidate) and not same_organization(candidate, real_domain):
            found.append(candidate)
    return list(dict.fromkeys(found))


def same_organization(host_a: str, host_b: str) -> bool:
    org_a = registered_domain(host_a)
    org_b = registered_domain(host_b)
    return bool(org_a) and org_a == org_b


# Compare From and Reply-To by organization so mail.bank.com vs bank.com is not a mismatch.
def check_reply_to_mismatch(from_address: str, reply_to_address: str) -> bool:
    from_domain = extract_domain(from_address)
    reply_domain = extract_domain(reply_to_address)
    if not from_domain or not reply_domain:
        return False
    return not same_organization(from_domain, reply_domain)
