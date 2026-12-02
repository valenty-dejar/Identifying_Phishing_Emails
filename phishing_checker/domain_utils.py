import ipaddress
import re
import unicodedata
import warnings
from email import policy
from email.utils import parseaddr
from pathlib import Path
from typing import Any

from phishing_checker.config import BRANDS, PUBLIC_SUFFIX_LIST

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import tldextract

# Reads the suffix list from data/public_suffix_list.dat (downloaded from publicsuffix.org). 
# If the file cannot be read, an error is raised.
# Private suffixes like github.io count as zones, so user1.github.io and user2.github.io are different domains.
_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=(Path(str(PUBLIC_SUFFIX_LIST)).as_uri(),),
    cache_dir=None,
    fallback_to_snapshot=False,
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


# Readable form of a punycode host: xn--pple-43d.com -> аpple.com (Cyrillic "а").
# A label that cannot be decoded, or decodes to plain ASCII (invalid in IDNA: "xn--paypal-" must not be shown as "paypal"), is kept as is.
def to_unicode_host(host: str) -> str:
    labels = []
    for label in normalize_host(host).split("."):
        if label.startswith("xn--"):
            try:
                decoded = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                decoded = ""
            if decoded and not decoded.isascii():
                label = decoded
        labels.append(label)
    return ".".join(labels)


# Scripts whose letters look alike ("pаypal" with a Cyrillic "а").
_CONFUSABLE_SCRIPTS = {"LATIN", "CYRILLIC", "GREEK"}


def has_mixed_script(host: str) -> bool:
    for label in to_unicode_host(host).split("."):
        scripts = {
            unicodedata.name(char, "").split(" ")[0]
            for char in label
            if char.isalpha()
        }
        if len(scripts & _CONFUSABLE_SCRIPTS) > 1:
            return True
    return False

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


_HEX_PART_RE = re.compile(r"0x[0-9a-f]*")
_OCTAL_PART_RE = re.compile(r"0[0-7]+")
_DECIMAL_PART_RE = re.compile(r"0|[1-9][0-9]*")


# IPv4 written the way browsers still accept but people do not read as an address:
# "3232235777", "0xc0a80001", "0300.0250.0.1", "192.168.1" -> "192.168.0.1".
# Returns the dotted form, or "" when the host is not such an address (plain dotted IPs included).
def numeric_ipv4(host: str) -> str:
    host = normalize_host(host)
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return ""
    numbers = []
    for part in parts:
        if len(part) > 12:  # 0xffffffff, 037777777777 and 4294967295 all fit
            return ""
        if _HEX_PART_RE.fullmatch(part):
            numbers.append(int(part[2:] or "0", 16))
        elif _OCTAL_PART_RE.fullmatch(part):
            numbers.append(int(part, 8))
        elif _DECIMAL_PART_RE.fullmatch(part):
            numbers.append(int(part))
        else:
            return ""
    *head, last = numbers
    if any(number > 255 for number in head) or last >= 256 ** (5 - len(numbers)):
        return ""
    value = last
    for position, number in enumerate(head):
        value += number << (8 * (3 - position))
    address = str(ipaddress.IPv4Address(value))
    return "" if address == host else address


def is_ip(host: str) -> bool:
    return bool(normalize_ip(host) or numeric_ipv4(host))


# Split a host into (organization label, suffix).
# Reserved or private TLDs (.example, .test, .local, .corp) are not in the Public Suffix List,
# so for them the last label is treated as the suffix: mail.bank.example -> ("bank", "example").
# IPs and single-label hosts have no organization: ("10.0.0.1", "").
def _split_organization(host: str) -> tuple[str, str]:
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
# Internal names (intranet.corp, host.local, bank.example), single labels and IPs are not public.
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
def analyze_address_header(value: str) -> dict[str, Any]:
    if not value or not str(value).strip():
        return {"addresses": [], "malformed": False}

    try:
        header = policy.default.header_factory("From", str(value))
        addresses: list[tuple[str, str]] = [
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
def display_name_foreign_domains(display_name: str, real_domain: str) -> list[str]:
    found = []
    for candidate in _DISPLAY_DOMAIN_RE.findall(display_name or ""):
        candidate = normalize_host(candidate)
        if is_public_domain(candidate) and not same_organization(candidate, real_domain):
            found.append(candidate)
    return list(dict.fromkeys(found))


_NAME_WORD_RE = re.compile(r"\w+")


def _name_words(text: str) -> list[str]:
    return _NAME_WORD_RE.findall((text or "").casefold())


# (brand name, its words, its organizational domains) from data/brands.txt.
_BRANDS = [
    (name, _name_words(name), {registered_domain(domain) for domain in domains})
    for name, domains in BRANDS.items()
]


# Brands named in a display name whose address is on another domain: '"PayPal Security" <x@gmail.com>' -> ["PayPal"].
def display_name_brands(display_name: str, real_domain: str) -> list[str]:
    words = _name_words(display_name)
    real_org = registered_domain(normalize_host(real_domain))
    found, reported = [], []
    for name, brand_words, domains in _BRANDS:
        size = len(brand_words)
        named = any(words[start:start + size] == brand_words for start in range(len(words) - size + 1))
        if named and real_org not in domains and domains not in reported:  # one line per brand, not per spelling
            found.append(name)
            reported.append(domains)
    return found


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
