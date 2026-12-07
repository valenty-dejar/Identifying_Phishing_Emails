import ipaddress
import re
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlparse

import charset_normalizer
from bs4 import BeautifulSoup

from phishing_checker.auth_checks import parse_auth_results
from phishing_checker.content_checks import content_type_of
from phishing_checker.domain_utils import normalize_ip
from phishing_checker.limits import DEFAULT_LIMITS, AnalysisLimits, limit_exceeded
from phishing_checker.url_checks import redirect_target, unwrap_link

# Decode one MIME part: the declared charset first, then UTF-8. 
# When neither fits (the charset is missing or wrong), the encoding is detected from the bytes.
def decode_mime_part(part: Any) -> str:
    payload = part.get_payload(decode=True)

    if payload is None:
        payload_obj = part.get_payload()
        if isinstance(payload_obj, str):
            return payload_obj
        return ""

    declared = part.get_content_charset()
    for encoding in ([declared] if declared else []) + ["utf-8"]:
        try:
            return payload.decode(encoding)
        except (LookupError, UnicodeDecodeError, ValueError):
            continue

    detected = charset_normalizer.from_bytes(payload).best()
    if detected is not None:
        return str(detected)
    return payload.decode("latin-1")  # maps every byte, never fails

# Strip every line and drop empty lines.
def normalize_text(text: str) -> str:
    if not text:
        return ""
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())

# Give scheme-less "www." links an explicit scheme so URL checks can see their host.
def normalize_url(url: str) -> str:
    url = url.strip()
    if url.lower().startswith("www."):
        return "http://" + url
    return url

# Extract plain-text URLs from the message body.
def extract_urls(text: str) -> list[str]:
    url_pattern = r"https?://[^\s<>()]+|www\.[^\s<>()]+"
    urls = re.findall(url_pattern, text, flags=re.IGNORECASE)
    return [normalize_url(url.rstrip(".,;:")) for url in urls]

# Tags whose attribute sends the reader somewhere when clicked, submitted or loaded as a page.
# Images are left out. They load automatically and mostly come from shared CDNs.
_NAVIGATION_ATTRIBUTES = (("a", "href"), ("area", "href"), ("form", "action"), ("iframe", "src"), ("frame", "src"))
_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s>]+)", re.IGNORECASE)
_PASSWORD_TYPE_RE = re.compile(r"^\s*password\s*$", re.IGNORECASE)
# Inline styles that hide an element: display:none, visibility:hidden, font-size:0, opacity:0.
_HIDDEN_STYLE_RE = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0*\.?0+(?:px|pt|em|rem|%)?"
    r"|opacity\s*:\s*0*\.?0+)\s*(?:!important\s*)?(?:;|$)",
    re.IGNORECASE,
)
# Images this small are tracking pixels, not content.
_MAX_PIXEL_SIZE = 2


def _attribute(tag: Any, name: str) -> str:
    value = tag.get(name)
    return value.strip() if isinstance(value, str) else ""


def _is_hidden(tag: Any) -> bool:
    return tag.has_attr("hidden") or bool(_HIDDEN_STYLE_RE.search(_attribute(tag, "style")))


def _is_pixel(image: Any) -> bool:
    for name in ("width", "height"):
        size = re.match(r"\d+", _attribute(image, name))
        if size and int(size.group(0)) <= _MAX_PIXEL_SIZE:
            return True
    return False


# Strings joined one per line, empty ones left out, like get_text(separator="\n", strip=True).
def _lines(strings: list[str]) -> str:
    return "\n".join(line for line in (string.strip() for string in strings) if line)


# Parse one HTML part once and collect:
# - "text": text the reader sees (hidden elements left out);
# - "hidden_text": text of elements hidden with inline styles or the "hidden" attribute;
# - "images": number of images, tracking pixels left out;
# - "links": URLs of links, image maps, form targets, frames and <meta> refresh redirects;
# - "anchors": (visible text, href) of each link, to compare what is shown with where it goes;
# - "forms": the action URL of each form ("" when the form has none);
# - "password_field": whether the HTML asks for a password;
# - "text_urls": URLs written as plain text outside links. 
#   The visible text of a link is not its destination (the href is), so <a href="https://evil.ru">https://bank.com</a> adds only evil.ru.
#   Relative links are made absolute with <base href> when the page has one.
def analyze_html(html_content: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "text": "", "hidden_text": [], "images": 0, "links": [], "anchors": [], "forms": [],
        "password_field": False, "text_urls": [],
    }
    if not html_content:
        return result
    soup = BeautifulSoup(html_content, "html.parser")

    base_tag = soup.find("base", href=True)
    base = normalize_url(_attribute(base_tag, "href")) if base_tag else ""
    if not re.match(r"https?://", base, re.IGNORECASE):
        base = ""

    def resolve(value: str) -> str:
        value = normalize_url(value)
        if not base or not value or value.startswith("#"):
            return value
        try:
            return value if urlparse(value).scheme else urljoin(base, value)
        except ValueError:
            return value

    links = []
    for tag_name, attribute in _NAVIGATION_ATTRIBUTES:
        for tag in soup.find_all(tag_name):
            value = _attribute(tag, attribute)
            if value:
                links.append(resolve(value))
    for meta in soup.find_all("meta"):
        if _attribute(meta, "http-equiv").lower() == "refresh":
            match = _REFRESH_URL_RE.search(_attribute(meta, "content"))
            if match:
                links.append(resolve(match.group(1)))

    
    hidden_ids: set[int] = set()  # tags that are hidden or inside a hidden tag
    link_of: dict[int, Any] = {}  # tag -> innermost <a href> around it, or None
    link_strings: dict[int, list[str]] = {}
    outermost_hidden, link_tags = [], []
    for tag in soup.find_all(True):
        parent_hidden = id(tag.parent) in hidden_ids
        if parent_hidden or _is_hidden(tag):
            hidden_ids.add(id(tag))
            if not parent_hidden:
                outermost_hidden.append(tag)
        if tag.name == "a" and _attribute(tag, "href"):
            link_of[id(tag)] = tag
            link_strings[id(tag)] = []
            link_tags.append(tag)
        else:
            link_of[id(tag)] = link_of.get(id(tag.parent))

    visible, outside_links = [], []
    for string in soup.strings:
        parent = id(string.parent)
        link = link_of.get(parent)
        if link is not None:
            link_strings[id(link)].append(string)
        else:
            outside_links.append(string)
        if parent not in hidden_ids:
            visible.append(string)

    # The text of a link is the text inside it, nested links left out, as a browser shows it.
    for tag in link_tags:
        text = " ".join(piece.strip() for piece in link_strings[id(tag)] if piece.strip())
        if text:
            result["anchors"].append((text, resolve(_attribute(tag, "href"))))

    for tag in outermost_hidden:
        text = tag.get_text(" ", strip=True)
        if re.search(r"\w", text):
            result["hidden_text"].append(text)

    result["images"] = sum(1 for image in soup.find_all("img") if _attribute(image, "src") and not _is_pixel(image))
    result["forms"] = [resolve(_attribute(form, "action")) for form in soup.find_all("form")]
    result["password_field"] = soup.find("input", attrs={"type": _PASSWORD_TYPE_RE}) is not None
    result["links"] = list(dict.fromkeys(links))
    result["text"] = normalize_text(_lines(visible))
    result["text_urls"] = extract_urls(_lines(outside_links))
    return result

# MIME parts to analyze: at most limits.max_mime_parts, the excess is reported.
def collect_parts(message: Any, limits: AnalysisLimits, exceeded: list[dict[str, Any]]) -> list[Any]:
    parts = list(message.walk())
    if len(parts) > limits.max_mime_parts:
        exceeded.append(limit_exceeded(
            "max_mime_parts", len(parts), limits.max_mime_parts,
            f"only the first {limits.max_mime_parts} parts were analyzed",
        ))
        parts = parts[:limits.max_mime_parts]
    return parts

# Decoded text of a part, cut to limits.max_text_part_size bytes of UTF-8 (the excess is reported).
def _limited_text(part: Any, number: int, limits: AnalysisLimits, exceeded: list[dict[str, Any]]) -> str:
    text = decode_mime_part(part)
    # A character takes at most 4 bytes in UTF-8, so shorter texts never need encoding.
    if len(text) * 4 <= limits.max_text_part_size:
        return text
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limits.max_text_part_size:
        return text
    exceeded.append(limit_exceeded(
        "max_text_part_size", len(encoded), limits.max_text_part_size,
        "only the beginning of this part was analyzed",
        detail=f"part {number} ({part.get_content_type()})",
    ))
    return encoded[:limits.max_text_part_size].decode("utf-8", errors="ignore")

# Gather readable text from the text/plain and text/html parts, plus the details merged over all parts: 
# URLs written as text ("text_urls"), and the HTML links, link texts, forms and password fields.
def extract_body(
    parts: list[Any],
    limits: AnalysisLimits,
    exceeded: list[dict[str, Any]],
) -> tuple[str, dict[str, Any]]:
    texts: list[str] = []
    found: dict[str, Any] = {
        "text_urls": [], "links": [], "anchors": [], "forms": [], "password_field": False, "hidden_text": [], "images": 0,
    }

    for number, part in enumerate(parts, 1):
        content_type = part.get_content_type()
        if content_type == "text/plain":
            text = _limited_text(part, number, limits, exceeded)
            if text:
                text = normalize_text(text)
                texts.append(text)
                found["text_urls"].extend(extract_urls(text))
        elif content_type == "text/html":
            html_text = _limited_text(part, number, limits, exceeded)
            if html_text:
                details = analyze_html(html_text)
                texts.append(details["text"])
                found["text_urls"].extend(details["text_urls"])
                found["links"].extend(details["links"])
                found["anchors"].extend(details["anchors"])
                found["forms"].extend(details["forms"])
                found["password_field"] = found["password_field"] or details["password_field"]
                found["hidden_text"].extend(details["hidden_text"])
                found["images"] += details["images"]

    return "\n".join(text for text in texts if text), found

# Names of the attachments in the analyzed MIME parts, and the file type of each one found from its first bytes
# ("exe", "zip", "pdf"... or "" when not recognized). The bytes are only read here, never saved or opened.
def extract_attachments(parts: list[Any]) -> tuple[list[str], list[str]]:
    names: list[str] = []
    types: list[str] = []
    for part in parts:
        filename = part.get_filename()
        if filename:
            payload = part.get_payload(decode=True)
            names.append(filename)
            types.append(content_type_of(payload) if isinstance(payload, bytes) else "")
    return names, types

_BRACKETED_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_CLIENT_IP_RE = re.compile(r"client-ip=([0-9A-Fa-f:.]+)", re.IGNORECASE)


# Addresses used only inside a network (10.x, 192.168.x, 127.x...): a server with one of them is an internal server of the recipient.
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128",
))


def _is_internal(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    return any(address in network for network in _INTERNAL_NETWORKS)


# IP of the sending server: the first public IP in the Received headers, read top down past internal hops.
# Stops at a header without an IP in [brackets], as lower ones may be forged; then uses client-ip= from Received-SPF.
def extract_sender_ip(message: Any) -> str:
    internal_ip = ""
    for header in message.get_all("Received") or []:
        text = str(header).strip()
        if not re.match(r"from\s", text, re.IGNORECASE):
            continue  # handed over inside one server ("by mx.example.com with SMTP id ...")
        from_clause = re.split(r"\sby\s", text, maxsplit=1)[0]
        ips = [ip for ip in (normalize_ip(candidate) for candidate in _BRACKETED_IP_RE.findall(from_clause)) if ip]
        if not ips:
            break
        if not _is_internal(ips[0]):
            return ips[0]
        internal_ip = ips[0]

    received_spf = message.get_all("Received-SPF") or []
    if received_spf:
        match = _CLIENT_IP_RE.search(str(received_spf[0]))
        if match and normalize_ip(match.group(1)):
            return normalize_ip(match.group(1))
    return internal_ip


# Parse one email and collect what the analysis needs: From, Reply-To, subject, date, sending server IP,
# SPF/DKIM/DMARC results, body text, links, HTML forms and password fields, attachment names, and exceeded limits.
def parse_email(raw_email: str | bytes, limits: AnalysisLimits = DEFAULT_LIMITS) -> dict[str, Any]:
    if isinstance(raw_email, str):
        raw_email = raw_email.encode("utf-8", errors="surrogateescape")
    message = BytesParser(policy=policy.default).parsebytes(raw_email)
    from_headers = message.get_all("From") or []
    from_value = str(from_headers[0]) if from_headers else ""
    reply_to = str(message.get("Reply-To", ""))
    subject = str(message.get("Subject", ""))

    # ISO 8601 when the Date header can be parsed, otherwise the header as written.
    date_value = str(message.get("Date", "")).strip()
    parsed_date = None
    if date_value:
        try:
            parsed_date = parsedate_to_datetime(date_value).isoformat()
        except (TypeError, ValueError, IndexError):
            parsed_date = date_value

    exceeded: list[dict[str, Any]] = []
    parts = collect_parts(message, limits, exceeded)
    body_text, found = extract_body(parts, limits, exceeded)
    # Links rewritten by link-protection services are checked as their original address;
    # the address a redirect forwards to is checked too.
    urls = []
    for url in found["text_urls"] + found["links"]:
        url = unwrap_link(url)
        urls.append(url)
        target = redirect_target(url)
        if target:
            urls.append(unwrap_link(target))
    urls = list(dict.fromkeys(urls))
    if len(urls) > limits.max_urls:
        exceeded.append(limit_exceeded(
            "max_urls", len(urls), limits.max_urls, f"only the first {limits.max_urls} were checked",
        ))
        urls = urls[:limits.max_urls]
    anchors = list(dict.fromkeys((text, unwrap_link(href)) for text, href in found["anchors"]))
    if len(anchors) > limits.max_urls:
        exceeded.append(limit_exceeded(
            "max_urls", len(anchors), limits.max_urls,
            f"only the first {limits.max_urls} link texts were compared with their targets",
            detail="link texts",
        ))
        anchors = anchors[:limits.max_urls]
    attachments, attachment_types = extract_attachments(parts)
    auth = parse_auth_results(message)

    parsed = {
        "from": from_value,
        "from_header_count": len(from_headers),
        "sender_ip": extract_sender_ip(message),
        "reply_to": reply_to,
        "subject": subject,
        "date": parsed_date,
        "body_text": body_text,
        "hidden_text": found["hidden_text"],
        "image_count": found["images"],
        "urls": urls,
        "anchors": anchors,
        "forms": list(dict.fromkeys(found["forms"])),
        "password_field": found["password_field"],
        "attachments": attachments,
        "attachment_types": attachment_types,
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "dmarc": auth["dmarc"],
        "limits_exceeded": exceeded,
    }

    return parsed
