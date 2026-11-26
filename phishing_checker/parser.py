import re
from email import policy
from email.header import decode_header
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from typing import Any

import charset_normalizer
from bs4 import BeautifulSoup

from phishing_checker.auth_checks import parse_auth_results
from phishing_checker.domain_utils import normalize_ip
from phishing_checker.limits import DEFAULT_LIMITS, AnalysisLimits, limit_exceeded

# Decode RFC 2047 encoded headers like Subject, From, Reply-To when they contain encoded words.
def decode_header_value(value: str) -> str:
    if not value:
        return ""
    try:
        decoded_parts = decode_header(value)
        result = []
        for part, encoding in decoded_parts:
            if isinstance(part, bytes):
                if encoding:
                    result.append(part.decode(encoding, errors="replace"))
                else:
                    result.append(part.decode("utf-8", errors="replace"))
            else:
                result.append(str(part))
        return "".join(result)
    except Exception:
        return value

# Decode one MIME part: the declared charset first, then UTF-8. When neither fits (the charset is
# missing or wrong), the encoding is detected from the bytes, so a Russian, Hebrew or Arabic text in
# windows-1251, windows-1255 or windows-1256 without a declared charset is still read correctly.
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

# Normalize text by removing repeated whitespace and empty lines so the resulting body is easier to analyze.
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
    return [normalize_url(url.rstrip(".,;:)")) for url in urls]

# Tags whose attribute sends the reader somewhere when clicked, submitted or loaded as a page.
# Images are left out: they load automatically and mostly come from shared CDNs.
_NAVIGATION_ATTRIBUTES = (("a", "href"), ("area", "href"), ("form", "action"), ("iframe", "src"), ("frame", "src"))
_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s>]+)", re.IGNORECASE)
_PASSWORD_TYPE_RE = re.compile(r"^\s*password\s*$", re.IGNORECASE)


def _attribute(tag: Any, name: str) -> str:
    value = tag.get(name)
    return value.strip() if isinstance(value, str) else ""


# Parse one HTML part once and collect:
# - "text": readable text;
# - "links": URLs of links, image maps, form targets, frames and <meta> refresh redirects;
# - "anchors": (visible text, href) of each link, to compare what is shown with where it goes;
# - "forms": the action URL of each form ("" when the form has none);
# - "password_field": whether the HTML asks for a password;
# - "text_urls": URLs written as plain text outside links. The visible text of a link is not
#   its destination (the href is), so <a href="https://evil.ru">https://bank.com</a> adds only evil.ru.
def analyze_html(html_content: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "text": "", "links": [], "anchors": [], "forms": [], "password_field": False, "text_urls": [],
    }
    if not html_content:
        return result
    soup = BeautifulSoup(html_content, "html.parser")

    links = []
    for tag_name, attribute in _NAVIGATION_ATTRIBUTES:
        for tag in soup.find_all(tag_name):
            value = _attribute(tag, attribute)
            if value:
                links.append(normalize_url(value))
    for meta in soup.find_all("meta"):
        if _attribute(meta, "http-equiv").lower() == "refresh":
            match = _REFRESH_URL_RE.search(_attribute(meta, "content"))
            if match:
                links.append(normalize_url(match.group(1)))

    for tag in soup.find_all("a"):
        href = _attribute(tag, "href")
        text = tag.get_text(" ", strip=True)
        if href and text:
            result["anchors"].append((text, normalize_url(href)))

    result["forms"] = [normalize_url(_attribute(form, "action")) for form in soup.find_all("form")]
    result["password_field"] = soup.find("input", attrs={"type": _PASSWORD_TYPE_RE}) is not None
    result["links"] = list(dict.fromkeys(links))
    result["text"] = normalize_text(soup.get_text(separator="\n", strip=True))

    # Last step, because it removes the links from the parsed tree.
    for tag in soup.find_all("a"):
        if _attribute(tag, "href"):
            tag.decompose()
    result["text_urls"] = extract_urls(soup.get_text(separator="\n", strip=True))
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

# Gather readable text from the text/plain and text/html parts, plus the details merged over
# all parts: URLs written as text ("text_urls"), and the HTML links, link texts, forms and
# password fields.
def extract_body(
    message: Any,
    limits: AnalysisLimits = DEFAULT_LIMITS,
    exceeded: list[dict[str, Any]] | None = None,
    parts: list[Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    exceeded = [] if exceeded is None else exceeded
    parts = collect_parts(message, limits, exceeded) if parts is None else parts
    texts: list[str] = []
    found: dict[str, Any] = {"text_urls": [], "links": [], "anchors": [], "forms": [], "password_field": False}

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

    return "\n".join(text for text in texts if text), found

# Gather attachment names from the analyzed MIME parts.
def extract_attachments(message: Any, parts: list[Any] | None = None) -> list[str]:
    attachments: list[str] = []
    for part in message.walk() if parts is None else parts:
        filename = part.get_filename()
        if filename:
            attachments.append(filename)
    return attachments

_BRACKETED_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_CLIENT_IP_RE = re.compile(r"client-ip=([0-9A-Fa-f:.]+)", re.IGNORECASE)


# IP of the server that handed the message to the recipient's mail server.
# Taken from the topmost Received header only ("from host (rdns [203.0.113.5]) by mx..."):
# it was written by the recipient's own server, lower Received headers can be forged.
# Falls back to client-ip= of the topmost Received-SPF header.
def extract_sender_ip(message: Any) -> str:
    received = message.get_all("Received") or []
    if received:
        from_clause = re.split(r"\sby\s", str(received[0]), maxsplit=1)[0]
        for candidate in _BRACKETED_IP_RE.findall(from_clause):
            ip = normalize_ip(candidate)
            if ip:
                return ip

    received_spf = message.get_all("Received-SPF") or []
    if received_spf:
        match = _CLIENT_IP_RE.search(str(received_spf[0]))
        if match:
            return normalize_ip(match.group(1))
    return ""


# Parse one raw email (bytes, or str for convenience) into a structured dictionary for analysis.
# The message is parsed as bytes: parsing a str makes the email package turn every non-ASCII
# character of an 8bit body into a literal escape ("\u0421..."), so text and links are lost.
def parse_email(raw_email: str | bytes, limits: AnalysisLimits = DEFAULT_LIMITS) -> dict[str, Any]:
    if isinstance(raw_email, str):
        raw_email = raw_email.encode("utf-8", errors="surrogateescape")
    message = BytesParser(policy=policy.default).parsebytes(raw_email)

    from_headers = message.get_all("From") or []
    from_value = decode_header_value(from_headers[0]) if from_headers else ""
    reply_to = decode_header_value(message.get("Reply-To", ""))
    subject = decode_header_value(message.get("Subject", ""))
    date_value = message.get("Date", "")

    try:
        if date_value:
            parsed_date = parsedate_to_datetime(date_value).isoformat()
        else:
            parsed_date = None
    except (TypeError, ValueError, IndexError):
        parsed_date = date_value or None

    if parsed_date is None and date_value:
        parsed_date = date_value.strip()

    exceeded: list[dict[str, Any]] = []
    parts = collect_parts(message, limits, exceeded)
    body_text, found = extract_body(message, limits, exceeded, parts)
    urls = list(dict.fromkeys(found["text_urls"] + found["links"]))
    if len(urls) > limits.max_urls:
        exceeded.append(limit_exceeded(
            "max_urls", len(urls), limits.max_urls, f"only the first {limits.max_urls} were checked",
        ))
        urls = urls[:limits.max_urls]
    anchors = list(dict.fromkeys(found["anchors"]))
    if len(anchors) > limits.max_urls:
        exceeded.append(limit_exceeded(
            "max_urls", len(anchors), limits.max_urls,
            f"only the first {limits.max_urls} link texts were compared with their targets",
            detail="link texts",
        ))
        anchors = anchors[:limits.max_urls]
    attachments = extract_attachments(message, parts)
    auth = parse_auth_results(message)

    parsed = {
        "from": from_value,
        # More than one From header is a known DMARC bypass: filters check one, clients show another.
        "from_header_count": len(from_headers),
        "sender_ip": extract_sender_ip(message),
        "reply_to": reply_to,
        "subject": subject,
        "date": parsed_date,
        "body_text": body_text,
        "urls": urls,
        # HTML details: (visible text, href) of links, form targets, password inputs.
        "anchors": anchors,
        "forms": list(dict.fromkeys(found["forms"])),
        "password_field": found["password_field"],
        "attachments": attachments,
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "dmarc": auth["dmarc"],
        "limits_exceeded": exceeded,
    }

    return parsed
