import re
from email import policy
from email.header import decode_header
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple, Union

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

# Decode one MIME part using the declared charset and common fallbacks.
def decode_mime_part(part: Any) -> str:
    payload = part.get_payload(decode=True)

    if payload is None:
        payload_obj = part.get_payload()
        if isinstance(payload_obj, str):
            return payload_obj
        return ""

    charset = (part.get_content_charset() or "utf-8").lower()
    encodings = [
        charset,
        "utf-8",
        "cp1252",
        "windows-1251",
        "iso-8859-1",
        "latin-1",
    ]

    for enc in encodings:
        try:
            return payload.decode(enc)
        except (LookupError, UnicodeDecodeError, ValueError):
            continue

    return payload.decode("utf-8", errors="replace")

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
def extract_urls(text: str) -> List[str]:
    url_pattern = r"https?://[^\s<>()]+|www\.[^\s<>()]+"
    urls = re.findall(url_pattern, text, flags=re.IGNORECASE)
    return [normalize_url(url.rstrip(".,;:)")) for url in urls]

# Convert HTML into readable text by stripping tags but preserving the text content.
def extract_html_text(html_content: str) -> str:
    if not html_content:
        return ""
    soup = BeautifulSoup(html_content, "html.parser")
    text = soup.get_text(separator="\n", strip=True)
    return normalize_text(text)

# Extract anchor hrefs from HTML messages.
def extract_html_links(html_content: str) -> List[str]:
    if not html_content:
        return []
    soup = BeautifulSoup(html_content, "html.parser")
    links = []
    for tag in soup.find_all("a", href=True):
        href = tag.get("href", "").strip()
        if href:
            links.append(normalize_url(href))
    return list(dict.fromkeys(links))

# MIME parts to analyze: at most limits.max_mime_parts, the excess is reported.
def collect_parts(message: Any, limits: AnalysisLimits, exceeded: List[Dict[str, Any]]) -> List[Any]:
    parts = list(message.walk())
    if len(parts) > limits.max_mime_parts:
        exceeded.append(limit_exceeded(
            "max_mime_parts", len(parts), limits.max_mime_parts,
            f"only the first {limits.max_mime_parts} parts were analyzed",
        ))
        parts = parts[:limits.max_mime_parts]
    return parts

# Decoded text of a part, cut to limits.max_text_part_size bytes of UTF-8 (the excess is reported).
def _limited_text(part: Any, number: int, limits: AnalysisLimits, exceeded: List[Dict[str, Any]]) -> str:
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

# Gather readable text and HTML anchor links from the text/plain and text/html parts.
def extract_body(
    message: Any,
    limits: AnalysisLimits = DEFAULT_LIMITS,
    exceeded: Optional[List[Dict[str, Any]]] = None,
    parts: Optional[List[Any]] = None,
) -> Tuple[str, List[str]]:
    exceeded = [] if exceeded is None else exceeded
    parts = collect_parts(message, limits, exceeded) if parts is None else parts
    texts: List[str] = []
    html_links: List[str] = []

    for number, part in enumerate(parts, 1):
        content_type = part.get_content_type()
        if content_type == "text/plain":
            text = _limited_text(part, number, limits, exceeded)
            if text:
                texts.append(normalize_text(text))
        elif content_type == "text/html":
            html_text = _limited_text(part, number, limits, exceeded)
            if html_text:
                texts.append(extract_html_text(html_text))
                html_links.extend(extract_html_links(html_text))

    return "\n".join(text for text in texts if text), html_links

# Gather attachment names from the analyzed MIME parts.
def extract_attachments(message: Any, parts: Optional[List[Any]] = None) -> List[str]:
    attachments: List[str] = []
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


# Parse one raw email (bytes, or str for convenience) into a structured dictionary for scoring.
# The message is parsed as bytes: parsing a str makes the email package turn every non-ASCII
# character of an 8bit body into a literal escape ("\u0421..."), so text and links are lost.
def parse_email(raw_email: Union[str, bytes], limits: AnalysisLimits = DEFAULT_LIMITS) -> Dict[str, Any]:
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

    exceeded: List[Dict[str, Any]] = []
    parts = collect_parts(message, limits, exceeded)
    body_text, html_links = extract_body(message, limits, exceeded, parts)
    urls = list(dict.fromkeys(extract_urls(body_text) + html_links))
    if len(urls) > limits.max_urls:
        exceeded.append(limit_exceeded(
            "max_urls", len(urls), limits.max_urls, f"only the first {limits.max_urls} were checked",
        ))
        urls = urls[:limits.max_urls]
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
        "attachments": attachments,
        # A list keeps repeated headers such as Received and Authentication-Results.
        "headers": [(key, str(value)) for key, value in message.items()],
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "dmarc": auth["dmarc"],
        "limits_exceeded": exceeded,
    }

    return parsed
