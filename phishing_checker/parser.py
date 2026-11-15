from email.utils import parsedate_to_datetime

from phishing_checker.dependencies import Any, Dict, List, Parser, BeautifulSoup, decode_header, policy, re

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

# Extract plain-text URLs from the message body.
def extract_urls(text: str) -> List[str]:
    url_pattern = r"https?://[^\s<>()]+|www\.[^\s<>()]+"
    urls = re.findall(url_pattern, text)
    return [url.rstrip(".,;:)") for url in urls]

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
            links.append(href)
    return list(dict.fromkeys(links))

# Walk multipart messages and gather readable text from both plain text and HTML parts.
def extract_body_text(message: Any) -> str:
    parts: List[str] = []
    html_links: List[str] = []

    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain":
                text = decode_mime_part(part)
                if text:
                    parts.append(normalize_text(text))
            elif content_type == "text/html":
                html_text = decode_mime_part(part)
                if html_text:
                    parts.append(extract_html_text(html_text))
                    html_links.extend(extract_html_links(html_text))

        return "\n".join(part for part in parts if part)

    payload = decode_mime_part(message)
    if message.get_content_type() == "text/html":
        return extract_html_text(payload)
    return normalize_text(payload)

# Gather attachment names from every MIME part in the email.
def extract_attachments(message: Any) -> List[str]:
    attachments: List[str] = []
    for part in message.walk():
        filename = part.get_filename()
        if filename:
            attachments.append(filename)
    return attachments

# Parse one raw email string into a structured dictionary suitable for phishing scoring.
def parse_email(raw_email: str) -> Dict[str, Any]:
    parser = Parser(policy=policy.default)
    message = parser.parsestr(raw_email)

    from_value = decode_header_value(message.get("From", ""))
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

    html_links: List[str] = []
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/html":
                html_content = decode_mime_part(part)
                html_links.extend(extract_html_links(html_content))

    body_text = extract_body_text(message)
    urls = list(dict.fromkeys(extract_urls(body_text) + html_links))
    attachments = extract_attachments(message)

    parsed = {
        "from": from_value,
        "reply_to": reply_to,
        "subject": subject,
        "date": parsed_date,
        "body_text": body_text,
        "urls": urls,
        "attachments": attachments,
        "headers": {key: value for key, value in message.items()},
        "spf": "unknown",
        "dkim": "unknown",
        "dmarc": "unknown",
        "flags": [],
    }

    return parsed
