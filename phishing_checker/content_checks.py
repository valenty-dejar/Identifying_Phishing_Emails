import re
import unicodedata

from phishing_checker.config import RISKY_EXTENSIONS, SUSPICIOUS_EXTENSIONS, URGENT_KEYWORDS

# Characters that change the visual order of text. 
# "invoice\u202egpj.exe" is displayed as "invoiceexe.jpg".
BIDI_CONTROL_CHARS = set(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)

# NTFS alternate data stream suffix: "invoice.exe::$DATA" is saved as "invoice.exe".
_NTFS_STREAM_RE = re.compile(r"::\$data$", re.IGNORECASE)


def find_urgency_keywords(body_text: str) -> list[str]:
    lower_text = body_text.lower()
    matches = []
    for keyword in URGENT_KEYWORDS:
        if keyword in lower_text:
            matches.append(keyword)
    return matches


# Quoted name, so trailing spaces and dots stay visible: "invoice.exe ".
# Invisible characters are escaped when the report is rendered.
def visible_name(name: str) -> str:
    return f'"{name}"'


# Normalize an attachment name the way the file will look once it is saved on disk:
# - Unicode compatibility forms are folded (fullwidth "ｅｘｅ" -> "exe");
# - control and invisible format characters (newlines, RTLO, zero-width) are removed;
# - the NTFS "::$DATA" stream suffix is dropped;
# - trailing spaces and dots are removed, as Windows does ("invoice.exe . " -> "invoice.exe").
def normalize_attachment_name(name: str) -> str:
    normalized = unicodedata.normalize("NFKC", name or "")
    normalized = "".join(
        char for char in normalized if unicodedata.category(char) not in ("Cc", "Cf")
    )
    normalized = _NTFS_STREAM_RE.sub("", normalized)
    return normalized.strip().rstrip(" .").strip()


# "hard" for files that run code, "medium" for containers and web pages, None otherwise.
def extension_level(name: str) -> str | None:
    lower_name = normalize_attachment_name(name).lower()
    if any(lower_name.endswith(ext) for ext in RISKY_EXTENSIONS):
        return "hard"
    if any(lower_name.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
        return "medium"
    return None


# Attachments with a flagged extension: [(level, name), ...].
def find_risky_attachments(attachments: list[str]) -> list[tuple[str, str]]:
    found = []
    for file_name in attachments:
        level = extension_level(file_name)
        if level:
            found.append((level, file_name))
    return found


# Per-attachment findings: (severity, message, visible name).
def analyze_attachments(attachments: list[str]) -> list[tuple[str, str, str]]:
    findings: list[tuple[str, str, str]] = []
    for name in attachments:
        shown = visible_name(name)
        if any(char in BIDI_CONTROL_CHARS for char in name):
            findings.append(("hard", "Attachment name uses text-direction override characters", shown))
        elif normalize_attachment_name(name) != name:
            findings.append(("medium", "Attachment name contains hidden or trailing characters", shown))
    return findings
