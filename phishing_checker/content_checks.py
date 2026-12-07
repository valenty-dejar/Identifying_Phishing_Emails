import re
import unicodedata

from phishing_checker.config import RISKY_EXTENSIONS, SUSPICIOUS_EXTENSIONS

# Characters that reorder the text around them: "invoice\u202egpj.exe" is displayed as "invoiceexe.jpg".
# The plain direction marks (U+200E, U+200F, U+061C) are common in Hebrew and Arabic file names and
# reorder nothing on their own; they are reported as hidden characters instead.
DIRECTION_OVERRIDE_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

# NTFS alternate data stream suffix: "invoice.exe::$DATA" is saved as "invoice.exe".
_NTFS_STREAM_RE = re.compile(r"::\$data$", re.IGNORECASE)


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


# Web pages: an attachment that can carry a phishing page or smuggle a file past filters.
_HTML_EXTENSIONS = {".html", ".htm", ".shtml", ".xhtml"}
# Extensions a file pretends to have before its real one: "invoice.pdf.exe".
_DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv", ".odt",
    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar", ".html", ".htm",
}


def _matched_extension(name: str, extensions: set[str]) -> str:
    return next((ext for ext in extensions if name.endswith(ext)), "")


# Attachments with a flagged extension: [(technique, message, visible name), ...].
def find_risky_attachments(attachments: list[str]) -> list[tuple[str, str, str]]:
    found = []
    for name in attachments:
        lower_name = normalize_attachment_name(name).lower()
        shown = visible_name(name)
        risky = _matched_extension(lower_name, RISKY_EXTENSIONS)
        if risky:
            found.append(("T1566.001", "Attachment type that runs code", shown))
            if _matched_extension(lower_name[: -len(risky)], _DECOY_EXTENSIONS):
                found.append(("T1036.007", "Attachment has a double extension", shown))
            continue
        suspicious = _matched_extension(lower_name, SUSPICIOUS_EXTENSIONS)
        if suspicious in _HTML_EXTENSIONS:
            found.append(("~T1027.006", "Attachment is a web page", shown))
        elif suspicious == ".svg":
            found.append(("~T1027.017", "Attachment is an SVG image, which can contain a script", shown))
        elif suspicious:
            found.append(("T1566.001", "Attachment type often used in phishing", shown))
    return found


# Per-attachment name findings: (technique, message, visible name).
def analyze_attachments(attachments: list[str]) -> list[tuple[str, str, str]]:
    findings: list[tuple[str, str, str]] = []
    for name in attachments:
        shown = visible_name(name)
        if any(char in DIRECTION_OVERRIDE_CHARS for char in name):
            findings.append(("T1036.002", "Attachment name uses text-direction override characters", shown))
        elif normalize_attachment_name(name) != name:
            findings.append(("T1036", "Attachment name contains hidden or trailing characters", shown))
    return findings


# File signatures: (offset, first bytes, file type). A file type is named by its usual extension.
_SIGNATURES = (
    (0, b"MZ", "exe"),
    (0, b"\x7fELF", "elf"),
    (0, b"PK\x03\x04", "zip"),
    (0, b"PK\x05\x06", "zip"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "doc"),
    (0, b"%PDF-", "pdf"),
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"\x1f\x8b", "gz"),
    (0, b"MSCF", "cab"),
    (0, b"{\\rtf", "rtf"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"\xff\xd8\xff", "jpg"),
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (0x8001, b"CD001", "iso"),
)

# Extensions whose files have the same inside: a .docx or .jar is a ZIP archive, a .xls or .msi is built like a .doc.
SAME_CONTENT_EXTENSIONS = {
    "exe": {"exe", "dll", "scr", "cpl", "sys", "ocx", "drv", "efi", "com", "pif", "mui", "ax"},
    "elf": {"elf", "so", "bin", "run", "o"},
    "zip": {
        "zip", "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "xlam", "pptx", "pptm", "potx",
        "potm", "ppsx", "ppsm", "ppam", "sldx", "sldm", "vsdx", "jar", "apk", "aab", "ipa", "odt", "ods", "odp",
        "epub", "xpi", "appx", "msix", "nupkg", "whl", "kmz", "3mf", "war", "ear",
    },
    "doc": {"doc", "dot", "xls", "xlt", "xla", "ppt", "pps", "pot", "msi", "msp", "msg", "vsd", "pub", "mpp"},
    "pdf": {"pdf", "ai"},
    "rar": {"rar"},
    "7z": {"7z"},
    "gz": {"gz", "tgz", "gzip", "svgz"},
    "cab": {"cab", "msu"},
    "rtf": {"rtf", "doc"},
    "png": {"png"},
    "jpg": {"jpg", "jpeg", "jpe", "jfif"},
    "gif": {"gif"},
    "lnk": {"lnk"},
    "iso": {"iso", "img"},
    "html": {"html", "htm", "shtml", "xhtml", "mht", "mhtml", "hta"},
    "svg": {"svg"},
}

# How a file type is named in the report.
CONTENT_LABELS = {
    "exe": "a Windows program (.exe)",
    "elf": "a Linux program",
    "zip": "a ZIP archive (.zip, .docx, .xlsx...)",
    "doc": "an Office 97-2003 or installer file (.doc, .xls, .msi...)",
    "pdf": "a PDF document",
    "rar": "a RAR archive",
    "7z": "a 7-Zip archive",
    "gz": "a GZIP archive",
    "cab": "a CAB archive",
    "rtf": "an RTF document",
    "png": "a PNG image",
    "jpg": "a JPEG image",
    "gif": "a GIF image",
    "lnk": "a Windows shortcut (.lnk)",
    "iso": "a disk image (.iso)",
    "html": "an HTML page",
    "svg": "an SVG image",
}

# "MZ" alone could start a text file: a Windows program also has "PE\0\0" where the 4 bytes at offset 0x3C point.
def _has_pe_header(data: bytes) -> bool:
    if len(data) < 0x40:
        return False
    offset = int.from_bytes(data[0x3C:0x40], "little")
    return data[offset:offset + 4] == b"PE\x00\x00"


# File type of an attachment from its first bytes: "exe", "zip", "pdf"... or "" when not recognized.
def content_type_of(data: bytes) -> str:
    for offset, magic, file_type in _SIGNATURES:
        if data[offset:offset + len(magic)] == magic:
            if file_type == "exe" and not _has_pe_header(data):
                continue
            return file_type
    start = data[:1024].decode("latin-1").lstrip("\xef\xbb\xbf \t\r\n").lower()
    if start.startswith(("<!doctype html", "<html")):
        return "html"
    if start.startswith("<svg") or (start.startswith("<?xml") and "<svg" in start):
        return "svg"
    return ""


# Attachment whose extension does not match its content: (technique, message, visible name) or None.
def content_mismatch(name: str, file_type: str) -> tuple[str, str, str] | None:
    if not file_type:
        return None
    clean_name = normalize_attachment_name(name).lower()
    extension = clean_name.rpartition(".")[2] if "." in clean_name else ""
    if extension in SAME_CONTENT_EXTENSIONS[file_type]:
        return None
    named = f"named as .{extension}" if extension else "without an extension"
    return "T1036.008", f"Attachment {named} contains {CONTENT_LABELS[file_type]}", visible_name(name)
