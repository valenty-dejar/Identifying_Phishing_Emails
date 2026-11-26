# PDF version of the report. It renders the same views as the text report (report.py),
# so every value is already sanitized and defanged; nothing in the PDF is a clickable link.
# fpdf2 is imported only here, so runs without --pdf never load it.
import unicodedata
from importlib.resources import as_file, files

from phishing_checker.analysis import INDICATOR_LEVELS
from phishing_checker.report import batch_view, message_view

# DejaVu Sans 2.37 (https://github.com/dejavu-fonts/dejavu-fonts), license in fonts/DejaVu-LICENSE.txt.
# A Unicode font is needed for Cyrillic, accented and other non-Latin characters from emails.
FONT_DIR = files("phishing_checker") / "fonts"
FONT = "DejaVu"

TEXT = (33, 37, 41)
MUTED = (108, 117, 125)
RULE = (222, 226, 230)
SECTION_FILL = (241, 243, 245)
LEVEL_COLORS = {"hard": (176, 0, 32), "medium": (204, 102, 0), "soft": (108, 117, 125)}
STATUS_COLORS = {"clean": (25, 135, 84), "error": (108, 117, 125)}
LABEL_WIDTH = 50
BULLET_WIDTH = 4


# fpdf2 orders the pieces of a line by direction only: a number inside Hebrew or Arabic text
# ("תוך 24 שעות") splits the right-to-left run in two and lands on the wrong side. Under the Unicode
# bidirectional algorithm a number that follows right-to-left text belongs to that run, so a piece
# without left-to-right letters right after a right-to-left piece is kept in the same run here.
def _install_bidi_number_fix() -> None:
    from fpdf import line_break
    from fpdf.enums import TextDirection

    if getattr(line_break.TextLine, "_numbers_follow_rtl", False):
        return

    def get_ordered_fragments(self):
        if not self.fragments:
            return []
        runs: list[tuple[TextDirection, list]] = []
        for fragment in self.fragments:
            direction = fragment.fragment_direction
            previous = runs[-1][0] if runs else None
            if (
                direction == TextDirection.LTR
                and previous == TextDirection.RTL
                and not any(unicodedata.bidirectional(char) == "L" for char in fragment.string)
            ):
                direction = TextDirection.RTL
            if runs and direction == previous:
                runs[-1][1].append(fragment)
            else:
                runs.append((direction, [fragment]))
        first = self.fragments[0]
        if first.paragraph_direction == TextDirection.RTL or (
            not first.paragraph_direction and first.fragment_direction == TextDirection.RTL
        ):
            runs = runs[::-1]
        ordered = []
        for direction, run in runs:
            ordered += run[::-1] if direction == TextDirection.RTL else run
        return ordered

    line_break.TextLine.get_ordered_fragments = get_ordered_fragments
    line_break.TextLine._numbers_follow_rtl = True


def _status_color(view: dict) -> tuple:
    if view["status"] in STATUS_COLORS:
        return STATUS_COLORS[view["status"]]
    for level in INDICATOR_LEVELS:
        if view["indicators"][level]:
            return LEVEL_COLORS[level]
    return TEXT


class _Document:
    def __init__(self):
        from fpdf import FPDF

        self.pdf = FPDF(format="A4")
        self.pdf.set_margins(15, 15, 15)
        self.pdf.set_auto_page_break(auto=True, margin=15)
        self.pdf.set_title("Phishing Email Analysis Report")
        for style, name in (("", "DejaVuSans.ttf"), ("B", "DejaVuSans-Bold.ttf")):
            with as_file(FONT_DIR / name) as path:
                self.pdf.add_font(FONT, style, str(path))
        self.supported = set(self.pdf.fonts[FONT.lower()].cmap) & set(self.pdf.fonts[f"{FONT.lower()}B"].cmap)
        # Text shaping (HarfBuzz) joins Arabic letters and lays out Hebrew and Arabic right to left
        # inside the lines. Lines themselves stay left to right, as the report is in English, even
        # when a value starts with Hebrew or Arabic (a display name, a subject).
        _install_bidi_number_fix()
        self.pdf.set_text_shaping(True, direction="ltr")
        self.pdf.add_page()

    # Text as it is drawn:
    # - characters the font cannot draw (for example Chinese) would silently disappear from the page;
    #   they are shown as escapes instead, the way the text report shows invisible characters;
    # - where Hebrew and Arabic text meet with no Latin letter between them, a left-to-right mark
    #   (U+200E) separates them, so each is shaped with its own script and Arabic letters stay joined.
    #   Values reach this point sanitized, so this mark is the only invisible character in them.
    def safe(self, value: str) -> str:
        pieces = []
        last_rtl = None  # "R" (Hebrew) or "AL" (Arabic) since the last left-to-right letter
        for char in value:
            if ord(char) not in self.supported and char != " ":
                pieces.append(f"\\u{ord(char):04x}" if ord(char) <= 0xFFFF else f"\\U{ord(char):08x}")
                continue
            kind = unicodedata.bidirectional(char)
            if kind in ("R", "AL"):
                if last_rtl and last_rtl != kind:
                    pieces.append("\u200e")
                last_rtl = kind
            elif kind == "L":
                last_rtl = None
            pieces.append(char)
        return "".join(pieces)

    def text(self, value: str, size: float = 9.5, bold: bool = False, color: tuple = TEXT, indent: float = 0) -> None:
        pdf = self.pdf
        pdf.set_font(FONT, "B" if bold else "", size)
        pdf.set_text_color(*color)
        pdf.set_x(pdf.l_margin + indent)
        pdf.multi_cell(0, size * 0.5, self.safe(value), align="L", new_x="LMARGIN", new_y="NEXT")

    # Wrapped lines of an item start under its text, not under the bullet.
    def bullet(self, value: str, color: tuple = TEXT, indent: float = 4) -> None:
        pdf = self.pdf
        pdf.set_font(FONT, "", 9.5)
        pdf.set_text_color(*color)
        y = pdf.get_y()
        pdf.set_xy(pdf.l_margin + indent, y)
        pdf.cell(BULLET_WIDTH, 4.75, "•")
        pdf.set_xy(pdf.l_margin + indent + BULLET_WIDTH, y)
        pdf.multi_cell(0, 4.75, self.safe(value), align="L", new_x="LMARGIN", new_y="NEXT")

    def space(self, height: float = 2.5) -> None:
        self.pdf.ln(height)

    def heading(self, value: str, size: float = 11) -> None:
        self.space(1.5)
        self.text(value, size=size, bold=True)
        self.space(1)

    def section_bar(self, value: str) -> None:
        pdf = self.pdf
        self.space(3)
        pdf.set_fill_color(*SECTION_FILL)
        pdf.set_draw_color(*RULE)
        pdf.set_font(FONT, "B", 11)
        pdf.set_text_color(*TEXT)
        pdf.multi_cell(0, 7, f" {self.safe(value)}", fill=True, border="B", align="L", new_x="LMARGIN", new_y="NEXT")
        self.space(1.5)

    def field(self, label: str, value: str, color: tuple = TEXT) -> None:
        pdf = self.pdf
        y = pdf.get_y()
        pdf.set_font(FONT, "B", 9.5)
        pdf.set_text_color(*MUTED)
        pdf.set_xy(pdf.l_margin, y)
        pdf.cell(LABEL_WIDTH, 4.75, label)
        pdf.set_font(FONT, "", 9.5)
        pdf.set_text_color(*color)
        pdf.set_xy(pdf.l_margin + LABEL_WIDTH, y)
        pdf.multi_cell(0, 4.75, self.safe(value), align="L", new_x="LMARGIN", new_y="NEXT")

    def field_list(self, label: str, values: list) -> None:
        if not values:
            self.field(label, "none")
            return
        self.field(f"{label} ({len(values)})", values[0])
        for value in values[1:]:
            self.field("", value)

    def output(self) -> bytes:
        return bytes(self.pdf.output())


def _message(doc: _Document, view: dict) -> None:
    doc.section_bar(view["file"])
    doc.field("Received at", view["received_at"])
    doc.field("Result", view["status_text"], color=_status_color(view))

    if view["error"] or view["limits"]:
        doc.space()
        if view["error"]:
            doc.text(f"Error: {view['error']}", color=LEVEL_COLORS["medium"])
        if view["limits"]:
            doc.text("Limits exceeded (analysis is incomplete):", bold=True, color=LEVEL_COLORS["medium"])
            for line in view["limits"]:
                doc.bullet(line, color=LEVEL_COLORS["medium"])
    if view["status"] == "error":
        # Nothing was analyzed: an empty indicator list must not read as "clean".
        return

    doc.heading("Indicators")
    if view["status"] == "clean":
        doc.text("None: every check passed, the message is clean.", color=STATUS_COLORS["clean"])
    else:
        for level in INDICATOR_LEVELS:
            items = view["indicators"][level]
            doc.text(f"{level.upper()} ({len(items)})", size=9, bold=True, color=LEVEL_COLORS[level])
            for item in items or ["None"]:
                doc.bullet(item, color=TEXT if items else MUTED)
            doc.space(1)
    if view["notes"]:
        doc.heading("Notes (about the analysis, not the message)", size=10)
        for note in view["notes"]:
            doc.bullet(note, color=MUTED)

    if view["artifacts"]:
        doc.heading("Artifacts")
        for label, value in view["artifacts"]:
            if isinstance(value, str):
                doc.field(label, value)
            else:
                doc.field_list(label, value)


def render_pdf_report(result: dict) -> bytes:
    doc = _Document()
    doc.text("Phishing Email Analysis Report", size=16, bold=True)
    _message(doc, message_view(result))
    return doc.output()


def render_pdf_batch_report(results: list, run_limits: list = None, skipped_files: list = None) -> bytes:
    view = batch_view(results, run_limits, skipped_files)
    groups = view["groups"]
    doc = _Document()
    doc.text("Phishing Email Analysis Report", size=16, bold=True)
    doc.space(3)
    doc.field("Emails processed", str(view["total"]))
    doc.field("With indicators", str(len(groups["indicators"])), color=LEVEL_COLORS["hard"] if groups["indicators"] else TEXT)
    doc.field("Clean", str(len(groups["clean"])), color=STATUS_COLORS["clean"] if groups["clean"] else TEXT)
    if groups["error"]:
        doc.field("Not analyzed", str(len(groups["error"])))
    if view["with_limits"]:
        doc.field("Limits exceeded", str(view["with_limits"]), color=LEVEL_COLORS["medium"])

    if groups["indicators"]:
        doc.heading("Emails with indicators")
        for message in groups["indicators"]:
            doc.bullet(f"{message['file']} ({message['counts_text']})", color=_status_color(message))
    if groups["clean"]:
        doc.heading("Clean emails")
        for message in groups["clean"]:
            doc.bullet(message["file"])
    if groups["error"]:
        doc.heading("Not analyzed")
        for message in groups["error"]:
            doc.bullet(message["file"], color=MUTED)

    if view["run_limits"]:
        doc.heading("Limits exceeded for this run")
        for line in view["run_limits"]:
            doc.bullet(line, color=LEVEL_COLORS["medium"])
        if view["skipped_files"]:
            doc.text("Files not analyzed:", indent=4)
            for name in view["skipped_files"]:
                doc.bullet(name, indent=8)
            if view["more_skipped"]:
                doc.text(f"... and {view['more_skipped']} more", indent=8)

    for message in view["messages"]:
        _message(doc, message)
    return doc.output()
