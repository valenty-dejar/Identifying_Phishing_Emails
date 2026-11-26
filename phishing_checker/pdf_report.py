# PDF version of the report. It renders the same views as the text report (report.py),
# so every value is already sanitized and defanged; nothing in the PDF is a clickable link.
# fpdf2 is imported only here, so runs without --pdf never load it.
import unicodedata
from datetime import datetime
from importlib.resources import as_file, files

from phishing_checker.analysis import INDICATOR_LEVELS
from phishing_checker.report import batch_view, message_view

# DejaVu Sans 2.37 (https://github.com/dejavu-fonts/dejavu-fonts), license in fonts/DejaVu-LICENSE.txt.
# A Unicode font is needed for Cyrillic, accented and other non-Latin characters from emails.
FONT_DIR = files("phishing_checker") / "fonts"
FONT = "DejaVu"

TEXT = (20, 20, 20)
MUTED = (100, 100, 100)
RULE = (200, 200, 200)
HEADER_FILL = (242, 242, 242)
MARGIN = 12  # mm, left, right and top
BODY = 8.5  # pt
SMALL = 7.5  # pt
WIDTH = 210 - 2 * MARGIN  # A4 width minus margins, mm
LABEL = 44  # label column of field/value tables, mm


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


def _counts(view: dict) -> list[str]:
    if view["status"] == "error":
        return ["–", "–", "–"]
    return [str(len(view["indicators"][level])) for level in INDICATOR_LEVELS]


def _short_status(view: dict) -> str:
    return {"error": "not analyzed", "clean": "clean"}.get(view["status"], "indicators found")


class _Document:
    def __init__(self, generated_at: datetime | None = None):
        from fpdf import FPDF

        stamp = f"{(generated_at or datetime.now()):%Y-%m-%d %H:%M}"

        class _PDF(FPDF):
            def footer(self):
                self.set_y(-10)
                self.set_draw_color(*RULE)
                self.line(self.l_margin, self.get_y() - 1, self.w - self.r_margin, self.get_y() - 1)
                self.set_font(FONT, "", 7)
                self.set_text_color(*MUTED)
                self.cell(0, 4, f"Phishing Email Analysis Report  ·  generated {stamp}", align="L")
                self.set_x(self.l_margin)
                self.cell(0, 4, f"Page {self.page_no()}/{{nb}}", align="R")

        self.generated = stamp
        self.pdf = _PDF(format="A4")
        self.pdf.set_margins(MARGIN, MARGIN, MARGIN)
        self.pdf.set_auto_page_break(auto=True, margin=16)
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
            if ord(char) not in self.supported and char not in " \n":  # line breaks come from the layout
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

    def text(self, value: str, size: float = BODY, bold: bool = False, color: tuple = TEXT) -> None:
        pdf = self.pdf
        pdf.set_font(FONT, "B" if bold else "", size)
        pdf.set_text_color(*color)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(0, size * 0.48, self.safe(value), align="L", new_x="LMARGIN", new_y="NEXT")

    def space(self, height: float = 2) -> None:
        self.pdf.ln(height)

    def rule(self, color: tuple = TEXT, width: float = 0.3) -> None:
        pdf = self.pdf
        pdf.set_draw_color(*color)
        pdf.set_line_width(width)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.set_line_width(0.2)

    # Report title and one line of metadata under it.
    def title(self, summary: str) -> None:
        self.text("Phishing Email Analysis Report", size=13, bold=True)
        self.space(0.8)
        self.text(f"Generated {self.generated}  ·  {summary}", size=SMALL, color=MUTED)
        self.space(1.5)
        self.rule(width=0.5)
        self.space(3)

    # A section heading; starts a new page when too little room is left for any content under it.
    def heading(self, value: str, size: float = 10.5) -> None:
        pdf = self.pdf
        if pdf.get_y() > pdf.h - pdf.b_margin - 30:
            pdf.add_page()
        self.text(value, size=size, bold=True)
        self.space(0.8)
        self.rule()
        self.space(2)

    def label(self, value: str) -> None:
        self.space(1.5)
        self.text(value.upper(), size=SMALL, bold=True, color=MUTED)
        self.space(0.8)

    # A table; with headings=True the first row is the header. Values must already be sanitized.
    def table(self, rows: list[list[str]], col_widths: tuple, bold_first_column: bool = False, headings: bool = True) -> None:
        from fpdf.enums import TableBordersLayout
        from fpdf.fonts import FontFace

        pdf = self.pdf
        pdf.set_font(FONT, "", BODY)
        pdf.set_text_color(*TEXT)
        pdf.set_draw_color(*RULE)
        with pdf.table(
            col_widths=col_widths,
            width=pdf.epw,
            borders_layout=TableBordersLayout.HORIZONTAL_LINES,
            headings_style=FontFace(emphasis="B", color=MUTED, fill_color=HEADER_FILL, size_pt=SMALL),
            line_height=BODY * 0.48,
            padding=(0.6, 1.5),
            text_align="LEFT",
            v_align="TOP",
            first_row_as_headings=headings,
            repeat_headings=1,
        ) as table:
            for index, values in enumerate(rows):
                row = table.row()
                for column, value in enumerate(values):
                    is_heading = headings and index == 0
                    style = FontFace(emphasis="B") if bold_first_column and column == 0 and not is_heading else None
                    row.cell(self.safe(value), style=style)
        self.space(1)

    def output(self) -> bytes:
        return bytes(self.pdf.output())


def _message(doc: _Document, view: dict) -> None:
    doc.heading(view["file"])
    rows = [["Received at", view["received_at"]], ["Result", view["status_text"]]]
    if view["error"]:
        rows.append(["Error", view["error"]])
    if view["limits"]:
        rows.append(["Limits exceeded", "\n".join(view["limits"])])
    doc.table(rows, col_widths=(LABEL, WIDTH - LABEL), bold_first_column=True, headings=False)
    if view["status"] == "error":
        # Nothing was analyzed: an empty indicator list must not read as "clean".
        return

    doc.label("Indicators")
    if view["status"] == "clean":
        doc.text("None: every check passed, the message is clean.")
        doc.space(1)
    else:
        rows = [["Level", "Indicator"]]
        for level in INDICATOR_LEVELS:
            rows += [[level.upper(), item] for item in view["indicators"][level]]
        doc.table(rows, col_widths=(18, WIDTH - 18), bold_first_column=True)

    if view["notes"]:
        doc.label("Notes on the analysis")
        doc.table([[note] for note in view["notes"]], col_widths=(WIDTH,), headings=False)

    if view["artifacts"]:
        doc.label("Artifacts")
        rows = []
        for label, value in view["artifacts"]:
            if isinstance(value, str):
                rows.append([label, value])
            else:
                rows.append([f"{label} ({len(value)})" if value else label, "\n".join(value) if value else "none"])
        doc.table(rows, col_widths=(LABEL, WIDTH - LABEL), bold_first_column=True, headings=False)
    doc.space(3)


def render_pdf_report(result: dict, generated_at: datetime | None = None) -> bytes:
    view = message_view(result)
    doc = _Document(generated_at)
    doc.title(f"1 email  ·  {_short_status(view)}")
    _message(doc, view)
    return doc.output()


def render_pdf_batch_report(
    results: list,
    run_limits: list = None,
    skipped_files: list = None,
    generated_at: datetime | None = None,
) -> bytes:
    view = batch_view(results, run_limits, skipped_files)
    groups = view["groups"]
    doc = _Document(generated_at)
    summary = f"{view['total']} emails  ·  {len(groups['indicators'])} with indicators  ·  {len(groups['clean'])} clean"
    if groups["error"]:
        summary += f"  ·  {len(groups['error'])} not analyzed"
    doc.title(summary)

    doc.heading("Summary")
    rows = [["File", "Result", "Hard", "Medium", "Soft"]]
    rows += [[message["file"], _short_status(message), *_counts(message)] for message in view["messages"]]
    doc.table(rows, col_widths=(WIDTH - 84, 39, 15, 15, 15))

    if view["run_limits"]:
        doc.label("Limits exceeded for this run")
        lines = list(view["run_limits"])
        if view["skipped_files"]:
            lines.append("Files not analyzed: " + ", ".join(view["skipped_files"]))
            if view["more_skipped"]:
                lines[-1] += f" and {view['more_skipped']} more"
        doc.table([[line] for line in lines], col_widths=(WIDTH,), headings=False)
    doc.space(3)

    for message in view["messages"]:
        _message(doc, message)
    return doc.output()
