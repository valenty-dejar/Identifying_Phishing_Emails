import os
import stat
from datetime import datetime

import pytest

import phishing_checker.cli as main
from conftest import PROJECT_ROOT
from phishing_checker.analysis import analyze_email
from phishing_checker.parser import parse_email
from phishing_checker.pdf_report import _Document, render_pdf_batch_report, render_pdf_report

NOW = datetime(2026, 11, 26, 15, 30, 0)


def _mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _result(name: str) -> dict:
    result = analyze_email(parse_email((PROJECT_ROOT / name).read_bytes()))
    result["file"] = name
    return result


# --- Report file names ---

def test_default_report_name_has_date_and_time(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    assert main.report_paths(None, pdf=False, now=NOW) == (main.Path("phishing_report_20261126-153000.txt"), None)
    assert main.report_paths(None, pdf=True, now=NOW)[1] == main.Path("phishing_report_20261126-153000.pdf")


def test_default_report_name_never_reuses_an_existing_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "phishing_report_20261126-153000.txt").write_text("old")
    (tmp_path / "phishing_report_20261126-153000-2.pdf").write_text("old")

    assert main.report_paths(None, pdf=False, now=NOW)[0].name == "phishing_report_20261126-153000-2.txt"
    assert main.report_paths(None, pdf=True, now=NOW)[0].name == "phishing_report_20261126-153000-3.txt"


@pytest.mark.parametrize("output", ["case", "case.txt", "case.pdf"])
def test_output_name_gives_text_and_pdf_pair(output):
    assert main.report_paths(output, pdf=True) == (main.Path("case.txt"), main.Path("case.pdf"))


# --- Writing report files ---

def test_report_file_is_readable_only_by_its_owner(tmp_path):
    path = tmp_path / "r.txt"

    main.write_report_file(path, b"report")

    assert path.read_bytes() == b"report"
    assert _mode(path) == 0o600


def test_existing_report_is_not_replaced_without_overwrite(tmp_path):
    path = tmp_path / "r.txt"
    path.write_text("keep")

    with pytest.raises(FileExistsError):
        main.write_report_file(path, b"new")
    assert path.read_text() == "keep"


def test_overwrite_replaces_the_file_and_resets_its_mode(tmp_path):
    path = tmp_path / "r.txt"
    path.write_text("old")
    path.chmod(0o644)

    main.write_report_file(path, b"new", overwrite=True)

    assert path.read_bytes() == b"new"
    assert _mode(path) == 0o600


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="symbolic links are not followed only where O_NOFOLLOW exists")
@pytest.mark.parametrize("overwrite", [False, True])
def test_report_is_never_written_through_a_symbolic_link(tmp_path, overwrite):
    target = tmp_path / "victim.txt"
    target.write_text("untouched")
    link = tmp_path / "r.txt"
    link.symlink_to(target)

    with pytest.raises(OSError):
        main.write_report_file(link, b"report", overwrite=overwrite)
    assert target.read_text() == "untouched"


# --- Command line ---

def test_cli_refuses_to_replace_a_report_without_force(tmp_path, capsys):
    output = tmp_path / "r.txt"
    output.write_text("keep")

    code = main.main([str(PROJECT_ROOT / "sample.eml"), "--output", str(output)])

    assert code == 2
    assert output.read_text() == "keep"
    assert "already exists; use --force" in capsys.readouterr().err


def test_cli_force_replaces_the_report(tmp_path):
    output = tmp_path / "r.txt"
    output.write_text("old")

    code = main.main([str(PROJECT_ROOT / "sample.eml"), "--output", str(output), "--force"])

    assert code == 0
    assert output.read_text(encoding="utf-8").startswith("File: sample.eml")
    assert _mode(output) == 0o600


def test_cli_does_not_write_the_text_report_when_the_pdf_name_is_taken(tmp_path):
    (tmp_path / "r.pdf").write_text("keep")

    code = main.main([str(PROJECT_ROOT / "sample.eml"), "--pdf", "--output", str(tmp_path / "r")])

    assert code == 2
    assert not (tmp_path / "r.txt").exists()
    assert (tmp_path / "r.pdf").read_text() == "keep"


def test_cli_writes_pdf_only_when_asked(tmp_path, capsys):
    main.main([str(PROJECT_ROOT / "sample.eml"), "--output", str(tmp_path / "plain")])
    main.main([str(PROJECT_ROOT / "sample.eml"), "--pdf", "--output", str(tmp_path / "both")])

    assert sorted(path.name for path in tmp_path.iterdir()) == ["both.pdf", "both.txt", "plain.txt"]
    assert (tmp_path / "both.pdf").read_bytes().startswith(b"%PDF-")
    assert _mode(tmp_path / "both.pdf") == 0o600
    assert "Report written to: " + str(tmp_path / "both.pdf") in capsys.readouterr().out


def test_cli_default_name_is_written_in_the_current_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    main.main([str(PROJECT_ROOT / "sample.eml")])

    names = [path.name for path in tmp_path.iterdir()]
    assert len(names) == 1 and names[0].startswith("phishing_report_") and names[0].endswith(".txt")


# --- PDF content ---

def test_pdf_reports_render_every_kind_of_result():
    error = main.error_result("big.eml", "the file is larger than the size limit")

    single = render_pdf_report(_result("sample.eml"))
    batch = render_pdf_batch_report([_result("sample.eml"), _result("sample_clean.eml"), error])

    for pdf in (single, batch):
        assert pdf.startswith(b"%PDF-")
        assert b"/URI" not in pdf  # no clickable links


def test_pdf_shows_characters_missing_from_the_font_as_escapes():
    doc = _Document()

    assert doc.safe("Срочно bönk 中文") == "Срочно bönk \\u4e2d\\u6587"


def test_pdf_renders_a_message_with_hundreds_of_links():
    # Each listed artifact is its own table row: one cell with every link would be taller than a page.
    html = "".join(f'<a href="https://site{i}.example/p">link {i}</a><br>' for i in range(300))
    raw = f"From: a@shop.example\nSubject: t\nContent-Type: text/html\n\n{html}\n"

    assert render_pdf_report(analyze_email(parse_email(raw))).startswith(b"%PDF-")


def test_pdf_header_carries_the_generation_time():
    assert _Document(generated_at=NOW).generated == "2026-11-26 15:30"
    assert render_pdf_report(_result("sample.eml"), generated_at=NOW).startswith(b"%PDF-")


def test_pdf_renders_hostile_values_without_errors():
    result = {
        "file": "x\u202egpj.exe\n- File: forged.eml",
        "status": "indicators",
        "signals": [{"technique": "T1566.002", "check": "Link check", "message": "URL points to a raw IP address", "indicator": "http://10.0.0.1/" + "a" * 2000, "kind": "url"}],
        "artifacts": {"subject": "中文 \x1b[2J", "urls": ["https://例子.中国/"], "attachments": ["a\u202eb"]},
    }

    assert render_pdf_report(result).startswith(b"%PDF-")
