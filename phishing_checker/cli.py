import argparse
import errno
import math
import os
import sys
from datetime import datetime
from pathlib import Path

from phishing_checker.analysis import analyze_email, vt_candidates
from phishing_checker.limits import DEFAULT_LIMITS, MB, AnalysisLimits, describe_limit, limit_exceeded
from phishing_checker.parser import parse_email
from phishing_checker.report import render_batch_report, render_report, sanitize
from phishing_checker.reputation import configure_virustotal

# Raw bytes: each MIME part is decoded with its own declared charset by the parser.
def read_email_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def collect_email_files(paths):
    collected = []
    seen = set()

    def walk_directory(directory: Path):
        for child in sorted(directory.iterdir(), key=lambda p: p.name):
            if child.is_dir():
                walk_directory(child)
            elif child.is_file() and child.suffix.lower() == ".eml":
                resolved = child.resolve()
                if str(resolved) not in seen:
                    collected.append(child)
                    seen.add(str(resolved))

    for raw_path in paths:
        path = Path(raw_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")

        if path.is_dir():
            walk_directory(path)
        elif path.is_file():
            resolved = path.resolve()
            if str(resolved) not in seen:
                collected.append(path)
                seen.add(str(resolved))

    if not collected:
        raise ValueError("No .eml files found in the provided paths.")

    return collected

# Analyze at most limits.max_files files; returns (files to analyze, run limit records, skipped names).
def limit_files(files, limits: AnalysisLimits = DEFAULT_LIMITS):
    if len(files) <= limits.max_files:
        return files, [], []
    record = limit_exceeded(
        "max_files", len(files), limits.max_files, f"only the first {limits.max_files} files were analyzed",
    )
    return files[:limits.max_files], [record], [Path(path).name for path in files[limits.max_files:]]

# Result for a file that was not analyzed (too large, or the analysis raised an error).
def error_result(path: str, message: str, limits_exceeded=None) -> dict:
    return {
        "file": Path(path).name,
        "received_at": None,
        "status": "error",
        "error": message,
        "signal_summary": {"hard": [], "medium": [], "soft": [], "note": []},
        "signals": [],
        "artifacts": {},
        "limits_exceeded": list(limits_exceeded or []),
    }

# Read and parse one file. Returns (parsed, None) or (None, error result).
# The size is checked before reading, so an oversized file is never loaded into memory.
def load_email(path: str, limits: AnalysisLimits = DEFAULT_LIMITS):
    try:
        size = os.path.getsize(path)
    except OSError:
        size = None
    if size is not None and size > limits.max_file_size:
        record = limit_exceeded("max_file_size", size, limits.max_file_size, "the file was not analyzed")
        return None, error_result(path, "the file is larger than the size limit", [record])
    try:
        return parse_email(read_email_file(path), limits), None
    except Exception as exc:  # one broken file must not stop the whole batch
        return None, error_result(path, f"analysis failed: {type(exc).__name__}: {exc}")

def analyze_parsed(path: str, parsed: dict, offline: bool = False, limits: AnalysisLimits = DEFAULT_LIMITS) -> dict:
    try:
        result = analyze_email(parsed, external_checks=not offline, limits=limits)
    except Exception as exc:  # one broken file must not stop the whole batch
        return error_result(path, f"analysis failed: {type(exc).__name__}: {exc}")
    result["file"] = Path(path).name
    result["received_at"] = parsed.get("date")
    return result

def analyze_email_file(path: str, offline: bool = False, limits: AnalysisLimits = DEFAULT_LIMITS):
    parsed, error = load_email(path, limits)
    if error:
        return error
    return analyze_parsed(path, parsed, offline=offline, limits=limits)

# Unique VirusTotal domains of the run and the approximate time --vt-wait needs for them.
def estimate_vt_wait(parsed_emails, limits: AnalysisLimits = DEFAULT_LIMITS):
    domains = set()
    for parsed in parsed_emails:
        candidates = vt_candidates(parsed, limits)[:limits.max_vt_domains_per_email]
        domains.update(domain for _, domain in candidates)
    seconds = max(0, len(domains) - 1) * 60.0 / max(1, limits.vt_requests_per_minute)
    return len(domains), seconds

# Warnings printed to the terminal, so exceeded limits are noticed even if the report is not opened.
def terminal_warnings(results, run_limits=None, skipped_files=None) -> list:
    lines = []
    for record in run_limits or []:
        lines.append(f"Warning: {sanitize(describe_limit(record), limit=None)}")
        if skipped_files:
            lines.append(f"  {len(skipped_files)} file(s) were not analyzed; see the report for the list.")

    limited = [item for item in results if item.get("limits_exceeded")]
    if limited:
        lines.append(f"Warning: limits exceeded in {len(limited)} of {len(results)} file(s):")
        for item in limited:
            for record in item["limits_exceeded"]:
                lines.append(f"  - {sanitize(item.get('file'))}: {sanitize(describe_limit(record), limit=None)}")

    failed = [item for item in results if item.get("status") == "error" and not item.get("limits_exceeded")]
    if failed:
        lines.append(f"Warning: {len(failed)} file(s) could not be analyzed:")
        for item in failed:
            lines.append(f"  - {sanitize(item.get('file'))}: {sanitize(item.get('error'))}")
    return lines

def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number

def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number

# Report paths: (text path, PDF path or None).
# Without --output the name carries the date and time, so runs never collide:
# phishing_report_20261126-153000.txt (a counter is added if that name is taken).
# --output report, report.txt or report.pdf all give report.txt and report.pdf.
def report_paths(output: str | None, pdf: bool, now: datetime | None = None) -> tuple[Path, Path | None]:
    if output:
        text_path = Path(output)
        if text_path.suffix.lower() == ".pdf" or not text_path.suffix:
            text_path = text_path.with_suffix(".txt")
    else:
        stem = f"phishing_report_{(now or datetime.now()):%Y%m%d-%H%M%S}"
        text_path = Path(f"{stem}.txt")
        counter = 2
        while text_path.exists() or (pdf and text_path.with_suffix(".pdf").exists()):
            text_path = Path(f"{stem}-{counter}.txt")
            counter += 1
    return text_path, text_path.with_suffix(".pdf") if pdf else None


# Write a report readable only by its owner (0600). An existing file is replaced only with
# overwrite=True, and a symbolic link is never followed, so a link planted in a shared folder
# cannot redirect the report to another file.
def write_report_file(path: Path, data: bytes, overwrite: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_TRUNC if overwrite else os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        if hasattr(os, "fchmod"):
            os.fchmod(handle.fileno(), 0o600)  # a replaced file keeps its old mode otherwise
        handle.write(data)


def _write_error(path: Path, exc: OSError) -> str:
    if isinstance(exc, FileExistsError):
        return f"{path} already exists; use --force to replace it or choose another --output"
    if exc.errno == errno.ELOOP:
        return f"{path} is a symbolic link; the report is not written through links"
    return f"cannot write the report to {path}: {exc.strerror or exc}"


def build_limits(args) -> AnalysisLimits:
    return AnalysisLimits(
        max_files=args.max_files,
        max_file_size=int(args.max_size * MB),
        max_text_part_size=int(args.max_text_part_size * MB),
        max_urls=args.max_urls,
        max_url_length=args.max_url_length,
        max_mime_parts=args.max_mime_parts,
        max_vt_domains_per_email=args.max_vt_domains,
        max_external_seconds=args.max_external_seconds,
        vt_max_requests=args.vt_max_requests,
        vt_requests_per_minute=args.vt_rpm,
        vt_wait=args.vt_wait,
    )

# CLI entry point for analyzing one or many email files from the terminal.
# Returns the process exit code: 0 on success, 2 when the input or output path cannot be used.
def main(argv=None) -> int:
    defaults = DEFAULT_LIMITS
    parser = argparse.ArgumentParser(
        prog="phishing-check",
        description="Check one or many email files for phishing indicators.",
    )
    parser.add_argument("paths", nargs="+", help="One or more .eml files or directories with .eml files")
    parser.add_argument(
        "--output",
        help="Report file name (default: phishing_report_<date>-<time>.txt in the current folder)",
    )
    parser.add_argument("--pdf", action="store_true", help="Also write the report as a PDF next to the text file")
    parser.add_argument("--force", action="store_true", help="Replace report files that already exist")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Local checks only: no external reputation services",
    )
    limits_group = parser.add_argument_group("limits")
    limits_group.add_argument("--max-files", type=_positive_int, default=defaults.max_files,
                              help=f"Files analyzed per run (default {defaults.max_files})")
    limits_group.add_argument("--max-size", type=_positive_float, default=defaults.max_file_size / MB,
                              help=f"Largest .eml file in MB (default {defaults.max_file_size // MB})")
    limits_group.add_argument("--max-text-part-size", type=_positive_float, default=defaults.max_text_part_size / MB,
                              help=f"Text analyzed per text/plain or text/html part in MB (default {defaults.max_text_part_size // MB})")
    limits_group.add_argument("--max-urls", type=_positive_int, default=defaults.max_urls,
                              help=f"Links checked per message (default {defaults.max_urls})")
    limits_group.add_argument("--max-url-length", type=_positive_int, default=defaults.max_url_length,
                              help=f"Longest link analyzed, in characters (default {defaults.max_url_length})")
    limits_group.add_argument("--max-mime-parts", type=_positive_int, default=defaults.max_mime_parts,
                              help=f"MIME parts analyzed per message (default {defaults.max_mime_parts})")
    limits_group.add_argument("--max-vt-domains", type=_positive_int, default=defaults.max_vt_domains_per_email,
                              help=f"VirusTotal domain lookups per message (default {defaults.max_vt_domains_per_email})")
    limits_group.add_argument("--max-external-seconds", type=_positive_float, default=defaults.max_external_seconds,
                              help=f"Time for external lookups per message, in seconds (default {defaults.max_external_seconds:g})")
    limits_group.add_argument("--vt-max-requests", type=_positive_int, default=defaults.vt_max_requests,
                              help=f"VirusTotal requests per run without --vt-wait (default {defaults.vt_max_requests})")
    limits_group.add_argument("--vt-wait", action="store_true",
                              help="Check every domain in VirusTotal, waiting between requests to respect --vt-rpm")
    limits_group.add_argument("--vt-rpm", type=_positive_int, default=defaults.vt_requests_per_minute,
                              help=f"VirusTotal requests per minute allowed by your API key (default {defaults.vt_requests_per_minute})")
    args = parser.parse_args(argv)
    limits = build_limits(args)

    try:
        found = collect_email_files(args.paths)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    files, run_limits, skipped_files = limit_files(found, limits)
    configure_virustotal(limits.vt_max_requests, limits.vt_wait, limits.vt_requests_per_minute)

    loaded = [(str(path), *load_email(str(path), limits)) for path in files]

    if limits.vt_wait and not args.offline and os.getenv("VT_API_KEY"):
        count, seconds = estimate_vt_wait([parsed for _, parsed, _ in loaded if parsed], limits)
        print(f"VirusTotal: {count} domain(s) to check, about {math.ceil(seconds / 60)} min (--vt-wait)",
              file=sys.stderr)

    results = [
        error or analyze_parsed(path, parsed, offline=args.offline, limits=limits)
        for path, parsed, error in loaded
    ]

    single = len(results) == 1 and not run_limits
    reports = []
    started = datetime.now()
    text_path, pdf_path = report_paths(args.output, args.pdf, started)
    if single:
        reports.append((text_path, render_report(results[0]).encode("utf-8")))
    else:
        reports.append((text_path, render_batch_report(results, run_limits, skipped_files).encode("utf-8")))
    if pdf_path:
        from phishing_checker.pdf_report import render_pdf_batch_report, render_pdf_report

        if single:
            pdf = render_pdf_report(results[0], generated_at=started)
        else:
            pdf = render_pdf_batch_report(results, run_limits, skipped_files, generated_at=started)
        reports.append((pdf_path, pdf))

    if not args.force:
        taken = [path for path, _ in reports if os.path.lexists(path)]
        if taken:
            for path in taken:
                print(f"Error: {_write_error(path, FileExistsError())}", file=sys.stderr)
            return 2
    for path, data in reports:
        try:
            write_report_file(path, data, overwrite=args.force)
        except OSError as exc:
            print(f"Error: {_write_error(path, exc)}", file=sys.stderr)
            return 2
        print(f"Report written to: {path}", flush=True)
    for line in terminal_warnings(results, run_limits, skipped_files):
        print(line, file=sys.stderr)
    return 0
