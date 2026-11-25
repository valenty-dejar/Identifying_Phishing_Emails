import argparse
import math
import os
import sys
from pathlib import Path

from phishing_checker.dns_checks import enrich_dns_metadata
from phishing_checker.limits import DEFAULT_LIMITS, MB, AnalysisLimits, describe_limit, limit_exceeded
from phishing_checker.parser import parse_email
from phishing_checker.report import render_batch_report, render_report, sanitize
from phishing_checker.reputation import configure_virustotal
from phishing_checker.scoring import score_email, vt_candidates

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

# Python versions that still receive security fixes (the email parser handles untrusted input).
RECOMMENDED_PYTHON = (3, 12)

def warn_if_outdated_python() -> None:
    if sys.version_info[:2] < RECOMMENDED_PYTHON:
        current = ".".join(str(part) for part in sys.version_info[:3])
        wanted = ".".join(str(part) for part in RECOMMENDED_PYTHON)
        print(
            f"Warning: Python {current} is outdated and may not receive security fixes; "
            f"use Python {wanted} or newer.",
            file=sys.stderr,
        )

# Result for a file that was not analyzed (too large, or the analysis raised an error).
def error_result(path: str, message: str, limits_exceeded=None) -> dict:
    return {
        "file": Path(path).name,
        "received_at": None,
        "verdict": "error",
        "error": message,
        "reasons": [],
        "signal_summary": {"hard": [], "medium": [], "soft": []},
        "signals": [],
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

def score_parsed(path: str, parsed: dict, offline: bool = False, limits: AnalysisLimits = DEFAULT_LIMITS) -> dict:
    try:
        enrich_dns_metadata(parsed, offline=offline)
        result = score_email(parsed, external_checks=not offline, limits=limits)
    except Exception as exc:  # one broken file must not stop the whole batch
        return error_result(path, f"analysis failed: {type(exc).__name__}: {exc}")
    result["file"] = Path(path).name
    result["received_at"] = parsed.get("date")
    return result

def analyze_email_file(path: str, offline: bool = False, limits: AnalysisLimits = DEFAULT_LIMITS):
    parsed, error = load_email(path, limits)
    if error:
        return error
    return score_parsed(path, parsed, offline=offline, limits=limits)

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

    failed = [item for item in results if item.get("verdict") == "error" and not item.get("limits_exceeded")]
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
    parser = argparse.ArgumentParser(description="Check one or many email files for phishing indicators.")
    parser.add_argument("paths", nargs="+", help="One or more .eml files or directories with .eml files")
    parser.add_argument("--output", default="phishing_report.txt", help="Path to the output text file")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Local checks only: no DNS queries and no external reputation services",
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
    warn_if_outdated_python()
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
        error or score_parsed(path, parsed, offline=args.offline, limits=limits)
        for path, parsed, error in loaded
    ]

    if len(results) == 1 and not run_limits:
        report_text = render_report(results[0])
    else:
        report_text = render_batch_report(results, run_limits, skipped_files)

    output_path = Path(args.output)
    try:
        output_path.write_text(report_text, encoding="utf-8")
    except OSError as exc:
        print(f"Error: cannot write the report to {output_path}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    print(f"Report written to: {output_path}", flush=True)
    for line in terminal_warnings(results, run_limits, skipped_files):
        print(line, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
