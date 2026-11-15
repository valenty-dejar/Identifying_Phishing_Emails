from phishing_checker.dependencies import argparse, Path
from phishing_checker.parser import parse_email
from phishing_checker.scoring import score_email
from phishing_checker.report import render_batch_report, render_report

def read_email_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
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

def analyze_email_file(path: str, threshold: int = 50):
    raw_email = read_email_file(path)
    parsed = parse_email(raw_email)
    result = score_email(parsed, threshold=threshold)
    result["file"] = Path(path).name
    result["received_at"] = parsed.get("date")
    return result

# CLI entry point for analyzing one or many email files from the terminal.
def main() -> None:
    parser = argparse.ArgumentParser(description="Check one or many email files for phishing indicators.")
    parser.add_argument("paths", nargs="+", help="One or more .eml files or directories with .eml files")
    parser.add_argument("--threshold", type=int, default=50, help="Score threshold for phishing verdict")
    parser.add_argument("--output", default="phishing_report.txt", help="Path to the output text file")
    args = parser.parse_args()

    files = collect_email_files(args.paths)
    results = [analyze_email_file(str(path), threshold=args.threshold) for path in files]

    if len(results) == 1:
        report_text = render_report(results[0])
    else:
        report_text = render_batch_report(results)

    output_path = Path(args.output)
    output_path.write_text(report_text, encoding="utf-8")
    print(f"Report written to: {output_path}")


if __name__ == "__main__":
    main()
