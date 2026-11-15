def risk_level_from_verdict(verdict: str) -> str:
    mapping = {
        "phishing": "High",
        "suspicious": "Medium",
        "clean": "Low",
    }
    return mapping.get(str(verdict).lower(), "Unknown")


# Render a human-readable summary of the scoring result for CLI output.
def render_report(result: dict) -> str:
    lines = [
        f"File: {result.get('file', 'unknown')}",
        f"Received at: {result.get('received_at') or result.get('date') or 'unknown'}",
        f"Verdict: {result.get('verdict', 'unknown')}",
        f"Risk level: {risk_level_from_verdict(result.get('verdict', 'unknown'))}",
        "",
        "Severity summary:",
    ]

    signal_summary = result.get("signal_summary", {})
    for level in ("hard", "medium", "soft"):
        label = level.capitalize()
        items = signal_summary.get(level, [])
        lines.append(f"{label} signals:")
        if not items:
            lines.append("- None")
        else:
            for item in items:
                lines.append(f"- {item}")

    lines.append("")
    lines.append("Findings:")

    reasons = result.get("reasons", [])
    if not reasons:
        lines.append("- No phishing indicators detected.")
    else:
        for reason in reasons:
            lines.append(f"- {reason}")

    return "\n".join(lines)

# Render a consolidated report for multiple email files in one batch run.
def render_batch_report(results: list[dict]) -> str:
    total = len(results)
    counts = {"phishing": 0, "suspicious": 0, "clean": 0}
    for item in results:
        verdict = str(item.get("verdict", "unknown")).lower()
        if verdict in counts:
            counts[verdict] += 1

    lines = [
        "Phishing Email Analysis Report",
        "=" * 32,
        f"Total emails processed: {total}",
        f"phishing: {counts['phishing']}",
        f"suspicious: {counts['suspicious']}",
        f"clean: {counts['clean']}",
        "",
        "Detailed results:",
    ]

    for item in results:
        file_name = item.get("file", "unknown")
        received_at = item.get("received_at") or item.get("date") or "unknown"
        lines.append(f"- File: {file_name}")
        lines.append(f"  Received at: {received_at}")
        lines.append(f"  Verdict: {item.get('verdict', 'unknown')}")
        lines.append(f"  Risk level: {risk_level_from_verdict(item.get('verdict', 'unknown'))}")

        signal_summary = item.get("signal_summary", {})
        for level in ("hard", "medium", "soft"):
            details = signal_summary.get(level, [])
            if details:
                lines.append(f"  {level.capitalize()} signals:")
                for entry in details:
                    lines.append(f"    - {entry}")

        reasons = item.get("reasons", [])
        if not reasons:
            lines.append("  Findings: - No phishing indicators detected.")
        else:
            lines.append("  Findings:")
            for reason in reasons:
                lines.append(f"    - {reason}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
