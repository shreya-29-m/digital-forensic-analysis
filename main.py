import argparse
from datetime import datetime
from log_extractor import extract_windows_logs
from forensic_tool import (
    generate_timeline,
    generate_evidence_table,
    detect_attack_patterns,
    reconstruct_attack,
    generate_html_report,
    export_json_report,
)
from attack_simulator import simulate_attack


def _parse_date(date_str, end_of_day=False):
    dt = datetime.strptime(date_str, "%Y-%m-%d")
    if end_of_day:
        dt = dt.replace(hour=23, minute=59, second=59)
    return dt


def parse_args():
    parser = argparse.ArgumentParser(
        description="Digital Forensic Analysis Tool for Windows Security Event Logs."
    )
    parser.add_argument(
        "--mode",
        choices=("demo", "live"),
        help="Run with simulated attack data (demo) or real Windows Security logs (live).",
    )
    parser.add_argument("--start", help="Start date for live mode (YYYY-MM-DD).")
    parser.add_argument("--end", help="End date for live mode (YYYY-MM-DD).")
    parser.add_argument(
        "--output",
        default="forensic_report.html",
        help="Output path for the HTML forensic report (default: forensic_report.html).",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        help="Optional output path to export structured findings as JSON.",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    print("=" * 50)
    print("    DIGITAL FORENSIC ANALYSIS TOOL")
    print("=" * 50)

    mode = args.mode
    if not mode:
        mode = input("\nChoose mode (live / demo): ").strip().lower()

    if mode not in ("demo", "live"):
        print(f"\nInvalid mode '{mode}'. Please enter 'demo' or 'live'.")
        return

    logs = []
    integrity_results = []
    tampered = False

    # ── DEMO MODE ──────────────────────────────────────────────────────────────
    if mode == "demo":
        logs = simulate_attack()
        print("\n[Demo] Simulated attack logs loaded.")

    # ── LIVE MODE ──────────────────────────────────────────────────────────────
    else:
        print("\n--- LOG EXTRACTION ---")
        start_input = args.start if args.start is not None else (
            input("Enter Start Date (YYYY-MM-DD) or press Enter for all: ").strip()
            if not args.mode else ""
        )
        end_input = args.end if args.end is not None else (
            input("Enter End Date   (YYYY-MM-DD) or press Enter for all: ").strip()
            if not args.mode else ""
        )

        start = None
        end = None
        try:
            if start_input:
                start = _parse_date(start_input)
            if end_input:
                end = _parse_date(end_input, end_of_day=True)
        except ValueError:
            print("\nInvalid date format. Please use YYYY-MM-DD.")
            return

        logs = extract_windows_logs(start, end)

        if not logs:
            print("\nNo relevant logs found for the given date range.")
            return

    # ── ANALYSIS ───────────────────────────────────────────────────────────────
    logs = sorted(logs, key=lambda x: x["time"])
    generate_timeline(logs)
    generate_evidence_table(logs)
    attack = detect_attack_patterns(logs)
    generate_html_report(
        logs,
        integrity_results=integrity_results,
        tampered=tampered,
        output_path=args.output,
    )

    if args.json_output:
        export_json_report(
            logs,
            output_path=args.json_output,
            integrity_results=integrity_results,
            tampered=tampered,
        )

    if attack:
        reconstruct_attack(logs)

    # ── SUMMARY ────────────────────────────────────────────────────────────────
    print("\n" + "=" * 50)
    print("FINAL SUMMARY")
    print("=" * 50)

    if attack:
        print("  Threat detected in system logs")
    else:
        print("  System appears normal — no attack patterns found")

    print(f"\nForensic Report -> {args.output}")
    if args.json_output:
        print(f"JSON Export     -> {args.json_output}")


if __name__ == "__main__":
    main()
