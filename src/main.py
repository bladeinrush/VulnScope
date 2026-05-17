# Entry point for VulnScope. Handles argument parsing, orchestrates the scan via WebSecScanner


import argparse
import sys

from colorama import Fore, Style, init

from src.scanner  import WebSecScanner
from src.reporter import save_json_report, save_text_report, save_html_report
from src.utils    import normalize_url, calculate_risk_score

# autoreset=True means colour codes reset automatically after each print, so we do not need to manually append Style.RESET_ALL everywhere.
init(autoreset=True)


def print_banner():
    """Print the tool header to the terminal."""
    print(Fore.CYAN + "=" * 50)
    print(Fore.CYAN + "VulnScope - Security Scanner")
    print(Fore.CYAN + "=" * 50)


def print_findings(findings: list):
    """
    Print each finding to the terminal with colour-coded severity.

    """
    for item in findings:
        severity = item["severity"].lower()
        message  = item["message"]

        if severity == "high":
            color = Fore.RED
        elif severity == "medium":
            color = Fore.YELLOW
        elif severity == "low":
            color = Fore.MAGENTA
        else:
            color = Fore.GREEN

        print(color + f"[{severity.upper()}] {message}" + Style.RESET_ALL)


def get_risk_color(overall_risk: str):
    """Return the appropriate colorama colour for a given risk label."""
    if overall_risk == "Critical":
        return Fore.RED
    if overall_risk == "High":
        return Fore.LIGHTRED_EX
    if overall_risk == "Medium":
        return Fore.YELLOW
    if overall_risk == "Low":
        return Fore.GREEN
    return Fore.CYAN


def main():
    # --- Argument parsing ---
    parser = argparse.ArgumentParser(
        description="VulnScope — Basic Web Security Misconfiguration Scanner",
        epilog="Example: python -m src.main https://example.com"
    )
    parser.add_argument(
        "url",
        help="Target URL to scan (e.g. https://example.com)"
    )
    args = parser.parse_args()

    # Normalise the URL — adds https:// if no scheme is provided
    target_url = normalize_url(args.url)

    print_banner()
    print(f"Scanning target: {target_url}\n")

    try:
        # Instantiate the scanner and run all check modules
        scanner  = WebSecScanner(target_url)
        findings = scanner.run_scan()

        # Display colour-coded findings in the terminal
        print_findings(findings)

        # Calculate and display the overall risk summary
        risk_summary = calculate_risk_score(findings)
        risk_color   = get_risk_color(risk_summary["overall_risk"])

        print("\nRisk Summary:")
        print(f"Total Score : {risk_summary['total_score']}")
        print(risk_color + f"Overall Risk: {risk_summary['overall_risk']}" + Style.RESET_ALL)
        print(
            "Severity Counts: "
            f"INFO={risk_summary['severity_counts']['info']}, "
            f"LOW={risk_summary['severity_counts']['low']}, "
            f"MEDIUM={risk_summary['severity_counts']['medium']}, "
            f"HIGH={risk_summary['severity_counts']['high']}"
        )

        # Save reports in all three formats
        json_report = save_json_report(target_url, findings)
        text_report = save_text_report(target_url, findings)
        html_report = save_html_report(target_url, findings)

        print(f"\nReports saved:")
        print(f"- JSON: {json_report}")
        print(f"- TEXT: {text_report}")
        print(f"- HTML: {html_report}")

    except Exception as exc:
        # Catch-all: surface any unexpected error with a clean message
        # rather than a raw Python traceback
        print(Fore.RED + f"Error: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
