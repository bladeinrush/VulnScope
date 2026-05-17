# Generates scan reports in three formats: JSON, plain text, and HTML.
# Each report is saved to the REPORTS_DIR with a timestamp in the filename so that consecutive scans never overwrite previous results.

import json
import os
from datetime import datetime

from src.settings import REPORTS_DIR
from src.utils    import calculate_risk_score, html_escape


def save_json_report(target: str, findings: list) -> str:
    """
    Save a JSON report containing the target URL,timestamp, risk summary, and the full findings list.

    """
    os.makedirs(REPORTS_DIR, exist_ok=True)

    filename  = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    file_path = os.path.join(REPORTS_DIR, filename)

    risk_summary = calculate_risk_score(findings)

    report_data = {
        "target":       target,
        "timestamp":    datetime.now().isoformat(),
        "risk_summary": risk_summary,
        "findings":     findings
    }

    with open(file_path, "w", encoding="utf-8") as report_file:
        json.dump(report_data, report_file, indent=4)

    return file_path


def save_text_report(target: str, findings: list) -> str:
    """
    Save a plain text report.Includes the risk summary and a condensed list of findings
    with severity labels and recommendations.

    """
    os.makedirs(REPORTS_DIR, exist_ok=True)

    filename  = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    file_path = os.path.join(REPORTS_DIR, filename)

    risk_summary = calculate_risk_score(findings)

    with open(file_path, "w", encoding="utf-8") as report_file:
        report_file.write(f"Target: {target}\n")
        report_file.write(f"Timestamp: {datetime.now().isoformat()}\n\n")

        report_file.write("Risk Summary:\n")
        report_file.write(f"- Total Score: {risk_summary['total_score']}\n")
        report_file.write(f"- Overall Risk: {risk_summary['overall_risk']}\n")
        report_file.write(
            f"- Severity Counts: "
            f"INFO={risk_summary['severity_counts']['info']}, "
            f"LOW={risk_summary['severity_counts']['low']}, "
            f"MEDIUM={risk_summary['severity_counts']['medium']}, "
            f"HIGH={risk_summary['severity_counts']['high']}\n\n"
        )

        report_file.write("Findings:\n")
        for item in findings:
            report_file.write(f"- [{item['severity'].upper()}] {item['message']}\n")
            report_file.write(f"  Recommendation: {item.get('recommendation', 'N/A')}\n")

    return file_path


def save_html_report(target: str, findings: list) -> str:
    """
    Save a styled HTML report suitable for presentation or screenshots.
    
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)

    filename  = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    file_path = os.path.join(REPORTS_DIR, filename)

    risk_summary = calculate_risk_score(findings)

    # Build one <tr> per finding, colour-coded by severity via CSS class
    rows = []
    for item in findings:
        severity       = html_escape(item.get("severity",       "info")).lower()
        message        = html_escape(item.get("message",        ""))
        recommendation = html_escape(item.get("recommendation", "N/A"))
        name           = html_escape(item.get("name",           ""))
        item_type      = html_escape(item.get("type",           ""))

        rows.append(f"""
        <tr class="sev-{severity}">
            <td>{item_type}</td>
            <td>{name}</td>
            <td>{severity.upper()}</td>
            <td>{message}</td>
            <td>{recommendation}</td>
        </tr>
        """)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>VulnScope Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 30px;
            background: #f7f7f7;
            color: #222;
        }}
        h1, h2 {{ margin-bottom: 10px; }}
        .card {{
            background: white;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }}
        table {{ width: 100%; border-collapse: collapse; background: white; }}
        th, td {{ border: 1px solid #ddd; padding: 10px; text-align: left; vertical-align: top; }}
        th {{ background: #222; color: white; }}
        /* Row colour coding matches terminal severity colours */
        .sev-info td   {{ background: #eef7ff; }}
        .sev-low td    {{ background: #f8f3ff; }}
        .sev-medium td {{ background: #fff8e6; }}
        .sev-high td   {{ background: #ffecec; }}
    </style>
</head>
<body>
    <div class="card">
        <h1>VulnScope Report</h1>
        <p><strong>Target:</strong> {html_escape(target)}</p>
        <p><strong>Timestamp:</strong> {html_escape(datetime.now().isoformat())}</p>
    </div>

    <div class="card">
        <h2>Risk Summary</h2>
        <p><strong>Total Score:</strong> {risk_summary['total_score']}</p>
        <p><strong>Overall Risk:</strong> {html_escape(risk_summary['overall_risk'])}</p>
        <p>
            <strong>Severity Counts:</strong>
            INFO={risk_summary['severity_counts']['info']},
            LOW={risk_summary['severity_counts']['low']},
            MEDIUM={risk_summary['severity_counts']['medium']},
            HIGH={risk_summary['severity_counts']['high']}
        </p>
    </div>

    <div class="card">
        <h2>Detailed Findings</h2>
        <table>
            <thead>
                <tr>
                    <th>Type</th>
                    <th>Name</th>
                    <th>Severity</th>
                    <th>Message</th>
                    <th>Recommendation</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
    </div>
</body>
</html>
"""

    with open(file_path, "w", encoding="utf-8") as report_file:
        report_file.write(html_content)

    return file_path
