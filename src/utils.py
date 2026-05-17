# Shared utility functions used across multiple modules.
# Keeps common logic in one place to avoid duplication.

from urllib.parse import urlparse


def normalize_url(url: str) -> str:
    """
    Ensure the URL has a scheme (http:// or https://).

    """
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def get_domain_from_url(url: str) -> str:
    """
    Extract the hostname from a URL and replace colons with underscores.
    Used to build safe filenames from URLs (e.g. 'example.com_8080').

    """
    parsed = urlparse(url)
    return parsed.netloc.replace(":", "_")


def calculate_risk_score(findings: list) -> dict:
    """
    Compute an overall risk score from a list of findings.

    """
    severity_weights = {
        "info":   0,
        "low":    1,
        "medium": 3,
        "high":   5
    }

    total_score = 0
    counts = {"info": 0, "low": 0, "medium": 0, "high": 0}

    for item in findings:
        # Default to 'info' if severity is missing or unrecognised
        severity = item.get("severity", "info").lower()
        if severity not in severity_weights:
            severity = "info"

        total_score += severity_weights[severity]
        counts[severity] += 1

    # Map total numeric score to a human-readable risk label
    if total_score == 0:
        overall = "Informational"
    elif total_score <= 4:
        overall = "Low"
    elif total_score <= 10:
        overall = "Medium"
    elif total_score <= 20:
        overall = "High"
    else:
        overall = "Critical"

    return {
        "total_score":     total_score,
        "overall_risk":    overall,
        "severity_counts": counts
    }


def html_escape(text: str) -> str:
    """
    Escape special HTML characters in a string before inserting it into
    an HTML report. Prevents XSS if a server returns malicious content
    in a header or cookie name that gets embedded in the report.
    
    """
    return (
        str(text)
        .replace("&",  "&amp;")
        .replace("<",  "&lt;")
        .replace(">",  "&gt;")
        .replace('"',  "&quot;")
        .replace("'",  "&#39;")
    )
