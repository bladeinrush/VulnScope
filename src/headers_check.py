# Inspects HTTP response headers for the presence of security-related directives. Missing headers are a common web misconfiguration that
# can expose users to XSS, clickjacking and information disclosure.

from src.settings import SECURITY_HEADERS

# Human-readable recommendations for each expected security header.
HEADER_RECOMMENDATIONS = {
    "Content-Security-Policy":   "Add a Content-Security-Policy header to restrict trusted content sources.",
    "X-Frame-Options":           "Add X-Frame-Options to help prevent clickjacking attacks.",
    "X-Content-Type-Options":    "Add X-Content-Type-Options: nosniff to reduce MIME-type confusion risks.",
    "Strict-Transport-Security": "Enable HSTS so browsers enforce HTTPS connections.",
    "Referrer-Policy":           "Set a Referrer-Policy header to control referrer information leakage.",
    "Permissions-Policy":        "Add a Permissions-Policy header to restrict access to browser features."
}


def check_security_headers(response) -> list:
    """Iterate over the expected security headers defined in settings.py
    and report each one as present (INFO) or missing (MEDIUM).
    """
    findings = []

    # Check each required security header
    for header in SECURITY_HEADERS:
        if header not in response.headers:
            # Missing header — flag as medium severity with a recommendation
            findings.append({
                "type":           "header",
                "name":           header,
                "status":         "missing",
                "severity":       "medium",
                "message":        f"{header} header is missing.",
                "recommendation": HEADER_RECOMMENDATIONS.get(
                    header,
                    f"Review and configure the {header} header."
                )
            })
        else:
            # Header is present — informational only
            findings.append({
                "type":           "header",
                "name":           header,
                "status":         "present",
                "severity":       "info",
                "message":        f"{header} header is present.",
                "recommendation": "No action required."
            })

    # Separate check: Server header information disclosure
    # Revealing the server name and version helps attackers identify known vulnerabilities for that specific software release.
    server_header = response.headers.get("Server")
    if server_header:
        findings.append({
            "type":           "information_disclosure",
            "name":           "Server",
            "status":         "exposed",
            "severity":       "low",
            "message":        f"Server header exposes technology details: {server_header}",
            "recommendation": "Consider reducing unnecessary server banner disclosure where possible."
        })

    return findings
