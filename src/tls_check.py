# Checks whether the target enforces HTTPS by testing HTTP-to-HTTPS redirection. 
# This is separate from ssl_check.py, which inspects the certificate itself. A site can have a valid certificate but still
# serve content over plain HTTP if no redirect is configured.

import requests
import urllib3

from src.settings import REQUEST_TIMEOUT, USER_AGENT

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def check_tls(url: str) -> list:
    """
    Perform two checks:
      1. Whether the initial URL scheme is HTTPS.
      2. Whether an HTTP request to the same host is redirected to HTTPS.

    A separate GET request to the http:// version is required because
    scanner.py already fetched the target with HTTPS — we need to
    explicitly test the unencrypted entry point.
    """
    findings = []
    headers = {"User-Agent": USER_AGENT}

    # Check 1: Does the URL itself use HTTPS as the starting scheme?
    if url.startswith("https://"):
        findings.append({
            "type":           "tls",
            "name":           "https",
            "status":         "used",
            "severity":       "info",
            "message":        "Target uses HTTPS.",
            "recommendation": "No action required."
        })
    else:
        findings.append({
            "type":           "tls",
            "name":           "https",
            "status":         "not_used",
            "severity":       "medium",
            "message":        "Target does not use HTTPS as the initial scheme.",
            "recommendation": "Use HTTPS as the default scheme for all web access."
        })

    # Check 2: Does the HTTP version redirect to HTTPS?
    try:
        # Strip the scheme and rebuild as http:// to test the unencrypted endpoint
        parsed_target = url.replace("https://", "").replace("http://", "")
        http_url      = f"http://{parsed_target}"

        response = requests.get(
            http_url,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,   # Follow the full redirect chain
            verify=False
        )

        # If the final URL after all redirects starts with https://, the redirect is in place
        redirected_to_https = response.url.startswith("https://")
        had_redirect_chain  = len(response.history) > 0

        if redirected_to_https:
            findings.append({
                "type":           "tls",
                "name":           "redirect",
                "status":         "enabled",
                "severity":       "info",
                "message":        "HTTP requests are redirected to HTTPS.",
                "recommendation": "No action required."
            })
        else:
            findings.append({
                "type":           "tls",
                "name":           "redirect",
                "status":         "missing",
                "severity":       "medium",
                "message":        "HTTP to HTTPS redirection was not observed.",
                "recommendation": "Configure the server to redirect HTTP traffic to HTTPS."
            })

        # Report how many hops were in the redirect chain
        findings.append({
            "type":           "tls",
            "name":           "redirect_chain",
            "status":         "observed" if had_redirect_chain else "none",
            "severity":       "info",
            "message":        f"Redirect chain length observed: {len(response.history)}.",
            "recommendation": "Minimise unnecessary redirects where possible."
        })

    except requests.RequestException as exc:
        findings.append({
            "type":           "tls",
            "name":           "redirect_check",
            "status":         "error",
            "severity":       "low",
            "message":        f"Could not verify HTTP/HTTPS redirect behaviour: {exc}",
            "recommendation": "Check connectivity, DNS resolution, and target availability."
        })

    return findings
