# Checks for the presence of two well-known web files:
#   - robots.txt    : instructs crawlers which paths to avoid
#   - security.txt  : provides a security contact point (RFC 9116)
#
# Both files are informational — their absence is LOW severity.
# Their presence warrants a manual review: robots.txt in particular can inadvertently disclose sensitive paths (e.g. /admin, /backup).

import requests
import urllib3

from src.settings import REQUEST_TIMEOUT, USER_AGENT

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def check_common_files(base_url: str) -> list:
    """ Send a GET request to each well-known path and report whether the
    file exists (HTTP 200) or is absent (any other status code).
    """
    findings = []
    headers  = {"User-Agent": USER_AGENT}

    # Define the files to check: (display name, URL path)
    targets = [
        ("robots.txt",   "/robots.txt"),
        ("security.txt", "/.well-known/security.txt")
    ]

    # Ensure the base URL has no trailing slash before appending paths
    normalized_base = base_url.rstrip("/")

    for name, path in targets:
        try:
            response = requests.get(
                normalized_base + path,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                verify=False
            )

            if response.status_code == 200:
                # File exists — flag for manual content review
                findings.append({
                    "type":           "common_file",
                    "name":           name,
                    "status":         "present",
                    "severity":       "info",
                    "message":        f"{name} is present.",
                    "recommendation": f"Review the contents of {name} for unnecessary information disclosure."
                })
            else:
                # File not found — low severity as both files are optional
                findings.append({
                    "type":           "common_file",
                    "name":           name,
                    "status":         "missing",
                    "severity":       "low",
                    "message":        f"{name} was not found.",
                    "recommendation": f"Consider adding {name} if it is relevant to site operations or security communication."
                })

        except requests.RequestException as exc:
            # Network or connection error during file check
            findings.append({
                "type":           "common_file",
                "name":           name,
                "status":         "error",
                "severity":       "low",
                "message":        f"Could not check {name}: {exc}",
                "recommendation": f"Verify connectivity and retry checking {name}."
            })

    return findings
