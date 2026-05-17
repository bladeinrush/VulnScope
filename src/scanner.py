# Defines WebSecScanner — the central orchestrator of the scan.
# Responsible for making the initial HTTP request and calling each check module in sequence.

import requests
import urllib3

from src.settings import REQUEST_TIMEOUT, USER_AGENT
from src.headers_check import check_security_headers
from src.cookies_check import check_cookies
from src.forms_check   import check_forms
from src.tls_check     import check_tls
from src.robots_check  import check_common_files
from src.ssl_check     import check_ssl_certificate

# Suppress InsecureRequestWarning when verify=False is used.
# verify=False is intentional — the scanner must be able to reach targets with invalid or self-signed certificates.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class WebSecScanner:
    """
    Coordinates all security checks against a single target URL.

    """

    def __init__(self, target_url: str):
        self.target_url = target_url
        # Custom User-Agent so the scanner identifies itself clearly
        self.headers = {"User-Agent": USER_AGENT}
        # Accumulates findings from all check modules
        self.findings = []

    def fetch_target(self):
        """ Perform the initial GET request to the target.
        raise_for_status() aborts early if the server returns 4xx/5xx.
        """
        response = requests.get(
            self.target_url,
            headers=self.headers,
            timeout=REQUEST_TIMEOUT,
            verify=False         # SSL verification handled separately by ssl_check
        )
        response.raise_for_status()
        return response

    def run_scan(self) -> list:
        """
        Execute all check modules and return the combined findings list.
        
        """
        response = self.fetch_target()

        # SSL certificate check — uses a direct socket connection, not requests
        self.findings.extend(check_ssl_certificate(self.target_url))

        # TLS/HTTPS redirect check — makes a separate HTTP request
        self.findings.extend(check_tls(self.target_url))

        # Checks that inspect the response object from fetch_target()
        self.findings.extend(check_security_headers(response))
        self.findings.extend(check_cookies(response))

        # Form analysis works on the raw HTML body
        self.findings.extend(check_forms(response.text))

        # Separate HTTP requests to check for robots.txt and security.txt
        self.findings.extend(check_common_files(self.target_url))

        return self.findings
