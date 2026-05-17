# VulnScope

## Overview

VulnScope is a Python-based web security assessment tool designed to identify common web misconfigurations and basic security weaknesses in web applications. The tool performs a series of passive checks on a given target URL and provides structured results along with security recommendations.

Unlike offensive security tools, VulnScope focuses on **safe, non-intrusive analysis**, making it suitable for educational use, defensive security testing, and authorised environments.

---

## Features

* SSL/TLS certificate analysis (expiry date, self-signed detection, protocol version)
* HTTP security header analysis
* Cookie security inspection (Secure, HttpOnly, SameSite)
* HTTPS usage and redirection checks
* HTML form analysis (GET vs POST for sensitive inputs)
* CSRF token detection on POST forms
* Detection of information disclosure via server headers
* robots.txt and security.txt checks
* Risk scoring system (Low / Medium / High / Critical)
* Multiple report formats:

  * JSON
  * Text
  * HTML (visual report)

---

## Project Structure
```
vuln-scanner/
├── src/
│   ├── main.py
│   ├── scanner.py
│   ├── ssl_check.py    ← NEW: SSL/TLS certificate checks
│   ├── headers_check.py
│   ├── cookies_check.py
│   ├── forms_check.py    ← UPDATED: added CSRF token detection
│   ├── tls_check.py
│   ├── robots_check.py
│   ├── reporter.py
│   ├── utils.py
│   └── settings.py    ← UPDATED: CSRF_TOKEN_NAMES, SSL_EXPIRY_WARNING_DAYS
├── tests/
│   └── test_scanner.py
├── reports/
├── requirements.txt
└── README.md
```
---

## Installation

1. Clone or download the project:

```bash
cd vuln_scanner
```

2. Install required dependencies:

```bash
pip install -r requirements.txt
```

---

## Usage

Run the scanner using:

Example:

```bash
python -m src.main https://example.com
```
## Running Tests

```bash
python -m pytest tests/test_scanner.py
```
---

## Sample Output

```
[INFO] SSL certificate check skipped — target does not use HTTPS.
[MEDIUM] Target does not use HTTPS as the initial scheme.
[MEDIUM] HTTP to HTTPS redirection was not observed.
[INFO] Redirect chain length observed: 0.
[MEDIUM] Content-Security-Policy header is missing.
[MEDIUM] X-Frame-Options header is missing.
[MEDIUM] X-Content-Type-Options header is missing.
[MEDIUM] Strict-Transport-Security header is missing.
[MEDIUM] Referrer-Policy header is missing.
[MEDIUM] Permissions-Policy header is missing.
[LOW] Server header exposes technology details: Apache/2.4.3 (Unix) PHP/5.4.7
[INFO] No cookies were set by the server.
[INFO] Form 1 analysed with method POST.
[HIGH] Form 1 (POST): No CSRF token field found. The form may be vulnerable to Cross-Site Request Forgery.
[INFO] Form 2 analysed with method POST.
[HIGH] Form 2 (POST): No CSRF token field found. The form may be vulnerable to Cross-Site Request Forgery.
[INFO] robots.txt is present.
[LOW] security.txt was not found.

Risk Summary:
Total Score : 36
Overall Risk: Critical
Severity Counts: INFO=6, LOW=2, MEDIUM=8, HIGH=2

```

---

## SSL / TLS Certificate Checks

The `ssl_check.py` module connects directly to the target host on port 443 and inspects the certificate without relying on `requests`. It reports:

| Check | Severity if failed |
| ----- | ----------------- |
| Certificate expired | High |
| Expiry within 30 days | Medium |
| Self-signed certificate | High |
| Weak protocol (TLS 1.0 / 1.1) | High |
| Certificate not yet valid | High |

The warning threshold (30 days) is controlled by `SSL_EXPIRY_WARNING_DAYS` in `settings.py`.

---

## CSRF Detection

The updated `forms_check.py` checks every POST form for a hidden CSRF token field. It looks for common token name patterns defined in `CSRF_TOKEN_NAMES` inside `settings.py`:

```python
CSRF_TOKEN_NAMES = [
    "csrf", "xsrf", "_token", "authenticity_token",
    "csrfmiddlewaretoken", "csrf_token", "anti_forgery", "request_token"
]
```

| Situation | Severity |
| --------- | -------- |
| POST form with sensitive fields, no token | High |
| POST form without sensitive fields, no token | Medium |
| Token field detected | Info |

> Note: this is a client-side heuristic. It cannot verify that the token is validated server-side.

---



After each scan, the tool generates reports inside the `reports/` directory:

* `.json` → structured data (machine-readable)
* `.txt` → human-readable summary
* `.html` → visual report (recommended for screenshots and presentation)

The HTML report includes:

* Target information
* Timestamp
* Risk summary
* Detailed findings table with severity and recommendations

---

## Risk Scoring

The tool uses a heuristic-based scoring system:

| Severity | Score |
| -------- | ----- |
| Info     | 0     |
| Low      | 1     |
| Medium   | 3     |
| High     | 5     |

Total score is mapped to an overall risk level:

* 0 → Informational
* 1–4 → Low
* 5–10 → Medium
* 11–20 → High
* 21+ → Critical

---

## Ethical Considerations

This tool is designed strictly for:

* Educational purposes
* Defensive security analysis
* Authorised testing only

It does **not**:

* Exploit vulnerabilities
* Perform brute-force attacks
* Conduct injection attacks
* Perform denial-of-service

Users must ensure they have permission before scanning any target.

---

## Limitations

* Only detects basic misconfigurations
* Does not perform deep vulnerability scanning
* No crawling (single-page analysis only)
* Results depend on server response and configuration
* May produce false positives or miss complex issues

---

## Future Improvements

* Multi-page crawling support
* SSL cipher suite analysis (detect weak ciphers like RC4, NULL)
* Subdomain scanning
* Advanced risk scoring model
* Export to PDF report
* Integration with vulnerability databases

---

## Conclusion

VulnScope demonstrates how Python can be used to build a modular and practical web security assessment tool. It highlights common web security weaknesses and provides actionable recommendations, making it a useful tool for beginners and intermediate cybersecurity learners.

