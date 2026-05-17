# Parses the HTML of the target page and analyses each <form> element for two common vulnerabilities:
#   1. Sensitive data submitted via GET (password/email visible in URL)
#   2. Missing CSRF token on POST forms (Cross-Site Request Forgery risk)

from bs4 import BeautifulSoup
from src.settings import SENSITIVE_INPUT_TYPES, CSRF_TOKEN_NAMES


def _find_csrf_token(inputs) -> bool:
    """ Note: This is a client-side heuristic. It confirms the presence of a
    token field but cannot verify that the server validates it correctly.
    """
    for input_tag in inputs:
        name       = (input_tag.get("name") or "").lower()
        id_        = (input_tag.get("id")   or "").lower()
        input_type = (input_tag.get("type") or "text").lower()

        # Visible fields are not CSRF tokens
        if input_type != "hidden":
            continue

        # Check whether the field name or id contains a known token fragment
        for token_name in CSRF_TOKEN_NAMES:
            if token_name in name or token_name in id_:
                return True

    return False


def check_forms(html: str) -> list:
    """ Parse the raw HTML and evaluate every <form> element.
    For each form:
      - GET method + sensitive input fields → HIGH (credentials in URL)
      - POST method without CSRF token → HIGH (sensitive) or MEDIUM
      - POST method with CSRF token detected → INFO
    """
    findings = []
    soup  = BeautifulSoup(html, "html.parser")
    forms = soup.find_all("form")

    
    if not forms:
        findings.append({
            "type":           "form",
            "name":           "forms",
            "status":         "none",
            "severity":       "info",
            "message":        "No forms found on the page.",
            "recommendation": "No action required."
        })
        return findings

    for index, form in enumerate(forms, start=1):
        method = form.get("method", "GET").upper()
        inputs = form.find_all("input")

        # Determine whether any input in this form handles sensitive data
        sensitive_found = any(
            (input_tag.get("type") or "text").lower() in SENSITIVE_INPUT_TYPES
            for input_tag in inputs
        )

        # --- Check 1: GET method with sensitive fields ---
        # Submitting passwords or emails via GET appends them to the URL,
        # where they can appear in server logs, browser history, and referrer headers.
        if sensitive_found and method == "GET":
            findings.append({
                "type":           "form",
                "name":           f"form_{index}",
                "status":         "insecure",
                "severity":       "high",
                "message":        f"Form {index} uses GET method for sensitive input fields.",
                "recommendation": "Use POST instead of GET when sensitive data such as passwords or emails is submitted."
            })
        else:
            findings.append({
                "type":           "form",
                "name":           f"form_{index}",
                "status":         "checked",
                "severity":       "info",
                "message":        f"Form {index} analysed with method {method}.",
                "recommendation": "Review form handling and input protections as part of broader application security."
            })

        # --- Check 2: CSRF token on POST forms ---
        # GET forms are not checked for CSRF — they should not change server state.
        if method == "POST":
            has_csrf = _find_csrf_token(inputs)

            if has_csrf:
                findings.append({
                    "type":           "csrf",
                    "name":           f"form_{index}_csrf",
                    "status":         "token_present",
                    "severity":       "info",
                    "message":        f"Form {index} (POST): CSRF token field detected.",
                    "recommendation": "Ensure the token is validated server-side on every state-changing request."
                })
            else:
                # Severity is higher when the form also handles sensitive fields
                severity = "high" if sensitive_found else "medium"
                findings.append({
                    "type":           "csrf",
                    "name":           f"form_{index}_csrf",
                    "status":         "token_missing",
                    "severity":       severity,
                    "message":        (
                        f"Form {index} (POST): No CSRF token field found. "
                        "The form may be vulnerable to Cross-Site Request Forgery."
                    ),
                    "recommendation": (
                        "Add a server-generated, unpredictable CSRF token as a hidden field "
                        "and validate it on the server for every state-changing POST request."
                    )
                })

    return findings
