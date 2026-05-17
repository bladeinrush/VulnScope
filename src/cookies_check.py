# Evaluates the security attributes of cookies set by the target server.
# Three attributes are checked for each cookie:
#   - Secure:   cookie is only transmitted over HTTPS
#   - HttpOnly: cookie is inaccessible to client-side JavaScript
#   - SameSite: controls cross-site request behaviour (CSRF protection)

def check_cookies(response) -> list:
    
    
    findings = []
    cookies = response.cookies

    # If the server sets no cookies, report it and return early
    if not cookies:
        findings.append({
            "type":           "cookie",
            "name":           "cookies",
            "status":         "none",
            "severity":       "info",
            "message":        "No cookies were set by the server.",
            "recommendation": "No action required unless the application is expected to use session cookies."
        })
        return findings

    for cookie in cookies:
        cookie_name = cookie.name

        # The requests library stores the Secure flag as a boolean attribute
        secure_flag = getattr(cookie, "secure", False)

        # HttpOnly and SameSite are stored in the _rest dict (non-standard attributes).
        # This is an internal implementation detail of the requests CookieJar.
        rest_flags = getattr(cookie, "_rest", {}) or {}

        # Check for HttpOnlycase-insensitive key lookup
        httponly_flag = "HttpOnly" in rest_flags or "httponly" in {
            str(k).lower() for k in rest_flags.keys()
        }

        # Check for SameSite and capture its value (Strict / Lax / None)
        samesite_value = None
        for key, value in rest_flags.items():
            if str(key).lower() == "samesite":
                samesite_value = value
                break

        # --- Report missing attributes ---

        if not secure_flag:
            # Without Secure, the cookie can be transmitted over HTTP
            findings.append({
                "type":           "cookie",
                "name":           cookie_name,
                "status":         "insecure",
                "severity":       "medium",
                "message":        f"Cookie '{cookie_name}' is missing Secure flag.",
                "recommendation": "Set the Secure attribute so the cookie is only sent over HTTPS."
            })

        if not httponly_flag:
            # Without HttpOnly, JavaScript running in the page (e.g. via XSS)can read the cookie value using document.cookie
            findings.append({
                "type":           "cookie",
                "name":           cookie_name,
                "status":         "insecure",
                "severity":       "medium",
                "message":        f"Cookie '{cookie_name}' is missing HttpOnly flag.",
                "recommendation": "Set the HttpOnly attribute to reduce client-side script access to the cookie."
            })

        if not samesite_value:
            # Without SameSite, the browser sends the cookie with cross-site requests
            findings.append({
                "type":           "cookie",
                "name":           cookie_name,
                "status":         "insecure",
                "severity":       "low",
                "message":        f"Cookie '{cookie_name}' is missing SameSite attribute.",
                "recommendation": "Set SameSite to reduce cross-site request risks."
            })

        # If all three flags are present, the cookie is well-configured
        if secure_flag and httponly_flag and samesite_value:
            findings.append({
                "type":           "cookie",
                "name":           cookie_name,
                "status":         "secure",
                "severity":       "info",
                "message":        f"Cookie '{cookie_name}' uses Secure, HttpOnly, and SameSite.",
                "recommendation": "No action required."
            })

    return findings
