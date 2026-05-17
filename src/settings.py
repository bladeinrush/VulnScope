# Central configuration file for VulnScope.
# All constants are defined here so they can be updated in one place without modifying individual modules.

# Maximum time (in seconds) to wait for a server response before giving up
REQUEST_TIMEOUT = 10

# User-Agent string sent with every HTTP request
# Identifies the scanner to the target server
USER_AGENT = "VulnScope/2.0"

# Directory where all generated reports are saved
REPORTS_DIR = "reports"

# Number of days before SSL certificate expiry to trigger a warning
SSL_EXPIRY_WARNING_DAYS = 30

# HTTP security headers the scanner checks for on every target
# Missing any of these is flagged as a MEDIUM severity finding
SECURITY_HEADERS = [
    "Content-Security-Policy",     # Restricts sources of executable scripts
    "X-Frame-Options",             # Prevents clickjacking via iframes
    "X-Content-Type-Options",      # Stops MIME-type sniffing
    "Strict-Transport-Security",   # Enforces HTTPS connections (HSTS)
    "Referrer-Policy",             # Controls referrer information leakage
    "Permissions-Policy"           # Restricts access to browser features
]

# Input types considered sensitive — used by forms_check to detect
# forms that submit sensitive data via GET (which exposes it in the URL)
SENSITIVE_INPUT_TYPES = ["password", "email"]

# Common name fragments used in hidden CSRF token fields.
# forms_check searches for input[type=hidden] whose name or id
# contains any of these strings.
CSRF_TOKEN_NAMES = [
    "csrf",
    "xsrf",
    "_token",
    "authenticity_token",
    "csrfmiddlewaretoken",
    "csrf_token",
    "anti_forgery",
    "request_token",
]
