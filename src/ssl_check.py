# Inspects the SSL/TLS certificate of the target host directly via a raw socket connection. This approach is used instead of requests
# so that the full certificate object (expiry, issuer, subject) is
# accessible — requests does not expose these fields.

import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

from src.settings import SSL_EXPIRY_WARNING_DAYS


def check_ssl_certificate(url: str) -> list:
    """
    Connect to the target on port 443 and inspect its TLS certificate.

    Checks performed:
      - Certificate expiry date (warns if < SSL_EXPIRY_WARNING_DAYS days remaining)
      - Self-signed detection (subject == issuer)
      - Trusted CA identification
      - TLS protocol version (flags TLS 1.0 / 1.1 as weak)
      - Not-yet-valid certificates (notBefore in the future)

    Returns a list of findings dicts compatible with the rest of the scanner.
    """
    findings = []

    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or 443   # Default HTTPS port

    # Skip SSL check entirely if the target uses plain HTTP
    if parsed.scheme != "https":
        findings.append({
            "type":           "ssl",
            "name":           "ssl_certificate",
            "status":         "skipped",
            "severity":       "info",
            "message":        "SSL certificate check skipped — target does not use HTTPS.",
            "recommendation": "Switch to HTTPS to enable certificate validation."
        })
        return findings

    try:
        # Build a default SSL context that enforces certificate verification
        context = ssl.create_default_context()

        # Open a TCP connection then upgrade to TLS
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert     = ssock.getpeercert()   # Decoded certificate dict
                protocol = ssock.version()        # Negotiated TLS version string

        # --- Expiry check ---
        not_after_str  = cert.get("notAfter",  "")
        not_before_str = cert.get("notBefore", "")

        not_after  = datetime.strptime(not_after_str,  "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        not_before = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now        = datetime.now(timezone.utc)
        days_left  = (not_after - now).days

        if days_left < 0:
            # Certificate has already expired
            findings.append({
                "type":           "ssl",
                "name":           "ssl_expiry",
                "status":         "expired",
                "severity":       "high",
                "message":        f"SSL certificate has EXPIRED (expired {abs(days_left)} days ago, on {not_after.date()}).",
                "recommendation": "Renew the SSL certificate immediately."
            })
        elif days_left <= SSL_EXPIRY_WARNING_DAYS:
            # Certificate is close to expiry — warn before it causes downtime
            findings.append({
                "type":           "ssl",
                "name":           "ssl_expiry",
                "status":         "expiring_soon",
                "severity":       "medium",
                "message":        f"SSL certificate expires in {days_left} days (on {not_after.date()}).",
                "recommendation": f"Renew the certificate before {not_after.date()} to avoid service disruption."
            })
        else:
            findings.append({
                "type":           "ssl",
                "name":           "ssl_expiry",
                "status":         "valid",
                "severity":       "info",
                "message":        f"SSL certificate is valid for {days_left} more days (expires {not_after.date()}).",
                "recommendation": "No action required."
            })

        # --- Self-signed detection ---
        # A certificate is self-signed when the entity that issued it (issuer)
        # is the same as the entity it was issued to (subject).
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer  = dict(x[0] for x in cert.get("issuer",  []))

        issuer_cn  = issuer.get("commonName",       "")
        issuer_org = issuer.get("organizationName", "")

        if subject == issuer:
            findings.append({
                "type":           "ssl",
                "name":           "ssl_self_signed",
                "status":         "self_signed",
                "severity":       "high",
                "message":        f"SSL certificate is self-signed (issuer: '{issuer_cn}').",
                "recommendation": "Replace with a certificate issued by a trusted Certificate Authority (CA)."
            })
        else:
            findings.append({
                "type":           "ssl",
                "name":           "ssl_issuer",
                "status":         "trusted_ca",
                "severity":       "info",
                "message":        f"Certificate issued by trusted CA: {issuer_org or issuer_cn}.",
                "recommendation": "No action required."
            })

        # --- Protocol version check ---
        # TLS 1.0 and 1.1 are deprecated and vulnerable to known attacks
        weak_protocols = {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"}
        if protocol in weak_protocols:
            findings.append({
                "type":           "ssl",
                "name":           "ssl_protocol",
                "status":         "weak",
                "severity":       "high",
                "message":        f"Server negotiated a weak TLS protocol version: {protocol}.",
                "recommendation": "Disable TLS 1.0 and 1.1. Enforce TLS 1.2 or TLS 1.3 only."
            })
        else:
            findings.append({
                "type":           "ssl",
                "name":           "ssl_protocol",
                "status":         "strong",
                "severity":       "info",
                "message":        f"TLS protocol version in use: {protocol}.",
                "recommendation": "No action required."
            })

        # --- Not-yet-valid check ---
        if now < not_before:
            findings.append({
                "type":           "ssl",
                "name":           "ssl_not_yet_valid",
                "status":         "not_yet_valid",
                "severity":       "high",
                "message":        f"SSL certificate is not yet valid (valid from {not_before.date()}).",
                "recommendation": "Check certificate issuance date and server clock synchronisation."
            })

    except ssl.SSLCertVerificationError as exc:
        # Raised when the certificate cannot be verified against trusted CAs
        findings.append({
            "type":           "ssl",
            "name":           "ssl_verification",
            "status":         "verification_failed",
            "severity":       "high",
            "message":        f"SSL certificate verification failed: {exc}.",
            "recommendation": "Ensure the certificate is valid, not self-signed, and matches the hostname."
        })
    except ssl.SSLError as exc:
        findings.append({
            "type":           "ssl",
            "name":           "ssl_error",
            "status":         "error",
            "severity":       "medium",
            "message":        f"SSL error during handshake: {exc}.",
            "recommendation": "Review server SSL/TLS configuration."
        })
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        findings.append({
            "type":           "ssl",
            "name":           "ssl_connection",
            "status":         "error",
            "severity":       "low",
            "message":        f"Could not connect to {hostname}:{port} for SSL check: {exc}.",
            "recommendation": "Verify connectivity and that port 443 is open."
        })

    return findings
