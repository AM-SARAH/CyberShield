
from urllib.parse import urlsplit
import ipaddress


def analyze_url(url):
    findings = []
    score = 0

    try:
        url = url.strip()
        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            return None, ["Only HTTP and HTTPS URLs are supported."], 0

        if not parsed.hostname:
            return None, ["Missing hostname."], 0

        hostname = parsed.hostname.lower()

        # Embedded credentials
        if parsed.username or parsed.password:
            findings.append("URL contains embedded credentials.")
            score += 30

        # Non-secure connection
        if parsed.scheme == "http":
            findings.append("Connection does not use HTTPS.")
            score += 20

        # Unusually long URL
        if len(url) > 100:
            findings.append("Unusually long URL.")
            score += 10

        # Multiple subdomains
        if hostname.count(".") > 3:
            findings.append("Many hostname subdomains.")
            score += 15

        # IP address instead of domain
        try:
            ipaddress.ip_address(hostname)
            findings.append(
                "Website uses an IP address instead of a domain."
            )
            score += 25
        except ValueError:
            pass

        # Internationalised domain labels
        if "xn--" in hostname:
            findings.append(
                "Internationalised domain label detected."
            )
            score += 20

        # Multiple hyphens
        if hostname.count("-") >= 3:
            findings.append("Hostname contains several hyphens.")
            score += 10

        # Account-related keywords
        sensitive_words = [
            "login", "verify", "account",
            "update", "password"
        ]

        full_path = (hostname + parsed.path).lower()

        if any(word in full_path for word in sensitive_words):
            findings.append(
                "URL contains sensitive account-related keywords."
            )
            score += 15

        # Known URL shorteners
        shorteners = [
            "bit.ly", "tinyurl.com", "t.co", "is.gd"
        ]

        if hostname in shorteners:
            findings.append("URL uses a known shortening service.")
            score += 15

        score = min(score, 100)

        return hostname, findings, score

    except ValueError:
        return None, ["URL parsing failed."], 0
