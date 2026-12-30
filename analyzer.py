
from urllib.parse import urlsplit
import ipaddress


def analyze_url(url):
    findings = []
    score = 0

    try:
        parsed = urlsplit(url.strip())

        if parsed.scheme not in ("http", "https"):
            return None, ["Only HTTP and HTTPS URLs are supported."], 0

        if not parsed.hostname:
            return None, ["Missing hostname."], 0

        if parsed.username or parsed.password:
            findings.append("URL contains embedded credentials.")
            score += 30

        hostname = parsed.hostname.lower()

        if parsed.scheme == "http":
            findings.append("Connection does not use HTTPS.")
            score += 20

        if len(url) > 100:
            findings.append("Unusually long URL.")
            score += 10

        if hostname.count(".") > 3:
            findings.append("Many hostname subdomains.")
            score += 15

        try:
            ipaddress.ip_address(hostname)
            findings.append("IP address used instead of a domain.")
            score += 25
        except ValueError:
            pass

        if "xn--" in hostname:
            findings.append("Internationalised domain label detected.")
            score += 20

        if hostname.count("-") >= 3:
            findings.append("Hostname contains several hyphens.")
            score += 10

        score = min(score, 100)

        return hostname, findings, score

    except ValueError:
        return None, ["URL parsing failed."], 0
