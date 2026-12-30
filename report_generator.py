
from datetime import datetime


def generate_report(url, hostname, score, level, findings):
    recommendations = []

    if "Connection does not use HTTPS." in findings:
        recommendations.append(
            "Avoid entering passwords or sensitive information "
            "on connections that do not use HTTPS."
        )

    if "Website uses an IP address instead of a domain." in findings:
        recommendations.append(
            "Verify the destination and its legitimacy "
            "before interacting with the website."
        )

    if "URL uses a known shortening service." in findings:
        recommendations.append(
            "Verify the final destination of the shortened URL "
            "before opening it."
        )

    if "URL contains sensitive account-related keywords." in findings:
        recommendations.append(
            "Check the website address carefully before entering "
            "account credentials."
        )

    if not recommendations:
        recommendations.append(
            "Continue checking the website address and avoid "
            "sharing sensitive information with untrusted sites."
        )

    report = f"""
CYBERSHIELD
URL ANALYSIS REPORT
================================

Analysis Date and Time:
{datetime.now().strftime("%d-%m-%Y %H:%M:%S")}

Website URL: {url}
Domain: {hostname}
Risk Score: {score}/100
Risk Classification: {level}

DETECTED INDICATORS:
"""

    if findings:
        for finding in findings:
            report += f"\n- {finding}"
    else:
        report += "\nNo warning indicators detected."

    report += "\n\nRECOMMENDED PRECAUTIONS:\n"

    for recommendation in recommendations:
        report += f"\n- {recommendation}"

    report += """

DISCLAIMER:
This report is generated using basic rule-based analysis.
It does not guarantee website safety or confirm malicious activity.
A low risk score does not guarantee that a website is safe.
"""

    return report
