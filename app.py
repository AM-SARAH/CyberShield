from report_generator import generate_report

def analyze_url(url):

    from urllib.parse import urlsplit
    import ipaddress
    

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

import streamlit as st
import re
from urllib.parse import urlparse
from ipaddress import ip_address
from datetime import datetime

st.set_page_config(
    page_title="CyberShield",
    page_icon="🛡️",
    layout="wide"
)

# Session history
if "history" not in st.session_state:
    st.session_state.history = []

st.title("🛡️ CyberShield")
st.subheader("Cybersecurity Risk Analysis Platform")

st.write(
    "CyberShield is an educational cybersecurity platform "
    "designed to identify suspicious URL patterns, "
    "assess basic online risks, and promote safer "
    "digital behaviour."
)

st.divider()

# Dashboard metrics
col1, col2, col3 = st.columns(3)

col1.metric("Total URL scans", len(st.session_state.history))
col2.metric("Security modules", "3")
col3.metric("Version", "0.3")

st.divider()

tab1, tab2, tab3, tab4 = st.tabs([
    "🔎 URL Risk Analyzer",
    "🔐 Password Checker",
    "📚 Cyber Awareness",
    "📊 Scan History"
])

# URL ANALYZER
with tab1:
    st.header("URL Risk Analyzer")

    url = st.text_input(
        "Enter a website URL",
        placeholder="https://example.com"
    )

    if st.button("Analyze Website"):
        if not url.strip():
            st.warning("Enter a URL first.")

        else:
            try:
                parsed = urlparse(url.strip())

                if (
                    parsed.scheme not in ["http", "https"]
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                ):
                    st.error("Invalid or unsupported URL format.")

                else:
                    hostname = parsed.hostname.lower()
                    findings = []
                    score = 0

                    if parsed.scheme == "http":
                        findings.append(
                            "Connection does not use HTTPS."
                        )
                        score += 20

                    if len(url) > 100:
                        findings.append(
                            "URL is unusually long."
                        )
                        score += 10

                    if hostname.count(".") > 3:
                        findings.append(
                            "Hostname contains many subdomains."
                        )
                        score += 15

                    try:
                        ip_address(hostname)
                        findings.append(
                            "Website uses an IP address instead of a domain."
                        )
                        score += 25
                    except ValueError:
                        pass

                    if "xn--" in hostname:
                        findings.append(
                            "Hostname contains an internationalised domain label."
                        )
                        score += 20

                    if any(
                        word in (hostname + parsed.path).lower()
                        for word in [
                            "login", "verify", "account",
                            "update", "password"
                        ]
                    ):
                        findings.append(
                            "URL contains sensitive account-related keywords."
                        )
                        score += 15

                    if hostname in [
                        "bit.ly",
                        "tinyurl.com",
                        "t.co",
                        "is.gd"
                    ]:
                        findings.append(
                            "URL uses a known shortening service."
                        )
                        score += 15

                    score = min(score, 100)

                    if score >= 50:
                        level = "High"
                    elif score >= 20:
                        level = "Medium"
                    else:
                        level = "Low"

                    st.subheader("Analysis Results")
                    st.write("**Domain:**", hostname)

                    st.metric("Risk score", f"{score}/100")
                    st.write(f"Risk classification: **{level}**")
                    st.caption(
    "Risk guide: Low (0–19): Few warning indicators. "
    "Medium (20–49): Some warning indicators. "
    "High (50–100): Multiple warning indicators."
)

                    if level == "High":
                        st.error("Multiple warning signs detected.")
                    elif level == "Medium":
                        st.warning("Some warning signs detected.")
                    else:
                        st.success("Few warning signs detected.")

                    if findings:
                        st.write("### Detected indicators")
                        for finding in findings:
                            st.write("⚠️", finding)
                            st.caption("HTTP does not encrypt the connection, so information exchanged may be exposed." if finding == "Connection does not use HTTPS." else "Review this indicator carefully before trusting the website.")
                    else:
                        st.write(
                            "No warning indicators were detected "
                            "by these basic checks."
                        )

                    st.session_state.history.append({
                        "time": datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        "url": url.strip(),
                        "score": score,
                        "risk": level
                    })
                    report = generate_report(
                    url.strip(),
                    hostname,
                    score,
                    level,
                    findings
                )

                st.download_button(
                    label="Download Analysis Report",
                    data=report,
                    file_name="cybershield_report.txt",
                    mime="text/plain"
                )
            except ValueError:
                    st.error("Unable to analyse this URL.")

    st.caption(
        "Educational heuristic only. Risk scores are not "
        "probabilities or verified phishing classifications. "
        "A low score does not mean a website is safe."
    )

# PASSWORD CHECKER
with tab2:
    st.header("Password Strength Checker")

    password = st.text_input(
        "Enter a fictional test password",
        type="password"
    )

    if st.button("Check Password"):
        if not password:
            st.warning("Enter a sample password.")

        else:
            score = 0

            if len(password) >= 8:
                score += 1
            if len(password) >= 12:
                score += 1
            if re.search(r"[A-Z]", password):
                score += 1
            if re.search(r"[a-z]", password):
                score += 1
            if re.search(r"\d", password):
                score += 1
            if re.search(r"[^A-Za-z0-9]", password):
                score += 1

            if score <= 2:
                st.error("Weak password")
            elif score <= 4:
                st.warning("Moderate password")
            else:
                st.success("Stronger password")

            st.write(f"Criteria met: {score}/6")

            st.caption(
                "Basic educational assessment. Never enter "
                "your real password."
            )

# CYBER AWARENESS
with tab3:
    st.header("Cybersecurity Awareness")

    tips = [
        "Use unique passwords for every account.",
        "Enable multi-factor authentication.",
        "Avoid suspicious email attachments.",
        "Check website addresses before logging in.",
        "Keep software and operating systems updated.",
        "Never share banking OTPs."
    ]
    

    for i, tip in enumerate(tips, 1):
        st.write(f"**{i}.** {tip}")
        st.divider()

st.subheader("Project Limitations")

st.write(
    "CyberShield uses basic rule-based URL analysis. "
    "It does not verify website reputation, inspect website "
    "content, or guarantee that a website is safe."
)

st.write(
    "A low risk score does not mean a website is completely safe. "
    "Results should be treated as educational indicators "
    "and not as a substitute for professional security tools."
)
st.divider()

st.subheader("URL Risk Scoring Methodology")

st.write(
    "CyberShield uses a rule-based scoring system. "
    "Each detected indicator adds points to the URL's "
    "risk score."
)

scoring_rules = {
    "Non-HTTPS connection": 20,
    "Unusually long URL": 10,
    "Many hostname subdomains": 15,
    "IP address instead of domain": 25,
    "Internationalised domain label": 20,
    "Account-related keywords": 15,
    "Known URL shortener": 15
}

for rule, points in scoring_rules.items():
    st.write(f"• {rule}: +{points} points")

st.caption(
    "Scores are added together and capped at 100. "
    "The scoring system is heuristic and does not "
    "represent a probability of malicious activity."
)
# SCAN HISTORY
with tab4:
    st.header("Previous URL Scans")

    if st.session_state.history:
        st.dataframe(
            st.session_state.history,
            use_container_width=True
        )

        if st.button("Clear Scan History"):
            st.session_state.history = []
            st.rerun()

    else:
        st.info("No scans recorded yet.")

st.divider()
st.caption(
    "CyberShield | Independent Software Prototype | Version 0.2"
)
