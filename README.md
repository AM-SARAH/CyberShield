# CyberShield – URL Risk Analyzer

## Project Overview

CyberShield is an educational cybersecurity project designed to identify potentially suspicious URL patterns using rule-based analysis.

It analyses URLs and assigns a risk score based on selected indicators. It also provides explanations and recommended precautions to help users understand potential URL-related risks.

## Features

- **URL Risk Analyzer:** Examines URLs for suspicious patterns.
- **Risk Scoring:** Assigns a score from 0 to 100.
- **Risk Classification:** Categorises results as Low, Medium, or High.
- **Password Strength Checker:** Provides basic password-strength feedback.
- **Cyber Awareness:** Presents cybersecurity awareness information.
- **Scan History:** Displays previous URL analysis results.
- **Downloadable Reports:** Generates reports containing findings, recommendations, and analysis date and time.

## Technologies Used

- Python
- Streamlit
- URL parsing (`urllib.parse`)
- IP address validation (`ipaddress`)
- Python unittest framework

## URL Risk Indicators

The analyzer checks for indicators including:

- Non-HTTPS connections
- Unusually long URLs
- Multiple hostname subdomains
- IP addresses used instead of domain names
- Internationalised domain labels
- Multiple hyphens in hostnames
- Embedded URL credentials

## Risk Classification

- **Low:** Score below 20
- **Medium:** Score from 20 to 49
- **High:** Score of 50 or above

## Automated Testing

CyberShield includes automated unit tests using Python's unittest framework.

Current test result: **8 tests passed.**

Run the tests using:

```bash
python -m unittest test_analyzer -v
```

## How to Run

1. Install Python.
2. Install the required dependencies.
3. Activate the project's virtual environment.
4. Run:

```bash
streamlit run app.py
```

## Project Limitations

CyberShield uses basic rule-based URL analysis. It does not connect to threat-intelligence databases, perform live malware analysis, or verify website reputation.

A low risk score does not guarantee that a website is safe, and a high score does not prove malicious activity.

## Future Improvements

- Integration with threat-intelligence APIs.
- More advanced URL analysis.
- Expanded automated testing.
- Improved reporting and visualisation.
- Cloud deployment.

## Disclaimer

CyberShield is an educational cybersecurity project intended to demonstrate basic URL-risk analysis. It should not be used as a standalone security solution.