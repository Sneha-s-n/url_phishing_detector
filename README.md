# url_phishing_detector
PhishGuard is a heuristic phishing detection web application built with Python, Flask, HTML, and CSS that evaluates suspicious URLs and email messages to assign a risk score from 0 to 100 and classify them as Low Risk, Medium Risk, or High Risk.

# 🛡 PhishGuard

A lightweight, rule-based phishing detection web application built with **Python**, **Flask**, **HTML**, and **CSS**. PhishGuard analyzes suspicious URLs and email messages using heuristic indicators to generate a `0–100` risk score and classify threats into **Low Risk**, **Medium Risk**, or **High Risk**.

---

## ✨ Features

- **🔗 URL Threat Analysis:**
  - Normalizes URLs missing a scheme (`http://` / `https://`).
  - Checks for insecure HTTP connections (`+10`).
  - Detects raw IP addresses used in place of domain names (`+25`).
  - Flags known URL-shortening services (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `is.gd`, `ow.ly`, `buff.ly`, `cutt.ly`) (`+25`).
  - Detects `@` symbols embedded in the URL authority (`+25`).
  - Flags unusually long URLs (`> 100` characters) (`+10`).
  - Scans for suspicious keywords (`login`, `verify`, `update`, `secure`, `account`, `password`, `bank`, `wallet`, `signin`, `confirm`, `free`, `gift`, `reward`) (`+5` per keyword, up to `+20`).
  - Flags excessive subdomains (`4` or more dots in the hostname) (`+15`).

- **📧 Email Threat Analysis:**
  - Validates sender address formatting (`+15` if malformed).
  - Scans subject lines (`+10` per match, up to `+30`) and email bodies (`+5` per match, up to `+25`) for phishing phrases (`urgent`, `immediately`, `verify your account`, `account suspended`, `password`, `click here`, `confirm your account`, `unusual activity`, `payment failed`, `limited access`, `otp`, `bank account`, `update your information`).
  - Extracts all embedded `http://`, `https://`, and `www.` URLs from the email body and scores each link with the URL analyzer (`+15` per suspicious link scoring `>= 35`, up to `+30`).
  - Detects requests for sensitive authentication details (`OTP`, `password`, `PIN`) near action verbs (`send`, `share`, `provide`, `enter`, `submit`) (`+15`).

- **🖥️ Interactive Web Interface:**
  - Tabbed switcher to toggle between **🔗 URL Analyzer** and **📧 Email Analyzer** without losing form state.
  - Visual risk score dial, color-coded progress bar, itemized detection reasons, and a list of extracted email URLs.

---

## 📊 Risk Classification Thresholds

| Score Range | Classification | Indicator Color |
| :--- | :--- | :--- |
| `0 – 34` | **Low Risk** | 🟢 Green |
| `35 – 69` | **Medium Risk** | 🟡 Amber |
| `70 – 100` | **High Risk** | 🔴 Red |

---

## 📁 Project Structure

```text
PhishGuard/
├── main.py              # Flask application routes and request handling
├── detector.py          # Heuristic scoring engine for URLs and emails
├── templates/
│   └── index.html       # Frontend HTML template with URL and Email panels
├── static/
│   └── style.css        # Dark-themed responsive styling
└── README.md            # Project documentation
```

---

## 🚀 Getting Started

### Prerequisites

- Python 3.8 or higher
- `pip` (Python package manager)

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Sneha-s-n/url_phishing_detector.git
   cd PhishGuard
   ```

2. **Create and activate a virtual environment (optional):**
   ```bash
   python -m venv venv
   source venv/bin/activate        # On macOS/Linux
   venv\Scripts\activate           # On Windows
   ```

3. **Install Flask:**
   ```bash
   pip install flask
   ```

### Running the Application

1. Start the Flask development server:
   ```bash
   python main.py
   ```

2. Open your browser and navigate to:
   ```text
   [http://127.0.0.1:5000](http://127.0.0.1:5000)
   ```



