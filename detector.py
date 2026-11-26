
import re
import ipaddress
from urllib.parse import urlparse


URL_KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "password", "bank", "wallet", "signin", "confirm",
    "free", "gift", "reward"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "is.gd", "ow.ly", "buff.ly", "cutt.ly"
]

EMAIL_KEYWORDS = [
    "urgent", "immediately", "verify your account",
    "account suspended", "password", "click here",
    "confirm your account", "unusual activity",
    "payment failed", "limited access", "otp",
    "bank account", "update your information"
]


def normalize_url(url):

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return url


def analyze_url(url):

    score = 0
    reasons = []

    normalized_url = normalize_url(url)
    parsed = urlparse(normalized_url)
    hostname = parsed.hostname or ""

    if parsed.scheme != "https":
        score += 10
        reasons.append("URL does not use HTTPS.")

    try:
        ipaddress.ip_address(hostname)
        score += 25
        reasons.append("URL uses an IP address instead of a domain.")
    except ValueError:
        pass

    if hostname.lower() in SHORTENERS:
        score += 25
        reasons.append("URL uses a known URL-shortening service.")

    if "@" in parsed.netloc:
        score += 25
        reasons.append("URL contains an @ symbol.")

    if len(url) > 100:
        score += 10
        reasons.append("URL is unusually long.")

    found_keywords = [
        keyword for keyword in URL_KEYWORDS
        if keyword in url.lower()
    ]

    if found_keywords:
        score += min(len(found_keywords) * 5, 20)
        reasons.append(
            "Suspicious keywords: " + ", ".join(found_keywords)
        )

    if hostname.count(".") >= 4:
        score += 15
        reasons.append("URL has an unusually large number of subdomains.")

    score = min(score, 100)

    if score >= 70:
        classification = "High Risk"
    elif score >= 35:
        classification = "Medium Risk"
    else:
        classification = "Low Risk"

    if not reasons:
        reasons.append("No suspicious indicators detected.")

    return {
        "score": score,
        "classification": classification,
        "reasons": reasons,
        "url": url
    }


def analyze_email(sender, subject, email_body):

    score = 0
    reasons = []

    combined_text = (subject + " " + email_body).lower()

    # Sender analysis
    if sender:

        if "@" not in sender or sender.count("@") != 1:
            score += 15
            reasons.append("Sender address has an unusual format.")

    else:
        reasons.append("Sender information was not provided.")

    # Subject analysis
    subject_keywords = [
        keyword for keyword in EMAIL_KEYWORDS
        if keyword in subject.lower()
    ]

    if subject_keywords:
        score += min(len(subject_keywords) * 10, 30)
        reasons.append(
            "Suspicious subject indicators: " +
            ", ".join(subject_keywords)
        )

    # Body analysis
    body_keywords = [
        keyword for keyword in EMAIL_KEYWORDS
        if keyword in email_body.lower()
    ]

    if body_keywords:
        score += min(len(body_keywords) * 5, 25)
        reasons.append(
            "Suspicious body indicators: " +
            ", ".join(body_keywords)
        )

    # Extract URLs
    url_pattern = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'

    extracted_urls = re.findall(
        url_pattern,
        email_body,
        flags=re.IGNORECASE
    )

    extracted_urls = [
        url.rstrip(".,;:!?)]}")
        for url in extracted_urls
    ]

    suspicious_link_count = 0

    for link in extracted_urls:

        link_result = analyze_url(link)

        if link_result["score"] >= 35:
            suspicious_link_count += 1

    if extracted_urls:
        reasons.append(
            f"Email contains {len(extracted_urls)} embedded URL(s)."
        )

    if suspicious_link_count:
        score += min(suspicious_link_count * 15, 30)
        reasons.append(
            f"{suspicious_link_count} embedded link(s) "
            "have suspicious indicators."
        )

    # Sensitive information request
    sensitive_patterns = [
        r"\b(?:send|share|provide|enter|submit)\b.{0,40}\b(?:otp|password|pin)\b",
        r"\b(?:otp|password|pin)\b.{0,40}\b(?:send|share|provide|enter|submit)\b"
    ]

    if any(
        re.search(pattern, combined_text, re.IGNORECASE)
        for pattern in sensitive_patterns
    ):
        score += 15
        reasons.append(
            "Email may be requesting sensitive authentication information."
        )

    score = min(score, 100)

    if score >= 70:
        classification = "High Risk"
    elif score >= 35:
        classification = "Medium Risk"
    else:
        classification = "Low Risk"

    if not reasons:
        reasons.append("No suspicious indicators detected.")

    return {
        "score": score,
        "classification": classification,
        "reasons": reasons,
        "urls": extracted_urls,
        "sender": sender,
        "subject": subject
    }
