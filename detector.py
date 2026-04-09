"""
=============================================================
  AI-Powered Phishing Email Detection System
  Author: [Issra AKROUT]
  Description: Detects phishing emails using rule-based +
               ML classification. 100% free
=============================================================
"""

import re
import json
import os
from datetime import datetime

# ── Try to import ML libraries (optional but recommended) ──
try:
    import pandas as pd
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.pipeline import Pipeline
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    print("[INFO] ML libraries not found. Running rule-based mode only.")
    print("[INFO] Install with: pip install scikit-learn pandas numpy")


# ─────────────────────────────────────────────────────────────
#  SECTION 1: RULE-BASED ENGINE
# ─────────────────────────────────────────────────────────────

PHISHING_KEYWORDS = [
    "verify your account", "confirm your password", "click here immediately",
    "your account will be suspended", "update your billing", "unusual activity",
    "you have won", "claim your prize", "limited time offer", "act now",
    "dear customer", "dear user", "kindly provide", "login details",
    "reset your password immediately", "security alert", "urgent action required",
    "validate your email", "your account has been compromised",
    "free gift", "congratulations you have been selected"
]

SUSPICIOUS_DOMAINS = [
    "paypa1.com", "arnazon.com", "g00gle.com", "micros0ft.com",
    "app1e.com", "faceb00k.com", "netfl1x.com", "bankofamerica-secure.com",
    "secure-login-paypal.com", "account-update-amazon.com"
]

SUSPICIOUS_PATTERNS = [
    r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",   # IP address links
    r"http://(?!https)",                                  # Plain HTTP (not HTTPS)
    r"[a-z0-9-]+\.(xyz|tk|ml|ga|cf|gq|top)\b",          # Cheap/free domains
    r"\b(password|passwd|pwd|login|credentials)\b",      # Credential words
    r"<[^>]+style\s*=\s*['\"]display\s*:\s*none",        # Hidden elements
]


def analyze_headers(headers: dict) -> dict:
    """Analyze email headers for spoofing indicators."""
    results = {
        "spf_pass": False,
        "dkim_pass": False,
        "dmarc_pass": False,
        "sender_mismatch": False,
        "reply_to_mismatch": False,
        "suspicious_origin": False,
        "flags": []
    }

    # Check SPF
    authentication = headers.get("Authentication-Results", "").lower()
    if "spf=pass" in authentication:
        results["spf_pass"] = True
    elif "spf=fail" in authentication or "spf=softfail" in authentication:
        results["flags"].append("SPF authentication FAILED — sender may be spoofed")

    # Check DKIM
    if "dkim=pass" in authentication:
        results["dkim_pass"] = True
    elif "dkim=fail" in authentication:
        results["flags"].append("DKIM signature FAILED — email may be tampered")

    # Check DMARC
    if "dmarc=pass" in authentication:
        results["dmarc_pass"] = True
    elif "dmarc=fail" in authentication:
        results["flags"].append("DMARC policy FAILED — high risk of spoofing")

    # Check From vs Reply-To mismatch
    from_addr = headers.get("From", "")
    reply_to = headers.get("Reply-To", "")
    if reply_to and from_addr:
        from_domain = re.search(r"@([\w.]+)", from_addr)
        reply_domain = re.search(r"@([\w.]+)", reply_to)
        if from_domain and reply_domain:
            if from_domain.group(1) != reply_domain.group(1):
                results["reply_to_mismatch"] = True
                results["flags"].append(
                    f"Reply-To domain ({reply_domain.group(1)}) differs from "
                    f"From domain ({from_domain.group(1)}) — suspicious"
                )

    # Check for suspicious origin IPs in Received headers
    received = headers.get("Received", "")
    if re.search(r"from\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", received):
        results["suspicious_origin"] = True
        results["flags"].append("Email originated from a raw IP address — suspicious")

    return results


def rule_based_scan(subject: str, body: str, sender: str = "") -> dict:
    """Run rule-based phishing detection on email content."""
    score = 0
    flags = []
    body_lower = body.lower()
    subject_lower = subject.lower()
    full_text = f"{subject_lower} {body_lower}"

    # ── Keyword scan ──
    keyword_hits = []
    for kw in PHISHING_KEYWORDS:
        if kw in full_text:
            keyword_hits.append(kw)
            score += 15
    if keyword_hits:
        flags.append(f"Phishing keywords detected: {', '.join(keyword_hits[:3])}" +
                     (f" (+{len(keyword_hits)-3} more)" if len(keyword_hits) > 3 else ""))

    # ── Suspicious domain scan ──
    for domain in SUSPICIOUS_DOMAINS:
        if domain in full_text:
            flags.append(f"Known fake domain found: {domain}")
            score += 40

    # ── Regex pattern scan ──
    for pattern in SUSPICIOUS_PATTERNS:
        matches = re.findall(pattern, full_text, re.IGNORECASE)
        if matches:
            flags.append(f"Suspicious pattern: {matches[0][:60]}")
            score += 25

    # ── Urgency language ──
    urgency_words = ["urgent", "immediately", "asap", "right now", "expires today",
                     "last chance", "24 hours", "account suspended"]
    urgency_hits = [w for w in urgency_words if w in full_text]
    if len(urgency_hits) >= 2:
        flags.append(f"High urgency language: {', '.join(urgency_hits)}")
        score += 20

    # ── All-caps words (shouting = pressure tactic) ──
    caps_words = re.findall(r'\b[A-Z]{4,}\b', body)
    if len(caps_words) > 3:
        flags.append(f"Excessive ALL-CAPS text ({len(caps_words)} instances) — pressure tactic")
        score += 10

    # ── Excessive exclamation marks ──
    exclamations = body.count("!")
    if exclamations > 3:
        flags.append(f"Excessive exclamation marks ({exclamations}) — manipulation tactic")
        score += 10

    # ── Generic salutation (no name) ──
    generic_greetings = ["dear customer", "dear user", "dear account holder",
                         "dear member", "hello user"]
    for g in generic_greetings:
        if g in body_lower:
            flags.append(f"Generic greeting '{g}' — not personalized, mass phishing indicator")
            score += 15
            break

    # ── Classify based on score ──
    score = min(score, 100)
    if score >= 60:
        label = "PHISHING"
    elif score >= 30:
        label = "SUSPICIOUS"
    else:
        label = "SAFE"

    return {
        "label": label,
        "score": score,
        "flags": flags,
        "keyword_hits": keyword_hits
    }


# ─────────────────────────────────────────────────────────────
#  SECTION 2: ML ENGINE (scikit-learn)
# ─────────────────────────────────────────────────────────────

def get_training_data():
    """Built-in training dataset — no download needed."""
    data = [
        # (text, label)  label: 1 = phishing, 0 = safe
        ("verify your account immediately your account will be suspended click here", 1),
        ("dear customer your paypal account has been compromised update billing now", 1),
        ("congratulations you have won a free gift claim your prize act now limited time", 1),
        ("urgent security alert unusual activity detected on your account login immediately", 1),
        ("dear user confirm your password to avoid account suspension urgent action required", 1),
        ("your netflix account has been suspended update payment details immediately", 1),
        ("you have been selected for a free iphone click here to claim your reward today", 1),
        ("kindly provide your login details to restore access to your account asap", 1),
        ("your amazon order has been placed we will notify you when it ships", 0),
        ("please find attached the meeting notes from yesterday afternoon", 0),
        ("hi team the sprint review is scheduled for friday at 3pm please confirm", 0),
        ("your monthly bank statement is now available log in to view", 0),
        ("thanks for your purchase your receipt is attached have a great day", 0),
        ("the project deadline has been moved to next friday please update your tasks", 0),
        ("just following up on our conversation from last week let me know your thoughts", 0),
        ("happy birthday wishing you all the best on your special day", 0),
        ("your package has been shipped tracking number 123456789 estimated delivery friday", 0),
        ("reminder your dentist appointment is tomorrow at 10am please arrive 5 minutes early", 0),
        ("dear account holder your online banking password must be reset immediately click here", 1),
        ("validate your email address to continue using our services or account will be deleted", 1),
        ("security breach detected on your account provide credentials to secure it now", 1),
        ("hello this is a reminder about the team lunch next thursday at noon", 0),
        ("your subscription renewal is coming up you can manage it in account settings", 0),
        ("please review and sign the attached contract before the end of the week", 0),
    ]
    texts = [d[0] for d in data]
    labels = [d[1] for d in data]
    return texts, labels


def train_ml_model():
    """Train a simple ML model on built-in data."""
    if not ML_AVAILABLE:
        return None

    texts, labels = get_training_data()

    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=500,
            stop_words='english'
        )),
        ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
    ])

    pipeline.fit(texts, labels)
    return pipeline


# ─────────────────────────────────────────────────────────────
#  SECTION 3: COMBINED ANALYZER
# ─────────────────────────────────────────────────────────────

class PhishingDetector:
    def __init__(self):
        print("Initializing Phishing Detection System...")
        self.ml_model = None
        if ML_AVAILABLE:
            print("  Training ML model on built-in dataset...")
            self.ml_model = train_ml_model()
            print("  ML model ready.")
        print("  Rule-based engine ready.")
        print("System ready.\n")

    def analyze(self, email: dict) -> dict:
        """
        Full analysis of an email.
        email = {
            "subject": str,
            "body": str,
            "sender": str,        (optional)
            "headers": dict       (optional)
        }
        """
        subject = email.get("subject", "")
        body = email.get("body", "")
        sender = email.get("sender", "")
        headers = email.get("headers", {})

        # ── Rule-based analysis ──
        rule_result = rule_based_scan(subject, body, sender)

        # ── ML analysis ──
        ml_result = None
        ml_confidence = None
        if self.ml_model:
            full_text = f"{subject} {body}"
            ml_pred = self.ml_model.predict([full_text])[0]
            ml_proba = self.ml_model.predict_proba([full_text])[0]
            ml_confidence = round(max(ml_proba) * 100, 1)
            ml_label = "PHISHING" if ml_pred == 1 else "SAFE"
            ml_result = {"label": ml_label, "confidence": ml_confidence}

        # ── Header analysis ──
        header_result = analyze_headers(headers) if headers else None

        # ── Final verdict (combine rule + ML) ──
        final_label = rule_result["label"]
        if ml_result:
            # If both agree on PHISHING → definitive
            # If ML says PHISHING but rules say SAFE → upgrade to SUSPICIOUS
            if ml_result["label"] == "PHISHING" and final_label == "SAFE":
                final_label = "SUSPICIOUS"
            elif ml_result["label"] == "PHISHING" and final_label == "SUSPICIOUS":
                final_label = "PHISHING"

        # ── Build report ──
        result = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "email_subject": subject,
            "sender": sender,
            "final_verdict": final_label,
            "risk_score": rule_result["score"],
            "rule_based": rule_result,
            "ml_analysis": ml_result,
            "header_analysis": header_result,
            "explanation": self._explain(final_label, rule_result, ml_result),
            "recommendations": self._recommend(final_label)
        }
        return result

    def _explain(self, label, rule_result, ml_result):
        """Generate a plain-language explanation."""
        if label == "PHISHING":
            base = "This email shows strong signs of being a phishing attack."
        elif label == "SUSPICIOUS":
            base = "This email has some suspicious characteristics. Treat with caution."
        else:
            base = "This email appears to be safe based on current analysis."

        if rule_result["flags"]:
            base += f" Key indicators found: {'; '.join(rule_result['flags'][:2])}."
        if ml_result:
            base += f" ML model classified it as {ml_result['label']} with {ml_result['confidence']}% confidence."
        return base

    def _recommend(self, label):
        """Return actionable recommendations."""
        if label == "PHISHING":
            return [
                "Do NOT click any links in this email",
                "Do NOT provide any personal information",
                "Report this email to your IT/security team",
                "Delete the email immediately",
                "If you clicked a link, change your passwords immediately"
            ]
        elif label == "SUSPICIOUS":
            return [
                "Verify the sender by contacting them through a different channel",
                "Hover over links before clicking to check the real URL",
                "Do not provide sensitive information until verified",
                "When in doubt, report to your security team"
            ]
        else:
            return [
                "Email appears safe — standard caution still applies",
                "Never share passwords via email",
                "Keep your security software updated"
            ]

    def print_report(self, result: dict):
        """Print a formatted terminal report."""
        verdict_colors = {
            "PHISHING": "\033[91m",   # Red
            "SUSPICIOUS": "\033[93m", # Yellow
            "SAFE": "\033[92m"        # Green
        }
        reset = "\033[0m"
        color = verdict_colors.get(result["final_verdict"], "")

        print("=" * 60)
        print("  PHISHING DETECTION REPORT")
        print("=" * 60)
        print(f"  Date/Time : {result['timestamp']}")
        print(f"  Subject   : {result['email_subject'][:50]}")
        print(f"  Sender    : {result['sender'] or 'Not provided'}")
        print("-" * 60)
        print(f"  VERDICT   : {color}{result['final_verdict']}{reset}")
        print(f"  Risk Score: {result['risk_score']}/100")
        print("-" * 60)
        print("  EXPLANATION:")
        print(f"  {result['explanation']}")
        print("-" * 60)

        if result["rule_based"]["flags"]:
            print("  RED FLAGS DETECTED:")
            for flag in result["rule_based"]["flags"]:
                print(f"    ⚠  {flag}")
            print("-" * 60)

        if result["ml_analysis"]:
            ml = result["ml_analysis"]
            print(f"  ML MODEL: {ml['label']} ({ml['confidence']}% confidence)")
            print("-" * 60)

        print("  RECOMMENDATIONS:")
        for i, rec in enumerate(result["recommendations"], 1):
            print(f"  {i}. {rec}")
        print("=" * 60)
        print()

    def save_report(self, result: dict, filepath: str = None):
        """Save the analysis result as JSON."""
        if filepath is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = f"reports/report_{ts}.json"
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w") as f:
            json.dump(result, f, indent=2)
        print(f"Report saved to: {filepath}")
        return filepath


# ─────────────────────────────────────────────────────────────
#  SECTION 4: MAIN — RUN DEMO ANALYSIS
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    detector = PhishingDetector()

    # ── Sample emails to analyze ──
    test_emails = [
        {
            "name": "Email #1 — Phishing Attempt",
            "subject": "URGENT: Your PayPal account has been compromised!",
            "sender": "security@paypa1-secure.com",
            "body": """Dear Customer,

We have detected unusual activity on your PayPal account. Your account will be 
SUSPENDED within 24 hours if you do not verify your details immediately.

Click here to confirm your password and billing information:
http://paypa1-secure.com/verify?token=abc123

Failure to act NOW will result in permanent account closure.

PayPal Security Team""",
            "headers": {
                "From": "security@paypa1-secure.com",
                "Reply-To": "collect@malicious-server.ru",
                "Authentication-Results": "spf=fail; dkim=fail; dmarc=fail",
                "Received": "from 185.234.12.44 (unknown)"
            }
        },
        {
            "name": "Email #2 — Suspicious Email",
            "subject": "Your account requires attention",
            "sender": "support@amazon-accounts-update.com",
            "body": """Hello,

There is an issue with your account. Please log in to review recent activity.

Thank you,
Customer Support""",
            "headers": {
                "From": "support@amazon-accounts-update.com",
                "Authentication-Results": "spf=softfail; dkim=pass; dmarc=fail"
            }
        },
        {
            "name": "Email #3 — Legitimate Email",
            "subject": "Team meeting notes — Thursday Sprint Review",
            "sender": "sarah.johnson@company.com",
            "body": """Hi team,

Please find below the notes from Thursday's sprint review meeting.

Action items:
- John: Complete the dashboard component by next Tuesday
- Maria: Review the API documentation
- Team: Sprint planning is scheduled for Monday at 10am

Let me know if I missed anything.

Best,
Sarah""",
            "headers": {
                "From": "sarah.johnson@company.com",
                "Authentication-Results": "spf=pass; dkim=pass; dmarc=pass"
            }
        }
    ]

    # ── Analyze each email ──
    all_results = []
    for email in test_emails:
        print(f"\n{'─'*60}")
        print(f"  Analyzing: {email['name']}")
        print(f"{'─'*60}")
        result = detector.analyze(email)
        detector.print_report(result)
        filepath = detector.save_report(result)
        all_results.append(result)

    # ── Summary ──
    print("\n" + "=" * 60)
    print("  ANALYSIS SUMMARY")
    print("=" * 60)
    for email, result in zip(test_emails, all_results):
        verdict = result["final_verdict"]
        score = result["risk_score"]
        print(f"  {email['name'][:35]:<35} → {verdict} (score: {score}/100)")
    print("=" * 60)
    print(f"\n  Total analyzed: {len(all_results)} emails")
    phishing_count = sum(1 for r in all_results if r["final_verdict"] == "PHISHING")
    suspicious_count = sum(1 for r in all_results if r["final_verdict"] == "SUSPICIOUS")
    print(f"  Phishing: {phishing_count} | Suspicious: {suspicious_count} | Safe: {len(all_results) - phishing_count - suspicious_count}")
    print()
