# 🛡️ AI-Powered Phishing Email Detection System

> A free, beginner-friendly Python tool that detects phishing emails using rule-based analysis + machine learning — no API keys, no paid subscriptions.

---

## 📌 Project Overview

Phishing emails are the #1 entry point for cyberattacks, responsible for 91% of all breaches. This project builds an automated phishing detection system that:

- **Classifies emails** as `PHISHING`, `SUSPICIOUS`, or `SAFE`
- **Explains threats** in plain, non-technical language
- **Generates reports** with risk scores and red flags
- **Runs 100% locally** — no internet connection needed after setup

---

## 🧠 How It Works

The system uses a **2-layer detection approach**:

### Layer 1 — Rule-Based Engine
Scans email content for known phishing patterns:
- ✅ 20+ phishing keywords (`verify your account`, `urgent action required`, etc.)
- ✅ Fake/spoofed domains (`paypa1.com`, `arnazon.com`, `g00gle.com`)
- ✅ Suspicious URL patterns (raw IP links, free TLDs like `.tk`, `.xyz`)
- ✅ Pressure tactics (urgency language, ALL-CAPS, excessive `!!!`)
- ✅ Generic salutations (`Dear Customer`) — bulk mail indicator

### Layer 2 — ML Classifier (scikit-learn)
- **Algorithm**: Random Forest (100 decision trees)
- **Features**: TF-IDF vectorization with bigrams
- **Output**: `PHISHING` / `SAFE` + confidence percentage

### Email Header Analysis
Checks authentication records for spoofing:
- SPF (Sender Policy Framework)
- DKIM (DomainKeys Identified Mail)
- DMARC (Domain-based Message Authentication)
- Reply-To mismatch detection

---

## 📂 Project Structure

```
phishing_detector/
│
├── detector.py          # Core detection engine (run this for demo)
├── analyze.py           # Interactive CLI — paste any email to analyze
├── batch_analyze.py     # Analyze multiple emails from a JSON file
│
├── samples/
│   └── sample_emails.json   # 5 sample emails for testing
│
├── reports/
│   └── *.json           # Auto-generated JSON reports per email
│
└── README.md
```

---

## 🚀 Getting Started

### 1. Prerequisites
- Python 3.7 or higher
- pip (comes with Python)

### 2. Install Dependencies
```bash
pip install scikit-learn pandas numpy
```

### 3. Run the Demo
```bash
python detector.py
```
This analyzes 3 built-in sample emails and prints detailed reports to the terminal.

### 4. Analyze Your Own Email (Interactive)
```bash
python analyze.py
```
You'll be prompted to paste any email subject, sender, and body text.

### 5. Batch Analyze Multiple Emails
```bash
python batch_analyze.py samples/sample_emails.json
```
Analyzes all emails in the JSON file and saves a CSV summary to `reports/`.

---

## 📊 Sample Output

```
============================================================
  PHISHING DETECTION REPORT
============================================================
  Date/Time : 2026-04-09 15:50:42
  Subject   : URGENT: Your PayPal account has been compromised!
  Sender    : security@paypa1-secure.com
------------------------------------------------------------
  VERDICT   : PHISHING
  Risk Score: 100/100
------------------------------------------------------------
  EXPLANATION:
  This email shows strong signs of being a phishing attack.
  Key indicators: spoofed domain, failed SPF/DKIM/DMARC,
  phishing keywords, urgency language.
  ML model: PHISHING with 89% confidence.
------------------------------------------------------------
  RED FLAGS:
    ⚠  Phishing keywords: 'confirm your password', 'act now'
    ⚠  Suspicious link: http://paypa1-secure.com/verify
    ⚠  High urgency: 'urgent', 'immediately', '24 hours'
    ⚠  Generic greeting: 'dear customer'
------------------------------------------------------------
  RECOMMENDATIONS:
  1. Do NOT click any links in this email
  2. Do NOT provide any personal information
  3. Report this email to your IT/security team
  4. Delete the email immediately
============================================================
```

---

## 📧 Email JSON Format (for batch analysis)

```json
[
  {
    "subject": "Your account is suspended",
    "sender": "support@fakepaypal.com",
    "body": "Dear customer, click here to verify your account...",
    "headers": {
      "Authentication-Results": "spf=fail; dkim=fail; dmarc=fail",
      "Reply-To": "harvest@evil.com"
    }
  }
]
```

The `headers` field is optional.

---

## 🛠️ Technologies Used

| Tool | Purpose |
|------|---------|
| Python 3 | Core language |
| scikit-learn | ML classification |
| TF-IDF Vectorizer | Text feature extraction |
| Random Forest | Classification algorithm |
| pandas / numpy | Data processing |
| JSON / CSV | Report generation |
| GitHub | Version control & sharing |

**Cost: $0.00** — entirely free and open-source.

---

## 📈 Detection Performance

Tested on 5 sample emails (3 phishing, 2 safe):

| Email | Expected | Detected | Result |
|-------|----------|----------|--------|
| PayPal phishing | PHISHING | PHISHING | ✅ Correct |
| Netflix phishing | PHISHING | PHISHING | ✅ Correct |
| Prize scam | PHISHING | PHISHING | ✅ Correct |
| Amazon shipping | SAFE | SAFE | ✅ Correct |
| Team meeting | SAFE | SAFE | ✅ Correct |

---

## 🔮 Future Improvements

- [ ] Web dashboard (Flask/Streamlit)
- [ ] VirusTotal API integration (free tier) for URL reputation checks
- [ ] Larger training dataset (public phishing datasets from Kaggle)
- [ ] Browser extension for real-time email scanning
- [ ] SMTP integration to scan live email inbox

---

## 📚 What I Learned

- How phishing attacks work technically (spoofed headers, typosquatting, SPF/DKIM/DMARC)
- Building ML text classification pipelines with scikit-learn
- The importance of communicating security risks in plain language
- Combining multiple detection methods for better accuracy

---

## 📄 Report

A full professional **Phishing Detection & Awareness Report** is included in this repository. It covers:
- System architecture
- Detailed email analysis with technical findings
- Phishing indicator reference guide
- Prevention guidelines for users and organizations

---

## ⚠️ Disclaimer

This project is for **educational purposes only**. Email samples are fictional and created for demonstration. Do not use this as your sole security solution in a production environment.

---

## 👤 Author

**[Issra AKROUT]**  
Cybersecurity Student | Building AI-powered security tools  
[LinkedIn](https://www.linkedin.com/in/issra-akrout/) • [GitHub](https://github.com/issraakrout)

---

*If this project helped you learn something, consider giving it a ⭐ on GitHub!*
