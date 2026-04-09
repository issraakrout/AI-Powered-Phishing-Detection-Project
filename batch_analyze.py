"""
=============================================================
  Batch Email Analyzer
  Usage: python batch_analyze.py emails.json
  
  Analyzes multiple emails from a JSON file and generates
  a summary CSV report.
=============================================================
"""

import json
import csv
import sys
import os
from datetime import datetime
from detector import PhishingDetector


def load_emails_from_json(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def save_csv_summary(results, output_path):
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "timestamp", "subject", "sender", "verdict", "risk_score", "flags"
        ])
        writer.writeheader()
        for r in results:
            writer.writerow({
                "timestamp": r["timestamp"],
                "subject": r["email_subject"],
                "sender": r["sender"],
                "verdict": r["final_verdict"],
                "risk_score": r["risk_score"],
                "flags": " | ".join(r["rule_based"]["flags"])
            })
    print(f"CSV summary saved to: {output_path}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python batch_analyze.py <emails.json>")
        print("\nExpected JSON format:")
        print("""[
  {
    "subject": "Your account is suspended",
    "sender": "support@fakepaypal.com",
    "body": "Dear customer, click here to verify..."
  }
]""")
        sys.exit(1)

    filepath = sys.argv[1]
    if not os.path.exists(filepath):
        print(f"File not found: {filepath}")
        sys.exit(1)

    emails = load_emails_from_json(filepath)
    detector = PhishingDetector()

    print(f"\nAnalyzing {len(emails)} emails...\n")
    results = []
    for i, email in enumerate(emails, 1):
        print(f"[{i}/{len(emails)}] {email.get('subject', 'No subject')[:50]}")
        result = detector.analyze(email)
        results.append(result)
        detector.save_report(result, f"reports/email_{i:03d}.json")

    # Print summary
    print("\n" + "=" * 60)
    print("  BATCH ANALYSIS COMPLETE")
    print("=" * 60)
    phishing = sum(1 for r in results if r["final_verdict"] == "PHISHING")
    suspicious = sum(1 for r in results if r["final_verdict"] == "SUSPICIOUS")
    safe = sum(1 for r in results if r["final_verdict"] == "SAFE")
    print(f"  Total: {len(results)} | Phishing: {phishing} | Suspicious: {suspicious} | Safe: {safe}")

    # Save CSV
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = f"reports/batch_summary_{ts}.csv"
    os.makedirs("reports", exist_ok=True)
    save_csv_summary(results, csv_path)
    print("=" * 60)


if __name__ == "__main__":
    main()
