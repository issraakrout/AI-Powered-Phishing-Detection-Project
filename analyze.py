"""
=============================================================
  Interactive Phishing Email Analyzer
  Usage: python analyze.py
  
  Lets you paste any email and get instant analysis.
=============================================================
"""

from detector import PhishingDetector

def get_multiline_input(prompt):
    """Helper to collect multi-line input until user types END."""
    print(prompt)
    print("(Type END on a new line when finished)")
    lines = []
    while True:
        line = input()
        if line.strip() == "END":
            break
        lines.append(line)
    return "\n".join(lines)


def main():
    print("=" * 60)
    print("  INTERACTIVE PHISHING EMAIL ANALYZER")
    print("=" * 60)
    print("  Paste an email below to check if it's phishing.\n")

    detector = PhishingDetector()

    while True:
        print("\n" + "-" * 60)
        subject = input("Email subject: ").strip()
        sender = input("Sender email: ").strip()
        body = get_multiline_input("\nPaste email body:")

        # Optional headers
        print("\nDo you have email header info? (y/n): ", end="")
        has_headers = input().strip().lower() == "y"
        headers = {}
        if has_headers:
            print("Authentication-Results header (paste or leave blank): ", end="")
            auth = input().strip()
            if auth:
                headers["Authentication-Results"] = auth
            print("Reply-To (leave blank if none): ", end="")
            reply_to = input().strip()
            if reply_to:
                headers["Reply-To"] = reply_to

        email = {
            "subject": subject,
            "sender": sender,
            "body": body,
            "headers": headers
        }

        result = detector.analyze(email)
        detector.print_report(result)
        detector.save_report(result)

        print("\nAnalyze another email? (y/n): ", end="")
        again = input().strip().lower()
        if again != "y":
            print("\nThank you for using the Phishing Detector. Stay safe!")
            break


if __name__ == "__main__":
    main()
