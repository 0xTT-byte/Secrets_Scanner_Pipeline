#!/usr/bin/env python3
"""
Pre-commit hook: blocks commits containing secrets.
Runs gitleaks on staged files only for fast feedback.
"""

import subprocess
import sys
import json
import datetime
import os

LOG_FILE = "investigation_log.txt"

def scan_staged_files():
    """Run gitleaks on staged files and report status."""
    # Ensure gitleaks is installed
    try:
        subprocess.run(["gitleaks", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("[ERROR] gitleaks is not installed or not in PATH.")
        return 1, None

    report_path = "/tmp/gl_report.json"
    result = subprocess.run(
        ["gitleaks", "protect", "--staged", "--report-format", "json", "--report-path", report_path],
        capture_output=True, text=True
    )

    return result.returncode, report_path

def log_findings(report_path):
    """Log gitleaks findings to the investigation file."""
    if not report_path or not os.path.exists(report_path):
        return

    try:
        with open(report_path, "r") as f:
            findings = json.load(f)
        
        if not findings:
            return

        with open(LOG_FILE, "a") as log:
            ts = datetime.datetime.now().isoformat()
            log.write(f"\n[{ts}] SECRET DETECTED\n")
            for item in findings:
                log.write(f" Rule : {item.get('RuleID')}\n")
                log.write(f" File : {item.get('File')}\n")
                log.write(f" Line : {item.get('StartLine')}\n")
                # Redact most of the secret for safe logging
                secret = item.get('Secret', '')
                redacted_secret = secret[:8] + "...REDACTED" if len(secret) > 8 else "REDACTED"
                log.write(f" Match : {redacted_secret}\n")
    except Exception as e:
        print(f"Warning: could not write log: {e}")

if __name__ == "__main__":
    code, report = scan_staged_files()
    if code != 0:
        print("\n[BLOCKED] gitleaks detected secrets in staged files!")
        print("Remove secrets before committing.\n")
        log_findings(report)
        sys.exit(1)     # Non-zero exit BLOCKS the commit
    
    print("[OK] No secrets found.")
    sys.exit(0)
