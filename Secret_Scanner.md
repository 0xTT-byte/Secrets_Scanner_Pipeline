# Secrets Scanner 
# CI/CD Security Pipeline

## 1.2 Technical Stack 
- GitHub Actions: CI/CD automation platform -- runs scnans on push/PR events
- gitleaks: Primary secrets scanner -- detect 150+ secret patterns
- truffleHog: Secondary scanner -- finds high-entropy strings in git history 
- python3: Pre-commit hook script for local developer enforcement 
- YAML: Workflow configuration language for Github actions
- pre-commit: Framework for managing and running local git hooks

### Portfolio Strategy 
Do not just run the scanner. show that you configured custom rules, integrated it into a real pipeline, and documented the security rationale. This demonstrates Sucurity Engineering thinking, not just tool usage.

secrets-scanner-pipeline/
├── .github/
│   └── workflows/
│       └── secrets-scan.yml      # GitHub Actions workflow
├── scripts/
│   └── pre_commit_scan.py        # Local hook script
├── .gitleaks.toml                # Custom gitleaks config
├── .pre-commit-config.yaml       # pre-commit framework config
└── README.md                     # Project documentation

## 2.2 Step 2: install & Configure gitleaks 
wget https://github.com/gitleaks/gitleaks/releases/latest/download/gitleaks_linux_x64.tar.gz

tar -xzf gitleaks_linux_x64.tar.gz

sudo mv gitleaks /usr/local/bin/

```
<!-- Test on my own repo -->
gitleaks detect --source . --verbose

# .gitleaks.toml
title = "Omar fattouh - Custom Secret Scanner"

[extend]
useDefault = true # Keep all built-in rules

[[rules]]
id = "custom-internal-token"
description = "Detects internal company API tokens"
regex = '(?!) (crop_token|internal_key) [_-]?[a-z0-9] {16,}'
severity = "HIGH"

[[rules]]
id = "private-key-comment"
description = "Detects BEGIN PRIVATE KEY bocks"
regex = '-----BEGIN (RSA |EC )?PRIVATE KEY-----'
severity = "CRITICAL" 
```

## 2.3 Step 3: Build the GitHub Actions Workflow 
<!-- This is the core of the project. Create .github/workflows/secret-scan.yml -- the pipeline that triggers automatically on every push and pull request -->
```
# .github/workflow/secrets-scan.yml
name: Secrets Scanner Pipeline 

on:
push:
branches: ["**"]    # Scan ALL branches on push
pull_reqest: 
branches: [main]    # Scan PRs targeting main 
jobs:
gitleaks-scan:
name: gitleaks - Secret Detection
runs-on: ubutnu-latest 
steps:
- name: Checkout code
uses: actions/checkout@v4
with:
fetch-depth: 0      # Full history for git log scanning 

- name: Run gitleaks
uses: gitleaks/gitleaks-action@v2
env:
GITHUB_TOKEN: ${{ secret.GITHUB_TOKEN }}
GITLEAKS_CONFIG: .gitleaks.toml
GITLEAKS_ENABLE_COMMENTS: true

- name: Run gitleaks
uses: gitleaks/gitleaks -action@v2
env:
GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
GITLEAKS_CONFIG: .gitleaks.toml
GITLEAKS_ENABLE_COMMENTS: true

- name: Upload scan report
if: always()        # Uploadeven if scans fails
uses: action/upload-artifact@v4
with: 
name: gitleaks-report
path: results.sarif
```

## Step 4: Simulate a Secret Leak
<!-- This step proves the pipeline works. Create a test file with a fake secret, push it, and show the pipeline catching it. NEVER USE REAL CREDENTIALS - use obviously fake test values-->

```
# Step 1: create a file with a fake AWS key (for testing only)

cat &gt; test_leak.py &lt;&lt; EOF

# This is a test file to verify the scanner works
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
EOF 

# Step 2: commit and push
git add test_leak.py
git commit -m "test: verify secrets scanner detects AWS keys"
git push origin main

# Step 3: watch the Actions tab - the workflow should FAIL 
# and annotate the PR with the exact line containing the secret 
```

## 2.5 Step 5: Advanced -- Python Pre-commit Hook
Enforce sanning locally before a developer can even push. This adds a second layer of defense and shows systems-level thinking. Create scripts/pre_commit_scan.py

```
#!/use/bin/env python3
"""
Pre-commit hook: blooks commits containing secrets.
Runs gitleaks on staged files only for fast feedback.
"""

import subprocess, sys, json, datetime

LOG_FILE = "investigation_log.txt"

def scan_staged_files():
result = subprocess.run(
    ["gitleaks", "protect", "--staged", "--report-format", "json", "--report-path", "/tmp/gl_report.json"], 
    capture_output=True, text=True
)

return result.returncode, "/tmp/gl_report.json"

def log_findings(report_path):
"""Simulate case management by logging findings."""
try:
with open(report_path) as d:
findings = json.load(f)
with open(LOG_FILE, "a") as log:
ts = datetime.datetime.now().isoformat()
log.write(f"\n[{ts}] SECRET DETECTED\n")
for item in findings:
log.write(f" Rule : {item['RuleID]}\n")
log.write(f" File : {item['File]}\n")
log.wirte(f" Line : {item['StartLine']}\n")
log.write(f" Match : {item['Secret'] [:8]}...REDACTED\n")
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
```
### Register the hook with pre-commit framework:
```
# .pre-commit-config.yaml
repos:
- repo: local
hook:
- id: secrets-scanner
name: Secret Scanner (gitleaks)
entry: python scripts/pre_commit_scan.py
language: python 
stages: [commit]
pass_filenames: false

# Install and activate
pip install pre-commit

pre-commit install

# now every git commit runs your scanner first :) 
```

# 3 Understanding the Results

## 3.1 Reading gitleaks Output
A typical gitleaks finding looks like this:

```
{
    "Description": "AWS Access Token",
    "StartLine": 4,
    "Endline": 4, 
    "StartColumn: 24, 
    "Match": "AKIAIOSFODNN7EXAMPLE",
    "Secret": "AKIAIOSFODNN7EXAMPLE",
    "File": "test_leak.py",
    "SymlinkFile": "", 
    "Commit": "a3f2b1c...",
    "Entropy": 3.32, 
    "Author": "Omar Fattouh"
    "Date": "2026-4-18T10:00:00Z",
    "RuleID": "aws-access-token",
    "Tags": ["key", "AWS"]
}
```
### Field ---> Meaning 

- Description: Human-readable name of the secret type detected 
- StartLine: Exact line number in the file -- makes remediation instant 
- Secret: The actual leaked value (redact before sharing screenshots)
- Entropy: Shannon entropy score -- high values (>3.5) indicate random keys
- RuleID: The detection rule that matched -- shows WHY it was flagged
- Commit: Git commit hash -- used for incident response and git history review

## 3.2 MITRE ATT&CK Mapping
Document the security rationale by mapping this project to the MITRE ATT&CK; framework. This shows you understand threat context, not just tool output 

- T1552.001: Credentials In Files -- attackers search code repos for hardcoded credentials
- T1552.004: Private Keys -- private key material committed to source control 
- T1078: Valid Accounts -- stolen API keys used for initial access to cloud services
- T1530: Data from Cloud Storage -- leaked keys used to access S3 buckets or blobs

■ Writeup Tip
In your GitHub README, add a section called "Threat Model" that explains: "This pipeline detects
T1552.001 (Credentials in Files). A developer accidentally commits an AWS key. Without this control,
the key is discoverable in the public git history within minutes of pushing. This pipeline blocks the
commit at source and alerts within 30 seconds via GitHub Actions."

# 4 GitHub Showcase Checklist
1) GitHub Actions workflow file: ./github/workflows/secrets-scan.yml with inline comments explaining each step
2) Custom gitleaks config: .gitleaks.toml with at least 20 custom rules beyond the defaults
3) Python pre-commit hook: scripts/pre_commit_scan.py with logging to investigation_log.txt 
4) CI pipeline screenshot: Show the Actions tab with a FAILED run and gitleaks output highlighting the secret
5) Clean run screenshot: Show a passing green run after removing the test secret
6) investigation_log.txt sample: A sample log showing timestamped findings in the case-management format
7) README.md: Includes: project purpose, architecture diagram, setup instructions, threat model (MITRE IDs), and lessons learned.
8) Architecture diagram: Draw.io Excalidraw diagram showing: Developer --> git commit --> pre-commit hook --> GitHub Push --> Actions --> gitleaks --> PASS/FAIL