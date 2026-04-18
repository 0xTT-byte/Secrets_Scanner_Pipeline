# Secrets Scanner Pipeline

## Overview
This project implements a multi-layered defense strategy for detecting hardcoded secrets in a development pipeline. It uses **gitleaks** as the core scanning engine, integrated both locally as a pre-commit hook and globally as a GitHub Actions workflow.

### Key Features
- **Local Enforcement**: Blocks commits containing secrets before they are committed.
- **CI/CD Integration**: Automatically scans all pushes and pull requests.
- **Custom Security Rules**: Extended configuration for detecting specialized internal and external tokens.
- **Incident Logging**: Automates the collection of metadata for detected secrets to assist in incident response.

## Technical Stack
- **gitleaks**: Primary secret scanning tool.
- **GitHub Actions**: Pipeline automation.
- **Python 3**: Custom hook script and logging logic.
- **pre-commit**: Git hooks framework.

## Project Structure
```text
Secrets_Scanner/
├── .github/
│   └── workflows/
│       └── secrets-scan.yml      # CI/CD pipeline
├── scripts/
│   └── pre_commit_scan.py        # Local hook logic
├── .gitleaks.toml                # Custom scanner configuration
├── .pre-commit-config.yaml       # Hook framework configuration
├── README.md                     # Documentation
└── test_leak.py                  # Test environment for verification
```

## Security Strategy & Threat Modeling

### MITRE ATT&CK Mapping
- **T1552.001 (Credentials in Files)**: Detects hardcoded credentials in source code.
- **T1552.004 (Private Keys)**: Identifies committed private key material.
- **T1078 (Valid Accounts)**: Prevents the leak of API keys that could lead to initial access.

### Architecture
1. **Developer**: Stages changes.
2. **Local Hook**: Runs `gitleaks protect --staged`. If secrets are found, the commit is BLOCKED and logged.
3. **GitHub Push**: On arrival, GitHub Actions runs `gitleaks detect` on the full commit history.
4. **Outcome**: PASS (Merge) or FAIL (Investigate/Remediate).

## Setup Instructions

1. **Install gitleaks**: Download from [gitleaks GitHub releases](https://github.com/gitleaks/gitleaks/releases).
2. **Install pre-commit**:
   ```bash
   pip install pre-commit
   ```
3. **Install the hook**:
   ```bash
   pre-commit install
   ```
4. **Test the pipeline**: Add a fake secret to `test_leak.py` and attempt to commit.
