# CloudShield — Cloud IAM & Container Security Scanner

A lightweight static security auditing CLI tool written in Python that detects cloud misconfigurations in **AWS IAM policies** and **Dockerfiles** before deployment.

## Key Security Checks
- **AWS IAM Auditing:** Detects wildcard actions (`*`, `s3:*`), overly permissive resource scopes (`"Resource": "*"`), and public principals (`"Principal": "*"`).
- **Container Hardening:** Flags containers running as `root`, unpinned `:latest` base images, `chmod 777` permissions, and hardcoded API keys/secrets.
- **Automated Risk Scoring:** Calculates a 0–100 security posture score with actionable remediation fixes.

## Usage
```bash
# Scan an AWS IAM policy
python cloudshield.py samples/insecure_iam.json

# Scan a Dockerfile
python cloudshield.py Dockerfile
