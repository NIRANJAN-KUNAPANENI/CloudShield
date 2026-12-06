import json
import re
import sys
from pathlib import Path

SEVERITY_WEIGHTS = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10}


def scan_iam_policy(file_path: Path):
    findings = []
    data = json.loads(file_path.read_text(encoding="utf-8"))
    statements = data.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for idx, stmt in enumerate(statements, start=1):
        if stmt.get("Effect") != "Allow":
            continue

        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        principal = stmt.get("Principal")

        if "*" in actions or any(a.endswith(":*") for a in actions):
            findings.append((
                "CRITICAL",
                f"Statement #{idx}: Wildcard action detected ({actions}).",
                "Apply least-privilege by specifying exact AWS actions."
            ))

        if "*" in resources:
            findings.append((
                "HIGH",
                f"Statement #{idx}: Wildcard resource '*' grants broad access.",
                "Restrict Resource to specific ARNs."
            ))

        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
            findings.append((
                "CRITICAL",
                f"Statement #{idx}: Publicly open Principal '*' detected.",
                "Limit Principal to trusted AWS account IDs or IAM roles."
            ))

    return findings


def scan_dockerfile(file_path: Path):
    findings = []
    content = file_path.read_text(encoding="utf-8")
    lines = content.splitlines()

    if not any(line.strip().startswith("USER ") and "root" not in line.lower() for line in lines):
        findings.append((
            "HIGH",
            "Container runs as root (missing non-root USER instruction).",
            "Add a dedicated non-root user (e.g., USER appuser)."
        ))

    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("FROM ") and (":latest" in stripped or ":" not in stripped.split()[1]):
            findings.append((
                "MEDIUM",
                f"Line {i}: Unpinned base image '{stripped}'.",
                "Pin image to a specific version tag or SHA digest."
            ))
        if re.search(r"(API_KEY|SECRET|PASSWORD|TOKEN)\s*=", stripped, re.IGNORECASE):
            findings.append((
                "CRITICAL",
                f"Line {i}: Possible hardcoded secret detected.",
                "Inject secrets at runtime using environment variables or a secrets manager."
            ))
        if "chmod 777" in stripped:
            findings.append((
                "HIGH",
                f"Line {i}: Overly permissive file permissions (chmod 777).",
                "Use restrictive permissions like chmod 750 or 644."
            ))

    return findings


def print_report(file_path: Path, findings):
    penalty = sum(SEVERITY_WEIGHTS[sev] for sev, _, _ in findings)
    score = max(0, 100 - penalty)

    print(f"\n=== CloudShield Security Report: {file_path} ===")
    if not findings:
        print("Status: PASS | Security Score: 100/100 (No issues found)\n")
        return

    for sev, issue, fix in findings:
        print(f"[{sev}] {issue}")
        print(f"   -> Fix: {fix}")

    print(f"\nTotal Issues: {len(findings)} | Security Score: {score}/100\n")


def main():
    if len(sys.argv) < 2:
        print("Usage: python cloudshield.py <iam_policy.json | Dockerfile>")
        sys.exit(1)

    target = Path(sys.argv[1])
    if not target.exists():
        print(f"Error: File '{target}' not found.")
        sys.exit(1)

    if target.suffix.lower() == ".json":
        findings = scan_iam_policy(target)
    else:
        findings = scan_dockerfile(target)

    print_report(target, findings)


if __name__ == "__main__":
    main()
