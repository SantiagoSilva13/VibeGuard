#!/usr/bin/env python3
"""
VibeGuard - Security Scanner for AI-Generated Codebases
Scans for common vulnerabilities in apps built with AI tools.
Author: [Your Name]
Usage: python vibeguard.py /path/to/project
"""

import os
import re
import sys
import json
from datetime import datetime
from pathlib import Path

# ---------- Configuration ----------

SKIP_DIRS = {'.git', 'node_modules', '__pycache__', 'venv', '.venv', 'dist', 'build', '.next'}
SCAN_EXTENSIONS = {'.py', '.js', '.ts', '.jsx', '.tsx', '.env', '.json', '.yml', '.yaml', '.toml', '.config', '.java', '.cs'}

# ---------- Vulnerability Patterns ----------

SECRET_PATTERNS = [
    (r'sk-[a-zA-Z0-9]{20,}', 'CRITICAL', 'OpenAI API Key exposed'),
    (r'sk_live_[a-zA-Z0-9]{20,}', 'CRITICAL', 'Stripe Live Secret Key exposed'),
    (r'AKIA[0-9A-Z]{16}', 'CRITICAL', 'AWS Access Key exposed'),
    (r'(?i)(password|passwd|pwd)\s*[:=]\s*["\'][^"\']{4,}["\']', 'HIGH', 'Hardcoded password'),
    (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\'][^"\']{8,}["\']', 'HIGH', 'Hardcoded API key'),
    (r'(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["\'][^"\']{8,}["\']', 'HIGH', 'Hardcoded secret key'),
    (r'ghp_[a-zA-Z0-9]{36}', 'CRITICAL', 'GitHub Personal Access Token exposed'),
    (r'xox[baprs]-[a-zA-Z0-9-]{10,}', 'CRITICAL', 'Slack Token exposed'),
]

SQL_INJECTION_PATTERNS = [
    (r'execute\s*\(\s*f["\']', 'HIGH', 'SQL query built with f-string (SQL injection risk)'),
    (r'execute\s*\(\s*["\'].*%s.*["\']\s*%', 'HIGH', 'SQL query with string formatting (SQL injection risk)'),
    (r'execute\s*\(\s*["\'].*\+', 'HIGH', 'SQL query with string concatenation (SQL injection risk)'),
    (r'\.raw\s*\(\s*f["\']', 'HIGH', 'Django raw query with f-string (SQL injection risk)'),
    (r'\.extra\s*\(\s*.*%', 'MEDIUM', 'Django extra() with string formatting'),
]

DANGEROUS_FUNCTIONS = [
    (r'\beval\s*\(', 'HIGH', 'eval() usage (code injection risk)'),
    (r'\bexec\s*\(', 'HIGH', 'exec() usage (code injection risk)'),
    (r'pickle\.loads?\s*\(', 'HIGH', 'pickle.load() on untrusted data (RCE risk)'),
    (r'os\.system\s*\(', 'MEDIUM', 'os.system() usage (command injection risk)'),
    (r'subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True', 'HIGH', 'subprocess with shell=True (command injection risk)'),
    (r'yaml\.load\s*\([^)]*\)(?!\s*,\s*Loader)', 'MEDIUM', 'yaml.load() without safe Loader'),
]

CONFIG_PATTERNS = [
    (r'DEBUG\s*=\s*True', 'HIGH', 'DEBUG mode enabled (information disclosure)'),
    (r'allow_origins\s*=\s*\[\s*["\']\*["\']\s*\]', 'HIGH', 'CORS allows all origins'),
    (r'CORS_ORIGIN_ALLOW_ALL\s*=\s*True', 'HIGH', 'CORS allows all origins (Django)'),
    (r'verify\s*=\s*False', 'HIGH', 'TLS verification disabled'),
    (r'csrf_exempt', 'MEDIUM', 'CSRF protection disabled'),
    (r'@app\.route\([^)]*\)\s*\ndef\s+\w+', 'INFO', 'Route without explicit auth decorator (verify manually)'),
]

SUPABASE_PATTERNS = [
    (r'create\s+policy', 'INFO', 'RLS policy detected (good)'),
    (r'alter\s+table.*enable\s+row\s+level\s+security', 'INFO', 'RLS enabled (good)'),
]

# ---------- Scanner Engine ----------

class Finding:
    def __init__(self, severity, title, file, line_num, line_content):
        self.severity = severity
        self.title = title
        self.file = file
        self.line_num = line_num
        self.line_content = line_content.strip()[:120]

    def to_dict(self):
        return {
            'severity': self.severity,
            'title': self.title,
            'file': str(self.file),
            'line': self.line_num,
            'code': self.line_content,
        }

def scan_file(filepath):
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except Exception:
        return findings

    all_patterns = (
        SECRET_PATTERNS +
        SQL_INJECTION_PATTERNS +
        DANGEROUS_FUNCTIONS +
        CONFIG_PATTERNS
    )

    for i, line in enumerate(lines, 1):
        for pattern, severity, title in all_patterns:
            if re.search(pattern, line):
                findings.append(Finding(severity, title, filepath, i, line))
    return findings

def scan_directory(root_path):
    all_findings = []
    root = Path(root_path)
    if not root.exists():
        print(f"[!] Path does not exist: {root_path}")
        sys.exit(1)

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            ext = Path(filename).suffix.lower()
            if ext in SCAN_EXTENSIONS or filename in ('.env', '.env.local', '.env.production'):
                filepath = Path(dirpath) / filename
                all_findings.extend(scan_file(filepath))
    return all_findings

# ---------- Reporting ----------

SEVERITY_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
SEVERITY_COLORS = {
    'CRITICAL': '\033[91m',  # Red
    'HIGH': '\033[93m',      # Yellow
    'MEDIUM': '\033[94m',    # Blue
    'LOW': '\033[92m',       # Green
    'INFO': '\033[90m',      # Gray
}
RESET = '\033[0m'

def print_terminal_report(findings):
    if not findings:
        print(f"\n{'='*60}")
        print("  ✅ No obvious vulnerabilities found.")
        print(f"{'='*60}\n")
        return

    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print(f"\n{'='*60}")
    print("  🔍 VibeGuard Security Scan Results")
    print(f"{'='*60}")
    print(f"  Total findings: {len(findings)}")
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        if sev in counts:
            print(f"    {SEVERITY_COLORS[sev]}{sev}: {counts[sev]}{RESET}")
    print(f"{'='*60}\n")

    for f in findings:
        color = SEVERITY_COLORS.get(f.severity, '')
        print(f"{color}[{f.severity}]{RESET} {f.title}")
        print(f"   File: {f.file}:{f.line_num}")
        print(f"   Code: {f.line_content}")
        print()

def generate_html_report(findings, output_path):
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    rows = ""
    for f in findings:
        rows += f"""
        <tr class="sev-{f.severity.lower()}">
            <td><span class="badge badge-{f.severity.lower()}">{f.severity}</span></td>
            <td>{f.title}</td>
            <td><code>{f.file}:{f.line_num}</code></td>
            <td><code>{f.line_content.replace('<', '&lt;').replace('>', '&gt;')}</code></td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>VibeGuard Security Report</title>
<style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 1200px; margin: 40px auto; padding: 0 20px; background: #f8f9fa; color: #212529; }}
    h1 {{ border-bottom: 3px solid #dc3545; padding-bottom: 10px; }}
    .summary {{ display: flex; gap: 20px; margin: 30px 0; }}
    .card {{ background: white; padding: 20px 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; }}
    .card .num {{ font-size: 2em; font-weight: bold; }}
    .critical {{ color: #dc3545; }} .high {{ color: #fd7e14; }} .medium {{ color: #0d6efd; }} .low {{ color: #198754; }} .info {{ color: #6c757d; }}
    table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
    th {{ background: #343a40; color: white; padding: 12px; text-align: left; }}
    td {{ padding: 10px 12px; border-bottom: 1px solid #dee2e6; font-size: 0.9em; }}
    tr:hover {{ background: #f1f3f5; }}
    .badge {{ padding: 3px 10px; border-radius: 12px; font-size: 0.8em; font-weight: bold; color: white; }}
    .badge-critical {{ background: #dc3545; }} .badge-high {{ background: #fd7e14; }} .badge-medium {{ background: #0d6efd; }} .badge-low {{ background: #198754; }} .badge-info {{ background: #6c757d; }}
    code {{ background: #f1f3f5; padding: 2px 6px; border-radius: 4px; font-size: 0.85em; }}
    .footer {{ margin-top: 40px; text-align: center; color: #6c757d; font-size: 0.85em; }}
</style>
</head>
<body>
    <h1>🛡️ VibeGuard Security Report</h1>
    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    <div class="summary">
        <div class="card"><div class="num critical">{counts.get('CRITICAL', 0)}</div><div>Critical</div></div>
        <div class="card"><div class="num high">{counts.get('HIGH', 0)}</div><div>High</div></div>
        <div class="card"><div class="num medium">{counts.get('MEDIUM', 0)}</div><div>Medium</div></div>
        <div class="card"><div class="num low">{counts.get('LOW', 0)}</div><div>Low</div></div>
        <div class="card"><div class="num info">{counts.get('INFO', 0)}</div><div>Info</div></div>
    </div>
    <table>
        <thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Code</th></tr></thead>
        <tbody>{rows}</tbody>
    </table>
    <div class="footer">Scan performed by VibeGuard — a security scanner for AI-generated codebases.</div>
</body>
</html>"""

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

# ---------- Main ----------

def main():
    if len(sys.argv) < 2:
        print("Usage: python vibeguard.py /path/to/project")
        sys.exit(1)

    target = sys.argv[1]
    print(f"[*] Scanning: {target}")
    print("[*] This may take a moment...\n")

    findings = scan_directory(target)
    print_terminal_report(findings)

    html_path = "vibeguard_report.html"
    generate_html_report(findings, html_path)
    print(f"📄 HTML report saved to: {html_path}")

    json_path = "vibeguard_findings.json"
    with open(json_path, 'w') as f:
        json.dump([f.to_dict() for f in findings], f, indent=2)
    print(f"📊 JSON findings saved to: {json_path}")

if __name__ == "__main__":
    main()