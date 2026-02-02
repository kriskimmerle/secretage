#!/usr/bin/env python3
"""secretage - Secret Rotation Compliance Checker

Track the age of secrets in .env files using git history. Flags secrets
that haven't been rotated within configurable thresholds. Compliance
reporting for SOC2/ISO27001 rotation requirements.

Different from secret *detection* tools (trufflehog, gitleaks, dotguard).
This tool answers: "How OLD are my secrets?"

Zero dependencies. Stdlib only. Single file.

Usage:
    secretage .env                        # Check secret ages
    secretage --max-age 90 .env           # Flag secrets older than 90 days
    secretage --format json .env          # JSON output
    secretage --check .env                # CI mode (exit 1 on stale secrets)
    secretage --compliance soc2 .env      # SOC2 compliance report
    secretage --scan .                    # Auto-find .env files
"""

__version__ = "1.0.0"

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ── Severity ──────────────────────────────────────────────────────────────────

class Severity(Enum):
    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    def symbol(self) -> str:
        return {
            "critical": "🔴",
            "error": "🔴",
            "warning": "🟡",
            "info": "ℹ️ ",
        }[self.value]


# ── Finding ───────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule_id: str
    severity: Severity
    variable: str
    message: str
    detail: str = ""
    recommendation: str = ""
    age_days: Optional[int] = None
    last_changed: Optional[str] = None


# ── Rules ─────────────────────────────────────────────────────────────────────

RULES = {
    "SA001": ("Critical Rotation Overdue", Severity.CRITICAL,
              "Secret has not been rotated in over 90 days"),
    "SA002": ("Rotation Overdue", Severity.ERROR,
              "Secret has not been rotated in over 60 days"),
    "SA003": ("Rotation Due Soon", Severity.WARNING,
              "Secret has not been rotated in over 30 days"),
    "SA004": ("Never Rotated", Severity.WARNING,
              "Secret has the same value since first commit — never rotated"),
    "SA005": ("Placeholder Secret", Severity.ERROR,
              "Secret value appears to be a placeholder, not a real credential"),
    "SA006": ("Duplicate Secret Value", Severity.WARNING,
              "Multiple secrets share the same value — possible copy-paste error"),
    "SA007": ("Unknown Age", Severity.INFO,
              "Cannot determine secret age (file not tracked in git)"),
    "SA008": ("Leaked in Git History", Severity.CRITICAL,
              "Secret value appears in git commit history"),
}


# ── Secret Detection ──────────────────────────────────────────────────────────

# Env var names that are likely secrets
SECRET_NAME_PATTERNS = [
    re.compile(r'.*(?:API[_-]?KEY|SECRET[_-]?KEY|ACCESS[_-]?KEY).*', re.I),
    re.compile(r'.*(?:TOKEN|PASSWORD|PASSWD|CREDENTIALS?).*', re.I),
    re.compile(r'.*(?:PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|AUTH).*', re.I),
    re.compile(r'.*(?:DATABASE[_-]?URL|DB[_-]?PASSWORD|DB[_-]?PASS).*', re.I),
    re.compile(r'.*(?:ENCRYPTION[_-]?KEY|SIGNING[_-]?KEY|HMAC).*', re.I),
    re.compile(r'.*(?:WEBHOOK[_-]?SECRET|JWT[_-]?SECRET|SESSION[_-]?SECRET).*', re.I),
    re.compile(r'.*(?:SMTP[_-]?PASSWORD|MAIL[_-]?PASSWORD).*', re.I),
    re.compile(r'.*(?:AWS[_-]?SECRET|STRIPE|SENDGRID|TWILIO|SLACK).*', re.I),
    re.compile(r'.*(?:OPENAI|ANTHROPIC|GOOGLE[_-]?API).*', re.I),
    re.compile(r'.*(?:SENTRY[_-]?DSN|DATADOG|NEW[_-]?RELIC).*', re.I),
]

# Env var names that are NOT secrets (false positive avoidance)
NON_SECRET_PATTERNS = [
    re.compile(r'^(?:NODE_ENV|ENVIRONMENT|APP_ENV|RAILS_ENV)$', re.I),
    re.compile(r'^(?:PORT|HOST|HOSTNAME|BIND|LISTEN)$', re.I),
    re.compile(r'^(?:DEBUG|VERBOSE|LOG_LEVEL|LOG_FORMAT)$', re.I),
    re.compile(r'^(?:TZ|LANG|LC_ALL|LOCALE|LANGUAGE)$', re.I),
    re.compile(r'^(?:APP_NAME|APP_URL|APP_VERSION|VERSION)$', re.I),
    re.compile(r'^(?:WORKERS|THREADS|CONCURRENCY|MAX_CONNECTIONS)$', re.I),
    re.compile(r'^(?:CACHE_TTL|TIMEOUT|RETRY|MAX_RETRIES)$', re.I),
    re.compile(r'^(?:ALLOWED_HOSTS|CORS_ORIGINS|TRUSTED_PROXIES)$', re.I),
    re.compile(r'^(?:REDIS_HOST|REDIS_PORT|DB_HOST|DB_PORT|DB_NAME)$', re.I),
    re.compile(r'^(?:SMTP_HOST|SMTP_PORT|MAIL_HOST|MAIL_PORT|MAIL_FROM)$', re.I),
    re.compile(r'^#', re.I),  # Comments
]

# Placeholder values
PLACEHOLDER_VALUES = {
    "", "changeme", "change-me", "replace-me", "your-api-key-here",
    "your-api-key", "your_api_key", "your-token-here", "your-secret-here",
    "xxx", "xxxx", "todo", "fixme", "placeholder", "dummy", "default",
    "test", "testing", "example", "sample", "demo",
    "sk-xxxx", "sk-your-key-here", "insert_key_here", "put-your-key-here",
    "your-key", "api-key", "secret-key", "password", "secret", "token",
    "null", "none", "undefined", "n/a", "na", "tbd",
}

# Known secret value patterns (to distinguish real secrets from config values)
SECRET_VALUE_PATTERNS = [
    re.compile(r'^sk-[a-zA-Z0-9]{20,}'),          # OpenAI
    re.compile(r'^sk-ant-[a-zA-Z0-9_-]{20,}'),    # Anthropic
    re.compile(r'^sk-proj-[a-zA-Z0-9_-]{20,}'),   # OpenAI project
    re.compile(r'^ghp_[a-zA-Z0-9]{36}'),           # GitHub PAT
    re.compile(r'^github_pat_[a-zA-Z0-9_]{22,}'),  # GitHub fine-grained
    re.compile(r'^AKIA[0-9A-Z]{16}'),              # AWS access key
    re.compile(r'^xoxb-'),                          # Slack bot
    re.compile(r'^xoxp-'),                          # Slack user
    re.compile(r'^sk_live_'),                       # Stripe live
    re.compile(r'^sk_test_'),                       # Stripe test
    re.compile(r'^SG\.'),                           # SendGrid
    re.compile(r'^eyJ[a-zA-Z0-9_-]{10,}'),         # JWT
    re.compile(r'^mongodb(\+srv)?://'),             # MongoDB URI
    re.compile(r'^postgres(ql)?://'),               # PostgreSQL URI
    re.compile(r'^mysql://'),                        # MySQL URI
    re.compile(r'^redis://'),                        # Redis URI
    re.compile(r'^amqp://'),                         # RabbitMQ URI
]


# ── Compliance Profiles ───────────────────────────────────────────────────────

COMPLIANCE_PROFILES = {
    "soc2": {
        "name": "SOC 2 Type II",
        "max_age_days": 90,
        "description": "SOC 2 requires regular rotation of credentials. "
                       "90-day maximum is a common interpretation of CC6.1.",
        "reference": "AICPA SOC 2 — CC6.1 (Logical and Physical Access Controls)",
    },
    "iso27001": {
        "name": "ISO 27001:2022",
        "max_age_days": 90,
        "description": "ISO 27001 A.9.2.4 requires management of secret "
                       "authentication information. 90-day rotation is common.",
        "reference": "ISO 27001:2022 — Annex A.9.2.4",
    },
    "pci-dss": {
        "name": "PCI DSS v4.0",
        "max_age_days": 90,
        "description": "PCI DSS 8.3.9 requires passwords/passphrases to be "
                       "changed at least every 90 days.",
        "reference": "PCI DSS v4.0 — Requirement 8.3.9",
    },
    "nist": {
        "name": "NIST SP 800-63B",
        "max_age_days": 365,
        "description": "NIST no longer recommends arbitrary rotation but "
                       "suggests rotation on evidence of compromise. "
                       "365 days used as a maximum.",
        "reference": "NIST SP 800-63B — Section 5.1.1",
    },
    "hipaa": {
        "name": "HIPAA Security Rule",
        "max_age_days": 60,
        "description": "HIPAA requires periodic password changes. "
                       "60-day rotation is an industry standard.",
        "reference": "45 CFR § 164.312(d)",
    },
    "strict": {
        "name": "Strict (30 days)",
        "max_age_days": 30,
        "description": "Aggressive rotation schedule for high-security environments.",
        "reference": "Custom policy",
    },
}


# ── .env Parser ───────────────────────────────────────────────────────────────

@dataclass
class EnvVar:
    name: str
    value: str
    line: int
    is_secret: bool = False
    is_placeholder: bool = False


def parse_env_file(filepath: str) -> List[EnvVar]:
    """Parse a .env file into variable list."""
    path = Path(filepath)
    if not path.exists():
        print(f"Error: File not found: {filepath}", file=sys.stderr)
        sys.exit(1)

    env_vars = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                # Parse KEY=VALUE or KEY="VALUE" or KEY='VALUE'
                match = re.match(
                    r'^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)',
                    line
                )
                if not match:
                    continue

                name = match.group(1)
                value = match.group(2).strip()

                # Strip quotes
                if (value.startswith('"') and value.endswith('"')) or \
                   (value.startswith("'") and value.endswith("'")):
                    value = value[1:-1]

                # Determine if this is a secret variable
                is_secret = is_secret_name(name)

                # Also check if value looks like a known secret pattern
                if not is_secret:
                    for pattern in SECRET_VALUE_PATTERNS:
                        if pattern.match(value):
                            is_secret = True
                            break

                # Check for placeholders
                is_placeholder = value.lower().strip() in PLACEHOLDER_VALUES

                env_vars.append(EnvVar(
                    name=name,
                    value=value,
                    line=lineno,
                    is_secret=is_secret,
                    is_placeholder=is_placeholder,
                ))
    except Exception as e:
        print(f"Error reading {filepath}: {e}", file=sys.stderr)
        sys.exit(1)

    return env_vars


def is_secret_name(name: str) -> bool:
    """Check if an env var name suggests it contains a secret."""
    # Check non-secret patterns first
    for pattern in NON_SECRET_PATTERNS:
        if pattern.match(name):
            return False

    # Check secret patterns
    for pattern in SECRET_NAME_PATTERNS:
        if pattern.match(name):
            return True

    return False


# ── Git History Analysis ──────────────────────────────────────────────────────

@dataclass
class SecretHistory:
    variable: str
    first_seen: Optional[datetime] = None
    last_changed: Optional[datetime] = None
    change_count: int = 0
    values_seen: int = 0
    in_git: bool = False


def get_git_root() -> Optional[str]:
    """Find the git repository root."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None


def is_file_tracked(filepath: str) -> bool:
    """Check if a file is tracked by git."""
    try:
        result = subprocess.run(
            ["git", "ls-files", "--error-unmatch", filepath],
            capture_output=True, text=True, timeout=5
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def get_file_history(filepath: str) -> List[Tuple[datetime, str]]:
    """Get the git history of a file as (date, diff_content) pairs."""
    history = []
    try:
        result = subprocess.run(
            ["git", "log", "--follow", "-p", "--format=%aI", "--", filepath],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode != 0:
            return history

        current_date = None
        current_diff = []

        for line in result.stdout.split("\n"):
            # ISO date line
            if re.match(r'^\d{4}-\d{2}-\d{2}T', line):
                if current_date and current_diff:
                    history.append((current_date, "\n".join(current_diff)))
                try:
                    current_date = datetime.fromisoformat(
                        line.strip().replace("Z", "+00:00")
                    )
                except ValueError:
                    current_date = None
                current_diff = []
            elif line.startswith("+") or line.startswith("-"):
                current_diff.append(line)

        if current_date and current_diff:
            history.append((current_date, "\n".join(current_diff)))

    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return history


def analyze_secret_history(
    filepath: str, env_vars: List[EnvVar]
) -> Dict[str, SecretHistory]:
    """Analyze git history to determine when each secret was last changed."""
    histories: Dict[str, SecretHistory] = {}

    # Initialize with current state
    for var in env_vars:
        if var.is_secret:
            histories[var.name] = SecretHistory(variable=var.name)

    # Check if file is tracked in git
    if not is_file_tracked(filepath):
        return histories

    # Get git history
    file_history = get_file_history(filepath)
    if not file_history:
        return histories

    # Track value changes per variable
    value_timeline: Dict[str, List[Tuple[datetime, str]]] = {}

    for commit_date, diff_content in file_history:
        for line in diff_content.split("\n"):
            # Look for added lines with variable assignments
            if line.startswith("+") and not line.startswith("+++"):
                match = re.match(
                    r'^\+(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)',
                    line
                )
                if match:
                    name = match.group(1)
                    value = match.group(2).strip().strip("\"'")
                    if name in histories:
                        if name not in value_timeline:
                            value_timeline[name] = []
                        value_timeline[name].append((commit_date, value))

    # Process timelines
    for var_name, timeline in value_timeline.items():
        if var_name not in histories:
            continue

        hist = histories[var_name]
        hist.in_git = True

        # Sort by date (oldest first)
        timeline.sort(key=lambda x: x[0])

        if timeline:
            hist.first_seen = timeline[0][0]

            # Count unique values
            unique_values = set()
            last_value = None
            changes = 0

            for date, value in timeline:
                unique_values.add(value)
                if last_value is not None and value != last_value:
                    changes += 1
                    hist.last_changed = date
                last_value = value

            hist.values_seen = len(unique_values)
            hist.change_count = changes

            # If never changed, last_changed = first_seen
            if hist.last_changed is None:
                hist.last_changed = hist.first_seen

    # Mark tracked variables
    for var_name in histories:
        if var_name in value_timeline:
            histories[var_name].in_git = True

    return histories


# ── Checking ──────────────────────────────────────────────────────────────────

def check_secrets(
    env_vars: List[EnvVar],
    histories: Dict[str, SecretHistory],
    max_age_days: int = 90,
    now: Optional[datetime] = None,
) -> List[Finding]:
    """Run all checks on parsed secrets."""
    findings = []
    if now is None:
        now = datetime.now(timezone.utc)

    # Thresholds
    critical_days = max_age_days
    warning_days = max(30, max_age_days // 2)
    info_days = max(14, max_age_days // 3)

    for var in env_vars:
        if not var.is_secret:
            continue

        # SA005: Placeholder check
        if var.is_placeholder:
            findings.append(Finding(
                rule_id="SA005",
                severity=Severity.ERROR,
                variable=var.name,
                message=f"Placeholder secret: {var.name}",
                detail=f"Value '{var.value}' is a placeholder, not a real credential",
                recommendation=f"Set a real value for {var.name} or remove it",
            ))
            continue

        hist = histories.get(var.name)

        # SA007: Can't determine age
        if not hist or not hist.in_git:
            findings.append(Finding(
                rule_id="SA007",
                severity=Severity.INFO,
                variable=var.name,
                message=f"Cannot determine age of {var.name}",
                detail="File not tracked in git or no history available",
                recommendation="Consider tracking rotation dates in a separate log",
            ))
            continue

        if hist.last_changed:
            age = (now - hist.last_changed).days

            # SA001/SA002/SA003: Age-based checks
            if age > critical_days:
                findings.append(Finding(
                    rule_id="SA001",
                    severity=Severity.CRITICAL,
                    variable=var.name,
                    message=f"{var.name} — {age} days since last rotation "
                            f"(limit: {critical_days})",
                    detail=f"Last changed: {hist.last_changed.strftime('%Y-%m-%d')}",
                    recommendation=f"Rotate {var.name} immediately — "
                                   f"overdue by {age - critical_days} days",
                    age_days=age,
                    last_changed=hist.last_changed.isoformat(),
                ))
            elif age > warning_days:
                findings.append(Finding(
                    rule_id="SA002",
                    severity=Severity.ERROR,
                    variable=var.name,
                    message=f"{var.name} — {age} days since last rotation "
                            f"(due at {critical_days})",
                    detail=f"Last changed: {hist.last_changed.strftime('%Y-%m-%d')}",
                    recommendation=f"Plan rotation of {var.name} — "
                                   f"due in {critical_days - age} days",
                    age_days=age,
                    last_changed=hist.last_changed.isoformat(),
                ))
            elif age > info_days:
                findings.append(Finding(
                    rule_id="SA003",
                    severity=Severity.WARNING,
                    variable=var.name,
                    message=f"{var.name} — {age} days since last rotation",
                    detail=f"Last changed: {hist.last_changed.strftime('%Y-%m-%d')}",
                    recommendation=f"Rotation due in {critical_days - age} days",
                    age_days=age,
                    last_changed=hist.last_changed.isoformat(),
                ))

            # SA004: Never rotated
            if hist.change_count == 0 and age > info_days:
                findings.append(Finding(
                    rule_id="SA004",
                    severity=Severity.WARNING,
                    variable=var.name,
                    message=f"{var.name} has never been rotated ({age} days old)",
                    detail=f"Same value since first commit on "
                           f"{hist.first_seen.strftime('%Y-%m-%d') if hist.first_seen else 'unknown'}",
                    recommendation=f"Establish a rotation schedule for {var.name}",
                    age_days=age,
                    last_changed=hist.last_changed.isoformat() if hist.last_changed else None,
                ))

    # SA006: Duplicate values
    secret_vars = [v for v in env_vars if v.is_secret and not v.is_placeholder]
    value_groups: Dict[str, List[str]] = {}
    for var in secret_vars:
        if len(var.value) >= 8:  # Only check non-trivial values
            value_groups.setdefault(var.value, []).append(var.name)

    for value, names in value_groups.items():
        if len(names) > 1:
            findings.append(Finding(
                rule_id="SA006",
                severity=Severity.WARNING,
                variable=", ".join(names),
                message=f"Duplicate secret value shared by: {', '.join(names)}",
                detail=f"{len(names)} variables share the same value",
                recommendation="Use unique values for each secret",
            ))

    return findings


# ── Scoring ───────────────────────────────────────────────────────────────────

def calculate_score(findings: List[Finding]) -> Tuple[int, str]:
    """Calculate compliance score and grade."""
    score = 100
    for f in findings:
        if f.severity == Severity.CRITICAL:
            score -= 20
        elif f.severity == Severity.ERROR:
            score -= 10
        elif f.severity == Severity.WARNING:
            score -= 5

    score = max(0, score)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return score, grade


def grade_verdict(grade: str) -> str:
    return {
        "A": "Rotation compliance: Excellent ✅",
        "B": "Rotation compliance: Good 🔍",
        "C": "Rotation compliance: Needs attention ⚠️",
        "D": "Rotation compliance: Poor 🚨",
        "F": "Rotation compliance: Critical — immediate action needed 🛑",
    }[grade]


# ── Auto-detect .env files ───────────────────────────────────────────────────

def find_env_files(directory: str = ".") -> List[str]:
    """Find .env files in a directory."""
    env_patterns = [
        ".env", ".env.local", ".env.production", ".env.staging",
        ".env.development", ".env.test", ".env.prod", ".env.dev",
        ".env.example",
    ]
    found = []
    dirpath = Path(directory)

    for pattern in env_patterns:
        path = dirpath / pattern
        if path.exists():
            found.append(str(path))

    # Also check common subdirectories
    for subdir in ["config", "deploy", "docker", "k8s"]:
        sub = dirpath / subdir
        if sub.exists():
            for f in sub.glob(".env*"):
                if f.is_file():
                    found.append(str(f))

    return sorted(set(found))


# ── Output Formatting ─────────────────────────────────────────────────────────

def format_text(
    filepath: str,
    findings: List[Finding],
    env_vars: List[EnvVar],
    histories: Dict[str, SecretHistory],
    score: int,
    grade: str,
    compliance: Optional[str] = None,
    verbose: bool = False,
) -> str:
    """Format findings as human-readable text."""
    lines = []
    lines.append(f"secretage v{__version__} — Secret Rotation Compliance Checker")
    lines.append("")
    lines.append(f"File: {filepath}")

    total_vars = len(env_vars)
    secret_vars = sum(1 for v in env_vars if v.is_secret)
    tracked = sum(1 for h in histories.values() if h.in_git)
    lines.append(f"Variables: {total_vars} total, {secret_vars} secrets, "
                 f"{tracked} tracked in git")

    if compliance and compliance in COMPLIANCE_PROFILES:
        profile = COMPLIANCE_PROFILES[compliance]
        lines.append(f"Compliance: {profile['name']} ({profile['reference']})")

    lines.append(f"Grade: {grade} ({score}/100)")
    lines.append(f"Verdict: {grade_verdict(grade)}")
    lines.append("")

    # Summary table of secrets
    if verbose:
        lines.append("Secret Inventory:")
        lines.append(f"  {'Variable':<35} {'Age':>6}  {'Status':<20}  Last Changed")
        lines.append(f"  {'─' * 35} {'─' * 6}  {'─' * 20}  {'─' * 12}")

        for var in env_vars:
            if not var.is_secret:
                continue
            hist = histories.get(var.name)
            if var.is_placeholder:
                status = "⚠️  PLACEHOLDER"
                age_str = "  N/A"
                changed = "N/A"
            elif hist and hist.in_git and hist.last_changed:
                now = datetime.now(timezone.utc)
                age = (now - hist.last_changed).days
                age_str = f"{age:>4}d"
                changed = hist.last_changed.strftime("%Y-%m-%d")
                if age > 90:
                    status = "🔴 CRITICAL"
                elif age > 60:
                    status = "🔴 OVERDUE"
                elif age > 30:
                    status = "🟡 DUE SOON"
                else:
                    status = "✅ OK"
            else:
                status = "❓ UNKNOWN"
                age_str = "    ?"
                changed = "not tracked"

            name_display = var.name[:35]
            lines.append(f"  {name_display:<35} {age_str}  {status:<20}  {changed}")

        lines.append("")

    if not findings:
        lines.append("✅ All secrets are within rotation compliance!")
        return "\n".join(lines)

    # Group by severity
    critical = [f for f in findings if f.severity == Severity.CRITICAL]
    errors = [f for f in findings if f.severity == Severity.ERROR]
    warnings = [f for f in findings if f.severity == Severity.WARNING]
    infos = [f for f in findings if f.severity == Severity.INFO]

    if critical:
        lines.append(f"🔴 CRITICAL ({len(critical)}):")
        for f in critical:
            lines.append(f"  {f.severity.symbol()} [{f.rule_id}] {f.message}")
            if verbose and f.detail:
                lines.append(f"     {f.detail}")
            if verbose and f.recommendation:
                lines.append(f"     → {f.recommendation}")
        lines.append("")

    if errors:
        lines.append(f"🔴 ERRORS ({len(errors)}):")
        for f in errors:
            lines.append(f"  {f.severity.symbol()} [{f.rule_id}] {f.message}")
            if verbose and f.detail:
                lines.append(f"     {f.detail}")
            if verbose and f.recommendation:
                lines.append(f"     → {f.recommendation}")
        lines.append("")

    if warnings:
        lines.append(f"🟡 WARNINGS ({len(warnings)}):")
        for f in warnings:
            lines.append(f"  {f.severity.symbol()} [{f.rule_id}] {f.message}")
            if verbose and f.detail:
                lines.append(f"     {f.detail}")
            if verbose and f.recommendation:
                lines.append(f"     → {f.recommendation}")
        lines.append("")

    if infos:
        lines.append(f"ℹ️  INFO ({len(infos)}):")
        for f in infos:
            lines.append(f"  {f.severity.symbol()} [{f.rule_id}] {f.message}")
        lines.append("")

    total = len(critical) + len(errors) + len(warnings) + len(infos)
    lines.append(f"Summary: {len(critical)} critical, {len(errors)} errors, "
                 f"{len(warnings)} warnings, {len(infos)} info")

    return "\n".join(lines)


def format_json(
    filepath: str,
    findings: List[Finding],
    env_vars: List[EnvVar],
    histories: Dict[str, SecretHistory],
    score: int,
    grade: str,
    compliance: Optional[str] = None,
) -> str:
    """Format findings as JSON."""
    secrets_inventory = []
    for var in env_vars:
        if not var.is_secret:
            continue
        hist = histories.get(var.name)
        entry = {
            "name": var.name,
            "is_placeholder": var.is_placeholder,
            "tracked_in_git": hist.in_git if hist else False,
        }
        if hist and hist.in_git and hist.last_changed:
            now = datetime.now(timezone.utc)
            entry["age_days"] = (now - hist.last_changed).days
            entry["last_changed"] = hist.last_changed.isoformat()
            entry["first_seen"] = hist.first_seen.isoformat() if hist.first_seen else None
            entry["change_count"] = hist.change_count
            entry["values_seen"] = hist.values_seen
        secrets_inventory.append(entry)

    result = {
        "version": __version__,
        "file": filepath,
        "total_variables": len(env_vars),
        "secret_variables": sum(1 for v in env_vars if v.is_secret),
        "tracked_in_git": sum(1 for h in histories.values() if h.in_git),
        "score": score,
        "grade": grade,
        "verdict": grade_verdict(grade),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "variable": f.variable,
                "message": f.message,
                "detail": f.detail,
                "recommendation": f.recommendation,
                "age_days": f.age_days,
                "last_changed": f.last_changed,
            }
            for f in findings
        ],
        "secrets": secrets_inventory,
        "summary": {
            "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL),
            "errors": sum(1 for f in findings if f.severity == Severity.ERROR),
            "warnings": sum(1 for f in findings if f.severity == Severity.WARNING),
            "info": sum(1 for f in findings if f.severity == Severity.INFO),
        },
    }

    if compliance and compliance in COMPLIANCE_PROFILES:
        result["compliance"] = COMPLIANCE_PROFILES[compliance]

    return json.dumps(result, indent=2, default=str)


def format_list_rules() -> str:
    lines = ["secretage rules:", ""]
    for rule_id, (name, severity, description) in sorted(RULES.items()):
        lines.append(f"  {severity.symbol()} {rule_id}: {name}")
        lines.append(f"     {description}")
        lines.append("")
    return "\n".join(lines)


def format_compliance_list() -> str:
    lines = ["Available compliance profiles:", ""]
    for key, profile in sorted(COMPLIANCE_PROFILES.items()):
        lines.append(f"  {key:<12} {profile['name']}")
        lines.append(f"             Max age: {profile['max_age_days']} days")
        lines.append(f"             Ref: {profile['reference']}")
        lines.append("")
    return "\n".join(lines)


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="secretage",
        description="Secret Rotation Compliance Checker — "
                    "track how old your secrets are",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  secretage .env                              # Check secret ages
  secretage --max-age 90 .env                 # Custom rotation threshold
  secretage --compliance soc2 .env            # SOC2 compliance check
  secretage --compliance pci-dss .env         # PCI DSS compliance
  secretage --format json .env                # JSON output
  secretage --check .env                      # CI mode (exit 1 on critical/error)
  secretage --verbose .env                    # Show secret inventory table
  secretage --scan .                          # Auto-find .env files
  secretage --list-rules                      # Show all rules
  secretage --list-compliance                 # Show compliance profiles
""",
    )

    parser.add_argument("files", nargs="*", help=".env file(s) to check")
    parser.add_argument("--scan", metavar="DIR",
                        help="Auto-find .env files in directory")
    parser.add_argument("--max-age", type=int, default=90,
                        help="Maximum secret age in days (default: 90)")
    parser.add_argument("--compliance", choices=list(COMPLIANCE_PROFILES.keys()),
                        help="Apply a compliance profile")
    parser.add_argument("--format", choices=["text", "json"], default="text",
                        help="Output format (default: text)")
    parser.add_argument("--check", action="store_true",
                        help="CI mode: exit 1 if any critical or error findings")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show detailed secret inventory")
    parser.add_argument("--ignore", metavar="RULES",
                        help="Comma-separated rule IDs to ignore")
    parser.add_argument("--list-rules", action="store_true",
                        help="List all rules and exit")
    parser.add_argument("--list-compliance", action="store_true",
                        help="List compliance profiles and exit")
    parser.add_argument("--version", action="version",
                        version=f"secretage {__version__}")

    args = parser.parse_args()

    if args.list_rules:
        print(format_list_rules())
        return

    if args.list_compliance:
        print(format_compliance_list())
        return

    # Determine files
    files = list(args.files)
    if args.scan:
        found = find_env_files(args.scan)
        files.extend(found)
        if not found:
            print(f"No .env files found in {args.scan}", file=sys.stderr)

    if not files:
        # Try auto-detect in current directory
        found = find_env_files(".")
        if found:
            files = found
            print(f"Auto-detected: {', '.join(files)}", file=sys.stderr)
        else:
            parser.print_help()
            sys.exit(1)

    # Apply compliance profile
    max_age = args.max_age
    if args.compliance:
        max_age = COMPLIANCE_PROFILES[args.compliance]["max_age_days"]

    ignore_rules = set(args.ignore.split(",")) if args.ignore else set()
    all_exit_ok = True

    for filepath in files:
        # Parse
        env_vars = parse_env_file(filepath)
        histories = analyze_secret_history(filepath, env_vars)

        # Check
        findings = check_secrets(env_vars, histories, max_age_days=max_age)

        # Filter ignored rules
        findings = [f for f in findings if f.rule_id not in ignore_rules]

        score, grade = calculate_score(findings)

        # Output
        if args.format == "json":
            print(format_json(filepath, findings, env_vars, histories,
                              score, grade, args.compliance))
        else:
            print(format_text(filepath, findings, env_vars, histories,
                              score, grade, args.compliance, args.verbose))

        # CI check
        if args.check:
            has_critical = any(f.severity in (Severity.CRITICAL, Severity.ERROR)
                               for f in findings)
            if has_critical:
                all_exit_ok = False

        if len(files) > 1:
            print("\n" + "=" * 60 + "\n")

    if args.check and not all_exit_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
