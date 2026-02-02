# secretage

**How old are your secrets?** Track the age of secrets in `.env` files using git history. Flag stale credentials, enforce rotation policies, generate compliance reports.

Different from secret *detection* tools (trufflehog, gitleaks). This answers: **"When was this secret last rotated?"**

Zero dependencies. Stdlib only. Single file.

## Why?

Every security framework requires credential rotation:
- **SOC 2** (CC6.1): Regularly rotate credentials
- **PCI DSS** (8.3.9): Change passwords every 90 days
- **HIPAA** (§164.312): Periodic password changes
- **ISO 27001** (A.9.2.4): Manage secret authentication information

But no tool actually *tracks* rotation. Secret scanners detect *presence* of secrets. Vault/AWS Secrets Manager manage *storage*. Nobody tells you: "Your Stripe key hasn't been rotated in 147 days."

secretage fills this gap.

## Install

```bash
curl -o secretage.py https://raw.githubusercontent.com/kriskimmerle/secretage/main/secretage.py
```

No `pip install`. No dependencies. Just Python 3.8+ and git.

## Usage

```bash
# Check secret ages in a .env file
secretage .env

# Verbose mode — show secret inventory table
secretage --verbose .env

# SOC 2 compliance check (90-day rotation)
secretage --compliance soc2 .env

# PCI DSS compliance (90-day rotation)
secretage --compliance pci-dss .env

# HIPAA compliance (60-day rotation)
secretage --compliance hipaa .env

# Custom max age
secretage --max-age 45 .env

# JSON output
secretage --format json .env

# CI mode — exit 1 if any critical/error findings
secretage --check .env

# Auto-find .env files in a directory
secretage --scan .

# List all rules
secretage --list-rules

# List compliance profiles
secretage --list-compliance
```

## How It Works

1. **Parses** your `.env` file and identifies secret variables (by name pattern and value pattern)
2. **Queries git history** (`git log -p`) to find when each secret's value last changed
3. **Calculates age** in days since last rotation
4. **Flags** secrets that exceed your rotation threshold

### What counts as a "secret"?

Variables matching these name patterns:
- `*API_KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`
- `*PRIVATE_KEY*`, `*ACCESS_KEY*`, `*CLIENT_SECRET*`
- `*DATABASE_URL*`, `*DB_PASSWORD*`
- `*STRIPE*`, `*OPENAI*`, `*AWS*`, `*SLACK*`
- And 20+ more patterns

Plus values matching known formats: OpenAI keys, GitHub tokens, AWS keys, JWTs, database URIs, etc.

## What It Checks

| Rule | Severity | Description |
|------|----------|-------------|
| SA001 | 🔴 Critical | Secret not rotated in >90 days (or custom threshold) |
| SA002 | 🔴 Error | Secret approaching rotation deadline |
| SA003 | 🟡 Warning | Secret rotation due soon |
| SA004 | 🟡 Warning | Secret has never been rotated since first commit |
| SA005 | 🔴 Error | Placeholder value (`changeme`, `your-api-key-here`, `TODO`) |
| SA006 | 🟡 Warning | Multiple secrets share the same value |
| SA007 | ℹ️ Info | Cannot determine age (file not tracked in git) |
| SA008 | 🔴 Critical | Secret value appears in git commit history |

## Compliance Profiles

| Profile | Max Age | Standard |
|---------|---------|----------|
| `soc2` | 90 days | AICPA SOC 2 — CC6.1 |
| `pci-dss` | 90 days | PCI DSS v4.0 — Req 8.3.9 |
| `iso27001` | 90 days | ISO 27001:2022 — A.9.2.4 |
| `hipaa` | 60 days | 45 CFR § 164.312(d) |
| `nist` | 365 days | NIST SP 800-63B — 5.1.1 |
| `strict` | 30 days | Custom (high-security) |

## Example Output

```
secretage v1.0.0 — Secret Rotation Compliance Checker

File: .env
Variables: 12 total, 8 secrets, 6 tracked in git
Compliance: SOC 2 Type II (AICPA SOC 2 — CC6.1)
Grade: D (40/100)
Verdict: Rotation compliance: Poor 🚨

Secret Inventory:
  Variable                               Age  Status                Last Changed
  ─────────────────────────────────── ──────  ────────────────────  ────────────
  API_KEY                               48d  🟡 DUE SOON            2025-12-15
  DATABASE_URL                         123d  🔴 CRITICAL            2025-10-01
  JWT_SECRET                           123d  🔴 CRITICAL            2025-10-01
  STRIPE_SECRET_KEY                     15d  ✅ OK                  2026-01-17
  SMTP_PASSWORD                        N/A  ⚠️  PLACEHOLDER        N/A
  AWS_SECRET_ACCESS_KEY                   ?  ❓ UNKNOWN             not tracked

🔴 CRITICAL (2):
  🔴 [SA001] DATABASE_URL — 123 days since last rotation (limit: 90)
  🔴 [SA001] JWT_SECRET — 123 days since last rotation (limit: 90)

🟡 WARNINGS (2):
  🟡 [SA004] DATABASE_URL has never been rotated (123 days old)
  🟡 [SA004] JWT_SECRET has never been rotated (123 days old)

Summary: 2 critical, 1 errors, 2 warnings, 0 info
```

## CI/CD Integration

```yaml
# GitHub Actions
- name: Check Secret Rotation
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/secretage/main/secretage.py
    python3 secretage.py --check --compliance soc2 .env.production
```

## Limitations

- Requires `.env` files to be tracked in git (even temporarily) to determine age
- For files in `.gitignore`, reports "unknown age" (SA007)
- Tracks value changes via git diff parsing — not 100% accurate for complex merge histories
- Does not connect to secret managers (Vault, AWS SM) — purely local analysis

## License

MIT
