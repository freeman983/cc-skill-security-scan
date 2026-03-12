# Code Security Scan — Claude Code Skill

A [Claude Code](https://docs.anthropic.com/en/docs/claude-code) skill for comprehensive security scanning. Combines static analysis (SAST), dependency checking (SCA), and AI-powered authorization analysis to find vulnerabilities in your codebase.

## Install as Claude Code Skill

```bash
# Add to your Claude Code installation
claude skill add --from https://github.com/freeman983/cc-skill-security-scan
```

Or manually copy the `SKILL.md` and `scripts/` directory into your Claude Code skills folder:

```
~/.claude/skills/code-security-scan/
├── SKILL.md
├── scripts/
│   └── scan.py
└── references/
    └── api_reference.md
```

## Features

- **SAST** — Semgrep-based vulnerability detection (OWASP Top 10, security-audit)
- **SCA** — Dependency vulnerability scanning (pip-audit, npm audit)
- **AI Authorization Analysis** — Claude-powered detection of authorization bypass, IDOR, RBAC flaws, privilege escalation
- **Multi-Language** — Python, JavaScript, TypeScript, Java, Go, Ruby, PHP, C#
- **Dual Output** — JSON (for CI/CD) and Markdown (for humans)

## Quick Start

```bash
# Install dependencies
pip install semgrep pip-audit anthropic

# Set API key
export ANTHROPIC_API_KEY="your-key"

# Scan a project (JSON)
python scripts/scan.py /path/to/project

# Markdown report
python scripts/scan.py /path/to/project --format md > report.md

# Custom model
python scripts/scan.py /path/to/project --model claude-sonnet-4-6 --format md
```

## What It Detects

### SAST Vulnerabilities
- SQL injection, XSS, command injection
- Weak cryptography, insecure deserialization
- OWASP Top 10 issues

### Dependency Vulnerabilities
- Known CVEs in Python (pip-audit) and Node.js (npm audit) dependencies
- Severity levels and remediation guidance

### Authorization Issues (AI-Powered)
- Authorization bypass and privilege escalation
- Insecure Direct Object References (IDOR)
- Role-based access control (RBAC) flaws
- Unprotected API endpoints
- Data exposure through improper access controls
- Session/token handling vulnerabilities

## Severity Levels

| Level | Meaning | Action |
|-------|---------|--------|
| critical | RCE, SQL injection, auth bypass | Fix before deploy |
| high | XSS, CSRF, IDOR, privilege escalation | Fix this sprint |
| medium | Debug enabled, weak access controls | Plan for next sprint |
| low | Code quality, best practice | Track for improvement |

## Requirements

- Python 3.8+
- [Semgrep](https://semgrep.dev/) — `pip install semgrep`
- [pip-audit](https://pypi.org/project/pip-audit/) — `pip install pip-audit`
- [Anthropic SDK](https://pypi.org/project/anthropic/) — `pip install anthropic`
- npm (for Node.js dependency scanning)

## Documentation

See [API Reference](references/api_reference.md) for complete JSON schema, vulnerability types, integration patterns, and performance notes.

## Performance

- SAST scan: 1–5 min
- Dependency scan: 30s–2 min
- AI analysis: 2–5 min
- Total: 3–12 min for a complete scan

## License

MIT — free for commercial use.

## Contributing

Issues and PRs welcome.
