# Code Security Scan

Comprehensive security scanning for projects. Identifies vulnerabilities through static analysis (SAST), dependency checking (SCA), and AI-powered authorization analysis.

## Features

- **SAST (Static Application Security Testing)** - Semgrep-based vulnerability detection
- **SCA (Software Composition Analysis)** - Dependency vulnerability scanning
- **AI-Powered Authorization Analysis** - Claude-based detection of authorization bypass, IDOR, RBAC flaws, and access control issues
- **Multiple Output Formats** - JSON and Markdown reports
- **Multi-Language Support** - Python, JavaScript, Java, Go, Ruby, PHP, C#, and more

## Quick Start

```bash
# Install dependencies
pip install semgrep pip-audit anthropic

# Set API key
export ANTHROPIC_API_KEY="your-anthropic-api-key"

# Scan a project
python scripts/scan.py /path/to/project

# Generate Markdown report
python scripts/scan.py /path/to/project --format md > report.md
```

## What It Detects

### SAST Vulnerabilities
- SQL injection, XSS, command injection
- Weak cryptography, insecure deserialization
- OWASP Top 10 issues

### Dependency Vulnerabilities
- Known CVEs in Python and Node.js dependencies
- Severity levels and remediation guidance

### Authorization Issues
- Authorization bypass and privilege escalation
- Insecure Direct Object References (IDOR)
- Role-based access control (RBAC) flaws
- Unprotected API endpoints
- Data exposure through improper access
- Session/token handling vulnerabilities

## Usage

### Basic Scan (JSON Output)
```bash
python scripts/scan.py /path/to/project
```

### Markdown Report
```bash
python scripts/scan.py /path/to/project --format md > report.md
```

### Custom Model
```bash
python scripts/scan.py /path/to/project --model claude-3-opus-20250219 --format md
```

## Output

### JSON Report
Structured findings with:
- Type, file, line number, severity
- Description and recommendations
- CVE information for dependencies
- Code snippets for context

### Markdown Report
Human-readable report with:
- Executive summary
- Findings grouped by severity
- Detailed information per finding
- Actionable recommendations

## Severity Levels

- **critical** - Immediate risk (RCE, SQL injection, authorization bypass)
- **high** - Significant vulnerability (XSS, CSRF, IDOR, privilege escalation)
- **medium** - Potential issue (debug enabled, weak access controls)
- **low** - Code quality or best practice

## Requirements

- Python 3.8+
- Semgrep
- pip-audit
- npm-audit (for Node.js projects)
- Anthropic API key

## Installation

```bash
# SAST scanning
pip install semgrep

# Dependency scanning
pip install pip-audit
npm install -g npm-audit

# AI analysis
pip install anthropic
```

## Documentation

See [API Reference](references/api_reference.md) for:
- Complete JSON schema
- Authorization vulnerability types
- Supported languages and tools
- Integration patterns
- Performance considerations

## Performance

- SAST scan: 1-5 minutes
- Dependency scan: 30 seconds - 2 minutes
- AI analysis: 2-5 minutes
- Total: 3-12 minutes for complete scan

## License

MIT License - Free for commercial use

## Contributing

Contributions welcome! Please feel free to submit issues and pull requests.
