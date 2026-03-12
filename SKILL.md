---
name: code-security-scan
description: Scan project code for security vulnerabilities including authorization issues. Performs SAST analysis with Semgrep, dependency vulnerability scanning (SCA), and AI-powered authorization/access control analysis. Use when you need to audit code for security issues, identify vulnerable dependencies, detect authorization bypass vulnerabilities, IDOR issues, privilege escalation, RBAC flaws, or generate compliance reports. Supports Python, JavaScript, Java, Go, Ruby, PHP, and other languages. Outputs JSON or Markdown reports.
---

# Code Security Scan

Comprehensive security scanning for projects. Identifies vulnerabilities through static analysis (SAST), dependency checking (SCA), and AI-powered authorization analysis.

## Quick Start

Scan a project and get a JSON report:

```bash
python scripts/scan.py /path/to/project
```

Generate a Markdown report:

```bash
python scripts/scan.py /path/to/project --format md > report.md
```

## What It Does

### 1. SAST (Static Application Security Testing)
Runs Semgrep with comprehensive security rulesets:
- **p/security-audit** - General security vulnerabilities
- **p/owasp-top-ten** - OWASP Top 10 issues
- Detects: SQL injection, XSS, command injection, weak crypto, insecure deserialization, etc.
- Supports: Python, JavaScript, Java, Go, Ruby, PHP, C#, and more

### 2. SCA (Software Composition Analysis)
Checks for known vulnerabilities in dependencies:
- **Python**: pip-audit (requirements.txt, pyproject.toml)
- **Node.js**: npm audit (package.json, package-lock.json)
- Provides: CVE information, severity levels, remediation guidance

### 3. AI-Powered Authorization Analysis
Uses Claude to intelligently detect authorization and access control vulnerabilities:
- **Authorization bypass** - Missing permission checks, privilege escalation
- **IDOR** - Insecure Direct Object References
- **RBAC flaws** - Role-based access control implementation issues
- **API protection** - Unprotected endpoints, missing authentication
- **Data exposure** - Sensitive data accessible without proper authorization
- **Session issues** - Token/session handling vulnerabilities
- **No manual rules needed** - AI understands code context and business logic

## Output Formats

### JSON Report
Structured output for programmatic processing:
- Findings with type, file, line number, severity
- Summary statistics (total, by type, by severity)
- CVE information for dependencies
- Recommendations for remediation
- Code snippets for context

### Markdown Report
Human-readable report with:
- Executive summary
- Findings grouped by severity
- Detailed information per finding
- Actionable recommendations
- Code snippets and rule references
- Easy to share and review

## Setup

Install required tools:

```bash
# SAST scanning
pip install semgrep

# Dependency scanning
pip install pip-audit
npm install -g npm-audit

# AI analysis
pip install anthropic

# Set API key
export ANTHROPIC_API_KEY="your-anthropic-api-key"
```

## Severity Levels

- **critical**: Immediate risk (RCE, SQL injection, authorization bypass, privilege escalation)
- **high**: Significant vulnerability (XSS, CSRF, weak crypto, IDOR, missing auth)
- **medium**: Potential issue (debug enabled, insecure random, weak access controls)
- **low**: Code quality or best practice

## Authorization Vulnerability Types

The AI analysis specifically looks for:
- **Authorization bypass** - Flawed permission logic
- **Access control** - Missing or improper access checks
- **RBAC** - Role-based access control implementation issues
- **API protection** - Unprotected endpoints
- **Data exposure** - Sensitive data leaks through improper access
- **Session** - Token/session handling flaws
- **Privilege escalation** - Users gaining higher privileges than intended

## Usage Examples

### Basic scan (JSON output)
```bash
python scripts/scan.py /path/to/project
```

### Markdown report
```bash
python scripts/scan.py /path/to/project --format md > report.md
```

### With custom model
```bash
python scripts/scan.py /path/to/project --model claude-3-opus-20250219 --format md
```

### Save to file
```bash
python scripts/scan.py /path/to/project --format md > security_report.md
```

## How It Works

1. **Semgrep SAST** - Detects common code vulnerabilities
2. **Dependency Scan** - Identifies known CVEs in dependencies
3. **AI Analysis** - Analyzes code for authorization issues
   - Collects up to 20 code files
   - Sends to Claude for intelligent analysis
   - Returns structured findings with recommendations
   - Focuses on business logic and access control flaws

## Interpreting Results

1. **Critical findings** - Fix immediately before deployment
2. **High findings** - Address in current sprint
3. **Medium findings** - Plan for next sprint
4. **Low findings** - Track for future improvement

### Authorization Issues Priority

- **Privilege Escalation** - Critical, fix immediately
- **IDOR/Direct Object Reference** - High, fix in current sprint
- **Missing Permission Checks** - High, fix in current sprint
- **Weak RBAC Implementation** - Medium, plan for next sprint
- **Session Handling Issues** - High, fix in current sprint

## Advanced Usage

See [API Reference](references/api_reference.md) for:
- Complete JSON schema
- Authorization vulnerability types
- Supported languages and tools
- Integration patterns
- Performance considerations
- Limitations and best practices

## Integration

JSON output enables:
- CI/CD pipeline integration (GitHub Actions, GitLab CI, Jenkins)
- Automated security gates
- Trend analysis and reporting
- Custom filtering and alerting
- Integration with security dashboards
- Compliance tracking

## Performance

- SAST scan: 1-5 minutes
- Dependency scan: 30 seconds - 2 minutes
- AI analysis: 2-5 minutes
- Total: 3-12 minutes for complete scan
