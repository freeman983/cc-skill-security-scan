# Code Security Scan - API Reference

## Scanner Capabilities

### 1. SAST (Static Application Security Testing)
- **Tool**: Semgrep
- **Rulesets**: 
  - `p/security-audit` - General security vulnerabilities
  - `p/owasp-top-ten` - OWASP Top 10 issues
- **Coverage**: Python, JavaScript, Java, Go, Ruby, PHP, C#, and more
- **Detects**: SQL injection, XSS, command injection, weak crypto, insecure deserialization

### 2. SCA (Software Composition Analysis)
- **Python**: pip-audit (checks requirements.txt, pyproject.toml)
- **Node.js**: npm audit (checks package.json, package-lock.json)
- **Output**: CVE information, severity levels, remediation guidance

### 3. AI-Powered Authorization Analysis
- **Model**: Claude (configurable)
- **Focus**: Authorization bypass, access control, privilege escalation
- **Detects**:
  - Authorization bypass vulnerabilities
  - Insecure Direct Object References (IDOR)
  - Role-based access control (RBAC) flaws
  - API endpoint protection issues
  - Data exposure through improper access controls
  - Session/token handling issues
  - Admin/user role confusion
- **Scope**: Analyzes up to 20 code files (50KB each)

## Output Formats

### JSON Structure
```json
{
  "timestamp": "2026-03-11T20:21:00",
  "project": "/path/to/project",
  "findings": [
    {
      "type": "sast|dependency|authorization",
      "file": "path/to/file.py",
      "line": 42,
      "severity": "critical|high|medium|low",
      "description": "Issue description",
      "rule": "rule-id (for SAST)",
      "code": "actual code line",
      "cve": "CVE-2024-XXXXX (for dependencies)",
      "vulnerability_type": "authorization|access_control|rbac|api_protection|data_exposure|session|other",
      "recommendation": "How to fix this issue"
    }
  ],
  "summary": {
    "total_findings": 15,
    "critical_count": 2,
    "high_count": 5,
    "by_type": {"sast": 8, "dependency": 5, "authorization": 2},
    "by_severity": {"critical": 2, "high": 5, "medium": 8},
    "files_affected": 12
  }
}
```

### Markdown Report
- Executive summary with statistics
- Findings grouped by severity
- Detailed information per finding
- Recommendations for remediation
- Code snippets and rule references
- CVE links for dependencies

## Severity Levels

- **critical**: Immediate risk (RCE, SQL injection, authorization bypass, hardcoded secrets)
- **high**: Significant vulnerability (XSS, CSRF, weak crypto, IDOR, privilege escalation)
- **medium**: Potential issue (debug enabled, insecure random, weak access controls)
- **low**: Code quality or best practice

## Authorization Vulnerability Types

- **authorization**: General authorization issues
- **access_control**: Missing or improper access control checks
- **rbac**: Role-based access control flaws
- **api_protection**: Unprotected API endpoints
- **data_exposure**: Sensitive data exposed through improper access
- **session**: Session/token handling vulnerabilities
- **other**: Other authorization-related issues

## Installation Requirements

```bash
# SAST scanning
pip install semgrep

# Dependency scanning
pip install pip-audit
npm install -g npm-audit

# AI analysis
pip install anthropic

# Set API key
export ANTHROPIC_API_KEY="your-key-here"
```

## Usage Examples

### Basic scan (JSON output)
```bash
python scan.py /path/to/project
```

### Markdown report
```bash
python scan.py /path/to/project --format md > report.md
```

### With custom model
```bash
python scan.py /path/to/project --model claude-3-opus-20250219 --format md
```

### Save to file
```bash
python scan.py /path/to/project --format md > security_report.md
```

## How AI Analysis Works

1. **File Collection**: Gathers up to 20 code files (excluding common non-source directories)
2. **Batch Processing**: Analyzes files in batches to manage token usage
3. **Authorization Focus**: Specifically looks for authorization and access control issues
4. **Structured Output**: Returns findings in consistent JSON format
5. **Recommendations**: Provides actionable remediation guidance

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

## Limitations

- AI analysis requires ANTHROPIC_API_KEY environment variable
- Analyzes up to 20 files per scan (configurable)
- File size limit: 50KB per file
- Skips common non-source directories (.git, node_modules, etc.)
- Manual review recommended for all findings
- Some tools may not be installed in all environments

## Integration

JSON output enables:
- CI/CD pipeline integration
- Automated security gates
- Trend analysis over time
- Custom filtering and alerting
- Integration with security dashboards
- Compliance tracking

## Performance

- SAST scan: 1-5 minutes depending on project size
- Dependency scan: 30 seconds - 2 minutes
- AI analysis: 2-5 minutes (depends on file count and model)
- Total: 3-12 minutes for complete scan
