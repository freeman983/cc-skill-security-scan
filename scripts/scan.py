#!/usr/bin/env python3
"""
Code Security Scanner - AI-powered security scanning
Uses LLM for intelligent vulnerability detection including authorization issues
"""

import json
import subprocess
import sys
import os
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any
import re

class SecurityScanner:
    def __init__(self, project_path: str, model: str = "claude-3-5-sonnet-20241022"):
        self.project_path = Path(project_path).resolve()
        self.model = model
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "project": str(self.project_path),
            "findings": [],
            "summary": {}
        }
    
    def scan_with_semgrep(self) -> List[Dict[str, Any]]:
        """Run Semgrep SAST scan"""
        try:
            cmd = [
                "semgrep",
                "--json",
                "--config=p/security-audit",
                "--config=p/owasp-top-ten",
                str(self.project_path)
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode in [0, 1]:
                data = json.loads(result.stdout)
                findings = []
                for item in data.get("results", []):
                    findings.append({
                        "type": "sast",
                        "file": item.get("path", "unknown"),
                        "line": item.get("start", {}).get("line", 0),
                        "severity": self._map_severity(item.get("extra", {}).get("severity", "medium")),
                        "description": item.get("extra", {}).get("message", ""),
                        "rule": item.get("check_id", ""),
                        "code": item.get("extra", {}).get("lines", "")
                    })
                return findings
        except FileNotFoundError:
            print("⚠️  Semgrep not installed. Install with: pip install semgrep", file=sys.stderr)
        except Exception as e:
            print(f"❌ Semgrep scan failed: {e}", file=sys.stderr)
        return []
    
    def scan_dependencies(self) -> List[Dict[str, Any]]:
        """Scan for vulnerable dependencies"""
        findings = []
        
        # Python dependencies
        for req_file in self.project_path.rglob("requirements*.txt"):
            findings.extend(self._scan_python_deps(req_file))
        
        # Node.js dependencies
        for pkg_file in self.project_path.rglob("package.json"):
            findings.extend(self._scan_npm_deps(pkg_file))
        
        return findings
    
    def _scan_python_deps(self, req_file: Path) -> List[Dict[str, Any]]:
        """Scan Python requirements"""
        findings = []
        try:
            cmd = ["pip-audit", "--desc", "--format", "json", "--file", str(req_file)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if result.stdout:
                data = json.loads(result.stdout)
                for vuln in data.get("vulnerabilities", []):
                    findings.append({
                        "type": "dependency",
                        "file": str(req_file.relative_to(self.project_path)),
                        "package": vuln.get("name"),
                        "version": vuln.get("installed_version"),
                        "severity": "high",
                        "description": f"Vulnerable dependency: {vuln.get('description', 'CVE found')}",
                        "cve": vuln.get("id", "")
                    })
        except Exception as e:
            print(f"⚠️  Python dependency scan skipped: {e}", file=sys.stderr)
        return findings
    
    def _scan_npm_deps(self, pkg_file: Path) -> List[Dict[str, Any]]:
        """Scan npm dependencies"""
        findings = []
        try:
            cmd = ["npm", "audit", "--json"]
            result = subprocess.run(cmd, cwd=pkg_file.parent, capture_output=True, text=True, timeout=60)
            if result.stdout:
                data = json.loads(result.stdout)
                for vuln_id, vuln in data.get("vulnerabilities", {}).items():
                    findings.append({
                        "type": "dependency",
                        "file": str(pkg_file.relative_to(self.project_path)),
                        "package": vuln.get("name"),
                        "severity": vuln.get("severity", "medium"),
                        "description": vuln.get("title", "Vulnerable npm package"),
                        "cve": vuln_id
                    })
        except Exception as e:
            print(f"⚠️  npm audit skipped: {e}", file=sys.stderr)
        return findings
    
    def scan_with_ai(self) -> List[Dict[str, Any]]:
        """Use AI to detect authorization and complex vulnerabilities"""
        findings = []
        
        # Collect code files for analysis
        code_files = self._collect_code_files()
        if not code_files:
            return findings
        
        print(f"🤖 Analyzing {len(code_files)} files with AI for authorization issues...")
        
        # Analyze in batches to avoid token limits
        batch_size = 5
        for i in range(0, len(code_files), batch_size):
            batch = code_files[i:i+batch_size]
            ai_findings = self._analyze_batch_with_ai(batch)
            findings.extend(ai_findings)
        
        return findings
    
    def _collect_code_files(self) -> List[Dict[str, str]]:
        """Collect code files for AI analysis"""
        files = []
        extensions = ['.py', '.js', '.ts', '.java', '.go', '.rb', '.php', '.cs']
        
        for ext in extensions:
            for file_path in self.project_path.rglob(f"*{ext}"):
                # Skip common non-source directories
                if any(skip in str(file_path) for skip in ['.git', 'node_modules', '__pycache__', '.venv', 'dist', 'build']):
                    continue
                
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        # Only analyze files with reasonable size
                        if len(content) < 50000:  # 50KB limit
                            files.append({
                                "path": str(file_path.relative_to(self.project_path)),
                                "content": content
                            })
                except Exception:
                    pass
        
        return files[:20]  # Limit to first 20 files for performance
    
    def _analyze_batch_with_ai(self, batch: List[Dict[str, str]]) -> List[Dict[str, Any]]:
        """Analyze code batch with AI"""
        findings = []
        
        try:
            import anthropic
        except ImportError:
            print("⚠️  Anthropic SDK not installed. Install with: pip install anthropic", file=sys.stderr)
            return findings
        
        client = anthropic.Anthropic()
        
        # Prepare code for analysis
        code_context = "\n\n".join([
            f"=== File: {f['path']} ===\n{f['content']}"
            for f in batch
        ])
        
        prompt = f"""Analyze the following code for security vulnerabilities, especially authorization/permission issues.

Focus on:
1. Authorization bypass vulnerabilities (missing permission checks, privilege escalation)
2. Access control issues (IDOR - Insecure Direct Object References)
3. Role-based access control (RBAC) flaws
4. API endpoint protection issues
5. Data exposure through improper access controls
6. Session/token handling issues
7. Admin/user role confusion

For each vulnerability found, provide:
- File path
- Line number (if identifiable)
- Vulnerability type
- Severity (critical/high/medium/low)
- Description
- Recommendation

Code to analyze:
{code_context}

Return findings as JSON array with this structure:
[{{"file": "path", "line": number, "type": "authorization|access_control|rbac|api_protection|data_exposure|session|other", "severity": "critical|high|medium|low", "description": "...", "recommendation": "..."}}]

If no vulnerabilities found, return empty array: []"""
        
        try:
            message = client.messages.create(
                model=self.model,
                max_tokens=2000,
                messages=[
                    {"role": "user", "content": prompt}
                ]
            )
            
            response_text = message.content[0].text
            
            # Extract JSON from response
            json_match = re.search(r'\[.*\]', response_text, re.DOTALL)
            if json_match:
                ai_findings = json.loads(json_match.group())
                for finding in ai_findings:
                    findings.append({
                        "type": "authorization",
                        "file": finding.get("file", "unknown"),
                        "line": finding.get("line", 0),
                        "severity": finding.get("severity", "medium"),
                        "description": finding.get("description", ""),
                        "recommendation": finding.get("recommendation", ""),
                        "vulnerability_type": finding.get("type", "authorization")
                    })
        except Exception as e:
            print(f"⚠️  AI analysis failed: {e}", file=sys.stderr)
        
        return findings
    
    def run(self) -> Dict[str, Any]:
        """Execute all scans"""
        print(f"🔍 Scanning project: {self.project_path}")
        
        # Run scans
        semgrep_findings = self.scan_with_semgrep()
        dependency_findings = self.scan_dependencies()
        ai_findings = self.scan_with_ai()
        
        self.results["findings"].extend(semgrep_findings)
        self.results["findings"].extend(dependency_findings)
        self.results["findings"].extend(ai_findings)
        
        # Generate summary
        self._generate_summary()
        
        return self.results
    
    def _generate_summary(self):
        """Generate summary statistics"""
        self.results["summary"] = {
            "total_findings": len(self.results["findings"]),
            "by_type": self._count_by_field("type"),
            "by_severity": self._count_by_field("severity"),
            "files_affected": len(set(f.get("file") for f in self.results["findings"])),
            "critical_count": len([f for f in self.results["findings"] if f.get("severity") == "critical"]),
            "high_count": len([f for f in self.results["findings"] if f.get("severity") == "high"])
        }
    
    def _count_by_field(self, field: str) -> Dict[str, int]:
        """Count findings by field value"""
        counts = {}
        for finding in self.results["findings"]:
            key = finding.get(field, "unknown")
            counts[key] = counts.get(key, 0) + 1
        return counts
    
    def _map_severity(self, semgrep_severity: str) -> str:
        """Map Semgrep severity to standard levels"""
        mapping = {
            "ERROR": "critical",
            "WARNING": "high",
            "INFO": "medium"
        }
        return mapping.get(semgrep_severity, "medium")
    
    def to_markdown(self) -> str:
        """Generate Markdown report"""
        lines = [
            "# Security Scan Report",
            "",
            f"**Generated:** {self.results['timestamp']}",
            f"**Project:** {self.results['project']}",
            "",
            "## Summary",
            "",
            f"- **Total Findings:** {self.results['summary']['total_findings']}",
            f"- **Critical:** {self.results['summary']['critical_count']}",
            f"- **High:** {self.results['summary']['high_count']}",
            f"- **Files Affected:** {self.results['summary']['files_affected']}",
            "",
            "### By Type",
            ""
        ]
        
        for finding_type, count in self.results['summary']['by_type'].items():
            lines.append(f"- {finding_type}: {count}")
        
        lines.extend(["", "### By Severity", ""])
        for severity in ["critical", "high", "medium", "low"]:
            count = self.results['summary']['by_severity'].get(severity, 0)
            if count > 0:
                lines.append(f"- {severity.upper()}: {count}")
        
        # Group findings by severity
        lines.extend(["", "## Findings", ""])
        
        for severity in ["critical", "high", "medium", "low"]:
            severity_findings = [f for f in self.results["findings"] if f.get("severity") == severity]
            if severity_findings:
                lines.append(f"### {severity.upper()} ({len(severity_findings)})")
                lines.append("")
                
                for finding in severity_findings:
                    lines.append(f"#### {finding.get('description')}")
                    lines.append("")
                    lines.append(f"- **Type:** {finding.get('type')}")
                    lines.append(f"- **File:** `{finding.get('file')}`")
                    if finding.get('line'):
                        lines.append(f"- **Line:** {finding.get('line')}")
                    if finding.get('vulnerability_type'):
                        lines.append(f"- **Vulnerability:** {finding.get('vulnerability_type')}")
                    if finding.get('cve'):
                        lines.append(f"- **CVE:** {finding.get('cve')}")
                    if finding.get('recommendation'):
                        lines.append(f"- **Recommendation:** {finding.get('recommendation')}")
                    if finding.get('code'):
                        lines.append(f"- **Code:** `{finding.get('code')}`")
                    lines.append("")
        
        return "\n".join(lines)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scan.py <project_path> [--format md|json] [--model MODEL_NAME]")
        sys.exit(1)
    
    project_path = sys.argv[1]
    output_format = "json"
    model = "claude-3-5-sonnet-20241022"
    
    if "--format" in sys.argv:
        idx = sys.argv.index("--format")
        if idx + 1 < len(sys.argv):
            output_format = sys.argv[idx + 1]
    
    if "--model" in sys.argv:
        idx = sys.argv.index("--model")
        if idx + 1 < len(sys.argv):
            model = sys.argv[idx + 1]
    
    scanner = SecurityScanner(project_path, model)
    results = scanner.run()
    
    if output_format == "md":
        print(scanner.to_markdown())
    else:
        print(json.dumps(results, indent=2))
