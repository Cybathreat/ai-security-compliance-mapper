# AI Security Compliance Mapper

**Map security findings to AI compliance frameworks automatically.**

```
⚠️  COMPLIANCE ≠ SECURITY
This tool maps technical findings to compliance requirements.
It does not guarantee compliance — use as input for legal/compliance review.
```

## Overview

Security scanners find vulnerabilities. Compliance officers need framework-mapped reports.
This tool bridges the gap by mapping technical security findings to:

- **EU AI Act** (risk categories, Article requirements)
- **NIST AI RMF** (Govern, Map, Measure, Manage functions)
- **ISO/IEC 42001** (AI Management System controls)
- **OWASP AI Security Top 10** (LLM-specific risks)

## Use Cases

- **Enterprises**: Generate compliance reports for AI Act deadlines
- **Security Teams**: Map scanner output to frameworks automatically
- **Compliance Officers**: Translate technical findings to legal requirements
- **Sales**: "Free scan → paid compliance gap analysis" lead magnet

## Installation

```bash
git clone https://github.com/Cybathreat/ai-security-compliance-mapper.git
cd ai-security-compliance-mapper
pip install -r requirements.txt
```

## Usage

### Basic Usage

```bash
# Map findings from MCP Security Scanner
python src/cli.py reports/mcp_scan.json --system-name "Customer Support Bot"

# Map to specific frameworks only
python src/cli.py reports/scan.json --frameworks eu-ai-act nist-ai-rmf

# Output JSON only (for CI/CD)
python src/cli.py reports/scan.json --output json

# Custom output directory
python src/cli.py reports/scan.json --output-dir ./compliance-reports
```

### Input Format

Accepts JSON security findings from any scanner:

```json
[
  {
    "id": "SEC-001",
    "issue_type": "auth_missing",
    "severity": "critical",
    "evidence": "No authentication on /api endpoint",
    "remediation": "Implement authentication"
  },
  {
    "id": "SEC-002",
    "issue_type": "prompt_injection",
    "severity": "high",
    "evidence": "User input not sanitized",
    "remediation": "Add input validation"
  }
]
```

Compatible with:
- MCP Security Scanner
- Agent Security Scanner
- LLM Runtime Detector
- Any scanner outputting JSON findings

### Output

**Text Report:**
```
======================================================================
AI SECURITY COMPLIANCE REPORT
======================================================================

Framework: EU AI Act
System: Customer Support Bot
Report ID: CR-EU-AI-ACT-20260326190000
Generated: 2026-03-26T19:00:00

COMPLIANCE SUMMARY
----------------------------------------
Total Requirements: 8
Compliant: 3
Non-Compliant: 4
Partial: 1
Compliance Score: 43.75%
EU AI Act Risk Category: HIGH

FINDINGS
----------------------------------------
[✗] CF-0001: Technical Documentation - Security
    Requirement: Art. 15.1
    Status: non-compliant
    Severity: critical
    Description: AI systems must implement appropriate technical measures to ensure security.
    Evidence: No authentication on /api endpoint
    Remediation: Implement authentication
```

**JSON Report:**
```json
{
  "EU AI Act": {
    "report_id": "CR-EU-AI-ACT-20260326190000",
    "framework": "EU AI Act",
    "system_name": "Customer Support Bot",
    "compliance_score": 43.75,
    "risk_category": "high",
    "findings": [...]
  }
}
```

## Compliance Frameworks

### EU AI Act

Maps to risk categories and Articles:
- **Unacceptable Risk**: Banned AI systems
- **High Risk**: Critical infrastructure, employment, law enforcement
- **Limited Risk**: Chatbots, deepfakes (transparency required)
- **Minimal Risk**: Most AI systems (no obligations)

**Key Requirements Mapped:**
| Article | Requirement | Mapped Issues |
|---------|-------------|---------------|
| Art. 15.1 | Technical Security | auth_missing, hardcoded_secrets |
| Art. 15.2 | Robustness & Cybersecurity | command_injection, prompt_injection |
| Art. 10.5 | Data Governance | data_exfiltration |
| Art. 12.1 | Record-Keeping | no_logging |
| Art. 14.1 | Human Oversight | no_human_oversight |

### NIST AI RMF

Maps to core functions:
- **GOVERN**: Oversight, policies, accountability
- **MAP**: Risk identification, context mapping
- **MEASURE**: Testing, monitoring, assessment
- **MANAGE**: Risk treatment, mitigation

### ISO/IEC 42001

Maps to AI management system controls:
- A.5.x: Governance & oversight
- A.8.x: Technical security controls

### OWASP AI Security Top 10

Maps to LLM-specific risks:
- LLM01: Prompt Injection
- LLM02: Sensitive Information Disclosure
- LLM04: Model Denial of Service
- LLM06: Sensitive Information Disclosure
- LLM09: Overreliance
- LLM10: Unauthorized Function Access

## Exit Codes

- `0`: All frameworks show compliance
- `1`: Error (file not found, invalid JSON)
- `2`: Non-compliant findings detected

## CI/CD Integration

```yaml
# GitHub Actions example
- name: AI Compliance Check
  run: |
    pip install -r requirements.txt
    python src/cli.py reports/security_scan.json --output json
    if [ $? -eq 2 ]; then
      echo "⚠️ Compliance gaps detected!"
      # Upload report as artifact
      gh artifact upload reports/compliance_report.json
    fi
```

## Programmatic Usage

```python
from compliance_mapper import map_compliance, ComplianceFramework

# Security findings from scanner
findings = [
    {"id": "SEC-001", "issue_type": "auth_missing", "severity": "critical"}
]

# Map to all frameworks
reports = map_compliance(findings, "My AI System")

# Access specific report
eu_report = reports["EU AI Act"]
print(f"Compliance Score: {eu_report.compliance_score}%")
print(f"Risk Category: {eu_report.risk_category.value}")

# Map to specific framework only
from compliance_mapper import ComplianceFramework
reports = map_compliance(
    findings,
    "My AI System",
    frameworks=[ComplianceFramework.EU_AI_ACT]
)
```

## Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# With coverage
python -m pytest tests/ -v --cov=src --cov-report=html
```

## Limitations

- **Not legal advice**: Use as input for compliance review, not final determination
- **Simplified mapping**: Real compliance requires context, documentation, processes
- **No evidence collection**: Does not gather proof of compliance (manual step)
- **Framework coverage**: Not all requirements mapped (focus on security-relevant)

## Revenue Model

This tool is a **lead magnet**:

1. **Free**: Open-source scanner + compliance mapper
2. **Paid**: Compliance gap analysis consulting
3. **Paid**: Remediation implementation (security hardening)
4. **Paid**: Ongoing compliance monitoring (retainer)

**Pitch**: "Run the free scanner. We'll interpret the results and fix the gaps."

## License

MIT License

## Author

Cybathreat (Ahmed Chiboub) - Cyberian Defenses
https://github.com/cybathreat

## Version

v0.1.0 - MVP Release
