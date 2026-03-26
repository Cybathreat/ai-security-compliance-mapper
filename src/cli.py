#!/usr/bin/env python3
"""
AI Security Compliance Mapper CLI

Maps security findings to compliance frameworks:
- EU AI Act
- NIST AI RMF
- ISO/IEC 42001
- OWASP AI Security Top 10
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from compliance_mapper import (
    ComplianceMapper,
    ComplianceFramework,
    map_compliance
)


def load_security_findings(input_path: str) -> list:
    """Load security findings from JSON file."""
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    
    with open(path, 'r') as f:
        data = json.load(f)
    
    # Handle different input formats
    if isinstance(data, list):
        return data
    elif isinstance(data, dict):
        if "findings" in data:
            return data["findings"]
        elif "scan_results" in data:
            return data["scan_results"]
    
    return [data]


def generate_text_report(reports: dict) -> str:
    """Generate human-readable text report."""
    lines = []
    lines.append("=" * 70)
    lines.append("AI SECURITY COMPLIANCE REPORT")
    lines.append("=" * 70)
    lines.append("")
    
    for framework_name, report in reports.items():
        lines.append(f"Framework: {framework_name}")
        lines.append(f"System: {report.system_name}")
        lines.append(f"Report ID: {report.report_id}")
        lines.append(f"Generated: {report.generated_at.isoformat()}")
        lines.append("")
        lines.append("COMPLIANCE SUMMARY")
        lines.append("-" * 40)
        lines.append(f"Total Requirements: {report.total_requirements}")
        lines.append(f"Compliant: {report.compliant}")
        lines.append(f"Non-Compliant: {report.non_compliant}")
        lines.append(f"Partial: {report.partial}")
        lines.append(f"Compliance Score: {report.compliance_score}%")
        
        if report.risk_category:
            lines.append(f"EU AI Act Risk Category: {report.risk_category.value.upper()}")
        
        lines.append("")
        lines.append("FINDINGS")
        lines.append("-" * 40)
        
        for finding in report.findings:
            status_icon = "✓" if finding.status == "compliant" else "✗" if finding.status == "non-compliant" else "⚠"
            lines.append(f"[{status_icon}] {finding.id}: {finding.requirement_name}")
            lines.append(f"    Requirement: {finding.requirement_id}")
            lines.append(f"    Status: {finding.status}")
            lines.append(f"    Severity: {finding.severity}")
            lines.append(f"    Description: {finding.description}")
            if finding.evidence:
                lines.append(f"    Evidence: {finding.evidence}")
            lines.append(f"    Remediation: {finding.remediation}")
            lines.append("")
        
        lines.append("")
        lines.append("=" * 70)
        lines.append("")
    
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="AI Security Compliance Mapper - Map security findings to compliance frameworks"
    )
    
    parser.add_argument(
        "input",
        help="JSON file containing security findings (from MCP Scanner, Agent Security Scanner, etc.)"
    )
    
    parser.add_argument(
        "--system-name",
        default="AI System",
        help="Name of the AI system being assessed"
    )
    
    parser.add_argument(
        "--frameworks",
        nargs="+",
        choices=["eu-ai-act", "nist-ai-rmf", "iso-42001", "owasp-top10"],
        default=["eu-ai-act", "nist-ai-rmf", "iso-42001", "owasp-top10"],
        help="Compliance frameworks to map (default: all)"
    )
    
    parser.add_argument(
        "--output",
        choices=["text", "json", "both"],
        default="both",
        help="Output format (default: both)"
    )
    
    parser.add_argument(
        "--output-dir",
        default="./reports",
        help="Output directory for reports (default: ./reports)"
    )
    
    parser.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="Minimum severity to include (default: info)"
    )
    
    args = parser.parse_args()
    
    # Load security findings
    try:
        findings = load_security_findings(args.input)
        print(f"Loaded {len(findings)} security findings from {args.input}")
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON - {e}", file=sys.stderr)
        sys.exit(1)
    
    # Map to frameworks
    framework_map = {
        "eu-ai-act": ComplianceFramework.EU_AI_ACT,
        "nist-ai-rmf": ComplianceFramework.NIST_AI_RMF,
        "iso-42001": ComplianceFramework.ISO_42001,
        "owasp-top10": ComplianceFramework.OWASP_AI_TOP10
    }
    
    selected_frameworks = [framework_map[f] for f in args.frameworks]
    
    print(f"Mapping to frameworks: {', '.join(args.frameworks)}")
    reports = map_compliance(findings, args.system_name, selected_frameworks)
    
    # Create output directory
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # Generate outputs
    if args.output in ["text", "both"]:
        text_report = generate_text_report(reports)
        text_path = output_dir / "compliance_report.txt"
        with open(text_path, 'w') as f:
            f.write(text_report)
        print(f"Text report saved to: {text_path}")
    
    if args.output in ["json", "both"]:
        json_output = {
            name: report.to_dict()
            for name, report in reports.items()
        }
        json_path = output_dir / "compliance_report.json"
        with open(json_path, 'w') as f:
            json.dump(json_output, f, indent=2)
        print(f"JSON report saved to: {json_path}")
    
    # Print summary
    print("\n" + "=" * 70)
    print("COMPLIANCE SUMMARY")
    print("=" * 70)
    
    for framework_name, report in reports.items():
        print(f"\n{framework_name}:")
        print(f"  Score: {report.compliance_score}%")
        print(f"  Compliant: {report.compliant} | Non-Compliant: {report.non_compliant} | Partial: {report.partial}")
        if report.risk_category:
            print(f"  Risk Category: {report.risk_category.value.upper()}")
    
    # Exit with error if critical non-compliance
    has_critical = any(r.non_compliant > 0 for r in reports.values())
    if has_critical:
        print("\n⚠️  WARNING: Non-compliant findings detected. Review reports for remediation.")
        sys.exit(2)
    
    print("\n✓ All frameworks show compliance.")
    sys.exit(0)


if __name__ == "__main__":
    main()
