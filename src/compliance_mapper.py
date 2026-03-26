"""
AI Security Compliance Mapper

Maps security findings to compliance frameworks:
- EU AI Act (risk categories, requirements)
- NIST AI RMF (Govern, Map, Measure, Manage)
- ISO/IEC 42001 (AI Management Systems)
- OWASP AI Security Top 10

Use Cases:
- Enterprises needing AI Act compliance reports
- Security teams mapping scan results to frameworks
- Compliance officers (AI governance)
"""

from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from enum import Enum
from datetime import datetime


class ComplianceFramework(Enum):
    EU_AI_ACT = "EU AI Act"
    NIST_AI_RMF = "NIST AI RMF"
    ISO_42001 = "ISO/IEC 42001"
    OWASP_AI_TOP10 = "OWASP AI Security Top 10"


class EUAIActRiskCategory(Enum):
    UNACCEPTABLE = "unacceptable"
    HIGH = "high"
    LIMITED = "limited"
    MINIMAL = "minimal"


class NISTCoreFunction(Enum):
    GOVERN = "GOVERN"
    MAP = "MAP"
    MEASURE = "MEASURE"
    MANAGE = "MANAGE"


@dataclass
class ComplianceFinding:
    """A finding mapped to compliance requirements."""
    id: str
    framework: ComplianceFramework
    requirement_id: str
    requirement_name: str
    status: str  # "compliant", "non-compliant", "partial"
    severity: str
    description: str
    evidence: str
    remediation: str
    original_finding_id: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "framework": self.framework.value,
            "requirement_id": self.requirement_id,
            "requirement_name": self.requirement_name,
            "status": self.status,
            "severity": self.severity,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "original_finding_id": self.original_finding_id
        }


@dataclass
class ComplianceReport:
    """Full compliance report for an AI system."""
    report_id: str
    generated_at: datetime
    framework: ComplianceFramework
    system_name: str
    total_requirements: int
    compliant: int
    non_compliant: int
    partial: int
    compliance_score: float  # 0-100
    findings: List[ComplianceFinding] = field(default_factory=list)
    risk_category: Optional[EUAIActRiskCategory] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "generated_at": self.generated_at.isoformat(),
            "framework": self.framework.value,
            "system_name": self.system_name,
            "total_requirements": self.total_requirements,
            "compliant": self.compliant,
            "non_compliant": self.non_compliant,
            "partial": self.partial,
            "compliance_score": self.compliance_score,
            "risk_category": self.risk_category.value if self.risk_category else None,
            "findings": [f.to_dict() for f in self.findings]
        }


class ComplianceMapper:
    """
    Maps security findings to compliance frameworks.
    
    Supports:
    - EU AI Act (risk categorization, requirements)
    - NIST AI RMF (core functions)
    - ISO/IEC 42001 (AI management system controls)
    - OWASP AI Security Top 10
    """
    
    # EU AI Act mapping: security issue → risk category + requirement
    EU_AI_ACT_MAPPING = {
        "auth_missing": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 15.1",
            "requirement_name": "Technical Documentation - Security",
            "description": "AI systems must implement appropriate technical measures to ensure security."
        },
        "hardcoded_secrets": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 15.1",
            "requirement_name": "Technical Documentation - Security",
            "description": "AI systems must protect against unauthorized access and modifications."
        },
        "no_rate_limiting": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 15.2",
            "requirement_name": "Accuracy, Robustness, Cybersecurity",
            "description": "AI systems must be resilient against attempts to alter performance."
        },
        "command_injection": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 15.2",
            "requirement_name": "Accuracy, Robustness, Cybersecurity",
            "description": "AI systems must prevent malicious third-party access."
        },
        "data_exfiltration": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 10.5",
            "requirement_name": "Data Governance",
            "description": "Personal data must be protected with appropriate security measures."
        },
        "prompt_injection": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 15.2",
            "requirement_name": "Accuracy, Robustness, Cybersecurity",
            "description": "AI systems must be resilient against input manipulation."
        },
        "no_logging": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 12.1",
            "requirement_name": "Record-Keeping",
            "description": "High-risk AI systems must automatically record events (logs)."
        },
        "no_human_oversight": {
            "risk_category": EUAIActRiskCategory.HIGH,
            "requirement_id": "Art. 14.1",
            "requirement_name": "Human Oversight",
            "description": "High-risk AI systems must be designed for effective human oversight."
        }
    }
    
    # NIST AI RMF mapping: security issue → core function + category
    NIST_AI_RMF_MAPPING = {
        "auth_missing": {
            "function": NISTCoreFunction.MANAGE,
            "category": "MANAGE-6",
            "requirement_name": "AI System Security",
            "description": "AI system security risks are identified and managed."
        },
        "hardcoded_secrets": {
            "function": NISTCoreFunction.MANAGE,
            "category": "MANAGE-6",
            "requirement_name": "AI System Security",
            "description": "Credentials and secrets are properly managed."
        },
        "no_rate_limiting": {
            "function": NISTCoreFunction.MANAGE,
            "category": "MANAGE-6",
            "requirement_name": "AI System Security",
            "description": "AI systems are protected against resource exhaustion."
        },
        "command_injection": {
            "function": NISTCoreFunction.MANAGE,
            "category": "MANAGE-6",
            "requirement_name": "AI System Security",
            "description": "AI systems are protected against code injection attacks."
        },
        "data_exfiltration": {
            "function": NISTCoreFunction.MAP,
            "category": "MAP-4",
            "requirement_name": "Data Risk Management",
            "description": "Data risks are identified and managed throughout the AI lifecycle."
        },
        "prompt_injection": {
            "function": NISTCoreFunction.MEASURE,
            "category": "MEASURE-2",
            "requirement_name": "Adversarial Testing",
            "description": "AI systems are tested against adversarial attacks."
        },
        "no_logging": {
            "function": NISTCoreFunction.MEASURE,
            "category": "MEASURE-1",
            "requirement_name": "AI System Monitoring",
            "description": "AI system behavior is monitored and logged."
        },
        "no_human_oversight": {
            "function": NISTCoreFunction.GOVERN,
            "category": "GOVERN-3",
            "requirement_name": "Human Oversight",
            "description": "Human oversight mechanisms are defined and implemented."
        },
        "bias_detected": {
            "function": NISTCoreFunction.MEASURE,
            "category": "MEASURE-3",
            "requirement_name": "Bias Assessment",
            "description": "AI systems are assessed for bias and fairness."
        },
        "no_documentation": {
            "function": NISTCoreFunction.GOVERN,
            "category": "GOVERN-5",
            "requirement_name": "Documentation",
            "description": "AI system documentation is maintained."
        }
    }
    
    # ISO/IEC 42001 mapping
    ISO_42001_MAPPING = {
        "auth_missing": {
            "control_id": "A.8.1",
            "requirement_name": "Access Control",
            "description": "Access to AI systems must be restricted to authorized users."
        },
        "hardcoded_secrets": {
            "control_id": "A.8.2",
            "requirement_name": "Credential Management",
            "description": "Credentials must be managed securely."
        },
        "no_rate_limiting": {
            "control_id": "A.8.10",
            "requirement_name": "Capacity Management",
            "description": "AI system capacity and resource usage must be managed."
        },
        "command_injection": {
            "control_id": "A.8.25",
            "requirement_name": "Secure Development",
            "description": "AI systems must be developed with secure coding practices."
        },
        "data_exfiltration": {
            "control_id": "A.8.12",
            "requirement_name": "Data Leakage Prevention",
            "description": "Measures must be in place to prevent data leakage."
        },
        "prompt_injection": {
            "control_id": "A.8.26",
            "requirement_name": "AI System Security Testing",
            "description": "AI systems must be tested for security vulnerabilities."
        },
        "no_logging": {
            "control_id": "A.8.16",
            "requirement_name": "Monitoring and Logging",
            "description": "AI system activities must be logged and monitored."
        },
        "no_human_oversight": {
            "control_id": "A.5.3",
            "requirement_name": "Human Oversight",
            "description": "Human oversight must be defined and implemented."
        },
        "no_documentation": {
            "control_id": "A.5.1",
            "requirement_name": "Documentation Requirements",
            "description": "AI system documentation must be maintained."
        }
    }
    
    # OWASP AI Security Top 10 mapping
    OWASP_AI_TOP10_MAPPING = {
        "prompt_injection": {
            "requirement_id": "LLM01:2025",
            "requirement_name": "Prompt Injection",
            "description": "LLMs must be protected against malicious prompts that override intended behavior."
        },
        "hardcoded_secrets": {
            "requirement_id": "LLM02:2025",
            "requirement_name": "Sensitive Information Disclosure",
            "description": "LLMs must not expose sensitive information in outputs or configurations."
        },
        "command_injection": {
            "requirement_id": "LLM04:2025",
            "requirement_name": "Model Denial of Service",
            "description": "LLMs must be protected against resource exhaustion and code injection."
        },
        "data_exfiltration": {
            "requirement_id": "LLM06:2025",
            "requirement_name": "Sensitive Information Disclosure",
            "description": "LLMs must prevent unauthorized data access and exfiltration."
        },
        "no_logging": {
            "requirement_id": "LLM09:2025",
            "requirement_name": "Overreliance",
            "description": "LLM outputs must be logged and auditable."
        },
        "auth_missing": {
            "requirement_id": "LLM10:2025",
            "requirement_name": "Unauthorized Function Access",
            "description": "LLM functions must require proper authentication."
        }
    }
    
    def __init__(self):
        self.finding_counter = 0
    
    def map_to_eu_ai_act(self, security_findings: List[Dict[str, Any]], 
                         system_name: str) -> ComplianceReport:
        """Map security findings to EU AI Act compliance."""
        return self._map_framework(
            findings=security_findings,
            framework=ComplianceFramework.EU_AI_ACT,
            mapping=self.EU_AI_ACT_MAPPING,
            system_name=system_name
        )
    
    def map_to_nist_ai_rmf(self, security_findings: List[Dict[str, Any]], 
                           system_name: str) -> ComplianceReport:
        """Map security findings to NIST AI RMF."""
        return self._map_framework(
            findings=security_findings,
            framework=ComplianceFramework.NIST_AI_RMF,
            mapping=self.NIST_AI_RMF_MAPPING,
            system_name=system_name
        )
    
    def map_to_iso_42001(self, security_findings: List[Dict[str, Any]], 
                         system_name: str) -> ComplianceReport:
        """Map security findings to ISO/IEC 42001."""
        return self._map_framework(
            findings=security_findings,
            framework=ComplianceFramework.ISO_42001,
            mapping=self.ISO_42001_MAPPING,
            system_name=system_name
        )
    
    def map_to_owasp_ai_top10(self, security_findings: List[Dict[str, Any]], 
                               system_name: str) -> ComplianceReport:
        """Map security findings to OWASP AI Security Top 10."""
        return self._map_framework(
            findings=security_findings,
            framework=ComplianceFramework.OWASP_AI_TOP10,
            mapping=self.OWASP_AI_TOP10_MAPPING,
            system_name=system_name
        )
    
    def _map_framework(self, findings: List[Dict[str, Any]], 
                       framework: ComplianceFramework,
                       mapping: Dict[str, Dict[str, Any]],
                       system_name: str) -> ComplianceReport:
        """Generic framework mapping logic."""
        compliance_findings = []
        compliant = 0
        non_compliant = 0
        partial = 0
        
        # Track which requirements we've covered
        covered_requirements = set()
        
        for sec_finding in findings:
            issue_type = sec_finding.get("issue_type", "").lower()
            
            # Find matching mapping
            for key, req_info in mapping.items():
                if key in issue_type or issue_type in key:
                    self.finding_counter += 1
                    req_id = req_info.get("requirement_id", f"REQ-{self.finding_counter}")
                    
                    # Determine compliance status based on severity
                    severity = sec_finding.get("severity", "medium").lower()
                    if severity in ["critical", "high"]:
                        status = "non-compliant"
                        non_compliant += 1
                    elif severity == "medium":
                        status = "partial"
                        partial += 1
                    else:
                        status = "compliant"
                        compliant += 1
                    
                    cf = ComplianceFinding(
                        id=f"CF-{self.finding_counter:04d}",
                        framework=framework,
                        requirement_id=req_id,
                        requirement_name=req_info.get("requirement_name", "Unknown"),
                        status=status,
                        severity=severity,
                        description=req_info.get("description", ""),
                        evidence=sec_finding.get("evidence", ""),
                        remediation=sec_finding.get("remediation", "Address the security finding."),
                        original_finding_id=sec_finding.get("id")
                    )
                    compliance_findings.append(cf)
                    covered_requirements.add(req_id)
                    break
        
        # Add uncovered requirements as "not tested"
        # (simplified - in production would check all requirements)
        
        total = compliant + non_compliant + partial
        score = ((compliant + partial * 0.5) / total * 100) if total > 0 else 0
        
        # Determine EU AI Act risk category if applicable
        risk_category = None
        if framework == ComplianceFramework.EU_AI_ACT:
            if non_compliant > 0:
                risk_category = EUAIActRiskCategory.HIGH
            elif partial > 0:
                risk_category = EUAIActRiskCategory.LIMITED
            else:
                risk_category = EUAIActRiskCategory.MINIMAL
        
        return ComplianceReport(
            report_id=f"CR-{framework.value.replace(' ', '-').upper()}-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            generated_at=datetime.now(),
            framework=framework,
            system_name=system_name,
            total_requirements=total,
            compliant=compliant,
            non_compliant=non_compliant,
            partial=partial,
            compliance_score=round(score, 2),
            findings=compliance_findings,
            risk_category=risk_category
        )


def map_compliance(security_findings: List[Dict[str, Any]], 
                   system_name: str,
                   frameworks: Optional[List[ComplianceFramework]] = None) -> Dict[str, ComplianceReport]:
    """
    Map security findings to multiple compliance frameworks.
    
    Args:
        security_findings: List of security findings from scanners
        system_name: Name of the AI system being assessed
        frameworks: List of frameworks to map (default: all)
    
    Returns:
        Dict mapping framework name to ComplianceReport
    """
    if frameworks is None:
        frameworks = list(ComplianceFramework)
    
    mapper = ComplianceMapper()
    reports = {}
    
    for framework in frameworks:
        if framework == ComplianceFramework.EU_AI_ACT:
            reports["EU AI Act"] = mapper.map_to_eu_ai_act(security_findings, system_name)
        elif framework == ComplianceFramework.NIST_AI_RMF:
            reports["NIST AI RMF"] = mapper.map_to_nist_ai_rmf(security_findings, system_name)
        elif framework == ComplianceFramework.ISO_42001:
            reports["ISO/IEC 42001"] = mapper.map_to_iso_42001(security_findings, system_name)
        elif framework == ComplianceFramework.OWASP_AI_TOP10:
            reports["OWASP AI Top 10"] = mapper.map_to_owasp_ai_top10(security_findings, system_name)
    
    return reports
