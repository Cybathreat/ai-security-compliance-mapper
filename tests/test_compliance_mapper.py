"""
Unit tests for AI Security Compliance Mapper
"""

import unittest
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))

from compliance_mapper import (
    ComplianceMapper,
    ComplianceFramework,
    ComplianceFinding,
    ComplianceReport,
    EUAIActRiskCategory,
    NISTCoreFunction,
    map_compliance
)


class TestComplianceFinding(unittest.TestCase):
    """Test ComplianceFinding dataclass."""
    
    def test_create_finding_minimal(self):
        """Test creating a finding with minimal fields."""
        finding = ComplianceFinding(
            id="CF-001",
            framework=ComplianceFramework.EU_AI_ACT,
            requirement_id="Art. 15.1",
            requirement_name="Technical Documentation",
            status="non-compliant",
            severity="high",
            description="Test description",
            evidence="Test evidence",
            remediation="Test remediation"
        )
        
        self.assertEqual(finding.id, "CF-001")
        self.assertEqual(finding.framework, ComplianceFramework.EU_AI_ACT)
        self.assertIsNone(finding.original_finding_id)
    
    def test_create_finding_full(self):
        """Test creating a finding with all fields."""
        finding = ComplianceFinding(
            id="CF-002",
            framework=ComplianceFramework.NIST_AI_RMF,
            requirement_id="MANAGE-6",
            requirement_name="AI System Security",
            status="compliant",
            severity="low",
            description="Test",
            evidence="Test",
            remediation="Test",
            original_finding_id="SEC-123"
        )
        
        self.assertEqual(finding.original_finding_id, "SEC-123")
    
    def test_to_dict(self):
        """Test serialization to dict."""
        finding = ComplianceFinding(
            id="CF-003",
            framework=ComplianceFramework.ISO_42001,
            requirement_id="A.8.1",
            requirement_name="Access Control",
            status="partial",
            severity="medium",
            description="Test",
            evidence="Test",
            remediation="Test"
        )
        
        d = finding.to_dict()
        self.assertEqual(d["id"], "CF-003")
        self.assertEqual(d["framework"], "ISO/IEC 42001")
        self.assertEqual(d["status"], "partial")


class TestComplianceReport(unittest.TestCase):
    """Test ComplianceReport dataclass."""
    
    def setUp(self):
        from datetime import datetime
        self.report = ComplianceReport(
            report_id="CR-TEST-001",
            generated_at=datetime.now(),
            framework=ComplianceFramework.EU_AI_ACT,
            system_name="Test AI System",
            total_requirements=10,
            compliant=5,
            non_compliant=3,
            partial=2,
            compliance_score=60.0
        )
    
    def test_report_initialization(self):
        """Test report initialization."""
        self.assertEqual(self.report.report_id, "CR-TEST-001")
        self.assertEqual(self.report.system_name, "Test AI System")
        self.assertEqual(self.report.total_requirements, 10)
        self.assertEqual(self.report.compliance_score, 60.0)
    
    def test_report_findings_default(self):
        """Test that findings list is initialized."""
        self.assertIsInstance(self.report.findings, list)
        self.assertEqual(len(self.report.findings), 0)
    
    def test_to_dict(self):
        """Test report serialization."""
        d = self.report.to_dict()
        self.assertEqual(d["report_id"], "CR-TEST-001")
        self.assertEqual(d["compliance_score"], 60.0)
        self.assertEqual(d["framework"], "EU AI Act")


class TestComplianceMapper(unittest.TestCase):
    """Test ComplianceMapper class."""
    
    def setUp(self):
        self.mapper = ComplianceMapper()
        self.sample_findings = [
            {
                "id": "SEC-001",
                "issue_type": "auth_missing",
                "severity": "critical",
                "evidence": "No authentication on /api endpoint",
                "remediation": "Add authentication"
            },
            {
                "id": "SEC-002",
                "issue_type": "hardcoded_secrets",
                "severity": "high",
                "evidence": "API key found in config",
                "remediation": "Use environment variables"
            },
            {
                "id": "SEC-003",
                "issue_type": "prompt_injection",
                "severity": "medium",
                "evidence": "User input not sanitized",
                "remediation": "Sanitize input"
            }
        ]
    
    def test_map_to_eu_ai_act(self):
        """Test EU AI Act mapping."""
        report = self.mapper.map_to_eu_ai_act(self.sample_findings, "Test System")
        
        self.assertEqual(report.framework, ComplianceFramework.EU_AI_ACT)
        self.assertEqual(report.system_name, "Test System")
        self.assertGreater(len(report.findings), 0)
        
        # Check risk category assignment
        self.assertEqual(report.risk_category, EUAIActRiskCategory.HIGH)
    
    def test_map_to_nist_ai_rmf(self):
        """Test NIST AI RMF mapping."""
        report = self.mapper.map_to_nist_ai_rmf(self.sample_findings, "Test System")
        
        self.assertEqual(report.framework, ComplianceFramework.NIST_AI_RMF)
        self.assertGreater(len(report.findings), 0)
    
    def test_map_to_iso_42001(self):
        """Test ISO 42001 mapping."""
        report = self.mapper.map_to_iso_42001(self.sample_findings, "Test System")
        
        self.assertEqual(report.framework, ComplianceFramework.ISO_42001)
        self.assertGreater(len(report.findings), 0)
    
    def test_map_to_owasp_ai_top10(self):
        """Test OWASP AI Top 10 mapping."""
        report = self.mapper.map_to_owasp_ai_top10(self.sample_findings, "Test System")
        
        self.assertEqual(report.framework, ComplianceFramework.OWASP_AI_TOP10)
        self.assertGreater(len(report.findings), 0)
    
    def test_compliance_score_calculation(self):
        """Test compliance score is calculated correctly."""
        findings = [
            {"id": "1", "issue_type": "auth_missing", "severity": "critical"},
            {"id": "2", "issue_type": "hardcoded_secrets", "severity": "high"},
            {"id": "3", "issue_type": "prompt_injection", "severity": "medium"},
            {"id": "4", "issue_type": "no_logging", "severity": "low"}
        ]
        
        report = self.mapper.map_to_eu_ai_act(findings, "Test")
        
        # Score should be between 0 and 100
        self.assertGreaterEqual(report.compliance_score, 0)
        self.assertLessEqual(report.compliance_score, 100)
        
        # With 2 non-compliant, 1 partial, 1 compliant: score = (1 + 0.5) / 4 * 100 = 37.5
        self.assertAlmostEqual(report.compliance_score, 37.5, places=1)
    
    def test_empty_findings(self):
        """Test mapping with no findings."""
        report = self.mapper.map_to_eu_ai_act([], "Test System")
        
        self.assertEqual(report.total_requirements, 0)
        self.assertEqual(report.compliance_score, 0)
        self.assertEqual(report.risk_category, EUAIActRiskCategory.MINIMAL)
    
    def test_risk_category_assignment(self):
        """Test EU AI Act risk category assignment."""
        # Non-compliant findings → HIGH
        findings_critical = [
            {"id": "1", "issue_type": "auth_missing", "severity": "critical"}
        ]
        report = self.mapper.map_to_eu_ai_act(findings_critical, "Test")
        self.assertEqual(report.risk_category, EUAIActRiskCategory.HIGH)
        
        # Only partial → LIMITED
        findings_medium = [
            {"id": "1", "issue_type": "prompt_injection", "severity": "medium"}
        ]
        report = self.mapper.map_to_eu_ai_act(findings_medium, "Test")
        self.assertEqual(report.risk_category, EUAIActRiskCategory.LIMITED)
        
        # Only compliant → MINIMAL
        findings_low = [
            {"id": "1", "issue_type": "unknown_issue", "severity": "low"}
        ]
        report = self.mapper.map_to_eu_ai_act(findings_low, "Test")
        self.assertEqual(report.risk_category, EUAIActRiskCategory.MINIMAL)


class TestMapComplianceFunction(unittest.TestCase):
    """Test the map_compliance convenience function."""
    
    def test_map_all_frameworks(self):
        """Test mapping to all frameworks by default."""
        findings = [
            {"id": "1", "issue_type": "auth_missing", "severity": "high"}
        ]
        
        reports = map_compliance(findings, "Test System")
        
        self.assertIn("EU AI Act", reports)
        self.assertIn("NIST AI RMF", reports)
        self.assertIn("ISO/IEC 42001", reports)
        self.assertIn("OWASP AI Top 10", reports)
    
    def test_map_specific_frameworks(self):
        """Test mapping to specific frameworks only."""
        from compliance_mapper import ComplianceFramework
        
        findings = [
            {"id": "1", "issue_type": "auth_missing", "severity": "high"}
        ]
        
        reports = map_compliance(
            findings,
            "Test System",
            frameworks=[ComplianceFramework.EU_AI_ACT, ComplianceFramework.NIST_AI_RMF]
        )
        
        self.assertIn("EU AI Act", reports)
        self.assertIn("NIST AI RMF", reports)
        self.assertNotIn("ISO/IEC 42001", reports)
        self.assertNotIn("OWASP AI Top 10", reports)


class TestComplianceMappings(unittest.TestCase):
    """Test that compliance mappings are properly defined."""
    
    def setUp(self):
        self.mapper = ComplianceMapper()
    
    def test_eu_ai_act_mapping_not_empty(self):
        """Test EU AI Act mapping has entries."""
        self.assertGreater(len(self.mapper.EU_AI_ACT_MAPPING), 0)
    
    def test_nist_ai_rmf_mapping_not_empty(self):
        """Test NIST AI RMF mapping has entries."""
        self.assertGreater(len(self.mapper.NIST_AI_RMF_MAPPING), 0)
    
    def test_iso_42001_mapping_not_empty(self):
        """Test ISO 42001 mapping has entries."""
        self.assertGreater(len(self.mapper.ISO_42001_MAPPING), 0)
    
    def test_owasp_top10_mapping_not_empty(self):
        """Test OWASP Top 10 mapping has entries."""
        self.assertGreater(len(self.mapper.OWASP_AI_TOP10_MAPPING), 0)
    
    def test_eu_ai_act_mapping_structure(self):
        """Test EU AI Act mapping has required fields."""
        for key, mapping in self.mapper.EU_AI_ACT_MAPPING.items():
            self.assertIn("risk_category", mapping)
            self.assertIn("requirement_id", mapping)
            self.assertIn("requirement_name", mapping)
            self.assertIn("description", mapping)
    
    def test_nist_ai_rmf_mapping_structure(self):
        """Test NIST AI RMF mapping has required fields."""
        for key, mapping in self.mapper.NIST_AI_RMF_MAPPING.items():
            self.assertIn("function", mapping)
            self.assertIn("category", mapping)
            self.assertIn("requirement_name", mapping)
            self.assertIn("description", mapping)


if __name__ == "__main__":
    unittest.main()
