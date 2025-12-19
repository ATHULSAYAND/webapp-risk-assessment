#!/usr/bin/env python3
#!/usr/bin/env python3
"""
Third-Party & Web Application Risk Assessment Tool
OWASP & ISO-aligned Security Assessment Framework
"""

import json
import os
import sys
from datetime import datetime
from typing import Dict, List
import argparse

class RiskAssessmentTool:
    def __init__(self):
        self.assessment_data = {
            "metadata": {},
            "scope": {},
            "owasp_top10": {},
            "iso_controls": {},
            "vulnerabilities": [],
            "risk_matrix": [],
            "recommendations": []
        }
        
        self.owasp_categories = {
            "A01": "Broken Access Control",
            "A02": "Cryptographic Failures",
            "A03": "Injection",
            "A04": "Insecure Design",
            "A05": "Security Misconfiguration",
            "A06": "Vulnerable and Outdated Components",
            "A07": "Identification and Authentication Failures",
            "A08": "Software and Data Integrity Failures",
            "A09": "Security Logging and Monitoring Failures",
            "A10": "Server-Side Request Forgery (SSRF)"
        }
        
        self.iso_domains = {
            "A.8": "Asset Management",
            "A.9": "Access Control",
            "A.12": "Operations Security",
            "A.13": "Communications Security",
            "A.14": "System Acquisition, Development and Maintenance",
            "A.18": "Compliance"
        }
        
        self.likelihood_levels = ["Very Low", "Low", "Medium", "High", "Very High"]
        self.impact_levels = ["Negligible", "Minor", "Moderate", "Major", "Critical"]

    def initialize_assessment(self):
        """Initialize new assessment with metadata"""
        print("\n=== Third-Party & Web Application Risk Assessment ===\n")
        
        self.assessment_data["metadata"] = {
            "assessment_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "assessor": input("Assessor Name: "),
            "application_name": input("Application/Service Name: "),
            "vendor": input("Vendor/Provider: "),
            "version": input("Version: "),
            "assessment_type": input("Assessment Type (Internal/External/Third-Party): ")
        }
        
        print("\n--- Scope Definition ---")
        self.assessment_data["scope"] = {
            "url": input("Primary URL/Endpoint: "),
            "environment": input("Environment (Production/Staging/Development): "),
            "data_classification": input("Data Classification (Public/Internal/Confidential/Restricted): "),
            "users": input("Number of Users: "),
            "business_criticality": input("Business Criticality (Low/Medium/High/Critical): ")
        }

    def assess_owasp_controls(self):
        """Assess OWASP Top 10 controls"""
        print("\n\n=== OWASP Top 10 Assessment ===\n")
        
        for code, category in self.owasp_categories.items():
            print(f"\n{code}: {category}")
            status = input("Control Status (Implemented/Partial/Not Implemented/N/A): ").strip()
            
            if status.lower() != "n/a":
                evidence = input("Evidence/Notes: ").strip()
                risk = input("Risk Level (Low/Medium/High/Critical): ").strip()
                
                self.assessment_data["owasp_top10"][code] = {
                    "category": category,
                    "status": status,
                    "evidence": evidence,
                    "risk_level": risk
                }

    def assess_iso_controls(self):
        """Assess ISO 27001 controls"""
        print("\n\n=== ISO 27001 Control Assessment ===\n")
        
        for code, domain in self.iso_domains.items():
            print(f"\n{code}: {domain}")
            maturity = input("Maturity Level (0-5, where 0=Non-existent, 5=Optimized): ").strip()
            
            if maturity and maturity != "0":
                gaps = input("Identified Gaps: ").strip()
                
                self.assessment_data["iso_controls"][code] = {
                    "domain": domain,
                    "maturity_level": maturity,
                    "gaps": gaps
                }

    def add_vulnerabilities(self):
        """Add identified vulnerabilities"""
        print("\n\n=== Vulnerability Identification ===\n")
        
        while True:
            add = input("\nAdd vulnerability? (y/n): ").lower()
            if add != 'y':
                break
            
            vuln = {
                "id": f"VULN-{len(self.assessment_data['vulnerabilities']) + 1:03d}",
                "title": input("Vulnerability Title: "),
                "description": input("Description: "),
                "category": input("Category (OWASP/ISO/Custom): "),
                "likelihood": self.select_from_list("Likelihood", self.likelihood_levels),
                "impact": self.select_from_list("Impact", self.impact_levels),
                "affected_component": input("Affected Component: "),
                "cvss_score": input("CVSS Score (if applicable): "),
                "cwe_id": input("CWE ID (if applicable): ")
            }
            
            vuln["risk_rating"] = self.calculate_risk(vuln["likelihood"], vuln["impact"])
            self.assessment_data["vulnerabilities"].append(vuln)
            print(f"✓ Added {vuln['id']}: {vuln['title']} [Risk: {vuln['risk_rating']}]")

    def select_from_list(self, prompt: str, options: List[str]) -> str:
        """Helper to select from a list"""
        print(f"\n{prompt}:")
        for i, opt in enumerate(options, 1):
            print(f"  {i}. {opt}")
        choice = int(input("Select (number): ")) - 1
        return options[choice]

    def calculate_risk(self, likelihood: str, impact: str) -> str:
        """Calculate overall risk rating"""
        l_score = self.likelihood_levels.index(likelihood) + 1
        i_score = self.impact_levels.index(impact) + 1
        total = l_score * i_score
        
        if total <= 4:
            return "Low"
        elif total <= 9:
            return "Medium"
        elif total <= 16:
            return "High"
        else:
            return "Critical"

    def generate_recommendations(self):
        """Generate risk treatment recommendations"""
        print("\n\n=== Risk Treatment Recommendations ===\n")
        
        for vuln in self.assessment_data["vulnerabilities"]:
            print(f"\n{vuln['id']}: {vuln['title']} [Risk: {vuln['risk_rating']}]")
            
            recommendation = {
                "vulnerability_id": vuln["id"],
                "treatment_strategy": input("Treatment Strategy (Accept/Mitigate/Transfer/Avoid): "),
                "recommendation": input("Detailed Recommendation: "),
                "priority": input("Priority (P1-Critical/P2-High/P3-Medium/P4-Low): "),
                "estimated_effort": input("Estimated Effort (hours/days): "),
                "responsible_party": input("Responsible Party (Internal/Vendor/Third-Party): ")
            }
            
            self.assessment_data["recommendations"].append(recommendation)

    def generate_report(self, output_format: str = "json"):
        """Generate assessment report"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        app_name = self.assessment_data["metadata"]["application_name"].replace(" ", "_")
        
        # Calculate summary statistics
        summary = self.generate_summary()
        self.assessment_data["summary"] = summary
        
        if output_format == "json":
            filename = f"assessment_{app_name}_{timestamp}.json"
            with open(filename, 'w') as f:
                json.dump(self.assessment_data, f, indent=2)
            print(f"\n✓ JSON report saved: {filename}")
        
        elif output_format == "markdown":
            filename = f"assessment_{app_name}_{timestamp}.md"
            with open(filename, 'w') as f:
                f.write(self.generate_markdown_report())
            print(f"\n✓ Markdown report saved: {filename}")
        
        elif output_format == "html":
            filename = f"assessment_{app_name}_{timestamp}.html"
            with open(filename, 'w') as f:
                f.write(self.generate_html_report())
            print(f"\n✓ HTML report saved: {filename}")

    def generate_summary(self) -> Dict:
        """Generate summary statistics"""
        summary = {
            "total_vulnerabilities": len(self.assessment_data["vulnerabilities"]),
            "risk_distribution": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
            "owasp_compliance": 0,
            "iso_maturity_avg": 0
        }
        
        for vuln in self.assessment_data["vulnerabilities"]:
            risk = vuln["risk_rating"]
            summary["risk_distribution"][risk] += 1
        
        implemented = sum(1 for v in self.assessment_data["owasp_top10"].values() 
                         if v["status"].lower() == "implemented")
        total = len(self.assessment_data["owasp_top10"])
        summary["owasp_compliance"] = round((implemented / total * 100) if total > 0 else 0, 2)
        
        if self.assessment_data["iso_controls"]:
            maturity_sum = sum(int(v["maturity_level"]) for v in self.assessment_data["iso_controls"].values())
            summary["iso_maturity_avg"] = round(maturity_sum / len(self.assessment_data["iso_controls"]), 2)
        
        return summary

    def generate_markdown_report(self) -> str:
        """Generate Markdown format report"""
        md = f"""# Third-Party & Web Application Risk Assessment Report

## Executive Summary

**Application:** {self.assessment_data['metadata']['application_name']}  
**Vendor:** {self.assessment_data['metadata']['vendor']}  
**Assessment Date:** {self.assessment_data['metadata']['assessment_date']}  
**Assessor:** {self.assessment_data['metadata']['assessor']}

### Risk Overview

- **Total Vulnerabilities:** {self.assessment_data['summary']['total_vulnerabilities']}
- **Critical Risk:** {self.assessment_data['summary']['risk_distribution']['Critical']}
- **High Risk:** {self.assessment_data['summary']['risk_distribution']['High']}
- **Medium Risk:** {self.assessment_data['summary']['risk_distribution']['Medium']}
- **Low Risk:** {self.assessment_data['summary']['risk_distribution']['Low']}
- **OWASP Compliance:** {self.assessment_data['summary']['owasp_compliance']}%
- **ISO Maturity (Avg):** {self.assessment_data['summary']['iso_maturity_avg']}/5

## Scope

- **URL:** {self.assessment_data['scope']['url']}
- **Environment:** {self.assessment_data['scope']['environment']}
- **Data Classification:** {self.assessment_data['scope']['data_classification']}
- **Business Criticality:** {self.assessment_data['scope']['business_criticality']}

## OWASP Top 10 Assessment

"""
        for code, data in self.assessment_data["owasp_top10"].items():
            md += f"""
### {code}: {data['category']}
- **Status:** {data['status']}
- **Risk Level:** {data['risk_level']}
- **Evidence:** {data['evidence']}
"""

        md += "\n## ISO 27001 Controls\n\n"
        for code, data in self.assessment_data["iso_controls"].items():
            md += f"""
### {code}: {data['domain']}
- **Maturity Level:** {data['maturity_level']}/5
- **Gaps:** {data['gaps']}
"""

        md += "\n## Identified Vulnerabilities\n\n"
        for vuln in self.assessment_data["vulnerabilities"]:
            md += f"""
### {vuln['id']}: {vuln['title']}
- **Risk Rating:** {vuln['risk_rating']}
- **Likelihood:** {vuln['likelihood']} | **Impact:** {vuln['impact']}
- **Category:** {vuln['category']}
- **Description:** {vuln['description']}
- **Affected Component:** {vuln['affected_component']}
- **CVSS Score:** {vuln['cvss_score']}
- **CWE ID:** {vuln['cwe_id']}
"""

        md += "\n## Recommendations\n\n"
        for rec in self.assessment_data["recommendations"]:
            md += f"""
### {rec['vulnerability_id']} - Priority: {rec['priority']}
- **Treatment Strategy:** {rec['treatment_strategy']}
- **Recommendation:** {rec['recommendation']}
- **Estimated Effort:** {rec['estimated_effort']}
- **Responsible Party:** {rec['responsible_party']}
"""

        return md

    def generate_html_report(self) -> str:
        """Generate HTML format report"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Risk Assessment Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .container {{ background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }}
        h2 {{ color: #34495e; margin-top: 30px; }}
        .metadata {{ background: #ecf0f1; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .risk-critical {{ background: #e74c3c; color: white; padding: 5px 10px; border-radius: 3px; }}
        .risk-high {{ background: #e67e22; color: white; padding: 5px 10px; border-radius: 3px; }}
        .risk-medium {{ background: #f39c12; color: white; padding: 5px 10px; border-radius: 3px; }}
        .risk-low {{ background: #27ae60; color: white; padding: 5px 10px; border-radius: 3px; }}
        .vuln-box {{ border-left: 4px solid #3498db; padding: 15px; margin: 15px 0; background: #f8f9fa; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #3498db; color: white; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Third-Party & Web Application Risk Assessment Report</h1>
        
        <div class="metadata">
            <h2>Assessment Metadata</h2>
            <p><strong>Application:</strong> {self.assessment_data['metadata']['application_name']}</p>
            <p><strong>Vendor:</strong> {self.assessment_data['metadata']['vendor']}</p>
            <p><strong>Date:</strong> {self.assessment_data['metadata']['assessment_date']}</p>
            <p><strong>Assessor:</strong> {self.assessment_data['metadata']['assessor']}</p>
        </div>

        <h2>Executive Summary</h2>
        <table>
            <tr><th>Metric</th><th>Value</th></tr>
            <tr><td>Total Vulnerabilities</td><td>{self.assessment_data['summary']['total_vulnerabilities']}</td></tr>
            <tr><td>Critical Risk Items</td><td>{self.assessment_data['summary']['risk_distribution']['Critical']}</td></tr>
            <tr><td>High Risk Items</td><td>{self.assessment_data['summary']['risk_distribution']['High']}</td></tr>
            <tr><td>OWASP Compliance</td><td>{self.assessment_data['summary']['owasp_compliance']}%</td></tr>
            <tr><td>ISO Maturity Average</td><td>{self.assessment_data['summary']['iso_maturity_avg']}/5</td></tr>
        </table>

        <h2>Vulnerabilities</h2>
"""
        
        for vuln in self.assessment_data["vulnerabilities"]:
            risk_class = f"risk-{vuln['risk_rating'].lower()}"
            html += f"""
        <div class="vuln-box">
            <h3>{vuln['id']}: {vuln['title']} <span class="{risk_class}">{vuln['risk_rating']}</span></h3>
            <p><strong>Description:</strong> {vuln['description']}</p>
            <p><strong>Likelihood:</strong> {vuln['likelihood']} | <strong>Impact:</strong> {vuln['impact']}</p>
            <p><strong>Component:</strong> {vuln['affected_component']}</p>
        </div>
"""
        
        html += """
    </div>
</body>
</html>"""
        return html


def main():
    parser = argparse.ArgumentParser(description="Third-Party & Web Application Risk Assessment Tool")
    parser.add_argument("-o", "--output", choices=["json", "markdown", "html"], default="json",
                       help="Output format (default: json)")
    parser.add_argument("-i", "--interactive", action="store_true",
                       help="Run in interactive mode")
    
    args = parser.parse_args()
    
    tool = RiskAssessmentTool()
    
    if args.interactive or len(sys.argv) == 1:
        tool.initialize_assessment()
        tool.assess_owasp_controls()
        tool.assess_iso_controls()
        tool.add_vulnerabilities()
        tool.generate_recommendations()
        tool.generate_report(args.output)
        
        print("\n" + "="*60)
        print("Assessment Complete!")
        print("="*60)
    else:
        print("Use -i or --interactive flag to start assessment")


if __name__ == "__main__":
    main()
