
import json
from pathlib import Path
from copy import deepcopy

from compliance.control_mapping import get_control_mapping


class ComplianceEngine:

    def __init__(self, assessment_report):
        self.report = assessment_report

    def enrich_findings(self):
        enriched_findings = []

        for finding in self.report.get("findings", []):
            enriched_finding = deepcopy(finding)

            check_id = finding.get("check_id")

            mapping = get_control_mapping(check_id)

            enriched_finding["compliance"] = mapping

            enriched_findings.append(enriched_finding)

        return enriched_findings

    def generate_report(self):
        enriched_findings = self.enrich_findings()

        return {
            "scan_timestamp": self.report.get(
                "scan_timestamp"
            ),
            "total_findings": len(enriched_findings),
            "scan_results": self.report.get(
                "scan_results", {}
            ),
            "findings": enriched_findings
        }

    def save_report(self, report):
        output_path = Path(
            "data/compliance_findings.json"
        )

        output_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with open(
            output_path, "w", encoding="utf-8"
        ) as file:
            json.dump(report, file, indent=4)

        print(f"Compliance report saved: {output_path}")


if __name__ == "__main__":

    assessment_path = Path(
        "data/security_findings.json"
    )

    if not assessment_path.exists():
        raise FileNotFoundError(
            "Security findings report not found. "
            "Run the assessment engine first."
        )

    with open(
        assessment_path, encoding="utf-8"
    ) as file:
        assessment_report = json.load(file)

    engine = ComplianceEngine(assessment_report)

    report = engine.generate_report()
    engine.save_report(report)

    print("\n===== CLOUDGUARD COMPLIANCE SUMMARY =====")
    print(f"Total Findings: {report['total_findings']}")

    for finding in report["findings"]:
        print(
            f"{finding['check_id']} | "
            f"{finding['severity']} | "
            f"ISO: {finding['compliance']['iso27001']} | "
            f"NIST: {finding['compliance']['nist80053']} | "
            f"CIS: {finding['compliance']['cis_controls']}"
        )
