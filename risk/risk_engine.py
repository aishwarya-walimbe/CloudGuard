
import json
from pathlib import Path
from copy import deepcopy


class RiskEngine:

    SEVERITY_WEIGHTS = {
        "CRITICAL": 10,
        "HIGH": 8,
        "MEDIUM": 5,
        "LOW": 2
    }

    def __init__(self, compliance_report):
        self.report = compliance_report

    def calculate_risk(self, finding):
        severity = finding.get("severity", "LOW").upper()

        severity_weight = self.SEVERITY_WEIGHTS.get(
            severity, 2
        )

        # Initial exposure indicators
        check_id = finding.get("check_id", "")

        public_exposure_checks = {
            "CG-NET-001",
            "CG-NET-002",
            "CG-EC2-001"
        }

        if check_id in public_exposure_checks:
            exposure = "POTENTIAL_PUBLIC_EXPOSURE"
            exposure_multiplier = 1.5
        else:
            exposure = "UNKNOWN"
            exposure_multiplier = 1.0

        # Asset criticality is not yet collected
        criticality = "UNKNOWN"
        criticality_multiplier = 1.0

        # Maximum theoretical raw score = 22.5
        raw_score = (
            severity_weight
            * exposure_multiplier
            * criticality_multiplier
        )

        risk_score = round(
            min((raw_score / 15.0) * 100, 100),
            2
        )

        if risk_score >= 75:
            priority = "CRITICAL"
        elif risk_score >= 50:
            priority = "HIGH"
        elif risk_score >= 25:
            priority = "MEDIUM"
        else:
            priority = "LOW"

        return {
            "risk_score": risk_score,
            "risk_priority": priority,
            "exposure": exposure,
            "asset_criticality": criticality,
            "risk_factors": {
                "severity_weight": severity_weight,
                "exposure_multiplier": exposure_multiplier,
                "criticality_multiplier": criticality_multiplier
            }
        }

    def enrich_findings(self):
        enriched = []

        for finding in self.report.get("findings", []):
            updated = deepcopy(finding)

            updated["risk"] = self.calculate_risk(
                finding
            )

            enriched.append(updated)

        return enriched

    def generate_report(self):
        findings = self.enrich_findings()

        findings.sort(
            key=lambda item: item["risk"]["risk_score"],
            reverse=True
        )

        return {
            "scan_timestamp": self.report.get(
                "scan_timestamp"
            ),
            "total_findings": len(findings),
            "scan_results": self.report.get(
                "scan_results", {}
            ),
            "findings": findings
        }

    def save_report(self, report):
        path = Path("data/risk_findings.json")
        path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        with open(path, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        print(f"Risk report saved: {path}")


if __name__ == "__main__":

    path = Path("data/compliance_findings.json")

    with open(path, encoding="utf-8") as file:
        compliance_report = json.load(file)

    engine = RiskEngine(compliance_report)

    report = engine.generate_report()
    engine.save_report(report)

    print("\n===== CLOUDGUARD RISK SUMMARY =====")

    for finding in report["findings"]:
        risk = finding["risk"]

        print(
            f"{finding['check_id']} | "
            f"{finding['resource_name']} | "
            f"Score: {risk['risk_score']} | "
            f"Priority: {risk['risk_priority']}"
        )

    print(
        f"\nTotal Risk Findings: "
        f"{report['total_findings']}"
    )
