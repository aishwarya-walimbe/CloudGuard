import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from compliance.control_mapping import CONTROL_MAPPING


class ComplianceEvaluator:
    """Aggregate evidence-backed resource results by CloudGuard check ID.

    A PASS at check-type level requires explicit complete coverage evidence.
    Existing scanners may not yet provide such evidence, so unknown coverage
    is conservatively reported as NOT_EVALUATED.
    """

    CHECK_SCANNERS = {
        "CG-NET": "Security Groups",
        "CG-S3": "S3",
        "CG-IAM": "IAM",
        "CG-EC2": "EC2",
        "CG-LOG": "CloudTrail",
    }
    STATUSES = ("PASS", "FAIL", "ERROR", "NOT_EVALUATED")

    def __init__(self, assessment_report):
        self.report = assessment_report

    def get_scanner(self, check_id):
        for prefix, scanner in self.CHECK_SCANNERS.items():
            if check_id.startswith(prefix):
                return scanner
        return None

    @staticmethod
    def _normalize_status(value):
        value = str(value or "").upper()
        return {"FAILED": "FAIL", "PASSED": "PASS"}.get(value, value)

    def evaluate(self):
        findings_by_check = defaultdict(list)
        for finding in self.report.get("findings", []):
            if isinstance(finding, dict) and finding.get("check_id"):
                findings_by_check[finding["check_id"]].append(finding)

        results_by_check = defaultdict(list)
        for result in self.report.get("check_results", []):
            if isinstance(result, dict) and result.get("check_id"):
                results_by_check[result["check_id"]].append(result)

        scan_results = self.report.get("scan_results", {})
        evaluations = []

        for check_id, mapping in CONTROL_MAPPING.items():
            scanner_name = self.get_scanner(check_id)
            scanner_info = scan_results.get(scanner_name, {})
            scanner_status = str(scanner_info.get("status", "")).upper()
            records = results_by_check.get(check_id, [])
            findings = findings_by_check.get(check_id, [])
            counts = Counter(self._normalize_status(r.get("status")) for r in records)
            unknown_status = any(
                self._normalize_status(r.get("status")) not in self.STATUSES
                for r in records
            )

            # A successful scanner run is not by itself proof that every
            # applicable resource was checked. A scanner must explicitly
            # attest complete coverage to support check-level PASS.
            coverage_complete = (
                scanner_status == "COMPLETED"
                and self.report.get("inventory_discovery_complete") is True
                and scanner_info.get("coverage_by_check", {}).get(check_id, {}).get("complete") is True
                and scanner_info.get("coverage_by_check", {}).get(check_id, {}).get("expected_records") == len(records)
                and bool(records)
            )

            if findings or counts["FAIL"]:
                status = "FAIL"
                reason = "At least one violation was recorded"
            elif scanner_status == "ERROR" or counts["ERROR"]:
                status = "ERROR"
                reason = "Scanner or resource evaluation reported an error"
            elif (
                coverage_complete
                and not counts["NOT_EVALUATED"]
                and not unknown_status
                and counts["PASS"] == len(records)
            ):
                status = "PASS"
                reason = "All recorded applicable resource checks passed; coverage attested"
            else:
                status = "NOT_EVALUATED"
                reason = (
                    "Resource results exist, but complete coverage is not attested"
                    if records else "No explicit resource-level evaluation evidence"
                )

            evaluations.append({
                "check_id": check_id,
                "scanner": scanner_name,
                "status": status,
                "reason": reason,
                "frameworks": mapping,
                "resource_result_counts": {
                    key: counts[key] for key in self.STATUSES
                },
                "finding_count": len(findings),
                "coverage_complete": coverage_complete,
                "coverage_detail": scanner_info.get("coverage_by_check", {}).get(check_id, {}),
                "evidence_source": (
                    "security_findings.json" if records or findings else None
                ),
            })

        return evaluations

    def generate_report(self):
        evaluations = self.evaluate()
        resource_results = self.report.get("check_results", [])
        resource_summary = Counter(
            self._normalize_status(r.get("status"))
            for r in resource_results if isinstance(r, dict)
        )
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_timestamp": self.report.get("scan_timestamp"),
            "inventory_timestamp": self.report.get("inventory_timestamp"),
            "discovery_scope": self.report.get("discovery_scope"),
            "total_checks": len(evaluations),
            "summary": {
                status: sum(e["status"] == status for e in evaluations)
                for status in self.STATUSES
            },
            "evaluations": evaluations,
            "resource_check_count": len(resource_results),
            "resource_summary": {
                status: resource_summary[status] for status in self.STATUSES
            },
            "resource_evaluations": resource_results,
            "note": (
                "Check-type PASS requires explicit per-check coverage from "
                "the owning scanner. Resource PASS does not imply full framework compliance."
            ),
        }

    def save_report(self, report):
        path = Path("data/compliance_evaluation.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)
        print(f"Compliance evaluation saved: {path}")


if __name__ == "__main__":
    source = Path("data/security_findings.json")
    if not source.exists():
        raise FileNotFoundError("Run the security assessment first.")
    with source.open(encoding="utf-8") as file:
        assessment = json.load(file)
    evaluator = ComplianceEvaluator(assessment)
    report = evaluator.generate_report()
    evaluator.save_report(report)
    print("\n===== COMPLIANCE EVALUATION =====")
    print("Check types:", report["total_checks"])
    print("Check-type summary:", report["summary"])
    print("Resource evaluations:", report["resource_check_count"])
    print("Resource-level summary:", report["resource_summary"])
    print("\nAll check-type details:")
    for item in report["evaluations"]:
        print(item["check_id"], item["status"], item["resource_result_counts"],
              "|", item["reason"])
