import json
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

from scanner.security_group_scanner import SecurityGroupScanner
from scanner.s3_scanner import S3Scanner
from scanner.iam_scanner import IAMScanner
from scanner.ec2_scanner import EC2Scanner
from scanner.cloudtrail_scanner import CloudTrailScanner


class AssessmentEngine:
    def __init__(self, inventory):
        self.inventory = inventory
        self.scanners = {
            "Security Groups": SecurityGroupScanner,
            "S3": S3Scanner,
            "IAM": IAMScanner,
            "EC2": EC2Scanner,
            "CloudTrail": CloudTrailScanner,
        }

    def run_assessment(self):
        all_findings = []
        all_check_results = []
        scan_results = {}

        for name, scanner_class in self.scanners.items():
            print(f"\nRunning {name} scanner...")
            scanner = None
            try:
                scanner = scanner_class(self.inventory)
                findings = scanner.scan()
                if not isinstance(findings, list):
                    raise TypeError(f"{name} scanner must return a list of findings")

                # Collect results only from scanners that explicitly implement them.
                check_results = getattr(scanner, "check_results", None)
                if check_results is not None and not isinstance(check_results, list):
                    raise TypeError(f"{name} check_results must be a list")

                counts = Counter(r.get("check_id") for r in (check_results or []))
                expected = getattr(scanner, "expected_counts", {})
                inventory_specs = {
                    "Security Groups": ("security_groups", ("CG-NET-001", "CG-NET-002")),
                    "S3": ("s3_buckets", ("CG-S3-001", "CG-S3-002", "CG-S3-003", "CG-S3-004")),
                    "EC2": ("ec2_instances", ("CG-EC2-001", "CG-EC2-002", "CG-EC2-003")),
                }
                if name in inventory_specs:
                    category, ids = inventory_specs[name]
                    expected = {cid: len(self.inventory[category]) for cid in ids}
                coverage = {cid: {"expected_records": n, "recorded_records": counts[cid],
                    "complete": n > 0 and counts[cid] == n and all(r.get("status") in ("PASS", "FAIL") for r in check_results if r.get("check_id") == cid)}
                    for cid, n in expected.items()}
                all_findings.extend(findings)
                all_check_results.extend(check_results or [])
                scan_results[name] = {
                    "coverage_by_check": coverage,
                    "resource_error_count": sum(r.get("status") == "ERROR" for r in (check_results or [])),
                    "coverage_scope": "Inventory snapshot or CloudTrail trails visible in configured region; not account-wide certification",
                    "status": "COMPLETED",
                    "findings_count": len(findings),
                    "check_results_count": len(check_results) if check_results is not None else 0,
                    "check_results_available": check_results is not None,
                }
            except Exception as error:
                partial = getattr(scanner, "check_results", []) if scanner else []
                partial_findings = getattr(scanner, "findings", []) if scanner else []
                all_check_results.extend(partial)
                all_findings.extend(partial_findings)
                scan_results[name] = {
                    "status": "ERROR",
                    "findings_count": len(partial_findings),
                    "check_results_count": len(partial),
                    "check_results_available": bool(partial),
                    "error": str(error),
                }
                print(f"{name} scanner failed: {error}")

        statuses = ("PASS", "FAIL", "ERROR", "NOT_EVALUATED")
        check_summary = {
            status: sum(
                result.get("status") == status for result in all_check_results
            )
            for status in statuses
        }
        report = {
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "total_findings": len(all_findings),
            "inventory_timestamp": self.inventory.get("scan_timestamp"),
            "inventory_discovery_complete": self.inventory.get("discovery_complete") is True,
            "discovery_scope": self.inventory.get("discovery_scope", "Unknown"),
            "scan_results": scan_results,
            "findings": all_findings,
            "check_results": all_check_results,
            "check_summary": check_summary,
        }
        return report

    def save_report(self, report):
        output = Path("data/security_findings.json")
        output.parent.mkdir(parents=True, exist_ok=True)
        with open(output, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)
        print(f"\nReport saved: {output}")


if __name__ == "__main__":
    inventory_path = Path("data/asset_inventory.json")
    with open(inventory_path, encoding="utf-8") as file:
        inventory = json.load(file)

    engine = AssessmentEngine(inventory)
    report = engine.run_assessment()
    engine.save_report(report)

    print("\n===== CLOUDGUARD ASSESSMENT SUMMARY =====")
    for scanner_name, result in report["scan_results"].items():
        print(
            f"{scanner_name}: {result['status']} | "
            f"Findings: {result['findings_count']} | "
            f"Check results: {result['check_results_count']}"
        )
    print(f"\nTotal Security Findings: {report['total_findings']}")
    print(f"Resource-Level Check Summary: {report['check_summary']}")
    print("Scope: inventory snapshot and visible CloudTrail trails; not full framework compliance.")
