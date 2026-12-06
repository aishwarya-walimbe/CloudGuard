from datetime import datetime, timezone
from botocore.exceptions import ClientError, BotoCoreError

API_ERRORS = (ClientError, BotoCoreError)

class EvidenceScanner:
    def reset(self):
        self.check_results = []
        self.findings = []
        self.expected_counts = {}

    def expect(self, check_id, count=1):
        self.expected_counts[check_id] = self.expected_counts.get(check_id, 0) + count

    def record(self, check_id, resource_id, name, region, status, title,
               severity, description, recommendation, evidence=None, error=None):
        result = dict(check_id=check_id, resource_id=resource_id, resource_name=name,
                      region=region, status=status, evidence=evidence or {},
                      evaluated_at=datetime.now(timezone.utc).isoformat())
        if error:
            result['error'] = str(error)
        self.check_results.append(result)
        if status == 'FAIL':
            self.findings.append(dict(check_id=check_id, resource_id=resource_id,
                resource_name=name, region=region, status='FAILED', severity=severity,
                title=title, description=description, recommendation=recommendation))

    def assess(self, check_id, resource_id, name, region, title, severity,
               description, recommendation, evaluate):
        self.expect(check_id)
        try:
            status, evidence = evaluate()
            self.record(check_id, resource_id, name, region, status, title,
                        severity, description, recommendation, evidence)
        except API_ERRORS as error:
            self.record(check_id, resource_id, name, region, 'ERROR', title,
                        severity, description, recommendation,
                        error=error.response.get('Error', {}).get('Code', 'ClientError')
                        if isinstance(error, ClientError) else type(error).__name__)


def run_scanner(scanner_class):
    import json
    from pathlib import Path
    with Path('data/asset_inventory.json').open(encoding='utf-8') as f:
        inventory = json.load(f)
    scanner = scanner_class(inventory)
    findings = scanner.scan()
    print(json.dumps({'findings': findings, 'check_results': scanner.check_results}, indent=2))
    print('Findings:', len(findings))
    print('Resource results:', len(scanner.check_results))
