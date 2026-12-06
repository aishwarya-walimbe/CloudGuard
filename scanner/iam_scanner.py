import json
from pathlib import Path
from datetime import datetime, timezone

from aws_connector.aws_client import AWSConnector
from botocore.exceptions import ClientError, BotoCoreError


def mask_access_key_id(key_id):
    """Only expose the final four characters of an access key identifier."""
    if not isinstance(key_id, str) or not key_id:
        return "UNKNOWN"
    return "****" + key_id[-4:] if len(key_id) >= 4 else "****"


class IAMScanner:
    def __init__(self, inventory):
        self.users = inventory['iam_users']
        self.iam = AWSConnector().get_client('iam')
        self.check_results = []

    def _record(self, check_id, user, status, evidence=None, error=None, resource_id=None):
        result = {
            'check_id': check_id,
            'resource_id': resource_id or user.get('arn', user.get('username', 'unknown')),
            'resource_name': user.get('username', 'unknown'),
            'region': 'Global',
            'status': status,
            'evidence': evidence or {},
            'evaluated_at': datetime.now(timezone.utc).isoformat(),
        }
        if error:
            result['error'] = str(error)
        self.check_results.append(result)

    def scan(self):
        findings = self.findings = []
        self.check_results = []
        now = datetime.now(timezone.utc)
        self.expected_counts = {
            'CG-IAM-001': len(self.users),
            'CG-IAM-002': sum(max(1, sum(k.get('status') == 'Active' for k in u.get('access_keys', []) if isinstance(k, dict))) if isinstance(u.get('access_keys'), list) else 1 for u in self.users),
            'CG-IAM-003': len(self.users),
        }

        for user in self.users:
            username = user.get('username')
            arn = user.get('arn')
            if not username or not arn:
                for check_id in ('CG-IAM-001', 'CG-IAM-002', 'CG-IAM-003'):
                    self._record(check_id, user, 'NOT_EVALUATED',
                                 error='Inventory missing username or ARN')
                continue

            # CG-IAM-001: MFA for console-access users
            console_access = user.get('console_access')
            mfa_enabled = user.get('mfa_enabled')
            if console_access is False:
                self._record('CG-IAM-001', user, 'PASS',
                             {'console_access': False, 'reason': 'No console access; MFA requirement not applicable'})
            elif console_access is True and mfa_enabled is True:
                self._record('CG-IAM-001', user, 'PASS',
                             {'console_access': True, 'mfa_enabled': True})
            elif console_access is True and mfa_enabled is False:
                self._record('CG-IAM-001', user, 'FAIL',
                             {'console_access': True, 'mfa_enabled': False})
                findings.append({
                    'check_id': 'CG-IAM-001', 'resource_id': arn,
                    'resource_name': username, 'region': 'Global',
                    'severity': 'HIGH', 'status': 'FAILED',
                    'title': 'IAM user without MFA',
                    'description': 'The IAM user has console access but no registered MFA device.',
                    'recommendation': 'Register MFA and enforce MFA through appropriate IAM policies.'
                })
            else:
                self._record('CG-IAM-001', user, 'NOT_EVALUATED',
                             {'console_access': console_access, 'mfa_enabled': mfa_enabled},
                             error='Console-access or MFA status unavailable')

            # CG-IAM-002: Active access-key age
            keys = user.get('access_keys')
            if not isinstance(keys, list) or any(not isinstance(k, dict) or k.get('status') not in ('Active', 'Inactive') for k in keys):
                self._record('CG-IAM-002', user, 'NOT_EVALUATED',
                             error='Access-key inventory unavailable')
            else:
                active_keys = [k for k in keys if k.get('status') == 'Active']
                if not active_keys:
                    self._record('CG-IAM-002', user, 'PASS',
                                 {'active_key_count': 0, 'reason': 'No active access keys'})
                for key in active_keys:
                    key_id = key.get('access_key_id') or key.get('key_id')
                    masked_key_id = mask_access_key_id(key_id)
                    created_raw = key.get('created_at')
                    try:
                        if not created_raw:
                            raise ValueError('Missing created_at')
                        created = datetime.fromisoformat(str(created_raw).replace('Z', '+00:00'))
                        if created.tzinfo is None:
                            raise ValueError('created_at has no timezone')
                        age_days = (now - created.astimezone(timezone.utc)).days
                        if age_days < 0:
                            raise ValueError('created_at is in the future')
                    except (ValueError, TypeError) as error:
                        self._record('CG-IAM-002', user, 'NOT_EVALUATED',
                                     {'access_key_id': masked_key_id},
                                     error=f'Invalid access-key creation date: {error}',
                                     resource_id=arn)
                        continue
                    status = 'FAIL' if (now - created.astimezone(timezone.utc)).total_seconds() > 90 * 86400 else 'PASS'
                    self._record('CG-IAM-002', user, status,
                                 {'access_key_id': masked_key_id, 'age_days': age_days,
                                  'threshold_days': 90, 'age_hours': round((now-created.astimezone(timezone.utc)).total_seconds()/3600, 2)},
                                 resource_id=arn)
                    if status == 'FAIL':
                        findings.append({
                            'check_id': 'CG-IAM-002', 'resource_id': arn,
                            'resource_name': username, 'region': 'Global',
                            'severity': 'MEDIUM', 'status': 'FAILED',
                            'title': 'Old IAM access key',
                            'description': f'An active access key is {age_days} days old.',
                            'recommendation': 'Review key usage and rotate or remove long-lived credentials. Prefer temporary credentials.'
                        })

            # CG-IAM-003: Directly attached AdministratorAccess managed policy
            try:
                paginator = self.iam.get_paginator('list_attached_user_policies')
                attached_arns = [
                    policy.get('PolicyArn')
                    for page in paginator.paginate(UserName=username)
                    for policy in page.get('AttachedPolicies', [])
                ]
                has_admin = 'arn:aws:iam::aws:policy/AdministratorAccess' in attached_arns
                self._record('CG-IAM-003', user, 'FAIL' if has_admin else 'PASS',
                             {'direct_administrator_access': has_admin,
                              'attached_managed_policy_count': len(attached_arns)})
                if has_admin:
                    findings.append({
                        'check_id': 'CG-IAM-003', 'resource_id': arn,
                        'resource_name': username, 'region': 'Global',
                        'severity': 'HIGH', 'status': 'FAILED',
                        'title': 'Direct administrator policy',
                        'description': 'AdministratorAccess is directly attached to this user.',
                        'recommendation': 'Remove unnecessary administrator permissions and use least privilege.'
                    })
            except (ClientError, BotoCoreError) as error:
                self._record('CG-IAM-003', user, 'ERROR',
                             error=f'{type(error).__name__}: {error}')

        return findings


if __name__ == '__main__':
    path = Path('data/asset_inventory.json')
    with open(path, encoding='utf-8') as file:
        inventory = json.load(file)

    scanner = IAMScanner(inventory)
    findings = scanner.scan()
    print('\n===== IAM SECURITY FINDINGS =====')
    print(json.dumps(findings, indent=2))
    print(f'\nTotal IAM Findings: {len(findings)}')
    print('\n===== IAM CHECK RESULTS =====')
    print(json.dumps(scanner.check_results, indent=2))
    summary = {s: sum(r['status'] == s for r in scanner.check_results)
               for s in ('PASS', 'FAIL', 'ERROR', 'NOT_EVALUATED')}
    print('\nCheck result summary:', summary)
