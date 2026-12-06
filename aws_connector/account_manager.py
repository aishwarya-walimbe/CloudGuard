"""Local single-operator account registry and immutable assessment snapshots.
Only connection metadata is persisted. Temporary role credentials stay in memory.
"""
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
import boto3
from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound
from .browser_login import browser_login

BASE = Path(__file__).resolve().parents[1]
ROOT = BASE / 'data' / 'accounts'
REGISTRY = ROOT / 'registry.json'
REPORTS = ('asset_inventory.json', 'asset_inventory.csv', 'security_findings.json',
           'compliance_findings.json', 'compliance_evaluation.json', 'risk_findings.json')


def now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name('.' + path.name + '.' + uuid.uuid4().hex)
    try:
        temp.write_text(json.dumps(value, indent=2), encoding='utf-8')
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def accounts():
    if not REGISTRY.exists():
        return {}
    result = read_json(REGISTRY)
    if not isinstance(result, dict):
        raise ValueError('Invalid account registry')
    return result


def available_profiles():
    return sorted(set(boto3.Session().available_profiles))


def available_regions():
    return sorted(set(boto3.Session().get_available_regions('ec2', partition_name='aws')))


def target_account_id(role_arn):
    match = re.fullmatch(r'arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]+', role_arn.strip())
    if not match:
        raise ValueError('Enter a valid commercial AWS IAM role ARN')
    return match.group(1)


def discover_identity(profile, region):
    session = boto3.Session(profile_name=profile, region_name=region)
    identity = session.client('sts').get_caller_identity()
    return {'account_id': identity['Account'], 'arn': identity['Arn'], 'region': region}


def preview_connection(config):
    """Detect identity before registration. Registration re-verifies the account."""
    a = dict(config)
    if a['mode'] == 'role':
        a['account_id'] = target_account_id(a['role_arn'])
        _, identity = connect(a)
    else:
        identity = discover_identity(a['profile'], a['region'])
        a['account_id'] = identity['account_id']
    return validate(a), identity


def validate(config):
    a = {k: str(config.get(k, '')).strip() for k in
         ('alias', 'account_id', 'region', 'profile', 'mode', 'role_arn', 'external_id')}
    if not a['alias'] or len(a['alias']) > 80 or not a['profile']:
        raise ValueError('Alias and local AWS profile are required')
    if not re.fullmatch(r'[0-9]{12}', a['account_id']):
        raise ValueError('Account ID must contain exactly 12 digits')
    if not re.fullmatch(r'[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+', a['region']):
        raise ValueError('Enter a valid AWS region code')
    if a['mode'] not in ('profile', 'role'):
        raise ValueError('Unknown authentication method')
    if a['mode'] == 'role':
        pattern = r'arn:aws:iam::' + a['account_id'] + r':role/[A-Za-z0-9+=,.@_/-]+'
        if not re.fullmatch(pattern, a['role_arn']):
            raise ValueError('Role ARN must belong to the specified account (commercial AWS partition)')
        if not re.fullmatch(r'[A-Za-z0-9+=,.@:/_-]{2,1224}', a['external_id']):
            raise ValueError('A valid External ID is required for role assumption')
    else:
        a['role_arn'] = a['external_id'] = ''
    return a


def connect(config):
    a = validate(config)
    source = boto3.Session(profile_name=a['profile'], region_name=a['region'])
    session = source
    if a['mode'] == 'role':
        # Restrict the temporary session to the same read-only API allowlist.
        policy = json.dumps(read_json(BASE / 'config' / 'audit_role_policy.json'), separators=(',', ':'))
        creds = source.client('sts').assume_role(RoleArn=a['role_arn'],
            RoleSessionName='CloudGuardAudit', ExternalId=a['external_id'],
            DurationSeconds=3600, Policy=policy)['Credentials']
        session = boto3.Session(aws_access_key_id=creds['AccessKeyId'],
            aws_secret_access_key=creds['SecretAccessKey'], aws_session_token=creds['SessionToken'],
            region_name=a['region'])
    identity = session.client('sts').get_caller_identity()
    if identity['Account'] != a['account_id']:
        raise RuntimeError('AWS identity mismatch: refusing to scan or register this account')
    return session, {'account_id': identity['Account'], 'region': a['region'], 'arn': identity['Arn']}


def register(config):
    a = validate(config)
    _, identity = connect(a)
    registry = accounts()
    if any(x['account_id'] == a['account_id'] and x['region'] == a['region'] for x in registry.values()):
        raise ValueError('This account and region are already registered')
    if a['mode'] == 'role' and any(x.get('external_id') == a['external_id'] for x in registry.values()):
        raise ValueError('Use a different External ID for each registered role connection')
    key = uuid.uuid4().hex
    registry[key] = {**a, 'verified_at': now()}
    atomic_json(REGISTRY, registry)
    return key, identity


def disconnect(key):
    registry = accounts()
    if key not in registry:
        raise ValueError('Account is not registered')
    del registry[key]
    atomic_json(REGISTRY, registry)
    # Snapshots remain on disk, but are no longer selectable in the UI.


def account_root(key):
    if not re.fullmatch('[0-9a-f]{32}', key):
        raise ValueError('Invalid account key')
    return ROOT / key


def validate_snapshot(directory, account):
    for name in REPORTS:
        if not (directory / name).is_file():
            raise ValueError('Incomplete snapshot: ' + name)
    reports = {name: read_json(directory / name) for name in REPORTS if name.endswith('.json')}
    for report in reports.values():
        if report.get('account_id') != account['account_id'] or report.get('account_region') != account['region']:
            raise ValueError('Report identity or region mismatch')
    inv = reports['asset_inventory.json']; assessment = reports['security_findings.json']
    ts = assessment.get('scan_timestamp')
    if not ts or inv.get('scan_timestamp') != assessment.get('inventory_timestamp'):
        raise ValueError('Inventory and assessment mismatch')
    if any(reports[name].get('scan_timestamp') != ts for name in ('compliance_findings.json','compliance_evaluation.json','risk_findings.json')):
        raise ValueError('Assessment timestamps do not match')
    return reports


def latest(key):
    registry = accounts()
    if key not in registry:
        return None
    root = account_root(key)
    pointer = root / 'latest.json'
    if not pointer.exists():
        return None
    snap = read_json(pointer)['snapshot']
    if not re.fullmatch('[0-9a-f]{32}', snap):
        raise ValueError('Invalid snapshot pointer')
    directory = root / 'snapshots' / snap / 'data'
    validate_snapshot(directory, registry[key])
    return directory


def history(key):
    a = accounts().get(key)
    if not a:
        return []
    result = []
    for directory in (account_root(key) / 'snapshots').glob('*/data'):
        try:
            reports = validate_snapshot(directory, a)
            r = reports['security_findings.json']; e = reports['compliance_evaluation.json']
            result.append({'Snapshot': r['scan_timestamp'], 'Findings': r['total_findings'],
                'PASS': e['summary']['PASS'], 'FAIL': e['summary']['FAIL'],
                'ERROR': e['summary']['ERROR'], 'NOT_EVALUATED': e['summary']['NOT_EVALUATED']})
        except (OSError, ValueError, KeyError):
            continue
    return sorted(result, key=lambda x:x['Snapshot'], reverse=True)


def run_scan(key):
    a = accounts()[key]
    root = account_root(key)
    snap = uuid.uuid4().hex
    staging = root / 'staging' / snap
    staging.mkdir(parents=True)
    # Existing writers use relative data/ paths. A private subprocess working
    # directory isolates them without changing scanners or the Streamlit cwd.
    p = subprocess.run([sys.executable, str(BASE / 'run_cloudguard.py'), '--worker', key],
        cwd=staging, capture_output=True, text=True, errors='replace', timeout=600)
    published = False
    if p.returncode in (0, 2):
        validate_snapshot(staging / 'data', a)
        if accounts().get(key) != a:
            raise RuntimeError('Account registration changed during assessment; snapshot not published')
        dest = root / 'snapshots' / snap
        dest.parent.mkdir(parents=True, exist_ok=True)
        staging.rename(dest)
        atomic_json(root / 'latest.json', {'snapshot': snap, 'published_at': now()})
        published = True
    return {'code': p.returncode, 'log': p.stdout + '\n' + p.stderr, 'published': published}


def connect_and_assess(config, progress=lambda message: None):
    """One user action; never report success until a verified snapshot exists."""
    profile, region = config['profile'], config['region']
    progress('Checking source AWS credentials')
    try:
        source = discover_identity(profile, region)
    except Exception as exc:
        code = getattr(exc, 'response', {}).get('Error', {}).get('Code', '')
        renewable = (isinstance(exc, (NoCredentialsError, ProfileNotFound)) or
            type(exc).__name__ in ('LoginRefreshRequired', 'LoginTokenLoadError', 'UnauthorizedSSOTokenError', 'SSOTokenLoadError', 'TokenRetrievalError') or
            code in ('ExpiredToken', 'ExpiredTokenException', 'InvalidClientTokenId', 'RequestExpired') or
            'session has expired' in str(exc).lower())
        if not renewable:
            raise RuntimeError(f'Source identity verification: {exc}') from exc
        progress('Complete AWS sign-in in your browser')
        browser_login(profile, region)
        source = discover_identity(profile, region)
    candidate = dict(config)
    candidate['account_id'] = target_account_id(candidate['role_arn']) if candidate['mode'] == 'role' else source['account_id']
    candidate = validate(candidate)
    registry = accounts()
    if candidate['mode'] == 'profile' and any(a['mode']=='profile' and a['profile']==profile and a['account_id']!=candidate['account_id'] for a in registry.values()):
        raise RuntimeError('This profile now identifies a different AWS account. Use a separate profile for the new account.')
    progress('Verifying target account and authorization')
    try:
        _, identity = connect(candidate)
    except Exception as exc:
        raise RuntimeError(f'Target authorization: {exc}') from exc
    existing = next((k for k,a in registry.items() if a['account_id']==candidate['account_id'] and a['region']==region), None)
    if existing:
        old = registry[existing]
        if any(old.get(k,'') != candidate[k] for k in ('mode','profile','role_arn','external_id')):
            raise ValueError('This account/region is registered with different connection settings. Select its existing registration or disconnect it before changing authorization.')
        key = existing
    else:
        progress('Registering verified account')
        key, identity = register(candidate)
    progress('Discovering assets and running security checks')
    try:
        result = run_scan(key)
    except Exception as exc:
        result = {'code':1,'published':False,'log':f'Assessment or snapshot publication failed: {exc}'}
    if result['published']:
        try:
            if latest(key) is None:
                raise RuntimeError('Published snapshot not found')
        except Exception as exc:
            result = {**result,'published':False,'log':result['log']+'\nSnapshot verification failed: '+str(exc)}
    return key, identity, result
