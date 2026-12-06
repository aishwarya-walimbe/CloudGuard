"""Offline regression tests. No AWS credentials, network or real resources used."""
import sys
import types
import unittest
import tempfile
import os
import json
from pathlib import Path
from datetime import datetime, timezone, timedelta
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
NOW = datetime.now(timezone.utc)

def denied(operation):
    return ClientError({'Error':{'Code':'AccessDenied','Message':'simulated'}}, operation)

class Pages:
    def __init__(self, pages): self.pages = pages
    def paginate(self, **kw): return iter(self.pages)

class FakeAWS:
    def __init__(self):
        self.region = 'ap-south-1'
        self.session = self
    def get_client(self, service): return CLIENTS[service]
    def client(self, service, **kw): return CLIENTS[service]

# Isolated stand-in for the user's existing AWSConnector. No AWS calls are made.
package = types.ModuleType('aws_connector')
package.__path__ = []
module = types.ModuleType('aws_connector.aws_client')
module.AWSConnector = FakeAWS
sys.modules['aws_connector'] = package
sys.modules['aws_connector.aws_client'] = module

from discovery.asset_inventory import AssetInventory
from assessment.assessment_engine import AssessmentEngine
from compliance.compliance_engine import ComplianceEngine
from compliance.compliance_evaluator import ComplianceEvaluator
from risk.risk_engine import RiskEngine
from run_cloudguard import main

class IAM:
    admin = False
    mfa = True
    def get_paginator(self, name):
        if name == 'list_users':
            return Pages([{'Users':[{'UserName':'demo','Arn':'arn:aws:iam::123456789012:user/demo','CreateDate':NOW}]}])
        if name == 'list_roles': return Pages([{'Roles':[]}])
        if name == 'list_attached_user_policies':
            return Pages([{'AttachedPolicies': [{'PolicyArn':'arn:aws:iam::aws:policy/AdministratorAccess'}] if self.admin else []}])
        raise AssertionError(name)
    def list_mfa_devices(self, **kw):
        if not kw.get('Marker'): return {'MFADevices':[], 'IsTruncated':True,'Marker':'next'}
        return {'MFADevices':[{'SerialNumber':'mock'}] if self.mfa else []}
    def list_access_keys(self, **kw):
        return {'AccessKeyMetadata':[{'AccessKeyId':'AKIAEXAMPLE000001234','Status':'Active','CreateDate':NOW-timedelta(days=10)}]}
    def get_login_profile(self, **kw): return {'LoginProfile':{}}

class S3:
    denied_logging = False
    incomplete_public = False
    def get_paginator(self, name):
        assert name=='list_buckets'
        return Pages([{'Buckets':[{'Name':'demo-bucket','CreationDate':NOW}]}, {'Buckets':[{'Name':'demo-bucket-2','CreationDate':NOW}]}])
    def get_bucket_location(self, **kw): return {'LocationConstraint':'ap-south-1'}
    def get_public_access_block(self, **kw):
        return {'PublicAccessBlockConfiguration':{k:not self.incomplete_public for k in ('BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets')}}
    def get_bucket_encryption(self, **kw):
        return {'ServerSideEncryptionConfiguration':{'Rules':[{'ApplyServerSideEncryptionByDefault':{'SSEAlgorithm':'AES256'}}]}}
    def get_bucket_versioning(self, **kw): return {'Status':'Enabled'}
    def get_bucket_logging(self, **kw):
        if self.denied_logging: raise denied('GetBucketLogging')
        return {'LoggingEnabled':{'TargetBucket':'logs'}}

class EC2:
    public = False
    denied_volume = False
    open_ports = False
    def instance(self):
        return {'InstanceId':'i-demo','State':{'Name':'running'},'RootDeviceName':'/dev/xvda','RootDeviceType':'ebs',
                'PublicIpAddress':'192.0.2.1' if self.public else None,'MetadataOptions':{'HttpTokens':'required'},
                'BlockDeviceMappings':[{'DeviceName':'/dev/xvda','Ebs':{'VolumeId':'vol-demo'}}]}
    def describe_instances(self, **kw): return {'Reservations':[{'Instances':[self.instance()]}]}
    def describe_volumes(self, **kw):
        if self.denied_volume: raise denied('DescribeVolumes')
        return {'Volumes':[{'VolumeId':'vol-demo','Encrypted':True}]}
    def get_paginator(self, name):
        if name=='describe_instances': return Pages([self.describe_instances()])
        if name=='describe_security_groups':
            return Pages([{'SecurityGroups':[{'GroupId':'sg-demo','GroupName':'demo','IpPermissions':[
                {'IpProtocol':'-1','IpRanges':[{'CidrIp':'0.0.0.0/0'}], 'Ipv6Ranges':[{'CidrIpv6':'::/0'}]}] if self.open_ports else []}]}])
        raise AssertionError(name)

class Trail:
    empty = False
    def describe_trails(self, **kw):
        return {'trailList':[] if self.empty else [{'TrailARN':'arn:aws:cloudtrail:ap-south-1:123456789012:trail/demo','Name':'demo','IsMultiRegionTrail':True,'HomeRegion':'ap-south-1','LogFileValidationEnabled':True}]}
    def get_trail_status(self, **kw): return {'IsLogging':True}

class Stage1Tests(unittest.TestCase):
    def setUp(self):
        global CLIENTS
        CLIENTS = {'iam':IAM(),'s3':S3(),'ec2':EC2(),'cloudtrail':Trail()}
        self.previous = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
    def tearDown(self):
        os.chdir(self.previous)
        self.tmp.cleanup()
    def reports(self):
        inv = AssetInventory().collect_assets()
        assessment = AssessmentEngine(inv).run_assessment()
        evaluation = ComplianceEvaluator(assessment).generate_report()
        return inv, assessment, evaluation
    def test_all_15_checks_pass_with_complete_evidence(self):
        inv, a, e = self.reports()
        self.assertEqual(len(inv['s3_buckets']),2)
        self.assertTrue(inv['iam_users'][0]['mfa_enabled'])
        self.assertEqual(inv['iam_users'][0]['access_keys'][0]['access_key_id'],'****1234')
        self.assertEqual(e['summary'],{'PASS':15,'FAIL':0,'ERROR':0,'NOT_EVALUATED':0})
        self.assertEqual(a['check_summary']['PASS'],19)
    def test_failures_and_api_errors_stay_distinct(self):
        CLIENTS['iam'].admin = True
        CLIENTS['iam'].mfa = False
        CLIENTS['ec2'].open_ports = True
        CLIENTS['ec2'].denied_volume = True
        CLIENTS['s3'].incomplete_public = True
        CLIENTS['s3'].denied_logging = True
        _, a, e = self.reports()
        statuses = {r['check_id']:r['status'] for r in e['evaluations']}
        for cid in ('CG-IAM-001','CG-IAM-003','CG-NET-001','CG-NET-002','CG-S3-001'):
            self.assertEqual(statuses[cid],'FAIL')
        for cid in ('CG-S3-004','CG-EC2-002'): self.assertEqual(statuses[cid],'ERROR')
        self.assertEqual(a['total_findings'],6)
        self.assertEqual(a['check_summary']['ERROR'],3)
        mapped = ComplianceEngine(a).generate_report()
        risk = RiskEngine(mapped).generate_report()
        self.assertEqual(len(risk['findings']),6)
        self.assertTrue(all(f['compliance'] and f['risk'] for f in risk['findings']))
        self.assertEqual(risk['findings'][0]['risk']['risk_score'],80.0)
    def test_missing_attestation_never_passes(self):
        _, a, _ = self.reports()
        a['inventory_discovery_complete'] = False
        self.assertEqual(ComplianceEvaluator(a).generate_report()['summary']['PASS'],0)
    def test_empty_trails_not_falsely_passed(self):
        CLIENTS['cloudtrail'].empty = True
        _, _, e = self.reports()
        statuses = {r['check_id']:r['status'] for r in e['evaluations']}
        self.assertEqual(statuses['CG-LOG-001'],'FAIL')
        self.assertEqual(statuses['CG-LOG-002'],'NOT_EVALUATED')
        self.assertEqual(statuses['CG-LOG-003'],'NOT_EVALUATED')
    def test_full_pipeline_writes_all_reports(self):
        main()
        for name in ('asset_inventory.json','security_findings.json','compliance_findings.json','compliance_evaluation.json','risk_findings.json'):
            self.assertTrue(json.loads((Path('data')/name).read_text()))
        self.assertTrue(Path('data/asset_inventory.csv').exists())
    def test_discovery_failure_does_not_attest(self):
        def fail(**kw): raise denied('ListAccessKeys')
        CLIENTS['iam'].list_access_keys = fail
        with self.assertRaises(ClientError): AssetInventory().collect_assets()

if __name__ == '__main__': unittest.main(verbosity=2)
