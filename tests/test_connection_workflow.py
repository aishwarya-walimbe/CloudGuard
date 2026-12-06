import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from botocore.exceptions import NoCredentialsError
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aws_connector import account_manager as am

class WorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)/'accounts'
        for p in (patch.object(am,'ROOT',root),patch.object(am,'REGISTRY',root/'registry.json')):
            p.start(); self.addCleanup(p.stop)
        self.config = dict(alias='Demo',profile='demo',region='ap-south-1',mode='profile',role_arn='',external_id='')
        self.identity = dict(account_id='111111111111',arn='arn:aws:iam::111111111111:user/demo',region='ap-south-1')
        self.mock('discover_identity',return_value=self.identity)
        self.mock('connect',side_effect=lambda a:(None,{**self.identity,'account_id':a['account_id']}))
    def mock(self,name,**kw):
        p=patch.object(am,name,**kw); m=p.start(); self.addCleanup(p.stop); return m
    def worker(self,args,cwd,**kw):
        a=am.accounts()[args[-1]]; d=Path(cwd)/'data'; d.mkdir()
        common=dict(account_id=a['account_id'],account_region=a['region'],scan_timestamp='2026-12-06T00:00:00+00:00')
        for name in am.REPORTS:
            if name.endswith('.csv'): (d/name).write_text('Asset\n')
            else: am.atomic_json(d/name,{**common,'inventory_timestamp':common['scan_timestamp'],'total_findings':0,'summary':dict(PASS=15,FAIL=0,ERROR=0,NOT_EVALUATED=0)})
        return SimpleNamespace(returncode=0,stdout='ok',stderr='')
    def test_connect_scans_and_publishes(self):
        with patch.object(am.subprocess,'run',side_effect=self.worker):
            key,identity,result=am.connect_and_assess(self.config)
        self.assertTrue(result['published']); self.assertIsNotNone(am.latest(key)); self.assertEqual(identity['account_id'],self.identity['account_id'])
    def test_reuse_registration(self):
        with patch.object(am.subprocess,'run',side_effect=self.worker):
            first=am.connect_and_assess(self.config)[0]; second=am.connect_and_assess(self.config)[0]
        self.assertEqual(first,second); self.assertEqual(len(am.accounts()),1); self.assertEqual(len(am.history(first)),2)
    def test_expired_profile_browser_signin(self):
        am.discover_identity.side_effect=[NoCredentialsError(),self.identity]
        login=self.mock('browser_login')
        with patch.object(am.subprocess,'run',side_effect=self.worker): self.assertTrue(am.connect_and_assess(self.config)[2]['published'])
        login.assert_called_once_with('demo','ap-south-1')
    def test_cross_account_target_isolation(self):
        with patch.object(am.subprocess,'run',side_effect=self.worker):
            first=am.connect_and_assess(self.config)[0]
            key,identity,result=am.connect_and_assess({**self.config,'mode':'role','role_arn':'arn:aws:iam::222222222222:role/Audit','external_id':'unique-id'})
        self.assertTrue(result['published']); self.assertNotEqual(first,key); self.assertEqual(identity['account_id'],'222222222222')
        self.assertEqual(am.read_json(am.latest(key)/'security_findings.json')['account_id'],'222222222222')
    def test_failed_scan_keeps_registration_without_fake_data(self):
        with patch.object(am.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout='',stderr='AccessDenied')):
            key,_,result=am.connect_and_assess(self.config)
        self.assertFalse(result['published']); self.assertIsNone(am.latest(key)); self.assertIn('AccessDenied',result['log'])
    def test_wrong_profile_account_rejected(self):
        with patch.object(am.subprocess,'run',side_effect=self.worker): am.connect_and_assess(self.config)
        am.discover_identity.return_value={**self.identity,'account_id':'333333333333'}
        with self.assertRaisesRegex(RuntimeError,'different AWS account'): am.connect_and_assess(self.config)
    def test_target_access_denied_not_retried_as_login(self):
        am.connect.side_effect=RuntimeError('AccessDenied'); login=self.mock('browser_login')
        with self.assertRaisesRegex(RuntimeError,'Target authorization'): am.connect_and_assess(self.config)
        login.assert_not_called(); self.assertEqual(am.accounts(),{})
    def test_invalid_snapshot_never_published(self):
        with patch.object(am.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='',stderr='')):
            key,_,result=am.connect_and_assess(self.config)
        self.assertFalse(result['published']); self.assertIsNone(am.latest(key)); self.assertIn('Incomplete snapshot',result['log'])
if __name__=='__main__': unittest.main(verbosity=2)
