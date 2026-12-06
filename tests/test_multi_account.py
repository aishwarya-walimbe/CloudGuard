"""Offline tests; run separately from legacy test_stage1 (which stubs imports)."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aws_connector import account_manager as am
from aws_connector import aws_client as ac


class MultiAccountTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / 'accounts'
        self.patches = [patch.object(am, 'ROOT', root), patch.object(am, 'REGISTRY', root/'registry.json')]
        for p in self.patches:
            p.start(); self.addCleanup(p.stop)
        self.a = {'alias':'Demo A','account_id':'111111111111','region':'ap-south-1','profile':'cloudguard','mode':'profile'}
        self.b = {**self.a,'alias':'Demo B','account_id':'222222222222'}

    def register(self, a):
        with patch.object(am,'connect',return_value=(None,{'account_id':a['account_id']})):
            return am.register(a)[0]

    def fake_worker(self, args, cwd, **kw):
        a = am.accounts()[args[-1]]
        directory = Path(cwd)/'data'; directory.mkdir()
        common = {'account_id':a['account_id'],'account_region':a['region'],'scan_timestamp':'2026-01-01T00:00:00+00:00'}
        for name in am.REPORTS:
            if name.endswith('.csv'):
                (directory/name).write_text('Asset\n')
            else:
                am.atomic_json(directory/name,{**common,'inventory_timestamp':common['scan_timestamp'],'total_findings':0,'summary':{'PASS':15,'FAIL':0,'ERROR':0,'NOT_EVALUATED':0}})
        return SimpleNamespace(returncode=0,stdout='ok',stderr='')

    def test_profile_discovery(self):
        session=MagicMock(); session.available_profiles=['zeta','alpha','alpha']
        with patch.object(am.boto3,'Session',return_value=session):
            self.assertEqual(am.available_profiles(),['alpha','zeta'])

    def test_preview_detects_account_without_registering(self):
        config={k:v for k,v in self.a.items() if k!='account_id'}
        with patch.object(am,'discover_identity',return_value={'account_id':self.a['account_id'],'arn':'mock','region':self.a['region']}):
            verified, identity=am.preview_connection(config)
        self.assertEqual(verified['account_id'],self.a['account_id'])
        self.assertEqual(am.accounts(),{})

    def test_role_preview_derives_target_account(self):
        config={**self.a,'mode':'role','role_arn':'arn:aws:iam::222222222222:role/Audit','external_id':'example'}
        with patch.object(am,'connect',return_value=(None,{'account_id':self.b['account_id']})) as connect:
            verified, _=am.preview_connection(config)
        self.assertEqual(connect.call_args.args[0]['account_id'],self.b['account_id'])
        self.assertEqual(verified['account_id'],self.b['account_id'])

    def test_wrong_identity_rejected(self):
        session=MagicMock(); session.client.return_value.get_caller_identity.return_value={'Account':self.b['account_id'],'Arn':'mock'}
        with patch.object(am.boto3,'Session',return_value=session):
            with self.assertRaisesRegex(RuntimeError,'identity mismatch'):
                am.register(self.a)
        self.assertEqual(am.accounts(),{})

    def test_role_account_mismatch(self):
        with self.assertRaisesRegex(ValueError,'Role ARN'):
            am.validate({**self.a,'mode':'role','role_arn':'arn:aws:iam::222222222222:role/Audit','external_id':'example'})

    def test_role_assumption_uses_external_id_and_session_policy(self):
        source=MagicMock(); target=MagicMock()
        source.client.return_value.assume_role.return_value={'Credentials':{'AccessKeyId':'mock','SecretAccessKey':'mock','SessionToken':'mock'}}
        target.client.return_value.get_caller_identity.return_value={'Account':self.a['account_id'],'Arn':'mock-role'}
        with patch.object(am.boto3,'Session',side_effect=[source,target]):
            session,identity=am.connect({**self.a,'mode':'role','role_arn':'arn:aws:iam::111111111111:role/Audit','external_id':'example'})
        self.assertIs(session,target)
        args=source.client.return_value.assume_role.call_args.kwargs
        self.assertEqual(args['ExternalId'],'example'); self.assertIn('Policy',args)
        self.assertEqual(identity['account_id'],self.a['account_id'])

    def test_scanner_connection_bound(self):
        session=MagicMock()
        with patch.object(ac,'_bound',None):
            ac.bind_scan_session(session,'ap-south-1')
            self.assertIs(ac.AWSConnector().session,session)
            with self.assertRaises(RuntimeError): ac.AWSConnector(region='us-east-1')

    def test_account_isolation_and_history(self):
        ka,kb=self.register(self.a),self.register(self.b)
        with patch.object(am.subprocess,'run',side_effect=self.fake_worker):
            self.assertTrue(am.run_scan(ka)['published'])
            first=am.latest(ka)
            self.assertTrue(am.run_scan(kb)['published'])
            self.assertEqual(first,am.latest(ka))
            self.assertNotEqual(first,am.latest(kb))
            self.assertTrue(am.run_scan(ka)['published'])
        self.assertEqual(len(am.history(ka)),2)
        self.assertEqual(len(am.history(kb)),1)
        self.assertEqual(am.read_json(am.latest(kb)/'security_findings.json')['account_id'],self.b['account_id'])
        am.disconnect(kb)
        self.assertIsNone(am.latest(kb))

    def test_failed_scan_does_not_replace_latest(self):
        ka=self.register(self.a)
        with patch.object(am.subprocess,'run',side_effect=self.fake_worker): am.run_scan(ka)
        first=am.latest(ka)
        with patch.object(am.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout='',stderr='failure')):
            self.assertFalse(am.run_scan(ka)['published'])
        self.assertEqual(am.latest(ka),first)

    def test_incomplete_snapshot_rejected(self):
        ka=self.register(self.a)
        with patch.object(am.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='',stderr='')):
            with self.assertRaisesRegex(ValueError,'Incomplete snapshot'): am.run_scan(ka)
        self.assertIsNone(am.latest(ka))

    def test_cross_account_snapshot_rejected(self):
        ka,kb=self.register(self.a),self.register(self.b)
        with patch.object(am.subprocess,'run',side_effect=self.fake_worker): am.run_scan(ka)
        with self.assertRaisesRegex(ValueError,'identity or region mismatch'):
            am.validate_snapshot(am.latest(ka),am.accounts()[kb])

if __name__=='__main__': unittest.main(verbosity=2)
