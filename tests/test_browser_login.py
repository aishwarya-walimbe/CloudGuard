import sys
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aws_connector import browser_login as bl

class LoginTests(unittest.TestCase):
    def setUp(self):
        self.p = patch.object(bl.shutil, 'which', return_value='/usr/bin/aws'); self.p.start(); self.addCleanup(self.p.stop)
        self.b = patch.object(bl.boto3, 'Session'); self.session = self.b.start(); self.addCleanup(self.b.stop)
        self.session.return_value._session.full_config = {'profiles': {'work': {'sso_session':'org'}}}
    def test_login(self):
        self.assertEqual(bl.login_command('personal','ap-south-1')[1:4], ['login','--profile','personal'])
    def test_sso(self):
        self.assertEqual(bl.login_command('work','ap-south-1')[1:3], ['sso','login'])
    def test_reject_invalid(self):
        with self.assertRaises(ValueError): bl.login_command('bad;command','ap-south-1')
    def test_process(self):
        with patch.object(bl.subprocess,'run',return_value=MagicMock(returncode=0)) as run:
            bl.browser_login('personal','ap-south-1'); self.assertIsInstance(run.call_args.args[0],list); self.assertEqual(run.call_args.kwargs['stdin'],bl.subprocess.DEVNULL)
    def test_failure(self):
        with patch.object(bl.subprocess,'run',return_value=MagicMock(returncode=1)):
            with self.assertRaises(RuntimeError): bl.browser_login('personal','ap-south-1')
if __name__ == '__main__': unittest.main()
