from aws_connector.aws_client import AWSConnector
from scanner.evidence import EvidenceScanner, API_ERRORS

class EC2Scanner(EvidenceScanner):
    def __init__(self, inventory):
        self.ec2 = AWSConnector().get_client('ec2')
        self.instances = inventory['ec2_instances']

    def scan(self):
        self.reset()
        for instance in self.instances:
            iid, name, region = instance['instance_id'], instance.get('name',instance['instance_id']), instance['region']
            try:
                response = self.ec2.describe_instances(InstanceIds=[iid])
                live = next(i for r in response['Reservations'] for i in r['Instances'] if i['InstanceId']==iid)
                lookup_error = None
            except API_ERRORS + (KeyError, StopIteration) as exc:
                live = None
                lookup_error = type(exc).__name__
            def public():
                ip = live.get('PublicIpAddress')
                return ('FAIL' if ip else 'PASS', {'public_ipv4':bool(ip)})
            def encryption():
                if live.get('RootDeviceType') == 'instance-store':
                    return 'PASS', {'applicable':False,'reason':'Instance-store root; no root EBS volume'}
                root = live.get('RootDeviceName')
                ids = [m.get('Ebs',{}).get('VolumeId') for m in live.get('BlockDeviceMappings',[]) if m.get('DeviceName')==root]
                if len(ids)!=1 or not ids[0]:
                    return 'NOT_EVALUATED', {'reason':'Root EBS volume not identified'}
                volumes = self.ec2.describe_volumes(VolumeIds=ids)['Volumes']
                volume = next((v for v in volumes if v.get('VolumeId')==ids[0]),{})
                encrypted = volume.get('Encrypted')
                return ('PASS' if encrypted is True else 'FAIL' if encrypted is False else 'NOT_EVALUATED', {'volume_id':ids[0],'encrypted':encrypted})
            def metadata():
                value = live.get('MetadataOptions',{}).get('HttpTokens')
                return ('PASS' if value=='required' else 'FAIL' if value=='optional' else 'NOT_EVALUATED',{'http_tokens':value})
            for suffix,title,severity,desc,rec,fn in [
                ('001','EC2 instance has a public IP','MEDIUM','Instance has a public IPv4 address; reachability is not established.','Review public access requirements.',public),
                ('002','Unencrypted root EBS volume','HIGH','Root EBS volume is not encrypted.','Plan migration to an encrypted volume.',encryption),
                ('003','IMDSv2 not enforced','HIGH','Instance metadata service does not require tokens.','Require IMDSv2 after compatibility review.',metadata)]:
                cid = 'CG-EC2-'+suffix
                if lookup_error:
                    self.expect(cid)
                    self.record(cid,iid,name,region,'ERROR',title,severity,desc,rec,error=lookup_error)
                else:
                    self.assess(cid,iid,name,region,title,severity,desc,rec,fn)
        return self.findings


if __name__ == '__main__':
    from scanner.evidence import run_scanner
    run_scanner(EC2Scanner)
