from aws_connector.aws_client import AWSConnector
from botocore.exceptions import ClientError
from scanner.evidence import EvidenceScanner

class S3Scanner(EvidenceScanner):
    def __init__(self, inventory):
        self.s3 = AWSConnector().get_client('s3')
        self.buckets = inventory['s3_buckets']

    def scan(self):
        self.reset()
        for bucket in self.buckets:
            name, region = bucket['bucket_name'], bucket.get('region','Unknown')
            def public():
                try:
                    config = self.s3.get_public_access_block(Bucket=name)['PublicAccessBlockConfiguration']
                except ClientError as exc:
                    if exc.response['Error']['Code'] not in ('NoSuchPublicAccessBlockConfiguration','NoSuchPublicAccessBlock'):
                        raise
                    config = {}
                flags = {k:config.get(k,False) for k in ('BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets')}
                return ('PASS' if all(v is True for v in flags.values()) else 'FAIL', flags)
            def encryption():
                try:
                    config = self.s3.get_bucket_encryption(Bucket=name)['ServerSideEncryptionConfiguration']
                except ClientError as exc:
                    if exc.response['Error']['Code'] not in ('ServerSideEncryptionConfigurationNotFoundError','NoSuchServerSideEncryptionConfiguration'):
                        raise
                    return 'FAIL', {'configuration_present':False}
                algorithms = [r.get('ApplyServerSideEncryptionByDefault',{}).get('SSEAlgorithm') for r in config.get('Rules',[])]
                return ('PASS' if algorithms and all(a in ('AES256','aws:kms','aws:kms:dsse') for a in algorithms) else 'NOT_EVALUATED', {'algorithms':algorithms})
            def versioning():
                status = self.s3.get_bucket_versioning(Bucket=name).get('Status','Disabled')
                return ('PASS' if status=='Enabled' else 'FAIL', {'versioning':status})
            def logging():
                config = self.s3.get_bucket_logging(Bucket=name).get('LoggingEnabled')
                return ('PASS' if config else 'FAIL', {'server_access_logging':bool(config)})
            for suffix,title,severity,desc,rec,fn in [
                ('001','S3 public access protections incomplete','HIGH','Bucket-level public access block is missing or incomplete.','Enable all four bucket-level Block Public Access settings.',public),
                ('002','S3 encryption configuration missing','HIGH','No default encryption configuration was returned.','Review default bucket encryption.',encryption),
                ('003','S3 bucket versioning not enabled','MEDIUM','Bucket versioning is disabled or suspended.','Enable versioning where required.',versioning),
                ('004','S3 server access logging disabled','LOW','Server access logging is not enabled.','Configure logging or document an approved alternative.',logging)]:
                self.assess('CG-S3-'+suffix,name,name,region,title,severity,desc,rec,fn)
        return self.findings


if __name__ == '__main__':
    from scanner.evidence import run_scanner
    run_scanner(S3Scanner)
