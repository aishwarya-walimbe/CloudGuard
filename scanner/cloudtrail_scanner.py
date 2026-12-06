from aws_connector.aws_client import AWSConnector
from scanner.evidence import EvidenceScanner

class CloudTrailScanner(EvidenceScanner):
    def __init__(self, inventory):
        self.aws = AWSConnector()
        self.cloudtrail = self.aws.get_client('cloudtrail')
        self.region = self.aws.region

    def scan(self):
        self.reset()
        trails = list({t['TrailARN']: t for t in self.cloudtrail.describe_trails(includeShadowTrails=True)['trailList']}.values())
        def multi():
            found = any(t.get('IsMultiRegionTrail') is True for t in trails)
            return ('PASS' if found else 'FAIL', {'multi_region_trail_present':found})
        self.assess('CG-LOG-001','cloudtrail-account','CloudTrail scope',self.region,'No multi-Region CloudTrail trail','HIGH',
                    'No multi-Region trail was discovered in the configured region.','Review multi-Region logging requirements.',multi)
        for trail in trails:
            arn = trail['TrailARN']
            name = trail.get('Name',arn)
            region = trail.get('HomeRegion',self.region)
            def logging():
                client = self.cloudtrail if region==self.region else self.aws.session.client('cloudtrail',region_name=region)
                value = client.get_trail_status(Name=arn).get('IsLogging')
                return ('PASS' if value is True else 'FAIL' if value is False else 'NOT_EVALUATED', {'is_logging':value})
            def validation():
                value = trail.get('LogFileValidationEnabled')
                return ('PASS' if value is True else 'FAIL' if value is False else 'NOT_EVALUATED', {'log_file_validation':value})
            self.assess('CG-LOG-002',arn,name,region,'CloudTrail logging disabled','HIGH','Trail is not logging.','Investigate and restore logging if required.',logging)
            self.assess('CG-LOG-003',arn,name,region,'Log file validation disabled','MEDIUM','Trail log file validation is disabled.','Enable log file integrity validation.',validation)
        return self.findings


if __name__ == '__main__':
    from scanner.evidence import run_scanner
    run_scanner(CloudTrailScanner)
