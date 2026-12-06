"""AWS session provider. A scan worker binds one verified session for all scanners."""
import os
import boto3

_bound = None


def bind_scan_session(session, region):
    global _bound
    if _bound is not None:
        raise RuntimeError('A scan session is already bound')
    _bound = (session, region)


class AWSConnector:
    def __init__(self, region=None, profile=None):
        if _bound is not None:
            if profile is not None or (region is not None and region != _bound[1]):
                raise RuntimeError('Cannot change AWS identity or region during a scan')
            self.session, self.region = _bound
        else:
            self.region = region or os.getenv('AWS_REGION') or os.getenv('AWS_DEFAULT_REGION') or 'ap-south-1'
            self.profile = profile or os.getenv('AWS_PROFILE') or 'cloudguard'
            self.session = boto3.Session(profile_name=self.profile, region_name=self.region)

    def get_account_details(self):
        identity = self.session.client('sts').get_caller_identity()
        return {'account_id': identity['Account'], 'arn': identity['Arn'], 'region': self.region}

    def get_client(self, service):
        return self.session.client(service)


if __name__ == '__main__':
    print('AWS identity verified:', AWSConnector().get_account_details()['region'])
