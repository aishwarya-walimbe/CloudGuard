
import json
from aws_connector.aws_client import AWSConnector
from botocore.exceptions import ClientError, BotoCoreError


class S3Discovery:

    def __init__(self):
        self.aws = AWSConnector()
        self.s3 = self.aws.get_client("s3")

    def discover_buckets(self):
        buckets = []

        try:
            paginator = self.s3.get_paginator("list_buckets")
            response = {"Buckets": [bucket for page in paginator.paginate(PaginationConfig={"PageSize": 1000}) for bucket in page.get("Buckets", [])]}

            for bucket in response.get("Buckets", []):
                bucket_name = bucket["Name"]

                try:
                    location = self.s3.get_bucket_location(
                        Bucket=bucket_name
                    )

                    region = (
                        location.get("LocationConstraint")
                        or "us-east-1"
                    )

                    if region == "EU":
                        region = "eu-west-1"

                except ClientError as error:
                    print(
                        f"Could not retrieve region for "
                        f"{bucket_name}: {error}"
                    )
                    region = "Unknown"

                asset = {
                    "bucket_name": bucket_name,
                    "region": region,
                    "creation_date": (
                        bucket["CreationDate"].isoformat()
                        if bucket.get("CreationDate")
                        else None
                    )
                }

                buckets.append(asset)

            return buckets

        except (ClientError, BotoCoreError) as error:
            print("S3 discovery failed:", error)
            raise


if __name__ == "__main__":
    discovery = S3Discovery()
    assets = discovery.discover_buckets()

    print("\nS3 Bucket Discovery Results:")
    print(json.dumps(assets, indent=4))

    print(f"\nTotal S3 Buckets: {len(assets)}")
