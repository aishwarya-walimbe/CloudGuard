
from aws_connector.aws_client import AWSConnector
from botocore.exceptions import ClientError, BotoCoreError
import json


class EC2Discovery:

    def __init__(self):
        self.aws = AWSConnector()
        self.ec2 = self.aws.get_client("ec2")
        self.region = self.aws.region

    def discover_instances(self):
        instances = []

        try:
            paginator = self.ec2.get_paginator(
                "describe_instances"
            )

            for page in paginator.paginate():
                for reservation in page.get(
                    "Reservations", []
                ):
                    for instance in reservation.get(
                        "Instances", []
                    ):

                        name = "Unnamed"

                        for tag in instance.get("Tags", []):
                            if tag.get("Key") == "Name":
                                name = tag.get("Value", "Unnamed")
                                break

                        asset = {
                            "instance_id": instance["InstanceId"],
                            "name": name,
                            "instance_type": instance.get(
                                "InstanceType", "Unknown"
                            ),
                            "state": instance.get(
                                "State", {}
                            ).get("Name", "Unknown"),
                            "public_ip": instance.get(
                                "PublicIpAddress", None
                            ),
                            "private_ip": instance.get(
                                "PrivateIpAddress", None
                            ),
                            "vpc_id": instance.get(
                                "VpcId", None
                            ),
                            "security_groups": [
                                sg["GroupId"]
                                for sg in instance.get(
                                    "SecurityGroups", []
                                )
                            ],
                            "launch_time": (
                                instance["LaunchTime"].isoformat()
                                if instance.get("LaunchTime")
                                else None
                            ),
                            "region": self.region
                        }

                        instances.append(asset)

            return instances

        except (ClientError, BotoCoreError) as error:
            print("EC2 discovery failed:", error)
            raise


if __name__ == "__main__":

    discovery = EC2Discovery()
    assets = discovery.discover_instances()

    print("\nEC2 Asset Discovery Results:")
    print(json.dumps(assets, indent=4))

    print(f"\nTotal EC2 Instances: {len(assets)}")

