
import json
from aws_connector.aws_client import AWSConnector
from botocore.exceptions import ClientError, BotoCoreError


class SecurityGroupDiscovery:

    def __init__(self):
        self.aws = AWSConnector()
        self.ec2 = self.aws.get_client("ec2")
        self.region = self.aws.region

    def discover_security_groups(self):
        security_groups = []

        try:
            paginator = self.ec2.get_paginator(
                "describe_security_groups"
            )

            for page in paginator.paginate():
                for group in page.get(
                    "SecurityGroups", []
                ):
                    asset = {
                        "group_id": group["GroupId"],
                        "group_name": group["GroupName"],
                        "description": group.get(
                            "Description", ""
                        ),
                        "vpc_id": group.get("VpcId"),
                        "region": self.region,
                        "inbound_rules": self.extract_rules(
                            group.get("IpPermissions", [])
                        ),
                        "outbound_rules": self.extract_rules(
                            group.get("IpPermissionsEgress", [])
                        )
                    }

                    security_groups.append(asset)

            return security_groups

        except (ClientError, BotoCoreError) as error:
            print("Security group discovery failed:", error)
            raise

    def extract_rules(self, permissions):
        rules = []

        for permission in permissions:
            rule = {
                "protocol": permission.get("IpProtocol"),
                "from_port": permission.get("FromPort"),
                "to_port": permission.get("ToPort"),
                "ipv4_ranges": [
                    item["CidrIp"]
                    for item in permission.get(
                        "IpRanges", []
                    )
                ],
                "ipv6_ranges": [
                    item["CidrIpv6"]
                    for item in permission.get(
                        "Ipv6Ranges", []
                    )
                ],
                "referenced_groups": [
                    item["GroupId"]
                    for item in permission.get(
                        "UserIdGroupPairs", []
                    )
                    if "GroupId" in item
                ],
                "prefix_lists": [
                    item["PrefixListId"]
                    for item in permission.get(
                        "PrefixListIds", []
                    )
                    if "PrefixListId" in item
                ]
            }

            rules.append(rule)

        return rules


if __name__ == "__main__":
    try:
        discovery = SecurityGroupDiscovery()
        groups = discovery.discover_security_groups()

        print("\nSecurity Group Discovery Results:")
        print(json.dumps(groups, indent=4))

        print(
            f"\nTotal Security Groups: {len(groups)}"
        )

    except (ClientError, BotoCoreError) as error:
        print("Discovery failed:", error)
