
import json
import csv
from pathlib import Path
from datetime import datetime, timezone

from discovery.ec2_discovery import EC2Discovery
from discovery.s3_discovery import S3Discovery
from discovery.iam_discovery import IAMDiscovery
from discovery.security_group_discovery import SecurityGroupDiscovery


class AssetInventory:

    def __init__(self):
        self.output_dir = Path("data")
        self.output_dir.mkdir(exist_ok=True)

    def collect_assets(self):
        print("Starting CloudGuard Asset Discovery...")

        ec2_instances = EC2Discovery().discover_instances()
        s3_buckets = S3Discovery().discover_buckets()

        iam_discovery = IAMDiscovery()
        iam_users = iam_discovery.discover_users()
        iam_roles = iam_discovery.discover_roles()

        security_groups = (
            SecurityGroupDiscovery()
            .discover_security_groups()
        )

        inventory = {
            "scan_timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "discovery_complete": True,
            "discovery_scope": "Configured AWS account; EC2 and security groups in configured region; IAM and general-purpose S3 bucket inventory",
            "ec2_instances": ec2_instances,
            "s3_buckets": s3_buckets,
            "iam_users": iam_users,
            "iam_roles": iam_roles,
            "security_groups": security_groups
        }

        return inventory

    def save_json(self, inventory):
        output_file = (
            self.output_dir / "asset_inventory.json"
        )

        with open(
            output_file, "w", encoding="utf-8"
        ) as file:
            json.dump(inventory, file, indent=4)

        print(f"JSON inventory saved: {output_file}")

    def save_csv(self, inventory):
        output_file = (
            self.output_dir / "asset_inventory.csv"
        )

        with open(
            output_file,
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "Asset Type",
                "Asset ID",
                "Asset Name",
                "Region",
                "State"
            ])

            for instance in inventory["ec2_instances"]:
                writer.writerow([
                    "EC2",
                    instance["instance_id"],
                    instance["name"],
                    instance["region"],
                    instance["state"]
                ])

            for bucket in inventory["s3_buckets"]:
                writer.writerow([
                    "S3",
                    bucket["bucket_name"],
                    bucket["bucket_name"],
                    bucket["region"],
                    "Active"
                ])

            for user in inventory["iam_users"]:
                writer.writerow([
                    "IAM User",
                    user["arn"],
                    user["username"],
                    "Global",
                    "Active"
                ])

            for role in inventory["iam_roles"]:
                writer.writerow([
                    "IAM Role",
                    role["arn"],
                    role["role_name"],
                    "Global",
                    "Active"
                ])

            for group in inventory["security_groups"]:
                writer.writerow([
                    "Security Group",
                    group["group_id"],
                    group["group_name"],
                    group["region"],
                    "Active"
                ])

        print(f"CSV inventory saved: {output_file}")

    def print_summary(self, inventory):
        print("\n===== CLOUDGUARD ASSET SUMMARY =====")

        categories = [
            "ec2_instances",
            "s3_buckets",
            "iam_users",
            "iam_roles",
            "security_groups"
        ]

        total = 0

        for category in categories:
            count = len(inventory[category])
            total += count
            print(f"{category}: {count}")

        print(f"\nTotal discovered assets: {total}")


if __name__ == "__main__":
    inventory_manager = AssetInventory()

    inventory = inventory_manager.collect_assets()

    inventory_manager.save_json(inventory)
    inventory_manager.save_csv(inventory)
    inventory_manager.print_summary(inventory)
