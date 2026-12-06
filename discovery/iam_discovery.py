import json

from aws_connector.aws_client import AWSConnector
from botocore.exceptions import ClientError, BotoCoreError


class IAMDiscovery:
    """Discover IAM configuration metadata without persisting full key IDs."""

    def __init__(self):
        self.aws = AWSConnector()
        self.iam = self.aws.get_client("iam")

    @staticmethod
    def _mask_key_id(key_id):
        if not key_id:
            return "UNKNOWN"
        return "****" + str(key_id)[-4:]

    def _list_all(self, operation, result_key, username):
        """Fetch every IAM page, propagating errors instead of returning partial data."""
        results = []
        marker = None
        while True:
            arguments = {"UserName": username}
            if marker is not None:
                arguments["Marker"] = marker
            response = getattr(self.iam, operation)(**arguments)
            results.extend(response.get(result_key, []))
            if not response.get("IsTruncated", False):
                return results
            marker = response.get("Marker")
            if not marker:
                raise RuntimeError(
                    f"{operation} returned a truncated response without Marker for {username}"
                )

    def discover_users(self):
        users = []
        paginator = self.iam.get_paginator("list_users")

        for page in paginator.paginate():
            for user in page.get("Users", []):
                username = user["UserName"]
                mfa_devices = self._list_all("list_mfa_devices", "MFADevices", username)
                access_keys = self._list_all("list_access_keys", "AccessKeyMetadata", username)

                try:
                    self.iam.get_login_profile(UserName=username)
                    console_access = True
                except ClientError as error:
                    code = error.response.get("Error", {}).get("Code")
                    if code == "NoSuchEntity":
                        console_access = False
                    else:
                        raise

                users.append({
                    "username": username,
                    "arn": user["Arn"],
                    "created_at": user["CreateDate"].isoformat(),
                    "console_access": console_access,
                    "mfa_enabled": bool(mfa_devices),
                    "access_keys": [
                        {
                            # Retain the existing field for scanner compatibility,
                            # but never persist the full credential identifier.
                            "access_key_id": self._mask_key_id(key.get("AccessKeyId")),
                            "status": key["Status"],
                            "created_at": key["CreateDate"].isoformat(),
                        }
                        for key in access_keys
                    ],
                })

        return users

    def discover_roles(self):
        roles = []
        paginator = self.iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for role in page.get("Roles", []):
                roles.append({
                    "role_name": role["RoleName"],
                    "arn": role["Arn"],
                    "created_at": role["CreateDate"].isoformat(),
                })
        return roles


if __name__ == "__main__":
    try:
        discovery = IAMDiscovery()
        users = discovery.discover_users()
        roles = discovery.discover_roles()
        print("\nIAM User Discovery Results:")
        print(json.dumps(users, indent=4))
        print("\nIAM Role Discovery Results:")
        print(json.dumps(roles, indent=4))
        print(f"\nTotal IAM Users: {len(users)}")
        print(f"Total IAM Roles: {len(roles)}")
    except (ClientError, BotoCoreError, RuntimeError) as error:
        print("IAM discovery failed:", error)
        raise
