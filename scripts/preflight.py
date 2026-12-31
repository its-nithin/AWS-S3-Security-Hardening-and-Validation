"""Checks that this AWS account is suitable for the lab. Changes nothing.

uv run python -m scripts.preflight
"""

import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from validation.lab import redact

REGION = "us-east-1"


def problems(session: boto3.Session) -> list[str]:
    found = []
    identity = session.client("sts").get_caller_identity()
    print("Signed in as:", redact(identity["Arn"]))
    if identity["Arn"].endswith(":root"):
        found.append("You are the root user. Sign in as an administrator instead: root cannot assume roles.")

    try:
        settings = session.client("s3control").get_public_access_block(AccountId=identity["Account"])
        enabled = [k for k, v in settings["PublicAccessBlockConfiguration"].items() if v]
    except ClientError as error:
        if error.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        enabled = []
    print("Account-wide Block Public Access settings that are on:", ", ".join(enabled) or "none")
    if enabled:
        found.append(
            "Account-wide Block Public Access is on, so the baseline bucket cannot be made public. "
            "Turning it off affects every bucket in the account. Use an empty account instead."
        )

    trails = session.client("cloudtrail").describe_trails()["trailList"]
    print("Existing CloudTrail trails:", len(trails))
    if trails:
        print("  The lab's trail will be an extra copy, and AWS charges for extra copies of account events.")
    print("Existing buckets:", len(session.client("s3").list_buckets()["Buckets"]))
    return found


def main() -> int:
    try:
        found = problems(boto3.Session(region_name=REGION))
    except (BotoCoreError, ClientError) as error:
        print("Could not check the account:", redact(str(error)))
        return 1
    for problem in found:
        print("Problem:", problem)
    print("Not ready." if found else "Ready.")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
