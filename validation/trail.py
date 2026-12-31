"""Finds specific requests in the CloudTrail logs delivered to the log bucket."""

import gzip
import json
import time

from validation.lab import Lab


def logs_object_events(selectors: dict) -> bool:
    """Whether a trail's settings include any S3 object requests."""
    for selector in selectors.get("AdvancedEventSelectors", []):
        for rule in selector["FieldSelectors"]:
            if rule["Field"] == "resources.type" and "AWS::S3::Object" in rule.get("Equals", []):
                return True
    return any(
        resource["Type"] == "AWS::S3::Object"
        for selector in selectors.get("EventSelectors", [])
        for resource in selector.get("DataResources", [])
    )


def summarize(event: dict) -> str:
    """One line with who, what and the outcome. Leaves out the IP address, account and key IDs."""
    identity = event.get("userIdentity", {})
    issuer = identity.get("sessionContext", {}).get("sessionIssuer", {}).get("userName")
    if identity.get("accountId") == "anonymous":
        who = "anonymous"
    elif issuer and issuer.startswith("s3lab-"):
        who = issuer
    else:
        who = identity.get("type", "unknown")
    key = (event.get("requestParameters") or {}).get("key", "")
    outcome = event.get("errorCode", "succeeded")
    return " ".join(part for part in (event["eventTime"], who, event["eventName"], key, outcome) if part)


def find_events(lab: Lab, send_probes, timeout: float = 1200, resend: float = 120) -> dict[str, dict]:
    """Send probe requests, then read delivered logs until every kind has turned up.

    CloudTrail delivers in about 5 minutes on average, with no guarantee. A new trail can also miss the
    first few requests, so the probes are repeated. Matching is on the request ID that S3 returned.
    """
    s3 = lab.s3("operator")
    bucket = lab.outputs["log_bucket"]
    labels: dict[str, str] = {}
    found: dict[str, dict] = {}
    read: set[str] = set()
    wanted: set[str] = set()
    started = time.monotonic()
    last_sent = float("-inf")
    while time.monotonic() - started < timeout:
        if time.monotonic() - last_sent >= resend:
            probes = send_probes()
            wanted = set(probes)
            labels.update({request_id: label for label, request_id in probes.items()})
            last_sent = time.monotonic()
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="AWSLogs/"):
            for item in page.get("Contents", []):
                key = item["Key"]
                if key in read or "/CloudTrail/" not in key or not key.endswith(".json.gz"):
                    continue
                read.add(key)
                body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
                for event in json.loads(gzip.decompress(body))["Records"]:
                    label = labels.get(event.get("requestID", ""))
                    if label:
                        found.setdefault(label, event)
        if wanted <= set(found):
            break
        time.sleep(20)
    return found
