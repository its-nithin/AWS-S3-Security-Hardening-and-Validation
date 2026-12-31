"""Checks that requests leave a record. On the hardened stack this waits for CloudTrail to deliver
its logs, which can take up to 20 minutes."""

import json

import pytest

from validation.lab import Lab, attempt
from validation.trail import find_events, logs_object_events, summarize

threat = pytest.mark.threat


@pytest.fixture(scope="module")
def trails(lab: Lab) -> dict[str, dict]:
    client = lab.operator.client("cloudtrail")
    return {
        trail["Name"]: client.get_event_selectors(TrailName=trail["TrailARN"])
        for trail in client.describe_trails()["trailList"]
    }


@pytest.fixture(scope="module")
def recorded(lab: Lab) -> dict[str, dict]:
    if not lab.hardened:
        return {}
    app, analyst = lab.s3("app"), lab.s3("analyst")
    stranger = lab.s3("anonymous")
    where = {"Bucket": lab.bucket, "Key": "uploads/logged.txt"}
    policy = json.dumps(lab.bucket_policy)

    def send() -> dict[str, str]:
        results = {
            "read": attempt(analyst.get_object, Bucket=lab.bucket, Key="reports/summary.csv"),
            "refused read": attempt(stranger.get_object, Bucket=lab.bucket, Key="customers/accounts.csv"),
            "write": attempt(app.put_object, **where, Body=b"logged"),
            "delete": attempt(app.delete_object, **where),
            "refused policy change": attempt(app.put_bucket_policy, Bucket=lab.bucket, Policy=policy),
        }
        return {label: result.request_id for label, result in results.items()}

    return find_events(lab, send)


def check_events(recorded: dict, observe, expected: dict[str, tuple[str, str]]) -> None:
    for label, (name, error) in expected.items():
        event = recorded.get(label)
        observe(f"CloudTrail record of the {label}", summarize(event) if event else "Not delivered in time")
        assert event and event["eventName"] == name and event.get("errorCode", "") == error


def check_baseline(trails: dict, observe) -> None:
    logging = [name for name, selectors in trails.items() if logs_object_events(selectors)]
    if logging:
        pytest.skip("This account already has a trail that logs S3 objects")
    observe("Trails that record object requests", 0)


@threat("T07")
def test_reads_are_recorded(lab: Lab, trails, recorded, observe):
    if not lab.hardened:
        return check_baseline(trails, observe)
    check_events(
        recorded, observe, {"read": ("GetObject", ""), "refused read": ("GetObject", "AccessDenied")}
    )


@threat("T08")
def test_changes_are_recorded(lab: Lab, trails, recorded, observe):
    if not lab.hardened:
        return check_baseline(trails, observe)
    check_events(recorded, observe, {"write": ("PutObject", ""), "delete": ("DeleteObject", "")})


@threat("T09")
def test_settings_changes_are_recorded(lab: Lab, trails, recorded, observe):
    if not lab.hardened:
        if trails:
            pytest.skip("This account already has a trail of its own")
        observe("Trails in the account", 0)
        return
    check_events(recorded, observe, {"refused policy change": ("PutBucketPolicy", "AccessDenied")})
    client = lab.operator.client("cloudtrail")
    trail = client.get_trail(Name=lab.outputs["trail_name"])["Trail"]
    settings = {name: trail[name] for name in ("IsMultiRegionTrail", "LogFileValidationEnabled")}
    observe("Trail settings", settings)
    assert all(settings.values()) and trail["KmsKeyId"]
    log_bucket = lab.outputs["log_bucket"]
    for role in ("app", "analyst", "auditor"):
        listing = attempt(lab.s3(role).list_objects_v2, Bucket=log_bucket)
        forged = attempt(lab.s3(role).put_object, Bucket=log_bucket, Key="AWSLogs/forged.json", Body=b"{}")
        observe(f"{role.capitalize()} lists the logs", listing)
        observe(f"{role.capitalize()} writes a forged log", forged)
        # Writing is refused for lacking the key. A delete needs no key, so it tests S3 itself.
        deletion = attempt(lab.s3(role).delete_object, Bucket=log_bucket, Key="AWSLogs/none.json")
        observe(f"{role.capitalize()} deletes a log", deletion)
        assert listing.code == forged.code == deletion.code == "AccessDenied"
        assert "no identity-based policy allows the s3:DeleteObject action" in deletion.message
