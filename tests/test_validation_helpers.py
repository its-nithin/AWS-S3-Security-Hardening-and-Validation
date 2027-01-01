"""Offline checks of the code that gathers evidence. No AWS access."""

import gzip
import io
import json
from datetime import UTC, datetime, timedelta
from unittest import mock
from urllib.parse import parse_qs, urlparse

import boto3
import pytest
from botocore.exceptions import ClientError

from validation import test_access, trail
from validation.lab import Lab, attempt, redact


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("arn:aws:iam::123456789012:user/jane.doe", "arn:aws:iam::<account>:user/<operator>"),
        (
            "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_1a2b/jane@example.com is not",
            "arn:aws:sts::<account>:assumed-role/<operator> is not",
        ),
        (
            "arn:aws:sts::123456789012:assumed-role/s3lab-hardened-app/validation",
            "arn:aws:sts::<account>:assumed-role/s3lab-hardened-app/validation",
        ),
        (
            "arn:aws:kms:us-east-1:123456789012:key/0a1b2c3d-0000-1111-2222-0a1b2c3d4e5f",
            "arn:aws:kms:us-east-1:<account>:key/<kms-key>",
        ),
        ("s3lab-hardened-data-0a1b2c3d4e5f0a1b2c3d4e5f0a/x", "s3lab-hardened-data-<suffix>/x"),
        (
            "not allowed. Go to https://us-east-1.console.aws.amazon.com/iam/home#/a/b for details",
            "not allowed.",
        ),
        # Joined here so that secret scanners do not mistake a made-up key ID for a real one.
        ("from 203.0.113.9 with " + "ASIA" + "EXAMPLE" * 2 + "00", "from <ip> with <key-id>"),
    ],
)
def test_redact(raw, clean):
    assert redact(raw) == clean


def test_attempt_turns_a_refusal_into_a_result():
    def refuse(**_):
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "no"}, "ResponseMetadata": {"RequestId": "R1"}},
            "Get",
        )

    result = attempt(refuse, Bucket="b")
    assert (result.allowed, result.code, result.request_id) == (False, "AccessDenied", "R1")
    assert not test_access.refused(result, "a different reason")
    assert not test_access.refused(attempt(lambda: {"ResponseMetadata": {}}))


class FakeLab:
    bucket = "example-bucket"
    region = "us-east-1"

    def assume(self, role):
        return boto3.Session("test", "test", "token", region_name=self.region)


def test_signed_link_is_backdated():
    with mock.patch.object(test_access.urllib.request, "urlopen") as urlopen:
        assert test_access.fetch_signed_link(FakeLab(), timedelta(minutes=15)).allowed
    query = parse_qs(urlparse(urlopen.call_args.args[0]).query)
    signed = datetime.strptime(query["X-Amz-Date"][0], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    assert timedelta(minutes=14) < datetime.now(UTC) - signed < timedelta(minutes=16)
    assert query["X-Amz-Expires"] == ["3600"]


def test_signed_link_refusal_is_read_from_the_answer():
    body = b"<Error><Code>AccessDenied</Code><Message>explicit deny</Message></Error>"
    error = test_access.urllib.error.HTTPError("u", 403, "Forbidden", {}, io.BytesIO(body))
    with mock.patch.object(test_access.urllib.request, "urlopen", side_effect=error):
        result = test_access.fetch_signed_link(FakeLab(), timedelta())
    assert test_access.refused(result, "explicit deny")


@pytest.mark.parametrize(
    ("selectors", "expected"),
    [
        ({"EventSelectors": [{"DataResources": []}]}, False),
        ({"EventSelectors": [{"DataResources": [{"Type": "AWS::S3::Object"}]}]}, True),
        (
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "resources.type", "Equals": ["AWS::S3::Object"]}]}
                ]
            },
            True,
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}
                ]
            },
            False,
        ),
    ],
)
def test_logs_object_events(selectors, expected):
    assert trail.logs_object_events(selectors) is expected


EVENT = {
    "eventTime": "2026-12-31T12:00:00Z",
    "eventName": "GetObject",
    "requestID": "R1",
    "sourceIPAddress": "203.0.113.9",
    "requestParameters": {"key": "reports/summary.csv"},
    "userIdentity": {
        "type": "AssumedRole",
        "accountId": "123456789012",
        "sessionContext": {"sessionIssuer": {"userName": "s3lab-hardened-analyst"}},
    },
}


def test_summary_leaves_out_account_details():
    expected = "2026-12-31T12:00:00Z s3lab-hardened-analyst GetObject reports/summary.csv succeeded"
    assert trail.summarize(EVENT) == expected


def test_summary_names_strangers():
    stranger = {"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}
    assert " anonymous GetObject " in trail.summarize({**EVENT, "userIdentity": stranger})


def find(probes: dict, records: list) -> dict:
    key = "AWSLogs/1/CloudTrail/us-east-1/a.json.gz"
    s3 = mock.Mock()
    s3.get_paginator.return_value.paginate.return_value = [{"Contents": [{"Key": key}]}]
    s3.get_object.side_effect = lambda **_: {
        "Body": io.BytesIO(gzip.compress(json.dumps({"Records": records}).encode()))
    }
    lab = mock.Mock(spec=Lab, outputs={"log_bucket": "logs"})
    lab.s3.return_value = s3
    with mock.patch.object(trail.time, "sleep"):
        return trail.find_events(lab, lambda: probes, timeout=0.2)


def test_events_are_matched_by_request_id():
    assert find({"read": "R1"}, [{**EVENT, "requestID": "other"}, EVENT]) == {"read": EVENT}


def test_undelivered_events_are_not_reported():
    assert find({"read": "R9"}, [EVENT]) == {}
