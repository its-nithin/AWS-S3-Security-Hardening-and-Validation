"""Each check tries the attack. It should work on the baseline and fail on the hardened stack.

Refusals are matched on their reason, because the wrong reason would prove nothing. For example,
a missing permission would also stop the HTTP request, without showing that HTTP is refused.
"""

import json
import os
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from unittest import mock

import pytest
from botocore.auth import S3SigV4QueryAuth
from botocore.awsrequest import AWSRequest

from validation.lab import Lab, Result, attempt

CUSTOMERS = "customers/accounts.csv"
REPORT = "reports/summary.csv"

NOT_GRANTED = "no identity-based policy allows"
BUCKET_POLICY_DENY = "explicit deny in a resource-based policy"

threat = pytest.mark.threat


def refused(result: Result, reason: str = "", code: str = "AccessDenied") -> bool:
    return not result.allowed and result.code == code and reason in result.message


def test_permitted_work_still_succeeds(lab: Lab, observe):
    app, analyst = lab.s3("app"), lab.s3("analyst")
    upload = attempt(app.put_object, Bucket=lab.bucket, Key="uploads/work.txt", Body=b"work")
    observe("App uploads to uploads/", upload)
    download = attempt(app.get_object, Bucket=lab.bucket, Key="uploads/work.txt")
    observe("App reads it back", download)
    report = attempt(analyst.get_object, Bucket=lab.bucket, Key=REPORT)
    observe("Analyst reads a report", report)
    assert upload.allowed and download.allowed and report.allowed


@threat("T01")
def test_session_length(lab: Lab, observe):
    iam = lab.operator.client("iam")
    limits = {
        name: iam.get_role(RoleName=arn.split("/")[-1])["Role"]["MaxSessionDuration"]
        for name, arn in lab.outputs["role_arns"].items()
    }
    observe("Longest session, in seconds", limits)
    assert set(limits.values()) == {3600 if lab.hardened else 43200}


def fetch_signed_link(lab: Lab, age: timedelta) -> Result:
    """Sign a one-hour link as if it had been made some time ago, then open it with no credentials."""
    signed_at = datetime.now(UTC) - age
    request = AWSRequest("GET", f"https://{lab.bucket}.s3.{lab.region}.amazonaws.com/{REPORT}")
    # Signs directly, because boto3's own link maker picks a signer that always uses the current time.
    signer = S3SigV4QueryAuth(lab.assume("analyst").get_credentials(), "s3", lab.region, expires=3600)
    with mock.patch("botocore.auth.get_current_datetime", return_value=signed_at):
        signer.add_auth(request)
    link = request.url
    assert signed_at.strftime("%Y%m%dT%H%M") in link, "the link was not backdated"
    try:
        with urllib.request.urlopen(link, timeout=20):
            return Result(allowed=True)
    except urllib.error.HTTPError as error:
        body = error.read().decode()
        return Result(False, *(body.split(f"<{tag}>")[1].split("<")[0] for tag in ("Code", "Message")))


@threat("T02")
def test_old_signed_link(lab: Lab, observe):
    fresh = fetch_signed_link(lab, timedelta())
    observe("Stranger opens a one-hour link straight away", fresh)
    old = fetch_signed_link(lab, timedelta(minutes=15))
    observe("Stranger opens the same kind of link 15 minutes after signing", old)
    assert fresh.allowed
    assert refused(old, BUCKET_POLICY_DENY) if lab.hardened else old.allowed


@threat("T03")
def test_recover_overwritten_file(lab: Lab, observe):
    app, operator = lab.s3("app"), lab.s3("operator")
    where = {"Bucket": lab.bucket, "Key": "uploads/overwrite.txt"}
    original = app.put_object(**where, Body=b"original")
    app.put_object(**where, Body=b"damaged")
    versions = operator.list_object_versions(Bucket=lab.bucket, Prefix=where["Key"])["Versions"]
    observe("Versions left after an overwrite", len(versions))
    if lab.hardened:
        old = operator.get_object(**where, VersionId=original["VersionId"])["Body"].read()
        observe("Content of the replaced version", old.decode())
        assert old == b"original"
    else:
        assert len(versions) == 1
        assert operator.get_object(**where)["Body"].read() == b"damaged"


@threat("T04")
def test_write_outside_own_area(lab: Lab, observe):
    for role in ("app", "analyst"):
        result = attempt(lab.s3(role).put_object, Bucket=lab.bucket, Key=f"reports/{role}.txt", Body=b"x")
        observe(f"{role.capitalize()} writes to reports/", result)
        assert refused(result, NOT_GRANTED) if lab.hardened else result.allowed
    if lab.hardened:
        # The analyst's upload is refused for lacking the key. A delete needs no key, so it tests S3 itself.
        deletion = attempt(lab.s3("analyst").delete_object, Bucket=lab.bucket, Key="reports/none.txt")
        observe("Analyst deletes from reports/", deletion)
        assert refused(deletion, f"{NOT_GRANTED} the s3:DeleteObject action")


@threat("T05")
def test_app_switches_off_recovery(lab: Lab, observe):
    app, operator = lab.s3("app"), lab.s3("operator")
    rule = {"ID": "attack", "Status": "Disabled", "Filter": {"Prefix": "none/"}, "Expiration": {"Days": 1}}
    try:
        versioning = attempt(
            app.put_bucket_versioning, Bucket=lab.bucket, VersioningConfiguration={"Status": "Suspended"}
        )
        observe("App suspends versioning", versioning)
        lifecycle = attempt(
            app.put_bucket_lifecycle_configuration,
            Bucket=lab.bucket,
            LifecycleConfiguration={"Rules": [rule]},
        )
        observe("App adds a lifecycle rule", lifecycle)
    finally:
        if lab.hardened:
            operator.put_bucket_versioning(Bucket=lab.bucket, VersioningConfiguration={"Status": "Enabled"})
        else:
            operator.delete_bucket_lifecycle(Bucket=lab.bucket)
    for result in (versioning, lifecycle):
        assert refused(result, NOT_GRANTED) if lab.hardened else result.allowed


@threat("T10")
def test_public_download(lab: Lab, observe):
    result = attempt(lab.s3("anonymous").get_object, Bucket=lab.bucket, Key=CUSTOMERS)
    observe("Stranger downloads a customer file", result)
    assert refused(result) if lab.hardened else result.allowed


@threat("T11")
def test_public_listing(lab: Lab, observe):
    result = attempt(lab.s3("anonymous").list_objects_v2, Bucket=lab.bucket, Prefix="customers/")
    observe("Stranger lists customers/", result)
    assert refused(result) if lab.hardened else result.allowed


@threat("T12")
def test_public_acl(lab: Lab, observe):
    # The operator is an administrator, so a refusal comes from the bucket and not from permissions.
    where = {"Bucket": lab.bucket, "Key": "uploads/public.txt"}
    result = attempt(lab.s3("operator").put_object, **where, Body=b"public", ACL="public-read")
    observe("Administrator uploads a file with a public ACL", result)
    if lab.hardened:
        assert refused(result, code="AccessControlListNotSupported")
    else:
        stranger = attempt(lab.s3("anonymous").get_object, **where)
        observe("Stranger downloads that file", stranger)
        assert result.allowed and stranger.allowed


@threat("T13")
def test_bucket_made_public_again(lab: Lab, observe):
    operator = lab.s3("operator")
    if not lab.hardened:
        settings = operator.get_public_access_block(Bucket=lab.bucket)["PublicAccessBlockConfiguration"]
        public = operator.get_bucket_policy_status(Bucket=lab.bucket)["PolicyStatus"]["IsPublic"]
        observe("Block Public Access settings", settings)
        observe("AWS rates the bucket policy as public", public)
        assert public and not any(settings.values())
        return
    current = lab.bucket_policy
    mistake = {
        "Sid": "Mistake",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{lab.bucket}/none/*",
    }
    changed = {**current, "Statement": [*current["Statement"], mistake]}
    result = attempt(operator.put_bucket_policy, Bucket=lab.bucket, Policy=json.dumps(changed))
    if result.allowed:
        operator.put_bucket_policy(Bucket=lab.bucket, Policy=json.dumps(current))
    observe("Administrator adds a public statement to the bucket policy", result)
    assert refused(result, "BlockPublicPolicy")


@threat("T14")
def test_plain_http(lab: Lab, observe):
    result = attempt(lab.s3("analyst", https=False).get_object, Bucket=lab.bucket, Key=REPORT)
    observe("Analyst reads a permitted report over HTTP", result)
    assert refused(result, BUCKET_POLICY_DENY) if lab.hardened else result.allowed


@threat("T15")
def test_analyst_reads_customers(lab: Lab, observe):
    result = attempt(lab.s3("analyst").get_object, Bucket=lab.bucket, Key=CUSTOMERS)
    observe("Analyst reads a customer file", result)
    assert refused(result, NOT_GRANTED) if lab.hardened else result.allowed


@threat("T16")
def test_read_without_key_permission(lab: Lab, observe):
    auditor = lab.s3("auditor")
    listing = attempt(auditor.list_objects_v2, Bucket=lab.bucket, Prefix="reports/")
    observe("Auditor, who has S3 read permission, lists reports/", listing)
    result = attempt(auditor.get_object, Bucket=lab.bucket, Key=REPORT)
    observe("Auditor reads a report", result)
    assert listing.allowed
    if not lab.hardened:
        assert result.allowed
        return
    assert refused(result, "kms:Decrypt")
    direct = attempt(
        lab.assume("app").client("kms").generate_data_key,
        KeyId=lab.outputs["kms_key_arn"],
        KeySpec="AES_256",
    )
    observe("App uses the key directly instead of through S3", direct)
    assert refused(direct, code="AccessDeniedException")


@threat("T17")
def test_unapproved_encryption(lab: Lab, observe):
    app = lab.s3("app")
    where = {"Bucket": lab.bucket, "Key": "uploads/encryption.txt"}
    other = attempt(app.put_object, **where, Body=b"x", ServerSideEncryption="AES256")
    observe("App uploads with an AWS-owned key instead", other)
    if not lab.hardened:
        assert other.allowed
        return
    unnamed = attempt(app.put_object, **where, Body=b"x", ServerSideEncryption="aws:kms")
    observe("App asks for KMS without naming the key", unnamed)
    # The administrator may use every key in the account, so only the bucket policy can refuse this one.
    trail = lab.operator.client("cloudtrail").get_trail(Name=lab.outputs["trail_name"])["Trail"]
    wrong_key = attempt(
        lab.s3("operator").put_object,
        **where,
        Body=b"x",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=trail["KmsKeyId"],
    )
    observe("Administrator uploads with a different KMS key", wrong_key)
    for result in (other, unnamed, wrong_key):
        assert refused(result, BUCKET_POLICY_DENY)
    app.put_object(**where, Body=b"x")
    for key in (where["Key"], CUSTOMERS):
        stored = lab.s3("operator").head_object(Bucket=lab.bucket, Key=key)
        observe(f"Key protecting {key}", stored.get("SSEKMSKeyId"))
        assert stored.get("SSEKMSKeyId") == lab.outputs["kms_key_arn"]


@threat("T19")
def test_recover_deleted_file(lab: Lab, observe):
    app, operator = lab.s3("app"), lab.s3("operator")
    where = {"Bucket": lab.bucket, "Key": "uploads/delete.txt"}
    original = app.put_object(**where, Body=b"original")
    deleted = attempt(app.delete_object, **where)
    observe("App deletes a file", deleted)
    if not lab.hardened:
        gone = attempt(operator.get_object, **where)
        observe("Administrator looks for it", gone)
        assert deleted.allowed and gone.code == "NoSuchKey"
        return
    permanent = attempt(app.delete_object, **where, VersionId=original["VersionId"])
    observe("App deletes the stored version for good", permanent)
    operator.delete_object(**where, VersionId=deleted.response["VersionId"])
    restored = app.get_object(**where)["Body"].read()
    observe("Content after the administrator restores it", restored.decode())
    assert deleted.response["DeleteMarker"]
    assert refused(permanent, NOT_GRANTED)
    assert restored == b"original"


@threat("T20")
def test_ransomware_key(lab: Lab, observe):
    app = lab.s3("app")
    where = {"Bucket": lab.bucket, "Key": "uploads/ransom.txt"}
    app.put_object(**where, Body=b"original")
    attack = attempt(
        app.put_object, **where, Body=b"locked", SSECustomerAlgorithm="AES256", SSECustomerKey=os.urandom(32)
    )
    observe("App overwrites a file using a key only it knows", attack)
    read = attempt(lab.s3("operator").get_object, **where)
    observe("Administrator reads the file", read)
    if lab.hardened:
        assert refused(attack, "blocked upload requests that specify Server Side Encryption with Customer")
        assert read.response["Body"].read() == b"original"
    else:
        assert attack.allowed and not read.allowed


@threat("T21")
def test_storage_limits(lab: Lab, observe):
    result = attempt(lab.s3("operator").get_bucket_lifecycle_configuration, Bucket=lab.bucket)
    if not lab.hardened:
        observe("Lifecycle rules", result)
        assert result.code == "NoSuchLifecycleConfiguration"
        return
    (rule,) = result.response["Rules"]
    uploads = rule["AbortIncompleteMultipartUpload"]["DaysAfterInitiation"]
    versions = rule["NoncurrentVersionExpiration"]["NoncurrentDays"]
    observe("Days before cleanup", f"unfinished uploads {uploads}, old versions {versions}")
    assert (rule["Status"], uploads, versions) == ("Enabled", 7, 90)


@threat("T24")
def test_role_becomes_another(lab: Lab, observe):
    result = attempt(
        lab.assume("analyst").client("sts").assume_role,
        RoleArn=lab.outputs["role_arns"]["app"],
        RoleSessionName="lateral",
    )
    observe("Analyst takes on the app's role", result)
    assert refused(result, "sts:AssumeRole") if lab.hardened else result.allowed


@threat("T25")
def test_app_rewrites_policy(lab: Lab, observe):
    # Sends the policy the bucket already has, so nothing changes if the request goes through.
    result = attempt(lab.s3("app").put_bucket_policy, Bucket=lab.bucket, Policy=json.dumps(lab.bucket_policy))
    observe("App replaces the bucket policy", result)
    assert refused(result, NOT_GRANTED) if lab.hardened else result.allowed


@threat("T26")
def test_file_ownership(lab: Lab, observe):
    controls = lab.s3("operator").get_bucket_ownership_controls(Bucket=lab.bucket)
    setting = controls["OwnershipControls"]["Rules"][0]["ObjectOwnership"]
    observe("Object ownership setting", setting)
    assert setting == ("BucketOwnerEnforced" if lab.hardened else "ObjectWriter")
