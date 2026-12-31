"""Connects to a deployed stack and makes requests as each of its roles."""

import json
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

import boto3
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parent.parent

# Order matters: ARNs contain account IDs, so names go before numbers.
REDACTIONS = [
    # AWS adds a console link that identifies the exact request.
    (re.compile(r"\s*Go to https://\S+.*", re.DOTALL), ""),
    (re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,}\b"), "<key-id>"),
    (re.compile(r":user/[^\s\"',]+"), ":user/<operator>"),
    (re.compile(r":assumed-role/(?!s3lab-)[^\s\"',]+"), ":assumed-role/<operator>"),
    (re.compile(r":key/[0-9a-f-]{36}"), ":key/<kms-key>"),
    (re.compile(r"\b(s3lab-(?:baseline|hardened-data|hardened-logs))-[0-9a-f]{20,}\b"), r"\1-<suffix>"),
    (re.compile(r"\b\d{12}\b"), "<account>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
]


def redact(text: str) -> str:
    """Remove account details, so that results can go in a public repository."""
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


@dataclass
class Result:
    """What AWS answered. A refusal is a result here, not an exception."""

    allowed: bool
    code: str = ""
    message: str = ""
    request_id: str = ""
    response: dict = field(default_factory=dict)

    def __str__(self) -> str:
        return "Allowed" if self.allowed else f"Refused: {self.code}. {self.message}"


def attempt(call, **kwargs) -> Result:
    try:
        response = call(**kwargs)
    except ClientError as error:
        details = error.response["Error"]
        return Result(
            allowed=False,
            code=details.get("Code", ""),
            message=details.get("Message", ""),
            request_id=error.response["ResponseMetadata"].get("RequestId", ""),
            response=error.response,
        )
    return Result(True, request_id=response["ResponseMetadata"].get("RequestId", ""), response=response)


def terraform_outputs(stack: str) -> dict:
    terraform = shutil.which("terraform")
    if not terraform:
        raise RuntimeError("terraform is not on the PATH")
    done = subprocess.run(
        [terraform, f"-chdir={ROOT / 'terraform' / stack}", "output", "-json"],
        capture_output=True,
        text=True,
        check=True,
    )
    outputs = {name: item["value"] for name, item in json.loads(done.stdout).items()}
    if "data_bucket" not in outputs:
        raise RuntimeError(f"The {stack} stack is not deployed")
    return outputs


class Lab:
    def __init__(self, stack: str):
        self.stack = stack
        self.hardened = stack == "hardened"
        self.outputs = terraform_outputs(stack)
        self.region = self.outputs["region"]
        self.bucket = self.outputs["data_bucket"]
        self.operator = boto3.Session(region_name=self.region)
        self.sessions: dict[str, boto3.Session] = {}

    def assume(self, role: str) -> boto3.Session:
        if role not in self.sessions:
            answer = self.operator.client("sts").assume_role(
                RoleArn=self.outputs["role_arns"][role], RoleSessionName="validation"
            )
            keys = answer["Credentials"]
            self.sessions[role] = boto3.Session(
                keys["AccessKeyId"], keys["SecretAccessKey"], keys["SessionToken"], region_name=self.region
            )
        return self.sessions[role]

    def s3(self, who: str, https: bool = True):
        """An S3 client for operator, anonymous, app, analyst or auditor."""
        config = Config(signature_version="s3v4", retries={"mode": "standard"})
        if who == "anonymous":
            config = Config(signature_version=UNSIGNED)
        session = self.operator if who in ("operator", "anonymous") else self.assume(who)
        scheme = "https" if https else "http"
        return session.client("s3", endpoint_url=f"{scheme}://s3.{self.region}.amazonaws.com", config=config)

    @cached_property
    def bucket_policy(self) -> dict:
        return json.loads(self.s3("operator").get_bucket_policy(Bucket=self.bucket)["Policy"])

    def wait_until_ready(self, timeout: float = 90) -> None:
        """New roles and policies take a while to spread. Wait for the permitted actions to work,
        so that a later refusal means the control worked and not that the role was too new."""
        permitted = [
            ("app", "put_object", {"Key": "uploads/ready.txt", "Body": b"ready"}),
            ("app", "get_object", {"Key": "uploads/ready.txt"}),
            ("analyst", "get_object", {"Key": "reports/summary.csv"}),
            ("auditor", "list_objects_v2", {"Prefix": "reports/"}),
        ]
        deadline = time.monotonic() + timeout
        for role, method, arguments in permitted:
            while True:
                try:
                    getattr(self.s3(role), method)(Bucket=self.bucket, **arguments)
                    break
                except ClientError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(3)
