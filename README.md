# AWS S3 security hardening and validation

A deliberately insecure S3 bucket, a threat model of what could go wrong with it, a hardened version, and tests
that run the same attacks against both.

| Step | What it is |
|---|---|
| [Threat model](docs/threat-model.md) | 26 threats, sorted with STRIDE. 22 are addressed and 4 are listed as open |
| [Insecure setup](terraform/baseline/) | Public files, broad permissions, no versioning, no logging |
| [Hardened setup](terraform/hardened/) | Block Public Access, least-privilege roles, SSE-KMS, versioning, CloudTrail |
| [Evidence](docs/evidence.md) | What AWS answered to each attack, before and after |
| [CloudTrail images](docs/screenshots/) | Trail settings and recorded requests, made from AWS command-line data |
| [Control mapping](docs/control-mapping.md) | NIST CSF 2.0 and CIS AWS Foundations Benchmark v5.0.0 |
| [Walkthrough](docs/walkthrough.md) | Why each choice was made, and what the project does not cover |

## Result

Run on a real AWS account on December 31, 2026. All 22 addressed threats were confirmed both ways: the attack or gap was
real on the insecure setup, and the control worked on the hardened one. Normal work by the app and the analyst succeeded on both.

| | Checks passed | What it shows |
|---|---|---|
| Insecure | 23 of 23 | Every weakness is real |
| Hardened | 23 of 23 | Every tested control works, and reads, writes, deletes and refused requests are in the CloudTrail logs |

The 4 open threats are malware in uploads, a permitted user copying data out, a compromised administrator, and a Region
outage.

## What changes

| | Insecure | Hardened |
|---|---|---|
| Public access | Anyone can list and download customer files | Refused, and a public policy cannot be added back |
| App role | Anything on the bucket | Read, write and delete in `uploads/` only |
| Analyst role | Anything on the bucket | Read `reports/` only |
| Encryption | Key managed by AWS, or any key the uploader picks | One customer-managed key, usable only through S3 |
| Overwritten or deleted files | Gone | Recoverable for 90 days |
| HTTP | Accepted | Refused |
| Record of who read or changed a file | None | CloudTrail, delivered to a separate locked-down bucket |

AWS now blocks public access, disables ACLs and encrypts objects by default on new buckets. The insecure setup turns the
first two off on purpose. It recreates what is still found in older buckets and in ones where someone
switched the protections off.

## Check it without an AWS account

Needs [uv](https://docs.astral.sh/uv/) and [Terraform](https://developer.hashicorp.com/terraform/install).

```sh
uv run pytest
terraform -chdir=terraform/hardened init
terraform -chdir=terraform/hardened test
```

These check the design and the test code. They don't show that AWS enforces anything. The live run does that.

## Run it against AWS

> [!WARNING]
> The insecure setup really is public. Use an AWS account with nothing else in it, and remove the setup straight after
> the checks. It holds made-up data only.

You need AWS CLI 2.32 or newer and an administrator who is not the root user. An IAM user also needs the
`SignInLocalDevelopmentAccess` policy for `aws login`.

```sh
aws login                                   # short-lived credentials, no access keys
uv run python -m scripts.preflight          # is this account suitable? Changes nothing

terraform -chdir=terraform/baseline init
terraform -chdir=terraform/baseline apply
uv run pytest validation --stack baseline
terraform -chdir=terraform/baseline destroy

terraform -chdir=terraform/hardened init
terraform -chdir=terraform/hardened apply
uv run pytest validation --stack hardened   # 5 to 20 minutes, waiting for CloudTrail
uv run python -m scripts.render_docs        # updates docs/evidence.md

terraform -chdir=terraform/hardened destroy
```

After the last step, the two KMS keys stay in "pending deletion" for 7 days. AWS does not allow less, and does not
charge for keys in that state.

## Where things are

| Path | What it is |
|---|---|
| `threats.yaml` | The threat model. The docs are built from it |
| `terraform/` | The two setups and the made-up data |
| `validation/` | The live attacks and checks |
| `tests/` | Offline tests of the threat model and the evidence code |
| `scripts/` | Account check and docs generator |
| `results/` | Saved answers from the live runs, with account details removed |
