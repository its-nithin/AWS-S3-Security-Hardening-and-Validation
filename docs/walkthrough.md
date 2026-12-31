# Walkthrough

## The scenario

A small company keeps three kinds of files in one bucket: `customers/`, `reports/` and `uploads/`. An app
stores uploads, an analyst reads reports, and an auditor checks which files exist. All the data is made up.

In the insecure setup, someone opened the bucket to share a file and gave every role full access to
save time.

## How the threats were found

1. List who can reach the bucket: strangers, the three roles, an administrator, and anyone on the network path.
2. For each one, go through the six STRIDE categories and ask what the current settings allow.
3. Merge duplicates. Two threats count as one when the same person could use the same weakness for the same result.
4. Write down a control for each, and a live check. Where there is no control, mark the threat as open.

The scope is one bucket and the roles that use it. That is what the count of 26 covers.

## Why the controls look like this

**Several layers stop public access.** The hardened bucket has no public policy, Block Public Access rejects a new one, and
ACLs are disabled. A refused download alone would not show which layer worked, so the checks test them separately. For
example, an administrator tries to add a public policy and AWS has to name `BlockPublicPolicy` as the reason.

**A customer-managed key adds a second permission.** S3 encrypts everything by default, so "it was unencrypted" would be
wrong. The gap is that with the default key, permission to read the file is all it takes. With a customer-managed key, a role
also needs permission to use the key. The auditor shows this: it has S3 read permission in both setups, but can read
the contents only in the insecure one.

**The bucket policy only refuses.** Access is granted in the role policies. The bucket policy holds rules that apply to
everyone, including administrators: no HTTP, no old signatures, no other encryption.

**`Null` checks in the encryption rules.** In a Deny statement, `StringNotEquals` also matches when the header is
missing. Without the `Null` check, the policy would refuse normal uploads that rely on the bucket's default encryption.

**Versioning is only as strong as the permissions around it.** An attacker who can delete old versions or switch versioning
off gets around it. The app can delete a file, which is reversible, but has no `s3:DeleteObjectVersion` or
`s3:PutBucketVersioning`.

**Logs live somewhere else.** They go to a separate bucket with a separate key that no workload role can use. Log file
validation makes later changes to the files detectable.

**Two setups instead of one with a switch.** Each can be read on its own, and the public bucket exists only for the few
minutes its checks need.

## How the checks avoid false passes

- Every attack must first succeed on the insecure setup. Otherwise a refusal could just mean the attack was broken.
- Permitted work is tested too. A bucket that refuses everyone would pass every attack check.
- Refusals are matched on the reason AWS gives, wherever it gives one.
- CloudTrail records are matched on the request ID that S3 returned for that exact request.

The first live run showed why the reason matters. The analyst's upload to `reports/` was refused as expected, but AWS's
answer named the missing key permission, not the missing S3 permission. The refusal said nothing about S3, so the
check now also tries a delete, which needs no key.

## What this does not cover

- **Four threats are open:** malware in uploads (T06), a permitted user copying data out (T18), a compromised administrator
  (T22) and a Region outage (T23). The [threat model](threat-model.md) says what each would take.
- **Logging is not alerting.** CloudTrail records events, but nothing here watches for them. That is why the control
  mapping claims the NIST logging outcome (PR.PS-04) and not the monitoring ones (DE.CM).
- **One backup rule was not tested by itself.** Customer-provided keys (T20) are blocked in two places. AWS checks the
  bucket's encryption setting first, so the matching bucket policy rule was never reached.
- **Log file validation is switched on, but its result is not checked here.** `aws cloudtrail validate-logs` does that once
  the first hourly digest file exists.
- **Some checks read a setting instead of attacking it:** session length (T01), storage limits (T21) and file ownership (T26).
- **The administrator is trusted.** They can change any of these controls.
- **It is a lab.** Both setups allow Terraform to delete the buckets with their contents, and the keys have the
  shortest deletion window. Real data needs `force_destroy = false` and a 30-day window.
