# AWS Governance Audit (Security + Cost)

A read-only AWS audit with one shared pipeline and two lanes: **cost** and **security**.
It scans only inside AWS, never modifies or deletes a resource, and needs no Git repository at run time.

## Why this exists

Cost waste and security gaps often come from the same cause: resources nobody owns any more
(stopped servers, unattached volumes, idle addresses, forgotten keys). One audit that finds both
gives a single, ranked list to act on.

## How it works

See [docs/architecture.md](docs/architecture.md) for the diagram.

1. Assume a read-only audit role in each target account (temporary STS credentials, no long-lived keys).
2. Loop over accounts and regions and run the read-only checks.
3. Normalize every finding into one record: pillar, account, region, resource, check, severity or $/month, evidence.
4. Rank: security by severity, cost by estimated $/month.
5. Write one report (JSON + Markdown) with a Security section and a Cost section.
6. A person reviews and decides. The audit never applies a fix.

## Lanes

| Lane | Checks | Output |
|---|---|---|
| **Cost** | idle and orphaned resources (stopped EC2, unattached EBS, idle Elastic IPs), storage (S3 without lifecycle rules, old snapshots), spend trend (Cost Explorer, month over month) | estimated $/month per finding, recommendation only |
| **Security** | IAM (users, keys, MFA, policies, root activity), exposure (Access Analyzer, public S3, open Security Groups, KMS), logging (CloudTrail) | severity: Critical, High, Medium, Low |

## Design rules

- **Read-only by design.** The code calls only an exact allow-list of read operations. The audit role grants only those reads.
- **No long-lived keys.** Start from an SSO profile or a role, then use temporary STS credentials per account.
- **No secrets in output.** Reports hold resource IDs and evidence, never key values.
- **Partial access is visible.** A resource the audit cannot read is listed in the report, and the check goes on with the rest.
- **Known limits.** A point-in-time scan, not continuous monitoring. Accepted findings (exceptions with an owner and expiry) are planned, not built.

## Folder structure

```text
aws-governance-audit/
├── README.md
├── docs/
│   └── architecture.md     # workflow diagram
├── roles/                  # read-only audit role (Terraform)
├── checks/
│   ├── common.py           # finding record + read-only guard
│   ├── cost/               # cost lane
│   └── security/           # security lane (iam, exposure, trail)
├── runner/scan.py          # loops accounts x regions, assumes role
├── report/summarize.py     # one report, two sections
├── samples/                # example output from a mocked account
└── tests/                  # offline tests with moto
```

## Quick start

Python 3.10+ and credentials for the account to scan.

```bash
pip install -e ".[dev]"
python -m pytest                      # offline, uses moto, no AWS calls

# scan the current credentials' account (read-only)
python -m runner.scan --regions ap-southeast-1
python -m report.summarize out/<run_id>/findings.json

# or deploy the least-privilege role, then scan through it
cd roles && terraform init && terraform apply    # needs terraform.tfvars, see the .example file
python -m runner.scan --role-arn <role_arn> --all-regions --cost-explorer
```

Useful flags: `--lanes cost` or `--lanes security`, `--profile`, `--external-id`, `--out`.
`--cost-explorer` adds the month-over-month check; Cost Explorer bills USD 0.01 per request.
Output goes to `out/`, which git ignores. Keep real findings there, so they are never committed.

### Safety layers

1. **The code** (`checks/common.py`) blocks every API call that is not on an exact allow-list of
   about 30 read operations, before the request leaves the machine. A test proves a write and a data read are blocked.
2. **The role** (`roles/`) grants only the IAM actions behind that allow-list, plus an explicit Deny on data reads
   (`s3:GetObject*`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, and others).

The first Quick Start scan uses your own credentials, which may be admin. Then only layer 1 protects you.
Scan through the role (`--role-arn`) to get both layers.

### Deploying the role

For one personal account, local `terraform apply` is fine. To remove the role:
`terraform -chdir=roles destroy` (it deletes only the role and its inline policy).
For an organization, deploy the role from a CI pipeline that uses OIDC (no stored keys) with remote state,
or as a StackSet, so the role itself is reviewed and audited like any other change.
Use an SSO user or a role as `auditor_principal_arn`, not an IAM user with access keys,
and set `external_id` when someone outside the account runs the audit.

See [checks/cost/README.md](checks/cost/README.md) and [checks/security/README.md](checks/security/README.md) for each check.
A full example report is in [samples/REPORT.md](samples/REPORT.md).
