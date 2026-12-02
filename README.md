# AWS Governance Audit (Security + Cost)

A read-only AWS audit with one shared pipeline and two lanes: **cost** and **security**.
It scans only inside AWS, never modifies or deletes a resource, and needs no Git repository at run time.

> **Status: design draft, in progress.** The cost lane is being written first. The security lane follows.
> Nothing here reports real results yet.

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

| Lane | Checks | Output | Status |
|---|---|---|---|
| **Cost** | idle and orphaned resources (stopped EC2, unattached EBS, idle Elastic IPs), storage (S3 without lifecycle rules, old snapshots), spend trend (Cost Explorer, month over month) | estimated $/month per finding, recommendation only | in progress |
| **Security** | IAM (users, keys, MFA, policies, root activity), exposure (Access Analyzer, public S3, open Security Groups, KMS), logging (CloudTrail) | severity: Critical, High, Medium, Low | planned |

## Design rules

- **Read-only by design.** The audit role can only read, so a write attempt fails.
- **No long-lived keys.** Temporary STS credentials per account.
- **No secrets in output.** Reports hold resource IDs and evidence, never key values.
- **Noise control.** Accepted findings become exceptions with an owner and an expiry date.
- **Known limit.** A point-in-time scan, not continuous monitoring.

## Folder structure

```text
aws-governance-audit/
├── README.md
├── docs/
│   └── architecture.md     # workflow diagram
├── roles/                  # read-only audit role (Terraform), to be added
├── checks/
│   └── cost/               # cost lane (in progress)
│       └── README.md
├── runner/                 # loops accounts x regions, assumes role (planned)
├── report/                 # one report, two sections (planned)
└── samples/                # sanitized example output (planned)
```

The security lane will be added under `checks/security/`.
