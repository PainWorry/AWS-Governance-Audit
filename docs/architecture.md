# Architecture

One read-only pipeline, two audit lanes. The diagram follows the code: `runner/scan.py`,
`checks/security/__init__.py` and `checks/cost/checks.py`.

```mermaid
flowchart TB
  A(["Auditor<br/>SSO profile or role, --profile"]):::start --> G["<b>Read-only guard</b><br/>exact allow-list of ~30 read calls<br/>any other call blocked before it is sent"]:::sec
  G --> B{"--role-arn?"}:::loop
  B -->|no| B1["Own credentials<br/>one account"]:::sec
  B -->|yes| B2["<b>STS AssumeRole</b> per account<br/>lazy, 1 h, optional ExternalId<br/>role: inline reads + Deny on data reads"]:::sec
  B1 --> C{{"For each account<br/>global checks once in --home-region<br/>regional checks in --regions or --all-regions"}}:::loop
  B2 --> C
  subgraph SECL["Security lane"]
    direction TB
    S1["<b>IAM</b> · global<br/>root key, root MFA, root use<br/>user MFA, key age 90 d<br/>admin policies: *:* and NotAction"]:::check
    S2["<b>S3 public</b> · global<br/>bucket policy and ACL<br/>effective Block Public Access"]:::check
    S3["<b>CloudTrail</b> · global<br/>multi-region trail logging<br/>all management events, validation"]:::check
    S4["<b>Network and keys</b> · per region<br/>Security Groups open to the internet<br/>Access Analyzer, KMS rotation"]:::check
  end
  subgraph COSTL["Cost lane"]
    direction TB
    K1["<b>Idle and orphaned</b> · per region<br/>stopped EC2 7 d+, unattached EBS<br/>idle Elastic IPs"]:::cost
    K2["<b>Storage</b><br/>old snapshots 90 d+ · per region<br/>S3 without lifecycle · global"]:::cost
    K3["<b>Spend trend</b> · only with --cost-explorer<br/>Cost Explorer month over month<br/>+20% and +1 USD"]:::cost
  end
  C --> SECL
  C --> COSTL
  S1 ~~~ S2
  S2 ~~~ S3
  S3 ~~~ S4
  K1 ~~~ K2
  K2 ~~~ K3
  SECL --> E["<b>Finding record</b><br/>pillar, check, account, region, resource<br/>severity, $/month, evidence"]:::proc
  COSTL --> E
  SECL -.->|AccessDenied, throttling| X["<b>Errors</b><br/>logged per check or resource<br/>the scan goes on"]:::crit
  COSTL -.-> X
  E --> D["Dedupe<br/>global resources seen in many regions"]:::proc
  D --> J[/"findings.json<br/>out/run_id/, git-ignored"/]:::out
  X --> J
  J --> R[/"<b>REPORT.md</b> · report/summarize.py<br/>counts and $/month, incomplete-scan marker<br/>top 5 actions, Security, Cost, could not run"/]:::out
  R --> H(["Human review and ticket<br/>the audit never changes resources"]):::start
  style SECL fill:#0b1224,stroke:#3b82f6,color:#93c5fd
  style COSTL fill:#04140f,stroke:#10b981,color:#6ee7b7
  classDef start fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff,stroke-width:2px
  classDef sec fill:#0c4a6e,stroke:#38bdf8,color:#e0f2fe,stroke-width:2px
  classDef loop fill:#134e4a,stroke:#2dd4bf,color:#ccfbf1,stroke-width:2px
  classDef check fill:#172554,stroke:#60a5fa,color:#dbeafe,stroke-width:2px
  classDef cost fill:#022c22,stroke:#34d399,color:#d1fae5,stroke-width:2px
  classDef proc fill:#312e81,stroke:#a78bfa,color:#ede9fe,stroke-width:2px
  classDef crit fill:#450a0a,stroke:#f87171,color:#fee2e2,stroke-width:2px
  classDef out fill:#1e293b,stroke:#94a3b8,color:#f1f5f9,stroke-width:2px
```

Sample run ([samples/REPORT.md](../samples/REPORT.md), mocked account): 1 Critical, 4 High, 2 Medium, 2 Low,
5 cost findings worth about USD 32.45/month, and 1 check that could not run (moto has no Access Analyzer).

## Report format

| Pillar | Level | Example finding | Action |
|---|---|---|---|
| Security | Critical | Root access key exists; S3 bucket public; SSH open to the internet | Fix immediately |
| Security | High | IAM user without MFA; policy with `*:*`; CloudTrail off | Fix this week |
| Security | Medium | Access key older than 90 days or unused for 90 days | Plan a fix |
| Cost | $ / month | Unattached EBS volume; idle Elastic IP; bucket without lifecycle rule | Review, then remove |

Each report opens with counts per severity and total estimated $/month, then the top 5 actions, then the findings,
then any checks or resources that could not be read (the scan is marked incomplete when there are any).
