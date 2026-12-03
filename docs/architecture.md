# Architecture

One read-only pipeline, two audit lanes.

```mermaid
flowchart TB
  A(["Auditor<br/>read-only session"]) --> B["AWS STS<br/>AssumeRole read-only audit role<br/>one role per account"]
  B --> C{{"Loop<br/>accounts x regions"}}
  subgraph SECL["Security lane"]
    direction TB
    S1["IAM<br/>users, keys, MFA<br/>policies, root activity"]
    S2["Exposure<br/>Access Analyzer, S3 public<br/>Security Groups, KMS"]
    S3["Logging<br/>CloudTrail on<br/>log validation"]
  end
  subgraph COSTL["Cost lane"]
    direction TB
    K1["Idle and orphaned<br/>stopped EC2, unattached EBS<br/>idle Elastic IPs"]
    K2["Storage<br/>S3 without lifecycle<br/>old snapshots"]
    K3["Spend trend<br/>Cost Explorer<br/>month over month"]
  end
  C --> S1
  C --> K1
  S1 ~~~ S2
  S2 ~~~ S3
  K1 ~~~ K2
  K2 ~~~ K3
  S3 --> E["Normalize<br/>pillar, account, region, resource<br/>check, severity or $/month, evidence"]
  K3 --> E
  E --> F1["Security ranking<br/>Critical, High, Medium, Low"]
  E --> F2["Cost ranking<br/>highest $/month first"]
  F1 & F2 --> H[/"One report<br/>Security section + Cost section<br/>JSON + Markdown"/]
  H --> I(["Human review and ticket<br/>the audit never changes resources"])
```

## Report format

| Pillar | Level | Example finding | Action |
|---|---|---|---|
| Security | Critical | Root access key exists; S3 bucket public; SSH open to the internet | Fix immediately |
| Security | High | IAM user without MFA; policy with `*:*`; CloudTrail off | Fix this week |
| Security | Medium | Access key older than 90 days or unused for 90 days | Plan a fix |
| Cost | $ / month | Unattached EBS volume; idle Elastic IP; bucket without lifecycle rule | Review, then remove |

Each report opens with counts per severity and total estimated $/month, then the top 5 actions, then the findings,
then any checks or resources that could not be read (the scan is marked incomplete when there are any).
