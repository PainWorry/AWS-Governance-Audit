# Security lane

Read-only checks that rate risk as Critical, High, Medium or Low. They report; they never change anything.

| Check | File | API calls (read-only) | Severity |
|---|---|---|---|
| Root access key, root MFA, recent root sign-in | `iam.py` | `iam:GenerateCredentialReport`, `iam:GetCredentialReport` | Critical / Medium |
| Console users without MFA | `iam.py` | credential report | High |
| Access keys older than 90 days or unused for 90 days | `iam.py` | credential report | Medium |
| Customer policies allowing `*` on `*`, or `NotAction` on `*` (near-admin) | `iam.py` | `iam:ListPolicies`, `iam:GetPolicyVersion` | High |
| AdministratorAccess attached directly to a user | `iam.py` | `iam:ListEntitiesForPolicy` | Medium |
| Public S3 bucket (policy or ACL) | `exposure.py` | `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl` | Critical; Medium when Block Public Access (account or bucket) cancels it |
| Block Public Access gaps (account, then bucket) | `exposure.py` | `s3:GetAccountPublicAccessBlock`, `s3:GetBucketPublicAccessBlock` | Medium / Low |
| Security Groups open to `0.0.0.0/0` or `::/0` | `exposure.py` | `ec2:DescribeSecurityGroups`, `ec2:DescribeNetworkInterfaces` | Critical (all traffic, SSH, RDP), High (database ports), Medium (other); one level lower if the group is attached to nothing |
| IAM Access Analyzer (external-access types only): none in region, or active findings | `exposure.py` | `access-analyzer:ListAnalyzers`, `access-analyzer:ListFindings` | Low / High, Critical if public |
| Customer KMS keys without rotation | `exposure.py` | `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus` | Low |
| No multi-region CloudTrail logging all (read + write) management events; validation off | `trail.py` | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors` | High / Medium |

Web ports 80 and 443 open to the internet are not reported: that is normal for a public load balancer.

If one bucket, key or trail cannot be read (for example a bucket policy that denies everyone but named roles),
the check records it under "Checks that could not run" and goes on with the rest.

Known limit: single-region CloudTrail trails homed outside `--home-region` are not seen.
