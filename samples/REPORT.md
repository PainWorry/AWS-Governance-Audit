# AWS Governance Audit report

Run `20261203T061948Z` | accounts: 123456789012 | regions: ap-southeast-1 | lanes: cost, security

Read-only scan. Nothing was changed. A person reviews each finding and decides.

## Summary

| Critical | High | Medium | Low | Cost findings | Estimated waste |
|---:|---:|---:|---:|---:|---:|
| 1 | 4 | 2 | 2 | 5 | $32.45/month |

> **Incomplete scan:** 1 check(s) or resource(s) could not be read. Zero findings for them does not mean they are clean. See "Checks that could not run".

## Top actions

1. **Critical**: Security group legacy-bastion allows tcp/22 from the internet. Limit the source to known CIDRs, or use SSM Session Manager instead of SSH/RDP.
2. **High**: No multi-region CloudTrail trail is logging all management events. Only 90 days of Event history exist. Create one multi-region trail (read and write management events) to a private S3 bucket with validation on.
3. **High**: Customer policy legacy-admin allows every action on every resource and is attached 0 times. Replace with least-privilege actions, or use AdministratorAccess on a role only.
4. **High**: Security group legacy-bastion allows tcp/5432 from the internet. Limit the source to known CIDRs, or use SSM Session Manager instead of SSH/RDP.
5. **High**: User demo-developer can sign in to the console without MFA. Require MFA (or move the person to IAM Identity Center).

## Security

| Severity | Action | Check | Region | Resource | Finding |
|---|---|---|---|---|---|
| Critical | Fix immediately | sg_open_to_internet | ap-southeast-1 | sg-1afe2d9848cc08bc4 | Security group legacy-bastion allows tcp/22 from the internet. |
| High | Fix this week | cloudtrail_missing | global | 123456789012 | No multi-region CloudTrail trail is logging all management events. Only 90 days of Event history exist. |
| High | Fix this week | policy_full_admin | global | arn:aws:iam::123456789012:policy/legacy-admin | Customer policy legacy-admin allows every action on every resource and is attached 0 times. |
| High | Fix this week | sg_open_to_internet | ap-southeast-1 | sg-1afe2d9848cc08bc4 | Security group legacy-bastion allows tcp/5432 from the internet. |
| High | Fix this week | user_mfa | global | demo-developer | User demo-developer can sign in to the console without MFA. |
| Medium | Plan a fix | s3_account_block_public_access | global | 123456789012 | Account-level S3 Block Public Access is not fully on. |
| Medium | Plan a fix | user_direct_admin | global | demo-developer | AdministratorAccess is attached directly to user demo-developer. |
| Low | Backlog | s3_bucket_block_public_access | global | demo-app-logs | Block Public Access is not fully on for this bucket (account and bucket settings combined). |
| Low | Backlog | s3_bucket_block_public_access | global | demo-static-site | Block Public Access is not fully on for this bucket (account and bucket settings combined). |

## Cost

| Est. $/month | Check | Region | Resource | Finding | Recommendation |
|---:|---|---|---|---|---|
| $24.00 | unattached_ebs | ap-southeast-1 | vol-376d7cedd29f397d5 | 200 GB gp2 volume attached to nothing, created 2026-12-03. | Snapshot if the data matters, then delete the volume. |
| $4.80 | unattached_ebs | ap-southeast-1 | vol-53707966f080e405e | 50 GB gp3 volume attached to nothing, created 2026-12-03. | Snapshot if the data matters, then delete the volume. |
| $3.65 | idle_elastic_ip | ap-southeast-1 | eipalloc-6a9f13730bcdcf6fd | Elastic IP 127.50.240.70 is not associated with anything. | Release the address if nothing depends on it. |
| n/a | s3_without_lifecycle | global | demo-app-logs | Bucket has no lifecycle rule (no expiry, no tiering, no cleanup of old versions). | Add a rule: expire noncurrent versions and abort incomplete uploads at least. |
| n/a | s3_without_lifecycle | global | demo-static-site | Bucket has no lifecycle rule (no expiry, no tiering, no cleanup of old versions). | Add a rule: expire noncurrent versions and abort incomplete uploads at least. |

Estimates use approximate list prices (`checks/cost/pricing.py`), not your bill.

## Checks that could not run

| Account | Region | Check | Resource | Error |
|---|---|---|---|---|
| 123456789012 | ap-southeast-1 | access_analyzer |  | 404 |
