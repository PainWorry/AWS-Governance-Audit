# Cost lane

Read-only checks that estimate waste. They recommend; they never delete or stop anything.

Planned checks:

| Check | API calls (read-only) | Output |
|---|---|---|
| Stopped EC2 instances | `ec2:DescribeInstances` | instance, days stopped, attached volumes |
| Unattached EBS volumes | `ec2:DescribeVolumes` | volume, size, estimated $/month |
| Idle Elastic IPs | `ec2:DescribeAddresses` | address, estimated $/month |
| Old snapshots | `ec2:DescribeSnapshots` | snapshot, age, size |
| S3 without lifecycle rules | `s3:ListAllMyBuckets`, `s3:GetLifecycleConfiguration` | bucket, storage class mix |
| Spend trend | `ce:GetCostAndUsage` | month over month by service and region |

Status: to be implemented.
