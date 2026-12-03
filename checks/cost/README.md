# Cost lane

Read-only checks that estimate waste. They recommend; they never delete or stop anything.

Code: [`checks.py`](checks.py). Price assumptions: [`pricing.py`](pricing.py) (approximate list prices, not your bill).

| Check | API calls (read-only) | Output |
|---|---|---|
| Stopped EC2 instances | `ec2:DescribeInstances`, `ec2:DescribeVolumes` | instance, days stopped, $/month of its volumes |
| Unattached EBS volumes | `ec2:DescribeVolumes` | volume, size, estimated $/month |
| Idle Elastic IPs | `ec2:DescribeAddresses` | address, estimated $/month |
| Old snapshots | `ec2:DescribeSnapshots` | snapshot, age, estimated $/month (upper bound) |
| S3 without lifecycle rules | `s3:ListAllMyBuckets`, `s3:GetLifecycleConfiguration` | bucket |
| Spend trend | `ce:GetCostAndUsage` | month over month by service |

Thresholds: instances stopped 7+ days (or for an unknown time, when AWS gives no stop date), snapshots older than 90 days, spend growth of 20% and 1 USD or more.

The spend trend check runs only with `--cost-explorer`, because Cost Explorer bills USD 0.01 per API request.
S3 buckets get no $/month estimate: storage size needs CloudWatch metrics, which this version does not read.
