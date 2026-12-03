"""Approximate on-demand list prices in USD, used only to rank cost findings.

These are not live prices. The defaults are close to ap-southeast-1 (Singapore) list prices.
Check https://aws.amazon.com/pricing/ before quoting a number to anyone.
"""

HOURS_PER_MONTH = 730

# EBS volume storage, USD per GB-month, by volume type.
EBS_GB_MONTH = {
    "gp3": 0.096,
    "gp2": 0.12,
    "io1": 0.138,
    "io2": 0.138,
    "st1": 0.054,
    "sc1": 0.018,
    "standard": 0.08,
}
EBS_DEFAULT_GB_MONTH = 0.12

# EBS snapshot storage (standard tier), USD per GB-month. Snapshots are incremental,
# so the volume size is an upper bound and the estimate is high on purpose.
SNAPSHOT_GB_MONTH = 0.05

# Public IPv4 address, USD per hour (charged whether attached or not since 2024).
PUBLIC_IPV4_HOUR = 0.005


def ebs_monthly(volume_type: str, size_gb: int) -> float:
    return round(EBS_GB_MONTH.get(volume_type, EBS_DEFAULT_GB_MONTH) * size_gb, 2)


def snapshot_monthly(size_gb: int) -> float:
    return round(SNAPSHOT_GB_MONTH * size_gb, 2)


def public_ipv4_monthly() -> float:
    return round(PUBLIC_IPV4_HOUR * HOURS_PER_MONTH, 2)
