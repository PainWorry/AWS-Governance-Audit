"""Cost lane: read-only checks that estimate waste. They recommend; they never stop or delete anything."""
from __future__ import annotations

import datetime as dt
import re

from botocore.exceptions import ClientError

from checks.common import Ctx, Finding, days_between, error_code
from checks.cost import pricing

STOPPED_DAYS = 7  # report instances stopped at least this long
SNAPSHOT_DAYS = 90  # report snapshots older than this
TREND_MIN_PCT = 20.0  # report services whose spend grew at least this much ...
TREND_MIN_USD = 1.0  # ... and by at least this many dollars

_STOP_TIME = re.compile(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) GMT\)")


def _name_tag(tags: list[dict] | None) -> str:
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


def stopped_ec2(ctx: Ctx) -> list[Finding]:
    """Stopped instances still pay for their EBS volumes."""
    ec2 = ctx.client("ec2")
    findings = []
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["stopped"]}]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                match = _STOP_TIME.search(inst.get("StateTransitionReason", ""))
                stopped_days = None
                if match:
                    stopped_at = dt.datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
                    stopped_days = days_between(stopped_at, ctx.now)
                    if stopped_days < STOPPED_DAYS:
                        continue
                volume_ids = [m["Ebs"]["VolumeId"] for m in inst.get("BlockDeviceMappings", []) if "Ebs" in m]
                monthly: float | None = 0.0
                if volume_ids:
                    try:
                        for vol in ec2.describe_volumes(VolumeIds=volume_ids)["Volumes"]:
                            monthly += pricing.ebs_monthly(vol["VolumeType"], vol["Size"])
                    except ClientError as exc:  # e.g. a volume deleted mid-scan
                        ctx.skip("stopped_ec2", inst["InstanceId"], exc)
                        monthly = None
                age = f"{stopped_days} days" if stopped_days is not None else "an unknown time"
                findings.append(
                    ctx.finding(
                        pillar="cost",
                        check="stopped_ec2",
                        resource=inst["InstanceId"],
                        detail=f"Instance {_name_tag(inst.get('Tags')) or inst['InstanceId']} "
                        f"({inst.get('InstanceType')}) stopped for {age}; its volumes still bill.",
                        monthly_usd=None if monthly is None else round(monthly, 2),
                        recommendation="Confirm with the owner, snapshot if needed, then terminate.",
                        evidence={"stopped_days": stopped_days, "volume_ids": volume_ids},
                    )
                )
    return findings


def unattached_ebs(ctx: Ctx) -> list[Finding]:
    ec2 = ctx.client("ec2")
    findings = []
    pages = ec2.get_paginator("describe_volumes").paginate(Filters=[{"Name": "status", "Values": ["available"]}])
    for page in pages:
        for vol in page["Volumes"]:
            findings.append(
                ctx.finding(
                    pillar="cost",
                    check="unattached_ebs",
                    resource=vol["VolumeId"],
                    detail=f"{vol['Size']} GB {vol['VolumeType']} volume attached to nothing, "
                    f"created {vol['CreateTime']:%Y-%m-%d}.",
                    monthly_usd=pricing.ebs_monthly(vol["VolumeType"], vol["Size"]),
                    recommendation="Snapshot if the data matters, then delete the volume.",
                    evidence={"size_gb": vol["Size"], "type": vol["VolumeType"]},
                )
            )
    return findings


def idle_elastic_ips(ctx: Ctx) -> list[Finding]:
    ec2 = ctx.client("ec2")
    findings = []
    for addr in ec2.describe_addresses()["Addresses"]:
        if addr.get("AssociationId"):
            continue
        findings.append(
            ctx.finding(
                pillar="cost",
                check="idle_elastic_ip",
                resource=addr.get("AllocationId", addr.get("PublicIp", "")),
                detail=f"Elastic IP {addr.get('PublicIp')} is not associated with anything.",
                monthly_usd=pricing.public_ipv4_monthly(),
                recommendation="Release the address if nothing depends on it.",
                evidence={"public_ip": addr.get("PublicIp")},
            )
        )
    return findings


def old_snapshots(ctx: Ctx) -> list[Finding]:
    ec2 = ctx.client("ec2")
    findings = []
    for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
        for snap in page["Snapshots"]:
            age = days_between(snap["StartTime"], ctx.now)
            if age <= SNAPSHOT_DAYS:
                continue
            findings.append(
                ctx.finding(
                    pillar="cost",
                    check="old_snapshot",
                    resource=snap["SnapshotId"],
                    detail=f"Snapshot of {snap.get('VolumeSize')} GB is {age} days old.",
                    monthly_usd=pricing.snapshot_monthly(snap.get("VolumeSize", 0)),
                    recommendation="Keep only what a retention rule needs; use Data Lifecycle Manager.",
                    evidence={"age_days": age, "volume_id": snap.get("VolumeId")},
                )
            )
    return findings


def s3_without_lifecycle(ctx: Ctx) -> list[Finding]:
    """Global check: buckets with no lifecycle rule keep every object and version forever."""
    s3 = ctx.client("s3")
    findings = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            s3.get_bucket_lifecycle_configuration(Bucket=name)
            continue
        except ClientError as exc:
            if error_code(exc) != "NoSuchLifecycleConfiguration":
                ctx.skip("s3_without_lifecycle", name, exc)  # e.g. bucket policy denies the auditor
                continue
        findings.append(
            ctx.finding(
                pillar="cost",
                check="s3_without_lifecycle",
                region="global",
                resource=name,
                detail="Bucket has no lifecycle rule (no expiry, no tiering, no cleanup of old versions).",
                monthly_usd=None,
                recommendation="Add a rule: expire noncurrent versions and abort incomplete uploads at least.",
            )
        )
    return findings


def _month_start(day: dt.date, months_back: int) -> dt.date:
    year, month = day.year, day.month - months_back
    while month < 1:
        month += 12
        year -= 1
    return dt.date(year, month, 1)


def spend_trend(ctx: Ctx) -> list[Finding]:
    """Global check: compare the last two full months by service. Each Cost Explorer request costs USD 0.01.

    In an Organizations management account the figures are the whole organization's spend.
    """
    ce = ctx.client("ce", region="us-east-1")
    today = ctx.now.date()
    start, middle, end = _month_start(today, 2), _month_start(today, 1), _month_start(today, 0)
    params = {
        "TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()},
        "Granularity": "MONTHLY",
        "Metrics": ["UnblendedCost"],
        "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}],
    }
    months: dict[str, dict[str, float]] = {}
    while True:  # no paginator exists for this call; follow NextPageToken by hand
        resp = ce.get_cost_and_usage(**params)
        for period in resp["ResultsByTime"]:
            costs = months.setdefault(period["TimePeriod"]["Start"], {})
            for group in period.get("Groups", []):
                costs[group["Keys"][0]] = float(group["Metrics"]["UnblendedCost"]["Amount"])
        if not resp.get("NextPageToken"):
            break
        params["NextPageToken"] = resp["NextPageToken"]
    before = months.get(start.isoformat(), {})
    after = months.get(middle.isoformat(), {})
    findings = []
    for service in sorted(set(before) | set(after)):
        old, new = before.get(service, 0.0), after.get(service, 0.0)
        delta = new - old
        if delta < TREND_MIN_USD:
            continue
        pct = (delta / old * 100) if old else None
        if pct is not None and pct < TREND_MIN_PCT:
            continue
        growth = f"+{pct:.0f}%" if pct is not None else "new spend"
        findings.append(
            ctx.finding(
                pillar="cost",
                check="spend_trend",
                region="global",
                resource=service,
                detail=f"{service}: {old:.2f} to {new:.2f} USD ({growth}) from {start:%b %Y} to {middle:%b %Y}.",
                monthly_usd=round(delta, 2),
                recommendation="Find the resource behind the increase (Cost Explorer, group by usage type).",
                evidence={"previous_usd": round(old, 2), "latest_usd": round(new, 2)},
            )
        )
    return findings


REGIONAL = [stopped_ec2, unattached_ebs, idle_elastic_ips, old_snapshots]
GLOBAL = [s3_without_lifecycle]
OPTIONAL_GLOBAL = [spend_trend]  # runs only with --cost-explorer, because each request is billed
