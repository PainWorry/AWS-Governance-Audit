"""Security lane, exposure: public S3, open Security Groups, Access Analyzer, KMS key rotation."""
from __future__ import annotations

from botocore.exceptions import ClientError

from checks.common import SEVERITIES, Ctx, Finding, error_code

PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
DATA_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle",
              27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached"}
WEB_PORTS = {80, 443}
PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
# Analyzer types whose findings mean "shared outside the zone of trust". Unused-access analyzers are skipped.
EXTERNAL_ACCESS_TYPES = ("ACCOUNT", "ORGANIZATION")
GLOBAL_RESOURCE_TYPES = {"AWS::IAM::Role", "AWS::S3::Bucket"}


def _pab(get) -> dict[str, bool]:
    """Read a Block Public Access config; a missing config means every flag is off."""
    try:
        conf = get()["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            raise
        conf = {}
    return {k: bool(conf.get(k)) for k in PAB_KEYS}


def s3_public(ctx: Ctx) -> list[Finding]:
    """Global check: buckets public by policy or ACL, rated by what Block Public Access really allows."""
    s3 = ctx.client("s3")
    findings = []

    def add(resource: str, severity: str, check: str, detail: str, fix: str, **evidence) -> None:
        findings.append(ctx.finding(pillar="security", check=check, region="global", resource=resource,
                                    severity=severity, detail=detail, recommendation=fix, evidence=evidence))

    try:
        account_pab = _pab(lambda: ctx.client("s3control").get_public_access_block(AccountId=ctx.account))
    except ClientError as exc:
        ctx.skip("s3_public", "account Block Public Access", exc)
        account_pab = {k: False for k in PAB_KEYS}
    if not all(account_pab.values()):
        add(ctx.account, "Medium", "s3_account_block_public_access",
            "Account-level S3 Block Public Access is not fully on.",
            "Turn on all four account-level Block Public Access settings unless a bucket must be public.")

    for bucket in s3.get_paginator("list_buckets").paginate():
        for item in bucket.get("Buckets", []):
            _check_bucket(ctx, s3, item["Name"], account_pab, add)
    return findings


def _check_bucket(ctx: Ctx, s3, name: str, account_pab: dict[str, bool], add) -> None:
    try:
        bucket_pab = _pab(lambda: s3.get_public_access_block(Bucket=name))
        effective = {k: account_pab[k] or bucket_pab[k] for k in PAB_KEYS}

        try:
            public_policy = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
        except ClientError as exc:
            if error_code(exc) != "NoSuchBucketPolicy":
                raise
            public_policy = False
        if public_policy:
            if effective["RestrictPublicBuckets"]:
                add(name, "Medium", "s3_public_policy_blocked",
                    "Bucket policy is public, but RestrictPublicBuckets blocks public access.",
                    "Remove the public statement so the bucket stays private if Block Public Access is changed.")
            else:
                add(name, "Critical", "s3_public_policy", "Bucket policy makes the bucket public.",
                    "Remove the public statement; serve public files through CloudFront with OAC.")

        grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
        if any(g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES for g in grants):
            if effective["IgnorePublicAcls"]:
                add(name, "Medium", "s3_public_acl_blocked",
                    "Bucket ACL grants access to everyone, but IgnorePublicAcls blocks it.",
                    "Remove the public grant and set Object Ownership to 'Bucket owner enforced'.")
            else:
                add(name, "Critical", "s3_public_acl", "Bucket ACL grants access to everyone.",
                    "Remove the public grant and set Object Ownership to 'Bucket owner enforced'.")

        if not all(effective.values()):
            add(name, "Low", "s3_bucket_block_public_access",
                "Block Public Access is not fully on for this bucket (account and bucket settings combined).",
                "Turn on Block Public Access for the bucket.",
                off=[k for k, v in effective.items() if not v])
    except ClientError as exc:  # e.g. a bucket policy that denies everyone but named roles
        ctx.skip("s3_public", name, exc)


def _lower(severity: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(severity) + 1, len(SEVERITIES) - 1)]


def _rule_severity(perm: dict) -> tuple[str, str] | None:
    proto = perm.get("IpProtocol")
    if proto == "-1":
        return "Critical", "all traffic"
    low, high = perm.get("FromPort"), perm.get("ToPort")
    if low is None or high is None:
        return "High", f"protocol {proto}"
    ports = f"{proto}/{low}" if low == high else f"{proto}/{low}-{high}"
    if any(low <= p <= high for p in ADMIN_PORTS):
        return "Critical", ports
    if any(low <= p <= high for p in DATA_PORTS):
        return "High", ports
    if low == high and low in WEB_PORTS:
        return None
    return "Medium", ports


def open_security_groups(ctx: Ctx) -> list[Finding]:
    """Inbound rules open to 0.0.0.0/0 or ::/0. Groups attached to nothing rank one level lower."""
    ec2 = ctx.client("ec2")
    in_use: set[str] = set()
    for page in ec2.get_paginator("describe_network_interfaces").paginate():
        for eni in page["NetworkInterfaces"]:
            in_use.update(g["GroupId"] for g in eni.get("Groups", []))
    findings = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            for perm in sg.get("IpPermissions", []):
                open_v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
                open_v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
                if not (open_v4 or open_v6):
                    continue
                rated = _rule_severity(perm)
                if rated is None:
                    continue
                severity, ports = rated
                attached = sg["GroupId"] in in_use
                if not attached:
                    severity = _lower(severity)
                findings.append(
                    ctx.finding(
                        pillar="security",
                        check="sg_open_to_internet",
                        resource=sg["GroupId"],
                        severity=severity,
                        detail=f"Security group {sg.get('GroupName')} allows {ports} from the internet"
                        + ("." if attached else " (not attached to anything)."),
                        recommendation="Limit the source to known CIDRs, or use SSM Session Manager instead of SSH/RDP.",
                        evidence={"ports": ports, "attached": attached, "ipv4": open_v4, "ipv6": open_v6},
                    )
                )
    return findings


def access_analyzer(ctx: Ctx) -> list[Finding]:
    """Active external-access findings from IAM Access Analyzer (resources shared outside the account)."""
    aa = ctx.client("accessanalyzer")
    analyzers = []
    for analyzer_type in EXTERNAL_ACCESS_TYPES:
        for page in aa.get_paginator("list_analyzers").paginate(type=analyzer_type):
            analyzers += [a for a in page.get("analyzers", []) if a.get("status") == "ACTIVE"]
    if not analyzers:
        return [
            ctx.finding(
                pillar="security",
                check="access_analyzer_missing",
                resource=ctx.region,
                severity="Low",
                detail="No external-access IAM Access Analyzer in this region.",
                recommendation="Create an account analyzer (the external-access type is free).",
            )
        ]
    findings = []
    for analyzer in analyzers:
        try:
            pages = aa.get_paginator("list_findings").paginate(
                analyzerArn=analyzer["arn"], filter={"status": {"eq": ["ACTIVE"]}}
            )
            for page in pages:
                for item in page.get("findings", []):
                    public = item.get("isPublic", False)
                    rtype = item.get("resourceType", "")
                    findings.append(
                        ctx.finding(
                            pillar="security",
                            check="access_analyzer_finding",
                            # IAM roles and S3 buckets show up in every region's analyzer; the runner dedupes them
                            region="global" if rtype in GLOBAL_RESOURCE_TYPES else ctx.region,
                            resource=item.get("resource", ""),
                            severity="Critical" if public else "High",
                            detail=f"{rtype} is shared "
                            + ("publicly." if public else "with a principal outside the account."),
                            recommendation="Confirm the share is intended; archive it with a reason or remove it.",
                        )
                    )
        except ClientError as exc:
            ctx.skip("access_analyzer", analyzer["arn"], exc)
    return findings


def kms_rotation(ctx: Ctx) -> list[Finding]:
    """Customer-managed symmetric KMS keys without automatic rotation."""
    kms = ctx.client("kms")
    findings = []
    for page in kms.get_paginator("list_keys").paginate():
        for key in page["Keys"]:
            try:
                meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
                if (meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled"
                        or meta.get("KeySpec") != "SYMMETRIC_DEFAULT" or meta.get("Origin") != "AWS_KMS"):
                    continue
                if kms.get_key_rotation_status(KeyId=key["KeyId"]).get("KeyRotationEnabled"):
                    continue
            except ClientError as exc:  # key policy may not trust the account
                ctx.skip("kms_rotation", key["KeyArn"], exc)
                continue
            findings.append(
                ctx.finding(
                    pillar="security",
                    check="kms_rotation_off",
                    resource=meta["Arn"],
                    severity="Low",
                    detail="Customer-managed KMS key has automatic rotation off.",
                    recommendation="Turn on automatic key rotation.",
                )
            )
    return findings
