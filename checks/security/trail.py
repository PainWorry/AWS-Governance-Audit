"""Security lane, logging: CloudTrail coverage, management events and log file validation."""
from __future__ import annotations

from botocore.exceptions import ClientError

from checks.common import Ctx, Finding


def _logs_all_management_events(selectors: dict) -> bool:
    """True if the trail records both read and write management events."""
    for sel in selectors.get("EventSelectors") or []:
        if sel.get("IncludeManagementEvents", True) and sel.get("ReadWriteType", "All") == "All":
            return True
    for sel in selectors.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in sel.get("FieldSelectors", [])}
        category = fields.get("eventCategory", {})
        if "Management" in category.get("Equals", []) and "readOnly" not in fields:
            return True
    return False


def cloudtrail(ctx: Ctx) -> list[Finding]:
    """Global check: one multi-region trail must log all management events; validation should be on.

    Limit: describe_trails in the home region lists that region's trails and every multi-region trail.
    Single-region trails homed in other regions are not seen.
    """
    trails = ctx.client("cloudtrail").describe_trails(includeShadowTrails=True).get("trailList", [])
    findings = []
    covered = False
    unknown = []
    for trail in trails:
        home = trail.get("HomeRegion", ctx.region)
        client = ctx.client("cloudtrail", region=home)
        try:
            if not client.get_trail_status(Name=trail["TrailARN"]).get("IsLogging"):
                continue
            selectors = client.get_event_selectors(TrailName=trail["TrailARN"])
        except ClientError as exc:
            # e.g. an organization trail seen from a member account, or a region blocked by an SCP
            ctx.skip("cloudtrail", trail["TrailARN"], exc)
            if trail.get("IsMultiRegionTrail"):
                unknown.append(trail["TrailARN"])
            continue
        if trail.get("IsMultiRegionTrail") and _logs_all_management_events(selectors):
            covered = True
        if not trail.get("LogFileValidationEnabled"):
            findings.append(
                ctx.finding(
                    pillar="security",
                    check="cloudtrail_validation_off",
                    region=home,
                    resource=trail["TrailARN"],
                    severity="Medium",
                    detail=f"Trail {trail['Name']} logs without log file validation.",
                    recommendation="Turn on log file validation so tampering can be detected.",
                )
            )
    if not covered and not unknown:
        findings.append(
            ctx.finding(
                pillar="security",
                check="cloudtrail_missing",
                region="global",
                resource=ctx.account,
                severity="High",
                detail="No multi-region CloudTrail trail is logging all management events. "
                "Only 90 days of Event history exist.",
                recommendation="Create one multi-region trail (read and write management events) "
                "to a private S3 bucket with validation on.",
            )
        )
    return findings
