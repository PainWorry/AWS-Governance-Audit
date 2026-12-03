from checks.security import exposure, iam, trail

REGIONAL = [exposure.open_security_groups, exposure.access_analyzer, exposure.kms_rotation]
GLOBAL = [iam.credential_report, iam.admin_policies, exposure.s3_public, trail.cloudtrail]
