"""Detection and logging checks. Absence is only reported when the listing succeeded."""

from __future__ import annotations

from analyzers.checks.framework import CheckContext, Verdict, check, failed, passed
from analyzers.model import Asset

TRAIL_GUIDE = "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/"


@check(
    "cloudtrail-multi-region", "A CloudTrail trail records all regions", "aws.account", "high", cis="3.1",
    needs_types=["aws.cloudtrail.trail"], rationale="Activity in a region without a trail leaves no durable record.",
    remediation="Create a multi-region trail, ideally as an organisation trail.",
    reference=TRAIL_GUIDE + "cloudtrail-create-and-update-a-trail.html",
)  # fmt: skip
def multi_region(asset: Asset, ctx: CheckContext) -> Verdict:
    own = ctx.in_account("aws.cloudtrail.trail", asset.account_id)
    shared = [t for t in ctx.index.of_type("aws.cloudtrail.trail") if t.get("organization_trail", False)]
    good = [t.name for t in [*own, *shared] if t.get("logging") and t.get("multi_region")]
    if good:
        return passed(f"trail {good[0]} records all regions", conclusive=True)
    return failed("no active multi-region trail")


@check(
    "cloudtrail-validation", "Trails validate log files", "aws.cloudtrail.trail", "low", reads=["log_file_validation"], cis="3.2",
    rationale="Validation shows whether log files were changed after delivery.", remediation="Enable log file validation.",
    reference=TRAIL_GUIDE + "cloudtrail-log-file-validation-intro.html",
    cli="aws cloudtrail update-trail --name <trail> --enable-log-file-validation",
)  # fmt: skip
def validation(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("validation is on") if asset.config["log_file_validation"] else failed("validation is off")


@check(
    "cloudtrail-kms", "Trails are encrypted with a customer managed key", "aws.cloudtrail.trail", "low", reads=["kms_key_arn"],
    cis="3.5", rationale="A customer managed key adds a second permission that is needed to read the logs.",
    remediation="Set a KMS key for the trail.", reference=TRAIL_GUIDE + "encrypting-cloudtrail-log-files-with-aws-kms.html",
)  # fmt: skip
def trail_kms(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("uses a KMS key") if asset.config["kms_key_arn"] else failed("no KMS key is set")


@check(
    "guardduty-enabled", "GuardDuty is enabled", "aws.account", "medium", needs_types=["aws.guardduty.detector"],
    rationale="GuardDuty reports credential misuse and other activity that configuration checks cannot see.",
    remediation="Enable GuardDuty in every region in use.",
    reference="https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_settingup.html",
    cli="aws guardduty create-detector --enable",
)  # fmt: skip
def guardduty(asset: Asset, ctx: CheckContext) -> Verdict:
    enabled = {
        d.region for d in ctx.in_account("aws.guardduty.detector", asset.account_id) if d.get("enabled")
    }
    missing = [r for r in ctx.index.snapshot.regions if r not in enabled]
    if missing:
        return failed(f"not enabled in: {', '.join(missing)}", regions=missing)
    return passed("enabled in every scanned region", conclusive=True)


@check(
    "config-enabled", "AWS Config records resources", "aws.account", "low", cis="3.3", needs_types=["aws.config.recorder"],
    rationale="Config keeps the history needed to reconstruct what changed and when.", remediation="Start a recorder in every region.",
    reference="https://docs.aws.amazon.com/config/latest/developerguide/stop-start-recorder.html",
)  # fmt: skip
def config_recorder(asset: Asset, ctx: CheckContext) -> Verdict:
    active = {r.region for r in ctx.in_account("aws.config.recorder", asset.account_id) if r.get("recording")}
    missing = [r for r in ctx.index.snapshot.regions if r not in active]
    if missing:
        return failed(f"no active recorder in: {', '.join(missing)}", regions=missing)
    return passed("recording in every scanned region", conclusive=True)
