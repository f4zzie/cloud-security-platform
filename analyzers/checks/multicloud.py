"""Checks for the documented Azure and GCP inventory subset."""

from __future__ import annotations

from analyzers.checks.framework import CheckContext, Verdict, check, failed, passed
from analyzers.model import Asset

AZURE = "https://learn.microsoft.com/azure/"
GCP = "https://cloud.google.com/"
ANYWHERE = {"*", "0.0.0.0/0", "::/0", "internet", "any"}
ADMIN = (22, 3389)


def _hits(ports: list[str]) -> list[int]:
    found = []
    for item in ports:
        low, _, high = item.partition("-")
        if item == "*" or (low.isdigit() and any(int(low) <= p <= int(high or low) for p in ADMIN)):
            found += [p for p in ADMIN if item == "*" or int(low) <= p <= int(high or low)]
    return sorted(set(found))


@check(
    "azure-storage-public-blob", "Storage accounts forbid anonymous blob access", "azure.storage.account", "high",
    reads=["allow_blob_public_access"], rationale="With the setting on, any container can be made readable to everyone.",
    remediation="Set allowBlobPublicAccess to false.", reference=AZURE + "storage/blobs/anonymous-read-access-prevent",
    cli="az storage account update --name <account> --resource-group <group> --allow-blob-public-access false",
)  # fmt: skip
def azure_public_blob(asset: Asset, ctx: CheckContext) -> Verdict:
    return (
        failed("anonymous access can be enabled")
        if asset.config["allow_blob_public_access"]
        else passed("forbidden")
    )


@check(
    "azure-storage-https", "Storage accounts require HTTPS", "azure.storage.account", "medium", reads=["https_only"],
    rationale="Plain HTTP exposes data and account keys on the way.", remediation="Require secure transfer.",
    reference=AZURE + "storage/common/storage-require-secure-transfer",
    cli="az storage account update --name <account> --resource-group <group> --https-only true",
)  # fmt: skip
def azure_https(asset: Asset, ctx: CheckContext) -> Verdict:
    return passed("HTTPS only") if asset.config["https_only"] else failed("HTTP is accepted")


@check(
    "azure-nsg-admin-ports", "Network security groups do not open SSH or RDP to everyone", "azure.network.nsg", "high",
    reads=["rules"], rationale="Exposed administration ports are scanned and attacked within minutes.",
    remediation="Use Azure Bastion or limit the source addresses.", reference=AZURE + "virtual-network/network-security-groups-overview",
)  # fmt: skip
def azure_nsg(asset: Asset, ctx: CheckContext) -> Verdict:
    for port in ADMIN:
        for rule in sorted(asset.config["rules"], key=lambda r: r["priority"]):
            broad = any(s.lower() in ANYWHERE for s in rule["sources"])
            if (
                rule["direction"] == "Inbound"
                and rule["protocol"].lower() in ("*", "tcp")
                and broad
                and port in _hits(rule["ports"])
            ):
                if rule["access"] == "Allow":
                    return failed(f"port {port} is open to everyone", rule=rule["name"])
                break
    return passed("SSH and RDP are not open to everyone")


@check(
    "azure-owner-assignment", "Few identities hold Owner on a subscription", "azure.subscription", "medium", reads=["owners"],
    rationale="Every Owner can change access for the whole subscription.", remediation="Keep at most three Owners.",
    reference=AZURE + "role-based-access-control/best-practices",
)  # fmt: skip
def azure_owners(asset: Asset, ctx: CheckContext) -> Verdict:
    count = len(asset.config["owners"])
    return (failed if count > 3 else passed)(
        f"{count} Owner assignment(s) at subscription scope", owners=asset.config["owners"]
    )


@check(
    "gcp-bucket-public", "Cloud Storage buckets are not public", "gcp.storage.bucket", "high", reads=["bindings"],
    rationale="allUsers and allAuthenticatedUsers mean anyone.", remediation="Remove the binding and enforce public access prevention.",
    reference=GCP + "storage/docs/public-access-prevention",
)  # fmt: skip
def gcp_bucket(asset: Asset, ctx: CheckContext) -> Verdict:
    public = [
        b["role"]
        for b in asset.config["bindings"]
        if {"allUsers", "allAuthenticatedUsers"} & set(b["members"])
    ]
    if public and asset.get("public_access_prevention") != "enforced":
        return failed("everyone holds a role on the bucket", roles=public)
    return passed("no public binding is effective")


@check(
    "gcp-firewall-admin-ports", "Firewall rules do not open SSH or RDP to everyone", "gcp.compute.firewall", "high",
    reads=["allowed", "source_ranges", "disabled"], rationale="Exposed administration ports are scanned and attacked within minutes.",
    remediation="Use Identity-Aware Proxy TCP forwarding.", reference=GCP + "iap/docs/using-tcp-forwarding",
)  # fmt: skip
def gcp_firewall(asset: Asset, ctx: CheckContext) -> Verdict | None:
    if asset.config["disabled"] or asset.get("direction") != "INGRESS":
        return None
    if not ANYWHERE & set(asset.config["source_ranges"]):
        return passed("limited sources")
    for rule in asset.config["allowed"]:
        ports = _hits(rule.get("ports") or ["*"]) if rule["protocol"] in ("tcp", "all") else []
        if ports:
            return failed(f"open to everyone: {', '.join(map(str, ports))}")
    return passed("SSH and RDP are not open to everyone")


@check(
    "gcp-primitive-roles", "Service accounts do not hold Owner or Editor on the project", "gcp.project", "high", reads=["bindings"],
    rationale="Any workload that runs as such an account controls the project.", remediation="Grant predefined or custom roles.",
    reference=GCP + "iam/docs/best-practices-service-accounts",
)  # fmt: skip
def gcp_roles(asset: Asset, ctx: CheckContext) -> Verdict:
    wide = [
        f"{m} ({b['role']})"
        for b in asset.config["bindings"]
        if b["role"] in ("roles/owner", "roles/editor")
        for m in b["members"]
        if m.startswith("serviceAccount:")
    ]
    return (
        failed(f"{len(wide)} service account(s) hold Owner or Editor", members=wide)
        if wide
        else passed("none")
    )
