from __future__ import annotations

import time
from datetime import UTC, datetime

import pytest

from attack_paths.analysis import analyze
from collectors.authoring import SnapshotBuilder, allow, policy, rule, trust


@pytest.mark.performance
def test_medium_organisation_is_analysed_in_bounded_time() -> None:
    """About 650 assets: 2 accounts, 200 roles, 80 users, 120 instances, 120 buckets."""
    b = SnapshotBuilder(datetime(2026, 12, 1, tzinfo=UTC))
    for number, account in enumerate(("111111111111", "222222222222")):
        b.account(account, org_id="o-1")
        net = b.network(f"n{number}", f"10.{number}")
        web = b.security_group(
            f"web{number}", net["vpc"], [rule(443, "0.0.0.0/0"), rule(8080, f"sg-web{number}")]
        )
        for i in range(60):
            b.bucket(
                f"data-{number}-{i}", tags={"classification": "confidential" if i % 4 == 0 else "internal"}
            )
            b.secret(f"s{i}")
        for i in range(100):
            statements = [allow("s3:GetObject", f"arn:aws:s3:::data-{number}-{i % 60}/*")]
            if i % 10 == 0:
                statements.append(allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]))
            if i % 7 == 0:
                statements.append(allow("sts:AssumeRole"))
            principal = {
                "Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"],
                "AWS": b.arn("iam", "root"),
            }
            role = b.role(f"r{i}", trust(principal), inline={"p": policy(*statements)}, profile=True)
            if i < 60:
                b.instance(
                    f"{number}-{i}",
                    net["public"],
                    [web],
                    role=role,
                    public_ip="198.51.100.9",
                    private_ip=f"10.{number}.1.{i + 5}",
                )
        for i in range(40):
            grants = [
                allow("sts:AssumeRole", b.arn("iam", f"role/r{i}")),
                allow("ssm:SendCommand" if i % 9 == 0 else "s3:List*"),
            ]
            b.user(f"u{i}", access_keys=[{"status": "Active"}], inline={"p": policy(*grants)})
    started = time.perf_counter()
    result = analyze(b.snapshot)
    elapsed = time.perf_counter() - started
    assert result.paths
    assert elapsed < 60, f"{elapsed:.1f}s for {len(result.graph.edges)} edges"
    print(
        f"{len(b.snapshot.assets)} assets, {len(result.graph.edges)} edges, {len(result.paths)} paths, {elapsed:.1f}s"
    )
