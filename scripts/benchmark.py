"""Measure the path analysis on generated organisations.

    uv run python scripts/benchmark.py                 time, CPU time, peak memory and result size
    uv run python scripts/benchmark.py --digest FILE   also write fingerprints of the complete results

Two versions of the engine that write the same fingerprints find the same nodes, edges, evidence,
blocked steps, scores and paths in the same order. Times depend on the machine and on what else runs
there, which is why no test asserts them; ``tests/unit/paths/test_performance.py`` counts operations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import resource
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from analyzers.model import Snapshot
from attack_paths.analysis import Analysis, analyze
from collectors.authoring import SnapshotBuilder, allow, deny, policy, rule, trust
from collectors.fixture import FIXTURES, FixtureCollector

WHEN = datetime(2026, 12, 1, tzinfo=UTC)


def organisation(scale: int) -> Snapshot:
    """Two accounts; about 320 assets per unit of scale. The shape of the audit of December 2026."""
    b = SnapshotBuilder(WHEN)
    for n, account in enumerate(("111111111111", "222222222222")):
        b.account(account, org_id="o-1")
        net = b.network(f"n{n}", f"10.{n}")
        web = b.security_group(f"web{n}", net["vpc"], [rule(443, "0.0.0.0/0"), rule(8080, f"sg-web{n}")])
        for i in range(30 * scale):
            b.bucket(f"data-{n}-{i}", tags={"classification": "confidential" if i % 4 == 0 else "internal"})
            b.secret(f"s{i}")
        for i in range(50 * scale):
            statements = [allow("s3:GetObject", f"arn:aws:s3:::data-{n}-{i % (30 * scale)}/*")]
            if i % 10 == 0:
                statements.append(allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]))
            if i % 7 == 0:
                statements.append(allow("sts:AssumeRole"))
            trusted = {
                "Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"],
                "AWS": b.arn("iam", "root"),
            }
            role = b.role(f"r{i}", trust(trusted), inline={"p": policy(*statements)}, profile=True)
            if i < 30 * scale:
                b.instance(
                    f"{n}-{i}", net["public"], [web], role=role, public_ip="198.51.100.9",
                    private_ip=f"10.{n}.{1 + i // 200}.{i % 200 + 5}",
                )  # fmt: skip
        for i in range(20 * scale):
            grants = [allow("sts:AssumeRole", b.arn("iam", f"role/r{i}")), allow("s3:List*")]
            b.user(f"u{i}", access_keys=[{"status": "Active"}], inline={"p": policy(*grants)})
    return b.snapshot


_ACTIONS = (
    "s3:GetObject", "s3:PutObject", "s3:*", "secretsmanager:GetSecretValue", "ssm:SendCommand", "ssm:*", "iam:PassRole",
    "lambda:*", "ec2:*", "iam:PutUserPolicy", "iam:AttachRolePolicy", "iam:CreateAccessKey", "iam:*", "sts:AssumeRole",
    "iam:UpdateAssumeRolePolicy", "lambda:UpdateFunctionCode", "cloudformation:*", "iam:CreatePolicyVersion", "*",
)  # fmt: skip


def varied(seed: int, size: int = 14) -> Snapshot:
    """A small random organisation that uses as many features of the policy language as possible."""
    pick = random.Random(seed)
    b = SnapshotBuilder(WHEN)
    accounts = ("111111111111", "222222222222")
    for n, account in enumerate(accounts):
        guard = policy(allow("*"), deny(pick.choice(_ACTIONS[:-1])))
        b.account(account, org_id="o-1", scps={account: [("guard", guard)]} if pick.random() < 0.5 else None)
        net = b.network(f"n{n}", f"10.{n}")
        groups = [
            b.security_group(
                f"g{n}{i}",
                net["vpc"],
                [
                    rule(
                        pick.choice((22, 443, (8000, 9000), None)),
                        pick.choice(("0.0.0.0/0", f"10.{n}.0.0/16", f"sg-g{n}0")),
                    )
                ],
            )
            for i in range(4)
        ]
        key = b.key(f"k{n}", policy(allow("kms:*", Principal={"AWS": b.arn("iam", "root")})))
        stores = []
        for i in range(size // 2):
            document = None
            if pick.random() < 0.5:
                everyone = pick.choice(("*", {"AWS": f"arn:aws:iam::{pick.choice(accounts)}:root"}))
                extra = pick.choice(({}, {"Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}))
                action = pick.choice(("s3:GetObject", "s3:*"))
                document = policy(allow(action, f"arn:aws:s3:::b{n}-{i}/*", Principal=everyone, **extra))
            config: dict[str, Any] = {"policy": document}
            if pick.random() < 0.5:
                config["public_access_block"] = dict.fromkeys(
                    (
                        "block_public_acls",
                        "ignore_public_acls",
                        "block_public_policy",
                        "restrict_public_buckets",
                    ),
                    False,
                )
            if pick.random() < 0.3:
                config["encryption"] = {"algorithm": "aws:kms", "kms_key_arn": key}
            stores.append(
                b.bucket(
                    f"b{n}-{i}", tags={"classification": pick.choice(("confidential", "internal"))}, **config
                )
            )
            stores.append(b.secret(f"s{n}-{i}"))

        def statement(stores: list[str] = stores) -> dict[str, Any]:
            resource_ = pick.choice(
                ("*", "*", pick.choice(stores), f"{pick.choice(stores)}/*", b.arn("iam", "role/r*"))
            )
            extra: dict[str, Any] = pick.choice((
                {}, {}, {}, {"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}},
                {"Condition": {"StringEquals": {"aws:ResourceTag/classification": "confidential"}}},
            ))  # fmt: skip
            make = deny if pick.random() < 0.15 else allow
            return make(pick.sample(_ACTIONS, pick.choice((1, 1, 2, 3))), resource_, **extra)

        limit = b.managed_policy(
            f"limit{n}", policy(allow(["s3:*", "sts:*", "ssm:*", "lambda:*"])), versions=2
        )
        roles = []
        for i in range(size):
            trusted = pick.choice((
                {"AWS": b.arn("iam", "root")}, {"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]},
                {"AWS": f"arn:aws:iam::{accounts[1 - n]}:root"}, {"AWS": "*"}, {"Service": "cloudformation.amazonaws.com"},
                {"AWS": "arn:aws:iam::999999999999:root"},
            ))  # fmt: skip
            roles.append(
                b.role(
                    f"r{n}-{i}", trust(trusted), inline={"p": policy(*(statement() for _ in range(2)))},
                    attached=[b.admin_policy()] if pick.random() < 0.15 else None, profile=pick.random() < 0.6,
                    boundary=limit if pick.random() < 0.2 else None,
                )
            )  # fmt: skip
        for i in range(size // 2):
            b.instance(
                f"i{n}-{i}", net["public"], pick.sample(groups, 2), role=pick.choice(roles),
                public_ip="198.51.100.9" if pick.random() < 0.4 else None, private_ip=f"10.{n}.1.{i + 5}",
                ssm_managed=pick.choice((True, False, None)),
            )  # fmt: skip
            b.function(f"f{n}-{i}", pick.choice(roles))
            b.user(
                f"u{n}-{i}", access_keys=[{"status": "Active"}], attached=[limit] if pick.random() < 0.3 else None,
                inline={"p": policy(statement(), statement())}, boundary=limit if pick.random() < 0.2 else None,
            )  # fmt: skip
    return b.snapshot


def fingerprints(analysis: Analysis) -> dict[str, str]:
    graph, search = analysis.graph, analysis.search
    parts: dict[str, Any] = {
        "nodes": [n.to_dict() for n in graph.nodes.values()],
        "edges": [e.to_dict() for e in graph.edges.values()],
        "blocked": [s.to_dict() for s in graph.blocked],
        "paths": [p.to_dict(graph) for p in analysis.paths],
        "implied": [p.to_dict(graph) for p in analysis.implied],
        "search": [search.truncated, sorted(search.limits_hit), search.complete],
    }
    return {
        name: hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:24]
        for name, value in parts.items()
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--scales", type=int, nargs="+", default=[1, 2, 4])
    parser.add_argument("--varied", type=int, default=0, help="number of random organisations for the digest")
    parser.add_argument("--digest", type=Path)
    args = parser.parse_args()
    cases: list[tuple[str, Snapshot]] = [(name, FixtureCollector(name).collect()) for name in FIXTURES]
    cases += [(f"varied {seed}", varied(seed)) for seed in range(args.varied)]
    cases += [(f"organisation {scale}", organisation(scale)) for scale in args.scales]
    written: dict[str, dict[str, str]] = {}
    for name, snapshot in cases:
        started, busy = time.perf_counter(), time.process_time()
        analysis = analyze(snapshot)
        elapsed, busy = time.perf_counter() - started, time.process_time() - busy
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        search = analysis.search
        reasons = set(search.limits_hit)
        if search.truncated:
            reasons.add("paths_per_pair")
        print(
            f"{name:20} {len(snapshot.assets):6,} assets {len(analysis.graph.edges):8,} edges "
            f"{search.popped:,} pops {search.expansions:,} expansions "
            f"{len(search.truncated):,} capped pairs {len(analysis.paths):6,} paths "
            f"{elapsed:7.2f} s ({busy:6.2f} s CPU) {peak:5} MiB peak so far  "
            f"complete={search.complete} limits={','.join(sorted(reasons)) or 'none'}",
            flush=True,
        )
        if args.digest:
            written[name] = fingerprints(analysis)
    if args.digest:
        args.digest.write_text(json.dumps(written, indent=1) + "\n")


if __name__ == "__main__":
    main()
