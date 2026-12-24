"""What every collector provides, and how several accounts become one snapshot."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Protocol

from analyzers.model import Snapshot

Progress = Callable[[str], None]


def silent(_: str) -> None:
    """Default progress callback."""


class CollectorError(RuntimeError):
    """Collection could not start. Failures of single reads become coverage gaps instead."""


class Collector(Protocol):
    provider: str

    def collect(self, progress: Progress = silent) -> Snapshot: ...


def merge(snapshots: Iterable[Snapshot], collected_at: datetime) -> Snapshot:
    """Combine accounts so that paths which cross them can be found.

    An asset seen from two accounts (an AWS managed policy, an organisation trail) is kept once.
    """
    parts = list(snapshots)
    if not parts:
        raise CollectorError("nothing was collected")
    if len({p.provider for p in parts}) > 1:
        raise CollectorError("accounts of different providers cannot share one snapshot")
    merged = Snapshot(
        provider=parts[0].provider,
        collected_at=collected_at,
        source=parts[0].source,
        synthetic=any(p.synthetic for p in parts),
        description=parts[0].description,
    )
    seen: set[str] = set()
    for part in parts:
        merged.accounts.extend(part.accounts)
        merged.gaps.extend(part.gaps)
        merged.regions.extend(r for r in part.regions if r not in merged.regions)
        for asset in part.assets:
            if asset.id not in seen:
                seen.add(asset.id)
                merged.assets.append(asset)
    return merged
