"""Loads snapshots from files: the shipped demo organisation and uploaded exports."""

from __future__ import annotations

from importlib import resources

from pydantic import ValidationError

from analyzers.model import SCHEMA_VERSION, Snapshot
from collectors.base import CollectorError, Progress, silent
from collectors.documents import DocumentError, load_json

# Names are looked up here and never used to build a path.
FIXTURES = {
    "meridian-week-1": "Meridian Retail (fictional), first scan",
    "meridian-week-2": "Meridian Retail (fictional), one week later",
}
MAX_ASSETS = 50_000
MAX_ID_LENGTH = 1_500


class FixtureCollector:
    provider = "aws"

    def __init__(self, name: str) -> None:
        if name not in FIXTURES:
            raise CollectorError(f"unknown demo snapshot {name!r}")
        self.name = name

    def collect(self, progress: Progress = silent) -> Snapshot:
        progress(f"loading {FIXTURES[self.name]}")
        raw = (resources.files("collectors") / "fixtures" / f"{self.name}.json").read_bytes()
        return Snapshot.model_validate(load_json(raw))


def parse_upload(raw: bytes) -> Snapshot:
    """Validate a snapshot from a user. It keeps its own statement about being synthetic."""
    document = load_json(raw)
    if not isinstance(document, dict):
        raise DocumentError("a snapshot must be a JSON object")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise DocumentError(f"schema_version must be {SCHEMA_VERSION}")
    try:
        snapshot = Snapshot.model_validate(document)
    except ValidationError as error:
        first = error.errors(include_url=False, include_input=False)[0]
        place = ".".join(str(p) for p in first["loc"])
        raise DocumentError(f"{error.error_count()} problem(s); first: {place}: {first['msg']}") from error
    if len(snapshot.assets) > MAX_ASSETS:
        raise DocumentError(f"a snapshot may hold at most {MAX_ASSETS} assets")
    if not snapshot.accounts:
        raise DocumentError("a snapshot must name at least one account")
    if len({a.id for a in snapshot.assets}) != len(snapshot.assets):
        raise DocumentError("asset ids must be unique")
    longest = max((len(a.id) for a in snapshot.assets), default=0)
    if longest > MAX_ID_LENGTH:
        raise DocumentError(f"asset ids may have at most {MAX_ID_LENGTH} characters")
    snapshot.source = "upload"
    return snapshot
