from __future__ import annotations

import json
import time
from typing import Any

import pytest

from collectors.base import CollectorError, merge
from collectors.documents import DocumentError, load_json
from collectors.fixture import FIXTURES, FixtureCollector, parse_upload


def test_valid_json() -> None:
    assert load_json(b'\xef\xbb\xbf{"a": ["]]]]", "\\"[["]}') == {"a": ["]]]]", '"[[']}


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"[" * 100_000, "nested deeper"),
        (b'{"a":' * 61 + b"1" + b"}" * 61, "nested deeper"),
        (b"[" + b" " * 2000 + b"]", "larger than"),
        (b"[1, NaN]", "NaN"),
        (b"[1, Infinity]", "Infinity"),
        (b"{", "not valid JSON"),
        (b"", "not valid JSON"),
        (b"\xff\xfe", "not valid JSON"),
        (b'["\\ud800"]', "not valid JSON"),
        (b"[" + b"9" * 5000 + b"]", "larger than|not valid JSON"),
    ],
)
def test_hostile_input_is_refused(raw: bytes, message: str) -> None:
    limit = 1000 if b"  " in raw else 1_000_000
    with pytest.raises(DocumentError, match=message):
        load_json(raw, max_bytes=limit)


def test_token_scan_is_linear() -> None:
    raw = b'["' + b'\\"' * 1_000_000 + b'"]'
    started = time.perf_counter()
    load_json(raw)
    unterminated = b'["' + b"\\" * 1_000_001
    with pytest.raises(DocumentError):
        load_json(unterminated)
    with pytest.raises(DocumentError):
        load_json(b'"' + b'\\"' * 1_000_000)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("name", FIXTURES)
def test_shipped_fixtures_load(name: str) -> None:
    assert FixtureCollector(name).collect().synthetic


@pytest.mark.parametrize("name", ["../secrets", "/etc/passwd", "", "meridian-week-1.json"])
def test_fixture_names_are_not_paths(name: str) -> None:
    with pytest.raises(CollectorError):
        FixtureCollector(name)


def export(**changes: Any) -> bytes:
    document = json.loads(FixtureCollector("meridian-week-1").collect().model_dump_json())
    document.update(changes)
    return json.dumps(document).encode()


def test_upload_round_trip() -> None:
    snapshot = parse_upload(export())
    assert snapshot.source == "upload" and snapshot.synthetic and len(snapshot.assets) > 60


ASSET = {"id": "x", "type": "aws.s3.bucket", "account_id": "1"}


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"[]", "JSON object"),
        (export(schema_version=99), "schema_version"),
        (export(surprise=1), "surprise"),
        (export(assets=[{"id": 1}]), "problem"),
        (export(assets=[ASSET, ASSET]), "unique"),
        (export(accounts=[]), "at least one account"),
    ],
)
def test_bad_uploads_are_refused(raw: bytes, message: str) -> None:
    with pytest.raises(DocumentError, match=message):
        parse_upload(raw)


def test_merge_rejects_mixed_and_empty_input() -> None:
    first = FixtureCollector("meridian-week-1").collect()
    with pytest.raises(CollectorError):
        merge([], first.collected_at)
    with pytest.raises(CollectorError):
        merge([first, first.model_copy(update={"provider": "gcp"})], first.collected_at)
    assert len(merge([first, first], first.collected_at).assets) == len(first.assets)
