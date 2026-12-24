"""Keeps the last analyses in memory for the IAM explorer and what-if questions."""

from __future__ import annotations

import threading
from collections import OrderedDict
from datetime import datetime

from sqlalchemy.orm import Session

from attack_paths.analysis import Analysis, RiskContext, analyze
from backend.app import models as m
from backend.app.services.store import load_context, load_snapshot, require_scan


class AnalysisCache:
    def __init__(self, size: int = 2) -> None:
        self._size = size
        self._items: OrderedDict[tuple[int, datetime, int], tuple[Analysis, RiskContext]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, db: Session, scan: m.Scan) -> tuple[Analysis, RiskContext]:
        """The analysis behind the stored results, rebuilt from the snapshot if necessary.

        The lock is held while computing, so that parallel requests do not repeat the work.
        ``created_at`` belongs to the key because SQLite gives the number of a deleted scan away again.
        """
        key = (scan.id, scan.created_at, scan.analysis_version)
        with self._lock:
            if key not in self._items:
                context, snapshot = load_context(scan), load_snapshot(db, scan)
                require_scan(db, scan)  # what was read is only complete if the scan is still there
                self._items[key] = (analyze(snapshot, context), context)
                while len(self._items) > self._size:
                    self._items.popitem(last=False)
            self._items.move_to_end(key)
            return self._items[key]
