"""Keeps the last analyses in memory for the IAM explorer and what-if questions."""

from __future__ import annotations

import threading
from collections import OrderedDict

from sqlalchemy.orm import Session

from attack_paths.analysis import Analysis, RiskContext, analyze
from backend.app import models as m
from backend.app.services.store import load_context, load_snapshot


class AnalysisCache:
    def __init__(self, size: int = 2) -> None:
        self._size = size
        self._items: OrderedDict[tuple[int, int], tuple[Analysis, RiskContext]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, db: Session, scan: m.Scan) -> tuple[Analysis, RiskContext]:
        """The analysis behind the stored results, rebuilt from the snapshot if necessary.

        The lock is held while computing, so that parallel requests do not repeat the work.
        """
        key = (scan.id, scan.analysis_version)
        with self._lock:
            if key not in self._items:
                context = load_context(scan)
                self._items[key] = (analyze(load_snapshot(db, scan), context), context)
                while len(self._items) > self._size:
                    self._items.popitem(last=False)
            self._items.move_to_end(key)
            return self._items[key]
