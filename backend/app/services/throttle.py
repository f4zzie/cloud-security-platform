"""Limits for password attempts: per account and per source, atomic, and hard to turn against the account owner.

An attempt is counted *before* the password is checked, in one INSERT ... ON CONFLICT DO UPDATE per key. The
database serialises these statements, so parallel requests cannot all see the same old count. A success gives its
own reservation back.

After the free attempts the wait doubles from 30 seconds up to a cap. Nothing is locked for good:

* one name from one source: the full cap,
* one source over all names (password spraying): five minutes,
* one name over all sources (distributed guessing): one minute, because strangers can cause it.

A browser that signed in before carries a signed device cookie. It is counted on its own, so strangers cannot
lock the owner out (the "device cookie" scheme of the OWASP wiki).
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, delete, func, literal, or_, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from backend.app.models import LoginThrottle

FIRST_WAIT = timedelta(seconds=30)
SOURCE_LONGEST = timedelta(minutes=5)
ACCOUNT_LONGEST = timedelta(minutes=1)
SOURCE_FACTOR = 5  # one address may serve many people
ACCOUNT_FACTOR = 10


@dataclass(frozen=True)
class Limit:
    key: str
    attempts: int  # free attempts before the first wait
    longest: timedelta
    personal: bool  # a success clears it; shared counters only get the reservation back


def source_of(address: str) -> str:
    """One IPv6 customer owns a whole /64, so single addresses would be free to rotate."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return address[:64]
    if isinstance(ip, ipaddress.IPv6Address):
        return str(ip.ipv4_mapped or ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def login_limits(
    name: str, address: str, device: str | None, attempts: int, window: timedelta
) -> list[Limit]:
    if device:
        return [Limit(f"device:{device}", attempts, window, True)]
    source = source_of(address)
    return [
        Limit(f"account:{name}", attempts * ACCOUNT_FACTOR, min(ACCOUNT_LONGEST, window), False),
        Limit(f"pair:{source}|{name}", attempts, window, True),
        Limit(f"source:{source}", attempts * SOURCE_FACTOR, min(SOURCE_LONGEST, window), False),
    ]


def _waits(longest: timedelta) -> list[timedelta]:
    waits = [min(FIRST_WAIT, longest)]
    while waits[-1] < longest:
        waits.append(min(waits[-1] * 2, longest))
    return waits


def _count(db: Session, limit: Limit, window: timedelta, moment: datetime) -> Any:
    """Counts one attempt and returns a row, or changes nothing and returns none while the key is blocked."""
    row = LoginThrottle
    kind = row.blocked_until.type
    failures = case((row.last_at < moment - window, 1), else_=row.failures + 1)
    steps = list(enumerate(_waits(limit.longest)))
    blocked = case(
        *((failures >= limit.attempts + n, literal(moment + wait, kind)) for n, wait in reversed(steps))
    )
    insert = postgresql.insert if db.get_bind().dialect.name == "postgresql" else sqlite.insert
    first = moment + steps[0][1] if limit.attempts <= 1 else None
    statement = insert(row).values(key=limit.key, failures=1, last_at=moment, blocked_until=first)
    return statement.on_conflict_do_update(
        index_elements=[row.key],
        set_={"failures": failures, "last_at": moment, "blocked_until": blocked},
        where=or_(row.blocked_until.is_(None), row.blocked_until <= moment),
    ).returning(row.failures)


def reserve(db: Session, limits: Sequence[Limit], window: timedelta, moment: datetime) -> int:
    """Counts the attempt against every limit, or against none. Returns the seconds to wait, 0 if it may go ahead.

    Commits, so that no lock is held while the password is hashed.
    """
    for limit in sorted(limits, key=lambda item: item.key):  # one order for all, so that no two can deadlock
        if db.execute(_count(db, limit, window, moment)).first() is None:
            db.rollback()
            until = db.scalar(
                select(func.max(LoginThrottle.blocked_until)).where(
                    LoginThrottle.key.in_([i.key for i in limits])
                )
            )
            return max(1, math.ceil((until - moment).total_seconds())) if until else 1
    db.commit()
    return 0


def release(db: Session, limits: Iterable[Limit]) -> None:
    """After a success: forget personal failures and give back what this attempt took from shared counters."""
    for limit in sorted(limits, key=lambda item: item.key):
        if limit.personal:
            db.execute(delete(LoginThrottle).where(LoginThrottle.key == limit.key))
        else:
            db.execute(
                update(LoginThrottle)
                .where(LoginThrottle.key == limit.key, LoginThrottle.failures > 0)
                .values(failures=LoginThrottle.failures - 1, blocked_until=None)
            )


def prune(db: Session, window: timedelta, moment: datetime) -> None:
    """Removes counters nobody touched for a whole window. Rows in use by others are left for the next time."""
    stale = select(LoginThrottle.key).where(LoginThrottle.last_at < moment - window).limit(1000)
    if keys := db.scalars(stale.with_for_update(skip_locked=True)).all():
        db.execute(delete(LoginThrottle).where(LoginThrottle.key.in_(keys)))


def unlock(db: Session, name: str) -> int:
    """For the operator at the host: ends every wait that concerns this name."""
    key = LoginThrottle.key
    match = or_(key == f"account:{name}", key.startswith("pair:") & key.endswith(f"|{name}", autoescape=True))
    return len(db.scalars(delete(LoginThrottle).where(match).returning(key)).all())
