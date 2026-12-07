"""Maintenance windows: when may a machine be changed?

A window is "these weekdays, from this local time, for this many minutes, in this time zone", for the whole
organization or for one group. A machine is *restricted* when at least one active window applies to it (an
organization-wide one, or one for a group it belongs to); a restricted machine only gets real update jobs while one of
those windows is open. A machine with no applicable window is unrestricted, as before this feature.

Weekdays are numbered like Python's: 0 = Monday ... 6 = Sunday. Times are wall-clock times in the window's own zone, so
a 02:00 window stays at 02:00 across daylight saving; a window may run past midnight (22:00 for 240 minutes) and the
part after midnight belongs to the window that started the evening before.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

MAX_WINDOWS = 20
DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
HORIZON_DAYS = 9  # a weekly window always has an occurrence within a week plus its own length


@dataclass(frozen=True)
class Window:
    id: UUID | None
    name: str
    group_id: UUID | None
    days: tuple[int, ...]
    start: time
    minutes: int
    tz: str


def valid_zone(name: str) -> bool:
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return False
    return True


def occurrences(w: Window, after: datetime, limit_days: int = HORIZON_DAYS) -> list[tuple[datetime, datetime]]:
    """Every (start, end) of this window, in UTC, whose end is later than `after`, earliest first."""
    zone = ZoneInfo(w.tz)
    first: date = after.astimezone(zone).date() - timedelta(days=1)  # yesterday's late window may still be open
    found: list[tuple[datetime, datetime]] = []
    for offset in range(limit_days + 2):
        day = first + timedelta(days=offset)
        if day.weekday() not in w.days:
            continue
        begin = datetime.combine(day, w.start, tzinfo=zone).astimezone(UTC)
        end = begin + timedelta(minutes=w.minutes)
        if end > after:
            found.append((begin, end))
    return found


def next_slot(windows: list[Window], after: datetime) -> tuple[datetime, datetime] | None:
    """The first slot (across all windows) that has not ended by `after`: open now when its start is <= after."""
    best: tuple[datetime, datetime] | None = None
    for w in windows:
        for begin, end in occurrences(w, after):
            if best is None or (begin, end) < best:
                best = (begin, end)
            break  # occurrences are in order; the first is this window's earliest
    if best is None:
        return None
    # Windows can overlap: if the earliest slot is open now, extend it through any overlapping or touching slot.
    if best[0] <= after:
        end = best[1]
        changed = True
        while changed:
            changed = False
            for w in windows:
                for begin, e in occurrences(w, after):
                    if begin <= end < e:
                        end, changed = e, True
        best = (best[0], end)
    return best


@dataclass(frozen=True)
class State:
    restricted: bool
    open_now: bool
    opens_at: datetime | None  # start of the next slot when closed
    closes_at: datetime | None  # end of the current slot when open (or of the next one when closed)


def state(windows: list[Window], now: datetime) -> State:
    if not windows:
        return State(False, True, None, None)
    slot = next_slot(windows, now)
    if slot is None:
        return State(True, False, None, None)
    if slot[0] <= now:
        return State(True, True, None, slot[1])
    return State(True, False, slot[0], slot[1])


def row_to_window(r) -> Window:
    return Window(r.id, r.name, r.group_id, tuple(sorted(r.days)), r.start_time, r.duration_minutes, r.timezone)


async def for_machines(conn: AsyncConnection, org_id: UUID, agent_ids: list[UUID]) -> dict[UUID, list[Window]]:
    """Active windows that apply to each machine: organization-wide ones plus those of its groups."""
    if not agent_ids:
        return {}
    rows = (
        await conn.execute(
            text(
                """SELECT w.id, w.name, w.group_id, w.days, w.start_time, w.duration_minutes, w.timezone
                   FROM maintenance_windows w WHERE w.org_id = :o AND w.is_active"""
            ),
            {"o": org_id},
        )
    ).all()
    if not rows:
        return {a: [] for a in agent_ids}
    members: dict[UUID, set[UUID]] = {a: set() for a in agent_ids}
    for m in await conn.execute(
        text("SELECT agent_id, group_id FROM machine_group_members WHERE org_id = :o AND agent_id = ANY(:ids)"),
        {"o": org_id, "ids": agent_ids},
    ):
        members[m.agent_id].add(m.group_id)
    out: dict[UUID, list[Window]] = {}
    for a in agent_ids:
        out[a] = [row_to_window(r) for r in rows if r.group_id is None or r.group_id in members[a]]
    return out


def describe(w: Window) -> str:
    days = ", ".join(DAY_NAMES[d] for d in w.days) if len(w.days) < 7 else "every day"
    end = (datetime.combine(date(2000, 1, 3), w.start) + timedelta(minutes=w.minutes)).time()
    return f"{days} {w.start.strftime('%H:%M')}-{end.strftime('%H:%M')} ({w.tz})"
