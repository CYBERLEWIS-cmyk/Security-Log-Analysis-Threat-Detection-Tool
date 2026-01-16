from __future__ import annotations

import re
from datetime import datetime, time
from typing import Optional, Tuple

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)

PROG_RE = re.compile(r"^(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")


def parse_syslog_timestamp(mon: str, day: str, hms: str, year: int) -> datetime:
    month = _MONTHS.get(mon)
    if not month:
        raise ValueError(f"Unknown month: {mon}")
    return datetime(year, month, int(day), int(hms[0:2]), int(hms[3:5]), int(hms[6:8]))


def parse_offhours_range(start_hhmm: str, end_hhmm: str) -> Tuple[time, time]:
    sh, sm = start_hhmm.split(":")
    eh, em = end_hhmm.split(":")
    return time(int(sh), int(sm)), time(int(eh), int(em))


def is_offhours(ts: datetime, start: time, end: time) -> bool:
    """Off-hours period that can cross midnight (e.g., 20:00–06:00)."""
    t = ts.time()
    if start <= end:
        return start <= t <= end
    # crosses midnight
    return t >= start or t <= end


def safe_int(x: Optional[str]) -> Optional[int]:
    try:
        return int(x) if x is not None else None
    except Exception:
        return None
