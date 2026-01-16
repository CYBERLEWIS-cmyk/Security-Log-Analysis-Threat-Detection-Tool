from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, List, Optional

from .models import Event
from .utils import PROG_RE, SYSLOG_RE, parse_syslog_timestamp, safe_int

# Common SSHD patterns
RE_SSH_FAIL = re.compile(
    r"Failed password for (?:(invalid user) )?(?P<user>[\w.\-]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+) ssh2"  # noqa: E501
)
RE_SSH_SUCCESS = re.compile(
    r"Accepted (?P<method>\w+) for (?P<user>[\w.\-]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+) ssh2"  # noqa: E501
)
RE_INVALID_USER = re.compile(
    r"Invalid user (?P<user>[\w.\-]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"  # noqa: E501
)

# sudo patterns
RE_SUDO = re.compile(
    r"(?P<actor>[\w.\-]+) : (?P<rest>.*?)(?:; )?COMMAND=(?P<cmd>.*)$"
)
RE_SUDO_FAIL = re.compile(r"authentication failure;.*ruser=(?P<actor>[\w.\-]+)")


@dataclass
class ParseConfig:
    year: int


def parse_lines(lines: Iterable[str], config: ParseConfig) -> List[Event]:
    events: List[Event] = []
    for line in lines:
        raw = line.rstrip("\n")
        if not raw.strip():
            continue

        m = SYSLOG_RE.match(raw)
        if not m:
            # Fallback: unknown format
            continue

        ts = parse_syslog_timestamp(m.group("mon"), m.group("day"), m.group("hms"), config.year)
        host = m.group("host")
        rest = m.group("rest")

        pm = PROG_RE.match(rest)
        if pm:
            program = pm.group("prog")
            msg = pm.group("msg")
        else:
            program = "unknown"
            msg = rest

        ev = _event_from_message(ts, host, program, msg, raw)
        if ev:
            events.append(ev)

    events.sort(key=lambda e: e.timestamp)
    return events


def parse_file(path: str, year: int) -> List[Event]:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return parse_lines(f, ParseConfig(year=year))


def _event_from_message(ts: datetime, host: str, program: str, msg: str, raw: str) -> Optional[Event]:
    p = program.lower()

    # SSH
    if "sshd" in p:
        mf = RE_SSH_FAIL.search(msg)
        if mf:
            invalid = mf.group(1) is not None
            user = mf.group("user")
            ip = mf.group("ip")
            port = safe_int(mf.group("port"))
            return Event(
                timestamp=ts,
                host=host,
                program=program,
                raw=raw,
                action="ssh_fail_invalid" if invalid else "ssh_fail",
                username=user,
                src_ip=ip,
                src_port=port,
            )

        ms = RE_SSH_SUCCESS.search(msg)
        if ms:
            user = ms.group("user")
            ip = ms.group("ip")
            port = safe_int(ms.group("port"))
            method = ms.group("method")
            return Event(
                timestamp=ts,
                host=host,
                program=program,
                raw=raw,
                action="ssh_success",
                username=user,
                src_ip=ip,
                src_port=port,
                auth_method=method,
            )

        mi = RE_INVALID_USER.search(msg)
        if mi:
            return Event(
                timestamp=ts,
                host=host,
                program=program,
                raw=raw,
                action="ssh_invalid_user",
                username=mi.group("user"),
                src_ip=mi.group("ip"),
            )

        return Event(timestamp=ts, host=host, program=program, raw=raw, action="ssh_other")

    # sudo
    if p == "sudo" or "sudo" in p:
        mfail = RE_SUDO_FAIL.search(msg)
        if mfail:
            return Event(
                timestamp=ts,
                host=host,
                program=program,
                raw=raw,
                action="sudo_fail",
                username=mfail.group("actor"),
            )

        msudo = RE_SUDO.search(msg)
        if msudo:
            actor = msudo.group("actor")
            cmd = (msudo.group("cmd") or "").strip()
            return Event(
                timestamp=ts,
                host=host,
                program=program,
                raw=raw,
                action="sudo",
                username=actor,
                metadata={"command": cmd},
            )

        return Event(timestamp=ts, host=host, program=program, raw=raw, action="sudo_other")

    # default: keep a lightweight footprint
    return Event(timestamp=ts, host=host, program=program, raw=raw, action="other")
