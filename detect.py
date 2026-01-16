from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, time
from typing import Deque, Dict, Iterable, List, Optional, Set, Tuple

from .models import AnalysisResult, EvidenceItem, Event, Finding
from .utils import is_offhours, parse_offhours_range
from .mitre import MITRE, unique_techniques


@dataclass
class DetectConfig:
    window_min: int = 10
    brute_force_threshold: int = 8
    spray_users_threshold: int = 6
    suspicious_success_failures: int = 3
    invalid_user_threshold: int = 6
    sudo_burst_threshold: int = 6
    offhours_start: str = "20:00"
    offhours_end: str = "06:00"


def analyze(events: List[Event], config: DetectConfig) -> AnalysisResult:
    window = timedelta(minutes=config.window_min)
    off_start, off_end = parse_offhours_range(config.offhours_start, config.offhours_end)

    findings: List[Finding] = []

    # Stats scaffolding
    stats: Dict[str, object] = {
        "total_events": len(events),
        "by_action": defaultdict(int),
        "by_program": defaultdict(int),
        "unique_src_ips": 0,
        "unique_users": 0,
        "time_range": None,
    }

    src_ips: Set[str] = set()
    users: Set[str] = set()
    if events:
        stats["time_range"] = {
            "start": events[0].timestamp.isoformat(),
            "end": events[-1].timestamp.isoformat(),
        }

    for e in events:
        stats["by_action"][e.action] += 1
        stats["by_program"][e.program] += 1
        if e.src_ip:
            src_ips.add(e.src_ip)
        if e.username:
            users.add(e.username)

    stats["unique_src_ips"] = len(src_ips)
    stats["unique_users"] = len(users)

    findings.extend(_detect_bruteforce(events, window, config))
    findings.extend(_detect_spraying(events, window, config))
    findings.extend(_detect_suspicious_success(events, window, config))
    findings.extend(_detect_invalid_user_probing(events, window, config))
    findings.extend(_detect_sudo_bursts(events, window, config))
    findings.extend(_detect_offhours_success(events, off_start, off_end))

    # Sort findings by severity then time (best-effort)
    sev_rank = {"High": 0, "Medium": 1, "Low": 2}

    def _finding_sort_key(f: Finding) -> Tuple[int, datetime]:
        t = f.evidence[0].timestamp if f.evidence else datetime.min
        return sev_rank.get(f.severity, 9), t

    findings.sort(key=_finding_sort_key)

    # Normalize defaultdicts for JSON
    stats["by_action"] = dict(stats["by_action"])  # type: ignore
    stats["by_program"] = dict(stats["by_program"])  # type: ignore

    return AnalysisResult(events=events, findings=findings, stats=stats)


def _detect_bruteforce(events: List[Event], window: timedelta, config: DetectConfig) -> List[Finding]:
    by_ip: Dict[str, Deque[Event]] = defaultdict(deque)
    findings: List[Finding] = []

    for e in events:
        if e.action not in {"ssh_fail", "ssh_fail_invalid"}:
            continue
        if not e.src_ip:
            continue

        dq = by_ip[e.src_ip]
        dq.append(e)
        while dq and (e.timestamp - dq[0].timestamp) > window:
            dq.popleft()

        if len(dq) == config.brute_force_threshold:
            evidence = [EvidenceItem(x.timestamp, x.raw) for x in list(dq)[-min(len(dq), 8):]]
            ip = e.src_ip
            users = sorted({x.username for x in dq if x.username})
            findings.append(
                Finding(
                    id=f"BF-{ip}-{int(e.timestamp.timestamp())}",
                    title="Potential SSH brute-force activity",
                    severity="High",
                    summary=(
                        f"Detected {len(dq)} SSH authentication failures from {ip} within "
                        f"{config.window_min} minutes. Targeted users: {', '.join(users[:8]) or 'unknown'}."
                    ),
                    recommendation=(
                        "Block or rate-limit the source IP, review exposed SSH access, "
                        "enforce key-based auth, and check for successful compromise."
                    ),
                    evidence=evidence,
                    tags=["ssh", "bruteforce"],
                    impacted_entities={"ips": [ip], "users": users[:20]},
                    mitre=MITRE["BRUTE_FORCE"],
                )
            )

    return findings


def _detect_spraying(events: List[Event], window: timedelta, config: DetectConfig) -> List[Finding]:
    # For each IP: track (events in window, unique usernames)
    by_ip: Dict[str, Deque[Event]] = defaultdict(deque)
    by_ip_users: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    findings: List[Finding] = []

    for e in events:
        if e.action not in {"ssh_fail", "ssh_fail_invalid"}:
            continue
        if not e.src_ip:
            continue

        ip = e.src_ip
        dq = by_ip[ip]
        dq.append(e)
        if e.username:
            by_ip_users[ip][e.username] += 1

        # Slide window
        while dq and (e.timestamp - dq[0].timestamp) > window:
            old = dq.popleft()
            if old.username:
                by_ip_users[ip][old.username] -= 1
                if by_ip_users[ip][old.username] <= 0:
                    del by_ip_users[ip][old.username]

        distinct_users = len(by_ip_users[ip])
        if distinct_users == config.spray_users_threshold:
            users = sorted(by_ip_users[ip].keys())
            evidence = [EvidenceItem(x.timestamp, x.raw) for x in list(dq)[-min(len(dq), 10):]]
            findings.append(
                Finding(
                    id=f"SPRAY-{ip}-{int(e.timestamp.timestamp())}",
                    title="Possible password spraying",
                    severity="High",
                    summary=(
                        f"Detected attempts against {distinct_users} distinct usernames from {ip} within "
                        f"{config.window_min} minutes (spraying pattern)."
                    ),
                    recommendation=(
                        "Investigate the source IP, enable MFA where possible, review account lockout policies, "
                        "and check if any targeted accounts authenticated successfully."
                    ),
                    evidence=evidence,
                    tags=["ssh", "password_spraying"],
                    impacted_entities={"ips": [ip], "users": users[:30]},
                    mitre=MITRE["PASSWORD_SPRAYING"],
                )
            )

    return findings


def _detect_suspicious_success(events: List[Event], window: timedelta, config: DetectConfig) -> List[Finding]:
    findings: List[Finding] = []

    # Track recent failures by (ip, user) and by user
    recent_fail_by_key: Dict[Tuple[Optional[str], Optional[str]], Deque[Event]] = defaultdict(deque)

    for e in events:
        if e.action in {"ssh_fail", "ssh_fail_invalid"}:
            key = (e.src_ip, e.username)
            dq = recent_fail_by_key[key]
            dq.append(e)
            while dq and (e.timestamp - dq[0].timestamp) > window:
                dq.popleft()

        if e.action == "ssh_success":
            key = (e.src_ip, e.username)
            dq = recent_fail_by_key.get(key)
            if dq and len(dq) >= config.suspicious_success_failures:
                ip = e.src_ip or "unknown"
                user = e.username or "unknown"
                evidence = [EvidenceItem(x.timestamp, x.raw) for x in list(dq)[-min(len(dq), 6):]]
                evidence.append(EvidenceItem(e.timestamp, e.raw))
                findings.append(
                    Finding(
                        id=f"SUSSUCC-{ip}-{user}-{int(e.timestamp.timestamp())}",
                        title="Suspicious SSH success after repeated failures",
                        severity="High",
                        summary=(
                            f"Successful SSH login for '{user}' from {ip} occurred after "
                            f"{len(dq)} recent authentication failures within {config.window_min} minutes."
                        ),
                        recommendation=(
                            "Validate whether this login was legitimate. If not expected, rotate credentials/keys, "
                            "inspect the host for persistence, and review other accounts and logs for lateral movement."
                        ),
                        evidence=evidence,
                        tags=["ssh", "compromise_suspected"],
                        impacted_entities={"ips": [ip], "users": [user]},
                        mitre=unique_techniques(MITRE["VALID_ACCOUNTS"] + MITRE["BRUTE_FORCE"]),
                    )
                )

    return findings


def _detect_invalid_user_probing(events: List[Event], window: timedelta, config: DetectConfig) -> List[Finding]:
    by_ip: Dict[str, Deque[Event]] = defaultdict(deque)
    findings: List[Finding] = []

    for e in events:
        if e.action not in {"ssh_invalid_user", "ssh_fail_invalid"}:
            continue
        if not e.src_ip:
            continue

        ip = e.src_ip
        dq = by_ip[ip]
        dq.append(e)
        while dq and (e.timestamp - dq[0].timestamp) > window:
            dq.popleft()

        if len(dq) == config.invalid_user_threshold:
            users = sorted({x.username for x in dq if x.username})
            evidence = [EvidenceItem(x.timestamp, x.raw) for x in list(dq)[-min(len(dq), 10):]]
            findings.append(
                Finding(
                    id=f"INVUSR-{ip}-{int(e.timestamp.timestamp())}",
                    title="Invalid user enumeration / probing",
                    severity="Medium",
                    summary=(
                        f"Detected {len(dq)} attempts for invalid or non-existent users from {ip} within "
                        f"{config.window_min} minutes."
                    ),
                    recommendation=(
                        "Consider blocking the source IP and reducing SSH exposure. Confirm whether user enumeration "
                        "signals broader scanning activity."
                    ),
                    evidence=evidence,
                    tags=["ssh", "enumeration"],
                    impacted_entities={"ips": [ip], "users": users[:30]},
                    mitre=MITRE["ACCOUNT_DISCOVERY"],
                )
            )

    return findings


def _detect_sudo_bursts(events: List[Event], window: timedelta, config: DetectConfig) -> List[Finding]:
    by_user: Dict[str, Deque[Event]] = defaultdict(deque)
    findings: List[Finding] = []

    for e in events:
        if e.action not in {"sudo", "sudo_fail"}:
            continue
        if not e.username:
            continue

        user = e.username
        dq = by_user[user]
        dq.append(e)
        while dq and (e.timestamp - dq[0].timestamp) > window:
            dq.popleft()

        if len(dq) == config.sudo_burst_threshold:
            cmds = []
            for x in dq:
                c = x.metadata.get("command") if x.metadata else None
                if c:
                    cmds.append(str(c))
            evidence = [EvidenceItem(x.timestamp, x.raw) for x in list(dq)[-min(len(dq), 10):]]
            findings.append(
                Finding(
                    id=f"SUDO-{user}-{int(e.timestamp.timestamp())}",
                    title="Privilege escalation activity spike (sudo)",
                    severity="Medium",
                    summary=(
                        f"User '{user}' executed {len(dq)} sudo-related events within {config.window_min} minutes. "
                        f"Commands observed: {', '.join(cmds[:4]) + ('...' if len(cmds) > 4 else '')}"
                    ),
                    recommendation=(
                        "Confirm whether this activity was expected (admin maintenance). If not, investigate for account "
                        "compromise, review sudoers, and correlate with authentication events."
                    ),
                    evidence=evidence,
                    tags=["sudo", "privilege_escalation"],
                    impacted_entities={"users": [user]},
                    mitre=MITRE["SUDO_AND_SUDO_CACHING"],
                )
            )

    return findings


def _detect_offhours_success(events: List[Event], start: time, end: time) -> List[Finding]:
    findings: List[Finding] = []
    for e in events:
        if e.action != "ssh_success":
            continue
        if is_offhours(e.timestamp, start, end):
            ip = e.src_ip or "unknown"
            user = e.username or "unknown"
            findings.append(
                Finding(
                    id=f"OFFHRS-{ip}-{user}-{int(e.timestamp.timestamp())}",
                    title="Off-hours SSH login",
                    severity="Low",
                    summary=f"User '{user}' logged in via SSH from {ip} during off-hours.",
                    recommendation=(
                        "Verify whether the login aligns with expected admin/remote work patterns. If unexpected, "
                        "review account activity and enforce MFA / key-based access."
                    ),
                    evidence=[EvidenceItem(e.timestamp, e.raw)],
                    tags=["ssh", "anomaly"],
                    impacted_entities={"ips": [ip], "users": [user]},
                    mitre=unique_techniques(MITRE["VALID_ACCOUNTS"] + MITRE["REMOTE_SERVICES_SSH"]),
                )
            )

    return findings
