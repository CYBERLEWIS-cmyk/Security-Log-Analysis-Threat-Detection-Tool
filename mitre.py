"""MITRE ATT&CK technique mappings used by LogSentinel.

This module enriches detections with MITRE ATT&CK technique IDs, short names,
and official URLs.

Notes:
- Mappings are best-effort for portfolio/demo purposes.
- Validate technique selection for real operational use.
"""

from __future__ import annotations

from typing import Dict, List


def technique_url(tech_id: str) -> str:
    """Return the official ATT&CK technique URL for an ID.

    Examples:
      T1110      -> https://attack.mitre.org/techniques/T1110/
      T1110.003  -> https://attack.mitre.org/techniques/T1110/003/
    """
    if "." in tech_id:
        base, sub = tech_id.split(".", 1)
        sub = sub.zfill(3)
        return f"https://attack.mitre.org/techniques/{base}/{sub}/"
    return f"https://attack.mitre.org/techniques/{tech_id}/"


def technique(tech_id: str, name: str) -> Dict[str, str]:
    return {"id": tech_id, "name": name, "url": technique_url(tech_id)}


def unique_techniques(items: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Deduplicate techniques by ID while preserving order."""
    seen = set()
    out: List[Dict[str, str]] = []
    for t in items:
        tid = t.get("id")
        if not tid or tid in seen:
            continue
        seen.add(tid)
        out.append(t)
    return out


# Canonical techniques used in this demo
MITRE: Dict[str, List[Dict[str, str]]] = {
    "BRUTE_FORCE": [technique("T1110", "Brute Force")],
    "PASSWORD_SPRAYING": [technique("T1110.003", "Password Spraying")],
    "VALID_ACCOUNTS": [technique("T1078", "Valid Accounts")],
    "ACCOUNT_DISCOVERY": [technique("T1087", "Account Discovery")],
    "SUDO_AND_SUDO_CACHING": [technique("T1548.003", "Sudo and Sudo Caching")],
    "REMOTE_SERVICES_SSH": [technique("T1021.004", "Remote Services: SSH")],
}
