"""Join isolated alerts into Account Takeover Chains.

Alerts are grouped by userPrincipalName. A cluster starts at a user's first
unassigned alert and takes every later alert within the window of that first
one. It becomes a chain only if it spans at least two MITRE tactics and was
triggered by at least two different log records, so a single event that trips two
rules is not a "chain".
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .detector import SEVERITIES, Alert


@dataclass
class AttackChain:
    chain_id: str
    user_principal_name: str
    severity: str
    start: datetime
    end: datetime
    alerts: list[Alert]
    summary: str
    containment_actions: list = field(default_factory=list)  # set by playbook_mapper

    @property
    def tactics(self) -> list[str]:
        return list(dict.fromkeys(a.mitre_tactic for a in self.alerts))

    @property
    def techniques(self) -> list[tuple[str, str]]:
        return list(dict.fromkeys((a.mitre_id, a.mitre_technique) for a in self.alerts))


def _escalate(alerts: list[Alert]) -> str:
    """One level above the most severe member, capped at critical."""
    highest = max(SEVERITIES.index(a.severity) for a in alerts)
    return SEVERITIES[min(highest + 1, len(SEVERITIES) - 1)]


def _is_chain(alerts: list[Alert]) -> bool:
    # Evaluators list evidence in time order, so the last record is the trigger.
    triggers = {a.evidence[-1]["id"] for a in alerts}
    return len({a.mitre_tactic for a in alerts}) >= 2 and len(triggers) >= 2


def correlate(alerts: list[Alert], window_minutes: int = 60) -> list[AttackChain]:
    by_user: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        if alert.user_principal_name:
            by_user[alert.user_principal_name].append(alert)

    window = timedelta(minutes=window_minutes)
    chains: list[AttackChain] = []
    for user, user_alerts in by_user.items():
        user_alerts.sort(key=lambda a: (a.timestamp, a.rule_id))
        index = 0
        while index < len(user_alerts):
            anchor = user_alerts[index].timestamp
            cluster = [a for a in user_alerts[index:] if a.timestamp - anchor <= window]
            if not _is_chain(cluster):
                index += 1
                continue
            index += len(cluster)
            minutes = (cluster[-1].timestamp - anchor).total_seconds() / 60
            steps = " -> ".join(a.title for a in cluster)
            chains.append(AttackChain(
                chain_id=f"ATO-{anchor:%Y%m%d%H%M}-{user.split('@')[0]}",
                user_principal_name=user,
                severity=_escalate(cluster),
                start=anchor,
                end=cluster[-1].timestamp,
                alerts=cluster,
                summary=f"{len(cluster)} linked alerts for {user} over {minutes:.0f} minutes: {steps}.",
            ))
    return sorted(chains, key=lambda c: c.start)
