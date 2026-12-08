"""Evaluate YAML-configured identity detection rules against parsed logs.

A rule's ``type`` picks one evaluator function below. Thresholds, severities and
MITRE metadata all come from YAML, so tuning never requires a code change.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

import yaml

from .log_loader import AuditEvent, LogBundle, SignInEvent

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "identity_rules.yml"
SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    id: str
    type: str
    title: str
    mitre_id: str
    mitre_technique: str
    mitre_tactic: str
    severity: str
    description: str
    thresholds: dict[str, Any]
    escalated_severity: str | None = None


@dataclass(frozen=True)
class RuleSet:
    settings: dict[str, Any]
    rules: tuple[Rule, ...]


@dataclass
class Alert:
    alert_id: str
    rule_id: str
    title: str
    mitre_id: str
    mitre_technique: str
    mitre_tactic: str
    severity: str
    timestamp: datetime
    user_principal_name: str | None     # None for campaign-level alerts
    reason: str
    evidence: list[dict[str, Any]]      # untouched raw log records
    context: dict[str, Any] = field(default_factory=dict)
    containment_actions: list = field(default_factory=list)  # set by playbook_mapper


def load_rules(path: str | Path = DEFAULT_RULES_PATH) -> RuleSet:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    rules = tuple(Rule(**entry) for entry in data["rules"])
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate rule id in rules file")
    for rule in rules:
        if rule.type not in EVALUATORS:
            raise ValueError(f"{rule.id}: unknown rule type '{rule.type}'")
        for severity in (rule.severity, rule.escalated_severity):
            if severity is not None and severity not in SEVERITIES:
                raise ValueError(f"{rule.id}: unknown severity '{severity}'")
    return RuleSet(settings=data["settings"], rules=rules)


# --- shared context ---------------------------------------------------------

class _Context:
    def __init__(self, logs: LogBundle, ruleset: RuleSet):
        self.logs = logs
        self.settings = ruleset.settings
        self.rules = {r.id: r for r in ruleset.rules}
        self._corporate = [ipaddress.ip_network(n) for n in self.settings["corporate_ip_ranges"]]
        self._vpn = [ipaddress.ip_network(n) for n in self.settings["vpn_egress_ranges"]]
        self.sign_ins_by_user: dict[str, list[SignInEvent]] = defaultdict(list)
        for event in logs.sign_ins:
            self.sign_ins_by_user[event.user_principal_name].append(event)

    @staticmethod
    def _in(ip: str, networks: list) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in networks)

    def is_vpn(self, ip: str) -> bool:
        return self._in(ip, self._vpn)

    def is_trusted(self, ip: str) -> bool:
        return self._in(ip, self._corporate) or self.is_vpn(ip)

    def is_risky(self, e: SignInEvent) -> bool:
        """A successful, untrusted sign-in that is foreign or flagged as risky."""
        if not e.success or self.is_trusted(e.ip_address):
            return False
        foreign = bool(e.country) and e.country not in self.settings["expected_countries"]
        return foreign or e.risk_level in ("medium", "high")

    def risky_sign_in_before(self, user: str, when: datetime, minutes: int) -> SignInEvent | None:
        start = when - timedelta(minutes=minutes)
        for e in reversed(self.sign_ins_by_user.get(user, [])):
            if start <= e.timestamp <= when and self.is_risky(e):
                return e
        return None


def _alert(rule: Rule, user: str | None, when: datetime, reason: str, events: list,
           severity: str | None = None, **context: Any) -> Alert:
    key = "|".join([rule.id, user or "", *(e.id for e in events)])
    return Alert(
        alert_id=f"{rule.id}-{hashlib.sha256(key.encode()).hexdigest()[:10]}",
        rule_id=rule.id,
        title=rule.title,
        mitre_id=rule.mitre_id,
        mitre_technique=rule.mitre_technique,
        mitre_tactic=rule.mitre_tactic,
        severity=severity or rule.severity,
        timestamp=when,
        user_principal_name=user,
        reason=reason,
        evidence=[e.raw for e in events],
        context=context,
    )


def _bursts(events: list[SignInEvent], window: timedelta,
            qualifies: Callable[[list[SignInEvent]], bool]):
    """Yield non-overlapping groups, each within ``window`` of its first event."""
    start = 0
    while start < len(events):
        end = start
        while end < len(events) and events[end].timestamp - events[start].timestamp <= window:
            end += 1
        group = events[start:end]
        if qualifies(group):
            yield group
            start = end
        else:
            start += 1


# --- evaluators -------------------------------------------------------------

def _spray_bursts(ctx: _Context, rule: Rule):
    t = rule.thresholds
    by_ip: dict[str, list[SignInEvent]] = defaultdict(list)
    for e in ctx.logs.sign_ins:
        if e.error_code in t["error_codes"]:
            by_ip[e.ip_address].append(e)

    def enough_users(group: list[SignInEvent]) -> bool:
        return len({e.user_principal_name for e in group}) >= t["min_distinct_users"]

    for ip, events in by_ip.items():
        for group in _bursts(events, timedelta(minutes=t["window_minutes"]), enough_users):
            # Checked on the whole burst, so that the tail of a brute-force
            # run cannot pass as a spray.
            users = len({e.user_principal_name for e in group})
            if len(group) / users <= t["max_attempts_per_user"]:
                yield ip, group


def password_spray(ctx: _Context, rule: Rule) -> list[Alert]:
    alerts = []
    for ip, group in _spray_bursts(ctx, rule):
        users = sorted({e.user_principal_name for e in group})
        seconds = (group[-1].timestamp - group[0].timestamp).total_seconds()
        reason = (f"{ip} failed {len(group)} sign-ins against {len(users)} different accounts "
                  f"in {seconds / 60:.1f} minutes.")
        alerts.append(_alert(rule, None, group[-1].timestamp, reason, group,
                             source_ip=ip, targeted_users=users))
    return alerts


def spray_success(ctx: _Context, rule: Rule) -> list[Alert]:
    spray_rule = ctx.rules.get(rule.thresholds["spray_rule_id"])
    if spray_rule is None:
        return []
    window = timedelta(minutes=rule.thresholds["success_window_minutes"])
    alerts, seen = [], set()
    for ip, group in _spray_bursts(ctx, spray_rule):
        if ctx.is_trusted(ip):
            continue  # a shared office IP would implicate every colleague
        for e in ctx.logs.sign_ins:
            if (e.success and e.ip_address == ip and e.id not in seen
                    and group[0].timestamp <= e.timestamp <= group[-1].timestamp + window):
                seen.add(e.id)
                failures = [f for f in group if f.user_principal_name == e.user_principal_name]
                reason = (f"{e.user_principal_name} signed in successfully from {ip} "
                          f"({e.city}, {e.country}) while that IP was spraying "
                          f"{len({g.user_principal_name for g in group})} accounts. "
                          "Treat the password as known to the attacker.")
                alerts.append(_alert(rule, e.user_principal_name, e.timestamp, reason,
                                     [*failures, e], source_ip=ip))
    return alerts


def mfa_fatigue(ctx: _Context, rule: Rule) -> list[Alert]:
    t = rule.thresholds
    alerts = []
    for user, events in ctx.sign_ins_by_user.items():
        denials = [e for e in events if e.error_code in t["error_codes"]]
        for group in _bursts(denials, timedelta(minutes=t["window_minutes"]),
                             lambda g: len(g) >= t["min_denials"]):
            last = group[-1].timestamp
            deadline = last + timedelta(minutes=t["success_window_minutes"])
            sources = {e.ip_address for e in group}
            approved = next((e for e in events if e.success and e.ip_address in sources
                             and group[0].timestamp < e.timestamp <= deadline), None)
            minutes = (last - group[0].timestamp).total_seconds() / 60
            reason = f"{len(group)} MFA prompts for {user} were denied in {minutes:.1f} minutes"
            if approved:
                reason += (f", then a sign-in from the same source ({approved.ip_address}) succeeded. "
                           "The user probably approved a prompt to make them stop.")
            else:
                reason += ". No approval followed, but the password is likely compromised."
            alerts.append(_alert(
                rule, user, approved.timestamp if approved else last, reason,
                [*group, approved] if approved else group,
                severity=rule.escalated_severity if approved else None,
                source_ip=group[0].ip_address, approved=approved is not None))
    return alerts


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = (math.sin((p2 - p1) / 2) ** 2
         + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2)
    return 2 * 6371.0 * math.asin(math.sqrt(a))


def impossible_travel(ctx: _Context, rule: Rule) -> list[Alert]:
    t = rule.thresholds
    cooldown = timedelta(minutes=t["cooldown_minutes"])
    alerts = []
    for user, events in ctx.sign_ins_by_user.items():
        located = [e for e in events if e.success and e.latitude is not None
                   and e.longitude is not None and not ctx.is_vpn(e.ip_address)]
        last_alert: datetime | None = None
        for a, b in zip(located, located[1:]):
            distance = haversine_km(a.latitude, a.longitude, b.latitude, b.longitude)
            if distance < t["min_distance_km"]:
                continue
            hours = max((b.timestamp - a.timestamp).total_seconds(), 1) / 3600
            speed = distance / hours
            if speed <= t["max_speed_kmh"]:
                continue
            if last_alert and b.timestamp - last_alert < cooldown:
                continue
            last_alert = b.timestamp
            reason = (f"{user} signed in from {a.city}, {a.country} and then {b.city}, {b.country} "
                      f"{hours * 60:.0f} minutes later: {distance:,.0f} km, "
                      f"which needs {speed:,.0f} km/h.")
            alerts.append(_alert(rule, user, b.timestamp, reason, [a, b],
                                 source_ip=b.ip_address, distance_km=round(distance)))
    return alerts


def device_code_abuse(ctx: _Context, rule: Rule) -> list[Alert]:
    alerts = []
    for e in ctx.logs.sign_ins:
        if not (e.success and e.auth_protocol == "deviceCode") or ctx.is_trusted(e.ip_address):
            continue
        why = []
        if e.country not in ctx.settings["expected_countries"]:
            why.append(f"from an unexpected country ({e.country or 'unknown'})")
        if not e.device_managed:
            why.append("on an unmanaged device")
        if why:
            reason = (f"{e.user_principal_name} completed device code authentication to {e.app} "
                      f"{' and '.join(why)}, from {e.ip_address}. This is the pattern left by "
                      "device code phishing.")
            alerts.append(_alert(rule, e.user_principal_name, e.timestamp, reason, [e],
                                 source_ip=e.ip_address, app=e.app))
    return alerts


def _target_name(event: AuditEvent) -> str:
    for target in event.target_resources:
        name = target.get("userPrincipalName") or target.get("displayName")
        if name:
            return str(name)
    return "unknown target"


def _target_id(event: AuditEvent) -> str:
    return str(event.target_resources[0].get("id") or "") if event.target_resources else ""


def audit_after_risky_signin(ctx: _Context, rule: Rule) -> list[Alert]:
    t = rule.thresholds
    alerts = []
    for a in ctx.logs.audits:
        if a.activity not in t["activities"] or not a.success:
            continue
        risky = ctx.risky_sign_in_before(a.initiator, a.timestamp, t["lookback_minutes"])
        if risky is None:
            continue
        minutes = (a.timestamp - risky.timestamp).total_seconds() / 60
        reason = (f"{a.initiator} performed '{a.activity}' on {_target_name(a)} {minutes:.0f} "
                  f"minutes after a risky sign-in from {risky.ip_address} "
                  f"({risky.city}, {risky.country}).")
        alerts.append(_alert(rule, a.initiator, a.timestamp, reason, [risky, a],
                             source_ip=risky.ip_address, target=_target_name(a),
                             target_id=_target_id(a)))
    return alerts


def privileged_role_assignment(ctx: _Context, rule: Rule) -> list[Alert]:
    t = rule.thresholds
    alerts = []
    for a in ctx.logs.audits:
        if a.activity != "Add member to role" or not a.success:
            continue
        if a.initiator in t["excluded_initiators"]:
            continue
        role = a.modified_property("Role.DisplayName").strip('"')
        if role not in t["privileged_roles"]:
            continue
        risky = ctx.risky_sign_in_before(a.initiator, a.timestamp, t["lookback_minutes"])
        reason = f"{a.initiator} added {_target_name(a)} to the '{role}' role outside PIM."
        if risky:
            reason += f" The actor had a risky sign-in from {risky.ip_address} beforehand."
        alerts.append(_alert(
            rule, a.initiator, a.timestamp, reason, [risky, a] if risky else [a],
            severity=rule.escalated_severity if risky else None,
            role=role, target=_target_name(a), target_id=_target_id(a)))
    return alerts


def risky_oauth_consent(ctx: _Context, rule: Rule) -> list[Alert]:
    high_risk = {s.lower(): s for s in rule.thresholds["high_risk_scopes"]}
    alerts = []
    for a in ctx.logs.audits:
        if a.activity != "Consent to application" or not a.success:
            continue
        granted = a.modified_property("ConsentAction.Permissions").replace(",", " ").replace('"', " ")
        matched = sorted({high_risk[s.lower()] for s in granted.split() if s.lower() in high_risk})
        if matched:
            reason = (f"{a.initiator} consented to '{_target_name(a)}', granting high-risk "
                      f"permissions: {', '.join(matched)}.")
            alerts.append(_alert(rule, a.initiator, a.timestamp, reason, [a],
                                 app=_target_name(a), target_id=_target_id(a), scopes=matched))
    return alerts


def _policy_state(value: str) -> str:
    try:
        parsed = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return ""
    return str(parsed.get("state") or "") if isinstance(parsed, dict) else ""


def conditional_access_tamper(ctx: _Context, rule: Rule) -> list[Alert]:
    alerts = []
    for a in ctx.logs.audits:
        if not a.success:
            continue
        if a.activity == "Delete conditional access policy":
            change = "deleted"
        elif a.activity == "Update conditional access policy":
            old = _policy_state(a.modified_property("ConditionalAccessPolicy", "oldValue"))
            new = _policy_state(a.modified_property("ConditionalAccessPolicy", "newValue"))
            if old != "enabled" or new in ("", "enabled"):
                continue
            change = f"changed from '{old}' to '{new}'"
        else:
            continue
        risky = ctx.risky_sign_in_before(a.initiator, a.timestamp, rule.thresholds["lookback_minutes"])
        reason = f"{a.initiator}: Conditional Access policy '{_target_name(a)}' was {change}."
        if risky:
            reason += f" The actor had a risky sign-in from {risky.ip_address} beforehand."
        alerts.append(_alert(
            rule, a.initiator, a.timestamp, reason, [risky, a] if risky else [a],
            severity=rule.escalated_severity if risky else None,
            policy=_target_name(a), target_id=_target_id(a)))
    return alerts


EVALUATORS: dict[str, Callable[[_Context, Rule], list[Alert]]] = {
    "password_spray": password_spray,
    "spray_success": spray_success,
    "mfa_fatigue": mfa_fatigue,
    "impossible_travel": impossible_travel,
    "device_code_abuse": device_code_abuse,
    "audit_after_risky_signin": audit_after_risky_signin,
    "privileged_role_assignment": privileged_role_assignment,
    "risky_oauth_consent": risky_oauth_consent,
    "conditional_access_tamper": conditional_access_tamper,
}


def detect(logs: LogBundle, ruleset: RuleSet | None = None) -> list[Alert]:
    """Run every rule and return alerts in time order."""
    ruleset = ruleset or load_rules()
    ctx = _Context(logs, ruleset)
    alerts = [a for rule in ruleset.rules for a in EVALUATORS[rule.type](ctx, rule)]
    return sorted(alerts, key=lambda a: (a.timestamp, a.rule_id, a.alert_id))
