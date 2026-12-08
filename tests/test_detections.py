"""Detection, correlation, playbook and false-positive tests."""
from __future__ import annotations

import ast
import json
import sys
from datetime import datetime, timedelta, timezone
from itertools import count
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import LogValidationError, analyse, load_logs, load_rules, parse_logs  # noqa: E402
from generate_entra_logs import generate  # noqa: E402

SAMPLE = ROOT / "sample_logs" / "entra_signin_audit.json"
USER = "test.user@contoso-uk.example"
ATTACKER_IP = "198.51.100.5"
OFFICE_IP = "203.0.113.10"
VPN_IP = "192.0.2.50"
T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
LONDON = ("London", "GB", 51.5, -0.12)
LAGOS = ("Lagos", "NG", 6.52, 3.38)
_ids = count()


def sign_in(minute=0.0, user=USER, ip=OFFICE_IP, place=LONDON, error=0,
            protocol="none", risk="none", managed=True):
    city, country, lat, lon = place
    return {
        "id": f"s{next(_ids)}",
        "createdDateTime": (T0 + timedelta(minutes=minute)).isoformat(),
        "userPrincipalName": user, "ipAddress": ip, "appDisplayName": "Azure Portal",
        "location": {"city": city, "countryOrRegion": country,
                     "geoCoordinates": {"latitude": lat, "longitude": lon}},
        "authenticationProtocol": protocol, "riskLevelDuringSignIn": risk,
        "deviceDetail": {"isManaged": managed}, "status": {"errorCode": error},
    }


def risky(minute=0.0, **kwargs):
    return sign_in(minute, ip=ATTACKER_IP, place=LAGOS, **kwargs)


def audit(activity, minute=5, actor=USER, changes=(), result="success", app=None):
    initiated = ({"app": {"displayName": app}} if app else
                 {"user": {"userPrincipalName": actor, "ipAddress": ATTACKER_IP}})
    return {
        "id": f"a{next(_ids)}",
        "activityDateTime": (T0 + timedelta(minutes=minute)).isoformat(),
        "activityDisplayName": activity, "result": result, "initiatedBy": initiated,
        "targetResources": [{"id": "abc-123", "displayName": "Target", "modifiedProperties": [
            {"displayName": n, "oldValue": o, "newValue": v} for n, o, v in changes]}],
    }


def run(sign_ins=(), audits=()):
    return analyse(parse_logs({"signInLogs": list(sign_ins), "auditLogs": list(audits)}))


def fired(result):
    return {a.rule_id for a in result.alerts}


def spray(users=10, ip=ATTACKER_IP):
    return [sign_in(i * 0.3, user=f"u{i}@contoso-uk.example", ip=ip, error=50126) for i in range(users)]


def role(name):
    return [("Role.DisplayName", "", f'"{name}"')]


def consent(scopes):
    return [("ConsentAction.Permissions", "", scopes)]


def policy(old, new):
    return [("ConditionalAccessPolicy", json.dumps({"state": old}), json.dumps({"state": new}))]


# --- one positive and at least one negative per rule -------------------------

def test_001_password_spray_threshold():
    assert "ENTRA-001" in fired(run(spray(8)))
    assert "ENTRA-001" not in fired(run(spray(7)))


def test_001_brute_force_of_few_accounts_is_not_a_spray():
    events = [sign_in(i * 0.1, user=f"u{i % 8}@x.example", ip=ATTACKER_IP, error=50126) for i in range(40)]
    assert "ENTRA-001" not in fired(run(events))


def test_002_success_from_spray_source():
    result = run(spray() + [sign_in(5, ip=ATTACKER_IP, place=LAGOS)])
    alert = next(a for a in result.alerts if a.rule_id == "ENTRA-002")
    assert alert.user_principal_name == USER and alert.severity == "critical"
    assert "ENTRA-002" not in fired(run(spray() + [sign_in(5, ip="100.64.0.1")]))


def test_002_shared_office_ip_does_not_implicate_colleagues():
    assert "ENTRA-002" not in fired(run(spray(ip=OFFICE_IP) + [sign_in(5)]))


def test_003_mfa_fatigue_and_escalation():
    denials = [risky(i, error=500121) for i in range(5)]
    assert [a.severity for a in run(denials).alerts if a.rule_id == "ENTRA-003"] == ["high"]
    approved = run(denials + [risky(6)])
    assert [a.severity for a in approved.alerts if a.rule_id == "ENTRA-003"] == ["critical"]
    assert "ENTRA-003" not in fired(run(denials[:4]))


def test_004_impossible_travel():
    assert "ENTRA-004" in fired(run([sign_in(0), risky(30)]))
    assert "ENTRA-004" not in fired(run([sign_in(0), risky(60 * 10)]))  # plausible flight


def test_004_ignores_vpn_egress():
    assert "ENTRA-004" not in fired(run([sign_in(0), sign_in(5, ip=VPN_IP, place=LAGOS)]))


def test_005_device_code():
    assert "ENTRA-005" in fired(run([risky(protocol="deviceCode", managed=False)]))
    assert "ENTRA-005" not in fired(run([sign_in(protocol="deviceCode")]))


@pytest.mark.parametrize("rule_id,activity", [
    ("ENTRA-006", "User registered security info"),
    ("ENTRA-007", "Register device"),
    ("ENTRA-010", "Add service principal credentials"),
    ("ENTRA-010", "Update application – Certificates and secrets management"),
])
def test_actions_alert_only_after_risky_sign_in(rule_id, activity):
    assert rule_id in fired(run([risky(0)], [audit(activity)]))
    assert rule_id not in fired(run([sign_in(0)], [audit(activity)]))
    assert rule_id not in fired(run([risky(0)], [audit(activity, minute=90)]))
    assert rule_id not in fired(run([risky(0)], [audit(activity, result="failure")]))


def test_008_privileged_role():
    ga = audit("Add member to role", changes=role("Global Administrator"))
    assert "ENTRA-008" in fired(run(audits=[ga]))
    reader = audit("Add member to role", changes=role("Reports Reader"))
    pim = audit("Add member to role", changes=role("Global Administrator"), app="MS-PIM")
    assert "ENTRA-008" not in fired(run(audits=[reader, pim]))


def test_009_oauth_consent():
    bad = audit("Consent to application", changes=consent("openid Mail.Read"))
    assert "ENTRA-009" in fired(run(audits=[bad]))
    good = audit("Consent to application", changes=consent("openid User.Read offline_access"))
    assert "ENTRA-009" not in fired(run(audits=[good]))


@pytest.mark.parametrize("new_state", ["disabled", "enabledForReportingButNotEnforced"])
def test_011_conditional_access_weakened(new_state):
    event = audit("Update conditional access policy", changes=policy("enabled", new_state))
    assert "ENTRA-011" in fired(run(audits=[event]))


def test_011_delete_and_harmless_edit():
    assert "ENTRA-011" in fired(run(audits=[audit("Delete conditional access policy")]))
    edit = audit("Update conditional access policy", changes=policy("enabled", "enabled"))
    assert "ENTRA-011" not in fired(run(audits=[edit]))


# --- correlation --------------------------------------------------------------

def chain_input(role_minute):
    return ([risky(i, error=500121) for i in range(5)] + [risky(6)],
            [audit("Add member to role", minute=role_minute, changes=role("Global Administrator"))])


def test_chain_within_window_is_escalated():
    result = run(*chain_input(20))
    assert len(result.chains) == 1
    chain = result.chains[0]
    assert chain.user_principal_name == USER and chain.severity == "critical"
    assert chain.tactics == ["Credential Access", "Privilege Escalation"]


def test_one_event_tripping_two_rules_is_not_a_chain():
    result = run([sign_in(-30), risky(0, protocol="deviceCode", managed=False)])
    assert fired(result) == {"ENTRA-004", "ENTRA-005"}
    assert not result.chains


def test_chain_severity_is_one_level_above_members():
    result = run(audits=[
        audit("Consent to application", minute=0, changes=consent("Mail.Read")),
        audit("Delete conditional access policy", minute=10),
    ])
    assert {a.severity for a in result.alerts} == {"high"}
    assert [c.severity for c in result.chains] == ["critical"]


def test_no_chain_outside_window():
    sign_ins = [risky(0, protocol="deviceCode", managed=False)]
    later = audit("Delete conditional access policy", minute=61)
    assert not run(sign_ins, [later]).chains
    sooner = audit("Delete conditional access policy", minute=60)
    assert len(run(sign_ins, [sooner]).chains) == 1


def test_no_chain_across_different_users():
    other = audit("Delete conditional access policy", actor="other@contoso-uk.example")
    assert not run([risky(0, protocol="deviceCode", managed=False)], [other]).chains


# --- explainability, playbooks, robustness -------------------------------------

def test_sample_dataset_end_to_end():
    result = analyse(load_logs(SAMPLE))
    assert fired(result) == {r.id for r in result.ruleset.rules}
    assert sorted(c.user_principal_name.split(".")[0] for c in result.chains) == [
        "amelia", "james", "oliver", "sophie"]
    assert all(c.severity == "critical" and c.containment_actions for c in result.chains)


def test_every_alert_is_explainable():
    for alert in analyse(load_logs(SAMPLE)).alerts:
        assert all((alert.rule_id, alert.mitre_id, alert.mitre_technique, alert.severity,
                    alert.reason, alert.evidence, alert.containment_actions))


def test_every_rule_has_a_specific_playbook():
    from engine.playbook_mapper import _RULE_ACTIONS
    assert {r.id for r in load_rules().rules} == set(_RULE_ACTIONS)


def test_hostile_log_values_are_not_placed_in_commands():
    evil = "x'; Remove-MgUser -UserId 'boss@contoso-uk.example"
    result = run(audits=[audit("Delete conditional access policy", actor=evil)])
    commands = " ".join(a.command for a in result.alerts[0].containment_actions)
    assert "remove-mguser" not in commands.lower()
    assert "<verify-user>" in commands


def test_committed_sample_matches_generator():
    assert json.loads(SAMPLE.read_text(encoding="utf-8")) == generate()


@pytest.mark.parametrize("seed", range(25))
def test_no_false_positives_on_benign_traffic(seed):
    result = analyse(parse_logs(generate(seed=seed, include_attacks=False)))
    assert result.alerts == [] and result.chains == []


@pytest.mark.parametrize("seed", range(25))
def test_attacks_detected_across_seeds(seed):
    expected = analyse(load_logs(SAMPLE))
    result = analyse(parse_logs(generate(seed=seed)))
    key = lambda r: [(a.rule_id, a.user_principal_name) for a in r.alerts]  # noqa: E731
    assert key(result) == key(expected)
    assert len(result.chains) == 4


@pytest.mark.parametrize("data,message", [
    ([], "Expected an object"),
    ({"signInLogs": {}, "auditLogs": []}, "must be an array"),
    ({"signInLogs": [{"id": "1"}], "auditLogs": []}, r"signInLogs\[0\]"),
    ({"signInLogs": [], "auditLogs": ["x"]}, r"auditLogs\[0\]"),
])
def test_loader_rejects_bad_input(data, message):
    with pytest.raises(LogValidationError, match=message):
        parse_logs(data)


def test_loader_rejects_naive_timestamps_and_duplicate_ids():
    naive = sign_in()
    naive["createdDateTime"] = "2026-12-01T10:00:00"
    with pytest.raises(LogValidationError, match="timezone"):
        run([naive])
    event = sign_in()
    with pytest.raises(LogValidationError, match="duplicate"):
        run([event, event])


def test_engine_has_no_ui_imports():
    for path in (ROOT / "engine").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
            assert not {n.split(".")[0] for n in names} & {"streamlit", "pandas"}, path.name
