"""Map detections and chains to SOC containment and remediation steps.

Commands use the Microsoft Graph PowerShell SDK and are suggestions for an
analyst to review: nothing here connects to a tenant or executes anything.

Log values are attacker-influenced, so they are only substituted into a command
if they match a strict allow-list; otherwise a placeholder is left in place.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .correlator import AttackChain
from .detector import Alert

PHASES = ("Contain", "Investigate", "Eradicate", "Recover")

_SAFE = {
    "user": re.compile(r"[A-Za-z0-9._#-]+@[A-Za-z0-9.-]+"),
    "ip": re.compile(r"[0-9A-Fa-f.:]+"),
    "target_id": re.compile(r"[A-Za-z0-9-]+"),
}


@dataclass(frozen=True)
class Action:
    action_id: str
    phase: str
    description: str
    command: str = ""


# action_id: (phase, description template, command template)
_CATALOGUE: dict[str, tuple[str, str, str]] = {
    "revoke_sessions": ("Contain", "Revoke all refresh tokens and sessions for {user}. Access tokens already issued can remain valid until they expire.",
                        "Revoke-MgUserSignInSession -UserId '{user}'"),
    "disable_user": ("Contain", "Temporarily disable {user} until the investigation confirms the account is clean.",
                     "Update-MgUser -UserId '{user}' -AccountEnabled:$false"),
    "block_ip": ("Contain", "Block source IP {ip} with a named location and a Conditional Access block policy.", ""),
    "reset_password": ("Eradicate", "Reset the password for {user} and verify their identity out of band before handing over the new one.", ""),
    "review_auth_methods": ("Eradicate", "List authentication methods for {user} and remove any the user did not register.",
                            "Get-MgUserAuthenticationMethod -UserId '{user}'"),
    "confirm_with_user": ("Investigate", "Contact {user} by a known phone number (not email or Teams) and confirm whether the activity was theirs.", ""),
    "hunt_ip": ("Investigate", "Search all sign-in and audit logs for other activity from {ip}.",
                "Get-MgAuditLogSignIn -Filter \"ipAddress eq '{ip}'\" -All"),
    "review_targets": ("Investigate", "Review every account targeted by the spray for successful sign-ins and weak or reused passwords.", ""),
    "review_user_activity": ("Investigate", "Review mailbox rules, file downloads and sent mail for {user} in the Microsoft Purview audit log.", ""),
    "phishing_resistant_mfa": ("Recover", "Move {user} to phishing-resistant MFA (passkey or FIDO2) and tell staff to report unexpected prompts.", ""),
    "block_device_code": ("Recover", "Block device code flow with a Conditional Access authentication flows policy, with narrow exceptions.", ""),
    "enforce_mfa": ("Recover", "Close MFA gaps: require MFA for all users and block legacy authentication.", ""),
    "ban_passwords": ("Recover", "Enable Entra Password Protection with a custom banned password list.", ""),
    "remove_device": ("Eradicate", "Disable and delete the device registered during the incident ({target}).",
                      "Get-MgDevice -Filter \"deviceId eq '{target_id}'\""),
    "remove_role": ("Contain", "Remove {target} from the {role} role and check what they did while holding it.",
                    "Get-MgRoleManagementDirectoryRoleAssignment -Filter \"principalId eq '{target_id}'\""),
    "require_pim": ("Recover", "Make privileged roles eligible-only through PIM, with approval and alerts on direct assignment.", ""),
    "revoke_consent": ("Contain", "Disable the '{app}' service principal and delete its delegated permission grants.",
                       "Get-MgOauth2PermissionGrant -Filter \"clientId eq '{target_id}'\"  # then Remove-MgOauth2PermissionGrant"),
    "restrict_consent": ("Recover", "Restrict user consent to verified publishers and low-risk scopes; enable the admin consent workflow.", ""),
    "remove_app_credential": ("Contain", "Remove the secret or certificate added to '{target}' and rotate its legitimate credentials.",
                              "Get-MgServicePrincipal -ServicePrincipalId '{target_id}' | Select-Object PasswordCredentials, KeyCredentials"),
    "restore_ca": ("Contain", "Re-enable or recreate the Conditional Access policy '{policy}' from a known-good export.",
                   "Get-MgIdentityConditionalAccessPolicy"),
    "review_ca_gap": ("Investigate", "Review every sign-in made while the policy was not enforced.", ""),
}

_RULE_ACTIONS: dict[str, tuple[str, ...]] = {
    "ENTRA-001": ("block_ip", "review_targets", "hunt_ip", "ban_passwords"),
    "ENTRA-002": ("revoke_sessions", "disable_user", "block_ip", "reset_password", "review_auth_methods", "hunt_ip", "enforce_mfa"),
    "ENTRA-003": ("revoke_sessions", "block_ip", "confirm_with_user", "reset_password", "review_auth_methods", "phishing_resistant_mfa"),
    "ENTRA-004": ("confirm_with_user", "revoke_sessions", "hunt_ip", "review_user_activity"),
    "ENTRA-005": ("revoke_sessions", "block_ip", "confirm_with_user", "review_user_activity", "block_device_code"),
    "ENTRA-006": ("revoke_sessions", "review_auth_methods", "confirm_with_user", "reset_password"),
    "ENTRA-007": ("revoke_sessions", "remove_device", "confirm_with_user"),
    "ENTRA-008": ("remove_role", "revoke_sessions", "confirm_with_user", "require_pim"),
    "ENTRA-009": ("revoke_consent", "revoke_sessions", "review_user_activity", "restrict_consent"),
    "ENTRA-010": ("remove_app_credential", "disable_user", "revoke_sessions", "hunt_ip"),
    "ENTRA-011": ("restore_ca", "revoke_sessions", "confirm_with_user", "review_ca_gap"),
}

# Rules added to the YAML without a mapping still get a sensible response.
_DEFAULT_ACTIONS = ("confirm_with_user", "revoke_sessions", "review_user_activity")


def _values(alert: Alert) -> dict[str, str]:
    return {
        "user": alert.user_principal_name or "",
        "ip": str(alert.context.get("source_ip") or ""),
        "target_id": str(alert.context.get("target_id") or ""),
        "target": str(alert.context.get("target") or ""),
        "role": str(alert.context.get("role") or ""),
        "app": str(alert.context.get("app") or ""),
        "policy": str(alert.context.get("policy") or ""),
    }


def _render(action_id: str, values: dict[str, str]) -> Action:
    phase, description, command = _CATALOGUE[action_id]
    prose = {k: v or f"<{k}>" for k, v in values.items()}
    safe = {k: v if (k in _SAFE and _SAFE[k].fullmatch(v)) else f"<verify-{k}>"
            for k, v in values.items()}
    return Action(action_id, phase, description.format(**prose), command.format(**safe))


def actions_for_alert(alert: Alert) -> list[Action]:
    ids = _RULE_ACTIONS.get(alert.rule_id, _DEFAULT_ACTIONS)
    # Account-level steps make no sense for a campaign alert with no single user.
    if alert.user_principal_name is None:
        ids = tuple(i for i in ids if "{user}" not in _CATALOGUE[i][1])
    values = _values(alert)
    return sorted((_render(i, values) for i in ids), key=lambda a: PHASES.index(a.phase))


def actions_for_chain(chain: AttackChain) -> list[Action]:
    """Merge member alerts' actions, removing duplicates, ordered by phase."""
    merged: dict[tuple[str, str, str], Action] = {}
    for alert in chain.alerts:
        for action in actions_for_alert(alert):
            merged.setdefault((action.action_id, action.description, action.command), action)
    return sorted(merged.values(), key=lambda a: PHASES.index(a.phase))
