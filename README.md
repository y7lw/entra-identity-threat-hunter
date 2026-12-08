# Entra Identity Threat Hunter

A local lab for detecting **account takeover in Microsoft Entra ID (Azure AD)**. It ingests synthetic sign-in and audit logs, runs MITRE ATT&CK-mapped rules, correlates alerts into multi-stage attack chains, and presents each incident with its evidence and a containment checklist.

No tenant, cloud account, API key or cost is needed.
![Overview Dashboard](screenshots/overview.png)
![Account Takeover Chain & Containment Checklist](screenshots/attack_chain.png)
## Quickstart

Requires Python 3.10+.

```bash
git clone https://github.com/y7lw/entra-identity-threat-hunter.git entra-identity-threat-hunter
cd entra-identity-threat-hunter
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

The dashboard opens on the bundled sample dataset. Package installation needs internet access once; the lab then runs locally.

```bash
pytest -q                                   # test suite
python generate_entra_logs.py               # rebuild the sample data
python generate_entra_logs.py --seed 7 --benign 2000 --output my_logs.json
python generate_entra_logs.py --no-attacks --output benign.json
```

Upload any generated file through the dashboard sidebar.

## Architecture

```mermaid
flowchart LR
    G[generate_entra_logs.py] --> J[(JSON logs)]
    J --> L[log_loader<br/>validate into dataclasses]
    Y[/identity_rules.yml/] --> D[detector]
    L --> D
    D -->|alerts| P[playbook_mapper]
    D -->|alerts| C[correlator]
    C -->|chains| P
    P --> R[AnalysisResult]
    R --> A[app.py<br/>Streamlit]
    R -.-> F[future CLI / FastAPI]
```

`engine/` has no UI imports (a test enforces this). The whole pipeline is one call:

```python
from engine import analyse, load_logs

result = analyse(load_logs("sample_logs/entra_signin_audit.json"))
for chain in result.chains:
    print(chain.severity, chain.user_principal_name, chain.tactics)
```

## Detections and MITRE ATT&CK mapping

Naming follows ATT&CK Enterprise v19. Several techniques belong to more than one tactic; the table shows the one that matches how the rule is used.

| Rule | Detection | Technique | Tactic | Severity |
|---|---|---|---|---|
| ENTRA-001 | Password spray from one IP | T1110.003 Password Spraying | Credential Access | High |
| ENTRA-002 | Success from a spray source | T1078.004 Cloud Accounts | Initial Access | Critical |
| ENTRA-003 | MFA push fatigue | T1621 MFA Request Generation | Credential Access | High, Critical if approved |
| ENTRA-004 | Impossible travel | T1078.004 Cloud Accounts | Initial Access | Medium |
| ENTRA-005 | Suspicious device code sign-in | T1528 Steal Application Access Token | Credential Access | High |
| ENTRA-006 | MFA method added after risky sign-in | T1556.006 Multi-Factor Authentication | Persistence | High |
| ENTRA-007 | Device registered after risky sign-in | T1098.005 Device Registration | Persistence | High |
| ENTRA-008 | Privileged role assigned outside PIM | T1098.003 Additional Cloud Roles | Privilege Escalation | High, Critical if actor risky |
| ENTRA-009 | High-risk OAuth consent | T1528 Steal Application Access Token | Credential Access | High |
| ENTRA-010 | App credential added after risky sign-in | T1098.001 Additional Cloud Credentials | Persistence | Critical |
| ENTRA-011 | Conditional Access disabled or deleted | T1556.009 Conditional Access Policies | Defense Impairment | High, Critical if actor risky |

A **risky sign-in** is a successful one from an untrusted IP that is either outside the expected countries or has a medium or high risk level.

Every alert carries its rule ID, technique ID and name, severity, a plain-English reason, the untouched log records, and containment actions.

## Attack scenarios in the sample data

The sample holds 555 records over one working week: mostly benign UK corporate activity plus four chains.

| Victim | Story | Rules |
|---|---|---|
| amelia.hughes | Password spray, sign-in without MFA, attacker registers an MFA method | 001, 002, 004, 006 |
| oliver.patel | MFA push bombing, approval, self-assigned Exchange Administrator | 003, 004, 008 |
| sophie.clarke | Device code phishing, malicious app consent, rogue device | 004, 005, 009, 007 |
| james.okafor | Admin takeover, app secret added, MFA policy disabled, backdoor Global Admin | 004, 010, 011, 008 |

ENTRA-001 is a campaign alert covering many accounts, so it is listed with its scenario but is not part of any one user's chain.

The benign traffic deliberately includes look-alikes that must **not** alert: mistyped passwords from a shared office IP, one accidental MFA denial, VPN egress abroad, real travel to Dublin, a meeting-room device code sign-in, new-starter MFA and device registration, a low-risk app consent, a routine secret rotation, a PIM activation and a harmless policy edit.

## Correlation logic

1. Group alerts by `userPrincipalName`.
2. Starting at the earliest, collect alerts within 60 minutes of that first one.
3. Call it an Account Takeover Chain if it spans **two or more tactics** and was triggered by **two or more different log records**.
4. Set chain severity one level above its most severe alert, capped at Critical.

## Tuning

Thresholds, severities, MITRE metadata, trusted IP ranges, expected countries and the correlation window are in [`rules/identity_rules.yml`](rules/identity_rules.yml). Restart the app after editing. A new rule that reuses an existing `type` (for example `audit_after_risky_signin`) needs only YAML, plus an entry in `playbook_mapper.py` for a specific response (the tests require one). A new `type` needs an evaluator in `detector.py`.

## Design decisions

- **Rules as data, logic as small functions.** Easier to read and test than a home-made query language.
- **Context before alerting.** Routine admin actions such as adding a secret or registering a device only alert after a risky sign-in. This cuts noise, at the cost of missing an attacker whose sign-in looks normal.
- **Always alert on high-impact changes.** Privileged role grants and Conditional Access weakening fire regardless, and escalate if the actor was risky.
- **Logs are untrusted input.** The loader validates structure; the dashboard escapes log text; values are only placed into PowerShell commands if they match a strict pattern.
- **Suggest, never execute.** Playbooks are for an analyst to review. Nothing connects to a tenant.
- **Deterministic data.** The same seed gives the same logs, and a test checks the committed sample matches the generator.

## Testing

The suite covers positive and negative cases for the rules, correlation window boundaries and escalation, hostile values in playbook commands, loader validation, and zero alerts on benign-only data across 25 seeds.

The benign data and the rules were written together, so passing these tests shows the rules behave as designed. It is **not** a measured false-positive rate for a real tenant.

## Limitations

- **Simplified schema.** Records follow a subset of Microsoft Graph `signIn` and `directoryAudit`. Real exports differ (`authenticationProtocol`, for instance, is not in every API version or export), so they need an adapter.
- **Batch only.** No streaming, state between runs or alert suppression workflow.
- **MFA fatigue.** Number matching in Microsoft Authenticator makes blind push approval much harder in current tenants. The rule still shows that someone holds the password, and the scenario assumes the user was talked into completing the prompt.
- **Geolocation.** Impossible travel depends on IP location accuracy; mobile carriers, proxies and split tunnelling cause false positives. VPN ranges must be maintained by hand.
- **Evasion.** Slow or distributed password sprays, attackers using a UK residential proxy, and activity from trusted IPs can all slip past.
- **Fixed correlation.** The 60-minute window starts at the first alert and joins only on user. It does not link by IP or session, and slower attacks are split. A backdoor account's later activity is not tied to the actor who created it.
- **Not covered.** Inbox rules and mailbox access (these come from the Microsoft 365 unified audit log), token replay, workload identity sign-ins and Identity Protection risk events.
- **Not a product.** This is a learning and portfolio lab, not a replacement for Microsoft Sentinel or Entra ID Protection.

## Project layout

```text
app.py                    Streamlit dashboard (presentation only)
generate_entra_logs.py    Synthetic log generator CLI
rules/identity_rules.yml  Detection rules and environment settings
engine/                   Loader, detector, correlator, playbooks (no UI code)
sample_logs/              Pre-generated demo dataset
tests/                    Pytest suite
```

All names, domains and IP addresses are fictional or from reserved ranges.
