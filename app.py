"""Streamlit investigation dashboard. Presentation only: all logic is in engine/.

Log content is treated as untrusted: it is escaped before reaching Markdown, or
shown with st.code, st.json and dataframes. Raw HTML is never enabled.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pandas as pd
import streamlit as st

from engine import PHASES, LogValidationError, analyse, load_logs, parse_logs

SAMPLE = Path(__file__).resolve().parent / "sample_logs" / "entra_signin_audit.json"
BADGE = {"critical": "🔴 CRITICAL", "high": "🟠 HIGH", "medium": "🟡 MEDIUM", "low": "🔵 LOW"}
TIME = "%a %d %b %H:%M:%S"


def plain(text: str) -> str:
    """Escape Markdown so log-derived text cannot become links, images or styling."""
    return re.sub(r"([\\`*_{}\[\]<>()#+\-.!|~$:])", r"\\\1", text)


@st.cache_data(show_spinner="Analysing logs...")
def run_analysis(content: bytes | None):
    if content is None:
        return analyse(load_logs(SAMPLE))
    try:
        data = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LogValidationError(f"Invalid JSON file: {exc}") from exc
    return analyse(parse_logs(data))


def mitre_tags(items) -> None:
    st.code("   ".join(f"[{tid}] {name}" for tid, name in items), language=None)


def show_alert(alert) -> None:
    label = f"{BADGE[alert.severity]} · {alert.rule_id} · {alert.title} · {alert.timestamp:{TIME}} UTC"
    with st.expander(label):
        mitre_tags([(alert.mitre_id, alert.mitre_technique)])
        st.caption(f"Tactic: {alert.mitre_tactic}")
        st.markdown("**Account**")
        st.markdown(plain(alert.user_principal_name or "Multiple (campaign alert)"))
        st.markdown("**Why it fired**")
        st.markdown(plain(alert.reason))
        st.markdown("**Containment actions**")
        for action in alert.containment_actions:
            st.markdown(plain(f"{action.phase}: {action.description}"))
            if action.command:
                st.code(action.command, language="powershell")
        st.markdown(f"**Raw log evidence** ({len(alert.evidence)} records)")
        st.json(alert.evidence, expanded=False)


def checklist(chain) -> None:
    st.subheader("Containment checklist")
    st.caption("Ticks last for this browser session. Review every command before running it.")
    # Keys include the source so ticks never carry over to a different upload.
    prefix = f"{st.session_state.get('source_id', 'sample')}:{chain.chain_id}"
    done = []
    progress = st.empty()
    for phase in PHASES:
        actions = [a for a in chain.containment_actions if a.phase == phase]
        if not actions:
            continue
        st.markdown(f"**{phase}**")
        for index, action in enumerate(actions):
            ticked = st.checkbox(plain(action.description),
                                 key=f"{prefix}:{phase}:{index}:{action.action_id}")
            if action.command:
                st.code(action.command, language="powershell")
            done.append((action, ticked))
    count = sum(ticked for _, ticked in done)
    progress.progress(count / max(len(done), 1), text=f"{count} of {len(done)} steps complete")

    lines = [f"Incident {chain.chain_id} ({chain.severity})", chain.summary, ""]
    for action, ticked in done:
        lines.append(f"[{'x' if ticked else ' '}] {action.phase}: {action.description}")
        if action.command:
            lines.append(f"      {action.command}")
    st.download_button("Download incident checklist", "\n".join(lines),
                       file_name=f"{chain.chain_id}.txt", key=f"{prefix}:download")


def overview_tab(result) -> None:
    logs, alerts, chains = result.logs, result.alerts, result.chains
    columns = st.columns(5)
    columns[0].metric("Sign-in events", len(logs.sign_ins))
    columns[1].metric("Audit events", len(logs.audits))
    columns[2].metric("Alerts", len(alerts))
    columns[3].metric("Takeover chains", len(chains))
    columns[4].metric("Accounts in chains", len({c.user_principal_name for c in chains}))
    if not alerts:
        st.success("No rules triggered on this dataset.")
        return
    left, right = st.columns(2)
    for column, title, counts in (
        (left, "Alerts by MITRE tactic", Counter(a.mitre_tactic for a in alerts)),
        (right, "Alerts by severity", Counter(a.severity for a in alerts)),
    ):
        column.subheader(title)
        column.bar_chart(pd.DataFrame({"alerts": counts}))
    st.subheader("Account takeover chains")
    if chains:
        st.dataframe(pd.DataFrame([{
            "Chain": c.chain_id, "User": c.user_principal_name, "Severity": BADGE[c.severity],
            "Start (UTC)": f"{c.start:{TIME}}", "Alerts": len(c.alerts),
            "Tactics": ", ".join(c.tactics),
        } for c in chains]), hide_index=True)
    else:
        st.info("Alerts exist but none correlate into a multi-stage chain.")


def chains_tab(result) -> None:
    if not result.chains:
        st.info("No account takeover chains in this dataset.")
        return
    chains = {c.chain_id: c for c in result.chains}
    chain = chains[st.selectbox("Incident", list(chains))]
    st.subheader(f"{BADGE[chain.severity]} · Account takeover")
    st.markdown(plain(chain.summary))
    mitre_tags(chain.techniques)
    st.caption("Tactics in order: " + " → ".join(chain.tactics))
    st.subheader("Attack timeline")
    for alert in chain.alerts:
        show_alert(alert)
    checklist(chain)


def timeline_tab(result) -> None:
    logs = result.logs
    flagged: dict[str, set[str]] = {}
    for alert in result.alerts:
        for record in alert.evidence:
            flagged.setdefault(record["id"], set()).add(alert.rule_id)
    users = sorted({e.user_principal_name for e in logs.sign_ins}
                   | {e.initiator for e in logs.audits if "@" in e.initiator})
    if not users:
        st.info("No users found.")
        return
    in_chains = [c.user_principal_name for c in result.chains]
    users.sort(key=lambda u: (u not in in_chains, u))
    user = st.selectbox("User (accounts with chains listed first)", users)
    only_flagged = st.checkbox("Show only events used as alert evidence")

    rows = [{"time": e.timestamp, "Type": "Sign-in", "Event": e.app,
             "Outcome": "Success" if e.success else f"Failed {e.error_code}",
             "IP": e.ip_address, "Location": f"{e.city}, {e.country}", "id": e.id}
            for e in logs.sign_ins if e.user_principal_name == user]
    rows += [{"time": e.timestamp, "Type": "Audit", "Event": e.activity, "Outcome": e.result,
              "IP": e.initiator_ip, "Location": "", "id": e.id}
             for e in logs.audits if e.initiator == user]
    rows.sort(key=lambda r: r["time"])
    table = [{"Time (UTC)": f"{r['time']:{TIME}}",
              "Rules": ", ".join(sorted(flagged.get(r["id"], ()))),
              **{k: v for k, v in r.items() if k not in ("time", "id")}}
             for r in rows if not only_flagged or r["id"] in flagged]
    st.dataframe(pd.DataFrame(table), hide_index=True)


def alerts_tab(result) -> None:
    present = [s for s in BADGE if any(a.severity == s for a in result.alerts)]
    chosen = st.multiselect("Severity", present, default=present)
    shown = [a for a in result.alerts if a.severity in chosen]
    st.caption(f"{len(shown)} of {len(result.alerts)} alerts")
    for alert in shown:
        show_alert(alert)


def rules_tab(result) -> None:
    st.dataframe(pd.DataFrame([{
        "Rule": r.id, "Title": r.title, "Technique": r.mitre_id, "Tactic": r.mitre_tactic,
        "Severity": r.severity, "Description": r.description,
        "Thresholds": json.dumps(r.thresholds, ensure_ascii=False),
    } for r in result.ruleset.rules]), hide_index=True)
    st.caption("Edit rules/identity_rules.yml to tune, then restart the app.")


def main() -> None:
    st.set_page_config(page_title="Entra Identity Threat Hunter", page_icon="🛡️", layout="wide")
    st.title("🛡️ Entra Identity Threat Hunter")
    st.caption("Local detection lab for Microsoft Entra ID. All bundled data is synthetic.")

    with st.sidebar:
        st.header("Data source")
        upload = st.file_uploader("Upload logs (JSON)", type=["json"])
        st.caption("Leave empty to use the bundled sample dataset.")
    content = upload.getvalue() if upload else None
    st.session_state["source_id"] = upload.file_id if upload else "sample"
    try:
        result = run_analysis(content)
    except (LogValidationError, OSError) as exc:
        st.error("Could not load the logs.")
        st.text(str(exc))
        st.stop()

    tabs = st.tabs(["Overview", "Attack chains", "User timeline", "All alerts", "Rules"])
    for tab, render in zip(tabs, (overview_tab, chains_tab, timeline_tab, alerts_tab, rules_tab)):
        with tab:
            render(result)


if __name__ == "__main__":
    main()
