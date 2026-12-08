"""UI-free identity threat detection engine.

``analyse`` is the single entry point a UI, CLI or API needs.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .correlator import AttackChain, correlate
from .detector import DEFAULT_RULES_PATH, Alert, RuleSet, detect, load_rules
from .log_loader import LogBundle, LogValidationError, load_logs, parse_logs
from .playbook_mapper import PHASES, Action, actions_for_alert, actions_for_chain

__all__ = [
    "PHASES", "Action", "Alert", "AnalysisResult", "AttackChain", "LogBundle",
    "LogValidationError", "RuleSet", "analyse", "load_logs", "load_rules", "parse_logs",
]


@dataclass
class AnalysisResult:
    logs: LogBundle
    ruleset: RuleSet
    alerts: list[Alert]
    chains: list[AttackChain]


def analyse(logs: LogBundle, rules_path: str | Path = DEFAULT_RULES_PATH) -> AnalysisResult:
    """Detect, correlate and attach containment actions."""
    ruleset = load_rules(rules_path)
    alerts = detect(logs, ruleset)
    for alert in alerts:
        alert.containment_actions = actions_for_alert(alert)
    chains = correlate(alerts, ruleset.settings["correlation_window_minutes"])
    for chain in chains:
        chain.containment_actions = actions_for_chain(chain)
    return AnalysisResult(logs, ruleset, alerts, chains)
