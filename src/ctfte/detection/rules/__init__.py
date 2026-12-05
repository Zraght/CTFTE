from ctfte.detection.rules.account_discovery import AccountDiscoveryRule
from ctfte.detection.rules.base import Rule
from ctfte.detection.rules.brute_force import BruteForceRule
from ctfte.detection.rules.exfiltration import ExfiltrationRule
from ctfte.detection.rules.privilege_change import PrivilegeChangeRule
from ctfte.detection.rules.valid_accounts import ValidAccountsRule


def default_rules() -> list[Rule]:
    return [BruteForceRule(), ValidAccountsRule(), AccountDiscoveryRule(), PrivilegeChangeRule(), ExfiltrationRule()]


def rule_catalog() -> list[dict]:
    return [
        {"rule_id": r.rule_id, "name": r.name, "technique_id": r.technique_id, "description": r.description}
        for r in default_rules()
    ]
