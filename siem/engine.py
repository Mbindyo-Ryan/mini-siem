import yaml

from .rules import RULE_TYPES


def load_rules(path):
    with open(path) as fh:
        cfg = yaml.safe_load(fh)
    rules = []
    for spec in cfg["rules"]:
        spec = dict(spec)
        rules.append(RULE_TYPES[spec.pop("type")](**spec))
    return rules


def run(events, rules):
    events = sorted(events, key=lambda e: e.timestamp)
    alerts = [a for rule in rules for a in rule.run(events)]
    return sorted(alerts, key=lambda a: a.time)
