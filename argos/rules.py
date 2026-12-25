"""Detection rules: YAML in, predicate out.

A rule is compiled once into nested closures. Every rule carries its own
examples of what must and must not match, and the test suite runs them.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

SEVERITIES = ("low", "medium", "high", "critical")
EVENTS = ("exec", "connect", "listen", "file", "ptrace", "module", "blocked")
FIELDS = {
    "pid", "uid", "euid", "comm", "exe", "exe_name", "args", "fileless", "stdin",
    "stdout", "ip", "port", "path", "write", "trunc", "target", "target_comm",
    "name", "reason", "parent_exe", "parent_name", "parent_connected", "parent_stdin",
    "ancestors", "ancestor_exes",
}


class RuleError(ValueError):
    pass


def _any(value, check):
    """List fields (ancestors) match when any element does."""
    if isinstance(value, (list, tuple)):
        return any(check(v) for v in value)
    return value is not None and check(value)


def _strings(arg):
    return tuple(arg) if isinstance(arg, list) else (arg,)


def _op(name, arg):
    if name == "is":
        return lambda v: v == arg
    if name == "in":
        options = frozenset(arg)
        return lambda v: v in options
    if name == "startswith":
        return lambda v: str(v).startswith(_strings(arg))
    if name == "endswith":
        return lambda v: str(v).endswith(_strings(arg))
    if name == "contains":
        return lambda v: any(s in str(v) for s in _strings(arg))
    if name == "matches":
        rx = re.compile(arg)
        return lambda v: rx.search(str(v)) is not None
    raise RuleError(f"unknown operator {name!r}")


def compile_condition(node):
    if not isinstance(node, dict) or not node:
        raise RuleError(f"condition must be a non-empty mapping, got {node!r}")
    checks = []
    for key, value in node.items():
        if key in ("all", "any"):
            parts = [compile_condition(n) for n in value]
            combine = all if key == "all" else any
            checks.append(lambda e, p=parts, c=combine: c(f(e) for f in p))
        elif key == "not":
            inner = compile_condition(value)
            checks.append(lambda e, f=inner: not f(e))
        elif key in FIELDS:
            spec = value if isinstance(value, dict) else {"is": value}
            for op, arg in spec.items():
                test = _op(op, arg)
                checks.append(lambda e, k=key, t=test: _any(e.get(k), t))
        else:
            raise RuleError(f"unknown field {key!r}")
    return lambda event: all(check(event) for check in checks)


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    tactic: str
    technique: str
    event: str
    description: str
    when: dict
    response: str = "alert"
    blind_spots: str = ""
    tests: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise RuleError(f"{self.id}: bad severity {self.severity!r}")
        if self.event not in EVENTS:
            raise RuleError(f"{self.id}: bad event {self.event!r}")
        if self.response not in ("alert", "kill"):
            raise RuleError(f"{self.id}: bad response {self.response!r}")
        try:
            self.matches = compile_condition(self.when)
        except (RuleError, re.error, TypeError) as err:
            raise RuleError(f"{self.id}: {err}") from err


def load_rules(directory):
    rules, seen = [], set()
    for path in sorted(Path(directory).glob("*.yml")):
        try:
            rule = Rule(**yaml.safe_load(path.read_text()))
        except TypeError as err:
            raise RuleError(f"{path.name}: {err}") from err
        if rule.id in seen:
            raise RuleError(f"{path.name}: duplicate id {rule.id}")
        seen.add(rule.id)
        rules.append(rule)
    if not rules:
        raise RuleError(f"no rules in {directory}")
    return rules
