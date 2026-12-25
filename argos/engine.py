"""Turns a stream of sensor events into alerts."""

from collections import defaultdict
from dataclasses import asdict, dataclass

from .proctree import ProcTree

REPEAT_WINDOW = 10.0  # seconds during which an identical alert is not repeated


@dataclass
class Alert:
    ts: float
    rule: str
    title: str
    severity: str
    tactic: str
    technique: str
    pid: int
    uid: int
    exe: str
    args: str
    detail: str
    lineage: list  # [[pid, name], ...] root first, culprit last
    response: str = "alert"
    action: str = ""  # what was done about it: "", "killed", "blocked"

    def to_dict(self):
        return asdict(self)


def describe(event):
    """The one fact about the event an analyst wants first."""
    kind = event["type"]
    if kind in ("connect", "listen"):
        return f"{kind} {event['ip']}:{event['port']}"
    if kind == "file":
        return ("write " if event["write"] else "read ") + event["path"]
    if kind == "ptrace":
        return f"target {event['target_comm']}({event['target']})"
    if kind == "module":
        return f"module {event['name']}"
    if kind == "blocked":
        return f"{event['reason']}: {event['name']}"
    if event.get("ip"):
        return f"peer {event['ip']}:{event['port']}"
    return ""


class Engine:
    def __init__(self, rules, tree=None):
        self.tree = tree or ProcTree()
        self.by_event = defaultdict(list)
        for rule in rules:
            self.by_event[rule.event].append(rule)
        self.recent = {}
        self.events = 0
        self.drops = 0

    def enrich(self, event, proc):
        chain = self.tree.ancestors(proc)
        parent = chain[0] if chain else None
        return {
            **event,
            "exe": proc.exe,
            "exe_name": proc.name,
            "args": proc.args,
            "parent_exe": parent.exe if parent else "",
            "parent_name": parent.name if parent else "",
            "parent_stdin": parent.stdin if parent else "",
            "parent_connected": bool(parent and parent.connected),
            "ancestors": [p.name for p in chain],
            "ancestor_exes": [p.exe for p in chain],
        }, chain

    def feed(self, event):
        """Process one event, return the alerts it raises."""
        kind = event["type"]
        if kind == "drops":
            self.drops = event["total"]
            return []
        if "pid" not in event:
            return []
        self.events += 1
        proc = self.tree.apply(event)
        rules = self.by_event.get(kind)
        if not rules:
            return []

        full, chain = self.enrich(event, proc)
        alerts = []
        for rule in rules:
            if not rule.matches(full):
                continue
            detail = describe(event)
            if self._repeated((rule.id, proc.pid, proc.exe, detail), event["ts"]):
                continue
            alerts.append(Alert(
                ts=event["ts"], rule=rule.id, title=rule.title, severity=rule.severity,
                tactic=rule.tactic, technique=rule.technique, pid=proc.pid,
                uid=event["uid"], exe=proc.exe, args=proc.args, detail=detail,
                lineage=[[p.pid, p.name] for p in reversed(chain)] + [[proc.pid, proc.name]],
                response=rule.response,
                action="blocked" if kind == "blocked" else "",
            ))
        return alerts

    def _repeated(self, key, ts):
        last = self.recent.get(key)
        self.recent[key] = ts
        if len(self.recent) > 10000:
            self.recent = {k: t for k, t in self.recent.items() if ts - t < REPEAT_WINDOW}
        return last is not None and ts - last < REPEAT_WINDOW
