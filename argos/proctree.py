"""Process tree rebuilt from kernel events.

Lineage is recorded at fork time. The kernel re-parents orphans to PID 1, so
asking /proc later loses exactly the ancestry an attacker would like to lose.
"""

import os
from collections import OrderedDict
from dataclasses import dataclass, field

MAX_DEPTH = 32
KEEP_DEAD = 4096


@dataclass
class Proc:
    pid: int
    ppid: int = 0
    exe: str = ""
    args: str = ""
    stdin: str = ""  # kind of file behind fd 0 at exec time
    connected: bool = False  # has opened an outbound inet connection
    parent: "Proc | None" = field(default=None, repr=False)

    @property
    def name(self):
        return os.path.basename(self.exe) or "?"


class ProcTree:
    def __init__(self):
        self.procs = {}
        self.dead = OrderedDict()

    def seed(self, root="/proc"):
        """Learn the processes that were already running."""
        for entry in filter(str.isdigit, os.listdir(root)):
            base = f"{root}/{entry}"
            try:
                with open(f"{base}/stat") as f:
                    raw = f.read()
                with open(f"{base}/cmdline", "rb") as f:
                    args = f.read().replace(b"\0", b" ").decode("latin-1").strip()
                comm = raw[raw.index("(") + 1 : raw.rindex(")")]
                ppid = int(raw[raw.rindex(")") + 2 :].split()[1])
            except (OSError, ValueError):
                continue
            try:
                exe = os.readlink(f"{base}/exe")
            except OSError:
                exe = comm
            self.procs.setdefault(int(entry), Proc(int(entry), ppid, exe, args))
        for proc in self.procs.values():
            proc.parent = proc.parent or self.procs.get(proc.ppid)

    def get(self, event):
        """Process that caused an event, created on the fly if unknown."""
        pid = event["pid"]
        proc = self.procs.get(pid)
        if proc is None:
            ppid = event.get("ppid", 0)
            proc = Proc(pid, ppid, event.get("comm", ""), parent=self.procs.get(ppid))
            self.procs[pid] = proc
        return proc

    def apply(self, event):
        """Update the tree and return the process the event belongs to."""
        proc = self.get(event)
        kind = event["type"]
        if kind == "fork":
            child = event["child"]
            self.dead.pop(child, None)
            self.procs[child] = Proc(child, proc.pid, proc.exe, proc.args, proc.stdin, parent=proc)
        elif kind == "exec":
            proc.exe, proc.args, proc.stdin = event["exe"], event["args"], event["stdin"]
        elif kind == "connect":
            proc.connected = True
        elif kind == "exit":
            # Late events and children still need it, so forget it lazily.
            self.dead[proc.pid] = proc
            while len(self.dead) > KEEP_DEAD:
                pid, old = self.dead.popitem(last=False)
                if self.procs.get(pid) is old:
                    del self.procs[pid]
        return proc

    @staticmethod
    def ancestors(proc):
        """Parent first, root last."""
        out = []
        node = proc.parent
        while node is not None and len(out) < MAX_DEPTH:
            out.append(node)
            node = node.parent
        return out
