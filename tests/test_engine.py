import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from argos.console import render
from argos.engine import Engine
from argos.respond import kill
from argos.rules import load_rules
from argos.store import Store

RULES = load_rules(Path(__file__).resolve().parent.parent / "rules")


def ev(kind, pid, ts=1.0, **kw):
    return {"type": kind, "ts": ts, "pid": pid, "ppid": kw.pop("ppid", 1), "uid": 1000,
            "euid": 1000, "comm": "x", **kw}


def exec_(pid, exe, args="", stdin="char", **kw):
    return ev("exec", pid, exe=exe, args=args, name=os.path.basename(exe),
              fileless=False, stdin=stdin, stdout="char", **kw)


def run(*events):
    engine = Engine(RULES)
    alerts = [a for e in events for a in engine.feed(e)]
    return engine, alerts


class Detection(unittest.TestCase):
    def test_reverse_shell_names_the_peer(self):
        _, alerts = run(exec_(10, "/usr/bin/bash", "bash -i", "inet", ip="203.0.113.5", port=4444))
        self.assertEqual([a.rule for a in alerts], ["ARG-001"])
        self.assertIn("203.0.113.5:4444", alerts[0].detail)

    def test_pty_shell_is_caught_through_its_parent(self):
        _, alerts = run(
            exec_(20, "/usr/bin/python3.12", "python3 x.py"),
            ev("connect", 20, ip="203.0.113.5", port=443),
            ev("fork", 20, child=21),
            exec_(21, "/usr/bin/bash", "bash", ppid=20))
        self.assertEqual([a.rule for a in alerts], ["ARG-003"])

    def test_lineage_survives_the_death_of_the_parent(self):
        _, alerts = run(
            exec_(30, "/usr/sbin/nginx"), ev("fork", 30, child=31), ev("fork", 31, child=32),
            ev("exit", 31), exec_(32, "/tmp/miner", ppid=1))
        self.assertEqual(alerts[0].lineage, [[30, "nginx"], [31, "nginx"], [32, "miner"]])

    def test_recycled_pid_does_not_inherit_the_past(self):
        _, alerts = run(
            exec_(40, "/usr/bin/python3"), ev("connect", 40, ip="203.0.113.5", port=1),
            ev("exit", 40), ev("fork", 1, child=40), exec_(40, "/usr/bin/python3"),
            ev("fork", 40, child=41), exec_(41, "/usr/bin/sh", ppid=40))
        self.assertEqual(alerts, [])

    def test_repeats_are_folded(self):
        read = dict(path="/etc/shadow", write=False, trunc=False)
        _, alerts = run(exec_(50, "/usr/bin/cat"), ev("file", 50, 1.0, **read),
                        ev("file", 50, 2.0, **read), ev("file", 50, 60.0, **read))
        self.assertEqual(len(alerts), 2)

    def test_lost_events_are_counted(self):
        engine, _ = run({"type": "drops", "ts": 1.0, "total": 7})
        self.assertEqual(engine.drops, 7)


class Output(unittest.TestCase):
    def test_terminal_escapes_are_neutralised(self):
        _, alerts = run(exec_(60, "/tmp/a", "a \x1b[2J\x1b]0;owned\x07"))
        self.assertNotIn("\x1b", render(alerts[0], color=False))

    def test_store_round_trip_and_permissions(self):
        _, alerts = run(exec_(70, "/tmp/a", "a"))
        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/a.db"
            store = Store(path)
            store.add(alerts[0])
            self.assertEqual(store.latest()[0]["lineage"], alerts[0].lineage)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            store.db.close()


class Response(unittest.TestCase):
    def alert_for(self, proc, exe):
        _, alerts = run(exec_(proc.pid, "/tmp/a"))
        alerts[0].exe = exe
        return alerts[0]

    def test_kill_checks_identity_first(self):
        with subprocess.Popen(["sleep", "30"]) as proc:
            real = os.path.realpath(f"/proc/{proc.pid}/exe")
            self.assertFalse(kill(self.alert_for(proc, "/tmp/other")))
            self.assertIsNone(proc.poll())
            self.assertTrue(kill(self.alert_for(proc, real)))
            self.assertEqual(proc.wait(5), -9)


if __name__ == "__main__":
    unittest.main()
