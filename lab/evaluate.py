#!/usr/bin/env python3
"""Runs inside the guest: attack, work normally, measure, write results.json."""

import json
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
OUT = Path("/out")
SETTLE = 0.6


def say(text):
    print(f"[guest] {text}", flush=True)


def attacker(address):
    """Listener that types one command into every shell it receives."""
    host, port = address.split(":")
    server = socket.create_server((host, int(port)))

    def serve():
        while True:
            conn, _ = server.accept()
            try:
                conn.settimeout(2)
                conn.sendall(b"echo owned > /run/owned\nexit\n")
                while conn.recv(4096):
                    pass
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()


class Argos:
    def __init__(self, name, *flags):
        self.alerts = []
        self.log = open(OUT / f"{name}.log", "w")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "argos", "run", "--json", "--no-store",
             "--record", str(OUT / f"{name}.events.jsonl"), *flags],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=self.log, text=True)
        self.events = OUT / f"{name}.events.jsonl"
        threading.Thread(target=self._read, daemon=True).start()
        for _ in range(100):
            if self.events.exists() and self._sensor():
                time.sleep(1.5)
                return
            time.sleep(0.1)
        sys.exit("sensor did not start")

    def _sensor(self):
        return subprocess.run(["pgrep", "-x", "argosd"], capture_output=True).stdout.strip()

    def _read(self):
        for line in self.proc.stdout:
            self.alerts.append(json.loads(line))

    def cpu(self):
        """CPU seconds used by engine and sensor."""
        total = 0
        for pid in (self.proc.pid, int(self._sensor())):
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            total += int(fields[11]) + int(fields[12])
        return total / os.sysconf("SC_CLK_TCK")

    def stop(self):
        os.kill(int(self._sensor()), signal.SIGTERM)
        self.proc.wait(20)
        self.log.close()
        text = Path(self.log.name).read_text()
        found = re.search(r"argos: (\d+) events, (\d+) lost", text)
        if not found:
            sys.exit("argos died:\n" + text)
        return int(found[1]), int(found[2])


def execute(argos, scenario):
    first = len(argos.alerts)
    try:
        done = subprocess.run(["bash", "-c", scenario["run"]], capture_output=True,
                              text=True, timeout=8, stdin=subprocess.DEVNULL)
        status, stderr = done.returncode, done.stderr[-300:]
    except subprocess.TimeoutExpired:
        status, stderr = "timeout", ""
    time.sleep(SETTLE)
    return {"name": scenario["name"], "status": status, "stderr": stderr,
            "alerts": argos.alerts[first:]}


def bench():
    """Best of five, in microseconds per operation."""
    def spawn():
        for _ in range(300):
            os.waitpid(os.posix_spawn("/bin/true", ["true"], {}), 0)

    def opens():
        for _ in range(100000):
            os.close(os.open("/etc/hostname", os.O_RDONLY))

    out = {}
    for name, func, count in (("spawn", spawn, 300), ("open", opens, 100000)):
        best = min(_timed(func) for _ in range(5))
        out[name] = best / count * 1e6
    return out


def _timed(func):
    start = time.perf_counter()
    func()
    return time.perf_counter() - start


def main():
    plan = yaml.safe_load((ROOT / "lab" / "scenarios.yml").read_text())
    results = {"kernel": platform.release(), "date": time.strftime("%Y-%m-%d")}
    attacker(plan["listener"])

    say("benchmark without argos")
    results["bench_off"] = bench()

    argos = Argos("detect")
    say("benchmark with argos")
    results["bench_on"] = bench()
    time.sleep(1)

    cpu = argos.cpu()
    time.sleep(5)
    results["idle_cpu_percent"] = (argos.cpu() - cpu) / 5 * 100

    for group in ("benign", "attacks"):
        results[group] = []
        for scenario in plan[group]:
            outcome = {**scenario, **execute(argos, scenario)}
            rules = sorted({a["rule"] for a in outcome["alerts"]})
            say(f"{group:<7} {outcome['name'][:52]:<52} {' '.join(rules) or '-'}"
                f"{'' if outcome['status'] == 0 else ' [exit ' + str(outcome['status']) + ']'}")
            results[group].append(outcome)
    results["events"], results["lost"] = argos.stop()

    say("prevention")
    results["enforce"] = []
    argos = Argos("enforce", "--enforce")
    owned = Path("/run/owned")
    for name in ("Python reverse shell, socket on stdin", "Bash reverse shell via /dev/tcp",
                 "Reverse shell with a renamed bash", "Fileless execution from a memfd"):
        scenario = next(s for s in plan["attacks"] if s["name"] == name)
        owned.unlink(missing_ok=True)
        outcome = execute(argos, scenario)
        if "memfd" in name:
            succeeded = outcome["status"] == 0
        else:
            succeeded = owned.exists()
        outcome["prevented"] = not succeeded
        say(f"enforce {name[:52]:<52} {'blocked' if not succeeded else 'NOT BLOCKED'}")
        results["enforce"].append(outcome)
    argos.stop()
    (OUT / "results.json").write_text(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
