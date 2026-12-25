# Argos

**A small EDR for Linux, built on eBPF and tested against real attack techniques in a throwaway VM.**

Argos watches a Linux machine from inside the kernel, rebuilds the process tree, and
raises an alert when something behaves like an attack. It can also refuse to run it.
In Greek myth, Argos was the giant with a hundred eyes who never closed them all.

![Argos in the terminal](docs/img/terminal.svg)

*Alerts recorded in the lab.*

## Results

`make lab` boots a VM, attacks it, does ordinary admin work on it, and writes down what
happened, including the failures.

| | |
|---|---|
| Attacks detected | **22 of 25** |
| Normal tasks that raised an alert | **3 of 15** |
| Attacks stopped in the kernel with `--enforce` | **3 of 4 tried** |
| Events lost | **0 of 6,031** |
| Added cost of opening a file | **about 0.1 µs** |
| Added cost of starting a process | **about 15 µs (7 %)** |

The rules and the scenarios come from the same project, so this is a regression test and
not an independent benchmark. The [full results](docs/RESULTS.md) name every miss and why
it happens.

## How it works

```mermaid
flowchart LR
  subgraph kernel
    H[LSM hooks and<br>scheduler tracepoints] --> R[(ring buffer)]
    G[exec guard<br>--enforce] --> R
  end
  R --> D[argosd<br>C, libbpf]
  D -- JSON lines --> E[engine<br>Python]
  Y[rules/*.yml] --> E
  E --> T[terminal]
  E --> S[(SQLite)] --> W[dashboard]
  E -- optional --> K[kill]
```

Some decisions worth explaining:

- **Hooks on LSM functions, not on syscalls.** By then the arguments are in kernel memory,
  so a second thread cannot swap them after the check. It also means a file opened through
  **io_uring**, which never calls `open()`, is still seen. The lab proves it.
- **Reverse shells are found by what they are.** The sensor looks at what file descriptor 0
  points to when a program starts. A shell reading from a TCP socket is a remote shell,
  whatever its command line says.
- **Ancestry is recorded at fork time.** Linux re-parents orphans, so asking `/proc` later
  loses the trail.
- **Lost events are counted and reported.** A sensor that drops data silently is worse than
  one that admits it.
- **Compile once, run elsewhere.** The published results come from a sensor built with type
  information from kernel 7.0 and run on 6.8, thanks to CO-RE.

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Try it

**Without root**, replay the events recorded in the lab:

```sh
pip install pyyaml
python3 -m argos run --replay examples/lab.jsonl --no-store
```

**The whole lab**, which needs only Docker and Python. Nothing is loaded into your kernel:

```sh
make lab
```

**On a real machine**, with BTF and a recent kernel (tested on 6.8). Start with a VM:

```sh
sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev linux-tools-generic python3-yaml
make
sudo python3 -m argos run              # detect only
sudo python3 -m argos run --respond    # also kill what matches a "kill" rule
sudo python3 -m argos run --enforce    # also block in the kernel (needs "bpf" in lsm=)
sudo python3 -m argos dashboard        # http://127.0.0.1:7331
```

![Dashboard with alerts from the lab](docs/img/dashboard.png)

## Rules

There are 22, mapped to MITRE ATT&CK, in the [catalogue](docs/DETECTIONS.md). Each one
carries examples it must match and must ignore, and the tests run them. Shortened:

```yaml
id: ARG-003
title: Networked script spawned a shell
severity: high
technique: T1059
event: exec
when:
  exe_name: {in: [sh, bash, dash, zsh]}
  parent_connected: true
  parent_name: {matches: '^(python|perl|ruby|php|node|lua)'}
tests:
  match:
    - {exe_name: sh, parent_connected: true, parent_name: python3.12}
  ignore:
    - {exe_name: sh, parent_connected: true, parent_name: sshd}
```

## What the lab caught

The first version of ARG-001 claimed that renaming a shell would not hide it. The lab copied
`bash` to `kworker`, ran it, and Argos said nothing: the rule still compared names. ARG-022
now detects any unknown program wired to a socket. The kernel guard still goes by name,
which is why prevention stands at 3 of 4.

## Limits

- Someone who is already root can stop Argos. It has no self-protection.
- Detection happens after the fact unless `--enforce` is on, and that covers two behaviours.
- Fileless blocking can break tools that run from a memfd, such as some versions of runc.
- It is a learning project. In production, use [Falco](https://falco.org),
  [Tetragon](https://tetragon.io) or [Tracee](https://github.com/aquasecurity/tracee).

**Next:** hooks for deleting and linking files, container names in alerts, a guard that does
not depend on the program's name.

## Layout

| Path | What |
|---|---|
| `bpf/` | Kernel side |
| `src/` | Loader and event printer |
| `argos/` | Engine, response, storage, dashboard |
| `rules/` | Detections |
| `lab/` | VM, attack scenarios, evaluation |

MIT licensed, except the BPF program, which is GPL-2.0.
