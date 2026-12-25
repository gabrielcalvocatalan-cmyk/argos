# Architecture

## From kernel to alert

1. A hook in `bpf/argos.bpf.c` fires, fills a fixed-size struct and puts it in a 4 MiB ring buffer.
2. `argosd` prints it as one line of JSON. It makes no detection decisions.
3. `argos/proctree.py` updates the process tree.
4. `argos/engine.py` adds context (parent, ancestors, program path) and runs the rules for that event type.
5. The alert goes to the terminal, to SQLite and, with `--respond`, to `argos/respond.py`.

The JSON boundary makes the engine testable without root, and any session can be saved with
`--record` and analysed again with `--replay`.

## Hooks

| Hook | Used for |
|---|---|
| `sched_process_fork`, `sched_process_exec`, `sched_process_exit` | Process tree, command lines, type of stdin and stdout |
| `security_socket_connect`, `security_socket_listen` | Network activity |
| `security_file_open` | Sensitive reads, writes in system and home directories |
| `security_ptrace_access_check` | Access to another process's memory |
| `module_load` | Kernel modules |
| `bprm_check_security` (LSM) | Refusing to execute, only with `--enforce` |

## Keeping it cheap

File opens are the busiest hook. Reads do a single hash lookup on the file name and leave
unless it is on a short list (`shadow`, `id_ed25519`...). The full path is only resolved for
those and for writes. The price is a known gap: a hard link with another name goes unseen.

## Trust boundaries

- **Every string in an event is hostile.** `argosd` escapes all non-printable bytes, the
  terminal view drops control characters, and the dashboard only uses `textContent`.
- **The alert database is created with mode 0600**, because command lines contain secrets.
- **The dashboard listens on localhost** and checks the `Host` header against DNS rebinding.
- **Killing is guarded.** A pidfd pins the process, its executable is checked again, and only
  then is the signal sent, so a recycled PID does not hit a bystander.

## Known races

`argosd` reads `/proc/PID/exe` to turn a relative path into an absolute one. If the process
has already exited, it falls back to the path as it was typed.
