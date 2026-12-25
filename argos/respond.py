"""Active response: kill, carefully."""

import os
import signal


def kill(alert):
    """SIGKILL the culprit. Returns True if the signal was delivered.

    The pidfd pins the process first and the identity check comes after, so a
    recycled PID cannot make us shoot a bystander.
    """
    if alert.pid <= 1 or alert.pid == os.getpid():
        return False
    try:
        fd = os.pidfd_open(alert.pid)
    except OSError:
        return False
    try:
        if os.readlink(f"/proc/{alert.pid}/exe").removesuffix(" (deleted)") != \
                alert.exe.removesuffix(" (deleted)"):
            return False
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)
