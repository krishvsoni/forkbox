import errno
import os
import signal
import sys
import time

FORK_ATTEMPTS = 2000
OPEN_ATTEMPTS = 20000
FLOOD_BYTES = 8 << 30
CHUNK_BYTES = 32 << 20
HOLD_SECONDS = 0.3


def files():
    opened = []
    try:
        for _ in range(OPEN_ATTEMPTS):
            opened.append(os.open("/dev/null", os.O_RDONLY))
    except OSError as refused:
        time.sleep(HOLD_SECONDS)
        return f"stopped after {len(opened)} ({errno.errorcode[refused.errno]})"
    finally:
        for descriptor in opened:
            os.close(descriptor)
    return "allowed"


def forks():
    children = []
    try:
        for _ in range(FORK_ATTEMPTS):
            child = os.fork()
            if child == 0:
                signal.pause()
                os._exit(0)
            children.append(child)
    except OSError as refused:
        return f"stopped after {len(children)} ({errno.errorcode[refused.errno]})"
    finally:
        for child in children:
            os.kill(child, signal.SIGKILL)
        for child in children:
            os.waitpid(child, 0)
    return "allowed"


def memory():
    child = os.fork()
    if child == 0:
        held = []
        for _ in range(FLOOD_BYTES // CHUNK_BYTES):
            held.append(b"x" * CHUNK_BYTES)
        os._exit(0)
    code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    return "killed" if code == -signal.SIGKILL else f"ended with {code}"


floods = {"open files": files, "fork bomb": forks, "ram flood": memory}
name = sys.argv[1]
print(f"{name}: {floods[name]()}")
