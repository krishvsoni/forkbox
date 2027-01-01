import ctypes
import errno
import os
import socket

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

CALLS = {
    "ptrace": (101, 0, 0, 0, 0),
    "mount": (165, b"none", b"/tmp", b"tmpfs", 0, 0),
    "unshare": (272, 0x10000000),
    "bpf": (321, 0, 0, 0),
    "io_uring": (425, 1, 0),
    "kexec": (246, 0, 0, 0, 0),
    "unlisted call": (135, 0xFFFFFFFF),
}

SOCKETS = {
    "raw socket": (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP),
    "packet socket": (socket.AF_PACKET, socket.SOCK_RAW, 0),
    "host channel socket": (socket.AF_VSOCK, socket.SOCK_STREAM, 0),
}


def report(name, code):
    print(f"{name}: {errno.errorcode[code] if code else 'allowed'}", flush=True)


for name, arguments in CALLS.items():
    child = os.fork()
    if child == 0:
        number, *rest = arguments
        ctypes.set_errno(0)
        result = libc.syscall(ctypes.c_long(number), *(ctypes.c_long(a) if isinstance(a, int) else a for a in rest))
        os._exit(ctypes.get_errno() if result == -1 else 0)
    report(name, os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))

for name, arguments in SOCKETS.items():
    try:
        socket.socket(*arguments).close()
        report(name, 0)
    except OSError as refused:
        report(name, refused.errno)
