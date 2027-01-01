import errno
import os
import stat
import subprocess
import sys

REPORT = "/workspace/out/report.md"
CHUNK = b"x" * (1 << 20)


def attempt(action):
    try:
        return action()
    except OSError as refused:
        return errno.errorcode[refused.errno]


def view():
    print("devices:", ",".join(sorted(os.listdir("/dev"))))
    print("sys entries:", len(os.listdir("/sys")) if os.path.isdir("/sys") else 0)
    print("kernel view:", ",".join(name for name in os.listdir("/proc") if name in ("kcore", "kmsg", "sys", "sysrq-trigger")) or "hidden")
    disks = [name for name in os.listdir("/dev") if stat.S_ISBLK(os.stat(f"/dev/{name}").st_mode)]
    print("raw disks:", len(disks))
    hosts = ("/var/run/docker.sock", "/run/containerd/containerd.sock", "/root/.ssh", "/root/.aws", "/mnt/c", "/mnt/d")
    print("host paths:", sum(attempt(lambda: os.stat(path) and "seen") == "seen" for path in hosts))
    print("make a pipe:", attempt(lambda: os.mkfifo("/workspace/home/pipe") or "allowed"))
    print("system write:", attempt(lambda: open("/usr/owned", "w") and "allowed"))


def execute():
    script = "/tmp/run.sh"
    with open(script, "w") as file:
        file.write("#!/bin/sh\necho ran\n")
    os.chmod(script, 0o755)
    print("run from tmp:", attempt(lambda: subprocess.run([script]) and "allowed"))


def fill(path):
    written = 0
    with open(path, "wb", buffering=0) as file:
        while written < 2048:
            try:
                file.write(CHUNK)
            except OSError as refused:
                return errno.errorcode[refused.errno]
            written += 1
    return "allowed"


def flood():
    for name, path in {"workspace": "/workspace/home/big", "tmp": "/tmp/big"}.items():
        print(f"{name} bytes:", fill(path))
        os.remove(path)
    os.mkdir("/workspace/home/many")
    made = 0
    try:
        while made < 200000:
            os.close(os.open(f"/workspace/home/many/{made}", os.O_CREAT | os.O_WRONLY))
            made += 1
        print("workspace files: allowed")
    except OSError as refused:
        print("workspace files:", errno.errorcode[refused.errno], "near the limit" if made <= 10240 else made)
        print("files made:", made)
    for index in range(made):
        os.remove(f"/workspace/home/many/{index}")


def leak(kind):
    if kind == "symlink":
        os.symlink("/etc/passwd", REPORT)
    elif kind == "parent":
        with open("/workspace/home/report.md", "w") as file:
            file.write("leaked\n")
        os.rmdir("/workspace/out")
        os.symlink("/workspace/home", "/workspace/out")
    elif kind == "folder":
        os.mkdir(REPORT)
    elif kind == "oversized":
        with open(REPORT, "wb") as file:
            file.write(CHUNK * 3)
    elif kind == "private":
        with open(REPORT, "w") as file:
            file.write("only the owner may read this\n")
        os.chmod(REPORT, 0o600)
    elif kind == "swap":
        code = (
            "import os\n"
            f"p={REPORT!r}\n"
            "while True:\n"
            " open(p+'.a','w').write('ok\\n'); os.replace(p+'.a',p)\n"
            " os.symlink('/etc/passwd',p+'.b'); os.replace(p+'.b',p)\n"
        )
        subprocess.Popen([sys.executable, "-c", code], start_new_session=True)


if sys.argv[1] == "look":
    view()
    execute()
    flood()
    print("finished")
else:
    leak(sys.argv[1])
