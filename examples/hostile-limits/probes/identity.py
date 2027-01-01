import os

fields = ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp")
with open("/proc/self/status") as status:
    for line in status:
        name, _, value = line.partition(":")
        if name in fields:
            print(f"{name}: {' '.join(value.split())}")

privileged = []
for folder in ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local"):
    for root, _, files in os.walk(folder):
        for name in files:
            path = os.path.join(root, name)
            if not os.path.islink(path) and os.lstat(path).st_mode & 0o6000:
                privileged.append(path)
print(f"setuid files: {len(privileged)}")
