"""Obsługa prywatnego procesu clamd z limitami cgroup v2."""
from contextlib import contextmanager
from functools import partial
import json
from pathlib import Path
import secrets
import socket
import subprocess
import time

from panel_ui.linux import DATABASE, clamd_binary

READ = 32 * 1024**2
WRITE = 8 * 1024**2


def emit(**values):
    print(json.dumps(values), flush=True)


def connect_at(path):
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.settimeout(3)
        sock.connect(str(path))
        return sock
    except OSError:
        sock.close()
        raise


def command(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def disk_for(root):
    source = command("findmnt", "-no", "SOURCE", "-T", str(root)).split("[")[0]
    parent = command("lsblk", "-ndo", "PKNAME", source)
    disk = "/dev/" + parent if parent else source
    if not Path(disk).is_block_device():
        raise RuntimeError("Nie można wyznaczyć dysku dla clamd")
    return disk, command("lsblk", "-ndo", "MAJ:MIN", disk)


def limits(group, device, controllers):
    cpu = (group / "cpu.max").read_text().split() if "cpu" in controllers else None
    if cpu is not None and cpu != ["15000", "20000"]:
        raise RuntimeError(f"Brak limitu CPU: {cpu}")
    if "memory" in controllers and (group / "memory.max").read_text().strip() != str(3 * 1024**3):
        raise RuntimeError("Brak limitu pamięci")
    if device is None:
        return dict(cpu=cpu, device=None, io=[], weight=None)
    io = next((s.split()[1:] for s in (group / "io.max").read_text().splitlines()
               if s.split()[0] == device), [])
    if f"rbps={READ}" not in io or f"wbps={WRITE}" not in io:
        raise RuntimeError(f"Brak limitu dysku: {io}")
    return dict(cpu=cpu, device=device, io=io, weight=(group / "io.weight").read_text().strip())


@contextmanager
def engine(root, scratch, extra="", runtime="22min", bind=None, database=DATABASE, io_root=None):
    # user@.service często deleguje tylko cpu, memory i pids.
    manager = command("systemctl", "--user", "show", "-p", "ControlGroup", "--value")
    if not manager.startswith("/"):
        raise RuntimeError("Brak cgroup menedżera użytkownika")
    controllers = (Path("/sys/fs/cgroup") / manager.lstrip("/") / "cgroup.controllers").read_text().split()
    if "io" in controllers:
        # Limit dotyczy dysku z obserwowanymi plikami, nawet gdy gniazdo jest na tmpfs.
        disk, device = disk_for(io_root or root)
    else:
        device = None
    unit = "clamav-lab-" + secrets.token_hex(6) + ".service"
    config = root / "clamd.conf"
    sock = root / "lab.sock"
    config.write_text(f"LocalSocket {sock}\nLocalSocketMode 600\nTemporaryDirectory {scratch}\n"
                      f"DatabaseDirectory {database}\nMaxThreads 2\nLogSyslog no\n" + extra)
    properties = ["Nice=10", "IOSchedulingClass=idle",
                  "MemoryMax=3G" if "memory" in controllers else "LimitAS=3G",
                  f"RuntimeMaxSec={runtime}", "TimeoutStopSec=10s", "UMask=0077"]
    if "cpu" in controllers:
        properties += ["CPUQuota=75%", "CPUQuotaPeriodSec=20ms"]
    if device is not None:
        properties += ["IOWeight=20", f"IOReadBandwidthMax={disk} {READ}", f"IOWriteBandwidthMax={disk} {WRITE}"]
    if bind:
        # Silnik kończy pracę razem z jednostką procesu monitora, także po SIGKILL.
        properties += [f"BindsTo={bind}", f"After={bind}"]
    command("systemd-run", "--user", "--collect", "--quiet", "--unit", unit,
            *["--property=" + p for p in properties], clamd_binary(), "-F", "-c", str(config))
    try:
        relative = command("systemctl", "--user", "show", unit, "-p", "ControlGroup", "--value")
        if not relative.endswith("/" + unit):
            raise RuntimeError("Nie odnaleziono cgroup")
        group = Path("/sys/fs/cgroup") / relative.lstrip("/")
        emit(unit=unit, limits=limits(group, device, controllers))
        connector = partial(connect_at, sock)
        until = time.monotonic() + 100
        while not sock.is_socket():
            if not group.exists() or time.monotonic() > until:
                raise RuntimeError("Brak gotowości prywatnego clamd")
            time.sleep(.25)
        with connector() as client:
            client.sendall(b"zPING\0")
            if client.recv(128) != b"PONG\0":
                raise RuntimeError("Brak PONG")
        yield connector, group
        # Przy BindsTo + After systemd zatrzymuje silnik przed monitorem.
        # Końcowy pomiar ma sens tylko w samodzielnym laboratorium.
        if not bind:
            limits(group, device, controllers)
    finally:
        subprocess.run(["systemctl", "--user", "stop", unit], timeout=20, check=False)
