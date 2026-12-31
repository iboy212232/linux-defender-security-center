"""Plan dla /home. Uruchomienie tego modułu tylko odczytuje limity i montowanie."""
import json
import os
from pathlib import Path

from .monitor import Monitor


def watch_budget(maximum, used):
    # Zostaw co najmniej 25% limitu dla pulpitu, IDE i innych procesów.
    return max(0, maximum * 3 // 4 - used)


def observed_watches():
    """Przybliżenie dla widocznych procesów UID. Kernel ostatecznie rozstrzyga ENOSPC."""
    total = 0
    for proc in Path("/proc").iterdir():
        try:
            if not proc.name.isdecimal() or proc.stat().st_uid != os.getuid():
                continue
            for fd in (proc / "fd").iterdir():
                try:
                    if os.readlink(fd) == "anon_inode:inotify":
                        with (proc / "fdinfo" / fd.name).open() as info:
                            total += sum(line.startswith("inotify wd:") for line in info)
                except (FileNotFoundError, PermissionError, ProcessLookupError):
                    continue
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return total


def plan():
    maximum = int(Path("/proc/sys/fs/inotify/max_user_watches").read_text())
    used = observed_watches()
    mounts = [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    return dict(mounted="/home" in mounts, nested_mounts=sum(m.startswith("/home/") for m in mounts),
                limit=maximum, observed=used, budget=watch_budget(maximum, used))


def prepare(sessions, report, *, eco=False):
    """Przygotuj bez zakładania obserwacji. Brak wywołania przez GUI, CLI i usługi."""
    config = plan()
    if not config["mounted"] or not config["budget"]:
        raise RuntimeError("Brak osobnego montowania /home lub zapasu obserwacji")
    if not sessions:
        raise ValueError("Brak sesji")
    return Monitor("/home", sessions[0], report, extra_sessions=sessions[1:],
                   max_dirs=config["budget"], incremental=True, automatic_rescan=False, eco=eco)


if __name__ == "__main__":
    print(json.dumps(plan()))
