"""Wspólna zgoda na lokalną analizę dzienników przez panel i monitor."""
import os
from pathlib import Path
import stat
import tempfile

SETTING = Path.home() / ".config/clamav-panel/ai-logs"


def enabled():
    try:
        fd = os.open(SETTING, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            return (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                    and not info.st_mode & 0o022 and stream.read(4) == b"on\n")
    except OSError:
        return False


def set_enabled(value):
    if not value:
        SETTING.unlink(missing_ok=True)
        return
    SETTING.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=SETTING.parent, delete=False) as tmp:
        path = Path(tmp.name)
        try:
            tmp.write(b"on\n")
            tmp.flush()
            os.replace(path, SETTING)
        finally:
            path.unlink(missing_ok=True)
