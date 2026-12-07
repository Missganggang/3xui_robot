"""Retire the previous provisioner's per-job renewal schedule after delivery."""

import re


async def remove_legacy_renewal(conn, domain: str, managed_job: str | None, managed_domain: str | None) -> bool:
    from .remote import _JOB, _python, _run

    if not domain or managed_domain != domain or not isinstance(managed_job, str) or not _JOB.fullmatch(managed_job):
        return False

    home = "/root/.3xui-web-acme/" + managed_job
    header = "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
    command = f" 3 * * * root {home}/acme.sh --cron --home {home} >/dev/null 2>&1\n"
    pattern = re.escape(header.encode()) + rb"(?:[0-9]|[1-5][0-9])" + re.escape(command.encode())
    script = f'''
import os, re, stat
from pathlib import Path
path = Path('/etc/cron.d') / {'3xui-web-' + managed_job!r}
try:
    original = path.lstat()
    if (stat.S_ISREG(original.st_mode) and original.st_uid == path.parent.stat().st_uid
            and original.st_size <= 1024):
        with path.open('rb') as cron:
            matches = re.fullmatch({pattern!r}, cron.read(1025))
        current = path.lstat()
        if matches and os.path.samestat(original, current) and original.st_mtime_ns == current.st_mtime_ns:
            path.unlink()
            print('removed')
except FileNotFoundError:
    pass
'''
    result = await _run(conn, _python(script), message="无法清理旧版工作台的面板证书续期任务。")
    return result.strip() == "removed"
