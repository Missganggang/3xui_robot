import asyncio
from contextlib import redirect_stdout
import io
import shlex
from unittest.mock import AsyncMock

import pytest

from app import remote
from app.legacy_certificate import remove_legacy_renewal


DOMAIN = "panel.example.com"
JOB = "previous_task"
CRON_FILE = "3xui-web-" + JOB


def legacy_cron(minute):
    home = "/root/.3xui-web-acme/" + JOB
    return (f"SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            f"{minute} 3 * * * root {home}/acme.sh --cron --home {home} >/dev/null 2>&1\n").encode()


@pytest.fixture
def retire(tmp_path, monkeypatch):
    async def local_run(conn, command, **kwargs):
        script = shlex.split(command)[2].replace("'/etc/cron.d'", repr(str(tmp_path)))
        output = io.StringIO()
        with redirect_stdout(output):
            exec(script, {})
        return output.getvalue()

    monkeypatch.setattr(remote, "_run", local_run)
    return lambda: asyncio.run(remove_legacy_renewal(None, DOMAIN, JOB, DOMAIN))


@pytest.mark.parametrize("minute", [0, 9, 10, 59])
def test_retires_only_previous_consoles_same_domain_entry(tmp_path, retire, minute):
    target = tmp_path / CRON_FILE
    other = tmp_path / "3xui-web-another-task"
    target.write_bytes(legacy_cron(minute))
    other.write_bytes(legacy_cron(minute))
    assert retire()
    assert not target.exists()
    assert other.read_bytes() == legacy_cron(minute)
    assert not retire()


@pytest.mark.parametrize("content", [legacy_cron(60), legacy_cron(5) + b"# managed locally\n",
                                     legacy_cron(5).replace(b"previous_task", b"other_task"),
                                     b"custom\xff\n", b"0" * 5000])
def test_retains_customized_or_unrecognized_cron(tmp_path, retire, content):
    target = tmp_path / CRON_FILE
    target.write_bytes(content)
    assert not retire()
    assert target.read_bytes() == content


def test_retains_nonregular_cron_entry(tmp_path, retire):
    target = tmp_path / CRON_FILE
    target.mkdir()
    assert not retire()
    assert target.is_dir()


@pytest.mark.parametrize("owner,job", [(None, JOB), ("other.example.com", JOB),
                                       (DOMAIN, "../etc"), (DOMAIN, None)])
def test_unknown_ownership_never_touches_cron(monkeypatch, owner, job):
    remote_run = AsyncMock()
    monkeypatch.setattr(remote, "_run", remote_run)
    assert not asyncio.run(remove_legacy_renewal(None, DOMAIN, job, owner))
    remote_run.assert_not_awaited()
