import asyncio
import hashlib
import io
import json
from unittest.mock import AsyncMock, Mock

import pytest

from app import remote
from app import target_certificate as target


DOMAIN = "panel.example.com"


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(target, "ROOT", tmp_path)
    monkeypatch.setattr(target, "STATE", tmp_path / ".3xui-web-acme-once")
    return tmp_path


@pytest.mark.parametrize("location", ["cert", "cert/" + DOMAIN, "cert/" + DOMAIN + "/privkey.pem"])
def test_unsafe_destination_rejected_before_issuance(root, location):
    blocked = root / location
    blocked.parent.mkdir(parents=True, exist_ok=True)
    if blocked.name == "privkey.pem":
        blocked.mkdir()
    else:
        blocked.write_text("preserve me")
    with pytest.raises(target.CertificateError):
        target.target_files(DOMAIN, create=True)
    assert blocked.exists()


@pytest.mark.parametrize("suffix", ["", "_ecc"])
def test_reuses_valid_official_pair_without_changing_its_account(root, monkeypatch, suffix):
    cached = root / ".acme.sh" / (DOMAIN + suffix)
    cached.mkdir(parents=True)
    pair = cached / "fullchain.cer", cached / (DOMAIN + ".key")
    valid = Mock(side_effect=lambda domain, cert, key: (cert, key) == pair)
    monkeypatch.setattr(target, "valid_pair", valid)
    assert target.reusable_pair(DOMAIN) == pair
    assert list(cached.iterdir()) == []
    assert not target.STATE.exists()


def test_pinned_client_is_reused_only_after_digest_verification(root, monkeypatch):
    target.STATE.mkdir()
    script = b"fixture acme client"
    monkeypatch.setattr(target, "CLIENT_SHA256", hashlib.sha256(script).hexdigest())
    fetch = Mock(return_value=io.BytesIO(script))
    monkeypatch.setattr(target.urllib.request, "urlopen", fetch)
    client = target.acme_client()
    assert client.read_bytes() == script
    assert target.acme_client() == client and fetch.call_count == 1
    client.write_bytes(b"unexpected content")
    fetch.return_value = io.BytesIO(b"invalid upstream response")
    with pytest.raises(target.CertificateError, match="digest"):
        target.acme_client()
    assert fetch.call_count == 2
    assert client.read_bytes() == b"unexpected content"


def test_pinned_acme_client_uses_contents_api_when_raw_is_unreachable(root, monkeypatch):
    target.STATE.mkdir()
    script = b"verified fixture client"
    monkeypatch.setattr(target, "CLIENT_SHA256", hashlib.sha256(script).hexdigest())
    fetch = Mock(side_effect=[TimeoutError(), io.BytesIO(script)])
    monkeypatch.setattr(target.urllib.request, "urlopen", fetch)

    assert target.acme_client().read_bytes() == script
    primary, fallback = fetch.call_args_list
    assert primary.args == (target.CLIENT_URL,)
    assert fallback.args[0].full_url == "https://api.github.com/repos/acmesh-official/acme.sh/contents/acme.sh?ref=3.1.7"
    assert fallback.args[0].get_header("Accept") == "application/vnd.github.raw+json"
    assert primary.kwargs == fallback.kwargs == {"timeout": 45}


@pytest.mark.parametrize("reply,expected", [(b'{"content": "metadata"}', "digest"), (TimeoutError(), "download")])
def test_acme_api_failure_does_not_install_client(root, monkeypatch, reply, expected):
    target.STATE.mkdir()
    response = io.BytesIO(reply) if isinstance(reply, bytes) else reply
    monkeypatch.setattr(target.urllib.request, "urlopen", Mock(side_effect=[OSError(), response]))

    with pytest.raises(target.CertificateError, match=expected):
        target.acme_client()
    assert not (target.STATE / "acme.sh").exists()


@pytest.mark.parametrize("address,listener", [("192.0.2.2", "--listen-v4"), ("2001:db8::2", "--listen-v6")])
def test_standalone_commands_use_persistent_home_and_do_not_schedule_renewal(root, monkeypatch, address, listener):
    client = target.STATE / "acme.sh"
    monkeypatch.setattr(target, "acme_client", lambda: client)
    monkeypatch.setattr(target.shutil, "which", lambda name: "/usr/bin/" + name)
    run = Mock(return_value=Mock(returncode=0))
    monkeypatch.setattr(target.subprocess, "run", run)
    cert, key = target.target_files(DOMAIN)
    target.issue(DOMAIN, address, cert, key)
    prefix = ["sh", str(client), "--home", str(target.STATE), "--server", "letsencrypt"]
    assert [call.args[0] for call in run.call_args_list] == [
        prefix + ["--issue", "-d", DOMAIN, "--standalone", "--httpport", "80", listener,
                  "--keylength", "ec-256", "--force"],
        prefix + ["--install-cert", "-d", DOMAIN, "--ecc", "--key-file", str(key), "--fullchain-file", str(cert)],
    ]


@pytest.mark.parametrize("diagnostic,expected", [
    ("Error registering account: too many new registrations; retry after 2026-12-09 04:12:31 UTC",
     "ACME 账号注册遇到 Let's Encrypt 频率限制。请在 2026-12-09 04:12:31 UTC 后重试。"),
    ("urn:ietf:params:acme:error:caa", "CAA"),
    ("DNS problem: NXDOMAIN", "DNS"),
    ("urn:ietf:params:acme:error:unauthorized", "HTTP-01"),
    ("Address already in use", "TCP 80"),
    ("unexpected error", "系统时间"),
])
def test_ca_diagnostics_only_publish_known_categories_and_safe_retry_time(monkeypatch, diagnostic, expected):
    exc = target.acme_failure("issue", diagnostic + " raw-private-output")
    monkeypatch.setattr(remote, "_run", AsyncMock(return_value=json.dumps({"error": exc.args})))
    with pytest.raises(remote.RemoteJobError) as err:
        asyncio.run(remote._target_certificate(None, {"domain": DOMAIN, "server_ip": "192.0.2.2"}, "install", 600))
    assert expected in str(err.value)
    assert "raw-private-output" not in str(err.value)


@pytest.mark.parametrize("output", ["raw-private-output", {"error": "raw-private-output"},
                                    {"error": ["rate_limit", "raw-private-output", "raw-private-output"]},
                                    {"reused": True, "expires_at": "raw-private-output"}])
def test_unknown_ssh_output_cannot_become_certificate_error_text(monkeypatch, output):
    monkeypatch.setattr(remote, "_run", AsyncMock(return_value=json.dumps(output)))
    with pytest.raises(remote.RemoteJobError) as err:
        asyncio.run(remote._target_certificate(None, {"domain": DOMAIN, "server_ip": "192.0.2.2"}, "install", 600))
    assert "raw-private-output" not in str(err.value)
