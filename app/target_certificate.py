"""One-shot domain TLS provisioning, executed on a Debian/Ubuntu SSH target."""

from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request


ROOT = Path("/root")
STATE = ROOT / ".3xui-web-acme-once"
CLIENT_VERSION = "3.1.7"
CLIENT_URL = f"https://raw.githubusercontent.com/acmesh-official/acme.sh/{CLIENT_VERSION}/acme.sh"
CLIENT_API_URL = f"https://api.github.com/repos/acmesh-official/acme.sh/contents/acme.sh?ref={CLIENT_VERSION}"
CLIENT_SHA256 = "35bf6b947478666be137f938f77c5089954f120798220e6fff390949c5ea5692"
MAX_CLIENT_BYTES = 512 * 1024


class CertificateError(Exception):
    """Only controlled, customer-safe messages may cross the SSH boundary."""


ERROR_MESSAGES = {
    "directory": "证书目录含有符号链接或非目录文件，请检查 /root/cert 及控制台专用 ACME 目录。",
    "target_files": "域名证书或私钥路径含有链接或特殊文件，请检查 /root/cert 下的目标文件。",
    "client_path": "控制台专用 ACME 客户端路径异常。",
    "download": "目标服务器下载 acme.sh 失败，请检查至 raw.githubusercontent.com 和 api.github.com 的 HTTPS 连接。",
    "digest": "acme.sh 的 SHA-256 与固定版本不符，已停止执行。",
    "invalid_pair": "证书校验失败，请检查有效期、域名、公私钥匹配及完整信任链。",
    "timeout": "证书操作超时，请检查目标服务器与 Let's Encrypt 的连接。",
    "io": "目标服务器无法读取或写入证书文件，请检查权限、磁盘空间和已安装的依赖。",
    "rate_limit": "遇到 Let's Encrypt 频率限制。",
    "caa": "失败，域名 CAA 记录未授权 Let's Encrypt 或 CAA 查询失败。",
    "dns": "失败，Let's Encrypt 无法完成域名 DNS 查询，请检查权威 DNS 的 A / AAAA 记录。",
    "port": "失败，目标服务器 TCP 80 已被占用。",
    "challenge": "失败，Let's Encrypt 未能验证 HTTP-01，请检查 A / AAAA、代理状态及公网 TCP 80。",
    "network": "失败，请检查目标服务器到 Let's Encrypt 的 DNS 与出站 HTTPS 连接。",
    "acme": "失败，请检查目标服务器的系统时间、CA 信任库以及到 Let's Encrypt 的出站 HTTPS 连接。",
    "write": "失败，请检查目标证书及私钥的文件权限和磁盘空间。",
}
STAGES = {"account": "ACME 账号注册", "issue": "域名证书签发", "install": "写入已签发的证书文件"}


def failure_message(error, stage=None, retry=None):
    # Decode on the console side so SSH/ACME output cannot reach job logs.
    if error == "dependency" and stage in ("openssl", "socat", "curl"):
        return "目标服务器缺少 " + stage + "，请检查系统软件源和安装依赖。"
    message = STAGES.get(stage, "") + ERROR_MESSAGES.get(error, "目标服务器未返回可识别的证书错误。")
    if error == "rate_limit":
        if isinstance(retry, str) and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", retry):
            return message + "请在 " + retry + " UTC 后重试。"
        return message + "请等待限流窗口结束后重试。"
    return message


def check_directory(path):
    if path.is_symlink() or path.exists() and not path.is_dir():
        raise CertificateError("directory")


def target_files(domain, create=False):
    directory = ROOT / "cert" / domain
    for path in (ROOT, directory.parent, directory):
        check_directory(path)
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
    if create:
        directory.chmod(0o700)
    files = directory / "fullchain.pem", directory / "privkey.pem"
    for path in files:
        if path.is_symlink() or path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
            raise CertificateError("target_files")
    return files


def valid_pair(domain, cert, key):
    if not cert.is_file() or not key.is_file() or cert.is_symlink() or key.is_symlink():
        return False
    # OpenSSL checks the system trust chain, validity dates, DNS name and usage.
    # Loading the pair rejects mismatched keys and incomplete or encrypted keys.
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(cert), str(key), password="")
        result = subprocess.run(
            ["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
             "-untrusted", str(cert), str(cert)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
        )
        return result.returncode == 0
    except (OSError, ValueError, ssl.SSLError, subprocess.TimeoutExpired):
        return False


def reusable_pair(domain):
    cert, key = target_files(domain)
    if valid_pair(domain, cert, key):
        return cert, key
    # Acme.sh stores ECC and RSA material separately. Inspect existing official
    # installations read-only so their account configuration and hooks survive.
    for home in (STATE, ROOT / ".acme.sh"):
        if home.is_symlink() or not home.is_dir():
            continue
        for name in (domain + "_ecc", domain):
            directory = home / name
            if directory.is_symlink():
                continue
            cert, key = directory / "fullchain.cer", directory / (domain + ".key")
            if valid_pair(domain, cert, key):
                return cert, key
    return None


def acme_client():
    client = STATE / "acme.sh"
    if client.is_symlink() or client.exists() and not client.is_file():
        raise CertificateError("client_path")
    if client.exists() and client.stat().st_size <= MAX_CLIENT_BYTES and hashlib.sha256(client.read_bytes()).hexdigest() == CLIENT_SHA256:
        return client
    api_request = urllib.request.Request(CLIENT_API_URL, headers={
        "Accept": "application/vnd.github.raw+json", "User-Agent": "3xui-web-provisioner",
    })
    for source in (CLIENT_URL, api_request):
        try:
            with urllib.request.urlopen(source, timeout=45) as response:
                script = response.read(MAX_CLIENT_BYTES + 1)
            break
        except (OSError, HTTPException):
            continue
    else:
        raise CertificateError("download")
    if len(script) > MAX_CLIENT_BYTES or hashlib.sha256(script).hexdigest() != CLIENT_SHA256:
        raise CertificateError("digest")
    with tempfile.TemporaryDirectory(dir=STATE) as temporary:
        staged = Path(temporary) / "acme.sh"
        staged.write_bytes(script)
        staged.replace(client)
    return client


def acme_failure(stage, output):
    details = output.lower()
    if any(marker in details for marker in ("error registering account", "account registration error", "cannot register account")):
        stage = "account"
    if "ratelimited" in details or "too many" in details or "rate limit" in details:
        retry = re.search(r"retry after (\d{4}-\d\d-\d\d[ t]\d\d:\d\d:\d\d)\s*(?:utc|z)", details)
        return CertificateError("rate_limit", stage, retry.group(1).replace("t", " ") if retry else None)
    reasons = {
        "caa": ("urn:ietf:params:acme:error:caa", "caa record"),
        "dns": ("urn:ietf:params:acme:error:dns", "nxdomain", "servfail"),
        "port": ("address already in use", "is already used by"),
        "challenge": ("unauthorized", "invalid response", "timeout during connect",
                      "connection refused", "urn:ietf:params:acme:error:connection"),
        "network": ("could not resolve host", "cannot init api", "curl error"),
    }
    for reason, indicators in reasons.items():
        if any(word in details for word in indicators):
            return CertificateError(reason, stage)
    return CertificateError("write" if stage == "install" else "acme", stage)


def run_acme(client, args, stage):
    # Standalone HTTP-01 needs only the upstream script, curl, socat and OpenSSL.
    # Direct invocation avoids its installer, cron, profile changes and upgrades.
    cmd = ["sh", str(client), "--home", str(STATE), "--server", "letsencrypt"] + args
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", timeout=450)
    if result.returncode:
        raise acme_failure(stage, result.stdout)


def issue(domain, address, cert, key):
    for dependency in ("openssl", "socat", "curl"):
        if not shutil.which(dependency):
            raise CertificateError("dependency", dependency)
    client = acme_client()
    listener = "--listen-v6" if ":" in address else "--listen-v4"
    # --issue registers an account when its saved URL/key is missing. Reusing
    # the target's private ACME home keeps retries on the same account.
    run_acme(client, ["--issue", "-d", domain, "--standalone", "--httpport", "80", listener,
                      "--keylength", "ec-256", "--force"], "issue")
    run_acme(client, ["--install-cert", "-d", domain, "--ecc", "--key-file", str(key),
                      "--fullchain-file", str(cert)], "install")


def provision(domain, address):
    import fcntl

    cert, key = target_files(domain, create=True)
    check_directory(STATE)
    STATE.mkdir(mode=0o700, exist_ok=True)
    STATE.chmod(0o700)
    # The account key belongs to this target, independent of job IDs. Lock the
    # directory itself, including the recheck, to avoid racing another order.
    lock = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        existing = reusable_pair(domain)
        if existing:
            if existing != (cert, key):
                shutil.copyfile(existing[0], cert)
                shutil.copyfile(existing[1], key)
        else:
            issue(domain, address, cert, key)
        if not valid_pair(domain, cert, key):
            raise CertificateError("invalid_pair")
        key.chmod(0o600)
        cert.chmod(0o644)
        expiry = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-noout", "-enddate"],
                                         text=True, timeout=15).strip().split("=", 1)[1]
        expires_at = datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), timezone.utc)
        return {"expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"), "reused": existing is not None}
    finally:
        os.close(lock)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        mode, domain, address = sys.argv[1:]
        result = {"available": reusable_pair(domain) is not None} if mode == "check" else provision(domain, address)
    except CertificateError as exc:
        result = {"error": exc.args}
    except subprocess.TimeoutExpired:
        result = {"error": ["timeout"]}
    except OSError:
        result = {"error": ["io"]}
    print(json.dumps(result))
