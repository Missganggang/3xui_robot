"""Pinned GitHub files used by the two supported upstream installers."""

CONTENTS_API = "https://api.github.com/repos/MHSanaei/3x-ui/contents"
RAW_MEDIA = "application/vnd.github.raw+json"
INSTALLER_SHA256 = {
    "v2.9.4": "243e839e44d006644a87bbbc0a31b04fb51c8509ca841dc2dfbe1a37230de1bd",
    "v3.4.2": "bd1e19b674526c3e1fb7944500fef81e1e049e5c1db2ae7bbfa9a15b05667a1b",
}

# SHA-256 of the raw files at each tag, in addition to the install.sh pin.
_FILE_SHA256 = {
    "v2.9.4": {
        "x-ui.sh": "d4291cc96cf9363a0adbfadae35a60cff09b63d25a342ca76014e2b13c33df2d",
        "x-ui.rc": "b180c5c269649e8f6d9b73ff8ba82b8cd84acf6ab9438cb73d476ad3f206cb2b",
        "x-ui.service.debian": "c1500ace809285119eade9b0e46464d0a0b0fef66a18ac1d920d86557b52b476",
        "x-ui.service.arch": "ebc103d3024163daa46d6c33e0a90f34d7a141efd4c22d30e75d04cf3c0f34c4",
        "x-ui.service.rhel": "23c31f61ce8d1530262cf69df47a953d35d3df1fb5790a4798b1607a21e35f3f",
    },
    "v3.4.2": {
        "x-ui.sh": "14b9ed4cd14aaf9bd54932249170c53ceac147940844e7929eb7b2b204568397",
        "x-ui.rc": "987847aecb523d911cacb465e98f0892a7a95b476311947cc6baad51dcb98a56",
        "x-ui.service.debian": "dbd78334fc1931f4f8f8693050076193234685e7f2abf2ec91ea08c8c7a8343b",
        "x-ui.service.arch": "b7a27ed3123714bbb37022528adbbca6402b05e41de9ae54e0bf1e1260a29a94",
        "x-ui.service.rhel": "dfe3246e65da4be432058206a6431f90f5f6ef1032d23c99dea2256fd163ee56",
    },
}

# Official Releases API asset IDs and published SHA-256 digests for the
# architectures accepted by preflight. Release archives are not repo contents.
_RELEASE_ASSETS = {
    "v2.9.4": {
        "amd64": (413027872, "ffff36ba6750b62e54bba3ec771e003d2bded9bbda30ae0d960d5599235d4ee7"),
        "arm64": (413028381, "5dbf2abdbe8199acf1d3684ed8d0dce337336a5bd12d903273b690ed48e11b29"),
    },
    "v3.4.2": {
        "amd64": (461390377, "1086716ea4b09f87893da3d83d5957af28ab7094c3a3a374cb3b369f6c0009a6"),
        "arm64": (461390265, "f7ce1303a22fa06a0d9de101a8b831c78ce756d84319ea1ff5236ce523e8ecd0"),
    },
}

_FETCH_FILE = r'''
fetch_xui_file() {
    local url="$1" output="$2" sha="$3" media="$4" staged
    local limits=(--max-time 20 --retry 2 --retry-delay 1 --retry-max-time 45 --retry-connrefused --max-filesize 262144)
    if [[ "$media" == application/octet-stream ]]; then
        limits=(--max-time 240 --max-filesize 104857600)
    fi
    staged=$(mktemp "${output}.XXXXXX") || return 1
    if curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 \
            "${limits[@]}" -H "Accept: ${media}" -o "$staged" "$url" &&
            printf '%s  %s\n' "$sha" "$staged" | sha256sum --check --status &&
            mv -f -- "$staged" "$output"; then
        return 0
    fi
    rm -f -- "$staged"
    return 1
}
'''

_FETCH_ARCHIVE = '''    tag_version="@TAG@"
    local architecture asset_id archive_sha archive direct_url api_url
    architecture=$(arch)
    case "$architecture" in
@ASSETS@
        *) exit 82 ;;
    esac
    archive="${xui_folder}-linux-${architecture}.tar.gz"
    direct_url="https://github.com/MHSanaei/3x-ui/releases/download/@TAG@/x-ui-linux-${architecture}.tar.gz"
    api_url="https://api.github.com/repos/MHSanaei/3x-ui/releases/assets/${asset_id}"
    if ! fetch_xui_file "$direct_url" "$archive" "$archive_sha" application/octet-stream; then
        fetch_xui_file "$api_url" "$archive" "$archive_sha" application/octet-stream || exit 82
    fi
'''


def pin_installer_downloads(text: str, version: str) -> str:
    """Adapt the download sites of an already SHA-256-verified upstream script."""
    raw_base = "https://raw.githubusercontent.com/MHSanaei/3x-ui/main"
    curl = "curl -4fLRo" if version == "v2.9.4" else "curl -fLRo"
    start = text.index("    # Download resources\n")
    cli = text.index(f"    {curl} /usr/bin/x-ui-temp {raw_base}/x-ui.sh", start)
    asset_cases = "\n".join(
        f"        {arch}) asset_id={asset_id}; archive_sha={digest} ;;"
        for arch, (asset_id, digest) in _RELEASE_ASSETS[version].items()
    )
    archive = _FETCH_ARCHIVE.replace("@TAG@", version).replace("@ASSETS@", asset_cases)
    text = text[:start] + archive + text[cli:]
    for filename, digest in _FILE_SHA256[version].items():
        target = {"x-ui.sh": "/usr/bin/x-ui-temp", "x-ui.rc": "/etc/init.d/x-ui"}.get(
            filename, "${xui_service}/x-ui.service"
        )
        original = f"{curl} {target} {raw_base}/{filename}"
        if text.count(original) != 1:
            raise ValueError("Missing upstream download")
        url = f"{CONTENTS_API}/{filename}?ref={version}"
        status = 83 if filename == "x-ui.sh" else 84
        text = text.replace(original, f'fetch_xui_file \'{url}\' "{target}" {digest} {RAW_MEDIA} || exit {status}')
    if not text.startswith("#!/bin/bash\n") or "raw.githubusercontent.com" in text:
        raise ValueError("Unexpected upstream download structure")
    return text.replace("#!/bin/bash\n", "#!/bin/bash\n" + _FETCH_FILE + "\n", 1)


if __name__ == "__main__":
    # Generate the upstream interactive installer, sharing the web worker's
    # download routes and integrity pins. Only the worker overrides panel setup.
    import argparse
    import hashlib
    import subprocess
    import sys

    parser = argparse.ArgumentParser(description="从 GitHub 生成固定版本的 3x-ui 手动安装脚本。")
    parser.add_argument("version", choices=INSTALLER_SHA256)
    version = parser.parse_args().version
    download = subprocess.run([
        "curl", "-q", "-fsSL", "--retry", "2", "--connect-timeout", "15", "--max-time", "60",
        "--proto", "=https", "--proto-redir", "=https", "--max-filesize", "262144",
        "-H", f"Accept: {RAW_MEDIA}", f"{CONTENTS_API}/install.sh?ref={version}",
    ], stdout=subprocess.PIPE, check=True)
    if hashlib.sha256(download.stdout).hexdigest() != INSTALLER_SHA256[version]:
        sys.exit("官方安装脚本 SHA-256 校验失败。")
    script = pin_installer_downloads(download.stdout.decode("utf-8"), version)
    sys.stdout.buffer.write(script.encode("utf-8"))
