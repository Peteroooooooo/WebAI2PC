"""Security regression suite for self-updater URL allowlist, integrity/Ed25519 signature gates,
`srv.us` OpenSSH host-key pinning + modern ciphers, and `net_power` TLSv1.2+ floor.
"""
from __future__ import annotations

import ast
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
from pathlib import Path
import re
import ssl
import sys
import threading
from typing import Any, Dict, Optional, Tuple
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from cosmos_mcp.core import net_power
from cosmos_mcp.launcher import bootstrap, tunnels, updater

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_minimal_update_zip(out_zip: Path, *, version: str = "1.2.9") -> Tuple[Path, bytes, str]:
    buf = io.BytesIO()
    pyproj_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    pyproj_txt = re.sub(
        r'(?m)^version\s*=\s*"[^"]+"',
        f'version = "{version}"',
        pyproj_txt,
        count=1,
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("pyproject.toml", pyproj_txt.encode("utf-8"))
        zf.writestr(
            "src/cosmos_mcp/__init__.py",
            f'"""Cosmos MCP."""\n\n__version__ = "{version}"\n'.encode("utf-8"),
        )
        zf.writestr("src/cosmos_mcp/core/__init__.py", b"")
        zf.writestr(
            "src/cosmos_mcp/core/config.py",
            f'PRODUCT_VERSION = "{version}"\n'.encode("utf-8"),
        )
        zf.writestr("src/cosmos_mcp/launcher/__init__.py", b"")
        zf.writestr("src/cosmos_mcp/launcher/daemon.py", b'"""Daemon stub."""\n')
        zf.writestr("src/cosmos_mcp/launcher/tunnels.py", b'"""Tunnels stub."""\n')
        zf.writestr("src/cosmos_mcp/launcher/cf_workers_gateway.py", b'"""Workers gateway stub."""\n')
        zf.writestr("host_skills/SKILL.md", b"# Cosmos MCP Host Skill\n")

    raw_bytes = buf.getvalue()
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    out_zip.write_bytes(raw_bytes)
    return out_zip, raw_bytes, hashlib.sha256(raw_bytes).hexdigest()


class _SignedUpdateStubServer:
    """Thread-backed loopback HTTP server serving release metadata, archives, `.sig`, and redirect tests."""

    def __init__(self) -> None:
        self.release_payload: Dict[str, Any] = {}
        self.main_payload: Dict[str, Any] = {}
        self.blobs: Dict[str, bytes] = {}
        self.redirects: Dict[str, str] = {}
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path in outer.redirects:
                    self.send_response(302)
                    self.send_header("Location", outer.redirects[self.path])
                    self.end_headers()
                    return
                if self.path.endswith("/releases/latest"):
                    raw = json.dumps(outer.release_payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path.endswith("/commits/main"):
                    raw = json.dumps(outer.main_payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                payload = outer.blobs.get(self.path)
                if payload is not None:
                    self.send_response(200)
                    ctype = "text/plain" if self.path.endswith(".sig") else "application/zip"
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(404)
                self.end_headers()

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._srv.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, name="signed-upd-stub", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=3.0)


def test_stdlib_top_level_imports_and_no_bare_ssl_default_context() -> None:
    for rel_path in (
        "src/cosmos_mcp/core/net_power.py",
        "src/cosmos_mcp/launcher/updater.py",
        "src/cosmos_mcp/launcher/tunnels.py",
    ):
        src = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel_path)
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    assert not alias.name.startswith("cryptography"), (
                        f"Forbidden top-level cryptography import in {rel_path}"
                    )
            elif isinstance(stmt, ast.ImportFrom):
                mod = stmt.module or ""
                assert not mod.startswith("cryptography"), (
                    f"Forbidden top-level cryptography import in {rel_path}"
                )

    np_src = (REPO_ROOT / "src/cosmos_mcp/core/net_power.py").read_text(encoding="utf-8")
    np_tree = ast.parse(np_src, filename="net_power.py")
    bare_calls = []
    for node in np_tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_make_tls_client_context":
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and ast.unparse(sub.func) == "ssl.create_default_context":
                bare_calls.append(sub.lineno)
    assert bare_calls == [], f"Unexpected bare ssl.create_default_context() in net_power.py at lines {bare_calls}"


def test_updater_download_url_allowlist_and_redirect_blocking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for env_k in ("COSMOS_UPDATE_MIRROR", "COSMOS_UPDATE_ARCHIVE_URL", "COSMOS_UPDATE_API_BASE"):
        monkeypatch.delenv(env_k, raising=False)

    # Default official GitHub HTTPS & loopback hosts pass
    for good_url in (
        "https://github.com/cosmosomo/WebAI2PC/releases/download/v1.2.2/Cosmos-MCP-v1.2.2.zip",
        "https://api.github.com/repos/cosmosomo/WebAI2PC/zipball/v1.2.2",
        "https://objects.githubusercontent.com/github-production-release-asset/payload.zip",
        "https://release-assets.githubusercontent.com/payload.zip",
        "https://pkg-containers.githubusercontent.com/payload.zip",
        "https://codeload.github.com/cosmosomo/WebAI2PC/zip/refs/heads/main",
        "https://raw.githubusercontent.com/cosmosomo/WebAI2PC/main/pyproject.toml",
        "http://127.0.0.1:18080/Cosmos-MCP-v1.2.2.zip",
        "http://localhost:18080/Cosmos-MCP-v1.2.2.zip",
        "http://[::1]:18080/Cosmos-MCP-v1.2.2.zip",
    ):
        assert updater._is_allowed_download_url(good_url) is True, good_url

    # Arbitrary third-party HTTPS or non-loopback plain HTTP hosts are blocked
    for bad_url in (
        "https://evil.example.com/payload.zip",
        "https://github.com.evil.example.com/payload.zip",
        "https://notgithubusercontent.com/payload.zip",
        "http://github.com/cosmosomo/WebAI2PC/archive/main.zip",
        "ftp://github.com/payload.zip",
    ):
        assert updater._is_allowed_download_url(bad_url) is False, bad_url

    # User-configured mirror host via HTTPS is explicitly permitted
    monkeypatch.setenv("COSMOS_UPDATE_MIRROR", "https://trusted-mirror.example.org")
    assert updater._is_allowed_download_url("https://trusted-mirror.example.org/https://github.com/a.zip") is True
    assert updater._is_allowed_download_url("http://trusted-mirror.example.org/a.zip") is False
    monkeypatch.delenv("COSMOS_UPDATE_MIRROR", raising=False)

    # End-to-end `stage_and_apply_update` rejects untrusted download URL & untrusted 302 redirect
    st_root = tmp_path / "st_url_gate"
    app_src = bootstrap.sync_portable_app_src(st_root, source_src_dir=REPO_ROOT / "src")
    assert app_src is not None
    base_hash = bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp")

    srv = _SignedUpdateStubServer()
    try:
        monkeypatch.setenv("COSMOS_UPDATE_API_BASE", srv.base_url)
        srv.release_payload = {
            "tag_name": "v1.2.9",
            "assets": [
                {
                    "name": "Cosmos-MCP-v1.2.9.zip",
                    "browser_download_url": "https://evil.example.com/payload.zip",
                    "digest": "sha256:" + ("a" * 64),
                }
            ],
        }
        res_evil = updater.stage_and_apply_update(st_root, channel="release", defer_restart_sec=0.0)
        assert res_evil["ok"] is False
        assert res_evil["error_code"] == "ERR_INSECURE_DOWNLOAD_URL"
        assert bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp") == base_hash

        # 302 redirect from allowed loopback API to untrusted third-party domain is also blocked
        srv.redirects["/redirect-evil.zip"] = "https://evil.example.com/payload.zip"
        srv.release_payload = {
            "tag_name": "v1.2.9",
            "assets": [
                {
                    "name": "Cosmos-MCP-v1.2.9.zip",
                    "browser_download_url": f"{srv.base_url}/redirect-evil.zip",
                    "digest": "sha256:" + ("b" * 64),
                }
            ],
        }
        res_redir = updater.stage_and_apply_update(st_root, channel="release", defer_restart_sec=0.0)
        assert res_redir["ok"] is False
        assert res_redir["error_code"] == "ERR_INSECURE_DOWNLOAD_URL"
        assert bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp") == base_hash
    finally:
        srv.close()


def test_remote_update_blocks_missing_integrity_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    st_root = tmp_path / "st_missing_sha"
    app_src = bootstrap.sync_portable_app_src(st_root, source_src_dir=REPO_ROOT / "src")
    assert app_src is not None
    base_hash = bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp")

    _, zip_bytes, _ = _make_minimal_update_zip(tmp_path / "unsigned_129.zip", version="1.2.9")
    srv = _SignedUpdateStubServer()
    try:
        srv.blobs["/Cosmos-MCP-v1.2.9.zip"] = zip_bytes
        srv.blobs["/main.zip"] = zip_bytes
        srv.release_payload = {
            "tag_name": "v1.2.9",
            "body": "Release notes without sha256 or signature",
            "assets": [
                {
                    "name": "Cosmos-MCP-v1.2.9.zip",
                    "browser_download_url": f"{srv.base_url}/Cosmos-MCP-v1.2.9.zip",
                }
            ],
        }
        srv.main_payload = {
            "sha": "11223344556677889900aabbccddeeff00112233",
            "version": "1.2.9",
            "download_url": f"{srv.base_url}/main.zip",
            "commit": {"message": "bare main snapshot"},
        }
        monkeypatch.setenv("COSMOS_UPDATE_API_BASE", srv.base_url)
        monkeypatch.delenv("COSMOS_UPDATE_EXPECTED_SHA256", raising=False)
        monkeypatch.delenv("COSMOS_ALLOW_UNVERIFIED_MAIN_UPDATE", raising=False)
        monkeypatch.delenv("COSMOS_UPDATE_TRUSTED_PUBKEY_ED25519", raising=False)
        monkeypatch.delenv("COSMOS_UPDATE_REQUIRE_SIGNATURE", raising=False)

        # Read-only check remains 100% non-blocking
        chk = updater.check_for_updates(st_root, channel="release")
        assert chk["ok"] is True
        assert chk["expected_sha256"] == ""

        # Applying unverified remote release archive is blocked with `ERR_MISSING_INTEGRITY_DIGEST`
        res_rel = updater.stage_and_apply_update(st_root, channel="release", defer_restart_sec=0.0)
        assert res_rel["ok"] is False
        assert res_rel["error_code"] == "ERR_MISSING_INTEGRITY_DIGEST"
        assert bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp") == base_hash

        # Applying bare `main` zipball without developer opt-in is also blocked
        res_main = updater.stage_and_apply_update(st_root, channel="main", defer_restart_sec=0.0)
        assert res_main["ok"] is False
        assert res_main["error_code"] == "ERR_MISSING_INTEGRITY_DIGEST"
        assert bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp") == base_hash

        # Explicit developer switch `COSMOS_ALLOW_UNVERIFIED_MAIN_UPDATE=1` permits `main` channel only
        monkeypatch.setenv("COSMOS_ALLOW_UNVERIFIED_MAIN_UPDATE", "1")
        res_rel_still_blocked = updater.stage_and_apply_update(st_root, channel="release", defer_restart_sec=0.0)
        assert res_rel_still_blocked["ok"] is False
        assert res_rel_still_blocked["error_code"] == "ERR_MISSING_INTEGRITY_DIGEST"

        res_main_dev = updater.stage_and_apply_update(st_root, channel="main", defer_restart_sec=0.0)
        assert res_main_dev["ok"] is True, res_main_dev
        assert bootstrap.read_package_init_version(app_src / "cosmos_mcp" / "__init__.py") == "1.2.9"
    finally:
        srv.close()


def test_ed25519_signature_verification_tamper_rejection_and_build_release_signing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv_old = Ed25519PrivateKey.generate()
    priv_active = Ed25519PrivateKey.generate()
    pub_old_raw = priv_old.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_active_raw = priv_active.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    seed_active_raw = priv_active.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    _, zip_bytes, zip_sha = _make_minimal_update_zip(tmp_path / "signed_130.zip", version="1.3.0")
    bound_msg = b"cosmos-mcp-release-v1:" + hashlib.sha256(zip_bytes).digest()
    sig_bound = priv_active.sign(bound_msg)
    sig_raw_archive = priv_active.sign(zip_bytes)

    # 1) Unit checks: hex & base64 signatures/pubkeys, key rotation list, domain-bound + raw dual compatibility
    assert updater.verify_archive_ed25519_signature(
        zip_bytes,
        sig_bound.hex(),
        [pub_old_raw.hex(), pub_active_raw.hex()],
    ) is True
    assert updater.verify_archive_ed25519_signature(
        zip_bytes,
        base64.b64encode(sig_raw_archive).decode("ascii"),
        [base64.urlsafe_b64encode(pub_active_raw).decode("ascii").rstrip("=")],
    ) is True

    # 1-byte tamper must fail verification
    tampered_bytes = zip_bytes[:-1] + bytes([zip_bytes[-1] ^ 0x01])
    assert updater.verify_archive_ed25519_signature(
        tampered_bytes,
        sig_bound.hex(),
        [pub_active_raw.hex()],
    ) is False

    # 2) End-to-end remote signed update vs tampered archive with attacker-recomputed SHA-256
    st_root = tmp_path / "st_sig_e2e"
    app_src = bootstrap.sync_portable_app_src(st_root, source_src_dir=REPO_ROOT / "src")
    assert app_src is not None
    base_hash = bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp")

    srv = _SignedUpdateStubServer()
    try:
        monkeypatch.setenv("COSMOS_UPDATE_API_BASE", srv.base_url)
        monkeypatch.setenv("COSMOS_UPDATE_TRUSTED_PUBKEY_ED25519", f"{pub_old_raw.hex()},{pub_active_raw.hex()}")
        monkeypatch.setenv("COSMOS_UPDATE_REQUIRE_SIGNATURE", "1")

        # Tampered archive (even with matching attacker SHA-256!) is rejected with `ERR_SIGNATURE_INVALID`
        tampered_sha = hashlib.sha256(tampered_bytes).hexdigest()
        srv.blobs["/Cosmos-MCP-v1.3.0.zip"] = tampered_bytes
        srv.blobs["/Cosmos-MCP-v1.3.0.zip.sig"] = (sig_bound.hex() + "\n").encode("utf-8")
        srv.release_payload = {
            "tag_name": "v1.3.0",
            "assets": [
                {
                    "name": "Cosmos-MCP-v1.3.0.zip",
                    "browser_download_url": f"{srv.base_url}/Cosmos-MCP-v1.3.0.zip",
                    "digest": f"sha256:{tampered_sha}",
                },
                {
                    "name": "Cosmos-MCP-v1.3.0.zip.sig",
                    "browser_download_url": f"{srv.base_url}/Cosmos-MCP-v1.3.0.zip.sig",
                },
            ],
        }
        res_tamper = updater.stage_and_apply_update(st_root, channel="release", defer_restart_sec=0.0)
        assert res_tamper["ok"] is False
        assert res_tamper["error_code"] == "ERR_SIGNATURE_INVALID"
        assert bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp") == base_hash

        # Missing `.sig` when signature is required -> `ERR_SIGNATURE_INVALID`
        del srv.blobs["/Cosmos-MCP-v1.3.0.zip.sig"]
        srv.release_payload = {
            "tag_name": "v1.3.0",
            "assets": [
                {
                    "name": "Cosmos-MCP-v1.3.0.zip",
                    "browser_download_url": f"{srv.base_url}/Cosmos-MCP-v1.3.0.zip",
                    "digest": f"sha256:{zip_sha}",
                }
            ],
        }
        srv.blobs["/Cosmos-MCP-v1.3.0.zip"] = zip_bytes
        res_nosig = updater.stage_and_apply_update(st_root, channel="release", defer_restart_sec=0.0)
        assert res_nosig["ok"] is False
        assert res_nosig["error_code"] == "ERR_SIGNATURE_INVALID"
        assert bootstrap.compute_source_tree_hash(app_src / "cosmos_mcp") == base_hash

        # Valid Ed25519 `.sig` asset succeeds cleanly even without `digest` in release JSON
        srv.blobs["/Cosmos-MCP-v1.3.0.zip.sig"] = (sig_bound.hex() + "\n").encode("utf-8")
        srv.release_payload = {
            "tag_name": "v1.3.0",
            "assets": [
                {
                    "name": "Cosmos-MCP-v1.3.0.zip",
                    "browser_download_url": f"{srv.base_url}/Cosmos-MCP-v1.3.0.zip",
                },
                {
                    "name": "Cosmos-MCP-v1.3.0.zip.sig",
                    "browser_download_url": f"{srv.base_url}/Cosmos-MCP-v1.3.0.zip.sig",
                },
            ],
        }
        res_signed_ok = updater.stage_and_apply_update(st_root, channel="release", defer_restart_sec=0.0)
        assert res_signed_ok["ok"] is True, res_signed_ok
        assert res_signed_ok["signature_verified"] is True
        assert bootstrap.read_package_init_version(app_src / "cosmos_mcp" / "__init__.py") == "1.3.0"
    finally:
        srv.close()

    # 3) `scripts/build_release.py` sidecar `.sha256` + `COSMOS_RELEASE_SIGNING_KEY_ED25519` `.sig` round-trip
    spec_br = importlib.util.spec_from_file_location("build_release_sig_test", REPO_ROOT / "scripts" / "build_release.py")
    assert spec_br is not None and spec_br.loader is not None
    br_mod = importlib.util.module_from_spec(spec_br)
    spec_br.loader.exec_module(br_mod)

    out_rel_zip = tmp_path / "dist_test" / "Cosmos-MCP-v1.2.2.zip"
    monkeypatch.setenv("COSMOS_RELEASE_SIGNING_KEY_ED25519", seed_active_raw.hex())
    build_res = br_mod.build_release_zip(REPO_ROOT, out_zip=out_rel_zip)
    assert build_res["ok"] is True

    sha_sidecar = Path(str(build_res["sha256_path"]))
    sums_manifest = Path(str(build_res["sha256sums_path"]))
    sig_sidecar = Path(str(build_res["sig_path"]))
    assert sha_sidecar.is_file()
    assert sums_manifest.is_file()
    assert sig_sidecar.is_file()
    assert sha_sidecar.read_text(encoding="utf-8").strip() == f"{build_res['sha256']}  {out_rel_zip.name}"
    assert f"{build_res['sha256']}  {out_rel_zip.name}" in sums_manifest.read_text(encoding="utf-8")
    assert build_res["signer_pubkey_ed25519"] == pub_active_raw.hex()
    assert updater.verify_archive_ed25519_signature(
        out_rel_zip.read_bytes(),
        sig_sidecar.read_text(encoding="utf-8"),
        [pub_active_raw.hex()],
    ) is True

    # 4) `updater.py` <-> `SHA256SUMS.txt` / `.sha256` & `win64-full.zip` asset contract round-trip
    fake_full_sha = "e" * 64
    sums_txt = f"{fake_full_sha}  Cosmos-MCP-v1.3.0-win64-full.zip\n{zip_sha}  Cosmos-MCP-v1.3.0.zip\n"
    srv_sums = _SignedUpdateStubServer()
    try:
        monkeypatch.setenv("COSMOS_UPDATE_API_BASE", srv_sums.base_url)
        monkeypatch.delenv("COSMOS_UPDATE_TRUSTED_PUBKEY_ED25519", raising=False)
        monkeypatch.delenv("COSMOS_UPDATE_REQUIRE_SIGNATURE", raising=False)
        monkeypatch.delenv("COSMOS_UPDATE_EXPECTED_SHA256", raising=False)
        srv_sums.blobs["/Cosmos-MCP-v1.3.0.zip"] = zip_bytes
        srv_sums.blobs["/SHA256SUMS.txt"] = sums_txt.encode("utf-8")
        srv_sums.release_payload = {
            "tag_name": "v1.3.0",
            "body": f"{'c' * 64}  Cosmos-MCP-v1.3.0.zip.sig\nRelease v1.3.0",
            "assets": [
                {
                    "name": "Cosmos-MCP-v1.3.0-win64-full.zip",
                    "browser_download_url": f"{srv_sums.base_url}/Cosmos-MCP-v1.3.0-win64-full.zip",
                },
                {
                    "name": "Cosmos-MCP-v1.3.0.zip",
                    "browser_download_url": f"{srv_sums.base_url}/Cosmos-MCP-v1.3.0.zip",
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": f"{srv_sums.base_url}/SHA256SUMS.txt",
                },
            ],
        }
        st_sums = tmp_path / "st_sums_e2e"
        bootstrap.sync_portable_app_src(st_sums, source_src_dir=REPO_ROOT / "src")
        chk_sums = updater.check_for_updates(st_sums, channel="release")
        assert chk_sums["ok"] is True
        assert chk_sums["download_url"].endswith("/Cosmos-MCP-v1.3.0.zip")
        assert chk_sums["expected_sha256"] == zip_sha
        res_sums = updater.stage_and_apply_update(st_sums, channel="release", defer_restart_sec=0.0)
        assert res_sums["ok"] is True, res_sums
        assert res_sums["to_version"] == "1.3.0"
    finally:
        srv_sums.close()


def test_srvus_ssh_known_hosts_pinning_and_modern_ciphers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_pin = "srv.us ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIpS9PVjoJ6ZkrOkE7+kwipzwk658AP53s2u2LyZGniR"
    expected_ciphers = "Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr"
    assert expected_pin in tunnels.SRVUS_PINNED_KNOWN_HOSTS

    monkeypatch.delenv("COSMOS_SRVUS_TRUST_TOFU", raising=False)
    monkeypatch.delenv("COSMOS_SRVUS_EXTRA_HOST_KEY", raising=False)

    st_root = tmp_path / "st_srvus_pin"
    sup_default = tunnels.SrvUsSshTunnelSupervisor(
        local_port=18096,
        state_root=st_root,
        popen_factory=lambda *_a, **_k: None,
    )
    cmd1 = sup_default.build_command()
    cmd2 = sup_default.build_command()
    assert "StrictHostKeyChecking=yes" in cmd1
    assert "StrictHostKeyChecking=accept-new" not in cmd1
    assert expected_ciphers in cmd1
    assert cmd1 == cmd2

    kh_file = st_root / "secrets" / "srvus_known_hosts"
    assert kh_file.is_file()
    kh_lines = [ln.strip() for ln in kh_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert kh_lines == [expected_pin]

    # Extra rotation key env appends idempotently without duplicating existing pinned key
    backup_key = "srv.us ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBackupRotationTestKeyMaterial0123456789abcd"
    monkeypatch.setenv("COSMOS_SRVUS_EXTRA_HOST_KEY", backup_key)
    sup_default.build_command()
    sup_default.build_command()
    kh_lines_rot = [ln.strip() for ln in kh_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert kh_lines_rot == [expected_pin, backup_key]
    monkeypatch.delenv("COSMOS_SRVUS_EXTRA_HOST_KEY", raising=False)

    # Custom user-specified SSH relay host keeps `StrictHostKeyChecking=accept-new`
    sup_custom = tunnels.SrvUsSshTunnelSupervisor(
        local_port=18096,
        state_root=tmp_path / "st_custom_ssh",
        ssh_host="relay.example.com",
        popen_factory=lambda *_a, **_k: None,
    )
    cmd_custom = sup_custom.build_command()
    assert "StrictHostKeyChecking=accept-new" in cmd_custom
    assert expected_ciphers in cmd_custom

    # VPS reverse tunnel command also enforces modern SSH ciphers
    vps_cmd = tunnels.build_vps_ssh_reverse_tunnel_cmd("deploy@vps.example.com", 18096, 8096)
    assert expected_ciphers in vps_cmd


def test_net_power_tls_client_context_enforces_tlsv1_2_minimum(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = net_power._make_tls_client_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    socks_conn = net_power.SOCKS5HTTPSConnection("example.com", proxy_url="socks5://127.0.0.1:1080")
    assert socks_conn._tls_ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    socks_handler = net_power.SOCKS5HTTPSHandler("socks5://127.0.0.1:1080")
    assert socks_handler._tls_ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    pinned_conn = net_power.PinnedHTTPSConnection("example.com", pinned_ip="93.184.216.34")
    assert pinned_conn._tls_ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    opener = net_power.build_proxy_opener("")
    https_handlers = [h for h in opener.handlers if hasattr(h, "_context")]
    assert any(
        getattr(h, "_context", None) is not None
        and h._context.minimum_version >= ssl.TLSVersion.TLSv1_2
        for h in https_handlers
    )

    # Proxy route in `build_ssrf_safe_openers` enforces TLSv1.2+
    proxy_openers = net_power.build_ssrf_safe_openers(proxy_url="http://127.0.0.1:7897", enforce_ssrf=True)
    assert any(
        getattr(h, "_context", None) is not None
        and h._context.minimum_version >= ssl.TLSVersion.TLSv1_2
        for h in proxy_openers[0].handlers
    )

    # Direct SSRF-pinned route (no configured proxy) also enforces TLSv1.2+
    monkeypatch.setattr(net_power, "detect_configured_proxy", lambda *_a, **_k: None)
    ssrf_openers = net_power.build_ssrf_safe_openers(proxy_url=None, enforce_ssrf=True)
    pinned_https_handlers = [
        h for h in ssrf_openers[0].handlers if isinstance(h, net_power._PinnedSSRFSafeHTTPSHandler)
    ]
    assert len(pinned_https_handlers) == 1
    assert pinned_https_handlers[0]._tls_ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
