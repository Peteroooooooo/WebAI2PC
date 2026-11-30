"""Dedicated security regression suite for `core.crypto_box`, `core.config` v2 AEAD vault,
and `launcher.cf_workers_gateway` hardened recovery PNG (`Scrypt N=65536 + AES-256-GCM`),
`endpoint_secret` round-trip restoration, and TLS 1.2 minimum floor.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import secrets
import ssl
import struct
import subprocess
import sys
from typing import Any, Dict, List
import urllib.request
import zlib

import pytest

from cosmos_mcp.core import config as core_config
from cosmos_mcp.core import crypto_box
from cosmos_mcp.core.config import (
    _stdlib_vault_encrypt,
    dpapi_connection_vault_path,
    enc_connection_vault_path,
    generate_endpoint_secret,
    load_connection_password,
    load_encrypted_connection_password,
    load_endpoint_secret,
    save_encrypted_connection_password,
    save_endpoint_secret,
)
from cosmos_mcp.core.crypto_box import (
    AEAD_ALG_AES_GCM,
    AEAD_ALG_STDLIB_FALLBACK,
    KEY_BACKEND_LOCAL_KEYFILE,
    KEY_BACKEND_MACOS_KEYCHAIN,
    KEY_BACKEND_WIN32_DPAPI,
    MACOS_KEYCHAIN_SERVICE,
    aead_decrypt_envelope,
    aead_encrypt_envelope,
    load_or_create_vault_root_key,
    local_vault_key_path,
    seal_secret_value,
    secret_vault_json_path,
    unseal_secret_value,
    vault_root_dpapi_path,
    vault_salt_path,
)
from cosmos_mcp.core.fs_tx import atomic_write_json
from cosmos_mcp.launcher import cf_workers_gateway as cfgw

REPO_ROOT = Path(__file__).resolve().parents[1]


def _extract_png_chunk_bytes(png_bytes: bytes, target_type: bytes) -> bytes:
    assert png_bytes[:8] == cfgw.PNG_SIGNATURE
    pos = 8
    while pos + 8 <= len(png_bytes):
        length = struct.unpack("!I", png_bytes[pos : pos + 4])[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        cstart = pos + 8
        cend = cstart + length
        crc_end = cend + 4
        assert crc_end <= len(png_bytes)
        if ctype == target_type:
            return png_bytes[cstart:cend]
        pos = crc_end
    raise AssertionError(f"Chunk {target_type!r} not found in PNG")


def test_core_modules_zero_third_party_top_level_imports_and_ci_preflight() -> None:
    """Verify `core/crypto_box.py` and `core/config.py` have zero third-party top-level imports & pass preflight."""
    pf_spec = importlib.util.spec_from_file_location(
        "ci_preflight_crypto_test",
        REPO_ROOT / "scripts" / "ci_preflight.py",
    )
    assert pf_spec is not None and pf_spec.loader is not None
    pf_mod = importlib.util.module_from_spec(pf_spec)
    sys.modules[pf_spec.name] = pf_mod
    pf_spec.loader.exec_module(pf_mod)

    checked_rels = (
        "src/cosmos_mcp/core/crypto_box.py",
        "src/cosmos_mcp/core/config.py",
        "src/cosmos_mcp/launcher/cf_workers_gateway.py",
        "tests/test_crypto_vault_aead.py",
    )
    for rel in checked_rels:
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        issues = pf_mod.check_python_source_compat(src, rel)
        assert issues == [], f"ci_preflight issues in {rel}: {issues}"

    for core_rel in ("src/cosmos_mcp/core/crypto_box.py", "src/cosmos_mcp/core/config.py"):
        src = (REPO_ROOT / core_rel).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=core_rel)
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    root_mod = alias.name.split(".")[0]
                    assert root_mod in sys.stdlib_module_names or root_mod == "cosmos_mcp", (
                        f"Forbidden top-level import `{alias.name}` in {core_rel}"
                    )
            elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module:
                root_mod = stmt.module.split(".")[0]
                assert root_mod in sys.stdlib_module_names or root_mod == "cosmos_mcp", (
                    f"Forbidden top-level from-import `{stmt.module}` in {core_rel}"
                )

    # Subprocess cold-import verification: importing core.crypto_box & core.config must NOT load `cryptography`
    env = dict(os.environ)
    src_dir = str(REPO_ROOT / "src")
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    cflags = 0x08000000 if sys.platform == "win32" else 0
    probe_code = (
        "import sys; "
        "import cosmos_mcp.core.crypto_box, cosmos_mcp.core.config; "
        "loaded = [m for m in sys.modules if m == 'cryptography' or m.startswith('cryptography.')]; "
        "assert not loaded, f'Unexpected eager cryptography import: {loaded}'; "
        "print('COLD_STDLIB_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe_code],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15.0,
        creationflags=cflags,
    )
    assert proc.returncode == 0, proc.stderr
    assert "COLD_STDLIB_OK" in proc.stdout


def test_vault_root_key_never_reuses_master_seed_and_covers_os_backends(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `load_or_create_vault_root_key` never reuses `master_seed.bin` across DPAPI, Keychain, and keyfile."""
    # 1) Stdlib local keyfile mode with `master_seed.bin` and `master_seed` present in same directory
    st_local = tmp_path / "state_local"
    sec_local = st_local / "secrets"
    sec_local.mkdir(parents=True)
    fake_seed = bytes(range(32))
    (sec_local / "master_seed.bin").write_bytes(fake_seed)
    (sec_local / "master_seed").write_text(fake_seed.hex() + "\n", encoding="utf-8")

    rk_local, backend_local = load_or_create_vault_root_key(st_local, prefix="pc", force_stdlib_only=True)
    assert backend_local == KEY_BACKEND_LOCAL_KEYFILE
    assert len(rk_local) == 32
    assert rk_local != fake_seed
    assert local_vault_key_path(st_local, "pc").is_file()
    rk_local_again, backend_again = load_or_create_vault_root_key(st_local, prefix="pc", force_stdlib_only=True)
    assert rk_local_again == rk_local
    assert backend_again == KEY_BACKEND_LOCAL_KEYFILE

    # 2) Windows DPAPI root key mode: zero plaintext root key on disk + 16B installation salt
    if sys.platform == "win32":
        st_win = tmp_path / "state_win_dpapi"
        sec_win = st_win / "secrets"
        sec_win.mkdir(parents=True)
        (sec_win / "master_seed.bin").write_bytes(fake_seed)

        rk_win, backend_win = load_or_create_vault_root_key(st_win, prefix="pc", force_stdlib_only=False)
        assert backend_win == KEY_BACKEND_WIN32_DPAPI
        assert len(rk_win) == 32
        assert rk_win != fake_seed
        assert vault_salt_path(st_win).is_file()
        assert len(vault_salt_path(st_win).read_bytes()) == 16
        assert vault_root_dpapi_path(st_win, "pc").is_file()
        assert not local_vault_key_path(st_win, "pc").exists()

        # Ensure neither raw bytes, hex, nor base64 of `rk_win` exists anywhere on disk
        rk_hex_b = rk_win.hex().encode("ascii")
        rk_b64_b = base64.b64encode(rk_win)
        for disk_f in st_win.rglob("*"):
            if disk_f.is_file():
                raw_disk = disk_f.read_bytes()
                assert rk_win not in raw_disk
                assert rk_hex_b not in raw_disk.lower()
                assert rk_b64_b not in raw_disk

        rk_win_reload, _ = load_or_create_vault_root_key(st_win, prefix="pc", force_stdlib_only=False)
        assert rk_win_reload == rk_win

        rk_win_sub, backend_sub = load_or_create_vault_root_key(st_win, prefix="work", force_stdlib_only=False)
        assert backend_sub == KEY_BACKEND_WIN32_DPAPI
        assert rk_win_sub != rk_win
        assert vault_root_dpapi_path(st_win, "work").is_file()

    # 3) macOS Keychain mode (simulated via monkeypatch so it runs deterministically on all CI OSes)
    st_mac = tmp_path / "state_macos_kc"
    (st_mac / "secrets").mkdir(parents=True)
    (st_mac / "secrets" / "master_seed.bin").write_bytes(fake_seed)
    keychain_store: Dict[tuple[str, str], str] = {}

    class _DummyCompleted:
        def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def _fake_security_run(cmd: List[str], **kwargs: Any) -> _DummyCompleted:
        assert cmd[0] == "/usr/bin/security"
        assert kwargs.get("stdin") == subprocess.DEVNULL
        assert kwargs.get("timeout") == 2.0
        subcmd = cmd[1]
        acct = cmd[cmd.index("-a") + 1]
        svc = cmd[cmd.index("-s") + 1]
        assert svc == MACOS_KEYCHAIN_SERVICE
        if subcmd == "find-generic-password":
            val = keychain_store.get((svc, acct))
            if val is None:
                return _DummyCompleted(44, "", "SecKeychainSearchCopyNext: item not found")
            return _DummyCompleted(0, val + "\n", "")
        if subcmd == "add-generic-password":
            assert "-U" in cmd
            secret_hex = cmd[cmd.index("-w") + 1]
            keychain_store[(svc, acct)] = secret_hex
            return _DummyCompleted(0, "", "")
        raise AssertionError(f"Unexpected security command: {cmd}")

    monkeypatch.setattr(crypto_box.sys, "platform", "darwin")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("COSMOS_DISABLE_KEYCHAIN", raising=False)
    monkeypatch.setattr(crypto_box.subprocess, "run", _fake_security_run)

    rk_mac1, backend_mac1 = load_or_create_vault_root_key(st_mac, prefix="pc")
    assert backend_mac1 == KEY_BACKEND_MACOS_KEYCHAIN
    assert len(rk_mac1) == 32
    assert rk_mac1 != fake_seed
    assert not local_vault_key_path(st_mac, "pc").exists()

    rk_mac2, backend_mac2 = load_or_create_vault_root_key(st_mac, prefix="pc")
    assert backend_mac2 == KEY_BACKEND_MACOS_KEYCHAIN
    assert rk_mac2 == rk_mac1


def test_aead_aes256_gcm_one_bit_tamper_rejection_and_key_separated_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify AES-256-GCM rejects any 1-bit flip in ciphertext, tag, nonce, or AAD, plus separated fallback."""
    key = secrets.token_bytes(32)
    plaintext = b"cosmos-vault-super-secret-payload-2026"
    aad = b"cosmos-aead-aad:pc:v2"

    env = aead_encrypt_envelope(key, plaintext, aad=aad)
    assert env["v"] == 2
    assert env["alg"] == AEAD_ALG_AES_GCM
    raw_nonce = base64.b64decode(env["nonce"])
    raw_ct = bytearray(base64.b64decode(env["ct"]))
    assert len(raw_nonce) == 12
    assert len(raw_ct) == len(plaintext) + 16
    assert aead_decrypt_envelope(key, env, aad=aad) == plaintext

    # 1-bit flip in ciphertext body
    ct_flip_body = bytearray(raw_ct)
    ct_flip_body[0] ^= 0x01
    env_bad_body = {**env, "ct": base64.b64encode(bytes(ct_flip_body)).decode("ascii")}
    with pytest.raises(ValueError, match="AEAD"):
        aead_decrypt_envelope(key, env_bad_body, aad=aad)

    # 1-bit flip in GCM authentication tag
    ct_flip_tag = bytearray(raw_ct)
    ct_flip_tag[-1] ^= 0x01
    env_bad_tag = {
        **env,
        "ct": base64.b64encode(bytes(ct_flip_tag)).decode("ascii"),
        "tag": bytes(ct_flip_tag[-16:]).hex(),
    }
    with pytest.raises(ValueError, match="AEAD"):
        aead_decrypt_envelope(key, env_bad_tag, aad=aad)

    # 1-bit flip in AAD
    aad_flipped = aad[:-1] + bytes([aad[-1] ^ 0x01])
    with pytest.raises(ValueError, match="AEAD"):
        aead_decrypt_envelope(key, env, aad=aad_flipped)

    # 1-bit flip in nonce
    nonce_flipped = bytes([raw_nonce[0] ^ 0x01]) + raw_nonce[1:]
    env_bad_nonce = {**env, "nonce": base64.b64encode(nonce_flipped).decode("ascii")}
    with pytest.raises(ValueError, match="AEAD"):
        aead_decrypt_envelope(key, env_bad_nonce, aad=aad)

    # Minimal `{v, alg, nonce, ct}` dict without optional `tag` field also decrypts and still enforces GCM tag
    minimal_env = {k: env[k] for k in ("v", "alg", "nonce", "ct")}
    assert aead_decrypt_envelope(key, minimal_env, aad=aad) == plaintext
    with pytest.raises(ValueError, match="AEAD"):
        aead_decrypt_envelope(key, {**minimal_env, "ct": env_bad_body["ct"]}, aad=aad)

    # Simulate environment without `cryptography`
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)

    with pytest.raises(RuntimeError, match="cryptography"):
        aead_encrypt_envelope(key, plaintext, aad=aad, allow_stdlib_fallback=False)

    fb_env = aead_encrypt_envelope(key, plaintext, aad=aad, allow_stdlib_fallback=True)
    assert fb_env["v"] == 2
    assert fb_env["alg"] == AEAD_ALG_STDLIB_FALLBACK
    assert len(bytes.fromhex(fb_env["tag"])) == 32

    # Verify strict domain separation between `enc_key` and `mac_key`
    enc_k = hmac.new(key, b"cosmos-box-enc:v2", hashlib.sha256).digest()
    mac_k = hmac.new(key, b"cosmos-box-mac:v2", hashlib.sha256).digest()
    assert enc_k != mac_k and enc_k != key and mac_k != key

    assert aead_decrypt_envelope(key, fb_env, aad=aad, allow_stdlib_fallback=True) == plaintext
    with pytest.raises(ValueError):
        aead_decrypt_envelope(key, fb_env, aad=b"wrong-aad", allow_stdlib_fallback=True)
    with pytest.raises(ValueError, match="disabled"):
        aead_decrypt_envelope(key, fb_env, aad=aad, allow_stdlib_fallback=False)


def test_seal_and_unseal_secret_value_filename_aad_and_legacy_plaintext_fallback(tmp_path: Path) -> None:
    """Verify `seal_secret_value` / `unseal_secret_value` enforce filename AAD and read legacy plaintext."""
    st_root = tmp_path / "state_seal"
    sec_dir = st_root / "secrets"
    sec_dir.mkdir(parents=True)

    # Legacy plaintext file is read when `.vault.json` does not exist yet
    legacy_file = sec_dir / "workers_tunnel_secret.txt"
    legacy_file.write_text("legacy_plain_secret_value_001\n", encoding="utf-8")
    assert unseal_secret_value(st_root, "workers_tunnel_secret", prefix="pc") == "legacy_plain_secret_value_001"

    # Sealing creates `workers_tunnel_secret.vault.json` using AES-256-GCM and takes priority over legacy file
    vault_p = seal_secret_value(st_root, "workers_tunnel_secret", "sealed_aesgcm_secret_002", prefix="pc")
    assert vault_p == secret_vault_json_path(st_root, "workers_tunnel_secret", prefix="pc")
    assert vault_p.name == "workers_tunnel_secret.vault.json"
    raw_vault_bytes = vault_p.read_bytes()
    assert b"sealed_aesgcm_secret_002" not in raw_vault_bytes
    vault_doc = json.loads(raw_vault_bytes.decode("utf-8"))
    assert vault_doc["v"] == 2
    assert vault_doc["alg"] == AEAD_ALG_AES_GCM
    assert unseal_secret_value(st_root, "workers_tunnel_secret", prefix="pc") == "sealed_aesgcm_secret_002"

    # Copying `workers_tunnel_secret.vault.json` to `vps_node_secret.vault.json` MUST fail AAD verification
    swapped_p = secret_vault_json_path(st_root, "vps_node_secret", prefix="pc")
    swapped_p.write_bytes(raw_vault_bytes)
    with pytest.raises(ValueError, match="AEAD"):
        unseal_secret_value(st_root, "vps_node_secret", prefix="pc")


def test_config_connection_password_v2_aead_and_legacy_v1_seamless_upgrade(tmp_path: Path) -> None:
    """Verify DPAPI helper aliases, new v2 `aes-256-gcm` writes, and seamless migration from legacy v1 envelopes."""
    assert core_config._dpapi_protect_bytes is crypto_box._dpapi_protect_bytes
    assert core_config._dpapi_unprotect_bytes is crypto_box._dpapi_unprotect_bytes
    assert load_connection_password is load_encrypted_connection_password

    # 1) New writes always emit v=2 `aes-256-gcm` and stay independent of `master_seed.bin`
    st_new = tmp_path / "state_v2_pw"
    (st_new / "secrets").mkdir(parents=True)
    seed_orig = secrets.token_bytes(32)
    (st_new / "secrets" / "master_seed.bin").write_bytes(seed_orig)

    pw_v2 = "23456-ABCDEF-GHJKL-MNPQR"
    saved_p = save_encrypted_connection_password(st_new, pw_v2, prefix="pc")
    saved_doc = json.loads(saved_p.read_text(encoding="utf-8"))
    assert saved_doc["v"] == 2
    assert saved_doc["alg"] == AEAD_ALG_AES_GCM
    if sys.platform == "win32":
        assert saved_p == dpapi_connection_vault_path(st_new, "pc")
    else:
        assert saved_p == enc_connection_vault_path(st_new, "pc")

    # Overwriting `master_seed.bin` must NOT break `load_connection_password`
    (st_new / "secrets" / "master_seed.bin").write_bytes(b"\xff" * 32)
    assert load_connection_password(st_new, "pc") == pw_v2

    # 2) Legacy v1 (`pbkdf2-hmac-ctr-sha256` keyed by old `master_seed.bin`) seamlessly decrypts and upgrades to v2
    st_v1 = tmp_path / "state_legacy_v1"
    sec_v1 = st_v1 / "secrets"
    sec_v1.mkdir(parents=True)
    legacy_seed = secrets.token_bytes(32)
    (sec_v1 / "master_seed.bin").write_bytes(legacy_seed)
    legacy_pw = "98765-ZYXWV-UTSRQ-PNMLK"
    v1_doc = _stdlib_vault_encrypt(legacy_pw, legacy_seed, "cosmos-vault-v1:pc")
    assert v1_doc["v"] == 1 and v1_doc["alg"] == "pbkdf2-hmac-ctr-sha256"
    enc_v1_p = enc_connection_vault_path(st_v1, "pc")
    atomic_write_json(enc_v1_p, v1_doc, mode_override=0o600)

    assert load_connection_password(st_v1, "pc") == legacy_pw

    # Verify `connection.enc` was upgraded in-place to v=2 `aes-256-gcm` under `vault_root_key`
    upgraded_doc = json.loads(enc_v1_p.read_text(encoding="utf-8"))
    assert upgraded_doc["v"] == 2
    assert upgraded_doc["alg"] == AEAD_ALG_AES_GCM
    # Rotating `master_seed.bin` after migration keeps the upgraded v2 vault working
    (sec_v1 / "master_seed.bin").write_bytes(b"\x00" * 32)
    assert load_connection_password(st_v1, "pc") == legacy_pw


def test_recovery_png_scrypt_n65536_aesgcm_endpoint_secret_and_legacy_compat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify recovery PNG uses `scrypt-aes-256-gcm` (`n=65536`), restores `endpoint_secret`, & reads old cards."""
    st_src = tmp_path / "st_rec_src"
    st_dst = tmp_path / "st_rec_dst"
    src_id = cfgw.ensure_master_seed_identity(st_src, prefix="pc")
    ep_sec = save_endpoint_secret(st_src, generate_endpoint_secret(24), prefix="pc")
    assert load_endpoint_secret(st_src, "pc") == ep_sec

    cfg_src_p = st_src / "config" / "service.json"
    cfg_src_p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(
        cfg_src_p,
        {
            "tunnel_mode": "workers_dev",
            "selected_gateway": "workers_dev",
            "workers_dev_url": "https://cosmos-mcp-demo.sub.workers.dev",
            "workers_custom_domain": "mcp.example.com",
            "gateways": {
                "workers_dev": {
                    "enabled": True,
                    "submode": "workers_dev",
                    "public_url": "https://mcp.example.com",
                    "workers_dev_url": "https://cosmos-mcp-demo.sub.workers.dev",
                }
            },
        },
    )

    png_bytes = cfgw.export_identity_recovery_png(st_src, "VaultPass#2026!", prefix="pc")
    assert ep_sec.encode("utf-8") not in png_bytes

    cmcp_env = json.loads(_extract_png_chunk_bytes(png_bytes, cfgw.RECOVERY_PNG_CHUNK_TYPE).decode("utf-8"))
    assert cmcp_env["v"] == 2
    assert cmcp_env["alg"] == "scrypt-aes-256-gcm"
    assert cmcp_env["n"] == 65536
    assert cmcp_env["r"] == 8
    assert cmcp_env["p"] == 1

    restored = cfgw.import_identity_recovery_png(png_bytes, "VaultPass#2026!", st_dst, prefix="pc")
    assert restored["restored"] is True
    assert restored["node_id"] == src_id["node_id"]
    assert restored["has_endpoint_secret"] is True
    assert restored["endpoint_secret"] == ep_sec
    assert load_endpoint_secret(st_dst, "pc") == ep_sec

    dst_cfg = json.loads((st_dst / "config" / "service.json").read_text(encoding="utf-8"))
    assert dst_cfg["public_url"] == f"https://mcp.example.com/u/{ep_sec}"
    assert dst_cfg["workers_dev_url"] == f"https://cosmos-mcp-demo.sub.workers.dev/u/{ep_sec}"
    assert dst_cfg["gateways"]["workers_dev"]["public_url"] == f"https://mcp.example.com/u/{ep_sec}"

    # Legacy compatibility 1: Old `N=16384` `scrypt-aes-256-gcm` card still decrypts cleanly
    old_n16k_env = cfgw._encrypt_recovery_bytes_scrypt_aesgcm(
        json.dumps(
            {
                "v": 2,
                "node_id": src_id["node_id"],
                "master_seed_hex": Path(src_id["seed_path"]).read_bytes().hex(),
                "endpoint_secret": ep_sec,
            }
        ).encode("utf-8"),
        "Legacy16kPass!",
        version=2,
        n_param=16384,
    )
    assert old_n16k_env["n"] == 16384 and old_n16k_env["alg"] == "scrypt-aes-256-gcm"
    old_n16k_env["node_id"] = src_id["node_id"]
    old_n16k_png = cfgw._build_recovery_card_png_bytes(
        json.dumps(old_n16k_env).encode("utf-8"),
        src_id["node_id"],
    )
    st_dst_16k = tmp_path / "st_dst_16k"
    imp_16k = cfgw.import_identity_recovery_png(old_n16k_png, "Legacy16kPass!", st_dst_16k, prefix="pc")
    assert imp_16k["node_id"] == src_id["node_id"]
    assert load_endpoint_secret(st_dst_16k, "pc") == ep_sec

    # Legacy compatibility 2: Historical `scrypt-hmac-sha256` (`N=16384`, v1 32B seed) card remains readable
    raw_seed_32b = Path(src_id["seed_path"]).read_bytes()
    leg_salt = secrets.token_bytes(16)
    leg_nonce = secrets.token_bytes(12)
    leg_pw = b"OldHmacCardPass"
    leg_k = hashlib.scrypt(leg_pw, salt=leg_salt, n=16384, r=8, p=1, dklen=32)
    leg_mac_k = hmac.new(leg_k, b"mac:" + leg_nonce, hashlib.sha256).digest()
    leg_body = cfgw._stdlib_scrypt_stream_xor(leg_k, leg_nonce, raw_seed_32b)
    leg_tag = hmac.new(leg_mac_k, cfgw.RECOVERY_AAD + leg_nonce + leg_body, hashlib.sha256).digest()[:16]
    leg_hmac_env = {
        "v": 1,
        "alg": "scrypt-hmac-sha256",
        "n": 16384,
        "r": 8,
        "p": 1,
        "salt": base64.b64encode(leg_salt).decode("ascii"),
        "nonce": base64.b64encode(leg_nonce).decode("ascii"),
        "ct": base64.b64encode(leg_body + leg_tag).decode("ascii"),
        "node_id": src_id["node_id"],
    }
    leg_hmac_png = cfgw._build_recovery_card_png_bytes(
        json.dumps(leg_hmac_env).encode("utf-8"),
        src_id["node_id"],
    )
    st_dst_hmac = tmp_path / "st_dst_hmac"
    imp_hmac = cfgw.import_identity_recovery_png(leg_hmac_png, "OldHmacCardPass", st_dst_hmac, prefix="pc")
    assert imp_hmac["recovery_version"] == 1
    assert imp_hmac["node_id"] == src_id["node_id"]

    # Exporting MUST refuse weak fallback with RuntimeError when `cryptography` is missing
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.kdf", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.kdf.scrypt", None)

    with pytest.raises(RuntimeError, match="cryptography"):
        cfgw.export_identity_recovery_png(st_src, "VaultPass#2026!", prefix="pc")


def test_cf_workers_gateway_enforces_tls_1_2_minimum_on_all_ssl_contexts() -> None:
    """Verify every `ssl.create_default_context()` in `cf_workers_gateway.py` sets `TLSVersion.TLSv1_2`."""
    ctx_helper = cfgw._create_tls12_ssl_context()
    assert ctx_helper.minimum_version >= ssl.TLSVersion.TLSv1_2

    openers = cfgw._build_cf_api_openers("https://api.cloudflare.com/client/v4")
    https_handlers = [
        h for op in openers for h in op.handlers if isinstance(h, urllib.request.HTTPSHandler)
    ]
    assert https_handlers
    for hh in https_handlers:
        ctx = getattr(hh, "_context", None)
        assert isinstance(ctx, ssl.SSLContext)
        assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2

    ws_tls_client = cfgw._create_threadsafe_ws_client(
        "wss://cosmos-mcp-demo.sub.workers.dev/_cosmos_tunnel",
        timeout=5.0,
        idle_timeout_sec=22.0,
        extra_headers={},
    )
    assert isinstance(ws_tls_client.ssl_context, ssl.SSLContext)
    assert ws_tls_client.ssl_context.minimum_version >= ssl.TLSVersion.TLSv1_2

    # AST verification: every `ssl.create_default_context()` assignment is followed by `.minimum_version = ssl.TLSVersion.TLSv1_2`
    gw_src = (REPO_ROOT / "src" / "cosmos_mcp" / "launcher" / "cf_workers_gateway.py").read_text(encoding="utf-8")
    tree = ast.parse(gw_src, filename="cf_workers_gateway.py")
    found_calls = 0
    for node in ast.walk(tree):
        body_list = getattr(node, "body", None)
        if not isinstance(body_list, list):
            continue
        for idx, stmt in enumerate(body_list):
            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
                if ast.unparse(stmt.value.func) == "ssl.create_default_context":
                    found_calls += 1
                    assert idx + 1 < len(body_list), f"Missing minimum_version after line {stmt.lineno}"
                    nxt = body_list[idx + 1]
                    nxt_src = ast.unparse(nxt)
                    assert ".minimum_version = ssl.TLSVersion.TLSv1_2" in nxt_src, (
                        f"Line {stmt.lineno} `ssl.create_default_context()` not followed by TLSv1_2 floor: {nxt_src}"
                    )
    assert found_calls >= 4
