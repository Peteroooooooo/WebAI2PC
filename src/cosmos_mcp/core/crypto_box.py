"""Single-source OS-bound root key vault and standard AES-256-GCM AEAD envelope primitives.

Top-level imports strictly use the Python standard library (plus internal stdlib-only `fs_tx`).
`cryptography` (`AESGCM`) is imported lazily inside functions on demand.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any, Dict, Mapping, Optional, Tuple, Union

from cosmos_mcp.core.fs_tx import (
    apply_current_user_only_acl,
    atomic_write_json,
    atomic_write_text,
)

AEAD_ENVELOPE_VERSION = 2
AEAD_ALG_AES_GCM = "aes-256-gcm"
AEAD_ALG_STDLIB_FALLBACK = "hmac-sha256-etm-v2"

KEY_BACKEND_WIN32_DPAPI = "win32-dpapi"
KEY_BACKEND_MACOS_KEYCHAIN = "macos-keychain"
KEY_BACKEND_LOCAL_KEYFILE = "local-keyfile-0600"

MACOS_KEYCHAIN_SERVICE = "com.cosmos-mcp.vault-root"

_PREFIX_CLEAN_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
_SECRET_NAME_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")


def _norm_vault_prefix(prefix: str = "pc") -> str:
    cand = str(prefix or "pc").strip().lower()
    if _PREFIX_CLEAN_RE.fullmatch(cand):
        return cand
    cleaned = re.sub(r"[^a-z0-9_]+", "_", cand).strip("_")
    if not cleaned or not cleaned[0].isalpha():
        return "pc"
    return cleaned[:16]


def _env_flag_enabled(name: str) -> bool:
    raw = (os.environ.get(name) or "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _atomic_write_secret_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    apply_current_user_only_acl(path.parent)
    tmp_p = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        with open(tmp_p, "wb") as fh:
            fh.write(data)
            fh.flush()
            with contextlib.suppress(OSError):
                os.fsync(fh.fileno())
        with contextlib.suppress(OSError):
            os.chmod(tmp_p, 0o600)
        os.replace(tmp_p, path)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        apply_current_user_only_acl(path)
    finally:
        if tmp_p.exists():
            with contextlib.suppress(OSError):
                tmp_p.unlink()


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode_strict(val: Any) -> bytes:
    if not isinstance(val, str):
        raise ValueError("Expected base64 string field in AEAD envelope.")
    s = val.strip()
    if not s:
        return b""
    padded = s + ("=" * (-len(s) % 4))
    try:
        if "-" in s or "_" in s:
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        return base64.b64decode(padded.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Malformed base64 data in AEAD envelope.") from exc


def dpapi_protect_bytes(
    plain_bytes: bytes,
    entropy_bytes: bytes = b"",
    *,
    description: str = "CosmosMCP-Vault",
) -> bytes:
    """Encrypt `plain_bytes` with Windows `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN = 0x1`, 64-bit safe)."""
    if sys.platform != "win32":
        raise OSError("Windows DPAPI is only available on win32")
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    raw_in = bytes(plain_bytes)
    in_buf = ctypes.create_string_buffer(raw_in, len(raw_in))
    in_blob = _DATA_BLOB(len(raw_in), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))

    raw_ent = bytes(entropy_bytes) if entropy_bytes else b""
    ent_buf = ctypes.create_string_buffer(raw_ent, len(raw_ent)) if raw_ent else None
    ent_blob = (
        _DATA_BLOB(len(raw_ent), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
        if ent_buf is not None
        else None
    )
    out_blob = _DATA_BLOB(0, None)
    cryptprotect_ui_forbidden = 0x1

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        str(description or "CosmosMCP-Vault"),
        ctypes.byref(ent_blob) if ent_blob is not None else None,
        None,
        None,
        cryptprotect_ui_forbidden,
        ctypes.byref(out_blob),
    )
    if not ok:
        err_code = ctypes.get_last_error()
        raise OSError(err_code, f"CryptProtectData failed with error {err_code}")
    try:
        return ctypes.string_at(out_blob.pbData, int(out_blob.cbData)) if out_blob.cbData else b""
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, wintypes.HLOCAL))


def dpapi_unprotect_bytes(cipher_bytes: bytes, entropy_bytes: bytes = b"") -> bytes:
    """Decrypt `cipher_bytes` with Windows `CryptUnprotectData` (`CRYPTPROTECT_UI_FORBIDDEN = 0x1`, 64-bit safe)."""
    if sys.platform != "win32":
        raise OSError("Windows DPAPI is only available on win32")
    raw_cipher = bytes(cipher_bytes)
    if not raw_cipher:
        raise ValueError("Empty DPAPI ciphertext")
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    in_buf = ctypes.create_string_buffer(raw_cipher, len(raw_cipher))
    in_blob = _DATA_BLOB(len(raw_cipher), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))

    raw_ent = bytes(entropy_bytes) if entropy_bytes else b""
    ent_buf = ctypes.create_string_buffer(raw_ent, len(raw_ent)) if raw_ent else None
    ent_blob = (
        _DATA_BLOB(len(raw_ent), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
        if ent_buf is not None
        else None
    )
    out_blob = _DATA_BLOB(0, None)
    cryptprotect_ui_forbidden = 0x1

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob) if ent_blob is not None else None,
        None,
        None,
        cryptprotect_ui_forbidden,
        ctypes.byref(out_blob),
    )
    if not ok:
        err_code = ctypes.get_last_error()
        raise OSError(err_code, f"CryptUnprotectData failed with error {err_code}")
    try:
        return ctypes.string_at(out_blob.pbData, int(out_blob.cbData)) if out_blob.cbData else b""
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, wintypes.HLOCAL))


_dpapi_protect_bytes = dpapi_protect_bytes
_dpapi_unprotect_bytes = dpapi_unprotect_bytes


def _stdlib_separated_ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hmac.new(enc_key, b"cosmos-ctr:v2:" + nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        take = min(32, len(data) - offset)
        for idx in range(take):
            out[offset + idx] = data[offset + idx] ^ block[idx]
        offset += take
        counter += 1
    return bytes(out)


def _stdlib_separated_etm_mac(mac_key: bytes, aad: bytes, nonce: bytes, ct_body: bytes) -> bytes:
    mac = hmac.new(mac_key, b"cosmos-etm-mac:v2:", hashlib.sha256)
    mac.update(len(aad).to_bytes(8, "big"))
    mac.update(aad)
    mac.update(len(nonce).to_bytes(4, "big"))
    mac.update(nonce)
    mac.update(ct_body)
    return mac.digest()


def aead_encrypt_envelope(
    key_32b: bytes,
    plaintext: bytes,
    *,
    aad: bytes = b"",
    allow_stdlib_fallback: bool = False,
) -> Dict[str, Any]:
    """Encrypt `plaintext` into a v2 AEAD envelope using `AES-256-GCM` (12B random nonce).

    Only falls back to domain-separated Encrypt-then-MAC (`enc_key != mac_key`, full 32B HMAC-SHA256 tag)
    when `cryptography` is unavailable AND `allow_stdlib_fallback=True` is explicitly passed.
    """
    if not isinstance(key_32b, (bytes, bytearray, memoryview)):
        raise TypeError("key_32b must be bytes-like.")
    key_b = bytes(key_32b)
    if len(key_b) != 32:
        raise ValueError(f"AEAD key must be exactly 32 bytes (got {len(key_b)}).")
    pt_b = bytes(plaintext)
    aad_b = bytes(aad)

    aesgcm_cls = None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM

        aesgcm_cls = _AESGCM
    except Exception as exc:
        if not allow_stdlib_fallback:
            raise RuntimeError(
                "Standard AES-256-GCM encryption requires the `cryptography` package."
            ) from exc

    if aesgcm_cls is not None:
        nonce = secrets.token_bytes(12)
        raw_ct = aesgcm_cls(key_b).encrypt(nonce, pt_b, aad_b)
        return {
            "v": AEAD_ENVELOPE_VERSION,
            "alg": AEAD_ALG_AES_GCM,
            "nonce": _b64_encode(nonce),
            "ct": _b64_encode(raw_ct),
            "tag": raw_ct[-16:].hex(),
        }

    enc_key = hmac.new(key_b, b"cosmos-box-enc:v2", hashlib.sha256).digest()
    mac_key = hmac.new(key_b, b"cosmos-box-mac:v2", hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    ct_body = _stdlib_separated_ctr_xor(enc_key, nonce, pt_b)
    tag_bytes = _stdlib_separated_etm_mac(mac_key, aad_b, nonce, ct_body)
    return {
        "v": AEAD_ENVELOPE_VERSION,
        "alg": AEAD_ALG_STDLIB_FALLBACK,
        "nonce": _b64_encode(nonce),
        "ct": _b64_encode(ct_body),
        "tag": tag_bytes.hex(),
    }


def aead_decrypt_envelope(
    key_32b: bytes,
    envelope: Mapping[str, Any],
    *,
    aad: bytes = b"",
    allow_stdlib_fallback: bool = True,
) -> bytes:
    """Verify authenticity and decrypt a v2 AEAD envelope; raises `ValueError` on any tampering."""
    if not isinstance(key_32b, (bytes, bytearray, memoryview)):
        raise TypeError("key_32b must be bytes-like.")
    key_b = bytes(key_32b)
    if len(key_b) != 32:
        raise ValueError(f"AEAD key must be exactly 32 bytes (got {len(key_b)}).")
    if not isinstance(envelope, Mapping):
        raise ValueError("AEAD envelope must be a mapping.")
    try:
        ver = int(envelope.get("v") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid AEAD envelope version.") from exc
    if ver != AEAD_ENVELOPE_VERSION:
        raise ValueError(f"Unsupported AEAD envelope version: {ver}")

    alg = str(envelope.get("alg") or "").strip()
    aad_b = bytes(aad)

    if alg == AEAD_ALG_AES_GCM:
        nonce = _b64_decode_strict(envelope.get("nonce"))
        raw_ct = _b64_decode_strict(envelope.get("ct"))
        if len(nonce) != 12 or len(raw_ct) < 16:
            raise ValueError("Invalid AES-256-GCM nonce or ciphertext length.")
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as exc:
            raise RuntimeError(
                "Decrypting `aes-256-gcm` envelope requires the `cryptography` package."
            ) from exc
        try:
            plain = AESGCM(key_b).decrypt(nonce, raw_ct, aad_b)
        except Exception as exc:
            raise ValueError("AEAD authentication failed: ciphertext or AAD tampered.") from exc
        if envelope.get("tag") is not None:
            tag_str = str(envelope.get("tag") or "").strip().lower()
            if not hmac.compare_digest(tag_str, raw_ct[-16:].hex()):
                raise ValueError("AEAD authentication tag mismatch.")
        return plain

    if alg == AEAD_ALG_STDLIB_FALLBACK:
        if not allow_stdlib_fallback:
            raise ValueError("Stdlib fallback AEAD decryption is disabled.")
        nonce = _b64_decode_strict(envelope.get("nonce"))
        ct_body = _b64_decode_strict(envelope.get("ct"))
        tag_hex = str(envelope.get("tag") or "").strip().lower()
        if len(nonce) != 16 or len(tag_hex) != 64:
            raise ValueError("Invalid stdlib AEAD fallback nonce or 32-byte tag.")
        try:
            got_tag = bytes.fromhex(tag_hex)
        except ValueError as exc:
            raise ValueError("Malformed hex authentication tag in AEAD envelope.") from exc
        if len(got_tag) != 32:
            raise ValueError("Expected full 32-byte HMAC-SHA256 tag.")
        mac_key = hmac.new(key_b, b"cosmos-box-mac:v2", hashlib.sha256).digest()
        exp_tag = _stdlib_separated_etm_mac(mac_key, aad_b, nonce, ct_body)
        if not hmac.compare_digest(got_tag, exp_tag):
            raise ValueError("AEAD authentication tag mismatch.")
        enc_key = hmac.new(key_b, b"cosmos-box-enc:v2", hashlib.sha256).digest()
        return _stdlib_separated_ctr_xor(enc_key, nonce, ct_body)

    raise ValueError(f"Unsupported AEAD envelope algorithm: {alg!r}")


def vault_salt_path(state_root: Union[str, Path]) -> Path:
    return Path(state_root).expanduser().resolve() / "secrets" / "vault_salt.bin"


def vault_root_dpapi_path(state_root: Union[str, Path], prefix: str = "pc") -> Path:
    eff_p = _norm_vault_prefix(prefix)
    fn = f"vault_root_{eff_p}.dpapi" if eff_p != "pc" else "vault_root.dpapi"
    return Path(state_root).expanduser().resolve() / "secrets" / fn


def local_vault_key_path(state_root: Union[str, Path], prefix: str = "pc") -> Path:
    eff_p = _norm_vault_prefix(prefix)
    fn = f"local_vault_{eff_p}.key" if eff_p != "pc" else "local_vault.key"
    return Path(state_root).expanduser().resolve() / "secrets" / fn


def _load_or_create_vault_salt(state_root: Path) -> bytes:
    salt_p = vault_salt_path(state_root)
    if salt_p.is_file():
        with contextlib.suppress(OSError):
            raw = salt_p.read_bytes()
            if len(raw) == 16:
                return raw
    salt = secrets.token_bytes(16)
    _atomic_write_secret_bytes(salt_p, salt)
    return salt


def _macos_keychain_account(state_root: Path, eff_prefix: str) -> str:
    norm_root = os.path.normcase(str(state_root.resolve()))
    digest = hashlib.sha256(norm_root.encode("utf-8")).hexdigest()[:16]
    return f"{eff_prefix}-{digest}"


def _try_load_or_create_macos_keychain_root_key(state_root: Path, eff_prefix: str) -> Optional[bytes]:
    security_bin = "/usr/bin/security"
    acct = _macos_keychain_account(state_root, eff_prefix)
    try:
        proc_find = subprocess.run(
            [security_bin, "find-generic-password", "-a", acct, "-s", MACOS_KEYCHAIN_SERVICE, "-w"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
        )
        if proc_find.returncode == 0:
            raw_hex = (proc_find.stdout or "").strip()
            if len(raw_hex) == 64:
                key_b = bytes.fromhex(raw_hex)
                if len(key_b) == 32:
                    return key_b
    except Exception:
        return None

    fresh_key = secrets.token_bytes(32)
    try:
        proc_add = subprocess.run(
            [
                security_bin,
                "add-generic-password",
                "-U",
                "-a",
                acct,
                "-s",
                MACOS_KEYCHAIN_SERVICE,
                "-w",
                fresh_key.hex(),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
        )
        if proc_add.returncode == 0:
            return fresh_key
    except Exception:
        return None
    return None


def _read_existing_keyfile_32b(key_p: Path) -> Optional[bytes]:
    if not key_p.is_file():
        return None
    with contextlib.suppress(Exception):
        kb = key_p.read_bytes()
        if len(kb) == 32:
            return kb
        txt = kb.decode("ascii", errors="ignore").strip()
        if len(txt) >= 64:
            cand = bytes.fromhex(txt[:64])
            if len(cand) == 32:
                return cand
    return None


def load_or_create_vault_root_key(
    state_root: Union[str, Path],
    prefix: str = "pc",
    *,
    force_stdlib_only: bool = False,
) -> Tuple[bytes, str]:
    """Load or create an independent 32-byte `vault_root_key` bound to OS credential storage when available.

    NEVER reuses `master_seed.bin` or `master_seed`.
    Returns `(root_key_32b, backend_label)` where `backend_label` is one of:
    - `"win32-dpapi"`: Protected via `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN=0x1`) + 16B `vault_salt.bin`
    - `"macos-keychain"`: Stored in macOS Login Keychain (`com.cosmos-mcp.vault-root`)
    - `"local-keyfile-0600"`: Dedicated random 32B `secrets/local_vault[_<prefix>].key` (`0600` + user-only ACL)
    """
    st_root = Path(state_root).expanduser().resolve()
    eff_p = _norm_vault_prefix(prefix)
    sec_dir = st_root / "secrets"
    sec_dir.mkdir(parents=True, exist_ok=True)
    apply_current_user_only_acl(sec_dir)

    if sys.platform == "win32" and not force_stdlib_only:
        try:
            salt_b = _load_or_create_vault_salt(st_root)
            dpapi_ent = b"cosmos-mcp:vault-root:v2:" + eff_p.encode("utf-8") + b":" + salt_b
            dpapi_p = vault_root_dpapi_path(st_root, eff_p)
            if dpapi_p.is_file():
                raw_b = dpapi_p.read_bytes()
                ct_b = raw_b
                if raw_b.lstrip().startswith(b"{"):
                    parsed = json.loads(raw_b.decode("utf-8"))
                    if isinstance(parsed, Mapping) and parsed.get("ct"):
                        ct_b = _b64_decode_strict(str(parsed["ct"]))
                unprotected = dpapi_unprotect_bytes(ct_b, dpapi_ent)
                if len(unprotected) == 32:
                    return unprotected, KEY_BACKEND_WIN32_DPAPI

            fresh_root = secrets.token_bytes(32)
            ct_fresh = dpapi_protect_bytes(fresh_root, dpapi_ent, description="CosmosMCP-VaultRoot")
            dpapi_doc = {
                "v": 2,
                "alg": KEY_BACKEND_WIN32_DPAPI,
                "prefix": eff_p,
                "ct": _b64_encode(ct_fresh),
            }
            atomic_write_json(dpapi_p, dpapi_doc, mode_override=0o600)
            apply_current_user_only_acl(dpapi_p)
            return fresh_root, KEY_BACKEND_WIN32_DPAPI
        except Exception:
            pass

    if (
        sys.platform == "darwin"
        and not force_stdlib_only
        and not os.environ.get("PYTEST_CURRENT_TEST")
        and not _env_flag_enabled("COSMOS_DISABLE_KEYCHAIN")
    ):
        kc_key = _try_load_or_create_macos_keychain_root_key(st_root, eff_p)
        if kc_key is not None and len(kc_key) == 32:
            return kc_key, KEY_BACKEND_MACOS_KEYCHAIN

    key_p = local_vault_key_path(st_root, eff_p)
    existing_k = _read_existing_keyfile_32b(key_p)
    if existing_k is not None:
        with contextlib.suppress(OSError):
            os.chmod(key_p, 0o600)
        apply_current_user_only_acl(key_p)
        return existing_k, KEY_BACKEND_LOCAL_KEYFILE

    fresh_local = secrets.token_bytes(32)
    atomic_write_text(key_p, fresh_local.hex() + "\n", mode_override=0o600)
    apply_current_user_only_acl(key_p)
    return fresh_local, KEY_BACKEND_LOCAL_KEYFILE


def _resolve_secret_vault_paths(
    state_root: Path,
    name: str,
    eff_prefix: str,
) -> Tuple[str, Path, Tuple[Path, ...]]:
    clean_raw = str(name or "").strip()
    if not clean_raw or "/" in clean_raw or "\\" in clean_raw or ".." in clean_raw:
        raise ValueError(f"Invalid secret name: {name!r}")
    if clean_raw.endswith(".vault.json"):
        clean_raw = clean_raw[: -len(".vault.json")]
    if not _SECRET_NAME_SAFE_RE.fullmatch(clean_raw):
        raise ValueError(f"Invalid secret name characters: {name!r}")

    p_obj = Path(clean_raw)
    has_ext = p_obj.suffix.lower() in (".txt", ".key", ".json", ".bin")
    base_stem = p_obj.stem if has_ext else clean_raw
    ext_sfx = p_obj.suffix if has_ext else ".txt"

    if eff_prefix != "pc" and not base_stem.endswith(f"_{eff_prefix}"):
        scoped_stem = f"{base_stem}_{eff_prefix}"
    else:
        scoped_stem = base_stem

    sec_dir = state_root / "secrets"
    vault_p = sec_dir / f"{scoped_stem}.vault.json"
    plain_cands = [sec_dir / f"{scoped_stem}{ext_sfx}"]
    if not has_ext:
        plain_cands.append(sec_dir / scoped_stem)
    return scoped_stem, vault_p, tuple(plain_cands)


def secret_vault_json_path(state_root: Union[str, Path], name: str, prefix: str = "pc") -> Path:
    st_root = Path(state_root).expanduser().resolve()
    eff_p = _norm_vault_prefix(prefix)
    _, vault_p, _ = _resolve_secret_vault_paths(st_root, name, eff_p)
    return vault_p


def seal_secret_value(
    state_root: Union[str, Path],
    name: str,
    plaintext_str: str,
    prefix: str = "pc",
    *,
    force_stdlib_only: bool = False,
) -> Path:
    """Seal `plaintext_str` into `secrets/<name>.vault.json` using `vault_root_key` + `AES-256-GCM` + filename AAD."""
    st_root = Path(state_root).expanduser().resolve()
    eff_p = _norm_vault_prefix(prefix)
    scoped_stem, vault_p, _ = _resolve_secret_vault_paths(st_root, name, eff_p)
    sec_dir = st_root / "secrets"
    sec_dir.mkdir(parents=True, exist_ok=True)
    apply_current_user_only_acl(sec_dir)

    root_key, backend = load_or_create_vault_root_key(
        st_root,
        prefix=eff_p,
        force_stdlib_only=force_stdlib_only,
    )
    aad_bytes = f"cosmos-secret-vault:v2:{eff_p}:{vault_p.name}".encode("utf-8")
    env_doc = aead_encrypt_envelope(
        root_key,
        str(plaintext_str).encode("utf-8"),
        aad=aad_bytes,
        allow_stdlib_fallback=force_stdlib_only,
    )
    env_doc["key_backend"] = backend
    env_doc["secret_name"] = scoped_stem
    atomic_write_json(vault_p, env_doc, mode_override=0o600)
    apply_current_user_only_acl(vault_p)
    return vault_p


def unseal_secret_value(
    state_root: Union[str, Path],
    name: str,
    prefix: str = "pc",
) -> str:
    """Read and decrypt `secrets/<name>.vault.json` first; fall back to legacy plaintext file if `.vault.json` is absent."""
    st_root = Path(state_root).expanduser().resolve()
    eff_p = _norm_vault_prefix(prefix)
    _, vault_p, plain_cands = _resolve_secret_vault_paths(st_root, name, eff_p)

    if vault_p.is_file():
        try:
            raw_doc = json.loads(vault_p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"Malformed vault JSON in {vault_p.name}.") from exc
        if not isinstance(raw_doc, Mapping):
            raise ValueError(f"Invalid vault envelope object in {vault_p.name}.")
        use_stdlib_key = raw_doc.get("key_backend") == KEY_BACKEND_LOCAL_KEYFILE
        root_key, _ = load_or_create_vault_root_key(
            st_root,
            prefix=eff_p,
            force_stdlib_only=use_stdlib_key,
        )
        aad_bytes = f"cosmos-secret-vault:v2:{eff_p}:{vault_p.name}".encode("utf-8")
        plain_b = aead_decrypt_envelope(root_key, raw_doc, aad=aad_bytes)
        return plain_b.decode("utf-8")

    for cand_p in plain_cands:
        if cand_p.is_file():
            with contextlib.suppress(OSError):
                return cand_p.read_text(encoding="utf-8", errors="replace").strip()
    return ""


__all__ = [
    "AEAD_ALG_AES_GCM",
    "AEAD_ALG_STDLIB_FALLBACK",
    "AEAD_ENVELOPE_VERSION",
    "KEY_BACKEND_LOCAL_KEYFILE",
    "KEY_BACKEND_MACOS_KEYCHAIN",
    "KEY_BACKEND_WIN32_DPAPI",
    "MACOS_KEYCHAIN_SERVICE",
    "_dpapi_protect_bytes",
    "_dpapi_unprotect_bytes",
    "aead_decrypt_envelope",
    "aead_encrypt_envelope",
    "dpapi_protect_bytes",
    "dpapi_unprotect_bytes",
    "load_or_create_vault_root_key",
    "local_vault_key_path",
    "seal_secret_value",
    "secret_vault_json_path",
    "unseal_secret_value",
    "vault_root_dpapi_path",
    "vault_salt_path",
]
