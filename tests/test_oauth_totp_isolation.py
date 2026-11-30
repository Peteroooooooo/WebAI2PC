"""Verification suite for isolated TOTP secret (`secrets/totp_secret*.key`) and AES-256-GCM replay token wrapping."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
from typing import Any, Dict, Tuple
from urllib.parse import parse_qs, urlsplit

from starlette.testclient import TestClient

from cosmos_mcp.core.config import ensure_initialized
from cosmos_mcp.core.fs_tx import apply_current_user_only_acl
from cosmos_mcp.launcher import app as launcher_app
import cosmos_mcp.protocol.oauth as oauth_mod
from cosmos_mcp.protocol.oauth import (
    OAuthProvider,
    OAuthSQLiteStore,
    _unwrap_replay_tokens,
    _wrap_replay_tokens,
    derive_dynamic_pair_code,
    load_or_create_totp_secret,
    totp_secret_path,
    verify_dynamic_pair_code,
)


def _pkce_pair() -> Tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf"\s+value="([^"]+)"', html_text)
    assert m is not None, f"csrf hidden field missing in consent HTML: {html_text[:300]}"
    return m.group(1)


def _register_and_open_consent(
    client: TestClient,
    *,
    base_url: str,
    redirect_uri: str = "https://chatgpt.com/connector_platform_oauth_redirect",
) -> Tuple[str, str, str, str]:
    r_reg = client.post(
        "/register",
        json={
            "client_name": "totp-isolation-verifier",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert r_reg.status_code in (200, 201), r_reg.text
    client_id = r_reg.json()["client_id"]

    verifier, challenge = _pkce_pair()
    r_auth = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": f"st-{secrets.token_hex(6)}",
            "resource": f"{base_url}/mcp",
        },
        follow_redirects=False,
    )
    assert r_auth.status_code == 302, r_auth.text
    loc = r_auth.headers["location"]
    ticket = parse_qs(urlsplit(loc).query)["ticket"][0]

    r_get = client.get(
        f"/consent?ticket={ticket}",
        headers={"Accept": "text/html"},
        follow_redirects=False,
    )
    assert r_get.status_code == 200, r_get.text
    csrf = _extract_csrf(r_get.text)
    return client_id, verifier, ticket, csrf


def test_studio_dynamic_pair_code_and_rotation_authorize_consent(tmp_path: Path) -> None:
    """Studio `/api/studio/state` & `rotate_pair_code` stay 100% aligned with `/consent` using isolated `totp_secret.key`."""
    st_dir = (tmp_path / "victim_state").resolve()
    ws_dir = (tmp_path / "victim_ws").resolve()
    ws_dir.mkdir(parents=True, exist_ok=True)
    port = 18981
    base_url = f"http://127.0.0.1:{port}"

    ensure_initialized(
        product_root=st_dir,
        cli_state_dir=str(st_dir),
        port=port,
        workspace_roots=[str(ws_dir)],
        tunnel_mode="public_gateway",
    )
    app = launcher_app.create_standalone_app(
        product_root=st_dir,
        state_dir=str(st_dir),
        port=port,
        public_url=base_url,
        prefix="pc",
    )

    sec_file = totp_secret_path(st_dir, prefix="pc")
    assert sec_file == st_dir / "secrets" / "totp_secret.key"
    assert sec_file.is_file()
    sec_hex = sec_file.read_text(encoding="utf-8").strip()
    assert len(sec_hex) == 64 and all(ch in "0123456789abcdef" for ch in sec_hex)
    if sys.platform != "win32":
        assert stat.S_IMODE(sec_file.stat().st_mode) == 0o600
    else:
        assert apply_current_user_only_acl(sec_file, force_win_acl=True) is True

    # Multi-instance prefix != "pc" writes `secrets/totp_secret_<prefix>.key`
    aux_sec_bytes = load_or_create_totp_secret(st_dir, prefix="aux")
    aux_sec_file = st_dir / "secrets" / "totp_secret_aux.key"
    assert aux_sec_file.is_file()
    assert len(aux_sec_bytes) == 32
    assert aux_sec_bytes != bytes.fromhex(sec_hex)

    # `auth.json` must NEVER contain `totp_secret`
    auth_raw = (st_dir / "secrets" / "auth.json").read_text(encoding="utf-8")
    auth_doc = json.loads(auth_raw)
    assert "totp_secret" not in auth_doc
    assert sec_hex not in auth_raw

    with TestClient(app, base_url=base_url, client=("127.0.0.1", 54110)) as client:
        st0 = client.get("/api/studio/state").json()
        studio_csrf = st0["csrf_token"]
        code_v1 = st0["dynamic_pair_code"]
        assert len(code_v1) == 6 and code_v1.isdigit()
        assert st0["connection"]["dynamic_pair_code"] == code_v1

        # 1) Submit Studio's 6-digit `dynamic_pair_code` to `/consent` -> 302 with OAuth `code`
        redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect"
        client_id, verifier, ticket_1, csrf_1 = _register_and_open_consent(
            client, base_url=base_url, redirect_uri=redirect_uri
        )
        r_approve = client.post(
            f"/consent?ticket={ticket_1}",
            data={
                "ticket": ticket_1,
                "csrf": csrf_1,
                "auth_mode": "pair_code",
                "pair_code": code_v1,
            },
            headers={"Origin": base_url, "Accept": "text/html"},
            follow_redirects=False,
        )
        assert r_approve.status_code == 302, r_approve.text
        cb_qs = parse_qs(urlsplit(r_approve.headers["location"]).query)
        assert "code" in cb_qs and cb_qs["code"][0]

        r_tok = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": cb_qs["code"][0],
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert r_tok.status_code == 200, r_tok.text
        assert r_tok.json().get("access_token")

        # 2) Rotate pair code via Studio `/api/studio/connection` -> old code rejected, new code accepted
        r_rot = client.post(
            "/api/studio/connection",
            headers={"X-Studio-Csrf": studio_csrf},
            json={"action": "rotate_pair_code"},
        )
        assert r_rot.status_code == 200, r_rot.text
        rot_doc = r_rot.json()
        code_v2 = rot_doc["dynamic_pair_code"]
        assert len(code_v2) == 6 and code_v2.isdigit()
        assert code_v2 != code_v1
        assert rot_doc["state_revision"] != st0["state_revision"]

        poll_doc = client.get("/api/studio/poll").json()
        assert poll_doc["dynamic_pair_code"] == code_v2

        # Old rotated code must be rejected on `/consent`
        _cid2, _ver2, ticket_2, csrf_2 = _register_and_open_consent(
            client, base_url=base_url, redirect_uri=redirect_uri
        )
        r_old_reject = client.post(
            f"/consent?ticket={ticket_2}",
            data={
                "ticket": ticket_2,
                "csrf": csrf_2,
                "auth_mode": "pair_code",
                "pair_code": code_v1,
            },
            headers={"Origin": base_url, "Accept": "application/json"},
            follow_redirects=False,
        )
        assert r_old_reject.status_code == 403
        assert "location" not in r_old_reject.headers
        assert r_old_reject.json()["error"] == "invalid_pair_code"

        # Newly rotated code succeeds on `/consent`
        r_new_approve = client.post(
            f"/consent?ticket={ticket_2}",
            data={
                "ticket": ticket_2,
                "csrf": csrf_2,
                "auth_mode": "pair_code",
                "pair_code": code_v2,
            },
            headers={"Origin": base_url, "Accept": "text/html"},
            follow_redirects=False,
        )
        assert r_new_approve.status_code == 302, r_new_approve.text
        assert "code=" in r_new_approve.headers["location"]


def test_stolen_auth_json_without_totp_secret_key_is_rejected(tmp_path: Path) -> None:
    """Attacker who steals all of `secrets/auth.json` (without `secrets/totp_secret*.key`) is 100% rejected by `/consent`."""
    victim_dir = (tmp_path / "victim_node").resolve()
    victim_ws = (tmp_path / "victim_node_ws").resolve()
    victim_ws.mkdir(parents=True, exist_ok=True)
    port = 18982
    base_url = f"http://127.0.0.1:{port}"

    ensure_initialized(
        product_root=victim_dir,
        cli_state_dir=str(victim_dir),
        port=port,
        workspace_roots=[str(victim_ws)],
        tunnel_mode="public_gateway",
    )
    app = launcher_app.create_standalone_app(
        product_root=victim_dir,
        state_dir=str(victim_dir),
        port=port,
        public_url=base_url,
        prefix="pc",
    )
    victim_provider: OAuthProvider = app.state.provider

    # Simulate total exfiltration of `secrets/auth.json`
    stolen_auth_bytes = (victim_dir / "secrets" / "auth.json").read_bytes()
    stolen_auth = json.loads(stolen_auth_bytes.decode("utf-8"))
    stolen_pw_hash = str(stolen_auth["password_hash"])
    stolen_salt = str(stolen_auth["salt"])

    # Attacker machine has stolen `auth.json` but lacks victim's `secrets/totp_secret.key`
    attacker_dir = (tmp_path / "attacker_machine").resolve()
    (attacker_dir / "secrets").mkdir(parents=True, exist_ok=True)
    (attacker_dir / "secrets" / "auth.json").write_bytes(stolen_auth_bytes)
    attacker_store = OAuthSQLiteStore(attacker_dir / "state" / "oauth.sqlite3")
    attacker_provider = OAuthProvider(
        store=attacker_store,
        base_url="http://127.0.0.1:19999",
        password_hash=stolen_pw_hash,
        salt=stolen_salt,
        state_root=attacker_dir,
    )

    # Guard against 3-in-1,000,000 random 6-digit collision so the security test is 0% flaky
    legacy_guess = derive_dynamic_pair_code(stolen_pw_hash, stolen_salt)
    attacker_node_guess = attacker_provider.get_dynamic_pair_code()
    while victim_provider.verify_dynamic_code(legacy_guess) or victim_provider.verify_dynamic_code(attacker_node_guess):
        (victim_dir / "secrets" / "totp_secret.key").write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
        victim_provider._totp_secret_cache = None
        attacker_node_guess = attacker_provider.get_dynamic_pair_code()

    # Deterministic multi-window check across 10 distinct timestamps
    for idx in range(10):
        ts = 1796000000.0 + (idx * 900.0)
        cand_legacy = derive_dynamic_pair_code(stolen_pw_hash, stolen_salt, timestamp=ts)
        cand_attacker = attacker_provider.get_dynamic_pair_code(now=ts)
        cand_victim = victim_provider.get_dynamic_pair_code(now=ts)
        assert victim_provider.verify_dynamic_code(cand_victim, now=ts) is True
        if cand_legacy not in {
            victim_provider.get_dynamic_pair_code(now=ts - 30),
            cand_victim,
            victim_provider.get_dynamic_pair_code(now=ts + 30),
        }:
            assert victim_provider.verify_dynamic_code(cand_legacy, now=ts) is False
        if cand_attacker not in {
            victim_provider.get_dynamic_pair_code(now=ts - 30),
            cand_victim,
            victim_provider.get_dynamic_pair_code(now=ts + 30),
        }:
            assert victim_provider.verify_dynamic_code(cand_attacker, now=ts) is False

    # Live HTTP `/consent` rejection test for both legacy `auth.json` guess and separate-machine `OAuthProvider` guess
    with TestClient(app, base_url=base_url, client=("198.51.100.88", 52345)) as remote_client:
        _cid, _ver, ticket, csrf = _register_and_open_consent(remote_client, base_url=base_url)

        # Attempt 1: 6-digit code derived solely from stolen `auth.json` (`password_hash` + `salt`) -> 403 HTML error page
        r_att_html = remote_client.post(
            f"/consent?ticket={ticket}",
            data={
                "ticket": ticket,
                "csrf": csrf,
                "auth_mode": "pair_code",
                "pair_code": legacy_guess,
            },
            headers={"Origin": base_url, "Accept": "text/html"},
            follow_redirects=False,
        )
        assert r_att_html.status_code == 403
        assert "location" not in r_att_html.headers
        assert "code=" not in r_att_html.text
        assert "6 位动态配对码不正确" in r_att_html.text

        # Attempt 2: 6-digit code derived on attacker's machine without victim's `totp_secret.key` -> 403 JSON error
        r_att_json = remote_client.post(
            f"/consent?ticket={ticket}",
            data={
                "ticket": ticket,
                "csrf": csrf,
                "auth_mode": "pair_code",
                "pair_code": attacker_node_guess,
            },
            headers={"Origin": base_url, "Accept": "application/json"},
            follow_redirects=False,
        )
        assert r_att_json.status_code == 403
        assert "location" not in r_att_json.headers
        assert r_att_json.json()["error"] == "invalid_pair_code"


def test_replay_tokens_aes_256_gcm_zero_plaintext_and_tamper_rejection(tmp_path: Path) -> None:
    """`_wrap_replay_tokens` / `_unwrap_replay_tokens` enforce standard AES-256-GCM AEAD with zero plaintext persistence."""
    assert not hasattr(oauth_mod, "_cipher_keystream")

    old_rt = "rt_old_" + secrets.token_urlsafe(24)
    minted_at = "at_new_" + secrets.token_urlsafe(24)
    minted_rt = "rt_new_" + secrets.token_urlsafe(24)

    wrapped = _wrap_replay_tokens(old_rt, minted_at, minted_rt)
    assert wrapped["v"] == 2
    assert wrapped["alg"] == "aes-256-gcm"
    assert "tag" not in wrapped
    raw_nonce = base64.urlsafe_b64decode(wrapped["nonce"] + ("=" * (-len(wrapped["nonce"]) % 4)))
    assert len(raw_nonce) == 12

    serialized_wrapped = json.dumps(wrapped)
    assert minted_at not in serialized_wrapped
    assert minted_rt not in serialized_wrapped
    assert old_rt not in serialized_wrapped

    # Valid unwrap round-trip
    unwrapped = _unwrap_replay_tokens(old_rt, {"wrapped_tokens": wrapped})
    assert unwrapped == {"access_token": minted_at, "refresh_token": minted_rt}

    # Wrong `raw_old_rt` key -> None
    assert _unwrap_replay_tokens(old_rt + "_wrong", {"wrapped_tokens": wrapped}) is None

    # Tampered AAD -> None (both decrypt-side AAD mismatch and encrypt-side AAD mismatch)
    assert (
        _unwrap_replay_tokens(
            old_rt,
            {"wrapped_tokens": wrapped},
            aad=b"cosmos-oauth-refresh-replay:tampered",
        )
        is None
    )
    wrapped_wrong_aad = _wrap_replay_tokens(old_rt, minted_at, minted_rt, aad=b"custom-wrong-aad")
    assert _unwrap_replay_tokens(old_rt, {"wrapped_tokens": wrapped_wrong_aad}) is None
    assert _unwrap_replay_tokens(old_rt, {"wrapped_tokens": {**wrapped, "aad": "tampered-aad"}}) is None

    # Tampered ciphertext (flip first byte and last GCM tag byte) -> None
    ct_bytes = bytearray(base64.urlsafe_b64decode(wrapped["ct"] + ("=" * (-len(wrapped["ct"]) % 4))))
    for flip_idx in (0, len(ct_bytes) - 1):
        bad_ct = bytearray(ct_bytes)
        bad_ct[flip_idx] ^= 0x01
        bad_ct_b64 = base64.urlsafe_b64encode(bytes(bad_ct)).decode("ascii").rstrip("=")
        assert _unwrap_replay_tokens(old_rt, {"wrapped_tokens": {**wrapped, "ct": bad_ct_b64}}) is None

    # Tampered nonce -> None
    bad_nonce = bytearray(raw_nonce)
    bad_nonce[0] ^= 0x80
    bad_nonce_b64 = base64.urlsafe_b64encode(bytes(bad_nonce)).decode("ascii").rstrip("=")
    assert _unwrap_replay_tokens(old_rt, {"wrapped_tokens": {**wrapped, "nonce": bad_nonce_b64}}) is None

    # Legacy or unknown `alg` -> None
    assert _unwrap_replay_tokens(old_rt, {"wrapped_tokens": {"nonce": wrapped["nonce"], "ct": wrapped["ct"]}}) is None
    assert _unwrap_replay_tokens(old_rt, {"wrapped_tokens": {**wrapped, "alg": "chacha20"}}) is None

    # End-to-end SQLite storage inspection across live OAuth `/token` refresh + replay
    st_dir = (tmp_path / "aead_e2e").resolve()
    ws_dir = (tmp_path / "aead_ws").resolve()
    ws_dir.mkdir(parents=True, exist_ok=True)
    port = 18983
    base_url = f"http://127.0.0.1:{port}"
    ensure_initialized(
        product_root=st_dir,
        cli_state_dir=str(st_dir),
        port=port,
        workspace_roots=[str(ws_dir)],
        tunnel_mode="public_gateway",
    )
    app = launcher_app.create_standalone_app(
        product_root=st_dir,
        state_dir=str(st_dir),
        port=port,
        public_url=base_url,
        prefix="pc",
    )
    provider: OAuthProvider = app.state.provider
    redirect_uri = "https://chatgpt.com/connector_platform_oauth_redirect"

    with TestClient(app, base_url=base_url, client=("127.0.0.1", 54120)) as client:
        dyn_code = client.get("/api/studio/state").json()["dynamic_pair_code"]
        client_id, verifier, ticket, csrf = _register_and_open_consent(
            client, base_url=base_url, redirect_uri=redirect_uri
        )
        r_consent = client.post(
            f"/consent?ticket={ticket}",
            data={"ticket": ticket, "csrf": csrf, "auth_mode": "pair_code", "pair_code": dyn_code},
            headers={"Origin": base_url, "Accept": "text/html"},
            follow_redirects=False,
        )
        assert r_consent.status_code == 302
        auth_code = parse_qs(urlsplit(r_consent.headers["location"]).query)["code"][0]

        r_tok1 = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": auth_code,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert r_tok1.status_code == 200
        tok1 = r_tok1.json()
        at1 = tok1["access_token"]
        rt1 = tok1["refresh_token"]
        assert at1 and rt1

        # Refresh `rt1` -> mints `(at2, rt2)` and persists `refresh_replay` encrypted with AES-256-GCM
        r_ref1 = client.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": rt1, "client_id": client_id},
        )
        assert r_ref1.status_code == 200, r_ref1.text
        tok2 = r_ref1.json()
        at2 = tok2["access_token"]
        rt2 = tok2["refresh_token"]
        assert at2 != at1 and rt2 != rt1

        # Replay `rt1` within grace window -> returns identical `(at2, rt2)` unwrapped via AES-256-GCM
        r_replay_ok = client.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": rt1, "client_id": client_id},
        )
        assert r_replay_ok.status_code == 200
        assert r_replay_ok.json()["access_token"] == at2
        assert r_replay_ok.json()["refresh_token"] == rt2

        # Inspect SQLite row and raw disk bytes (`oauth.sqlite3`, `-wal`, `-shm`) -> zero plaintext tokens!
        db_file = Path(provider.store.path)
        conn = sqlite3.connect(str(db_file))
        try:
            rows = conn.execute("SELECT key, value FROM records WHERE kind='refresh_replay'").fetchall()
            assert len(rows) == 1
            rk, rv = rows[0]
            assert rk.startswith("sha256:")
            replay_saved: Dict[str, Any] = json.loads(rv)
            assert replay_saved["wrapped_tokens"]["alg"] == "aes-256-gcm"
            assert replay_saved["wrapped_tokens"]["v"] == 2
        finally:
            conn.close()

        for db_artifact in db_file.parent.glob(f"{db_file.name}*"):
            if db_artifact.is_file():
                raw_disk = db_artifact.read_bytes()
                for secret_tok in (at1, rt1, at2, rt2):
                    assert secret_tok.encode("utf-8") not in raw_disk

        # Tamper with stored `wrapped_tokens["ct"]` in SQLite -> subsequent replay is rejected (`400 invalid_grant`)
        conn_tamper = sqlite3.connect(str(db_file))
        try:
            rk0, rv0 = conn_tamper.execute("SELECT key, value FROM records WHERE kind='refresh_replay'").fetchone()
            doc_t = json.loads(rv0)
            orig_ct_b64 = doc_t["wrapped_tokens"]["ct"]
            ct_arr = bytearray(base64.urlsafe_b64decode(orig_ct_b64 + ("=" * (-len(orig_ct_b64) % 4))))
            ct_arr[-1] ^= 0xFF
            doc_t["wrapped_tokens"]["ct"] = base64.urlsafe_b64encode(bytes(ct_arr)).decode("ascii").rstrip("=")
            with conn_tamper:
                conn_tamper.execute(
                    "UPDATE records SET value=? WHERE kind='refresh_replay' AND key=?",
                    (json.dumps(doc_t), rk0),
                )
        finally:
            conn_tamper.close()

        r_replay_tampered = client.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": rt1, "client_id": client_id},
        )
        assert r_replay_tampered.status_code == 400
        assert r_replay_tampered.json().get("error") == "invalid_grant"


def test_direct_helper_totp_secret_isolation_and_legacy_fallback(tmp_path: Path) -> None:
    """`derive_dynamic_pair_code` / `verify_dynamic_pair_code` isolate `state_root` secrets while keeping bare 2-arg compat."""
    pw_h = hashlib.sha256(b"pw").hexdigest()
    salt_h = hashlib.sha256(b"salt").hexdigest()[:32]
    ts = 1796001234.0

    # Bare 2-arg legacy helper (used when `totp_secret` and `state_root` are both omitted)
    bare_code = derive_dynamic_pair_code(pw_h, salt_h, timestamp=ts)
    assert verify_dynamic_pair_code(bare_code, pw_h, salt_h, now=ts) is True

    # With `state_root`, `secrets/totp_secret.key` is persisted and bare `auth.json` code does not validate
    st_root = tmp_path / "isolated_sr"
    sec_b = bytes.fromhex("a1" * 32)
    (st_root / "secrets").mkdir(parents=True, exist_ok=True)
    (st_root / "secrets" / "totp_secret.key").write_text(sec_b.hex() + "\n", encoding="utf-8")

    iso_code = derive_dynamic_pair_code(pw_h, salt_h, timestamp=ts, state_root=st_root)
    assert iso_code != bare_code
    assert verify_dynamic_pair_code(iso_code, pw_h, salt_h, now=ts, state_root=st_root) is True
    assert verify_dynamic_pair_code(bare_code, pw_h, salt_h, now=ts, state_root=st_root) is False


def test_public_gateway_redirect_uri_allowlist_and_consent_antiphishing_banner(tmp_path: Path) -> None:
    """Non-loopback public gateways lock `/register` & `/authorize` to official Gemini/ChatGPT HTTPS callbacks and render `/consent` anti-phishing warnings."""
    st_dir = (tmp_path / "pub_redir_state").resolve()
    ws_dir = (tmp_path / "pub_redir_ws").resolve()
    ws_dir.mkdir(parents=True, exist_ok=True)
    port = 18984
    pub_host = "demo-pub-node.trycloudflare.com"
    pub_url = f"https://{pub_host}"
    lb_url = f"http://127.0.0.1:{port}"

    ensure_initialized(
        product_root=st_dir,
        cli_state_dir=str(st_dir),
        port=port,
        workspace_roots=[str(ws_dir)],
        tunnel_mode="cloudflare",
        public_url=pub_url,
    )
    app = launcher_app.create_standalone_app(
        product_root=st_dir,
        state_dir=str(st_dir),
        port=port,
        public_url=pub_url,
        prefix="pc",
    )

    tunnel_hdrs = {
        "Host": f"127.0.0.1:{port}",
        "cf-connecting-ip": "198.51.100.77",
        "x-forwarded-host": pub_host,
        "x-forwarded-proto": "https",
    }

    with TestClient(app, base_url=lb_url, client=("127.0.0.1", 54211)) as lb_client:
        pub_client = TestClient(app, base_url=pub_url, client=("127.0.0.1", 54210))
        # 1) Public gateway `/register` rejects loopback, native custom scheme, open redirects, and arbitrary HTTPS hosts
        for forbidden_uri in (
            "http://127.0.0.1:9999/cb",
            "cursor://anysphere.cursor-mcp/oauth/callback",
            "https://evil.example.com/cb",
            "https://platform.openai.com/docs?next=https://evil.example.com",
            "https://claude.ai/api/mcp/auth_callback",
        ):
            r_bad = pub_client.post(
                "/register",
                headers=tunnel_hdrs,
                json={
                    "client_name": "untrusted-public-dcr",
                    "redirect_uris": [forbidden_uri],
                    "grant_types": ["authorization_code"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert r_bad.status_code == 400, f"Expected 400 for {forbidden_uri}, got {r_bad.status_code}: {r_bad.text}"

        # 2) Public gateway `/register` accepts official Google Gemini & OpenAI ChatGPT HTTPS callback URIs (`201`)
        allowed_public_uris = (
            "https://oauth-redirect.googleusercontent.com/r/prod/user_bound_custom-mcp-demo1",
            "https://gemini.google.com/oauth/callback",
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://chat.openai.com/connector_platform_oauth_redirect",
        )
        registered_pub: Dict[str, str] = {}
        for ok_uri in allowed_public_uris:
            r_ok = pub_client.post(
                "/register",
                headers=tunnel_hdrs,
                json={
                    "client_name": "official-web-connector",
                    "redirect_uris": [ok_uri],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert r_ok.status_code == 201, f"Expected 201 for {ok_uri}, got {r_ok.status_code}: {r_ok.text}"
            registered_pub[ok_uri] = r_ok.json()["client_id"]

        # 3) Local loopback `/register` still allows `http://127.0.0.1:9999/cb` (`201`),
        #    while cross-channel reuse of that loopback client over public `/authorize` is blocked (`400`).
        r_lb_ok = lb_client.post(
            "/register",
            json={
                "client_name": "local-loopback-dev",
                "redirect_uris": ["http://127.0.0.1:9999/cb"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert r_lb_ok.status_code == 201, r_lb_ok.text
        lb_cid = r_lb_ok.json()["client_id"]

        _, chal_x = _pkce_pair()
        r_cross_auth = pub_client.get(
            "/authorize",
            headers=tunnel_hdrs,
            params={
                "response_type": "code",
                "client_id": lb_cid,
                "redirect_uri": "http://127.0.0.1:9999/cb",
                "code_challenge": chal_x,
                "code_challenge_method": "S256",
                "state": "cross-ch",
                "resource": f"{pub_url}/mcp",
            },
            follow_redirects=False,
        )
        assert r_cross_auth.status_code in (302, 400)
        if r_cross_auth.status_code == 302:
            cross_loc = r_cross_auth.headers.get("location", "")
            assert "error=invalid_request" in cross_loc
            assert "ticket=" not in cross_loc and "code=" not in cross_loc

        # 4) `/consent` renders prominent anti-phishing warning + exact target platform & callback domain
        gpt_uri = "https://chatgpt.com/connector_platform_oauth_redirect"
        gpt_cid = registered_pub[gpt_uri]
        _, chal_gpt = _pkce_pair()
        r_auth_gpt = pub_client.get(
            "/authorize",
            headers=tunnel_hdrs,
            params={
                "response_type": "code",
                "client_id": gpt_cid,
                "redirect_uri": gpt_uri,
                "code_challenge": chal_gpt,
                "code_challenge_method": "S256",
                "state": "phish-banner-chk",
                "resource": f"{pub_url}/mcp",
            },
            follow_redirects=False,
        )
        assert r_auth_gpt.status_code == 302
        tkt_gpt = parse_qs(urlsplit(r_auth_gpt.headers["location"]).query)["ticket"][0]
        r_consent_html = pub_client.get(
            f"/consent?ticket={tkt_gpt}",
            headers={**tunnel_hdrs, "Accept": "text/html"},
            follow_redirects=False,
        )
        assert r_consent_html.status_code == 200
        html_body = r_consent_html.text
        assert "consent-phish-guard" in html_body
        assert "OpenAI ChatGPT (chatgpt.com)" in html_body
        assert "仅在您本人刚于 Gemini 或 ChatGPT 网页内主动点击连接时确认" in html_body
        assert "/consent?ticket=..." in html_body
        assert "__CALLBACK_TARGET__" not in html_body

