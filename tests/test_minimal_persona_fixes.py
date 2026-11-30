"""Regression tests for S16 minimal root-cause fixes across pairing, tunnels, consent, daemon & OAuth."""
from __future__ import annotations

import base64
import hashlib
import inspect
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import threading
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, urlsplit

from mcp.server.auth.provider import AuthorizationParams
from mcp.server.auth.routes import create_auth_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from cosmos_mcp.core.config import ensure_initialized, save_endpoint_secret
from cosmos_mcp.launcher import bootstrap, cf_workers_gateway as cfgw, cli, daemon, tunnels
from cosmos_mcp.protocol.oauth import (
    DEFAULT_REDIRECT_HOSTS,
    OAuthClientInformationFull,
    OAuthProvider,
    OAuthSQLiteStore,
    SCOPES,
    TrustedGatewayEndpoint,
    build_trusted_gateway_endpoint,
    get_canonical_dynamic_pair_code,
    load_or_create_totp_secret,
)
from cosmos_mcp.protocol.oauth_web import render_web_consent_html
from cosmos_mcp.studio.routes import StandaloneOAuthProvider

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_canonical_pair_code_ssot_and_vps_totp_sync(tmp_path: Path, monkeypatch: Any) -> None:
    st_root = tmp_path / "st_pair"
    creds = ensure_initialized(product_root=st_root, cli_state_dir=str(st_root), port=18096, prefix="pc")
    store = OAuthSQLiteStore(st_root / "state" / "oauth.sqlite3")
    prov = StandaloneOAuthProvider(
        store=store,
        base_url="https://demo.srv.us",
        password_hash=str(creds["password_hash"]),
        salt=str(creds["salt"]),
        local_port=18096,
        state_root=st_root,
    )
    ts = 1796000000.0
    c_canon = get_canonical_dynamic_pair_code(st_root, "pc", now=ts)
    assert prov.get_dynamic_pair_code(now=ts) == c_canon
    assert prov.verify_dynamic_code(c_canon, now=ts) is True

    rotated = prov.rotate_pair_code(now=ts)
    assert rotated != c_canon
    auth_after = json.loads((st_root / "secrets" / "auth.json").read_text(encoding="utf-8"))
    assert int(auth_after.get("pair_code_nonce") or 0) >= 1
    assert get_canonical_dynamic_pair_code(st_root, "pc", now=ts) == rotated
    assert prov.verify_dynamic_code(rotated, now=ts) is True

    # Verify VPS Hub provisioning tar includes unsealed 32-byte totp_secret.key (0600) & `/u/<sec>/_cosmos_node`
    captured_stdin: List[str] = []

    def _fake_runner(cmd: List[str], **kw: Any) -> Tuple[int, str, str]:
        s_in = kw.get("stdin_script") or ""
        if s_in:
            captured_stdin.append(s_in)
            return 0, "DEPLOY_OK\n", ""
        return 0, json.dumps({"os": "ubuntu", "public_ip": "198.51.100.55", "ports_bound": []}) + "\n", ""

    res = tunnels.provision_vps_hub_oneclick(
        host="198.51.100.55",
        state_root=st_root,
        local_port=18096,
        runner_override=_fake_runner,
    )
    assert res["ok"] is True and captured_stdin
    m_b64 = next(line.split("'")[1] for line in captured_stdin[0].splitlines() if "base64.b64decode('" in line)
    bundle = json.loads(base64.b64decode(m_b64).decode("utf-8"))
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(bundle["secrets_tar_gz_b64"])), mode="r:gz") as tf:
        ti = tf.getmember("secrets/totp_secret.key")
        assert ti.mode == 0o600
        raw_hex = tf.extractfile(ti).read().decode("utf-8").strip()  # type: ignore[union-attr]
        assert bytes.fromhex(raw_hex) == load_or_create_totp_secret(st_root, "pc")
    assert r"(?:/u/[a-z0-9_-]{4,64})?/_cosmos_node$" in tunnels.VPS_RESIDENT_HUB_PY


def test_worker_cors_routes_and_studio_opaque_no_false_green() -> None:
    studio_js = (REPO_ROOT / "src" / "cosmos_mcp" / "studio" / "static" / "studio.js").read_text(encoding="utf-8")
    sec_js = (REPO_ROOT / "src" / "cosmos_mcp" / "studio" / "static" / "security-uninstall.js").read_text(encoding="utf-8")
    assert 'status: "uncertain"' in studio_js
    assert ".writeText(pw).then(" in sec_js and ".catch(revealFallback)" in sec_js
    assert '"/tutorials.md"' in cfgw.WORKER_RELAY_MJS and '"/llms.txt"' in cfgw.WORKER_RELAY_MJS
    assert "withLoopbackCors" in cfgw.WORKER_RELAY_MJS and "access-control-allow-origin" in cfgw.WORKER_RELAY_MJS


def test_ssh_quotes_doh_decouple_banner_probe_and_no_proxy(tmp_path: Path, monkeypatch: Any) -> None:
    spaced_root = tmp_path / "First Last" / "CosmosMCP"
    sup = tunnels.SrvUsSshTunnelSupervisor(
        local_port=18096,
        state_root=spaced_root,
        popen_factory=lambda *a, **kw: None,
    )
    cmd = sup.build_command()
    kh_arg = next(x for x in cmd if x.startswith("UserKnownHostsFile="))
    assert kh_arg.startswith('UserKnownHostsFile="') and kh_arg.endswith('"')

    # Decoupled `/healthz` succeeds even when Fake-IP blocks DoH
    monkeypatch.setattr(tunnels, "probe_doh_hostname_resolved", lambda *a, **kw: (False, ""))
    monkeypatch.setattr(tunnels, "probe_public_healthz_end_to_end", lambda *a, **kw: {"ok": True, "status_code": 200})
    w_res = tunnels.wait_tunnel_dns_and_https_ready("https://demo.trycloudflare.com", timeout_sec=1.2)
    assert w_res["ok"] is True

    # 8-byte SSH-2.0- banner check when popen_factory is subprocess.Popen & historical direct + active proxy
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(2)
    port = srv_sock.getsockname()[1]

    def _fake_non_ssh() -> None:
        conn, _ = srv_sock.accept()
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        conn.close()

    t = threading.Thread(target=_fake_non_ssh, daemon=True)
    t.start()
    try:
        tunnels._save_srvus_route_hint(spaced_root, "pc", "direct")
        real_sup = tunnels.SrvUsSshTunnelSupervisor(
            local_port=18096,
            state_root=spaced_root,
            ssh_host="127.0.0.1",
            ssh_port=port,
            popen_factory=subprocess.Popen,
            proxy_detector=lambda _s: "http://127.0.0.1:7890",
        )
        sel_cmd = real_sup._select_runtime_command(0)
        assert any(x.startswith("ProxyCommand=") for x in sel_cmd)
    finally:
        srv_sock.close()

    env_clean = bootstrap._clean_subproc_env({"HTTP_PROXY": "http://127.0.0.1:7890", "CUSTOM_PROXY": "http://127.0.0.1:9"}, strip_proxy=True)
    assert env_clean["NO_PROXY"] == "*" and env_clean["PIP_NO_PROXY"] == "*" and "CUSTOM_PROXY" not in env_clean


def test_consent_open_by_default_mobile_no_bridge_and_cookieless_complete_fallback(
    tmp_path: Path, monkeypatch: Any
) -> None:
    from cosmos_mcp.protocol import oauth_web as _ow

    with monkeypatch.context() as mp_linux:
        mp_linux.setattr(sys, "platform", "linux")
        mp_linux.setenv("DISPLAY", "")
        mp_linux.setenv("WAYLAND_DISPLAY", "")
        ep_w = build_trusted_gateway_endpoint("https://consent-fb.workers.dev", local_port=18096)
        assert ep_w is not None and ep_w.tunnel_mode == "workers_dev"
        assert _ow.is_remote_hub_consent_mode(ep_w.tunnel_mode, local_port=18096) is False

    mob_html = render_web_consent_html(
        tier_key="tier3_workspace_dev",
        tier_label="L3",
        permission_desc_zh="desc",
        pair_code="ABCD",
        client_name="Gemini",
        consent_path="/consent",
        ticket="t1",
        csrf="c1",
        nonce="n1",
        is_mobile=True,
    )
    assert 'id="local-bridge-approve-btn"' not in mob_html

    pub_base = "https://consent-fb.workers.dev"
    store = OAuthSQLiteStore(tmp_path / "oauth_fb.sqlite3")
    prov = StandaloneOAuthProvider(
        store=store,
        base_url=pub_base,
        password_hash="ab" * 32,
        salt="cd" * 16,
        redirect_hosts=DEFAULT_REDIRECT_HOSTS,
        allowed_resources={pub_base, f"{pub_base}/mcp"},
        issuer=pub_base,
        local_port=18096,
        state_root=tmp_path,
    )
    routes = [
        *create_auth_routes(
            provider=prov,
            issuer_url=AnyHttpUrl(pub_base),
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
        ),
        Route("/consent", endpoint=prov.consent, methods=["GET", "POST"]),
        Route("/consent/complete", endpoint=prov.consent_complete, methods=["GET"]),
        Route("/oauth/local-bridge", endpoint=prov.local_bridge, methods=["GET"]),
    ]
    app = Starlette(routes=routes)
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

    with TestClient(app, base_url=pub_base, client=("127.0.0.1", 52100)) as browser_a, \
         TestClient(app, base_url=pub_base, client=("127.0.0.1", 52101)) as cookieless_browser:
        reg = browser_a.post(
            "/register",
            json={
                "client_name": "ChatGPT",
                "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        cid = reg.json()["client_id"]
        r_auth = browser_a.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st1",
            },
            follow_redirects=False,
        )
        r_get = browser_a.get(r_auth.headers["location"], headers={"Accept": "text/html"})
        assert '<details class="alt-auth-details" id="alt-auth-details" open>' in r_get.text
        import re as _re
        tkt = _re.search(r'name="ticket"\s+value="([^"]+)"', r_get.text).group(1)  # type: ignore[union-attr]
        csrf = _re.search(r'name="csrf"\s+value="([^"]+)"', r_get.text).group(1)  # type: ignore[union-attr]
        r_post = browser_a.post(
            f"/consent?ticket={tkt}",
            data={"ticket": tkt, "csrf": csrf, "auth_mode": "local_bridge"},
            headers={"Origin": pub_base, "Accept": "text/html"},
            follow_redirects=False,
        )
        r_lb = browser_a.get(r_post.headers["location"], follow_redirects=False)
        comp_url = r_lb.headers["location"]

        # Cookieless container gets 302 back to `/consent?ticket=...&bridge_fallback=1` and single-use proof is burned
        r_nocookie = cookieless_browser.get(comp_url, headers={"Accept": "text/html"}, follow_redirects=False)
        assert r_nocookie.status_code == 302
        qs_fb = parse_qs(urlsplit(r_nocookie.headers["location"]).query)
        assert qs_fb.get("ticket") == [tkt] and qs_fb.get("bridge_fallback") == ["1"]
        r_replay = browser_a.get(comp_url, headers={"Accept": "text/html"}, follow_redirects=False)
        assert r_replay.status_code == 403


def test_daemon_sleep_wake_heal_drain_and_multihop_refresh_grace(tmp_path: Path, monkeypatch: Any) -> None:
    sig_drain = inspect.signature(daemon.StandaloneSupervisorLoop._terminate_current_server_child).parameters
    assert sig_drain["graceful_drain_sec"].default == 15.0

    sup = daemon.StandaloneSupervisorLoop(
        state_root=tmp_path / "st_dm",
        port=18099,
        mode="cloudflare",
        runtime_python=sys.executable,
    )
    slot = sup._gateway_slots["instant"]
    slot.enabled = True
    slot.submode = "cloudflare"
    slot.public_url = "https://stale-tunnel.trycloudflare.com"
    slot.ready = True
    slot.ready_url = slot.public_url
    stopped_calls: List[int] = []

    class _DummyQuick:
        pid = 99999
        def is_process_alive(self) -> bool:
            return True
        def stop(self) -> None:
            stopped_calls.append(1)

    sup._cf_quick_supervisor = _DummyQuick()  # type: ignore[assignment]
    monkeypatch.setattr(daemon, "wait_tunnel_dns_and_https_ready", lambda *a, **kw: {"ok": False, "error": "timeout"})

    # Failure 1 keeps ready briefly; Failure 2 clears stale ready; Failure 3 triggers stop() heal
    for _ in range(3):
        sup._verify_slot_public_ready_async(slot, slot.public_url, recheck_existing=True, timeout_sec=0.1)
        for t in list(threading.enumerate()):
            if "cosmos-tunnel-probe-" in t.name:
                t.join(timeout=2.0)
    assert slot.ready is False
    assert len(stopped_calls) == 1

    # Multi-hop refresh_replay (`RT1 -> RT2 -> RT3`) + grace_bases slot alias + SCOPES + VpsWssNodeSupervisor probe
    assert "offline_access" in SCOPES and "mcp:tools" in SCOPES
    vps_sup = tunnels.VpsWssNodeSupervisor(
        vps_url="https://hub.example.com",
        node_secret="sec-" + ("z" * 32),
        local_port=18096,
        state_root=tmp_path / "st_vps",
    )
    assert vps_sup._ws_host == "hub.example.com"

    store = OAuthSQLiteStore(tmp_path / "oauth_mh.sqlite3")
    prov = OAuthProvider(
        store=store,
        base_url="https://new-box.srv.us",
        password_hash="ab" * 32,
        salt="cd" * 16,
        redirect_hosts=DEFAULT_REDIRECT_HOSTS,
        allowed_resources={"https://new-box.srv.us/mcp", "https://old-box.srv.us/mcp"},
        issuer="https://new-box.srv.us",
        local_port=18096,
    )
    ep_new = build_trusted_gateway_endpoint("https://new-box.srv.us", gateway_id="instant", tunnel_mode="srv_us", local_port=18096)
    prov.sync_trusted_gateways([ep_new], primary_base="https://new-box.srv.us", grace_bases=["https://old-box.srv.us"])
    assert prov._same_gateway_slot_alias("https", "old-box.srv.us", "", "https", "new-box.srv.us", "") is True

    import asyncio
    async def _check_multihop() -> None:
        client = OAuthClientInformationFull(
            client_id="cid_mh",
            client_name="ChatGPT",
            redirect_uris=[AnyHttpUrl("https://chatgpt.com/connector_platform_oauth_redirect")],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="none",
        )
        await prov.register_client(client)
        # Mint initial refresh token bound to retired grace URL (`old-box.srv.us`)
        store.put("refresh", "rt_1", {
            "client_id": "cid_mh",
            "scopes": ["workspace", "server:read"],
            "expires_at": 1999999999,
            "resource": "https://old-box.srv.us/mcp",
            "subject": "owner",
        }, 1999999999)
        rt1_obj = await prov.load_refresh_token(client, "rt_1")
        assert rt1_obj is not None
        t2 = await prov.exchange_refresh_token(client, rt1_obj, ["workspace", "server:read"])
        rt2_obj = await prov.load_refresh_token(client, str(t2.refresh_token))
        assert rt2_obj is not None
        t3 = await prov.exchange_refresh_token(client, rt2_obj, ["workspace", "server:read"])
        # Replaying stale `rt_1` chases 2 hops straight to active `t3.refresh_token` (`RT_head`)!
        rt1_stale = await prov.load_refresh_token(client, "rt_1")
        assert rt1_stale is not None
        t_replayed = await prov.exchange_refresh_token(client, rt1_stale, ["workspace", "server:read"])
        assert t_replayed.refresh_token == t3.refresh_token
        assert store.get("refresh", str(t_replayed.refresh_token)) is not None

    asyncio.run(_check_multihop())
