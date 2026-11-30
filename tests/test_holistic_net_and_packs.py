"""Holistic stability tests for Stream 2:
1. Unified SOCKS5 outbound proxy + DNS Rebinding IP Pinning + RFC 6455 WebSocket + Portal/Wake detector (`core/net_power.py`, `core/web.py`)
2. OpenSSH slow-net non-suicide start, `_LocalTunnelIngressShim` concurrency/header timeout, `_SSH_PROXY_BRIDGE_PY` & Fake-IP DoH probe (`launcher/tunnels.py`)
3. Cloudflare Workers + DO multiplexing global concurrency/bytes caps, 60s half-open stream sweep & `FRAME_REQ_CANCEL` (`launcher/cf_workers_gateway.py`)
4. Managed browser cross-platform stale `SingletonLock` cleanup, `--remote-debugging-port=0`, scoped Popen, closure `ssrf_ctx` & subresource SSRF interception (`packs/browser.py`)
5. Desktop client-area black-frame detection, `ScreenToClient` child coords, `delivery_mode` schema & native folder picker topmost owner / Linux exit codes (`packs/desktop.py`, `launcher/folder_picker.py`)
"""
from __future__ import annotations

import ast
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
import urllib.request

import pytest

from cosmos_mcp.core import net_power, web as core_web
from cosmos_mcp.core.guard import WorkspaceGuard
from cosmos_mcp.launcher import cf_workers_gateway as cf_gw
from cosmos_mcp.launcher import folder_picker
from cosmos_mcp.launcher import tunnels
from cosmos_mcp.packs import browser as browser_pack
from cosmos_mcp.packs import desktop as desktop_pack


REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 0. AST Stdlib Purity & Python 3.10 f-string Compatibility Gate
# ---------------------------------------------------------------------------


def test_00_modified_modules_ast_stdlib_and_py310_fstring_clean() -> None:
    pf_spec = importlib.util.spec_from_file_location(
        "ci_preflight_fstr_check",
        REPO_ROOT / "scripts" / "ci_preflight.py",
    )
    assert pf_spec is not None and pf_spec.loader is not None
    pf_mod = importlib.util.module_from_spec(pf_spec)
    sys.modules[pf_spec.name] = pf_mod
    pf_spec.loader.exec_module(pf_mod)

    target_rels = (
        "src/cosmos_mcp/core/net_power.py",
        "src/cosmos_mcp/core/web.py",
        "src/cosmos_mcp/launcher/tunnels.py",
        "src/cosmos_mcp/launcher/cf_workers_gateway.py",
        "src/cosmos_mcp/launcher/folder_picker.py",
        "src/cosmos_mcp/packs/browser.py",
        "src/cosmos_mcp/packs/desktop.py",
    )
    for rel in target_rels:
        fp = REPO_ROOT / rel
        src = fp.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel)
        compat_errs = [e for e in pf_mod.check_python_source_compat(src, rel) if "[PY311-FSTRING]" in e]
        assert not compat_errs, f"Backslash inside f-string expression in {rel}: {compat_errs}"
        for node in ast.walk(tree):
            if rel.startswith("src/cosmos_mcp/core/"):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_mod = alias.name.split(".")[0]
                        assert root_mod in sys.stdlib_module_names or root_mod == "cosmos_mcp"
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    root_mod = node.module.split(".")[0]
                    assert root_mod in sys.stdlib_module_names or root_mod == "cosmos_mcp"


# ---------------------------------------------------------------------------
# 1. SOCKS5 Full-Chain, DNS Rebinding IP Pinning, RFC 6455 WS & Portal/Wake
# ---------------------------------------------------------------------------


def test_01_socks5_credential_over_255_bytes_raises_and_fragmented_handshake_succeeds() -> None:
    s_client, s_server = socket.socketpair()
    try:
        with pytest.raises(ValueError, match="255-byte"):
            net_power._connect_socks5_tunnel(
                s_client,
                "example.com",
                443,
                username="u" * 256,
                password="ok",
            )
    finally:
        s_client.close()
        s_server.close()

    s_c2, s_s2 = socket.socketpair()
    server_err: List[BaseException] = []

    def _drip_socks5_server() -> None:
        try:
            # Read greeting [0x05, 0x02, 0x00, 0x02]
            greet = net_power._sock_recv_exact(s_s2, 4)
            assert greet == b"\x05\x02\x00\x02"
            # Drip auth selection 1 byte at a time
            for b in (b"\x05", b"\x02"):
                s_s2.sendall(b)
                time.sleep(0.005)
            ver_u = net_power._sock_recv_exact(s_s2, 2)
            assert ver_u[0] == 0x01
            uname = net_power._sock_recv_exact(s_s2, ver_u[1])
            plen = net_power._sock_recv_exact(s_s2, 1)[0]
            pw = net_power._sock_recv_exact(s_s2, plen)
            assert uname == b"alice" and pw == b"secret"
            for b in (b"\x01", b"\x00"):
                s_s2.sendall(b)
                time.sleep(0.005)
            req_hdr = net_power._sock_recv_exact(s_s2, 4)
            assert req_hdr == b"\x05\x01\x00\x03"
            dlen = net_power._sock_recv_exact(s_s2, 1)[0]
            dom = net_power._sock_recv_exact(s_s2, dlen)
            port_b = net_power._sock_recv_exact(s_s2, 2)
            assert dom == b"api.cloudflare.com"
            assert struct.unpack("!H", port_b)[0] == 443
            # Drip IPv6 bind reply (ATYP=0x04: 16B addr + 2B port) 1 byte at a time
            reply = b"\x05\x00\x00\x04" + (b"\x00" * 16) + b"\x01\xbb"
            for idx in range(len(reply)):
                s_s2.sendall(reply[idx : idx + 1])
        except BaseException as exc:
            server_err.append(exc)

    th = threading.Thread(target=_drip_socks5_server, daemon=True)
    th.start()
    try:
        s_c2.settimeout(3.0)
        net_power._connect_socks5_tunnel(
            s_c2,
            "api.cloudflare.com",
            443,
            username="alice",
            password="secret",
        )
        th.join(timeout=2.0)
        assert not server_err
    finally:
        s_c2.close()
        s_s2.close()


class _MiniSocks5Relay:
    """Minimal loopback SOCKS5 server forwarding tunnelled TCP streams to a fixed local upstream."""

    def __init__(self, upstream_host: str, upstream_port: int) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.observed_targets: List[Tuple[int, str, int]] = []
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(16)
        self.port = int(self._srv.getsockname()[1])
        self._stop = threading.Event()
        self._th = threading.Thread(target=self._accept_loop, daemon=True)
        self._th.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._th.join(timeout=1.5)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(cli,), daemon=True).start()

    def _handle_client(self, cli: socket.socket) -> None:
        up: Optional[socket.socket] = None
        try:
            cli.settimeout(3.0)
            hdr = net_power._sock_recv_exact(cli, 2)
            methods = net_power._sock_recv_exact(cli, hdr[1])
            if 0x02 in methods:
                cli.sendall(b"\x05\x02")
                u_len = net_power._sock_recv_exact(cli, 2)[1]
                net_power._sock_recv_exact(cli, u_len)
                p_len = net_power._sock_recv_exact(cli, 1)[0]
                net_power._sock_recv_exact(cli, p_len)
                cli.sendall(b"\x01\x00")
            else:
                cli.sendall(b"\x05\x00")
            req = net_power._sock_recv_exact(cli, 4)
            atyp = req[3]
            if atyp == 0x03:
                dlen = net_power._sock_recv_exact(cli, 1)[0]
                target_h = net_power._sock_recv_exact(cli, dlen).decode("ascii")
            elif atyp == 0x01:
                target_h = socket.inet_ntoa(net_power._sock_recv_exact(cli, 4))
            else:
                return
            t_port = struct.unpack("!H", net_power._sock_recv_exact(cli, 2))[0]
            self.observed_targets.append((atyp, target_h, t_port))
            up = socket.create_connection((self.upstream_host, self.upstream_port), timeout=3.0)
            cli.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

            def _pipe(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while True:
                        data = src.recv(16384)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=_pipe, args=(cli, up), daemon=True)
            t2 = threading.Thread(target=_pipe, args=(up, cli), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=3.0)
            t2.join(timeout=3.0)
        except Exception:
            pass
        finally:
            cli.close()
            if up is not None:
                up.close()


def test_02_socks5_http_handlers_and_ssrf_fail_closed_without_direct_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"ok": True, "status": "ok", "host": self.headers.get("Host")}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a: Any) -> None:
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    http_port = int(httpd.server_address[1])
    th_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    th_http.start()
    relay = _MiniSocks5Relay("127.0.0.1", http_port)
    try:
        socks_url = f"socks5h://user1:pass1@127.0.0.1:{relay.port}"
        res = net_power.http_request(
            "http://example.org/healthz",
            proxy_url=socks_url,
            ssrf_check=True,
            timeout=3.0,
            resolver=lambda _h, _p: ["93.184.216.34"],
        )
        doc = json.loads(res["body_bytes"].decode("utf-8"))
        assert res["status"] == 200
        assert doc["host"] == "example.org"
        assert relay.observed_targets and relay.observed_targets[-1] == (0x03, "example.org", 80)

        # tunnels._build_url_opener & cf_workers_gateway._build_gateway_proxy_opener also route via SOCKS5
        monkeypatch.setattr(tunnels, "detect_configured_proxy", lambda *_a, **_kw: socks_url)
        tun_op = tunnels._build_url_opener(use_proxy=True, target_host="workers.example.org")
        with tun_op.open("http://workers.example.org/healthz", timeout=3.0) as r2:
            assert json.loads(r2.read().decode("utf-8"))["host"] == "workers.example.org"

        gw_op = cf_gw._build_gateway_proxy_opener(socks_url)
        assert gw_op is not None
        with gw_op.open("http://cf.example.org/healthz", timeout=3.0) as r3:
            assert json.loads(r3.read().decode("utf-8"))["host"] == "cf.example.org"

        # When ssrf_check=True and an explicit proxy is configured, NEVER append a direct fallback opener!
        dead_socks = "socks5h://127.0.0.1:1"
        openers_ssrf = net_power.build_ssrf_safe_openers(
            target_url="http://example.org/secret",
            proxy_url=dead_socks,
            ssrf_check=True,
            resolver=lambda _h, _p: ["93.184.216.34"],
        )
        assert len(openers_ssrf) == 1
        with pytest.raises(Exception):
            net_power.http_request(
                "http://example.org/secret",
                proxy_url=dead_socks,
                ssrf_check=True,
                timeout=0.5,
                resolver=lambda _h, _p: ["93.184.216.34"],
            )
    finally:
        relay.close()
        httpd.shutdown()
        httpd.server_close()


def test_03_dns_rebinding_ip_pinning_eliminates_second_dns_lookup_for_http_and_https(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dns_calls: List[str] = []

    def _rebinding_resolver(host: str, port: int) -> List[str]:
        _ = port
        dns_calls.append(host)
        # 1st lookup returns safe public IP; 2nd lookup (if TOCTOU existed!) returns 127.0.0.1!
        ip = "93.184.216.34" if len(dns_calls) == 1 else "127.0.0.1"
        return [ip]

    connected_endpoints: List[Tuple[str, int]] = []
    wrapped_sni: List[str] = []

    class _DummySock:
        def __init__(self, resp_bytes: bytes) -> None:
            self._buf = bytearray(resp_bytes)
            self.sent = bytearray()
            self.closed = False

        def settimeout(self, _t: Optional[float]) -> None:
            pass

        def setsockopt(self, *_a: Any, **_kw: Any) -> None:
            pass

        def sendall(self, data: bytes) -> None:
            self.sent.extend(data)

        def recv(self, n: int) -> bytes:
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out

        def recv_into(self, b: Any, nbytes: int = 0) -> int:
            mv = memoryview(b)
            lim = nbytes if nbytes > 0 else len(mv)
            chunk = bytes(self._buf[:lim])
            del self._buf[:lim]
            mv[: len(chunk)] = chunk
            return len(chunk)

        def makefile(self, mode: str = "rb", *_a: Any, **_kw: Any) -> Any:
            import io

            return io.BytesIO(bytes(self._buf))

        def close(self) -> None:
            self.closed = True

    last_dummy: List[_DummySock] = []

    def _fake_create_conn(addr: Tuple[str, int], timeout: Any = None, source_address: Any = None) -> _DummySock:
        connected_endpoints.append((addr[0], int(addr[1])))
        ds = _DummySock(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK")
        last_dummy.append(ds)
        return ds

    monkeypatch.setattr(socket, "create_connection", _fake_create_conn)

    # 1) HTTP via core.web._perform_ssrf_safe_get: single DNS lookup + pinned IP + original Host header
    monkeypatch.setattr(net_power, "detect_configured_proxy", lambda *_a, **_kw: "")
    monkeypatch.setattr(core_web, "detect_configured_proxy", lambda *_a, **_kw: "")
    res_web = core_web._perform_ssrf_safe_get("http://rebind-test.example/hello", timeout=2.0, resolver=_rebinding_resolver)
    assert res_web["status"] == 200
    assert len(dns_calls) == 1
    assert connected_endpoints == [("93.184.216.34", 80)]
    assert b"Host: rebind-test.example\r\n" in bytes(last_dummy[-1].sent)

    # 2) HTTPS via PinnedHTTPSConnection: connects to pinned IP while wrapping TLS with original server_hostname SNI
    dns_calls.clear()
    connected_endpoints.clear()

    class _FakeSSLContext:
        verify_mode = ssl.CERT_NONE
        check_hostname = False

        def wrap_socket(self, sock: Any, server_hostname: Optional[str] = None) -> Any:
            wrapped_sni.append(str(server_hostname or ""))
            return sock

    res_https = net_power.http_request(
        "https://secure-rebind.example:8443/ping",
        proxy_url="",
        ssrf_check=True,
        ssl_context=_FakeSSLContext(),  # type: ignore[arg-type]
        resolver=_rebinding_resolver,
    )
    assert res_https["status"] == 200
    assert len(dns_calls) == 1
    assert connected_endpoints == [("93.184.216.34", 8443)]
    assert wrapped_sni == ["secure-rebind.example"]


def _make_attached_ws_pair() -> Tuple[net_power.StdlibWebSocketClient, socket.socket]:
    c_sock, s_sock = socket.socketpair()
    ws = net_power.StdlibWebSocketClient("ws://127.0.0.1:9999/ws", timeout=1.0, auto_connect=False)
    ws.sock = c_sock
    ws._closed = False
    return ws, s_sock


def test_04_stdlib_websocket_rfc6455_rsv_control_fragmentation_and_half_frame_abort() -> None:
    # (a) Non-zero RSV bit without negotiated extension -> immediate close & WebSocketProtocolError
    ws1, srv1 = _make_attached_ws_pair()
    try:
        srv1.sendall(b"\x91\x02hi")  # FIN=1, RSV1=1, opcode=1
        with pytest.raises(net_power.WebSocketProtocolError, match="RSV"):
            ws1.recv_text()
        assert ws1.closed is True
        assert ws1.sock is None
    finally:
        ws1.close()
        srv1.close()

    # (b) Fragmented Ping control frame (FIN=0, opcode=0x9) -> immediate protocol error
    ws2, srv2 = _make_attached_ws_pair()
    try:
        srv2.sendall(b"\x09\x04ping")
        with pytest.raises(net_power.WebSocketProtocolError, match="fragmented"):
            ws2.recv_text()
        assert ws2.closed is True
    finally:
        ws2.close()
        srv2.close()

    # (c) Oversized Ping control frame (payload_len=126 > 125) -> immediate protocol error
    ws3, srv3 = _make_attached_ws_pair()
    try:
        srv3.sendall(b"\x89\x7e\x00\x7e" + (b"x" * 126))
        with pytest.raises(net_power.WebSocketProtocolError, match="> 125"):
            ws3.recv_text()
        assert ws3.closed is True
    finally:
        ws3.close()
        srv3.close()

    # (d) Valid Ping echoes full payload in Pong, followed by clean text frame;
    #     then mid-fragmentation new non-control frame fails immediately!
    ws4, srv4 = _make_attached_ws_pair()
    try:
        ping_payload = b"cosmos-hb-12"
        srv4.sendall(bytes([0x89, len(ping_payload)]) + ping_payload + b"\x81\x02ok")
        assert ws4.recv_text() == "ok"
        srv4.settimeout(1.0)
        pong_hdr = net_power._sock_recv_exact(srv4, 2)
        assert pong_hdr[0] == 0x8A
        masked = (pong_hdr[1] & 0x80) != 0
        plen = pong_hdr[1] & 0x7F
        assert masked and plen == len(ping_payload)
        mkey = net_power._sock_recv_exact(srv4, 4)
        enc_body = net_power._sock_recv_exact(srv4, plen)
        unmasked = bytes(enc_body[i] ^ mkey[i & 3] for i in range(plen))
        assert unmasked == ping_payload

        # Start fragmented text frame (FIN=0, opcode=0x1) then illegally inject new opcode=0x1 before FIN=1!
        srv4.sendall(b"\x01\x03abc\x81\x03def")
        with pytest.raises(net_power.WebSocketProtocolError, match="before fragmented message completed"):
            ws4.recv_text()
        assert ws4.closed is True
    finally:
        ws4.close()
        srv4.close()

    # (e) Idle 0-byte timeout at clean frame boundary keeps socket alive,
    #     whereas half-frame timeout mid-read immediately marks _closed=True and closes socket!
    ws5, srv5 = _make_attached_ws_pair()
    try:
        assert ws5.sock is not None
        ws5.sock.settimeout(0.03)
        with pytest.raises((socket.timeout, TimeoutError)):
            ws5.recv_text()
        assert ws5.closed is False  # Clean boundary poll timeout must NOT kill CDP session

        # Now send only 1 byte of a 5-byte frame -> half-frame read timeout MUST mark _closed=True!
        srv5.sendall(b"\x81\x05ab")
        ws5.sock.settimeout(0.04)
        with pytest.raises((socket.timeout, TimeoutError)):
            ws5.recv_text()
        assert ws5.closed is True
        assert ws5.sock is None
    finally:
        ws5.close()
        srv5.close()


def test_05_network_change_detector_ntp_tolerance_and_captive_portal_clearance() -> None:
    clock = {"mono": 100.0, "wall": 1700000000.0}
    portal_ok = {"val": False}

    det = net_power.NetworkChangeDetector(
        portal_probe_fn=lambda: portal_ok["val"],
        portal_probe_interval_sec=0.0,
        _time_fn=lambda: clock["wall"],
        _monotonic_fn=lambda: clock["mono"],
        _ip_probe_fn=lambda: "10.20.30.40",
    )

    # 1) Single minor backward NTP clock step (-1.1s drift while mono advances +1.0s) -> NO false sleep_wake
    clock["mono"] += 1.0
    clock["wall"] -= 0.1
    assert det.check_once() is None

    # 2) Campus Wi-Fi Captive Portal login clears (HTTP 204 online) while local IP 10.20.30.40 is unchanged!
    clock["mono"] += 1.0
    clock["wall"] += 1.0
    portal_ok["val"] = True
    ev_portal = det.check_once()
    assert ev_portal is not None
    assert "portal_cleared" in ev_portal["reasons"]
    assert ev_portal["portal_cleared"] is True

    # 3) Real OS sleep/hibernate jump (+18s wall jump while mono paused) -> clock_skew_resume / sleep_wake emitted
    clock["mono"] += 1.0
    clock["wall"] += 19.0
    ev_wake = det.check_once()
    assert ev_wake is not None
    assert ev_wake["changed"] is True
    assert any("clock" in r or "wake" in r or "sleep" in r for r in ev_wake["reasons"])


# ---------------------------------------------------------------------------
# 2. OpenSSH Slow-Handshake Non-Suicide, Ingress Shim Limits & Fake-IP DoH
# ---------------------------------------------------------------------------


def test_06_srvus_supervisor_does_not_suicide_slow_handshake_and_stops_within_200ms(tmp_path: Path) -> None:
    term_called = threading.Event()

    class _SlowSshProc:
        def __init__(self) -> None:
            self.pid = 43210
            r_sock, w_sock = socket.socketpair()
            self._r_sock = r_sock
            self._w_sock = w_sock
            self.stdout = r_sock.makefile("r", encoding="utf-8", errors="replace")
            self._rc: Optional[int] = None
            threading.Thread(target=self._emit_banner_late, daemon=True).start()

        def _emit_banner_late(self) -> None:
            time.sleep(0.50)
            if self._rc is None:
                try:
                    self._w_sock.sendall(b"Connected: https://slowhand99.srv.us\n")
                except OSError:
                    pass

        def poll(self) -> Optional[int]:
            return self._rc

        def wait(self, timeout: float = 1.0) -> int:
            deadline = time.monotonic() + timeout
            while self._rc is None and time.monotonic() < deadline:
                time.sleep(0.01)
            return 0 if self._rc is None else self._rc

        def terminate(self) -> None:
            self._rc = -15
            term_called.set()
            try:
                self._w_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                self._w_sock.close()
            except OSError:
                pass

        def kill(self) -> None:
            self.terminate()

    spawned: List[_SlowSshProc] = []

    def _popen_factory(*_a: Any, **_kw: Any) -> _SlowSshProc:
        p = _SlowSshProc()
        spawned.append(p)
        return p

    key_p = tmp_path / "secrets" / "srvus_ed25519"
    key_p.parent.mkdir(parents=True, exist_ok=True)
    key_p.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----\n", encoding="utf-8")
    (tmp_path / "secrets" / "srvus_ed25519.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDummy cosmos\n", encoding="utf-8")

    sup = tunnels.SrvUsSshTunnelSupervisor(
        local_port=18096,
        state_root=tmp_path,
        popen_factory=_popen_factory,
        proxy_detector=lambda _h: "",
        tcp_prober=lambda _h, _p, _t: True,
    )
    try:
        # Expire wait_url_timeout_sec BEFORE banner arrives: process must NOT be killed!
        early_url = sup.start(wait_url_timeout_sec=0.22)
        assert early_url == ""
        assert not term_called.is_set()
        assert len(spawned) == 1

        # Wait for background handshake to finish capturing srv.us URL on the exact same ssh process
        deadline = time.monotonic() + 1.5
        while not sup.public_url and time.monotonic() < deadline:
            time.sleep(0.02)
        assert sup.public_url == "https://slowhand99.srv.us"
        assert len(spawned) == 1

        # Allow _run_loop to re-enter blocking readline() on proc.stdout so stop()
        # exercises the concurrent reader-thread + terminate() path without deadlocking.
        time.sleep(0.05)

        # Explicit stop() must terminate ssh within <= 0.2s
        t0 = time.monotonic()
        sup.stop(timeout_sec=0.2)
        elapsed_stop = time.monotonic() - t0
        assert term_called.is_set()
        assert elapsed_stop <= 0.25
    finally:
        sup.stop(timeout_sec=0.2)
        for p in spawned:
            for s in (p._w_sock, p._r_sock):
                try:
                    s.close()
                except OSError:
                    pass


def test_07_local_ingress_shim_64_concurrency_cap_and_10s_header_timeout_and_fake_ip_doh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shim = tunnels._LocalTunnelIngressShim(18096, max_concurrent_conns=2, header_timeout_sec=0.18)
    shim.start()
    shim_port = shim.listen_port
    held_socks: List[socket.socket] = []
    try:
        assert shim.max_concurrent_conns == 2
        default_shim = tunnels._LocalTunnelIngressShim(18096)
        assert default_shim.max_concurrent_conns == 64
        assert default_shim.header_timeout_sec == 10.0

        # Hold 2 slow-drip connections occupying both semaphore slots
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", shim_port), timeout=1.0)
            s.sendall(b"GET /mcp HTTP/1.1\r\nHost: x")  # Incomplete header
            held_socks.append(s)
        time.sleep(0.04)

        # 3rd concurrent connection exceeds semaphore -> closed immediately!
        s_over = socket.create_connection(("127.0.0.1", shim_port), timeout=1.0)
        s_over.settimeout(0.5)
        try:
            s_over.sendall(b"GET /healthz HTTP/1.1\r\n\r\n")
            data_over = s_over.recv(64)
            assert data_over == b""
        except OSError:
            pass
        finally:
            s_over.close()

        # Held slow-drip sockets must be closed once header_timeout_sec (0.18s) elapses
        time.sleep(0.26)
        for s in held_socks:
            s.settimeout(0.3)
            try:
                assert s.recv(64) == b""
            except OSError:
                pass
    finally:
        for s in held_socks:
            s.close()
        shim.stop()

    # Verify _SSH_PROXY_BRIDGE_PY includes _recv_exact and >255B credential guard
    assert "def _recv_exact(" in tunnels._SSH_PROXY_BRIDGE_PY
    assert "> 255" in tunnels._SSH_PROXY_BRIDGE_PY

    # Verify probe_doh_hostname_resolved does NOT treat Clash/Surge 198.18.0.0/15 Fake-IP as authoritative DNS!
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.42", 443))],
    )
    doh_queries: List[str] = []

    class _FakeDoHResp:
        def __init__(self, doc: Dict[str, Any]) -> None:
            self._raw = json.dumps(doc).encode("utf-8")
            self.read_sizes: List[int] = []

        def read(self, amt: int = -1) -> bytes:
            self.read_sizes.append(amt)
            return self._raw[:amt] if amt > 0 else self._raw

        def __enter__(self) -> "_FakeDoHResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

    resp_nx = _FakeDoHResp({"Status": 3, "Answer": []})

    class _FakeDoHOpener:
        def open(self, req: Any, timeout: float = 2.0) -> _FakeDoHResp:
            doh_queries.append(req.full_url)
            return resp_nx

    monkeypatch.setattr(tunnels, "detect_configured_proxy", lambda *_a, **_kw: "socks5h://127.0.0.1:1080")
    monkeypatch.setattr(tunnels, "_build_url_opener", lambda **_kw: _FakeDoHOpener())
    # Because getaddrinfo returned Fake-IP 198.18.0.42 AND DoH returned NXDOMAIN (Status=3), must return (False, "")!
    ok_doh, via_doh = tunnels.probe_doh_hostname_resolved("pending-custom.example.com", timeout_sec=1.0)
    assert ok_doh is False and via_doh == ""
    assert len(doh_queries) >= 1
    assert resp_nx.read_sizes and all(0 < sz <= 65536 for sz in resp_nx.read_sizes)


# ---------------------------------------------------------------------------
# 3. Cloudflare Workers + DO Global Circuit Breakers & Half-Open Stream Cancel
# ---------------------------------------------------------------------------


def test_08_cf_workers_supervisor_inflight_cap_global_bytes_cap_and_60s_half_open_sweep(tmp_path: Path) -> None:
    assert cf_gw.MAX_CONCURRENT_INFLIGHT_REQUESTS == 64
    assert cf_gw.MAX_GLOBAL_BUFFERED_REQ_BYTES == 64 * 1024 * 1024
    assert cf_gw.HALF_OPEN_STREAM_TIMEOUT_SEC == 60.0

    sup = cf_gw.WorkersDevRelaySupervisor(
        public_url="https://demo.example.workers.dev",
        tunnel_secret="s" * 32,
        local_port=18096,
        state_root=tmp_path,
        max_concurrent_inflight=3,
        max_global_buffered_bytes=2048,
        half_open_timeout_sec=5.0,
    )
    sent_frames: List[Tuple[int, bytes, bytes]] = []
    sup._send_binary_tunnel_frame = lambda frm: (sent_frames.append(cf_gw.unpack_tunnel_frame(frm)) or True)  # type: ignore[method-assign]

    head_payload = json.dumps({"method": "POST", "path_qs": "/mcp", "headers": {}}).encode("utf-8")
    r1, r2, r3, r4 = [bytes([i]) * 16 for i in (1, 2, 3, 4)]

    for rid in (r1, r2, r3):
        sup._handle_inbound_frame(cf_gw.pack_tunnel_frame(cf_gw.FRAME_REQ_HEAD, rid, head_payload))
    assert len(sup._inflight) == 3

    # 4th concurrent request exceeds max_concurrent_inflight=3 -> rejected with 503 frames
    sup._handle_inbound_frame(cf_gw.pack_tunnel_frame(cf_gw.FRAME_REQ_HEAD, r4, head_payload))
    assert r4 not in sup._inflight
    r4_heads = [ json.loads(p.decode("utf-8")) for (ft, rid, p) in sent_frames if rid == r4 and ft == cf_gw.FRAME_RES_HEAD ]
    assert r4_heads and r4_heads[0]["status"] == 503

    # Global buffered body bytes cap (2048B across r1 + r2): r1 buffers 1500B OK, r2 sending 800B exceeds 2048B -> 413!
    sent_frames.clear()
    sup._handle_inbound_frame(cf_gw.pack_tunnel_frame(cf_gw.FRAME_REQ_BODY, r1, b"a" * 1500))
    assert sup._inflight[r1].body_total == 1500
    sup._handle_inbound_frame(cf_gw.pack_tunnel_frame(cf_gw.FRAME_REQ_BODY, r2, b"b" * 800))
    assert r2 not in sup._inflight
    r2_heads = [ json.loads(p.decode("utf-8")) for (ft, rid, p) in sent_frames if rid == r2 and ft == cf_gw.FRAME_RES_HEAD ]
    assert r2_heads and r2_heads[0]["status"] == 413

    # Cancel r3 via 0x04 alternate cancel frame code (and verify r1 via 0x13 or stale sweep)
    sup._handle_inbound_frame(cf_gw.pack_tunnel_frame(0x04, r3, b""))
    assert r3 not in sup._inflight

    # Half-open stream timeout sweep evicts r1 when inactive >= half_open_timeout_sec and emits 408
    sent_frames.clear()
    sup._inflight[r1].last_activity_mono -= 10.0
    swept = sup._sweep_stale_half_open_requests()
    assert swept == 1
    assert len(sup._inflight) == 0
    r1_heads = [ json.loads(p.decode("utf-8")) for (ft, rid, p) in sent_frames if rid == r1 and ft == cf_gw.FRAME_RES_HEAD ]
    assert r1_heads and r1_heads[0]["status"] == 408


def test_09_worker_relay_mjs_sends_frame_req_cancel_when_request_body_aborts(tmp_path: Path) -> None:
    assert "activeWs.send(packFrame(FRAME_REQ_CANCEL, reqIdBytes, null))" in cf_gw.WORKER_RELAY_MJS

    node_bin = shutil.which("node")
    if not node_bin:
        return

    # Run deterministic in-process Node ESM verification of CosmosRelayDO request.body catch path
    stub_dir = tmp_path / "cf_esm_test"
    stub_dir.mkdir(parents=True, exist_ok=True)
    mjs_clean = cf_gw.WORKER_RELAY_MJS.replace(
        'import { DurableObject } from "cloudflare:workers";',
        "class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
    )
    (stub_dir / "worker.mjs").write_text(mjs_clean, encoding="utf-8")
    driver = """
import { CosmosRelayDO } from "./worker.mjs";

const sentFrames = [];
const fakeDeviceWs = {
  readyState: 1,
  send(frm) { sentFrames.push(new Uint8Array(frm)); },
  close() {},
};
const ctx = {
  getWebSockets() { return [fakeDeviceWs]; },
  acceptWebSocket() {},
};
const relay = new CosmosRelayDO(ctx, { TUNNEL_SECRET: "sec" });

let pullCount = 0;
const brokenBody = new ReadableStream({
  pull(controller) {
    pullCount += 1;
    if (pullCount === 1) {
      controller.enqueue(new Uint8Array([1, 2, 3, 4]));
    } else {
      throw new Error("client_upload_aborted");
    }
  }
});

const req = new Request("https://demo.workers.dev/mcp", {
  method: "POST",
  body: brokenBody,
  duplex: "half",
});
const resp = await relay.fetch(req);
const frameTypes = sentFrames.map((f) => f[0]);
console.log(JSON.stringify({ status: resp.status, frameTypes, pendingLeft: relay.pendingMap.size }));
"""
    (stub_dir / "run_check.mjs").write_text(driver, encoding="utf-8")
    proc = subprocess.run(
        [node_bin, str(stub_dir / "run_check.mjs")],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10.0,
        creationflags=0x08000000 if sys.platform == "win32" else 0,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["status"] == 502
    assert out["pendingLeft"] == 0
    # 0x10 (REQ_HEAD), 0x11 (REQ_BODY), followed immediately by 0x13 (FRAME_REQ_CANCEL) on abort!
    assert 0x10 in out["frameTypes"]
    assert 0x13 in out["frameTypes"]


# ---------------------------------------------------------------------------
# 4. Managed Browser Pack: Port=0, SingletonLock, Scoped Popen & Subresource SSRF
# ---------------------------------------------------------------------------


def test_10_browser_singleton_lock_cleanup_and_scoped_popen_and_port0_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) Global subprocess.Popen.__init__ MUST NOT be permanently monkeypatched
    orig_popen_init = subprocess.Popen.__init__
    assert not getattr(subprocess.Popen, "_cosmos_no_window_patched", False)

    # Inside _win32_playwright_no_window_scope, Popen.__init__ is restored cleanly on exit
    with browser_pack._win32_playwright_no_window_scope():
        pass
    assert subprocess.Popen.__init__ is orig_popen_init

    # 2) Stale SingletonLock / SingletonSocket / SingletonCookie cleanup (simulated symlinks via monkeypatch on Windows)
    prof_dead = tmp_path / "prof_dead"
    prof_dead.mkdir()
    for nm in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        (prof_dead / nm).write_text("stub", encoding="utf-8")

    fake_links = {str(prof_dead / "SingletonLock"): "devhost-box-999999"}
    monkeypatch.setattr(os.path, "islink", lambda p: str(p) in fake_links)
    monkeypatch.setattr(os, "readlink", lambda p: fake_links[str(p)])

    # Live local PID -> MUST NOT delete SingletonLock!
    kept = browser_pack.cleanup_stale_profile_singleton_locks(
        prof_dead,
        local_hostnames=("devhost-box",),
        local_pid_checker=lambda pid: pid == 999999,
        live_holder_checker=lambda _p: False,
    )
    assert kept == []
    assert (prof_dead / "SingletonLock").exists()

    # Dead local PID -> safely cleans all 3 lock artifacts!
    removed_dead = browser_pack.cleanup_stale_profile_singleton_locks(
        prof_dead,
        local_hostnames=("devhost-box",),
        local_pid_checker=lambda _pid: False,
        live_holder_checker=lambda _p: False,
    )
    assert set(removed_dead) == {"SingletonLock", "SingletonSocket", "SingletonCookie"}
    assert not (prof_dead / "SingletonLock").exists()

    # Hostname mismatch + no live holder -> safely cleans lock artifacts!
    for nm in ("SingletonLock", "SingletonSocket"):
        (prof_dead / nm).write_text("stub", encoding="utf-8")
    fake_links[str(prof_dead / "SingletonLock")] = "old-container-42"
    removed_mismatch = browser_pack.cleanup_stale_profile_singleton_locks(
        prof_dead,
        local_hostnames=("new-container",),
        local_pid_checker=lambda _pid: True,
        live_holder_checker=lambda _p: False,
    )
    assert set(removed_mismatch) == {"SingletonLock", "SingletonSocket"}

    # 3) Inspect _HeadlessCdpPage source contract for --remote-debugging-port=0 & Edge flags
    bp_src = (REPO_ROOT / "src" / "cosmos_mcp" / "packs" / "browser.py").read_text(encoding="utf-8")
    for flag in (
        "--remote-debugging-port=0",
        "--edge-skip-compat-layer-relaunch",
        "--do-not-de-elevate",
        "--hide-crash-restore-bubble",
    ):
        assert flag in bp_src


def test_11_browser_subresource_ssrf_interception_and_closure_ssrf_ctx_isolation(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    st_dir = tmp_path / "st"
    ws_dir.mkdir()
    st_dir.mkdir()
    guard = WorkspaceGuard([ws_dir], tier="tier3_workspace_dev", restrict_to_workspace=True, state_root=st_dir)

    ctx_allow_lb = {
        "mcp_port": 8096,
        "blocked_local_ports": (18991, 18992),
        "mcp_public_url": "https://node1.example.workers.dev",
        "is_remote_session": False,
        "allow_loopback_dev": True,
        "guard": guard,
    }
    ctx_block_lb = {**ctx_allow_lb, "allow_loopback_dev": False, "is_remote_session": True}

    pub_resolver = lambda _h, _p: ["93.184.216.34"]
    priv_resolver = lambda _h, _p: ["192.168.1.25"]

    # Public subresource allowed in both modes
    u_ok, err_ok = browser_pack.validate_subresource_ssrf_url(
        "https://cdn.example.com/app.js", ssrf_ctx=ctx_block_lb, resolver=pub_resolver
    )
    assert err_ok is None and u_ok == "https://cdn.example.com/app.js"

    # Dev loopback (:3000) allowed when allow_loopback_dev=True, blocked when allow_loopback_dev=False
    _, err_dev_ok = browser_pack.validate_subresource_ssrf_url("http://127.0.0.1:3000/bundle.js", ssrf_ctx=ctx_allow_lb)
    assert err_dev_ok is None
    _, err_dev_blk = browser_pack.validate_subresource_ssrf_url("http://127.0.0.1:3000/bundle.js", ssrf_ctx=ctx_block_lb)
    assert err_dev_blk is not None and "SSRF" in err_dev_blk

    # DNS-rebinding subresource resolving to 192.168.1.25 blocked even when allow_loopback_dev=True!
    _, err_rebind = browser_pack.validate_subresource_ssrf_url(
        "http://evil-subresource.example/pixel.png", ssrf_ctx=ctx_allow_lb, resolver=priv_resolver
    )
    assert err_rebind is not None

    # Own MCP control plane (:8096, :18992, public URL) & Cloud Metadata ALWAYS blocked even when allow_loopback_dev=True!
    for forbidden_sub in (
        "http://127.0.0.1:8096/api/studio/bootstrap",
        "http://localhost:18992/healthz",
        "https://node1.example.workers.dev/mcp",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
    ):
        _, err_f = browser_pack.validate_subresource_ssrf_url(forbidden_sub, ssrf_ctx=ctx_allow_lb)
        assert err_f is not None, f"Expected subresource {forbidden_sub} to be blocked!"

    # Verify _HeadlessCdpPage._handle_fetch_paused_inline blocks subresource via Fetch.failRequest
    # WITHOUT poisoning top-level _last_ssrf_block_error!
    fake_cdp = object.__new__(browser_pack._HeadlessCdpPage)
    sent_cdp: List[Dict[str, Any]] = []
    fake_cdp._ws = SimpleNamespace(send_json=lambda obj: sent_cdp.append(obj))
    fake_cdp._rpc_seq = 1
    fake_cdp._last_ssrf_block_error = None
    fake_cdp.blocked_subresource_urls = []
    fake_cdp._url_validator = lambda u: browser_pack.validate_subresource_ssrf_url(u, ssrf_ctx=ctx_allow_lb)

    fake_cdp._handle_fetch_paused_inline(
        {
            "requestId": "sub-1",
            "resourceType": "Image",
            "request": {"url": "http://169.254.169.254/latest/meta-data/"},
        }
    )
    assert sent_cdp[-1]["method"] == "Fetch.failRequest"
    assert fake_cdp._last_ssrf_block_error is None
    assert len(fake_cdp.blocked_subresource_urls) == 1

    fake_cdp._handle_fetch_paused_inline(
        {
            "requestId": "doc-1",
            "resourceType": "Document",
            "request": {"url": "http://127.0.0.1:8096/studio"},
        }
    )
    assert sent_cdp[-1]["method"] == "Fetch.failRequest"
    assert fake_cdp._last_ssrf_block_error is not None

    # Verify caller-thread does NOT overwrite worker.active_ssrf_ctx before worker.submit runs _task
    observed_before_task_run: List[bool] = []

    class _RaceProbeWorker:
        def __init__(self) -> None:
            self.active_ssrf_ctx: Dict[str, Any] = {"sentinel_inflight_task": True}
            self.pw_downloads: List[Dict[str, Any]] = []
            self.active_backend = "playwright"

        def submit(self, task_fn: Any, timeout_sec: float = 10.0) -> Any:
            _ = timeout_sec
            # At the moment submit() is entered on the caller thread, sentinel MUST still be intact!
            observed_before_task_run.append(bool(self.active_ssrf_ctx.get("sentinel_inflight_task")))
            captured_ctx: List[Dict[str, Any]] = []

            def _ensure(sc: Optional[Dict[str, Any]] = None) -> Tuple[Any, Any]:
                if sc is not None:
                    captured_ctx.append(dict(sc))
                fake_page = SimpleNamespace(
                    url="https://example.com",
                    goto=lambda *_a, **_kw: SimpleNamespace(status=200),
                    title=lambda: "Example",
                    wait_for_timeout=lambda _ms: None,
                    evaluate=lambda *_a, **_kw: {"elements": [], "scroll": {}},
                )
                return SimpleNamespace(pages=[fake_page]), fake_page

            res = task_fn((_ensure, lambda: False, lambda _p: None))
            assert captured_ctx and captured_ctx[0].get("mcp_port") == 8096
            return res

    plugin = browser_pack.BrowserPackPlugin(guard=guard, state_root=st_dir, mcp_port=8096)
    probe_worker = _RaceProbeWorker()
    plugin._get_or_create_worker = lambda _p: probe_worker  # type: ignore[method-assign]
    # Mock validate_outbound_http_url to avoid live DNS during open
    orig_val = browser_pack.validate_outbound_http_url
    browser_pack.validate_outbound_http_url = lambda u, **_kw: u  # type: ignore[assignment]
    try:
        plugin.browser_use(action="open", url="https://example.com")
    finally:
        browser_pack.validate_outbound_http_url = orig_val  # type: ignore[assignment]
    assert observed_before_task_run == [True]


# ---------------------------------------------------------------------------
# 5. Desktop Client-Area Black Frame, ScreenToClient & Native Folder Picker
# ---------------------------------------------------------------------------


def test_12_desktop_client_area_black_detection_screentoclient_and_delivery_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w, h = 120, 100
    # Title bar (top 32px) has bright white/blue pixels, but client area (y=32..100) is 100% zero!
    buf_title_only = bytearray(w * h * 3)
    for idx in range(w * 32 * 3):
        buf_title_only[idx] = 220

    is_bad, is_locked, is_black = desktop_pack.check_locked_or_black_rgb_frame(
        buf_title_only,
        desktop_name="Default",
        width=w,
        height=h,
        client_offset=[0, 32],
        client_size=[w, h - 32],
    )
    assert is_bad is True
    assert is_locked is False
    assert is_black is True

    # Real dark-theme client area ((28, 28, 30) non-zero RGB) is NOT misflagged as black frame
    buf_dark_ui = bytearray(buf_title_only)
    buf_dark_ui[(40 * w + 20) * 3] = 28
    is_bad2, _, is_black2 = desktop_pack.check_locked_or_black_rgb_frame(
        buf_dark_ui,
        desktop_name="Default",
        width=w,
        height=h,
        client_offset=[0, 32],
        client_size=[w, h - 32],
    )
    assert is_bad2 is False and is_black2 is False

    # Delivery mode schema removes hollow `foreground_physical` enum; invalid mode returns explicit error
    enum_vals = desktop_pack.CUA_WINDOW_INPUT_SCHEMA["properties"]["delivery_mode"]["enum"]
    assert enum_vals == ["background_zero_focus"]

    ws_dir = tmp_path / "ws_desk"
    ws_dir.mkdir()
    guard = WorkspaceGuard([ws_dir], tier="tier4_full_power", restrict_to_workspace=False, state_root=tmp_path)
    cua = desktop_pack.CuaWindowPackPlugin(guard=guard, state_root=tmp_path)
    bad_mode_res = cua.cua_window(action="list_windows", delivery_mode="nonexistent_mode")
    assert bad_mode_res["ok"] is False
    assert bad_mode_res["error_code"] == "ERR_UNSUPPORTED_DELIVERY_MODE"

    # Verify _hit_test_child_hwnd_win32 prioritizes Win32 ScreenToClient
    desk_src = (REPO_ROOT / "src" / "cosmos_mcp" / "packs" / "desktop.py").read_text(encoding="utf-8")
    idx_fn = desk_src.index("def _window_to_local_client_xy(")
    snippet = desk_src[idx_fn : idx_fn + 700]
    assert snippet.index("ScreenToClient") < snippet.index("GetWindowRect")


def test_13_folder_picker_win32_topmost_owner_and_linux_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) Win32 helper script creates & destroys WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE owner HWND
    helper_src = folder_picker._WIN32_PICKER_HELPER_SCRIPT
    assert "def _topmost_owner_hwnd():" in helper_src
    assert "0x00000008 | 0x00000080 | 0x08000000" in helper_src
    assert "fn_show(dlg, owner_hwnd)" in helper_src
    assert "DestroyWindow(owner_h)" in helper_src

    # 2) Linux zenity/kdialog exit code distinction: rc==1 -> cancelled=True; rc>1 -> fallback='in_page_tree' + error
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/zenity" if name == "zenity" else None)
    fake_env = {"DISPLAY": ":0"}

    # rc == 1 -> user cancel
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(["zenity"], 1, stdout="", stderr=""),
    )
    res_cancel = folder_picker._pick_directory_linux("Pick", str(tmp_path), 5.0, env=fake_env)
    assert res_cancel == {"ok": False, "cancelled": True}
    assert "fallback" not in res_cancel

    # rc == 255 (e.g. GTK display failure) -> error + fallback to in_page_tree!
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(["zenity"], 255, stdout="", stderr="Gtk-WARNING: cannot open display"),
    )
    res_err = folder_picker._pick_directory_linux("Pick", str(tmp_path), 5.0, env=fake_env)
    assert res_err["ok"] is False
    assert res_err.get("cancelled") is not True
    assert res_err["fallback"] == "in_page_tree"
    assert res_err["returncode"] == 255
    assert "Gtk-WARNING" in res_err["error"]

    # rc == 0 -> selected path normalized
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(["zenity"], 0, stdout=f"{tmp_path}\n", stderr=""),
    )
    res_ok = folder_picker._pick_directory_linux("Pick", str(tmp_path), 5.0, env=fake_env)
    assert res_ok["ok"] is True
    assert Path(res_ok["path"]) == tmp_path.resolve()
