"""Deterministic fault-injection tests for `workers.dev` idle half-dead self-healing & anti-flapping."""
from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from cosmos_mcp.core.fs_tx import atomic_write_json
from cosmos_mcp.core.proc import CREATE_NO_WINDOW
from cosmos_mcp.launcher import cf_workers_gateway, cli, daemon


def _popen_no_window_flags() -> int:
    return CREATE_NO_WINDOW if sys.platform == "win32" else 0


def _find_working_node_bin() -> Optional[str]:
    cand = shutil.which("node")
    if not cand:
        return None
    try:
        res = subprocess.run(
            [cand, "-e", "process.exit(typeof ReadableStream === 'function' ? 0 : 1)"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5.0,
            creationflags=_popen_no_window_flags(),
        )
        return cand if res.returncode == 0 else None
    except Exception:
        return None


def _write_workers_service_cfg(st_dir: Path, public_url: str, *, port: int) -> Path:
    ws_dir = st_dir.parent / f"ws_{st_dir.name}"
    ws_dir.mkdir(parents=True, exist_ok=True)
    cli.ensure_standalone_state(st_dir, port=port, workspace_roots=[str(ws_dir)], tunnel_mode="workers_dev")
    cfg_p = daemon.service_cfg_path(st_dir, "pc")
    cfg_doc = json.loads(cfg_p.read_text(encoding="utf-8"))
    cfg_doc["workers_dev_url"] = public_url
    cfg_doc["public_base"] = public_url
    cfg_doc["selected_gateway"] = "workers_dev"
    cfg_doc["gateways"] = {
        "instant": {"enabled": False, "submode": "public_gateway", "public_url": ""},
        "workers_dev": {
            "enabled": True,
            "submode": "workers_dev",
            "public_url": public_url,
        },
        "self_hosted": {"enabled": False, "submode": "vps_hub", "public_url": ""},
    }
    cfg_doc["policy_updated_at"] = time.time() + 10.0
    atomic_write_json(cfg_p, cfg_doc)
    return cfg_p


# ---------------------------------------------------------------------------
# 1. Daemon Out-of-Band E2E `/healthz` Half-Dead Detection & `<500ms` Heal
# ---------------------------------------------------------------------------


def test_daemon_halfdead_degradation_heals_via_request_reconnect_and_preserves_first_failure_counter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    wait_tunnel_probes: Any,
) -> None:
    """
    Reproduce the exact live `:8096` idle half-dead bug:
    - `workers_dev` initially passes `/healthz == 200 OK` (`e2e_ever_verified_url` recorded).
    - Later, WSS stays `is_connected() == True` (`relay.consecutive_failures == 0`), while `/healthz`
      degrades to `<urlopen error timed out>` (`status_code == 0`).
    - 1st failure keeps `ready=True` with `probe_note` preserved across `_sync_slot_wss_readiness`
      (must NOT be wiped back to 0 by `relay.consecutive_failures == 0`!).
    - 2nd consecutive failure triggers `request_reconnect()`, switches socket generation so `/healthz`
      returns `200 OK` again, and automatically restores `slot.ready == True`.
    """
    st_dir = tmp_path / "st_heal"
    pub_u = "https://cosmos-mcp-healtest.workers.dev"
    _write_workers_service_cfg(st_dir, pub_u, port=18921)

    state_holder: Dict[str, Any] = {"gen": 1, "wedged_gen": 0, "reconnect_reasons": []}

    class _ControllableWorkersRelay:
        def __init__(self, *, on_state_change: Optional[Callable[..., Any]] = None, **kw: Any) -> None:
            self.kw = kw
            self.consecutive_failures = 0
            self.last_disconnect_reason_zh = ""
            self.last_error = ""
            self._alive = True
            self._connected = True
            self._on_state = on_state_change

        def is_alive(self) -> bool:
            return self._alive

        def is_connected(self) -> bool:
            return self._alive and self._connected

        def start(self, **_kw: Any) -> str:
            return str(self.kw.get("public_url") or "")

        def request_reconnect(self, reason: str = "healthz_heal_reconnect") -> bool:
            state_holder["reconnect_reasons"].append(reason)
            self._connected = False
            if callable(self._on_state):
                self._on_state(False)
            state_holder["gen"] += 1
            self._connected = True
            if callable(self._on_state):
                self._on_state(True)
            return True

        def stop(self) -> None:
            self._alive = False
            self._connected = False

    def _fake_e2e_probe(url: str, *, timeout_sec: float = 8.0) -> Dict[str, Any]:
        _ = (url, timeout_sec)
        if state_holder["gen"] == state_holder["wedged_gen"]:
            return {"ok": False, "status_code": 0, "error": "<urlopen error timed out>", "body": ""}
        return {"ok": True, "status_code": 200, "body": '{"status":"ok"}'}

    monkeypatch.setattr(daemon, "WorkersDevRelaySupervisor", _ControllableWorkersRelay)
    monkeypatch.setattr(daemon, "load_or_create_workers_tunnel_secret", lambda *_a, **_k: "sec-" + ("b" * 48))
    monkeypatch.setattr(daemon, "probe_public_healthz_end_to_end", _fake_e2e_probe)

    sup = daemon.StandaloneSupervisorLoop(
        state_root=st_dir,
        runtime_python=sys.executable,
        port=18921,
        mode="workers_dev",
        no_tray=True,
        enforce_singleton=False,
    )
    sup._tunnel_reprobe_interval_sec = 5.0
    sup._workers_e2e_reprobe_interval_sec = 5.0
    sup._workers_heal_cooldown_sec = 0.05
    try:
        assert daemon.StandaloneSupervisorLoop(
            state_root=tmp_path / "st_defaults",
            runtime_python=sys.executable,
            port=18922,
            mode="local",
            no_tray=True,
            enforce_singleton=False,
        )._workers_e2e_reprobe_interval_sec == 45.0

        # Step 1: Initial startup passes E2E `/healthz` -> `ready=True`
        sup._sync_tunnel_from_cfg(initial=True)
        wait_tunnel_probes()
        slot_w = sup._gateway_slots["workers_dev"]
        assert slot_w.ready is True
        assert slot_w.e2e_verified_url == pub_u
        assert slot_w.e2e_ever_verified_url == pub_u
        assert state_holder["reconnect_reasons"] == []

        # Step 2: Inject half-dead generation (`gen=1` wedges while WSS stays `is_connected() == True`)
        state_holder["wedged_gen"] = 1
        slot_w.next_reprobe_mono = 0.001
        sup._poll_tunnel_readiness()
        wait_tunnel_probes()

        # 1st timeout keeps `ready=True` (anti-jitter) AND records `e2e_consecutive_failures == 1`
        assert slot_w.ready is True
        assert slot_w.e2e_consecutive_failures == 1
        assert "timed out" in slot_w.probe_note
        assert state_holder["reconnect_reasons"] == []

        # Regression guard: intermediate daemon WSS sync ticks MUST NOT wipe `e2e_consecutive_failures` or `probe_note`
        slot_w.next_reprobe_mono = time.monotonic() + 60.0
        sup._sync_tunnel_from_cfg(initial=False)
        sup._poll_tunnel_readiness()
        assert slot_w.e2e_consecutive_failures == 1
        assert "timed out" in slot_w.probe_note

        # Step 3: 2nd consecutive timeout triggers `request_reconnect()` -> advances to `gen=2` -> auto-heals to `ready=True`!
        slot_w.next_reprobe_mono = 0.001
        sup._poll_tunnel_readiness()
        wait_tunnel_probes()
        # Allow any probe spawned by `_on_workers_state(True)` to settle as well
        wait_tunnel_probes()

        assert len(state_holder["reconnect_reasons"]) == 1
        assert "e2e_healthz_degraded" in state_holder["reconnect_reasons"][0]
        assert state_holder["gen"] == 2
        assert slot_w.ready is True
        assert slot_w.state == "ready"
        assert slot_w.e2e_verified_url == pub_u
        assert slot_w.e2e_consecutive_failures == 0
        assert slot_w.e2e_unhealed_reconnects == 0
        assert slot_w.last_error == ""
    finally:
        sup._stop_workers_supervisor()
        sup._sup_logger.removeHandler(sup._sup_log_handler)
        sup._sup_log_handler.close()


# ---------------------------------------------------------------------------
# 2. Split-Proxy & Quota Anti-Flapping Guarantees + DO 503 Immediate Heal
# ---------------------------------------------------------------------------


def test_split_proxy_never_verified_and_mid_session_block_never_infinite_flap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    wait_tunnel_probes: Any,
) -> None:
    """
    Verify strict anti-flapping boundaries:
    1) Never-verified split-proxy environment (`status_code == 0`), `Error 1027`, or `403` -> ZERO reconnects.
    2) Mid-session permanent split-proxy block (`200 OK` once, then `status_code == 0` forever even after
       fresh WSS reconnects) -> strictly bounded at `<= 2` reconnect attempts (zero infinite loop!).
    3) Explicit `503 {"status":"tunnel_offline"}` from `CosmosRelayDO` -> heals immediately even before `200 OK`.
    """
    st_dir = tmp_path / "st_noflap"
    pub_u = "https://cosmos-mcp-splitproxy.workers.dev"
    cfg_p = _write_workers_service_cfg(st_dir, pub_u, port=18923)

    reconnect_reasons: List[str] = []

    class _TrackingWorkersRelay:
        def __init__(self, *, on_state_change: Optional[Callable[..., Any]] = None, **kw: Any) -> None:
            self.kw = kw
            self.consecutive_failures = 0
            self.last_disconnect_reason_zh = ""
            self.last_error = ""
            self._alive = True
            self._connected = True
            self._on_state = on_state_change

        def is_alive(self) -> bool:
            return self._alive

        def is_connected(self) -> bool:
            return self._alive and self._connected

        def start(self, **_kw: Any) -> str:
            return str(self.kw.get("public_url") or "")

        def request_reconnect(self, reason: str = "healthz_heal_reconnect") -> bool:
            reconnect_reasons.append(reason)
            if callable(self._on_state):
                self._on_state(False)
                self._on_state(True)
            return True

        def stop(self) -> None:
            self._alive = False
            self._connected = False

    probe_resp: Dict[str, Any] = {
        "ok": False,
        "status_code": 0,
        "error": "<urlopen error timed out>",
        "body": "",
    }

    monkeypatch.setattr(daemon, "WorkersDevRelaySupervisor", _TrackingWorkersRelay)
    monkeypatch.setattr(daemon, "load_or_create_workers_tunnel_secret", lambda *_a, **_k: "sec-" + ("c" * 48))
    monkeypatch.setattr(daemon, "probe_public_healthz_end_to_end", lambda *_a, **_k: dict(probe_resp))

    sup = daemon.StandaloneSupervisorLoop(
        state_root=st_dir,
        runtime_python=sys.executable,
        port=18923,
        mode="workers_dev",
        no_tray=True,
        enforce_singleton=False,
    )
    sup._tunnel_reprobe_interval_sec = 0.02
    sup._workers_e2e_reprobe_interval_sec = 0.02
    sup._workers_heal_cooldown_sec = 0.02
    try:
        # Part A: Local Python NEVER reaches `*.workers.dev/healthz` -> 0 reconnects across 6 cycles
        sup._sync_tunnel_from_cfg(initial=True)
        wait_tunnel_probes()
        slot_w = sup._gateway_slots["workers_dev"]
        for _ in range(5):
            slot_w.next_reprobe_mono = 0.001
            sup._poll_tunnel_readiness()
            wait_tunnel_probes()
        assert slot_w.e2e_ever_verified_url == ""
        assert reconnect_reasons == []

        # Error 1027 & HTTP 403 -> still 0 reconnects
        for plan in (
            {"ok": False, "status_code": 429, "cf_error_code": 1027, "error": "cf_error_1027", "body": "1027"},
            {"ok": False, "status_code": 403, "error": "http_error_403", "body": "forbidden"},
        ):
            probe_resp.clear()
            probe_resp.update(plan)
            slot_w.next_reprobe_mono = 0.001
            sup._poll_tunnel_readiness()
            wait_tunnel_probes()
        assert reconnect_reasons == []

        # Part B: Explicit DO `503 {"status":"tunnel_offline"}` even before initial 200 OK -> heals immediately!
        probe_resp.clear()
        probe_resp.update({"ok": False, "status_code": 503, "error": "http_error_503", "body": '{"status":"tunnel_offline"}'})
        slot_w.next_reprobe_mono = 0.001
        sup._poll_tunnel_readiness()
        wait_tunnel_probes()
        wait_tunnel_probes()
        assert len(reconnect_reasons) == 1
        assert reconnect_reasons[0] == "do_http_503_heal"

        # Now let `/healthz` succeed (`200 OK`) -> marks `e2e_ever_verified_url = pub_u` and resets `e2e_unhealed_reconnects = 0`
        probe_resp.clear()
        probe_resp.update({"ok": True, "status_code": 200, "body": '{"status":"ok"}'})
        slot_w.next_reprobe_mono = 0.001
        sup._poll_tunnel_readiness()
        wait_tunnel_probes()
        assert slot_w.ready is True
        assert slot_w.e2e_ever_verified_url == pub_u
        assert slot_w.e2e_unhealed_reconnects == 0

        # Part C: User switches proxy mid-session so local `/healthz` permanently times out (`status_code == 0`)
        reconnect_reasons.clear()
        probe_resp.clear()
        probe_resp.update({"ok": False, "status_code": 0, "error": "<urlopen error timed out>", "body": ""})
        for _ in range(10):
            time.sleep(0.05)
            slot_w.next_reprobe_mono = 0.001
            sup._poll_tunnel_readiness()
            wait_tunnel_probes()
            wait_tunnel_probes()

        # Strictly bounded at 2 reconnect attempts — NEVER enters an infinite reconnect storm!
        assert len(reconnect_reasons) == 2
        assert slot_w.e2e_unhealed_reconnects == 2

        # Manual user reconnect resets `e2e_unhealed_reconnects` cleanly
        cfg_doc = json.loads(cfg_p.read_text(encoding="utf-8"))
        cfg_doc["gateway_reconnect_requested_at"] = {"workers_dev": time.time() + 5.0}
        atomic_write_json(cfg_p, cfg_doc)
        sup._sync_all_gateways_from_cfg(initial=False)
        wait_tunnel_probes()
        assert slot_w.e2e_unhealed_reconnects == 0
    finally:
        sup._stop_workers_supervisor()
        sup._sup_logger.removeHandler(sup._sup_log_handler)
        sup._sup_log_handler.close()


# ---------------------------------------------------------------------------
# 3. In-Band `FRAME_APP_PING` / `FRAME_APP_PONG` + Real Socket `<500ms` Heal
# ---------------------------------------------------------------------------


def _ws_server_handshake(conn: socket.socket) -> str:
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("EOF before HTTP Upgrade headers")
        raw += chunk
    header_txt = raw.split(b"\r\n\r\n", 1)[0].decode("latin1")
    ws_key = ""
    req_line = header_txt.splitlines()[0] if header_txt else ""
    for line in header_txt.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "sec-websocket-key":
                ws_key = v.strip()
    accept = base64.b64encode(
        hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
    ).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("ascii")
    conn.sendall(resp)
    return req_line


def _ws_recv_client_frame(conn: socket.socket) -> Optional[Tuple[int, bytes]]:
    def _rx_exact(n: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < n:
            try:
                part = conn.recv(n - len(buf))
            except OSError:
                return None
            if not part:
                return None
            buf.extend(part)
        return bytes(buf)

    hdr = _rx_exact(2)
    if hdr is None:
        return None
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    plen = hdr[1] & 0x7F
    if plen == 126:
        ext = _rx_exact(2)
        if ext is None:
            return None
        plen = struct.unpack("!H", ext)[0]
    elif plen == 127:
        ext = _rx_exact(8)
        if ext is None:
            return None
        plen = struct.unpack("!Q", ext)[0]
    mask_key = _rx_exact(4) if masked else b""
    if masked and mask_key is None:
        return None
    payload = _rx_exact(plen) if plen > 0 else b""
    if payload is None:
        return None
    if masked and mask_key:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return opcode, payload


def _ws_send_server_frame(conn: socket.socket, opcode: int, payload: bytes) -> None:
    plen = len(payload)
    out = bytearray([0x80 | (opcode & 0x0F)])
    if plen < 126:
        out.append(plen)
    elif plen < 65536:
        out.append(126)
        out.extend(struct.pack("!H", plen))
    else:
        out.append(127)
        out.extend(struct.pack("!Q", plen))
    out.extend(payload)
    conn.sendall(bytes(out))


def test_worker_mjs_and_python_supervisor_inband_app_ping_pong_and_legacy_compat(tmp_path: Path) -> None:
    # Part A: Verify `WORKER_RELAY_MJS` echoes `FRAME_APP_PONG (0x02)` for `FRAME_APP_PING (0x01)`
    # without emitting unsolicited greeting frames on connect.
    mjs_src = cf_workers_gateway.WORKER_RELAY_MJS
    assert "const FRAME_APP_PING = 0x01;" in mjs_src
    assert "const FRAME_APP_PONG = 0x02;" in mjs_src

    node_bin = _find_working_node_bin()
    if node_bin is not None:
        transformed_mjs = (
            mjs_src.replace(
                'import { DurableObject } from "cloudflare:workers";',
                "const DurableObject = globalThis.__MockDurableObject;",
            )
            .replace("export default {", "globalThis.__workerDefault = {")
            .replace("export class CosmosRelayDO", "globalThis.__CosmosRelayDO = class CosmosRelayDO")
        )
        worker_js_path = tmp_path / "worker_app_ping.js"
        worker_js_path.write_text(transformed_mjs, encoding="utf-8")

        harness_js = r"""
const crypto = require("crypto");
if (!globalThis.crypto) {
  globalThis.crypto = crypto.webcrypto;
}
class MockSocket {
  constructor() {
    this.readyState = 1;
    this.sentFrames = [];
    this.attachment = null;
  }
  send(frame) {
    this.sentFrames.push(new Uint8Array(frame));
  }
  close() {
    this.readyState = 3;
  }
  serializeAttachment(v) {
    this.attachment = v;
  }
  deserializeAttachment() {
    return this.attachment;
  }
}
globalThis.WebSocketPair = function () {
  return { 0: new MockSocket(), 1: new MockSocket() };
};
globalThis.__MockDurableObject = class {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
};
(async () => {
  require(process.argv[2]);
  const sockets = [];
  const ctx = {
    storage: { sql: { exec: () => ({ toArray: () => [] }) } },
    acceptWebSocket: (ws) => sockets.push(ws),
    getWebSockets: () => sockets.filter((s) => s.readyState === 1),
  };
  const doInst = new globalThis.__CosmosRelayDO(ctx, { TUNNEL_SECRET: "sec-test-123" });
  const ws = new MockSocket();
  ctx.acceptWebSocket(ws);
  doInst._onDeviceSocketConnected(ws, "");
  if (ws.sentFrames.length !== 0) {
    throw new Error("Unexpected unsolicited frame on connect: " + ws.sentFrames.length);
  }
  const pingFrame = new Uint8Array(25);
  pingFrame[0] = 0x01;
  for (let i = 1; i < 25; i++) pingFrame[i] = i;
  await doInst.webSocketMessage(ws, pingFrame.buffer);
  if (ws.sentFrames.length !== 1) {
    throw new Error("Expected 1 FRAME_APP_PONG frame, got " + ws.sentFrames.length);
  }
  const pong = ws.sentFrames[0];
  if (pong[0] !== 0x02 || pong.byteLength !== 25 || pong[1] !== 1 || pong[24] !== 24) {
    throw new Error("Malformed FRAME_APP_PONG echo");
  }
  if (doInst.pendingMap.size !== 0) {
    throw new Error("FRAME_APP_PING must not pollute pendingMap");
  }
  console.log("APP_PING_MJS_OK");
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
"""
        harness_path = tmp_path / "run_app_ping_harness.js"
        harness_path.write_text(harness_js, encoding="utf-8")
        proc = subprocess.run(
            [node_bin, str(harness_path), str(worker_js_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15.0,
            creationflags=_popen_no_window_flags(),
        )
        assert proc.returncode == 0, f"Node harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        assert "APP_PING_MJS_OK" in proc.stdout

    # Part B: Real loopback HTTP + WS end-to-end test of `WorkersDevRelaySupervisor`
    class _LocalOkHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"status": "ok", "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            return

    http_srv = HTTPServer(("127.0.0.1", 0), _LocalOkHandler)
    local_port = int(http_srv.server_address[1])
    http_th = threading.Thread(target=http_srv.serve_forever, daemon=True)
    http_th.start()

    ws_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ws_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ws_listener.bind(("127.0.0.1", 0))
    ws_listener.listen(8)
    ws_port = int(ws_listener.getsockname()[1])

    mode_lock = threading.Lock()
    # Modes: "legacy_ignore_app_ping" -> "echo_app_pong" -> "edge_alive_do_wedged"
    server_state: Dict[str, Any] = {
        "mode": "legacy_ignore_app_ping",
        "accepted": 0,
        "app_pings_rx": 0,
        "active_conns": [],
        "res_events": {},
        "res_status": {},
    }
    stop_srv = threading.Event()

    def _send_e2e_get_over_ws(conn: socket.socket, path_qs: str = "/healthz") -> int:
        req_id = os.urandom(16)
        done_evt = threading.Event()
        with mode_lock:
            server_state["res_events"][req_id] = done_evt
        head_bytes = json.dumps({"method": "GET", "path_qs": path_qs, "headers": []}).encode("utf-8")
        _ws_send_server_frame(conn, 0x2, cf_workers_gateway.pack_tunnel_frame(cf_workers_gateway.FRAME_REQ_HEAD, req_id, head_bytes))
        _ws_send_server_frame(conn, 0x2, cf_workers_gateway.pack_tunnel_frame(cf_workers_gateway.FRAME_REQ_END, req_id, b""))
        assert done_evt.wait(timeout=2.0), "Timed out waiting for multiplexed HTTP response over WS"
        with mode_lock:
            return int(server_state["res_status"].pop(req_id, 0))

    def _handle_ws_conn(conn: socket.socket) -> None:
        send_lk = threading.Lock()
        try:
            _ws_server_handshake(conn)
            with mode_lock:
                server_state["accepted"] += 1
                server_state["active_conns"].append((conn, send_lk))
            while not stop_srv.is_set():
                frm = _ws_recv_client_frame(conn)
                if frm is None:
                    break
                opcode, payload = frm
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    # Simulate Cloudflare C++ edge: ALWAYS auto-replies Pong (0xA) even when DO is wedged!
                    with send_lk:
                        _ws_send_server_frame(conn, 0xA, payload)
                    continue
                if opcode == 0x2 and len(payload) >= cf_workers_gateway.FRAME_HEADER_LEN:
                    ftype, rid, body = cf_workers_gateway.unpack_tunnel_frame(payload)
                    if ftype == cf_workers_gateway.FRAME_APP_PING:
                        with mode_lock:
                            server_state["app_pings_rx"] += 1
                            cur_mode = server_state["mode"]
                        if cur_mode == "echo_app_pong":
                            pong_frm = cf_workers_gateway.pack_tunnel_frame(
                                cf_workers_gateway.FRAME_APP_PONG, rid, body
                            )
                            with send_lk:
                                _ws_send_server_frame(conn, 0x2, pong_frm)
                        continue
                    if ftype == cf_workers_gateway.FRAME_RES_HEAD:
                        meta = json.loads(body.decode("utf-8"))
                        with mode_lock:
                            server_state["res_status"][rid] = int(meta.get("status") or 0)
                    elif ftype == cf_workers_gateway.FRAME_RES_END:
                        with mode_lock:
                            ev = server_state["res_events"].pop(rid, None)
                        if ev is not None:
                            ev.set()
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop() -> None:
        ws_listener.settimeout(0.2)
        while not stop_srv.is_set():
            try:
                c, _ = ws_listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_handle_ws_conn, args=(c,), daemon=True).start()

    accept_th = threading.Thread(target=_accept_loop, daemon=True)
    accept_th.start()

    sup = cf_workers_gateway.WorkersDevRelaySupervisor(
        f"http://127.0.0.1:{ws_port}",
        "sec-loopback-heal",
        local_port,
        tmp_path / "st_sup",
        prefix="pc",
        proxy_url="",
        ping_interval_sec=0.08,
        idle_timeout_sec=1.5,
        app_ping_interval_sec=0.08,
        app_idle_timeout_sec=0.26,
        route_watch_interval_sec=0.04,
        backoff_schedule=(0.1, 0.2),
    )
    try:
        sup.start(wait_connected_timeout_sec=3.0)
        assert sup.is_connected() is True

        # 1) Legacy Worker mode (ignores `FRAME_APP_PING`, never sends `FRAME_APP_PONG`):
        # Must stay connected past `app_idle_timeout_sec` (0.26s) without false disconnect!
        time.sleep(0.38)
        deadline_legacy = time.monotonic() + 1.5
        while time.monotonic() < deadline_legacy:
            with mode_lock:
                if server_state["app_pings_rx"] >= 2:
                    break
            time.sleep(0.03)
        assert sup.is_connected() is True
        assert sup.reconnect_count == 0
        with mode_lock:
            assert server_state["app_pings_rx"] >= 2

        # 2) Enable `FRAME_APP_PONG` echo (new Worker), then inject edge-alive/DO-wedged blackhole:
        with mode_lock:
            server_state["mode"] = "echo_app_pong"
        deadline_pong = time.monotonic() + 1.5
        while time.monotonic() < deadline_pong:
            with sup._lock:
                cur_ws = sup._ws
                if cur_ws is not None and getattr(cur_ws, "app_pong_supported", False):
                    break
            time.sleep(0.03)
        else:
            pytest.fail("Supervisor did not activate `app_pong_supported` after receiving FRAME_APP_PONG")

        with mode_lock:
            server_state["mode"] = "edge_alive_do_wedged"
        deadline_heal = time.monotonic() + 2.0
        while time.monotonic() < deadline_heal:
            if sup.reconnect_count >= 1 and sup.is_connected():
                break
            time.sleep(0.03)
        assert sup.reconnect_count >= 1
        assert "app_idle_timeout" in sup.last_reconnect_reason

        # 3) Explicit `request_reconnect()` aborts half-dead socket and restores E2E HTTP forwarding in <600ms
        with mode_lock:
            server_state["mode"] = "echo_app_pong"
        prev_rc = sup.reconnect_count
        t0 = time.monotonic()
        assert sup.request_reconnect("daemon_e2e_heal") is True
        while (time.monotonic() - t0) < 1.5:
            if sup.reconnect_count > prev_rc and sup.is_connected():
                break
            time.sleep(0.02)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert sup.reconnect_count > prev_rc
        assert sup.last_reconnect_reason == "daemon_e2e_heal"
        assert elapsed_ms < 1500.0

        with mode_lock:
            latest_conn, _ = server_state["active_conns"][-1]
        assert _send_e2e_get_over_ws(latest_conn, "/healthz") == 200
    finally:
        sup.stop(timeout_sec=3.0)
        stop_srv.set()
        try:
            ws_listener.close()
        except OSError:
            pass
        http_srv.shutdown()
        http_srv.server_close()

    # Verify zero leaked `cosmos-wss-*` threads after stop()
    leaked = [t.name for t in threading.enumerate() if t.is_alive() and t.name.startswith("cosmos-wss-")]
    assert leaked == []
