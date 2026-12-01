"""Holistic M1 lifecycle, anti-PID-reuse, single-source config & graceful worker drain contract suite."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List
import urllib.error
import urllib.request

import pytest

from cosmos_mcp.core import config as cfg_mod
from cosmos_mcp.core.fs_tx import atomic_write_json, atomic_write_text
from cosmos_mcp.core.proc import (
    CREATE_NO_WINDOW,
    get_process_create_token,
    is_raw_pid_alive,
    resolve_console_python,
)
from cosmos_mcp.launcher import cli, daemon, tray


def _popen_flags() -> int:
    return CREATE_NO_WINDOW if sys.platform == "win32" else 0


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_req1_register_active_pid_records_create_token_and_sweeps_dead_zombies(tmp_path: Path) -> None:
    st_root = tmp_path / "state_req1"
    active_dir = st_root / "state" / "active_pids"
    active_dir.mkdir(parents=True, exist_ok=True)

    # 1) Dead PID zombie record + PID-reuse mismatched token record
    dead_file = active_dir / "999991.json"
    atomic_write_json(dead_file, {"pid": 999991, "tool_prefix": "pc", "port": 18096})

    reused_file = active_dir / "999992.json"
    atomic_write_json(
        reused_file,
        {
            "pid": os.getpid(),  # alive PID, but mismatched create_token (simulates OS PID reuse)
            "create_token": "win32_ct:1:999992",
            "tool_prefix": "pc",
            "port": 18096,
        },
    )

    ws_dir = tmp_path / "ws"
    ws_dir.mkdir()
    pid_file = cfg_mod.register_active_server_pid(
        st_root,
        "http",
        eff_prefix="pc",
        port=18096,
        workspace_roots=[ws_dir],
    )
    assert pid_file.is_file()
    assert not dead_file.exists(), "Dead zombie active_pid JSON must be swept on registration"
    assert not reused_file.exists(), "Mismatched create_token zombie JSON must be swept on registration"

    rec = json.loads(pid_file.read_text(encoding="utf-8-sig"))
    assert rec["pid"] == os.getpid()
    assert rec["create_token"] == get_process_create_token(os.getpid())
    assert rec["create_token"]
    assert rec["exe_name"] == Path(sys.executable).name


def test_req1_stop_daemon_and_reclaim_protect_reused_pids_and_legacy_non_cosmos_python(tmp_path: Path) -> None:
    st_root = tmp_path / "state_pid_guard"
    active_dir = st_root / "state" / "active_pids"
    active_dir.mkdir(parents=True, exist_ok=True)
    py_con = resolve_console_python(sys.executable)

    # Spawn an innocent non-cosmos Python process (simulating an unrelated user script reusing an old PID)
    innocent_proc = subprocess.Popen(
        [py_con, "-B", "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=_popen_flags(),
    )
    cosmos_legacy_proc = subprocess.Popen(
        [py_con, "-B", "-c", "import time; _tag='cosmos_mcp_legacy_worker'; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=_popen_flags(),
    )
    try:
        assert is_raw_pid_alive(innocent_proc.pid)
        assert is_raw_pid_alive(cosmos_legacy_proc.pid)

        # Case A: Mismatched `create_token` on innocent_proc -> MUST NOT terminate innocent_proc!
        pf_mismatch = active_dir / f"{innocent_proc.pid}.json"
        atomic_write_json(
            pf_mismatch,
            {
                "pid": innocent_proc.pid,
                "create_token": "STALE_CREATION_TOKEN_FROM_YESTERDAY",
                "exe_name": Path(py_con).name,
                "tool_prefix": "pc",
                "port": 18991,
            },
        )
        res_a = daemon.stop_daemon(st_root, prefix="pc", timeout_sec=1.0)
        assert res_a["ok"] is True
        assert innocent_proc.pid not in res_a["terminated_pids"]
        assert innocent_proc.pid in res_a["skipped_reused_pids"]
        assert not pf_mismatch.exists()
        assert is_raw_pid_alive(innocent_proc.pid), "PID-reused process with mismatched token must NEVER be killed"

        # Case B: Legacy record WITHOUT `create_token` pointing to non-cosmos Python -> MUST NOT terminate!
        pf_legacy_innocent = active_dir / f"{innocent_proc.pid}.json"
        atomic_write_json(
            pf_legacy_innocent,
            {
                "pid": innocent_proc.pid,
                "tool_prefix": "pc",
                "port": 18991,
            },
        )
        res_b = daemon.stop_daemon(st_root, prefix="pc", timeout_sec=1.0)
        assert innocent_proc.pid not in res_b["terminated_pids"]
        assert not pf_legacy_innocent.exists()
        assert is_raw_pid_alive(innocent_proc.pid), "Legacy tokenless record must NOT kill non-cosmos_mcp Python"

        # Also verify `_reclaim_stale_python_port_holder` refuses to kill innocent_proc from stale active_pids JSON
        held_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        held_sock.bind(("127.0.0.1", 0))
        held_sock.listen(1)
        held_port = int(held_sock.getsockname()[1])
        try:
            pf_reclaim_innocent = active_dir / f"{innocent_proc.pid}.json"
            atomic_write_json(
                pf_reclaim_innocent,
                {"pid": innocent_proc.pid, "port": held_port, "tool_prefix": "pc"},
            )
            sup = daemon.StandaloneSupervisorLoop(
                state_root=st_root,
                runtime_python=py_con,
                port=held_port,
                mode="local",
                no_tray=True,
            )
            reclaimed = sup._reclaim_stale_python_port_holder()
            assert innocent_proc.pid not in reclaimed
            assert not pf_reclaim_innocent.exists()
            assert is_raw_pid_alive(innocent_proc.pid)
        finally:
            held_sock.close()

        # Case C: Legacy record WITHOUT `create_token` whose cmdline DOES contain `cosmos_mcp` -> terminated!
        pf_legacy_cosmos = active_dir / f"{cosmos_legacy_proc.pid}.json"
        atomic_write_json(
            pf_legacy_cosmos,
            {"pid": cosmos_legacy_proc.pid, "tool_prefix": "pc", "port": 18992},
        )
        res_c = daemon.stop_daemon(st_root, prefix="pc", timeout_sec=1.0)
        assert cosmos_legacy_proc.pid in res_c["terminated_pids"]
        assert not pf_legacy_cosmos.exists()
        cosmos_legacy_proc.wait(timeout=3.0)
        assert not is_raw_pid_alive(cosmos_legacy_proc.pid)
    finally:
        for p in (innocent_proc, cosmos_legacy_proc):
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3.0)


def test_req1_non_windows_port_holder_ss_and_proc_net_tcp_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) `ss -H -lptn` parser
    ss_sample = (
        'LISTEN 0 128 127.0.0.1:8096 0.0.0.0:* users:(("python3",pid=4242,fd=7))\n'
        'LISTEN 0 128 127.0.0.1:9000 0.0.0.0:* users:(("node",pid=5151,fd=9))\n'
        'LISTEN 0 128 [::1]:8096 [::]:* users:(("python3",pid=4242,fd=8),("python3",pid=4343,fd=8))\n'
    )
    assert daemon._parse_ss_listening_pids(ss_sample, 8096) == [4242, 4343]
    assert daemon._parse_ss_listening_pids(ss_sample, 9000) == [5151]
    assert daemon._parse_ss_listening_pids(ss_sample, 9999) == []

    # 2) Pure-stdlib `/proc/net/tcp` (`0x1FA0` == 8096, state `0A` == TCP_LISTEN) + `/proc/<pid>/fd` fallback
    proc_tcp_sample = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:1FA0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 887766 1 0000000000000000 100 0 0 10 0\n"
        "   1: 0100007F:1FA0 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 887767 1 0000000000000000 20 4 30 10 -1\n"
    )
    inodes = daemon._parse_proc_net_tcp_listening_inodes([proc_tcp_sample], 8096)
    assert inodes == {"887766"}

    fake_proc = tmp_path / "fake_proc"
    (fake_proc / "6789" / "fd").mkdir(parents=True)
    (fake_proc / "6789" / "fd" / "3").write_text("", encoding="utf-8")
    (fake_proc / "1111" / "fd").mkdir(parents=True)
    (fake_proc / "1111" / "fd" / "4").write_text("", encoding="utf-8")

    def _fake_readlink(p: str | os.PathLike[str]) -> str:
        s = str(p).replace("\\", "/")
        if s.endswith("/6789/fd/3"):
            return "socket:[887766]"
        return "socket:[123456]"

    monkeypatch.setattr(os, "readlink", _fake_readlink)
    assert daemon._find_pids_by_socket_inodes(inodes, proc_root=fake_proc) == [6789]


def test_req2_cloudflare_api_control_domain_scrubbed_and_monotonic_policy_revision_sync(tmp_path: Path) -> None:
    st_root = tmp_path / "state_cfg"
    ws_dir = tmp_path / "ws_cfg"
    ws_dir.mkdir(parents=True)
    (st_root / "config").mkdir(parents=True)
    (st_root / "state").mkdir(parents=True)

    # Simulate real historical defect: config/service.json at rev=63 with api.trycloudflare.com pollution,
    # while root config.json has drifted ahead to rev=72!
    svc_cfg_p = st_root / "config" / "service.json"
    root_cfg_p = st_root / "config.json"
    state_svc_p = st_root / "state" / "service.json"

    atomic_write_json(
        svc_cfg_p,
        {
            "port": 18096,
            "permission_tier": "tier3_workspace_dev",
            "workspace": str(ws_dir),
            "workspace_roots": [str(ws_dir)],
            "previous_public_bases": [
                "https://api.trycloudflare.com",
                "https://api.trycloudflare.com/",
                "https://api.cloudflare.com",
                "https://valid-edge-01.trycloudflare.com/",
            ],
            "policy_revision": 63,
        },
    )
    atomic_write_json(
        root_cfg_p,
        {
            "port": 18096,
            "permission_tier": "tier3_workspace_dev",
            "previous_public_bases": ["https://api.trycloudflare.com"],
            "policy_revision": 72,
        },
    )
    atomic_write_json(state_svc_p, {"policy_revision": 60})

    loaded = cfg_mod.load_config(st_root, prefix="pc")
    assert loaded["previous_public_bases"] == ["https://valid-edge-01.trycloudflare.com"]

    saved = cfg_mod.save_config(st_root, {"keep_awake": False}, prefix="pc")
    assert saved["policy_revision"] == 73
    assert saved["previous_public_bases"] == ["https://valid-edge-01.trycloudflare.com"]

    svc_disk = json.loads(svc_cfg_p.read_text(encoding="utf-8-sig"))
    root_disk = json.loads(root_cfg_p.read_text(encoding="utf-8-sig"))
    state_disk = json.loads(state_svc_p.read_text(encoding="utf-8-sig"))
    assert svc_disk["policy_revision"] == root_disk["policy_revision"] == state_disk["policy_revision"] == 73
    assert "https://api.trycloudflare.com" not in root_disk.get("previous_public_bases", [])

    # Verify LiveRuntimePolicy.persist_changes & tray toggle also preserve monotonic sync
    pol = cfg_mod.LiveRuntimePolicy(state_root=st_root, cfg_path=svc_cfg_p, eff_prefix="pc")
    pol.persist_changes(keep_awake=True)
    assert json.loads(svc_cfg_p.read_text(encoding="utf-8-sig"))["policy_revision"] == 74
    assert json.loads(root_cfg_p.read_text(encoding="utf-8-sig"))["policy_revision"] == 74

    tray_res = tray.apply_tray_permission_toggle(st_root, prefix="pc")
    assert tray_res["policy_revision"] == 75
    assert json.loads(svc_cfg_p.read_text(encoding="utf-8-sig"))["policy_revision"] == 75
    assert json.loads(root_cfg_p.read_text(encoding="utf-8-sig"))["policy_revision"] == 75


def test_req2_get_daemon_status_and_cli_status_detect_stale_crash_or_reboot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(daemon, "probe_local_healthz", lambda *a, **kw: None)
    st_root = tmp_path / "state_stale_daemon"
    ws_dir = tmp_path / "ws_stale"
    ws_dir.mkdir(parents=True)
    cli.ensure_standalone_state(st_root, port=_pick_free_port(), workspace_roots=[str(ws_dir)])

    d_path = daemon.daemon_status_path(st_root, "pc")
    atomic_write_json(
        d_path,
        {
            "status": "running",
            "port": _pick_free_port(),
            "supervisor_pid": 999993,
            "supervisor_create_token": "win32_ct:12345:999993",
            "tunnel_ready": True,
            "any_gateway_ready": True,
        },
    )

    st_now = daemon.get_daemon_status(st_root, "pc", heal_disk=True)
    assert st_now["status"] == "stopped"
    assert st_now["stale_after_crash_or_reboot"] is True
    assert st_now["tunnel_ready"] is False

    # Disk state was healed to `stopped`
    healed_on_disk = json.loads(d_path.read_text(encoding="utf-8-sig"))
    assert healed_on_disk["status"] == "stopped"
    assert healed_on_disk["stale_after_crash_or_reboot"] is True

    # Re-plant stale `running` and verify `cli status --json` never lies `running`
    atomic_write_json(
        d_path,
        {
            "status": "running",
            "port": _pick_free_port(),
            "supervisor_pid": os.getpid(),
            "supervisor_create_token": "MISMATCHED_REBOOT_TOKEN",
        },
    )
    capsys.readouterr()
    rc = cli.main(["status", "--state-dir", str(st_root), "--json"])
    assert rc == 0
    cli_doc = json.loads(capsys.readouterr().out)
    assert cli_doc["online"] is False
    assert cli_doc["status"] == "stopped"
    assert cli_doc["stale_after_crash_or_reboot"] is True


def test_req5_worker_graceful_drain_completes_inflight_without_terminate_and_timeout_fallback(
    tmp_path: Path,
) -> None:
    st_root = tmp_path / "state_drain"
    ws_dir = tmp_path / "ws_drain"
    ws_dir.mkdir(parents=True)
    port = _pick_free_port()
    py_con = resolve_console_python(sys.executable)
    repo_src = str(Path(__file__).resolve().parents[1] / "src")

    # Launch a real uvicorn worker hosting `create_standalone_app` + a `/slow_test_op` endpoint
    worker_code = (
        "import asyncio, sys\n"
        f"sys.path.insert(0, {repo_src!r})\n"
        "import uvicorn\n"
        "from starlette.responses import JSONResponse\n"
        "from starlette.routing import Route\n"
        "from cosmos_mcp.launcher.app import create_standalone_app\n"
        f"app = create_standalone_app(state_dir={str(st_root)!r}, port={port}, workspace={str(ws_dir)!r}, tunnel_mode='local')\n"
        "async def _slow_op(request):\n"
        "    await asyncio.sleep(0.65)\n"
        "    return JSONResponse({'ok': True, 'completed_inflight': True})\n"
        "app.router.routes.insert(0, Route('/slow_test_op', endpoint=_slow_op, methods=['GET']))\n"
        f"cfg = uvicorn.Config(app, host='127.0.0.1', port={port}, access_log=False, log_level='warning')\n"
        "srv = uvicorn.Server(cfg)\n"
        "app.state.drain_controller.uvicorn_server = srv\n"
        "srv.run()\n"
    )
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["COSMOS_NO_TRAY"] = "1"

    proc = subprocess.Popen(
        [py_con, "-B", "-c", worker_code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
        creationflags=_popen_flags(),
    )
    try:
        # Wait for worker `/healthz` ready
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            if daemon.probe_local_healthz(port, timeout_sec=1.0) is not None:
                ready = True
                break
            time.sleep(0.1)
        assert ready, "Worker failed to come online for drain test"

        sup = daemon.StandaloneSupervisorLoop(
            state_root=st_root,
            runtime_python=py_con,
            port=port,
            mode="local",
            no_tray=True,
        )
        sup._server_proc = proc
        sup._server_create_token = get_process_create_token(proc.pid)

        terminate_calls: List[str] = []
        orig_terminate = proc.terminate
        proc.terminate = lambda: (terminate_calls.append("terminate"), orig_terminate())  # type: ignore[method-assign]

        inflight_results: Dict[str, Any] = {}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def _fire_inflight() -> None:
            try:
                with opener.open(f"http://127.0.0.1:{port}/slow_test_op", timeout=6.0) as r:
                    inflight_results["status"] = r.status
                    inflight_results["body"] = json.loads(r.read().decode("utf-8"))
            except Exception as exc:
                inflight_results["error"] = repr(exc)

        th = threading.Thread(target=_fire_inflight, daemon=True)
        th.start()
        time.sleep(0.15)  # Ensure `/slow_test_op` is actively in-flight inside worker

        # Probe a second request right after drain flag is written (in parallel with `_terminate_current_server_child`)
        rejected_codes: List[int] = []
        drain_flag_p = daemon.worker_drain_flag_path(st_root, proc.pid)

        def _probe_during_drain() -> None:
            wait_dl = time.monotonic() + 1.5
            while time.monotonic() < wait_dl and not drain_flag_p.exists():
                time.sleep(0.015)
            for _ in range(8):
                if proc.poll() is not None:
                    break
                try:
                    with opener.open(f"http://127.0.0.1:{port}/healthz", timeout=1.0) as r2:
                        code = int(r2.status)
                        rejected_codes.append(code)
                except urllib.error.HTTPError as he:
                    code = int(he.code)
                    rejected_codes.append(code)
                    if code == 503:
                        break
                except Exception:
                    break
                time.sleep(0.04)

        th_probe = threading.Thread(target=_probe_during_drain, daemon=True)
        th_probe.start()

        drained_cleanly = sup._terminate_current_server_child(graceful_drain_sec=6.0)
        th.join(timeout=6.0)
        th_probe.join(timeout=2.0)

        assert inflight_results.get("status") == 200, f"In-flight request dropped: {inflight_results}"
        assert inflight_results["body"]["completed_inflight"] is True
        assert drained_cleanly is True, "Worker should exit cleanly after draining without TerminateProcess"
        assert terminate_calls == [], "TerminateProcess must NOT be called when worker drains within budget"
        if rejected_codes:
            assert 503 in rejected_codes
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3.0)

    # Part B: Hung worker ignoring drain -> falls back to `terminate()` after timeout
    hung_proc = subprocess.Popen(
        [py_con, "-B", "-c", "import time; time.sleep(30)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=_popen_flags(),
    )
    try:
        sup2 = daemon.StandaloneSupervisorLoop(
            state_root=st_root,
            runtime_python=py_con,
            port=_pick_free_port(),
            mode="local",
            no_tray=True,
        )
        sup2._server_proc = hung_proc
        sup2._server_create_token = get_process_create_token(hung_proc.pid)
        drained_hung = sup2._terminate_current_server_child(graceful_drain_sec=0.25)
        assert drained_hung is False
        assert hung_proc.poll() is not None
    finally:
        if hung_proc.poll() is None:
            hung_proc.kill()
            hung_proc.wait(timeout=3.0)
