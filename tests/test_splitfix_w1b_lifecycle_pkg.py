"""Targeted regression suite for Wave-1 Split-Fix Lane B (`test_splitfix_w1b_lifecycle_pkg.py`).

Covers:
1. Windows worker graceful drain (`Connection: close`, Uvicorn keep-alive/shutdown bounds) & `app.py`/`daemon.py` lifecycle fixes:
   - `/u/{node_id}/_cosmos_node` WebSocket & HTTP guard route registration
   - `_collect_skills_snapshot` dynamic `policy.scan_host_global_skills` coupling (`auto_discover_host_roots=None`)
   - Single deduplicated `KillSignalWatchdog` thread across `create_standalone_app` + `create_protocol_app`
   - `run_stdio_mode` per-slot `auth_path` resolution & `shutdown_packs` + `sleep_inhibitor` cleanup
   - `daemon._apply_safe_state_proxy_env` loading `COSMOS_DEV_PROXY` from `<state_root>/.env` safely
2. Release packaging (`PRIVACY_EN.md`, `SECURITY_EN.md`), `pillow-heif>=0.18.0`, `pypdfium2>=5.0.0` floor,
   `sync_portable_app_src` `pyproject.toml` sync, `docs_degraded` `.venv` marker reuse, and `cli` `update --check` `.venv` + `enabled_packs`.
3. Cross-platform start/uninstall scripts (`probe_core_deps` fallback, `restart`/`reset-password` friendly aliases,
   `app_src` archive guard relaxation, `<state_root>/history` copy, `doctor --purge` scoped browser cache cleanup,
   `.env.example`, and `CosmosMCP_WindowsSandbox.wsb`).
4. `scripts/ci_preflight.py` diff-impacted selector expansion (no `[:6]` cap) & `.github/workflows/ci.yml` test filter precision.
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List
import xml.etree.ElementTree as ET

import pytest
from starlette.testclient import TestClient

try:
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from cosmos_mcp.core.config import LiveRuntimePolicy, ensure_initialized
from cosmos_mcp.core.proc import CREATE_NO_WINDOW
from cosmos_mcp.launcher import app as app_mod
from cosmos_mcp.launcher import bootstrap, cli, daemon, doctor

REPO_ROOT = Path(__file__).resolve().parents[1]
_POPEN_FLAGS = CREATE_NO_WINDOW if sys.platform == "win32" else 0


def _load_script_module(name: str, rel_path: str) -> Any:
    target = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_drain_connection_close_single_watchdog_skills_dynamic_and_u_cosmos_node(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Item 1 fixes in `daemon.py` and `app.py` (drain headers, single watchdog, dynamic skills, `/u/{id}/_cosmos_node`, `.env` proxy)."""
    # 1) `daemon._poke_local_worker_drain` sends `Connection: close` and closes response cleanly
    captured_headers: Dict[str, str] = {}
    closed_flags = {"resp": False, "fp": False, "sock": False}

    class _DummySock:
        def close(self) -> None:
            closed_flags["sock"] = True

    class _DummyRaw:
        def __init__(self) -> None:
            self._sock = _DummySock()

    class _DummyFp:
        def __init__(self) -> None:
            self.raw = _DummyRaw()

        def close(self) -> None:
            closed_flags["fp"] = True

    class _DummyResp:
        status = 200

        def __init__(self) -> None:
            self.fp = _DummyFp()

        def read(self) -> bytes:
            return b'{"ok":true}'

        def close(self) -> None:
            closed_flags["resp"] = True

    class _DummyOpener:
        def open(self, req: Any, timeout: float = 0.35) -> _DummyResp:
            _ = timeout
            for k, v in req.header_items():
                captured_headers[k.lower()] = v
            return _DummyResp()

    monkeypatch.setattr(daemon.urllib.request, "build_opener", lambda *_a, **_kw: _DummyOpener())
    st_daemon = tmp_path / "st_daemon"
    st_daemon.mkdir(parents=True)
    (st_daemon / ".env").write_text(
        "COSMOS_DEV_PROXY=http://127.0.0.1:17890\n"
        "COSMOS_PERMISSION_TIER=tier4_full_power\n"
        "COSMOS_WORKSPACE_ROOTS=C:/ShouldNeverLoad\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("COSMOS_DEV_PROXY", raising=False)
    monkeypatch.delenv("COSMOS_PERMISSION_TIER", raising=False)
    monkeypatch.delenv("COSMOS_WORKSPACE_ROOTS", raising=False)

    sup = daemon.StandaloneSupervisorLoop(
        state_root=st_daemon,
        runtime_python=sys.executable,
        port=18961,
        mode="local",
        no_tray=True,
    )
    assert os.environ.get("COSMOS_DEV_PROXY") == "http://127.0.0.1:17890"
    assert "COSMOS_PERMISSION_TIER" not in os.environ
    assert "COSMOS_WORKSPACE_ROOTS" not in os.environ

    # Explicit OS env must never be overridden by `<state_root>/.env`
    monkeypatch.setenv("COSMOS_DEV_PROXY", "http://127.0.0.1:27890")
    target_env: Dict[str, str] = {}
    daemon._apply_safe_state_proxy_env(st_daemon, target_env)
    assert target_env["COSMOS_DEV_PROXY"] == "http://127.0.0.1:27890"

    assert sup._poke_local_worker_drain(12345) is True
    assert captured_headers.get("connection") == "close"
    assert closed_flags == {"resp": True, "fp": True, "sock": True}

    # 2) `create_standalone_app`: single `KillSignalWatchdog`, `/_cosmos_internal/drain` `Connection: close`, `/u/{id}/_cosmos_node`, dynamic skills
    st_app = tmp_path / "st_app"
    ws_app = tmp_path / "ws_app"
    ws_app.mkdir(parents=True)
    node_sec = "a" * 64
    sec_dir = st_app / "secrets"
    sec_dir.mkdir(parents=True)
    (sec_dir / "vps_node_secret.txt").write_text(node_sec + "\n", encoding="utf-8")

    app = app_mod.create_standalone_app(
        state_dir=str(st_app),
        host="127.0.0.1",
        port=18962,
        workspace=str(ws_app),
        tunnel_mode="vps_hub",
    )
    try:
        assert app.state.watchdog is app.state.kill_watchdog
        wd_thread_before = app.state.watchdog._thread
        assert wd_thread_before is not None and wd_thread_before.is_alive()

        with TestClient(app) as client:
            # Entering ASGI lifespan reuses the exact same watchdog thread (no duplicate thread)
            assert app.state.watchdog is app.state.kill_watchdog
            assert app.state.watchdog._thread is wd_thread_before

            # `/u/{node_id}/_cosmos_node` HTTP guard & WebSocket registration
            r_unauth = client.get("/u/abc123def456ghi789jkl012/_cosmos_node")
            assert r_unauth.status_code == 401
            r_upg = client.get(
                "/u/abc123def456ghi789jkl012/_cosmos_node",
                headers={"Authorization": f"Bearer {node_sec}"},
            )
            assert r_upg.status_code == 426

            with client.websocket_connect(
                "/u/abc123def456ghi789jkl012/_cosmos_node",
                headers={
                    "Authorization": f"Bearer {node_sec}",
                    "X-Cosmos-Node-Alias": "pc",
                },
            ) as ws_conn:
                assert any(n.get("node_id") == "pc" and n.get("online") for n in app.state.dispatcher.list_remote_nodes())
                ws_conn.close()

            # `/_cosmos_internal/drain` returns `Connection: close`
            r_drain = client.post("/_cosmos_internal/drain", json={})
            assert r_drain.status_code == 200
            assert r_drain.headers.get("connection") == "close"

        # `_collect_skills_snapshot` passes `auto_discover_host_roots=None` + `policy=policy`
        captured_sk_cfgs: List[Any] = []
        orig_scan = bootstrap  # keep reference
        _ = orig_scan
        import cosmos_mcp.capabilities.skills.parser_and_index as sk_idx_mod

        real_scan = sk_idx_mod.scan_local_skills

        def _spy_scan(cfg: Any, *a: Any, **kw: Any) -> Any:
            captured_sk_cfgs.append(cfg)
            return real_scan(cfg, *a, **kw)

        monkeypatch.setattr(sk_idx_mod, "scan_local_skills", _spy_scan)
        pol = app.state.policy
        pol.persist_changes(scan_host_global_skills=False)
        app_mod._collect_skills_snapshot(pol)
        assert len(captured_sk_cfgs) == 1
        cfg_obj = captured_sk_cfgs[0]
        assert cfg_obj._explicit_auto_discover_host_roots is None
        assert cfg_obj.auto_discover_host_roots is False
        pol.persist_changes(scan_host_global_skills=True)
        assert cfg_obj.auto_discover_host_roots is True
    finally:
        app.state.watchdog.stop()
        app.state.sleep_inhibitor.disable()
        if callable(getattr(app.state, "close_srv_log", None)):
            app.state.close_srv_log()


def test_stdio_mode_slot_auth_path_and_cleanup_callbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify `run_stdio_mode` resolves per-slot `auth_path` and cleans up `shutdown_packs` + `sleep_inhibitor`."""
    st_dir = tmp_path / "st_stdio"
    ws_dir = tmp_path / "ws_stdio"
    ws_dir.mkdir(parents=True)

    assert app_mod._resolve_slot_auth_path(st_dir, "pc") == st_dir / "secrets" / "auth.json"
    assert app_mod._resolve_slot_auth_path(st_dir, "work") == st_dir / "secrets" / "auth_work.json"

    events: Dict[str, Any] = {"auth_path": None, "exit_cb": None, "shutdown_packs": 0, "sleep_disable": 0}
    orig_reg_pid = app_mod.register_active_server_pid

    def _spy_reg_pid(state_root: Path, surface: str, slot_prefix: str, **kwargs: Any) -> Any:
        events["exit_cb"] = kwargs.get("on_exit_cleanup")
        return orig_reg_pid(state_root, surface, slot_prefix, **kwargs)

    class _SpySleepInhibitor:
        def __init__(self, **_kw: Any) -> None:
            pass

        def enable(self) -> Dict[str, Any]:
            return {"enabled": True}

        def disable(self) -> Dict[str, Any]:
            events["sleep_disable"] += 1
            return {"enabled": False}

    orig_shutdown_packs = app_mod.KernelDispatcher.shutdown_packs

    def _spy_shutdown_packs(self: Any, prefix_filter: str = "") -> Any:
        events["shutdown_packs"] += 1
        events["auth_path"] = self.policy.auth_path
        return orig_shutdown_packs(self, prefix_filter=prefix_filter)

    @contextlib.asynccontextmanager
    async def _fake_stdio_server():
        yield (object(), object())

    class _FakeLowLevelSrv:
        def create_initialization_options(self) -> Dict[str, Any]:
            return {}

        async def run(self, *_a: Any, **_kw: Any) -> None:
            return None

    monkeypatch.setattr(app_mod, "register_active_server_pid", _spy_reg_pid)
    monkeypatch.setattr(app_mod, "SleepInhibitor", _SpySleepInhibitor)
    monkeypatch.setattr(app_mod.KernelDispatcher, "shutdown_packs", _spy_shutdown_packs)
    monkeypatch.setattr(app_mod, "stdio_server", _fake_stdio_server)
    monkeypatch.setattr(app_mod, "create_lowlevel_mcp_server", lambda *_a, **_kw: _FakeLowLevelSrv())

    app_mod.run_stdio_mode(workspace=str(ws_dir), prefix="work", state_dir=str(st_dir))

    assert events["auth_path"] == st_dir / "secrets" / "auth_work.json"
    assert events["shutdown_packs"] >= 1
    assert events["sleep_disable"] >= 1
    assert callable(events["exit_cb"])
    prev_sd = events["shutdown_packs"]
    prev_sl = events["sleep_disable"]
    events["exit_cb"]()
    assert events["shutdown_packs"] == prev_sd + 1
    assert events["sleep_disable"] == prev_sl + 1


def test_packaging_deps_bootstrap_degraded_marker_and_cli_update_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Item 2 fixes across `build_release.py`, `pyproject.toml`, `bootstrap.py`, and `cli.py`."""
    br = _load_script_module("build_release_w1b", "scripts/build_release.py")
    assert "PRIVACY_EN.md" in br.REQUIRED_ROOT_FILES
    assert "SECURITY_EN.md" in br.REQUIRED_ROOT_FILES

    pyproj_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if tomllib is not None:
        pyproj_doc = tomllib.loads(pyproj_txt)
        opt_deps = pyproj_doc["project"]["optional-dependencies"]
        assert any(x.startswith("pillow-heif>=0.18.0") for x in opt_deps["media"])
        assert any(x.startswith("pillow-heif>=0.18.0") for x in opt_deps["full"])
    else:
        assert '"pillow-heif>=0.18.0"' in pyproj_txt

    # `bootstrap.sync_portable_app_src` copies `pyproject.toml` into `app_src/pyproject.toml`
    st_boot = tmp_path / "st_boot"
    synced_app = bootstrap.sync_portable_app_src(st_boot, source_src_dir=REPO_ROOT / "src")
    assert synced_app is not None
    assert (synced_app / "pyproject.toml").is_file()
    assert "pillow-heif>=0.18.0" in (synced_app / "pyproject.toml").read_text(encoding="utf-8")

    # `check_runtime_deps_ready` enforces `pypdfium2 >= (5, 0, 0)`
    boot_src = (REPO_ROOT / "src" / "cosmos_mcp" / "launcher" / "bootstrap.py").read_text(encoding="utf-8")
    assert "('pypdfium2', (5, 0, 0))" in boot_src
    assert "('pypdfium2', (4, 30, 0))" not in boot_src

    # `docs_degraded=True` writes `.venv` marker so next cold start reuses degraded `.venv` offline without `pip install`
    venv_dir = st_boot / ".venv"
    venv_py = bootstrap.venv_python_path(venv_dir)
    venv_py.parent.mkdir(parents=True, exist_ok=True)
    venv_py.write_bytes(b"FAKE_PY")

    pip_calls: List[List[str]] = []

    def _fake_pip_install(_py: Any, specs: List[str], **_kw: Any) -> Dict[str, Any]:
        pip_calls.append(list(specs))
        if any(s.startswith("Pillow") for s in specs):
            return {"ok": False, "error": "optional_wheel_unavailable"}
        return {"ok": True, "source": "wheelhouse"}

    monkeypatch.setattr(bootstrap, "sync_portable_app_src", lambda *_a, **_kw: synced_app)
    monkeypatch.setattr(bootstrap, "find_embedded_python_exe", lambda *_a, **_kw: None)
    monkeypatch.setattr(bootstrap, "probe_python_version", lambda cands: (str(cands[0]), (3, 12, 4)))
    monkeypatch.setattr(bootstrap, "find_suitable_python", lambda *_a, **_kw: (sys.executable, (3, 12, 4)))
    monkeypatch.setattr(bootstrap, "_locate_venv_site_packages", lambda *_a, **_kw: None)
    monkeypatch.setattr(bootstrap, "_write_venv_src_pth", lambda *_a, **_kw: None)
    monkeypatch.setattr(bootstrap, "heal_missing_pip", lambda *_a, **_kw: True)
    monkeypatch.setattr(bootstrap, "pip_install_with_mirror_fallback", _fake_pip_install)
    monkeypatch.setattr(
        bootstrap,
        "check_runtime_deps_ready",
        lambda _py, *, include_docs=True, **_kw: (not include_docs),
    )

    # First run: `venv_py` lacks `docs` and has no marker -> runs `pip_install` (full fails -> core succeeds -> writes marker)
    res_first = bootstrap.ensure_runtime_environment(state_root=st_boot, allow_ambient_passthrough=False)
    assert res_first["ok"] is True
    assert res_first["mode"] == "venv_bootstrapped_core_only"
    assert res_first["docs_degraded"] is True
    assert len(pip_calls) == 2
    assert (venv_dir / bootstrap.VENV_DOCS_DEGRADED_MARKER).is_file()

    # Second cold start: marker exists & `include_docs=False` passes -> reuses `venv_cached_offline` with ZERO new `pip_install` calls!
    pip_calls.clear()
    res_second = bootstrap.ensure_runtime_environment(state_root=st_boot, allow_ambient_passthrough=False)
    assert res_second["ok"] is True
    assert res_second["mode"] == "venv_cached_offline"
    assert res_second["docs_degraded"] is True
    assert pip_calls == []

    # `cli update --check`: uses `venv_python_path(st_root / ".venv")` and passes `enabled_packs=list(policy.enabled_packs)`
    st_upd = tmp_path / "st_upd"
    ws_upd = tmp_path / "ws_upd"
    ws_upd.mkdir(parents=True)
    ensure_initialized(
        product_root=st_upd,
        cli_state_dir=str(st_upd),
        workspace=str(ws_upd),
        enabled_packs=["browser"],
    )
    (st_upd / "app_src").mkdir(parents=True, exist_ok=True)
    (st_upd / "app_src" / "pyproject.toml").write_text(pyproj_txt, encoding="utf-8")
    fake_venv_py = bootstrap.venv_python_path(st_upd / ".venv")
    fake_venv_py.parent.mkdir(parents=True, exist_ok=True)
    fake_venv_py.write_bytes(b"FAKE_VENV_PY")

    dep_call_args: Dict[str, Any] = {}

    def _spy_check_deps(text: str, *, python_exe: Any, enabled_packs: Any = ()) -> Dict[str, Any]:
        dep_call_args["python_exe"] = str(python_exe)
        dep_call_args["enabled_packs"] = list(enabled_packs)
        return {"satisfied": True, "missing_or_outdated": []}

    monkeypatch.setattr(
        cli,
        "check_for_updates",
        lambda *_a, **_kw: {"ok": True, "channel": "release", "current_version": "1.2.2", "latest_version": "1.2.2", "update_available": False},
    )
    monkeypatch.setattr(cli, "check_pyproject_deps_satisfied", _spy_check_deps)

    rc_upd = cli.main(["update", "--check", "--state-dir", str(st_upd), "--json"])
    assert rc_upd == 0
    _ = json.loads(capsys.readouterr().out)
    assert Path(dep_call_args["python_exe"]) == fake_venv_py
    assert "browser" in dep_call_args["enabled_packs"]

    # `cli uninstall --help` & `create_oneclick_bat`
    parser = cli.build_cli_parser()
    un_help = next(
        sp.format_help()
        for act in parser._actions
        if isinstance(act, cli.argparse._SubParsersAction)
        for nm, sp in act.choices.items()
        if nm == "uninstall"
    )
    assert "<state_root>/history" in un_help
    assert ".undo_history" not in un_help

    bat_gen = cli.create_oneclick_bat(st_upd, port=18096, target_dir=tmp_path)
    bat_gen_txt = bat_gen.read_text(encoding="utf-8")
    assert "if defined _COSMOS_PASSTHROUGH" in bat_gen_txt
    assert "if not defined _COSMOS_SILENT" in bat_gen_txt
    for tok in ("identity", "export-identity", "import-identity", "--stdio", "--no-browser", "--json"):
        assert tok in bat_gen_txt


def test_cross_platform_scripts_doctor_scoped_browser_purge_env_and_wsb(tmp_path: Path) -> None:
    """Verify Item 3 fixes across start/uninstall scripts, `doctor.py`, `.env.example`, and `CosmosMCP_WindowsSandbox.wsb`."""
    start_bat = (REPO_ROOT / "一键启动_Cosmos_MCP.bat").read_text(encoding="utf-8")
    start_sh = (REPO_ROOT / "start_cosmos_mcp.sh").read_text(encoding="utf-8")
    uninst_bat = (REPO_ROOT / "一键卸载_Cosmos_MCP.bat").read_text(encoding="utf-8")
    uninst_sh = (REPO_ROOT / "uninstall_cosmos_mcp.sh").read_text(encoding="utf-8")

    for req_tok in ("identity", "export-identity", "import-identity", "bind-desktop", "vps-caddy-snippet", "--stdio", "--version"):
        assert req_tok in start_bat
        assert req_tok in start_sh

    assert "call :probe_core_deps \"%~dp0python-embed\\python.exe\"" in start_bat
    assert "['start','--restart']" in start_bat
    assert "['permissions','--reset-password']" in start_bat
    assert "start --restart \"$@\"" in start_sh
    assert "permissions --reset-password \"$@\"" in start_sh

    assert "app_src\\cosmos_mcp\\__init__.py" in uninst_bat
    assert "app_src/cosmos_mcp/__init__.py" in uninst_sh
    assert "<state_root>/history" in uninst_bat and ".undo_history" not in uninst_bat
    assert "<state_root>/history" in uninst_sh and ".undo_history" not in uninst_sh

    # Line endings hygiene: strict CRLF on `.bat`, strict LF on `.sh`
    for bat_f in (REPO_ROOT / "一键启动_Cosmos_MCP.bat", REPO_ROOT / "一键卸载_Cosmos_MCP.bat"):
        raw_b = bat_f.read_bytes()
        assert b"\r\n" in raw_b and b"\r\r\n" not in raw_b
        assert b"\n" not in raw_b.replace(b"\r\n", b"")
    for sh_f in (REPO_ROOT / "start_cosmos_mcp.sh", REPO_ROOT / "uninstall_cosmos_mcp.sh"):
        assert b"\r" not in sh_f.read_bytes()

    if sys.platform == "win32":
        # 1) Simulate `一键卸载_Cosmos_MCP.bat` executed directly inside `<state_root>` where only `app_src/cosmos_mcp/__init__.py` exists
        st_local_un = tmp_path / "LocalAppDataCosmosMCP"
        ws_local_un = tmp_path / "ws_local_un"
        ws_local_un.mkdir(parents=True)
        cli.ensure_standalone_state(st_local_un, workspace_roots=[str(ws_local_un)], tunnel_mode="local")
        bootstrap.sync_portable_app_src(st_local_un, source_src_dir=REPO_ROOT / "src")
        assert (st_local_un / "app_src" / "cosmos_mcp" / "__init__.py").is_file()
        assert not (st_local_un / "src").exists()
        copied_un_bat = st_local_un / "一键卸载_Cosmos_MCP.bat"
        shutil.copy2(REPO_ROOT / "一键卸载_Cosmos_MCP.bat", copied_un_bat)

        proc_un = subprocess.run(
            ["cmd.exe", "/d", "/c", str(copied_un_bat), "--state-dir", str(st_local_un), "--dry-run", "--json"],
            cwd=str(st_local_un),
            env={**os.environ, "COSMOS_NO_PAUSE": "1"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=25.0,
            creationflags=_POPEN_FLAGS,
        )
        assert proc_un.returncode == 0, proc_un.stderr + proc_un.stdout
        assert json.loads(proc_un.stdout)["ok"] is True

        # 2) Simulate `一键启动_Cosmos_MCP.bat` with broken `python-embed\python.exe` falling back to system Python + `restart`/`--version`
        fake_bundle = tmp_path / "bundle_broken_embed"
        (fake_bundle / "src").mkdir(parents=True)
        shutil.copytree(REPO_ROOT / "src" / "cosmos_mcp", fake_bundle / "src" / "cosmos_mcp")
        shutil.copy2(REPO_ROOT / "一键启动_Cosmos_MCP.bat", fake_bundle / "一键启动_Cosmos_MCP.bat")
        emb_dir = fake_bundle / "python-embed"
        emb_dir.mkdir(parents=True)
        # Create a `.bat`/shim? No, `python-embed\python.exe` must be an executable that fails `probe_core_deps`:
        # copy `cmd.exe` or a dummy non-PE binary so `python-embed\python.exe -B -c ...` returns nonzero and falls back cleanly!
        (emb_dir / "python.exe").write_bytes(b"NOT_A_VALID_EMBED_EXE")

        proc_ver = subprocess.run(
            ["cmd.exe", "/d", "/c", str(fake_bundle / "一键启动_Cosmos_MCP.bat"), "--version"],
            cwd=str(fake_bundle),
            env={**os.environ, "COSMOS_NO_PAUSE": "1"},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=25.0,
            creationflags=_POPEN_FLAGS,
        )
        assert proc_ver.returncode == 0, proc_ver.stderr + proc_ver.stdout
        assert "cosmos-mcp" in proc_ver.stdout

    # 3) `doctor.run_uninstall(..., prefix="work", purge=True)` cleans `browser_profile/work` while sparing `browser_profile/other`
    st_scoped = tmp_path / "st_scoped"
    fake_home = tmp_path / "home_scoped"
    (fake_home / "Desktop").mkdir(parents=True)
    (st_scoped / "config").mkdir(parents=True)
    (st_scoped / "config" / "service_work.json").write_text('{"port": 18099}', encoding="utf-8")
    bp_work = st_scoped / "browser_profile" / "work"
    bp_other = st_scoped / "browser_profile" / "other"
    bp_work.mkdir(parents=True)
    bp_other.mkdir(parents=True)
    (bp_work / "Cookies").write_text("work_cookie", encoding="utf-8")
    (bp_other / "Cookies").write_text("other_cookie", encoding="utf-8")

    un_scoped = doctor.run_uninstall(
        st_scoped,
        prefix="work",
        purge=True,
        home_dir=fake_home,
        desktop_dir=fake_home / "Desktop",
        platform_name="win32",
        winreg_store={},
        uninstall_reg_store={},
    )
    assert un_scoped["ok"] is True
    assert not bp_work.exists()
    assert bp_other.is_dir()

    # 4) `.env.example` & `sandbox/CosmosMCP_WindowsSandbox.wsb`
    env_ex = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "COSMOS_PUBLIC_URL" not in env_ex
    assert "COSMOS_MCP_STATE_DIR" not in env_ex
    assert "COSMOS_DEV_PROXY" in env_ex

    wsb_txt = (REPO_ROOT / "sandbox" / "CosmosMCP_WindowsSandbox.wsb").read_text(encoding="utf-8")
    assert "..\\..\\workspace" not in wsb_txt
    wsb_root = ET.fromstring(wsb_txt)
    host_folders = [el.text for el in wsb_root.findall("./MappedFolders/MappedFolder/HostFolder")]
    assert host_folders == [".."]
    logon_cmd = wsb_root.findtext("./LogonCommand/Command") or ""
    assert "C:\\Workspace" in logon_cmd and "mkdir" in logon_cmd


def test_ci_preflight_selector_and_ci_workflow_filters() -> None:
    """Verify Item 4 fixes in `scripts/ci_preflight.py` and `.github/workflows/ci.yml`."""
    pf = _load_script_module("ci_preflight_w1b", "scripts/ci_preflight.py")

    for pkg_file in (
        "pyproject.toml",
        "manifest.json",
        "server.json",
        "SECURITY.md",
        "SECURITY_EN.md",
        "PRIVACY.md",
        "PRIVACY_EN.md",
        "THIRD_PARTY_NOTICES.md",
        "一键启动_Cosmos_MCP.bat",
        "start_cosmos_mcp.sh",
        "一键卸载_Cosmos_MCP.bat",
        "uninstall_cosmos_mcp.sh",
    ):
        suites = pf.select_impacted_test_files([pkg_file])
        assert "tests/test_release_security_gates.py" in suites, (pkg_file, suites)
        assert "tests/test_s5_packs_and_release.py" in suites, (pkg_file, suites)

    # `studio/routes.py` includes auth + single-writer suites, and sweeping >6 areas does NOT truncate at `[:6]`
    many_changed = [
        "src/cosmos_mcp/studio/routes.py",
        "src/cosmos_mcp/core/config.py",
        "src/cosmos_mcp/protocol/transport.py",
        "src/cosmos_mcp/capabilities/skills/models.py",
        "pyproject.toml",
    ]
    suites_many = pf.select_impacted_test_files(many_changed)
    assert len(suites_many) > 6
    assert "tests/test_single_writer_and_poll.py" in suites_many
    assert "tests/test_s6_auth_hardening.py" in suites_many
    assert "tests/test_release_security_gates.py" in suites_many
    assert "tests/test_s5_packs_and_release.py" in suites_many

    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert pf.check_workflow_yaml_compat(ci_yml, ".github/workflows/ci.yml") == []
    assert "not studio_e2e" not in ci_yml
    assert "test_longest_prefix_readonly_parent_rw_child_and_l3_hook" not in ci_yml
    assert "--ignore=tests/test_multigw_studio_ui.py" not in ci_yml
    assert "--ignore=tests/test_dogma_studio_conn_fixes.py" not in ci_yml
