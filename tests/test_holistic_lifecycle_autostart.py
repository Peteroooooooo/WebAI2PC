"""Holistic M1 portable `python-embed` priority & cross-platform compliant autostart contract suite."""
from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import sys
import tomllib
from typing import Any, Dict

import pytest

from cosmos_mcp.core import config as cfg_mod
from cosmos_mcp.core.proc import resolve_console_python
from cosmos_mcp.launcher import autostart, bootstrap, cli, daemon, updater


def test_req3_python_embed_priority_over_thin_venv_and_pyproject_floor_alignment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pyproj = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    pyproj_deps = pyproj["project"]["dependencies"]

    # 1) `bootstrap.py` Pillow/pypdf floor aligned with `pyproject.toml` & `updater.py`
    specs_joined = " | ".join(bootstrap.OPTIONAL_DOCS_PIP_SPECS)
    assert "Pillow>=12.2.0" in specs_joined
    assert "pypdf>=6.0.0" in specs_joined
    assert "openpyxl>=3.1.5" in specs_joined
    for floor_tok in ("Pillow>=12.2.0", "pypdf>=6.0.0", "openpyxl>=3.1.5"):
        assert any(floor_tok in d for d in pyproj_deps), f"{floor_tok} missing from pyproject.toml"
    pyproj_txt = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    updater_specs = updater.parse_pyproject_dependency_specs(pyproj_txt)
    for opt_spec in bootstrap.OPTIONAL_DOCS_PIP_SPECS:
        assert opt_spec in updater_specs, f"bootstrap spec {opt_spec!r} diverged from updater/pyproject: {updater_specs}"
    dep_gate = updater.check_pyproject_deps_satisfied(
        pyproj_txt,
        python_exe=resolve_console_python(sys.executable),
    )
    assert "satisfied" in dep_gate and isinstance(dep_gate["missing_or_outdated"], list)

    # 2) Startup scripts (`一键启动_Cosmos_MCP.bat` CRLF & `start_cosmos_mcp.sh` LF) check `state_root/python-embed` BEFORE `.venv`
    bat_bytes = (repo_root / "一键启动_Cosmos_MCP.bat").read_bytes()
    assert b"\r\n" in bat_bytes and b"\n" not in bat_bytes.replace(b"\r\n", b"")
    bat_txt = bat_bytes.decode("utf-8")
    idx_bat_embed = bat_txt.index(r"%COSMOS_STATE_ROOT%\python-embed\python.exe")
    idx_bat_venv = bat_txt.index(r"%COSMOS_STATE_ROOT%\.venv\Scripts\python.exe")
    assert idx_bat_embed < idx_bat_venv, "bat must prioritize self-contained state python-embed before thin .venv"

    sh_bytes = (repo_root / "start_cosmos_mcp.sh").read_bytes()
    assert b"\r\n" not in sh_bytes
    sh_txt = sh_bytes.decode("utf-8")
    idx_sh_embed = sh_txt.index("${STATE_ROOT}/python-embed/bin/python3")
    idx_sh_venv = sh_txt.index("${STATE_ROOT}/.venv/bin/python")
    assert idx_sh_embed < idx_sh_venv, "sh must prioritize self-contained state python-embed before thin .venv"

    # 3) `ensure_runtime_environment` & `_resolve_autostart_python` prefer healthy `<state_root>/python-embed` over `.venv`
    st_root = tmp_path / "state_portable"
    embed_py = st_root / "python-embed" / ("python.exe" if sys.platform == "win32" else "bin/python3")
    embed_pyw = st_root / "python-embed" / ("pythonw.exe" if sys.platform == "win32" else "bin/python3")
    venv_py = bootstrap.venv_python_path(st_root / ".venv", windowless=False)
    venv_pyw = bootstrap.venv_python_path(st_root / ".venv", windowless=True)
    for fp in (embed_py, embed_pyw, venv_py, venv_pyw):
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(b"MZ_FAKE_PY")

    monkeypatch.setattr(bootstrap, "sync_portable_app_src", lambda sr: sr / "app_src")
    monkeypatch.setattr(
        bootstrap,
        "probe_python_version",
        lambda cmd, timeout_sec=6.0: (str(cmd[0]), (3, 12, 4)),
    )

    # 3a) Both healthy -> `python-embed` wins (`mode == "python_embed_cached"`)
    monkeypatch.setattr(bootstrap, "check_runtime_deps_ready", lambda *a, **kw: True)
    monkeypatch.setattr(autostart, "check_runtime_deps_ready", lambda *a, **kw: True)
    env_res = bootstrap.ensure_runtime_environment(st_root)
    assert env_res["ok"] is True
    assert env_res["mode"] == "python_embed_cached"
    assert os.path.normcase(str(env_res["python_exe"])) == os.path.normcase(str(embed_py.resolve()))

    chosen_auto = autostart._resolve_autostart_python(sys.executable, st_root, platform_name=sys.platform)
    expected_auto = embed_pyw if sys.platform == "win32" else embed_py
    assert os.path.normcase(str(chosen_auto)) == os.path.normcase(str(expected_auto))

    # 3b) Broken `python-embed` + healthy `.venv` -> falls back cleanly to `.venv`
    def _only_venv_healthy(py_cand: Any, *a: Any, **kw: Any) -> bool:
        return ".venv" in str(py_cand)

    monkeypatch.setattr(bootstrap, "check_runtime_deps_ready", _only_venv_healthy)
    monkeypatch.setattr(autostart, "check_runtime_deps_ready", _only_venv_healthy)
    env_fb = bootstrap.ensure_runtime_environment(st_root)
    assert env_fb["ok"] is True
    assert env_fb["mode"] == "venv_cached_offline"
    assert os.path.normcase(str(env_fb["python_exe"])) == os.path.normcase(str(venv_py))

    chosen_auto_fb = autostart._resolve_autostart_python(sys.executable, st_root, platform_name=sys.platform)
    expected_venv_auto = venv_pyw if sys.platform == "win32" else venv_py
    assert os.path.normcase(str(chosen_auto_fb)) == os.path.normcase(str(expected_venv_auto))


def test_req4_windows_short_cmd_under_110_chars_and_260_limit_plus_cleanup(tmp_path: Path) -> None:
    # 1) Standard `%LOCALAPPDATA%\CosmosMCP`-length path -> Run value < 110 chars!
    short_state = tmp_path / "cmcp_st"
    fake_reg: Dict[str, str] = {}
    res = autostart.enable_autostart(
        python_exe=sys.executable,
        state_root=short_state,
        prefix="pc",
        mode="public_gateway",
        port=8096,
        platform_name="win32",
        home_dir=tmp_path,
        winreg_store=fake_reg,
        run_ctl=False,
    )
    assert res["ok"] is True
    run_cmd = fake_reg["Cosmos-MCP"]
    assert len(run_cmd) < 110, f"Standard Windows Run value exceeded 110 chars ({len(run_cmd)}): {run_cmd}"
    assert len(run_cmd) < 260

    script_p = Path(res["script_path"])
    assert script_p.is_file()
    assert script_p.name == "autostart_pc.cmd"
    script_txt = script_p.read_text(encoding="utf-8")
    assert 'start "" "' in script_txt
    assert "pythonw.exe" in script_txt.lower()
    assert "start --daemon --autostart-boot --no-browser" in script_txt

    # Tray presence linkage enabled automatically on Windows when `no_tray=False`
    cfg_after = cfg_mod.load_config(short_state, "pc")
    assert cfg_after.get("tray_enabled") is True

    # 2) Extreme >255-char custom state_root -> Run value still strictly < 260 chars!
    deep_state = tmp_path / ("deep_segment_alpha_" * 12) / "CosmosMCP"
    fake_reg_deep: Dict[str, str] = {}
    res_deep = autostart.enable_autostart(
        python_exe=sys.executable,
        state_root=deep_state,
        prefix="pc",
        platform_name="win32",
        home_dir=tmp_path,
        winreg_store=fake_reg_deep,
        run_ctl=False,
    )
    assert res_deep["ok"] is True
    assert len(fake_reg_deep["Cosmos-MCP"]) < 260

    # 3) `disable_autostart` cleans up both registry key and `autostart_pc.cmd`
    dis = autostart.disable_autostart(
        state_root=short_state,
        prefix="pc",
        platform_name="win32",
        home_dir=tmp_path,
        winreg_store=fake_reg,
        run_ctl=False,
    )
    assert dis["ok"] is True
    assert dis["removed"] is True
    assert dis["script_removed"] is True
    assert "Cosmos-MCP" not in fake_reg
    assert not script_p.exists()


def test_req4_get_autostart_status_compat_and_task_manager_startup_approved_disabled(tmp_path: Path) -> None:
    st_root = tmp_path / "state_tm"
    fake_reg: Dict[str, str] = {}
    autostart.enable_autostart(
        python_exe=sys.executable,
        state_root=st_root,
        prefix="pc",
        platform_name="win32",
        home_dir=tmp_path,
        winreg_store=fake_reg,
        run_ctl=False,
    )

    # Enabled in StartupApproved\Run (`0x02` even header)
    st_ok = autostart.get_autostart_status(
        prefix="pc",
        state_root=st_root,
        platform_name="win32",
        home_dir=tmp_path,
        winreg_store=fake_reg,
        startup_approved_store={"Cosmos-MCP": b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
    )
    assert st_ok["enabled"] is True
    assert st_ok["disabled_in_task_manager"] is False

    # Disabled by user in Windows Task Manager (`0x03` odd header in StartupApproved\Run)
    st_disabled = autostart.get_autostart_status(
        prefix="pc",
        state_root=st_root,
        platform_name="win32",
        home_dir=tmp_path,
        winreg_store=fake_reg,
        startup_approved_store={"Cosmos-MCP": b"\x03\x00\x00\x00\x10\x20\x30\x40\xd0\x01\x00\x00"},
    )
    assert st_disabled["enabled"] is False
    assert st_disabled["registered"] is True
    assert st_disabled["disabled_in_task_manager"] is True

    # Legacy direct `pythonw.exe ... --state-dir ...` command remains compatible
    legacy_reg = {
        "Cosmos-MCP": f'"C:\\Python312\\pythonw.exe" -B -m cosmos_mcp.launcher.cli start --daemon --no-browser --state-dir "{st_root}"'
    }
    st_legacy = autostart.get_autostart_status(
        prefix="pc",
        state_root=st_root,
        platform_name="win32",
        home_dir=tmp_path,
        winreg_store=legacy_reg,
    )
    assert st_legacy["enabled"] is True
    assert st_legacy["disabled_in_task_manager"] is False


def test_req4_macos_launchd_and_linux_systemd_foreground_compliance(tmp_path: Path) -> None:
    st_root = tmp_path / "state_posix"
    fake_home = tmp_path / "home_posix"
    fake_home.mkdir(parents=True)

    # macOS LaunchAgents plist
    mac_res = autostart.enable_autostart(
        python_exe="/usr/local/bin/python3",
        state_root=st_root,
        prefix="pc",
        mode="public_gateway",
        port=8096,
        platform_name="darwin",
        home_dir=fake_home,
        run_ctl=False,
    )
    assert mac_res["ok"] is True
    plist_doc = plistlib.loads(Path(mac_res["plist_path"]).read_bytes())
    prog_args = plist_doc["ProgramArguments"]
    assert "start" in prog_args
    assert "--foreground" in prog_args
    assert "--autostart-boot" in prog_args
    assert "--no-browser" in prog_args
    assert "--daemon" not in prog_args
    assert plist_doc["KeepAlive"] == {"SuccessfulExit": False}

    # Linux systemd --user service unit
    lx_res = autostart.enable_autostart(
        python_exe="/usr/bin/python3",
        state_root=st_root,
        prefix="pc",
        mode="public_gateway",
        port=8096,
        platform_name="linux",
        home_dir=fake_home,
        run_ctl=False,
    )
    assert lx_res["ok"] is True
    unit_txt = Path(lx_res["unit_path"]).read_text(encoding="utf-8")
    assert "Type=simple\n" in unit_txt
    assert "Restart=on-failure\n" in unit_txt
    assert "RestartSec=3\n" in unit_txt
    assert "RemainAfterExit" not in unit_txt
    assert "start --foreground --autostart-boot --no-browser" in unit_txt
    assert "ExecStop=" in unit_txt and "cosmos_mcp.launcher.cli stop" in unit_txt


def test_req4_autostart_boot_l4_fallback_and_persistent_vs_ordinary_stop_semantics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    st_root = tmp_path / "state_boot_lease"
    ws_dir = tmp_path / "ws_boot"
    ws_dir.mkdir(parents=True)
    py_con = resolve_console_python(sys.executable)

    # Stub runtime & detached spawn so CLI tests run deterministically in milliseconds without background daemons
    spawn_calls: list[Dict[str, Any]] = []
    monkeypatch.setattr(daemon, "probe_local_healthz", lambda *a, **kw: None)
    monkeypatch.setattr(
        cli,
        "ensure_runtime_environment",
        lambda sr, **kw: {"ok": True, "mode": "venv_cached_offline", "python_exe": py_con, "pythonw_exe": py_con},
    )
    monkeypatch.setattr(
        cli,
        "spawn_detached_daemon",
        lambda **kw: (spawn_calls.append(dict(kw)), {"ok": True, "spawned_pid": 43210, "mode": kw.get("mode", "local")})[1],
    )

    # 1) Configure L4 (`tier4_full_power`) with default `reset_l4_on_reboot=True`
    cli.ensure_standalone_state(
        st_root,
        port=18821,
        tier_key="L4",
        workspace_roots=[str(ws_dir)],
        tunnel_mode="local",
    )
    assert cfg_mod.load_config(st_root)["permission_tier"] == "tier4_full_power"
    assert cfg_mod.load_config(st_root)["reset_l4_on_reboot"] is True

    # Simulate OS login `--autostart-boot` -> L4 automatically downgrades to L3 (`tier3_workspace_dev`)!
    capsys.readouterr()
    rc_boot = cli.main(["start", "--autostart-boot", "--no-browser", "--state-dir", str(st_root), "--mode", "local", "--json"])
    assert rc_boot == 0
    boot_out = json.loads(capsys.readouterr().out)
    assert boot_out["permission_tier"] == "tier3_workspace_dev"
    assert boot_out["l4_reboot_fallback"]["downgraded"] is True
    assert cfg_mod.load_config(st_root)["permission_tier"] == "tier3_workspace_dev"
    assert (st_root / "logs" / "autostart_security.log").is_file()

    # 2) Opt out via `permissions --tier L4 --no-reset-l4-on-reboot` -> L4 preserved across `--autostart-boot`
    capsys.readouterr()
    rc_perm = cli.main(
        ["permissions", "--state-dir", str(st_root), "--tier", "L4", "--no-reset-l4-on-reboot", "--json"]
    )
    assert rc_perm == 0
    assert cfg_mod.load_config(st_root)["permission_tier"] == "tier4_full_power"
    assert cfg_mod.load_config(st_root)["reset_l4_on_reboot"] is False

    capsys.readouterr()
    rc_boot2 = cli.main(["start", "--autostart-boot", "--no-browser", "--state-dir", str(st_root), "--mode", "local", "--json"])
    assert rc_boot2 == 0
    boot_out2 = json.loads(capsys.readouterr().out)
    assert boot_out2["permission_tier"] == "tier4_full_power"
    assert boot_out2["l4_reboot_fallback"]["downgraded"] is False

    # 3) Dual stop semantics:
    # 3a) Ordinary `cli stop` writes `STOP:` -> `--autostart-boot` still starts on next boot!
    spawn_calls.clear()
    capsys.readouterr()
    assert cli.main(["stop", "--state-dir", str(st_root), "--json"]) == 0
    raw_flag_ordinary = daemon.daemon_stop_flag_path(st_root).read_text(encoding="utf-8").strip()
    assert raw_flag_ordinary.startswith("STOP:")
    assert not daemon._is_persistent_stop_active(st_root)

    capsys.readouterr()
    assert cli.main(["start", "--autostart-boot", "--no-browser", "--state-dir", str(st_root), "--mode", "local", "--json"]) == 0
    assert len(spawn_calls) == 1

    # 3b) Persistent `cli stop --persistent` writes `STOP_PERSISTENT:` -> `--autostart-boot` respects lock and skips!
    spawn_calls.clear()
    capsys.readouterr()
    assert cli.main(["stop", "--persistent", "--state-dir", str(st_root), "--json"]) == 0
    assert daemon._is_persistent_stop_active(st_root) is True

    capsys.readouterr()
    rc_skip = cli.main(["start", "--autostart-boot", "--no-browser", "--state-dir", str(st_root), "--json"])
    assert rc_skip == 0
    skip_doc = json.loads(capsys.readouterr().out)
    assert skip_doc["skipped_by_persistent_stop"] is True
    assert len(spawn_calls) == 0, "--autostart-boot must NOT spawn daemon when STOP_PERSISTENT is active"

    # Explicit user `cli start` (without `--autostart-boot`) clears `STOP_PERSISTENT:` and starts normally
    capsys.readouterr()
    assert cli.main(["start", "--no-browser", "--state-dir", str(st_root), "--mode", "local", "--json"]) == 0
    assert len(spawn_calls) == 1

    # 3c) `cli stop --disable-autostart` writes `STOP_PERSISTENT:` and invokes `disable_autostart`
    disable_called: list[bool] = []
    monkeypatch.setattr(
        autostart,
        "disable_autostart",
        lambda **kw: (disable_called.append(True), {"ok": True, "removed": True})[1],
    )
    capsys.readouterr()
    assert cli.main(["stop", "--disable-autostart", "--state-dir", str(st_root), "--json"]) == 0
    stop_da_doc = json.loads(capsys.readouterr().out)
    assert stop_da_doc["persistent"] is True
    assert stop_da_doc["autostart_disabled"] is True
    assert disable_called == [True]
