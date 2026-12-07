"""Unit tests for Task & MCP Token Usage Tracker, CC Switch WAL sync, and Ferdium user.js."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from cosmos_mcp.core.usage_tracker import (
    build_task_tracker_script,
    clear_usage_history,
    estimate_payload_size_and_tokens,
    estimate_tokens,
    get_usage_overview,
    ingest_browser_turn,
    record_mcp_call,
    save_usage_settings,
    sync_unsynced_mcp_sessions_to_cc_switch,
)


def _create_mock_cc_switch_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE model_pricing (
            model_id TEXT PRIMARY KEY,
            input_cost_per_million TEXT,
            output_cost_per_million TEXT,
            cache_read_cost_per_million TEXT,
            cache_creation_cost_per_million TEXT
        );
        INSERT INTO model_pricing VALUES
            ('gemini-3.1-pro-preview', '2.0', '12.0', '0.2', '0'),
            ('gemini-4-argon', '2.5', '15.0', '0.25', '0');

        CREATE TABLE proxy_request_logs (
            request_id TEXT PRIMARY KEY,
            provider_id TEXT,
            app_type TEXT,
            model TEXT,
            request_model TEXT,
            pricing_model TEXT,
            input_tokens INTEGER,
            output_tokens INTEGER,
            cache_read_tokens INTEGER,
            cache_creation_tokens INTEGER,
            input_token_semantics INTEGER,
            input_cost_usd TEXT,
            output_cost_usd TEXT,
            cache_read_cost_usd TEXT,
            cache_creation_cost_usd TEXT,
            total_cost_usd TEXT,
            latency_ms INTEGER,
            first_token_ms INTEGER,
            duration_ms INTEGER,
            status_code INTEGER,
            error_message TEXT,
            session_id TEXT,
            provider_type TEXT,
            is_streaming INTEGER,
            cost_multiplier TEXT,
            created_at INTEGER,
            data_source TEXT
        );
        """
    )
    conn.commit()
    conn.close()


def test_token_estimator_and_multimodal() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("123456") == 6
    assert estimate_tokens("你好世界，测试中文分词估算") > 5
    b, t = estimate_payload_size_and_tokens({"ok": True, "image_base64": "A" * 50000})
    assert b > 50000
    # Base64 image blob should be counted as ~258 image tokens rather than 15k text tokens
    assert 200 <= t < 1500

    # MCP ImageContent list (pc_cua_window / pc_read_file / pc_browser_use format)
    mcp_img_blocks = [
        {"type": "text", "text": '{"ok": true, "width": 1280, "height": 720}'},
        {"type": "image", "data": "A" * 400000, "mimeType": "image/png"},
    ]
    b2, t2 = estimate_payload_size_and_tokens(mcp_img_blocks)
    assert b2 > 400000
    assert 258 <= t2 < 600


def test_mcp_recording_browser_ingest_and_cc_switch_sync(tmp_path: Path) -> None:
    state_root = tmp_path / "state"
    cc_db = tmp_path / "cc-switch.db"
    _create_mock_cc_switch_db(cc_db)

    save_usage_settings(
        state_root,
        {
            "cc_switch_sync_enabled": True,
            "cc_switch_db_path": str(cc_db),
            "neon_pricing_target": "gemini-3.1-pro-preview",
        },
    )

    t0 = time.time()
    record_mcp_call(
        state_root,
        tool_name="pc_read_file",
        base_name="read_file",
        caller="agent",
        session_hint="c_a9e0c622cacf9910",
        args={"path": "src/main.py"},
        result={"ok": True, "content": "def hello():\n    return 42\n" * 80},
        is_error=False,
        duration_ms=42.5,
    )
    record_mcp_call(
        state_root,
        tool_name="pc_search_code",
        base_name="search_code",
        caller="agent",
        session_hint="c_a9e0c622cacf9910",
        args={"pattern": "hello"},
        result={"ok": True, "matches": ["src/main.py:1"] * 40},
        is_error=False,
        duration_ms=18.0,
    )

    ingested = ingest_browser_turn(
        state_root,
        {
            "session_id": "gemini-web:a9e0c622cacf9910",
            "model": "gemini-4-neon",
            "source": "ferdium_task",
            "prompt_tokens": 120,
            "visible_output_tokens": 350,
            "thought_tokens": 600,
            "latency_ms": 8400,
            "first_token_ms": 2100,
            "turn_started_at": t0 - 1.0,
            "turn_completed_at": time.time() + 1.0,
        },
    )
    assert ingested["ok"] is True
    assert ingested["mcp_calls_merged"] == 2
    assert ingested["cc_switch_synced"] is True
    assert ingested["pricing_model"] == "gemini-3.1-pro-preview"
    assert ingested["cache_read_tokens"] > 0
    assert float(ingested["total_cost_usd"]) > 0

    # Verify row landed in CC Switch SQLite
    conn = sqlite3.connect(str(cc_db))
    rows = conn.execute("SELECT model, pricing_model, session_id, input_tokens, output_tokens, cache_read_tokens FROM proxy_request_logs").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] == "gemini-4-neon"
    assert rows[0][1] == "gemini-3.1-pro-preview"
    assert rows[0][2] == "gemini-web:a9e0c622cacf9910"

    # Verify overview aggregation
    ov = get_usage_overview(state_root)
    assert ov["ok"] is True
    assert ov["summary"]["mcp_call_count"] >= 2
    assert len(ov["top_tools"]) == 2
    assert ov["cc_switch"]["exists"] is True
    assert "gemini-3.1-pro-preview" in ov["cc_switch"]["gemini_models"]

    # Verify pure-MCP real-time write-through to CC Switch ("跑一条写一条")
    record_mcp_call(
        state_root,
        tool_name="pc_run_python",
        base_name="run_python",
        caller="mobile_task",
        session_hint="c_mobile_only_01",
        args={"code": "print(1)"},
        result={"ok": True, "stdout": "1"},
        duration_ms=15.0,
    )
    conn = sqlite3.connect(str(cc_db))
    rt_rows = conn.execute(
        "SELECT request_id, session_id FROM proxy_request_logs WHERE session_id = 'gemini-web:mobile_only_01'"
    ).fetchall()
    conn.close()
    assert len(rt_rows) == 1
    assert rt_rows[0][0].startswith("webai2pc-call:")

    # Verify manual sync flushes calls recorded while sync was disabled
    save_usage_settings(state_root, {"cc_switch_sync_enabled": False})
    record_mcp_call(
        state_root,
        tool_name="pc_run_python",
        base_name="run_python",
        caller="mobile_task",
        session_hint="c_mobile_only_02",
        args={"code": "print(2)"},
        result={"ok": True, "stdout": "2"},
        duration_ms=12.0,
    )
    flush_res = sync_unsynced_mcp_sessions_to_cc_switch(state_root)
    assert flush_res["ok"] is True
    assert flush_res["synced_count"] >= 1

    clear_usage_history(state_root)
    ov_after = get_usage_overview(state_root)
    assert ov_after["summary"]["mcp_call_count"] == 0


def test_parallel_burst_no_cache_double_bill_and_window_isolation(tmp_path: Path) -> None:
    state_root = tmp_path / "state_iso"
    cc_db = tmp_path / "cc-switch-iso.db"
    _create_mock_cc_switch_db(cc_db)
    save_usage_settings(
        state_root,
        {
            "cc_switch_sync_enabled": True,
            "cc_switch_db_path": str(cc_db),
            "neon_pricing_target": "gemini-3.1-pro-preview",
        },
    )
    t0 = time.time()
    # Two rapid parallel calls in session A -> 2nd call within burst window should NOT re-charge prev_ctx
    record_mcp_call(
        state_root,
        tool_name="pc_read_file",
        base_name="read_file",
        session_hint="c_win_a",
        args={"path": "a.py"},
        result={"ok": True, "content": "x" * 2000},
        duration_ms=10.0,
    )
    record_mcp_call(
        state_root,
        tool_name="pc_read_file",
        base_name="read_file",
        session_hint="c_win_a",
        args={"path": "b.py"},
        result={"ok": True, "content": "y" * 2000},
        duration_ms=10.0,
    )
    # Concurrent call in session B
    record_mcp_call(
        state_root,
        tool_name="pc_search_code",
        base_name="search_code",
        session_hint="c_win_b",
        args={"pattern": "foo"},
        result={"ok": True, "matches": ["b.py:1"]},
        duration_ms=10.0,
    )

    ov = get_usage_overview(state_root)
    win_a_calls = [r for r in ov["realtime"] if r["session_key"] == "gemini-web:win_a"]
    assert len(win_a_calls) == 2
    assert all(r["cache_read_tokens"] == 0 for r in win_a_calls)

    # Browser turn for window A must NOT steal window B's MCP call
    ing_a = ingest_browser_turn(
        state_root,
        {
            "session_id": "gemini-web:win_a",
            "model": "gemini-4-neon",
            "prompt_tokens": 50,
            "visible_output_tokens": 100,
            "latency_ms": 2000,
            "turn_started_at": t0 - 1.0,
            "turn_completed_at": time.time() + 1.0,
        },
    )
    assert ing_a["mcp_calls_merged"] == 2


def test_generated_ferdium_and_tampermonkey_scripts() -> None:
    ferdium_js = build_task_tracker_script("http://127.0.0.1:8096", for_ferdium=True)
    tm_js = build_task_tracker_script("http://127.0.0.1:8096", for_ferdium=False)
    assert "module.exports = function" in ferdium_js
    assert "processSession" in ferdium_js
    assert "spark-thinking-steps" in ferdium_js
    assert "// ==UserScript==" in tm_js
    assert "http://127.0.0.1:8096/api/studio/usage/ingest" in tm_js


def test_official_gemini4_and_chatgpt_dot_pricing_routing(tmp_path: Path) -> None:
    state_root = tmp_path / "state_dot"
    cc_db = tmp_path / "cc-switch-dot.db"
    _create_mock_cc_switch_db(cc_db)
    save_usage_settings(
        state_root,
        {
            "cc_switch_sync_enabled": True,
            "cc_switch_db_path": str(cc_db),
        },
    )

    # 1. ChatGPT Dot caller auto-routes to chatgpt-dot session & gpt-6.2-astra official pricing ($8/$40/$0.40)
    record_mcp_call(
        state_root,
        tool_name="pc_read_file",
        base_name="read_file",
        caller="ChatGPT Dot",
        session_hint="",
        args={"path": "src/main.rs"},
        result={"ok": True, "content": "fn main() {}\n" * 50},
        duration_ms=25.0,
    )
    # 2. Gemini default call uses gemini-4-neon official pricing ($3/$15/$0.15) via builtin fallback
    record_mcp_call(
        state_root,
        tool_name="pc_find_files",
        base_name="find_files",
        caller="agent",
        session_hint="c_gem4_01",
        args={"pattern": "*.py"},
        result={"ok": True, "files": ["a.py", "b.py"]},
        duration_ms=12.0,
    )

    ov = get_usage_overview(state_root)
    sessions = {s["session_key"]: s for s in ov["sessions"]}
    assert "chatgpt-dot" in sessions
    assert sessions["chatgpt-dot"]["model"] == "gpt-6.2-astra"
    assert sessions["chatgpt-dot"]["pricing_model"] == "gpt-6.2-astra"
    assert sessions["chatgpt-dot"]["account_label"] == "ChatGPT Dot"
    assert float(sessions["chatgpt-dot"]["total_cost_usd"]) > 0

    assert "gemini-web:gem4_01" in sessions
    assert sessions["gemini-web:gem4_01"]["model"] == "gemini-4-neon"
    assert sessions["gemini-web:gem4_01"]["pricing_model"] == "gemini-4-neon"
    assert float(sessions["gemini-web:gem4_01"]["total_cost_usd"]) > 0

    # Verify CC Switch rows distinguish openai-official/codex/chatgpt_dot vs gemini-official/gemini/gemini_web
    conn = sqlite3.connect(str(cc_db))
    rows = {
        r[0]: r[1:]
        for r in conn.execute(
            "SELECT session_id, provider_id, app_type, provider_type, model, pricing_model FROM proxy_request_logs"
        ).fetchall()
    }
    conn.close()
    assert rows["chatgpt-dot"] == ("openai-official", "codex", "chatgpt_dot", "gpt-6.2-astra", "gpt-6.2-astra")
    assert rows["gemini-web:gem4_01"] == ("gemini-official", "gemini", "gemini_web", "gemini-4-neon", "gemini-4-neon")


def test_chatgpt_dot_auto_detect_without_caller(tmp_path: Path) -> None:
    state_root = tmp_path / "state_ua"
    cc_db = tmp_path / "cc-switch-ua.db"
    _create_mock_cc_switch_db(cc_db)
    save_usage_settings(
        state_root,
        {
            "cc_switch_sync_enabled": True,
            "cc_switch_db_path": str(cc_db),
        },
    )

    # Empty caller & session_hint, identified solely via OAuth client_platform
    record_mcp_call(
        state_root,
        tool_name="pc_read_file",
        base_name="read_file",
        caller="",
        session_hint="",
        args={"path": "README.md"},
        result={"ok": True, "content": "hello world"},
        duration_ms=10.0,
        client_platform="OpenAI ChatGPT",
        user_agent="openai-mcp/1.0.0",
    )
    # Ad-hoc caller ("audit-client") from OpenAI transport still bills as gpt-6.2-astra
    record_mcp_call(
        state_root,
        tool_name="pc_find_files",
        base_name="find_files",
        caller="audit-client",
        session_hint="audit-client",
        args={"pattern": "*.rs"},
        result={"ok": True, "files": ["main.rs"]},
        duration_ms=8.0,
        client_platform="Custom MCP Client",
        user_agent="openai-mcp/1.0.0",
    )

    ov = get_usage_overview(state_root)
    sessions = {s["session_key"]: s for s in ov["sessions"]}
    assert "chatgpt-dot" in sessions
    assert sessions["chatgpt-dot"]["model"] == "gpt-6.2-astra"
    assert sessions["chatgpt-dot"]["account_label"] == "ChatGPT Dot"
    assert "audit-client" in sessions
    assert sessions["audit-client"]["model"] == "gpt-6.2-astra"
    assert sessions["audit-client"]["account_label"] == "ChatGPT Dot"


