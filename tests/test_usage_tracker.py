"""Unit tests for Task & MCP Token Usage Tracker, CC Switch WAL sync, and Ferdium user.js."""

from __future__ import annotations

from contextlib import closing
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
    for script in (ferdium_js, tm_js):
        assert "requestId: 'webai2pc-task:' + nonce" in script
        assert "request_id: turn.requestId" in script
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


def test_zero_overhead_charges_only_observed_tokens(tmp_path: Path) -> None:
    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "system_overhead_tokens": 0,
                                  "mcp_schema_tokens": 0, "cc_switch_sync_enabled": True})
    record_mcp_call(tmp_path, tool_name="t", base_name="t", session_hint="standalone", result="hello")
    expected = estimate_payload_size_and_tokens("hello")[1]
    with closing(sqlite3.connect(cc)) as db:
        assert db.execute("SELECT input_tokens FROM proxy_request_logs").fetchone() == (expected,)
    turn = ingest_browser_turn(tmp_path, {"session_id": "browser", "prompt_tokens": 7})
    assert turn["input_tokens"] == 7


def test_zero_transport_status_reaches_both_databases(tmp_path: Path) -> None:
    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})
    for req, extra in [("failed", {"status_code": 0}), ("omitted", {}), ("null", {"status_code": None})]:
        ingest_browser_turn(tmp_path, {"session_id": req, "request_id": req, **extra})
    with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db:
        assert list(db.execute("SELECT status_code, is_error FROM task_turns ORDER BY id")) == [(0, 1), (200, 0), (200, 0)]
    with closing(sqlite3.connect(cc)) as db:
        assert list(db.execute("SELECT status_code FROM proxy_request_logs ORDER BY rowid")) == [(0,), (200,), (200,)]


def test_browser_retry_preserves_attribution_and_does_not_consume_new_calls(tmp_path: Path) -> None:
    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})
    payload = {"session_id": "retry", "request_id": "turn-one", "prompt_tokens": 30,
               "visible_output_tokens": 40, "turn_started_at": time.time() - 5,
               "turn_completed_at": time.time() + 5}
    record_mcp_call(tmp_path, tool_name="one", base_name="one", session_hint="retry", result="original")
    original = ingest_browser_turn(tmp_path, payload)
    record_mcp_call(tmp_path, tool_name="two", base_name="two", session_hint="retry", result="must stay pending")
    def snapshot():
        with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db, closing(sqlite3.connect(cc)) as ext:
            return [list(db.execute("SELECT * FROM " + table)) for table in
                    ("task_turns", "mcp_tool_calls", "task_sessions")] + [list(ext.execute("SELECT * FROM proxy_request_logs"))]
    before = snapshot()
    assert original["mcp_calls_merged"] == 1
    assert ingest_browser_turn(tmp_path, dict(payload)) == original
    assert snapshot() == before
    assert not ingest_browser_turn(tmp_path, dict(payload, visible_output_tokens=80))["ok"]
    assert snapshot() == before
    # Never disclose a different session's original receipt for a colliding key.
    assert not ingest_browser_turn(tmp_path, dict(payload, session_id="elsewhere"))["ok"]
    assert snapshot() == before


def test_browser_merge_replaces_precounted_steps_in_established_session(tmp_path: Path) -> None:
    from decimal import Decimal

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})
    first = ingest_browser_turn(tmp_path, {"session_id": "existing", "request_id": "turn-a",
                                          "prompt_tokens": 20, "visible_output_tokens": 90, "latency_ms": 111})
    record_mcp_call(tmp_path, tool_name="one", base_name="one", session_hint="existing",
                    args="arg", result="result", is_error=True, duration_ms=30)
    second = ingest_browser_turn(tmp_path, {"session_id": "existing", "request_id": "turn-b",
                                           "prompt_tokens": 25, "visible_output_tokens": 80, "latency_ms": 222})
    assert second["mcp_calls_merged"] == 1
    with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db:
        db.row_factory = sqlite3.Row
        session = db.execute("SELECT * FROM task_sessions WHERE session_key='existing'").fetchone()
        assert (session["turn_count"], session["mcp_call_count"], session["error_count"], session["latency_ms"]) == (2, 1, 1, 333)
        for field in ("input_tokens", "cache_read_tokens", "output_tokens", "reasoning_tokens"):
            assert session[field] == first[field] + second[field]
        assert Decimal(session["total_cost_usd"]) == Decimal(first["total_cost_usd"]) + Decimal(second["total_cost_usd"])
        assert session["mcp_arg_tokens"] == second["mcp_arg_tokens"]
        assert session["mcp_result_tokens"] == second["mcp_result_tokens"]
        assert session["cumulative_context_tokens"] == (first["input_tokens"] + 90 + 25 + 80
                                                       + second["mcp_arg_tokens"] + second["mcp_result_tokens"])
    with closing(sqlite3.connect(cc)) as db:
        assert list(db.execute("SELECT request_id FROM proxy_request_logs ORDER BY request_id")) == [("turn-a",), ("turn-b",)]

def test_partial_merge_keeps_unmatched_calls_and_moves_anonymous_owner(tmp_path: Path) -> None:
    from unittest.mock import patch

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})
    def call(session, result):
        record_mcp_call(tmp_path, tool_name="t", base_name="t", session_hint=session, result=result)
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=1000.0):
        call("partial", "remains independent")
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=1100.0):
        call("partial", "roll up")
        call("", "anonymous to merge")
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=1101.0):
        merged = ingest_browser_turn(tmp_path, {"session_id": "partial", "request_id": "part",
            "prompt_tokens": 15, "turn_started_at": 1099.0, "turn_completed_at": 1101.0})
    assert merged["mcp_calls_merged"] == 2
    with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db:
        db.row_factory = sqlite3.Row
        sessions = list(db.execute("SELECT * FROM task_sessions"))
        assert len(sessions) == 1
        session = sessions[0]
        assert (session["session_key"], session["mcp_call_count"], session["turn_count"]) == ("partial", 3, 2)
        pending = db.execute("SELECT * FROM mcp_tool_calls WHERE ingested_turn_id=''").fetchone()
        assert pending["ts"] == 1000
        for field in ("input_tokens", "cache_read_tokens", "output_tokens"):
            assert session[field] == pending["step_" + field] + merged[field]
    with closing(sqlite3.connect(cc)) as db:
        assert {row[0] for row in db.execute("SELECT request_id FROM proxy_request_logs")} == {pending["cc_request_id"], "part"}


def test_legacy_pending_step_columns_and_concurrent_retry(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from cosmos_mcp.core import usage_tracker

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})
    payload = {"session_id": "legacy", "request_id": "a", "prompt_tokens": 19}
    first = ingest_browser_turn(tmp_path, payload)
    record_mcp_call(tmp_path, tool_name="t", base_name="t", session_hint="legacy", result="old step")
    db_path = tmp_path / "usage_tracker.sqlite3"
    # Recreate last release's column layout in this synthetic database.
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("ALTER TABLE mcp_tool_calls DROP COLUMN step_turn_inc")
        db.execute("ALTER TABLE mcp_tool_calls DROP COLUMN step_context_delta")
        db.execute("ALTER TABLE task_turns DROP COLUMN ingest_signature")
        db.commit()
    usage_tracker._INITIALIZED_DBS.discard(str(db_path.resolve()))
    assert ingest_browser_turn(tmp_path, payload) == first  # old receipts remain readable
    second_payload = dict(payload, request_id="b", visible_output_tokens=30)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: ingest_browser_turn(tmp_path, second_payload), range(8)))
    assert all(result == results[0] for result in results)
    assert results[0]["mcp_calls_merged"] == 1
    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("SELECT turn_count, mcp_call_count FROM task_sessions").fetchone() == (2, 1)
        assert db.execute("SELECT COUNT(*) FROM task_turns").fetchone() == (2,)


def test_chatgpt_dot_idle_reset_anon_cap_and_start_ts_parallel_burst(tmp_path: Path) -> None:
    from unittest.mock import patch
    from cosmos_mcp.core import usage_tracker

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})

    # 1. Initial call on anonymous chatgpt-dot bucket
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=1000.0):
        record_mcp_call(
            tmp_path, tool_name="pc_run_command", base_name="run_command",
            client_platform="ChatGPT", args={"cmd": "echo 1"}, result="x" * 2000, duration_ms=500.0,
        )

    # 2. Long-running parallel call: started at t=1001.0 (dt=1s <= 4s) but finished at t=1013.0 (duration=12s)
    #    Must NOT re-bill prev_ctx as step_cache_read_tokens!
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=1013.0):
        record_mcp_call(
            tmp_path, tool_name="pc_cua_window", base_name="cua_window",
            client_platform="ChatGPT", args={"action": "capture"}, result="y" * 2000, duration_ms=12000.0,
        )

    # 3. Sequential call 60s later (started at t=1073.0, finished at t=1075.0) -> hits prefix cache
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=1075.0):
        record_mcp_call(
            tmp_path, tool_name="pc_read_file", base_name="read_file",
            client_platform="ChatGPT", args={"path": "a.py"}, result="z" * 2000, duration_ms=2000.0,
        )

    # 4. Idle gap > ANONYMOUS_SESSION_IDLE_RESET_SEC (1800s)
    #    Must reset prev_ctx = 0 instead of charging stale context as uncached input!
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=2950.0):
        record_mcp_call(
            tmp_path, tool_name="pc_run_command", base_name="run_command",
            client_platform="ChatGPT", args={"cmd": "echo 2"}, result="ok", duration_ms=1000.0,
        )

    with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            "SELECT * FROM mcp_tool_calls WHERE session_key='chatgpt-dot' ORDER BY id ASC"
        ).fetchall()
        assert len(rows) == 4
        # Call 2: parallel burst via start_ts -> 0 cache read, 0 turn_inc
        assert rows[1]["step_cache_read_tokens"] == 0
        assert rows[1]["step_turn_inc"] == 0
        # Call 3: sequential within TTL -> cache hit > 0, turn_inc == 1
        assert rows[2]["step_cache_read_tokens"] > 14000
        assert rows[2]["step_turn_inc"] == 1
        # Call 4: after >300s idle -> reset to fresh overhead (~14200 + tiny result), NOT prev_ctx + result
        assert rows[3]["step_cache_read_tokens"] == 0
        assert rows[3]["step_input_tokens"] < 15000
        assert rows[3]["step_turn_inc"] == 1

    # 5. Anonymous bucket cap stays <= ANONYMOUS_MAX_CONTEXT_TOKENS (500k), never 1M
    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=2960.0):
        record_mcp_call(
            tmp_path, tool_name="pc_read_file", base_name="read_file",
            client_platform="ChatGPT", args={"path": "big.txt"}, result="word " * 600000, duration_ms=100.0,
        )
    with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db:
        db.row_factory = sqlite3.Row
        sess = db.execute("SELECT * FROM task_sessions WHERE session_key='chatgpt-dot'").fetchone()
        assert sess["cumulative_context_tokens"] <= usage_tracker.ANONYMOUS_MAX_CONTEXT_TOKENS


def test_chatgpt_dot_browser_merge_retires_anonymous_dot_and_isolates_gemini(tmp_path: Path) -> None:
    from unittest.mock import patch

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})

    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=2000.0):
        record_mcp_call(tmp_path, tool_name="t_dot", base_name="t_dot", client_platform="ChatGPT", result="dot res")
        record_mcp_call(tmp_path, tool_name="t_gem", base_name="t_gem", client_platform="Gemini Web", result="gem res")

    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=2001.0):
        merged = ingest_browser_turn(tmp_path, {
            "session_id": "chatgpt-dot:conv1",
            "request_id": "dot-turn-1",
            "model": "gpt-6.2-astra",
            "prompt_tokens": 20,
            "visible_output_tokens": 30,
            "turn_started_at": 1999.0,
            "turn_completed_at": 2001.0,
        })
    assert merged["ok"] is True
    assert merged["mcp_calls_merged"] == 1
    with closing(sqlite3.connect(cc)) as db:
        rids = {r[0] for r in db.execute("SELECT request_id FROM proxy_request_logs")}
        assert "dot-turn-1" in rids
        # Gemini provisional call remains untouched, ChatGPT Dot provisional call was retired
        assert len(rids) == 2


def test_streamable_http_mcp_sid_merges_and_retires_in_cc_switch(tmp_path: Path) -> None:
    from unittest.mock import patch

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})

    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=3000.0):
        record_mcp_call(
            tmp_path, tool_name="pc_read_file", base_name="read_file",
            session_hint="mcp-sid:s_abc123", args={"path": "a.py"}, result="hello" * 200, duration_ms=40.0,
        )
        record_mcp_call(
            tmp_path, tool_name="pc_read_file", base_name="read_file",
            session_hint="chatgpt-dot:s_xyz789", client_platform="ChatGPT", args={"path": "b.py"}, result="world" * 200, duration_ms=40.0,
        )

    with patch("cosmos_mcp.core.usage_tracker.time.time", return_value=3001.0):
        gem_turn = ingest_browser_turn(tmp_path, {
            "session_id": "gemini-web:conv_gem_1",
            "request_id": "gem-sid-turn-1",
            "model": "gemini-4-neon",
            "prompt_tokens": 50,
            "visible_output_tokens": 120,
            "turn_started_at": 2999.0,
            "turn_completed_at": 3001.0,
        })
        dot_turn = ingest_browser_turn(tmp_path, {
            "session_id": "chatgpt-dot:conv_dot_1",
            "request_id": "dot-sid-turn-1",
            "model": "gpt-6.2-astra",
            "prompt_tokens": 50,
            "visible_output_tokens": 120,
            "turn_started_at": 2999.0,
            "turn_completed_at": 3001.0,
        })
    assert gem_turn["mcp_calls_merged"] == 1
    assert dot_turn["mcp_calls_merged"] == 1
    with closing(sqlite3.connect(cc)) as db:
        rids = {r[0] for r in db.execute("SELECT request_id FROM proxy_request_logs")}
        assert rids == {"gem-sid-turn-1", "dot-sid-turn-1"}


def test_sequential_2s_gap_not_swallowed_by_burst_window(tmp_path: Path) -> None:
    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": False})

    record_mcp_call(
        tmp_path, tool_name="pc_find_files", base_name="find_files",
        session_hint="c_seq_gap", args={"path": "."}, result="file.py\n" * 100,
        duration_ms=50.0, recorded_ts=4000.0,
    )
    # 2.2s later (> 1.5s burst window) -> sequential LLM step MUST count prefix cache read!
    record_mcp_call(
        tmp_path, tool_name="pc_read_file", base_name="read_file",
        session_hint="c_seq_gap", args={"path": "file.py"}, result="code\n" * 100,
        duration_ms=50.0, recorded_ts=4002.25,
    )
    with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT * FROM mcp_tool_calls WHERE session_key='gemini-web:seq_gap' ORDER BY id ASC").fetchall()
        assert len(rows) == 2
        assert rows[1]["step_cache_read_tokens"] > 14000
        assert rows[1]["step_turn_inc"] == 1


def test_media_strip_plain_text_blocks_and_base64_model_args() -> None:
    # Plain text content_blocks must NOT add phantom 258 image tokens
    _, t_plain = estimate_payload_size_and_tokens({
        "ok": True,
        "content_blocks": [{"type": "text", "text": "hello world"}],
    }, strip_media=True)
    assert t_plain < 100

    # Model-generated Base64 args (strip_media=False) must NOT be collapsed to 258 tokens
    _, t_b64_arg = estimate_payload_size_and_tokens(
        {"path": "out.bin", "encoding": "base64", "content": "A" * 40000},
        strip_media=False,
    )
    assert t_b64_arg > 5000


def test_ingest_browser_turn_step_ttl_anon_reset_and_overview_fields(tmp_path: Path) -> None:
    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": False})

    # Step 1 at t=5000, Step 2 at t=5360 (360s gap > CACHE_TTL_SEC=300)
    record_mcp_call(
        tmp_path, tool_name="pc_run_command", base_name="run_command",
        session_hint="c_ttl_test", args={"cmd": "build"}, result="ok" * 100,
        duration_ms=100.0, recorded_ts=5000.0,
    )
    record_mcp_call(
        tmp_path, tool_name="pc_read_file", base_name="read_file",
        session_hint="c_ttl_test", args={"path": "log.txt"}, result="done" * 100,
        duration_ms=100.0, recorded_ts=5360.0,
    )
    res = ingest_browser_turn(tmp_path, {
        "session_id": "gemini-web:ttl_test",
        "request_id": "ttl-turn-1",
        "prompt_tokens": 50,
        "visible_output_tokens": 80,
        "turn_started_at": 4999.0,
        "turn_completed_at": 5361.0,
    })
    assert res["mcp_calls_merged"] == 2
    # Step 2 expired cache (>300s) -> billed to input_tokens instead of cache_read_tokens
    assert res["input_tokens"] > 28000

    ov = get_usage_overview(tmp_path)
    assert "uncached_input_share_pct" in ov["summary"]
    assert "total_input_tokens" in ov["summary"]
    ingested_mcp = [r for r in ov["realtime"] if r["kind"] == "mcp_call"]
    assert len(ingested_mcp) == 2
    assert all(r["ingested"] is True for r in ingested_mcp)


def test_userscript_guards_prev_resp_and_model_reset() -> None:
    js = build_task_tracker_script("http://127.0.0.1:8096", for_ferdium=False)
    assert "prevLastResp" in js
    assert "__webai2pcFinalized" in js
    assert "lastKnownSessionId" in js
    assert "setTimeout(finalizeTurn, 4500)" in js
    assert "fileChips" in js
    assert "*://chatgpt.com/*" in js
    assert "*://chat.openai.com/*" in js
    assert 'data-message-author-role="assistant"' in js
    assert "chatgpt-dot:" in js


def test_pure_mcp_implicit_reasoning_fallback_and_browser_supersede(tmp_path: Path) -> None:
    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": False})

    record_mcp_call(
        tmp_path, tool_name="pc_find_files", base_name="find_files",
        session_hint="chatgpt-dot", client_platform="ChatGPT",
        args={"path": "."}, result="a.py", duration_ms=50.0, recorded_ts=6000.0,
    )
    # 20s thinking pause before next step -> adds implicit reasoning (~(20-1.5)*45 = 832 tokens)
    record_mcp_call(
        tmp_path, tool_name="pc_read_file", base_name="read_file",
        session_hint="chatgpt-dot", client_platform="ChatGPT",
        args={"path": "a.py"}, result="print(1)", duration_ms=50.0, recorded_ts=6020.05,
    )
    with closing(sqlite3.connect(tmp_path / "usage_tracker.sqlite3")) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT arg_tokens, step_output_tokens FROM mcp_tool_calls ORDER BY id ASC").fetchall()
        assert rows[1]["step_output_tokens"] > rows[1]["arg_tokens"] + 500





