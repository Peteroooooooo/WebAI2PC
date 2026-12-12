"""Accounting contracts: local calendar days and attribution at recording time."""

import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from cosmos_mcp.core import usage_tracker as usage


def test_today_and_today_cost_start_at_local_midnight(tmp_path: Path) -> None:
    usage.save_usage_settings(tmp_path, {"cc_switch_db_path": str(tmp_path / "offline.db"), "cc_switch_sync_enabled": False})
    midnight = datetime(2026, 12, 12).timestamp()
    for sid, ts in [("yesterday", midnight - 1), ("today", midnight)]:
        usage.record_mcp_call(tmp_path, tool_name="t", base_name="t", session_hint=sid,
                              args="test", result="sample", recorded_ts=ts)
    with patch.object(usage.time, "time", return_value=midnight + 60):
        today = usage.get_usage_overview(tmp_path, range_key="today")
        history = usage.get_usage_overview(tmp_path)
    assert [r["session_key"] for r in today["realtime"]] == ["today"]
    assert history["summary"]["total_calls"] == 2
    assert history["summary"]["today_cost_usd"] == today["summary"]["total_cost_usd"]
    assert history["summary"]["today_cost_usd"] != history["summary"]["total_cost_usd"]


def test_call_model_snapshot_survives_config_changes_and_legacy_migration(tmp_path: Path) -> None:
    usage.save_usage_settings(tmp_path, {"cc_switch_db_path": str(tmp_path / "offline.db"), "cc_switch_sync_enabled": False})

    def record(tool: str) -> None:
        usage.record_mcp_call(tmp_path, tool_name=tool, base_name=tool, client_platform="ChatGPT",
                              args="test", result="sample")

    record("legacy")
    path = tmp_path / usage.USAGE_DB_FILENAME
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("ALTER TABLE mcp_tool_calls DROP COLUMN step_model")
    usage._INITIALIZED_DBS.discard(str(path.resolve()))
    for model in ("gpt-6.2-sol", "gpt-6.3-astra"):
        usage.save_usage_settings(tmp_path, {"default_chatgpt_dot_model": model})
        record(model)
    overview = usage.get_usage_overview(tmp_path)
    models = {r["tool_or_step"]: r["model"] for r in overview["realtime"]}
    assert models == {"legacy": "", "gpt-6.2-sol": "gpt-6.2-sol", "gpt-6.3-astra": "gpt-6.3-astra"}
    assert "gpt-6.2-sol" in overview["filters"]["models"]
    historical = usage.get_usage_overview(tmp_path, model_filter="gpt-6.2-sol")
    assert historical["summary"]["mcp_call_count"] == historical["summary"]["session_count"] == 1


def test_manual_sync_uses_recorded_model_and_leaves_unattributed_history(tmp_path: Path) -> None:
    from test_usage_tracker import _create_mock_cc_switch_db

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    usage.save_usage_settings(tmp_path, {
        "cc_switch_db_path": str(cc), "cc_switch_sync_enabled": False,
        "default_chatgpt_dot_model": "gpt-6.2-sol",
    })
    for name in ("unknown", "known"):
        usage.record_mcp_call(tmp_path, tool_name=name, base_name=name,
                              session_hint="mcp-sid:fixture", client_platform="OpenAI",
                              args={}, result={})
    with closing(sqlite3.connect(tmp_path / usage.USAGE_DB_FILENAME)) as db, db:
        db.execute("UPDATE mcp_tool_calls SET step_model = '' WHERE tool_name = 'unknown'")
    usage.save_usage_settings(tmp_path, {"default_chatgpt_dot_model": "gpt-6.3-astra"})
    usage.record_mcp_call(tmp_path, tool_name="later", base_name="later",
                          session_hint="mcp-sid:fixture", client_platform="OpenAI",
                          args={}, result={})
    report = usage.sync_unsynced_mcp_sessions_to_cc_switch(tmp_path)
    assert not report["ok"] and report["synced_count"] == 2
    assert "模型快照" in report["error"]
    with closing(sqlite3.connect(cc)) as db:
        rows = db.execute("SELECT model FROM proxy_request_logs ORDER BY model").fetchall()
    assert rows == [("gpt-6.2-sol",), ("gpt-6.3-astra",)]


def test_browser_anonymous_turns_do_not_reuse_other_window_context(tmp_path: Path) -> None:
    usage.save_usage_settings(tmp_path, {"cc_switch_db_path": str(tmp_path / "offline.db"), "cc_switch_sync_enabled": False})
    result = []
    for i in range(2):
        result.append(usage.ingest_browser_turn(tmp_path, {
            "session_id": "chatgpt-dot:new", "request_id": str(i),
            "prompt_tokens": 3000, "visible_output_tokens": 5,
            "turn_started_at": 1000 + i * 15, "turn_completed_at": 1010 + i * 15,
        }))
    assert all(row["ok"] and row["cache_read_tokens"] == 0 for row in result)
    assert result[0]["input_tokens"] == result[1]["input_tokens"]


def test_manual_sync_does_not_double_count_a_call_merged_in_flight(tmp_path: Path) -> None:
    from test_usage_tracker import _create_mock_cc_switch_db

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    usage.save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": False})
    sid = "gemini-web:race"
    usage.record_mcp_call(tmp_path, tool_name="read", base_name="read", session_hint=sid,
                          args="test", result="sample", recorded_ts=3000)
    write = usage._sync_record_to_cc_switch
    turn = {}

    def merge_before_local_ack(*args, **kwargs):
        receipt = write(*args, **kwargs)
        assert receipt[0]
        # The destination has committed the step, but local cc_switch_synced is still false.
        turn.update(usage.ingest_browser_turn(tmp_path, {
            "session_id": sid, "request_id": "webai2pc-task:race",
            "prompt_tokens": 17, "visible_output_tokens": 31,
            "turn_started_at": 2999, "turn_completed_at": 3001,
        }))
        return receipt

    with patch.object(usage, "_sync_record_to_cc_switch", merge_before_local_ack):
        usage.sync_unsynced_mcp_sessions_to_cc_switch(tmp_path)
    assert turn["mcp_calls_merged"] == 1
    assert usage.sync_unsynced_mcp_sessions_to_cc_switch(tmp_path)["ok"]
    with closing(sqlite3.connect(cc)) as db:
        rows = db.execute("SELECT request_id, input_tokens, output_tokens, cache_read_tokens FROM proxy_request_logs").fetchall()
    assert rows == [(turn["request_id"], turn["input_tokens"], turn["output_tokens"], turn["cache_read_tokens"])]


def test_late_provisional_write_retires_only_after_matching_turn_commits(tmp_path: Path) -> None:
    from test_usage_tracker import _create_mock_cc_switch_db

    cc = tmp_path / "cc.db"
    _create_mock_cc_switch_db(cc)
    usage.save_usage_settings(tmp_path, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": True})
    sid = "gemini-web:owner"
    usage.record_mcp_call(tmp_path, tool_name="read", base_name="read", session_hint=sid,
                          args="test", result="sample")
    with closing(sqlite3.connect(cc)) as db, db:
        step, = db.execute("SELECT request_id FROM proxy_request_logs").fetchone()
        usage._retire_replaced_cc_call(db, step, sid, "turn")
        assert db.execute("SELECT request_id FROM proxy_request_logs").fetchall() == [(step,)]
        db.execute("INSERT INTO proxy_request_logs "
                   "(request_id, session_id, request_model, data_source) VALUES (?, ?, ?, ?)",
                   ("turn", "gemini-web:other", "webai2pc-task/fixture", "proxy"))
        usage._retire_replaced_cc_call(db, step, sid, "turn")
        assert db.execute("SELECT request_id FROM proxy_request_logs WHERE request_id = ?", (step,)).fetchone()
        db.execute("UPDATE proxy_request_logs SET session_id = ? WHERE request_id = 'turn'", (sid,))
        usage._retire_replaced_cc_call(db, step, sid, "turn")
        assert db.execute("SELECT request_id FROM proxy_request_logs").fetchall() == [("turn",)]
