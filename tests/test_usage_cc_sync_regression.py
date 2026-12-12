"""External accounting invariants with synthetic tracker and CC Switch databases."""

import os
import sqlite3
import time
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cosmos_mcp.core import usage_tracker as tracker
from test_usage_tracker import _create_mock_cc_switch_db


def _rows(cc_db: Path):
    with closing(sqlite3.connect(cc_db)) as db:
        return db.execute(
            "SELECT request_id, session_id, input_tokens, output_tokens, cache_read_tokens "
            "FROM proxy_request_logs ORDER BY request_id"
        ).fetchall()


def _call(state, sid):
    tracker.record_mcp_call(
        state, tool_name="pc_read_file", base_name="read_file",
        session_hint=sid, args={"path": "sample.txt"}, result={"text": "synthetic"}, duration_ms=5,
    )


def _turn(state, sid, **overrides):
    now = time.time()
    return tracker.ingest_browser_turn(state, {
        "request_id": "webai2pc-task:regression",
        "session_id": sid,
        "model": "gpt-6.3-astra" if sid == "chatgpt-dot:confirmed" else "gemini-4-neon",
        "prompt_tokens": 17,
        "visible_output_tokens": 31,
        "turn_started_at": now - 30,
        "turn_completed_at": now,
        **overrides,
    })


def _expected_row(turn):
    return (turn["request_id"], turn["session_key"], turn["input_tokens"],
            turn["output_tokens"], turn["cache_read_tokens"])


class TestCCSync(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        tmp = Path(stack.enter_context(TemporaryDirectory()))
        data_keys = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME")
        stack.enter_context(patch.dict(os.environ, {k: str(tmp) for k in data_keys}))
        self.cc_db = tmp / "cc-switch.db"
        stack.enter_context(patch.object(tracker, "_default_cc_switch_db_path", return_value=self.cc_db))
        _create_mock_cc_switch_db(self.cc_db)
        self.state = tmp / "tracker"
        tracker.save_usage_settings(self.state, {"cc_switch_db_path": str(self.cc_db), "cc_switch_sync_enabled": True})

    def assert_consolidation(self, sid):
        state, cc_db = self.state, self.cc_db
        other = "gemini-web:unrelated"
        _call(state, other)
        _call(state, sid)
        before = _rows(cc_db)
        self.assertEqual(len(before), 2)
        unrelated, = [row for row in before if row[1] == other]
        turn = _turn(state, sid)
        self.assertEqual(turn["mcp_calls_merged"], 1)
        self.assertTrue(turn["cc_switch_synced"])
        self.assertEqual(_rows(cc_db), sorted([unrelated, _expected_row(turn)]))

    def test_dot_replaces_only_the_merged_call(self):
        self.assert_consolidation("chatgpt-dot:confirmed")

    def test_gemini_replaces_only_the_merged_call(self):
        self.assert_consolidation("gemini-web:control")

    def test_failed_turn_write_preserves_provisional_charge_until_retry(self):
        self.check_failed_turn("RAISE(ABORT, 'synthetic write failure')")

    def test_silently_ignored_write_must_not_be_marked_synced(self):
        self.check_failed_turn("RAISE(IGNORE)")

    def check_failed_turn(self, sqlite_failure):
        state, cc_db = self.state, self.cc_db
        sid = "gemini-web:retry"
        _call(state, sid)
        before = _rows(cc_db)
        self.assertEqual(len(before), 1)
        with closing(sqlite3.connect(cc_db)) as db:
            db.execute(f"""
                CREATE TRIGGER reject_turn BEFORE INSERT ON proxy_request_logs
                WHEN NEW.request_id = 'webai2pc-task:regression'
                BEGIN SELECT {sqlite_failure}; END
            """)
            db.commit()
        turn = _turn(state, sid)
        self.assertEqual(turn["mcp_calls_merged"], 1)
        self.assertFalse(turn["cc_switch_synced"])
        self.assertEqual(_rows(cc_db), before)
        with closing(sqlite3.connect(cc_db)) as db:
            db.execute("DROP TRIGGER reject_turn")
            db.commit()
        tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)
        self.assertEqual(_rows(cc_db), [_expected_row(turn)])

    def test_manual_sync_exports_pending_turn_exactly_once(self):
        state, cc_db = self.state, self.cc_db
        tracker.save_usage_settings(state, {"cc_switch_sync_enabled": False})
        turn = _turn(state, "gemini-web:pending")
        self.assertFalse(turn["cc_switch_synced"])
        self.assertEqual(_rows(cc_db), [])
        result = tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)
        self.assertTrue(result["ok"])
        self.assertEqual(result["synced_count"], 1)
        self.assertEqual(_rows(cc_db), [_expected_row(turn)])
        again = tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)
        self.assertTrue(again["ok"])
        self.assertEqual(again["synced_count"], 0)
        self.assertEqual(_rows(cc_db), [_expected_row(turn)])

    def test_retry_verifies_existing_destination_without_rewriting(self):
        # Emulate destination commit followed by a lost local synchronization acknowledgement.
        state, cc_db = self.state, self.cc_db
        tracker.save_usage_settings(state, {"cc_switch_sync_enabled": False})
        turn = _turn(state, "gemini-web:ack", created_at=1700000000)
        self.assertEqual(tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)["synced_count"], 1)
        with closing(sqlite3.connect(cc_db)) as dest:
            expected = dest.execute("SELECT * FROM proxy_request_logs").fetchall()
            self.assertEqual(dest.execute("SELECT created_at FROM proxy_request_logs").fetchone(), (1700000000,))
        with closing(sqlite3.connect(state / tracker.USAGE_DB_FILENAME)) as local:
            local.execute("UPDATE task_turns SET cc_switch_synced=0 WHERE request_id=?", (turn["request_id"],))
            local.commit()
        self.assertEqual(tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)["synced_count"], 1)
        with closing(sqlite3.connect(cc_db)) as dest:
            self.assertEqual(dest.execute("SELECT * FROM proxy_request_logs").fetchall(), expected)
        self.assertEqual(tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)["synced_count"], 0)

    def test_destination_id_collision_does_not_retire_or_overwrite(self):
        state, cc_db = self.state, self.cc_db
        sid = "gemini-web:collision"
        _call(state, sid)
        with closing(sqlite3.connect(cc_db)) as db:
            db.execute("""INSERT INTO proxy_request_logs
                (request_id, session_id, input_tokens, output_tokens, cache_read_tokens)
                VALUES ('webai2pc-task:regression', 'different-owner', 7, 11, 0)""")
            db.commit()
        before = _rows(cc_db)
        self.assertEqual(len(before), 2)
        self.assertFalse(_turn(state, sid)["cc_switch_synced"])
        self.assertEqual(_rows(cc_db), before)
        res = tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)
        self.assertEqual(res["synced_count"], 0)
        self.assertFalse(res["ok"])
        self.assertEqual(_rows(cc_db), before)

    def test_failed_provisional_delete_rolls_back_destination_insert(self):
        state, cc_db = self.state, self.cc_db
        sid = "chatgpt-dot:confirmed"
        _call(state, sid)
        before = _rows(cc_db)
        with closing(sqlite3.connect(cc_db)) as db:
            db.execute("""CREATE TRIGGER keep_call BEFORE DELETE ON proxy_request_logs
                          BEGIN SELECT RAISE(IGNORE); END""")
            db.commit()
        turn = _turn(state, sid)
        self.assertFalse(turn["cc_switch_synced"])
        self.assertEqual(_rows(cc_db), before)
        with closing(sqlite3.connect(cc_db)) as db:
            db.execute("DROP TRIGGER keep_call")
            db.commit()
        tracker.sync_unsynced_mcp_sessions_to_cc_switch(state)
        self.assertEqual(_rows(cc_db), [_expected_row(turn)])
