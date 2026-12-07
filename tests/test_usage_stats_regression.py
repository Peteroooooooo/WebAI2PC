"""Regression coverage for the Usage dashboard's filtered account and sync views."""
import sqlite3
import unittest
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cosmos_mcp.core import usage_tracker as usage


NOW = 1_800_000_000
SESSION = "gemini-web:synthetic-dashboard"


class UsageStatsRegression(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state"
        self.cc = cc = Path(tmp.name) / "fake-cc.db"
        fake_default = patch.object(usage, "_default_cc_switch_db_path", return_value=cc)
        fake_default.start()
        self.addCleanup(fake_default.stop)
        with closing(sqlite3.connect(cc)) as conn:
            conn.executescript("""
                CREATE TABLE model_pricing(model_id, input_cost_per_million, output_cost_per_million,
                    cache_read_cost_per_million, cache_creation_cost_per_million);
                INSERT INTO model_pricing VALUES ('test-model', '2', '5', '1', '0');
                CREATE TABLE proxy_request_logs(provider_type);
            """)
        usage.save_usage_settings(self.state, {"cc_switch_db_path": str(cc), "cc_switch_sync_enabled": False})

    def turn(self, at, size, model="test-model"):
        with patch.object(usage.time, "time", return_value=at):
            row = usage.ingest_browser_turn(self.state, {
                "session_id": SESSION, "account_label": "Synthetic", "model": model,
                "prompt_tokens": size, "visible_output_tokens": size * 2, "thought_tokens": size,
            })
        self.assertTrue(row["ok"])
        return row

    def overview(self, key, **filters):
        with patch.object(usage.time, "time", return_value=NOW):
            return usage.get_usage_overview(self.state, range_key=key, **filters)

    def test_account_excludes_old_turn_in_still_active_session(self):
        old = self.turn(NOW - 8 * 86400, 17)
        recent = self.turn(NOW - 3600, 41)
        for key, turns in [("all", [old, recent]), ("7d", [recent])]:
            with self.subTest(key=key):
                overview = self.overview(key, limit_calls=1)
                account, = overview["accounts"]
                self.assertEqual(account["account_label"], "Synthetic")
                self.assertEqual(account["session_count"], 1)
                self.assertEqual(overview["summary"]["total_calls"], len(turns))
                for name in ("input_tokens", "cache_read_tokens", "output_tokens", "reasoning_tokens", "total_cost_usd"):
                    expected = sum(Decimal(str(row[name])) for row in turns)
                    self.assertEqual(Decimal(str(overview["summary"][name])), expected, name)
                    self.assertEqual(Decimal(str(account[name])), expected, name)
                self.assertEqual(account["calls"], len(turns))

    def test_merged_mcp_does_not_imply_synced(self):
        with patch.object(usage.time, "time", return_value=NOW - 1):
            usage.record_mcp_call(self.state, tool_name="synthetic", base_name="synthetic", caller="agent",
                                  session_hint=SESSION, args={"n": 1}, result={"ok": True},
                                  is_error=True, duration_ms=3)
        turn = self.turn(NOW, 12)
        self.assertEqual(turn["mcp_calls_merged"], 1)
        self.assertFalse(turn["cc_switch_synced"])
        view = self.overview("all")
        self.assertEqual(view["cc_switch"]["gemini_web_rows"], 0)
        self.assertNotIn("error", view["cc_switch"])
        statuses = {row["kind"]: row["cc_switch_synced"] for row in view["realtime"]}
        self.assertEqual(statuses, {"task_turn": False, "mcp_call": False})

        account, = view["accounts"]
        self.assertEqual(account["calls"], view["summary"]["total_calls"])
        self.assertEqual(account["failed"], view["summary"]["failed_count"])
        self.assertEqual((account["calls"], account["failed"]), (2, 1))
        for name in ("input_tokens", "output_tokens", "total_cost_usd"):
            self.assertEqual(account[name], turn[name], name)

        # Historical rows can still carry the old provisional sync bit after merge.
        with closing(sqlite3.connect(self.state / usage.USAGE_DB_FILENAME)) as local, local:
            local.execute("UPDATE mcp_tool_calls SET cc_switch_synced=1")
            local.execute("DELETE FROM task_turns WHERE request_id=?", (turn["request_id"],))
        orphan, = self.overview("all")["realtime"]
        self.assertEqual(orphan["kind"], "mcp_call")
        self.assertFalse(orphan["cc_switch_synced"])

    def test_neon_pricing_uses_exact_cc_row_before_configured_fallback(self):
        usage.save_usage_settings(self.state, {
            "neon_pricing_target": "test-model", "model_pricing_map": {"generic-model": "test-model"},
        })
        fallback = self.turn(NOW - 1800, 5, "gemini-4-neon")
        self.assertEqual(fallback["pricing_model"], "test-model")

        with closing(sqlite3.connect(self.cc)) as cc, cc:
            cc.executemany("INSERT INTO model_pricing VALUES (?, '7', '13', '3', '0')",
                           [("gemini-4-neon",), ("generic-model",)])
        for model in ("gemini-4-neon", "4 neon"):
            with self.subTest(model=model):
                exact = self.turn(NOW, 7, model)
                self.assertEqual(exact["pricing_model"], "gemini-4-neon")
                weighted_tokens = 7 * exact["input_tokens"] + 13 * exact["output_tokens"] + 3 * exact["cache_read_tokens"]
                self.assertEqual(Decimal(exact["total_cost_usd"]), Decimal(weighted_tokens) / 1_000_000)

        # Pricing for other models retains existing configurable alias overrides.
        generic = self.turn(NOW, 7, "generic-model")
        self.assertEqual(generic["pricing_model"], "test-model")
