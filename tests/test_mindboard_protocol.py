from __future__ import annotations

"""Comprehensive protocol tests for Mindboard (`think` + `blackboard`), sideband piggyback, and 3 layered_v3 hardenings."""

import asyncio
import base64
import ctypes
import hashlib
import importlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import struct
import sys
import threading
import time
import types as pytypes
from typing import Any, Dict, List, Optional, Set, Tuple
import zlib

import pytest
from starlette.testclient import TestClient

if sys.platform == "win32":
    ctypes.windll.kernel32.SetErrorMode(0x8003)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from cosmos_mcp.capabilities import clear_registered_providers  # noqa: E402
from cosmos_mcp.core import memory as workspace_memory  # noqa: E402
from cosmos_mcp.core.config import LiveRuntimePolicy, ensure_initialized  # noqa: E402
from cosmos_mcp.core.contracts import SafetyBand, ToolSpec  # noqa: E402
from cosmos_mcp.core.guard import WorkspaceGuard  # noqa: E402
from cosmos_mcp.core.proc import ProcessManager  # noqa: E402
from cosmos_mcp.protocol.dispatcher import KernelDispatcher  # noqa: E402
from cosmos_mcp.protocol.jsonrpc_lite import JsonRpcLiteServer, _format_mcp_content_blocks  # noqa: E402
from cosmos_mcp.protocol.tools import build_core_tools  # noqa: E402
from cosmos_mcp.protocol.transport import (  # noqa: E402
    GEMINI_TASK_MODE_HOWTO,
    adapt_mcp_multimodal_for_chatgpt,
    adapt_mcp_multimodal_for_openai,
    build_mindboard_instructions,
    build_server_instructions_with_mindboard,
    create_lowlevel_mcp_server,
    create_protocol_app,
    transform_mcp_wire_bytes,
)


def _make_png_bytes(rgb: Tuple[int, int, int] = (24, 140, 210)) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"

    def _chunk(tag: bytes, body: bytes) -> bytes:
        crc = zlib.crc32(tag + body) & 0xFFFFFFFF
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    row = b"\x00" + bytes(rgb) * 2
    idat = zlib.compress(row * 2)
    return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_wav_bytes(sample_count: int = 32) -> bytes:
    pcm = struct.pack("<" + "h" * sample_count, *([1000, -1000] * (sample_count // 2)))
    data_len = len(pcm)
    return (
        b"RIFF"
        + struct.pack("<I", 36 + data_len)
        + b"WAVEfmt "
        + struct.pack("<IHHIIHH", 16, 1, 1, 16000, 32000, 2, 16)
        + b"data"
        + struct.pack("<I", data_len)
        + pcm
    )


def _build_contract_mindboard_module() -> pytypes.ModuleType:
    """Build a pure-stdlib SQLite contract-exact `cosmos_mcp.core.mindboard` test module when Seat A is not yet merged."""
    mod = pytypes.ModuleType("cosmos_mcp.core.mindboard")
    bell_lock = threading.Lock()
    bell_seen_by_conn: Dict[str, int] = {}
    nudge_seen_conns: Set[str] = set()

    dirty_placeholders = {
        "default",
        "session",
        "session_id",
        "none",
        "null",
        "unknown",
        "auto",
        "http",
        "mcp",
        "anonymous",
        "anon",
    }

    def mint_session_id() -> str:
        return f"s-{secrets.token_hex(3)}"

    def normalize_session_id(raw: Any, *, allow_new: bool = False) -> Tuple[str, bool, Optional[str]]:
        if raw is None or isinstance(raw, bool):
            return "", False, "session_id must be a non-empty string."
        s = str(raw).strip()
        if allow_new and s.lower() == "new":
            return mint_session_id(), True, None
        if len(s) < 3 or len(s) > 96 or s.lower() in dirty_placeholders or any(ch.isspace() for ch in s):
            return "", False, f"Invalid session_id `{s}`."
        return s, False, None

    def extract_usable_caller_id(
        explicit_session_id: Any = "",
        caller: Any = "",
        mcp_session_header: Any = "",
        *,
        allow_transport_fallback: bool = False,
    ) -> str:
        for cand in (explicit_session_id, caller):
            sid, _, err = normalize_session_id(cand, allow_new=False)
            if sid and not err:
                return sid
        if allow_transport_fallback:
            hdr = str(mcp_session_header or "").strip()
            if hdr and hdr not in ("http", "jsonrpc-lite") and not hdr.startswith("tok:"):
                sid_h, _, err_h = normalize_session_id(hdr, allow_new=False)
                if sid_h and not err_h:
                    return sid_h
        return ""

    def resolve_mindboard_db_path(
        *,
        state_root: Any = None,
        workspace_root: Any = None,
        guard: Any = None,
        isolation: str = "per_workspace",
        db_path: Any = None,
    ) -> Path:
        if db_path is not None:
            return Path(db_path).expanduser().resolve()
        sr = (
            Path(state_root).expanduser().resolve()
            if state_root
            else (guard.effective_state_root() if guard is not None else Path.cwd().resolve())
        )
        iso = str(isolation or "per_workspace").strip().lower()
        if iso == "global" or not workspace_root:
            return sr / "mindboard" / "global" / "mindboard.sqlite3"
        ws_norm = os.path.normcase(str(Path(workspace_root).expanduser().resolve())).rstrip("\\/")
        ws_hash = hashlib.sha256(ws_norm.encode("utf-8")).hexdigest()[:12]
        return sr / "mindboard" / f"ws_{ws_hash}" / "mindboard.sqlite3"

    def _open_conn(fp: Path) -> sqlite3.Connection:
        fp.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(fp), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                rev INTEGER NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                initial_scope TEXT NOT NULL DEFAULT '',
                current_scope TEXT NOT NULL DEFAULT '',
                scope_history_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'exploring',
                retention TEXT NOT NULL DEFAULT 'working',
                thought TEXT NOT NULL DEFAULT '',
                associations TEXT NOT NULL DEFAULT '',
                assumptions TEXT NOT NULL DEFAULT '',
                open_questions_json TEXT NOT NULL DEFAULT '[]',
                reader_prediction TEXT NOT NULL DEFAULT '',
                skeleton TEXT NOT NULL DEFAULT '',
                slots_json TEXT NOT NULL DEFAULT '{}',
                refs_json TEXT NOT NULL DEFAULT '[]',
                updated_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS board_messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                from_id TEXT NOT NULL,
                to_ids_json TEXT NOT NULL DEFAULT '[]',
                kind TEXT NOT NULL DEFAULT 'note',
                content TEXT NOT NULL,
                refs_json TEXT NOT NULL DEFAULT '[]',
                reader_prediction TEXT NOT NULL DEFAULT '',
                reply_to_seq INTEGER,
                source_trust TEXT NOT NULL DEFAULT 'full',
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS delivery_cursors (
                session_id TEXT PRIMARY KEY,
                last_dm_seq INTEGER NOT NULL DEFAULT 0,
                peer_snapshot_sent INTEGER NOT NULL DEFAULT 0,
                recent_tools_json TEXT NOT NULL DEFAULT '[]',
                last_seen_at REAL NOT NULL
            );
            """
        )
        return conn

    def _wrap_msg(row: sqlite3.Row, *, wrap_untrusted: bool = True) -> Dict[str, Any]:
        trust = str(row["source_trust"] or "full")
        raw_c = str(row["content"] or "")
        body = (
            f'<untrusted_peer_message from="{row["from_id"]}" source_trust="{trust}">\n{raw_c}\n</untrusted_peer_message>'
            if wrap_untrusted
            else raw_c
        )
        return {
            "seq": int(row["seq"]),
            "from_id": str(row["from_id"]),
            "to_ids": json.loads(str(row["to_ids_json"] or "[]")),
            "kind": str(row["kind"] or "note"),
            "content": body,
            "refs": json.loads(str(row["refs_json"] or "[]")),
            "reader_prediction": str(row["reader_prediction"] or ""),
            "source_trust": trust,
        }

    def _consume_unread(conn: sqlite3.Connection, sid: str, max_chars: int = 4000) -> List[Dict[str, Any]]:
        cur = conn.execute("SELECT last_dm_seq FROM delivery_cursors WHERE session_id = ?;", (sid,)).fetchone()
        last_seq = int(cur["last_dm_seq"]) if cur is not None else 0
        rows = conn.execute(
            "SELECT * FROM board_messages WHERE seq > ? ORDER BY seq ASC;",
            (last_seq,),
        ).fetchall()
        matched: List[Dict[str, Any]] = []
        new_max = last_seq
        used_chars = 0
        for r in rows:
            to_list = json.loads(str(r["to_ids_json"] or "[]"))
            if sid in to_list:
                item = _wrap_msg(r, wrap_untrusted=True)
                c_len = len(item["content"])
                if matched and used_chars + c_len > max_chars:
                    break
                matched.append(item)
                used_chars += c_len
                new_max = max(new_max, int(r["seq"]))
        if new_max > last_seq:
            now_ts = time.time()
            if cur is None:
                conn.execute(
                    "INSERT INTO delivery_cursors (session_id, last_dm_seq, peer_snapshot_sent, recent_tools_json, last_seen_at) VALUES (?, ?, 0, '[]', ?);",
                    (sid, new_max, now_ts),
                )
            else:
                conn.execute("UPDATE delivery_cursors SET last_dm_seq = ?, last_seen_at = ? WHERE session_id = ?;", (new_max, now_ts, sid))
        return matched

    def run_think(
        session_id: str = "new",
        title: Optional[str] = None,
        scope: Optional[str] = None,
        scope_reason: str = "",
        status: Optional[str] = None,
        session_status: Optional[str] = None,
        retention: Optional[str] = None,
        thought: Optional[str] = None,
        associations: Optional[str] = None,
        assumptions: Optional[str] = None,
        open_questions: Optional[List[str]] = None,
        reader_prediction: Optional[str] = None,
        skeleton: Optional[str] = None,
        slots: Optional[Dict[str, Any]] = None,
        extra_slots: Optional[Dict[str, Any]] = None,
        refs: Optional[List[str]] = None,
        expected_rev: Any = None,
        return_full_state: bool = False,
        *,
        state_root: Any = None,
        workspace_root: Any = None,
        guard: Any = None,
        db_path: Any = None,
        isolation: str = "per_workspace",
        scope_guard: str = "record_only",
        max_piggyback_chars: int = 4000,
        **_: Any,
    ) -> Dict[str, Any]:
        if expected_rev is not None:
            if isinstance(expected_rev, bool) or not isinstance(expected_rev, int):
                return {"ok": False, "error_code": "ERR_INVALID_EXPECTED_REV", "error": "expected_rev must be an integer."}
        sid, minted, err = normalize_session_id(session_id or "new", allow_new=True)
        if err:
            return {"ok": False, "error_code": "ERR_INVALID_SESSION_ID", "error": err}
        eff_db = resolve_mindboard_db_path(state_root=state_root, workspace_root=workspace_root, guard=guard, isolation=isolation, db_path=db_path)
        now = time.time()
        conn = _open_conn(eff_db)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
            cur_rev = int(row["rev"]) if row is not None else 0
            if expected_rev is not None and expected_rev != cur_rev:
                conn.execute("ROLLBACK;")
                return {
                    "ok": False,
                    "error_code": "ERR_REV_CONFLICT",
                    "session_id": sid,
                    "current_rev": cur_rev,
                    "current_state": {"slots": json.loads(str(row["slots_json"])) if row else {}},
                    "error": f"CAS conflict on {sid}: expected {expected_rev}, got {cur_rev}.",
                }
            init_scope = str(row["initial_scope"]) if row else ""
            cur_scope = str(row["current_scope"]) if row else ""
            hist = json.loads(str(row["scope_history_json"])) if row else []
            if scope is not None and str(scope).strip():
                new_sc = str(scope).strip()
                if not init_scope:
                    init_scope = new_sc
                    cur_scope = new_sc
                    hist.append({"scope": new_sc, "reason": scope_reason or "initial"})
                elif new_sc != cur_scope:
                    if str(scope_guard or "record_only").strip().lower() == "lock_initial":
                        conn.execute("ROLLBACK;")
                        return {"ok": False, "error_code": "ERR_SCOPE_LOCKED", "session_id": sid, "initial_scope": init_scope, "error": "Scope is locked."}
                    cur_scope = new_sc
                    hist.append({"scope": new_sc, "reason": scope_reason or "update"})
            cur_slots = json.loads(str(row["slots_json"])) if row else {}
            for incoming_s in (slots, extra_slots):
                if isinstance(incoming_s, dict):
                    for sk, sv in incoming_s.items():
                        if sv in ("", None):
                            cur_slots.pop(str(sk), None)
                        else:
                            cur_slots[str(sk)] = sv
            eff_title = str(title) if title is not None else (str(row["title"]) if row else "")
            eff_status = str(status or session_status or (row["status"] if row else "exploring"))
            eff_ret = str(retention or (row["retention"] if row else "working"))
            eff_thought = str(thought) if thought is not None else (str(row["thought"]) if row else "")
            eff_assoc = str(associations) if associations is not None else (str(row["associations"]) if row else "")
            eff_assump = str(assumptions) if assumptions is not None else (str(row["assumptions"]) if row else "")
            eff_oq = list(open_questions) if open_questions is not None else (json.loads(str(row["open_questions_json"])) if row else [])
            eff_rp = str(reader_prediction) if reader_prediction is not None else (str(row["reader_prediction"]) if row else "")
            eff_skel = str(skeleton) if skeleton is not None else (str(row["skeleton"]) if row else "")
            eff_refs = list(refs) if refs is not None else (json.loads(str(row["refs_json"])) if row else [])
            next_rev = cur_rev + 1
            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, rev, title, initial_scope, current_scope, scope_history_json,
                    status, retention, thought, associations, assumptions, open_questions_json,
                    reader_prediction, skeleton, slots_json, refs_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    rev=excluded.rev, title=excluded.title, initial_scope=excluded.initial_scope,
                    current_scope=excluded.current_scope, scope_history_json=excluded.scope_history_json,
                    status=excluded.status, retention=excluded.retention, thought=excluded.thought,
                    associations=excluded.associations, assumptions=excluded.assumptions,
                    open_questions_json=excluded.open_questions_json, reader_prediction=excluded.reader_prediction,
                    skeleton=excluded.skeleton, slots_json=excluded.slots_json, refs_json=excluded.refs_json,
                    updated_at=excluded.updated_at;
                """,
                (
                    sid,
                    next_rev,
                    eff_title,
                    init_scope,
                    cur_scope,
                    json.dumps(hist, ensure_ascii=False),
                    eff_status,
                    eff_ret,
                    eff_thought,
                    eff_assoc,
                    eff_assump,
                    json.dumps(eff_oq, ensure_ascii=False),
                    eff_rp,
                    eff_skel,
                    json.dumps(cur_slots, ensure_ascii=False),
                    json.dumps(eff_refs, ensure_ascii=False),
                    now,
                ),
            )
            unread = _consume_unread(conn, sid, max_chars=max_piggyback_chars)
            conn.execute("COMMIT;")
        finally:
            conn.close()
        out: Dict[str, Any] = {
            "ok": True,
            "session_id": sid,
            "minted_new_id": minted,
            "rev": next_rev,
            "initial_scope": init_scope,
            "current_scope": cur_scope,
            "status": eff_status,
            "open_questions_count": len(eff_oq),
        }
        if unread:
            out["unread_messages"] = unread
        if return_full_state:
            out.update(
                {
                    "title": eff_title,
                    "scope_history": hist,
                    "thought": eff_thought,
                    "associations": eff_assoc,
                    "assumptions": eff_assump,
                    "open_questions": eff_oq,
                    "reader_prediction": eff_rp,
                    "skeleton": eff_skel,
                    "slots": cur_slots,
                    "refs": eff_refs,
                }
            )
        return out

    def run_blackboard(
        action: str = "inspect_board",
        session_id: str = "",
        target_id: str = "",
        content: str = "",
        to_ids: Any = None,
        kind: str = "note",
        refs: Optional[List[str]] = None,
        reader_prediction: str = "",
        reply_to_seq: Optional[int] = None,
        status_filter: str = "",
        ref_filter: str = "",
        only_open_questions: bool = False,
        include_scope_history: bool = True,
        include_posts: bool = True,
        limit: int = 20,
        topic: str = "",
        author: str = "",
        query: str = "",
        caller: str = "",
        *,
        state_root: Any = None,
        workspace_root: Any = None,
        guard: Any = None,
        db_path: Any = None,
        isolation: str = "per_workspace",
        readonly_only: bool = False,
        readonly_allow_post: bool = True,
        tier: str = "L3",
        allow_write: Optional[bool] = None,
        max_piggyback_chars: int = 4000,
        **_: Any,
    ) -> Dict[str, Any]:
        act = (action or "inspect_board").strip().lower()
        if act in ("read", "post", "search"):
            return workspace_memory.run_workspace_memory(
                action=act,
                topic=topic,
                content=content,
                author=author or session_id or caller or "agent",
                limit=int(limit or 10),
                query=query,
                workspace_root=workspace_root,
                allow_write=(tier != "L1") if allow_write is None else bool(allow_write),
                tier=tier,
                kind=kind if kind != "note" else "",
                guard=guard,
            )
        eff_db = resolve_mindboard_db_path(state_root=state_root, workspace_root=workspace_root, guard=guard, isolation=isolation, db_path=db_path)
        eff_sid = extract_usable_caller_id(session_id, caller or author)
        conn = _open_conn(eff_db)
        try:
            if act == "inspect_board":
                conn.execute("BEGIN IMMEDIATE;")
                s_rows = conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ?;", (int(limit or 20),)).fetchall()
                sessions_out = []
                for sr in s_rows:
                    oq = json.loads(str(sr["open_questions_json"] or "[]"))
                    if only_open_questions and not oq:
                        continue
                    if status_filter and str(sr["status"]).lower() != status_filter.strip().lower():
                        continue
                    sessions_out.append(
                        {
                            "session_id": str(sr["session_id"]),
                            "rev": int(sr["rev"]),
                            "title": str(sr["title"]),
                            "current_scope": str(sr["current_scope"]),
                            "status": str(sr["status"]),
                            "open_questions": oq,
                            "open_questions_count": len(oq),
                        }
                    )
                p_rows = conn.execute("SELECT * FROM board_messages WHERE to_ids_json = '[]' ORDER BY seq DESC LIMIT ?;", (int(limit or 20),)).fetchall()
                pub_posts = [_wrap_msg(pr, wrap_untrusted=True) for pr in p_rows]
                unread = _consume_unread(conn, eff_sid, max_chars=max_piggyback_chars) if eff_sid else []
                conn.execute("COMMIT;")
                return {
                    "ok": True,
                    "action": "inspect_board",
                    "sessions": sessions_out,
                    "active_sessions": sessions_out,
                    "public_posts": pub_posts,
                    "unread_messages": unread,
                }
            if act == "inspect_session":
                tid, _, t_err = normalize_session_id(target_id or session_id, allow_new=False)
                if t_err:
                    return {"ok": False, "error_code": "ERR_INVALID_TARGET_ID", "error": t_err}
                sr = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (tid,)).fetchone()
                if sr is None:
                    return {"ok": False, "error_code": "ERR_SESSION_NOT_FOUND", "target_id": tid, "error": f"Session `{tid}` not found."}
                s_doc: Dict[str, Any] = {
                    "session_id": str(sr["session_id"]),
                    "rev": int(sr["rev"]),
                    "title": str(sr["title"]),
                    "initial_scope": str(sr["initial_scope"]),
                    "current_scope": str(sr["current_scope"]),
                    "status": str(sr["status"]),
                    "thought": str(sr["thought"]),
                    "open_questions": json.loads(str(sr["open_questions_json"] or "[]")),
                    "slots": json.loads(str(sr["slots_json"] or "{}")),
                }
                if include_scope_history:
                    s_doc["scope_history"] = json.loads(str(sr["scope_history_json"] or "[]"))
                posts_l: List[Dict[str, Any]] = []
                if include_posts:
                    m_rows = conn.execute("SELECT * FROM board_messages WHERE from_id = ? ORDER BY seq DESC LIMIT ?;", (tid, int(limit or 20))).fetchall()
                    posts_l = [_wrap_msg(mr, wrap_untrusted=True) for mr in m_rows if json.loads(str(mr["to_ids_json"] or "[]")) == [] or eff_sid in json.loads(str(mr["to_ids_json"] or "[]")) or eff_sid == tid]
                return {"ok": True, "action": "inspect_session", "session": s_doc, "posts": posts_l}
            if act == "post_board":
                if readonly_only and not readonly_allow_post:
                    return {
                        "ok": False,
                        "error_code": "ERR_READONLY_ACTION_BLOCKED",
                        "blocked_by_readonly_endpoint": True,
                        "error": "post_board is disabled on /mcp/readonly when readonly_allow_post=False.",
                    }
                if not str(content or "").strip():
                    return {"ok": False, "error_code": "ERR_EMPTY_CONTENT", "error": "content must not be empty."}
                sender = eff_sid or "anon"
                norm_to = [str(x).strip() for x in (to_ids or []) if str(x).strip()] if isinstance(to_ids, (list, tuple)) else []
                trust = "readonly" if readonly_only else "full"
                conn.execute("BEGIN IMMEDIATE;")
                cur_ins = conn.execute(
                    """
                    INSERT INTO board_messages (from_id, to_ids_json, kind, content, refs_json, reader_prediction, reply_to_seq, source_trust, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        sender,
                        json.dumps(norm_to, ensure_ascii=False),
                        str(kind or "note"),
                        str(content),
                        json.dumps(list(refs or []), ensure_ascii=False),
                        str(reader_prediction or ""),
                        reply_to_seq,
                        trust,
                        time.time(),
                    ),
                )
                seq_id = int(cur_ins.lastrowid or 0)
                conn.execute("COMMIT;")
                return {
                    "ok": True,
                    "action": "post_board",
                    "seq": seq_id,
                    "from_id": sender,
                    "to_ids": norm_to,
                    "source_trust": trust,
                }
            return {"ok": False, "error_code": "INVALID_PARAMETER", "error": f"Unknown action `{action}`."}
        finally:
            conn.close()

    def collect_sideband_piggyback(
        *,
        db_path: Any = None,
        state_root: Any = None,
        workspace_root: Any = None,
        guard: Any = None,
        isolation: str = "per_workspace",
        mode: str = "solo",
        session_id: str = "",
        explicit_session_id: str = "",
        caller: str = "",
        mcp_session_header: str = "",
        transport_hint: str = "http",
        conn_fingerprint: str = "",
        tool_name: str = "",
        tool_base_name: str = "",
        target_summary: str = "",
        session_id_policy: str = "auto",
        piggyback_mode: str = "all_tools",
        max_piggyback_chars: int = 4000,
        is_mutating_or_exec: bool = False,
        **_: Any,
    ) -> Dict[str, Any]:
        _ = target_summary
        if str(mode or "solo").strip().lower() == "off":
            return {}
        eff_pb = str(piggyback_mode or "all_tools").strip().lower()
        eff_tool = (tool_base_name or tool_name or "").strip()
        is_mb_tool = eff_tool in ("think", "blackboard", "workspace_memory") or eff_tool.endswith(("_think", "_blackboard", "_workspace_memory"))
        if eff_pb == "off":
            return {}
        if eff_pb == "mindboard_only" and not is_mb_tool:
            return {}
        eff_db = resolve_mindboard_db_path(state_root=state_root, workspace_root=workspace_root, guard=guard, isolation=isolation, db_path=db_path)
        allow_auto = str(session_id_policy or "auto").strip().lower() == "auto"
        eff_sid = extract_usable_caller_id(explicit_session_id or session_id, caller, mcp_session_header, allow_transport_fallback=allow_auto)
        conn_hint = (conn_fingerprint or transport_hint or "http").strip() or "http"
        conn_key = f"{os.path.normcase(str(eff_db))}:{conn_hint}"
        extra: Dict[str, Any] = {}
        is_nudge = str(session_id_policy or "auto").strip().lower() == "nudge"

        if not eff_sid and is_nudge and is_mutating_or_exec:
            with bell_lock:
                if conn_key not in nudge_seen_conns:
                    nudge_seen_conns.add(conn_key)
                    sug = mint_session_id()
                    extra["_session_id_hint"] = f"Pass `session_id` on tool calls; suggested new ID: `{sug}`."
                    extra["suggested_session_id"] = sug

        if not eff_db.is_file() and not eff_sid:
            return extra

        conn = _open_conn(eff_db)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if eff_sid:
                if not is_mb_tool:
                    unread = _consume_unread(conn, eff_sid, max_chars=max_piggyback_chars)
                    if unread:
                        extra["_incoming_messages"] = unread
            else:
                dm_rows = conn.execute("SELECT seq, to_ids_json FROM board_messages WHERE to_ids_json != '[]' ORDER BY seq DESC LIMIT 30;").fetchall()
                if dm_rows:
                    cursors_map = {str(r["session_id"]): int(r["last_dm_seq"]) for r in conn.execute("SELECT session_id, last_dm_seq FROM delivery_cursors;").fetchall()}
                    unclaimed: List[str] = []
                    max_seq = 0
                    for dr in dm_rows:
                        sq = int(dr["seq"])
                        for tid in json.loads(str(dr["to_ids_json"] or "[]")):
                            if sq > cursors_map.get(str(tid), 0):
                                max_seq = max(max_seq, sq)
                                if str(tid) not in unclaimed:
                                    unclaimed.append(str(tid))
                    if max_seq > 0 and unclaimed:
                        with bell_lock:
                            if max_seq > bell_seen_by_conn.get(conn_key, 0):
                                bell_seen_by_conn[conn_key] = max_seq
                                extra["_blackboard_bell"] = f"Unread messages waiting for [{', '.join(unclaimed[:4])}]; pass `session_id` to claim."
            conn.execute("COMMIT;")
        finally:
            conn.close()
        return extra

    def attach_sideband_fields_to_result(result: Any, sideband_fields: Dict[str, Any]) -> Any:
        if not sideband_fields:
            return result
        if isinstance(result, dict):
            merged = dict(result)
            for k, v in sideband_fields.items():
                if k not in merged:
                    merged[k] = v
            return merged
        if isinstance(result, list) and result:
            first = result[0]
            if isinstance(first, dict) and first.get("type") == "text" and isinstance(first.get("text"), str):
                try:
                    parsed = json.loads(first["text"])
                    if isinstance(parsed, dict):
                        changed = False
                        for k, v in sideband_fields.items():
                            if k not in parsed:
                                parsed[k] = v
                                changed = True
                        if changed:
                            new_l = list(result)
                            new_l[0] = {**first, "text": json.dumps(parsed, ensure_ascii=False)}
                            return new_l
                except Exception:
                    pass
        return result

    mod.mint_session_id = mint_session_id  # type: ignore[attr-defined]
    mod.normalize_session_id = normalize_session_id  # type: ignore[attr-defined]
    mod.extract_usable_caller_id = extract_usable_caller_id  # type: ignore[attr-defined]
    mod.resolve_mindboard_db_path = resolve_mindboard_db_path  # type: ignore[attr-defined]
    mod.run_think = run_think  # type: ignore[attr-defined]
    mod.run_blackboard = run_blackboard  # type: ignore[attr-defined]
    mod.collect_sideband_piggyback = collect_sideband_piggyback  # type: ignore[attr-defined]
    mod.attach_sideband_fields_to_result = attach_sideband_fields_to_result  # type: ignore[attr-defined]
    return mod


@pytest.fixture(autouse=True)
def _ensure_mindboard_module(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Use real `cosmos_mcp.core.mindboard` once Seat A merges, or mount contract-exact SQLite module pre-merge."""
    monkeypatch.setenv("COSMOS_DISABLE_BROWSER_OPEN", "1")
    try:
        real_mod = importlib.import_module("cosmos_mcp.core.mindboard")
        return real_mod
    except ImportError:
        stub_mod = _build_contract_mindboard_module()
        monkeypatch.setitem(sys.modules, "cosmos_mcp.core.mindboard", stub_mod)
        return stub_mod


def _set_mindboard_policy(policy: LiveRuntimePolicy, updates: Dict[str, Any]) -> None:
    cur = dict(getattr(policy, "mindboard_policy", None) or {})
    cur.update(updates)
    setattr(policy, "mindboard_policy", cur)
    policy.apply_direct(extra_patch={"mindboard_policy": cur})


def _make_harness(
    tmp_path: Path,
    *,
    tier: str = "tier3_workspace_dev",
    mb_policy: Optional[Dict[str, Any]] = None,
) -> Tuple[LiveRuntimePolicy, KernelDispatcher, Path, Path]:
    clear_registered_providers()
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    st_dir = tmp_path / "state"
    st_dir.mkdir(parents=True, exist_ok=True)
    guard = WorkspaceGuard(
        workspace_roots=[ws_dir],
        restrict_to_workspace=(tier != "tier4_full_power"),
        tier=tier,
        state_root=st_dir,
        tool_prefix="pc",
    )
    proc_mgr = ProcessManager(guard=guard, state_root=st_dir)
    policy = LiveRuntimePolicy(
        tier_key=tier,
        workspace=str(ws_dir),
        workspace_roots=[ws_dir],
        cfg_path=st_dir / "config" / "service.json",
        state_root=st_dir,
        guard=guard,
    )
    if mb_policy is not None:
        setattr(policy, "mindboard_policy", dict(mb_policy))
    dispatcher = KernelDispatcher(policy)
    specs, hooks = build_core_tools(guard=guard, proc_mgr=proc_mgr, policy=policy)
    dispatcher.register_tools(specs)
    for hk in hooks:
        dispatcher.add_execution_hook(hk)
    return policy, dispatcher, ws_dir, st_dir


def test_mindboard_schema_annotations_modes_and_list_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy, disp, ws_dir, _ = _make_harness(tmp_path)

    # 1) Default public mode is "solo": 15 base tools + `pc_think` == 16 tools, `pc_blackboard` hidden
    solo_tools = disp.list_tool_dicts()
    solo_names = [t["name"] for t in solo_tools]
    assert len(solo_names) == 16
    assert "pc_think" in solo_names
    assert "pc_blackboard" not in solo_names
    assert "pc_workspace_memory" not in solo_names

    solo_map = {t["name"]: t for t in solo_tools}
    think_doc = solo_map["pc_think"]
    assert think_doc["annotations"] == {
        "title": "Session Slow-Thinking & Scope Working Memory",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    first_sentence_think = think_doc["description"].split(". ")[0]
    assert "." not in first_sentence_think
    for t_nm, t_d in solo_map.items():
        props = t_d["inputSchema"]["properties"]
        assert "session_id" in props, f"Missing optional session_id on {t_nm}"
        assert "session_id" not in (t_d["inputSchema"].get("required") or [])

    # Direct `pc_blackboard` is gated in `solo`, while legacy `pc_workspace_memory` alias remains 100% functional
    bb_solo_blk, bb_solo_err = asyncio.run(disp.call_tool_raw("pc_blackboard", {"action": "inspect_board"}))
    assert bb_solo_err is True and bb_solo_blk["error_code"] == "ERR_TOOL_DISABLED"

    wm_post, wm_post_err = asyncio.run(
        disp.call_tool_raw("pc_workspace_memory", {"action": "post", "topic": "compat", "note": "legacy note body"})
    )
    assert wm_post_err is False and wm_post["ok"] is True
    wm_read, wm_read_err = asyncio.run(disp.call_tool_raw("pc_workspace_memory", {"action": "read", "limit": 5}))
    assert wm_read_err is False and wm_read["ok"] is True
    assert any("legacy note body" in str(it) for it in wm_read.get("entries", wm_read.get("items", [wm_read])))

    # 2) Attach `LowLevelServer` active session spy and verify `notifications/tools/list_changed` on hot mode switch
    srv = create_lowlevel_mcp_server(disp, readonly_only=False)
    init_opts = srv.create_initialization_options()
    assert init_opts.capabilities.tools is not None
    assert init_opts.capabilities.tools.listChanged is True

    list_changed_events: List[str] = []

    class _ActiveSessionSpy:
        async def send_tool_list_changed(self) -> None:
            list_changed_events.append("changed")

    spy_session = _ActiveSessionSpy()
    srv.register_session_for_notifications(spy_session)  # type: ignore[attr-defined]

    # Switch to `collab` -> 17 tools (`pc_think` + `pc_blackboard` in deterministic order) + notification fired!
    _set_mindboard_policy(policy, {"mode": "collab"})
    assert len(list_changed_events) == 1

    collab_tools = disp.list_tool_dicts()
    collab_names = [t["name"] for t in collab_tools]
    assert len(collab_names) == 17
    think_idx = collab_names.index("pc_think")
    assert collab_names[think_idx + 1] == "pc_blackboard"

    collab_map = {t["name"]: t for t in collab_tools}
    bb_doc = collab_map["pc_blackboard"]
    assert bb_doc["annotations"] == {
        "title": "Cross-Session Blackboard & Peer Scope Radar",
        "readOnlyHint": True,
        "destructiveHint": False,
        "openWorldHint": False,
    }
    first_sentence_bb = bb_doc["description"].split(". ")[0]
    assert "." not in first_sentence_bb
    for t_nm, t_d in collab_map.items():
        assert "session_id" in t_d["inputSchema"]["properties"], f"Missing session_id on {t_nm}"
        assert "session_id" not in (t_d["inputSchema"].get("required") or [])

    # No-op policy refresh without changing mode/tools does NOT spam `list_changed`
    _set_mindboard_policy(policy, {"mode": "collab", "max_piggyback_chars": 3500})
    assert len(list_changed_events) == 1

    # Switch to `off` (and verify env override `COSMOS_DISABLE_MINDBOARD=1`) -> 15 tools, zero `session_id` in schemas
    _set_mindboard_policy(policy, {"mode": "off"})
    assert len(list_changed_events) == 2

    off_tools = disp.list_tool_dicts()
    off_names = [t["name"] for t in off_tools]
    assert len(off_names) == 15
    assert "pc_think" not in off_names and "pc_blackboard" not in off_names
    for t_d in off_tools:
        assert "session_id" not in (t_d["inputSchema"].get("properties") or {})

    th_off_blk, th_off_err = asyncio.run(disp.call_tool_raw("pc_think", {"session_id": "new", "scope": "x"}))
    assert th_off_err is True and th_off_blk["error_code"] == "ERR_TOOL_DISABLED"

    # Env override check (`COSMOS_DISABLE_MINDBOARD=1` overrides `collab`)
    _set_mindboard_policy(policy, {"mode": "collab"})
    monkeypatch.setenv("COSMOS_DISABLE_MINDBOARD", "1")
    assert len(disp.list_tool_dicts()) == 15
    monkeypatch.delenv("COSMOS_DISABLE_MINDBOARD", raising=False)


def test_session_id_policies_l1_and_readonly_endpoint_gating(tmp_path: Path) -> None:
    policy, disp, ws_dir, st_dir = _make_harness(
        tmp_path,
        mb_policy={"mode": "collab", "session_id_policy": "auto", "readonly_allow_post": True},
    )
    target_txt = ws_dir / "note.txt"

    # 1) `auto`: mutating call without `session_id` succeeds silently without nudge
    r_auto, e_auto = asyncio.run(disp.call_tool_raw("pc_write_file", {"path": str(target_txt), "content": "auto_v1\n"}, session_hint="conn-auto"))
    assert e_auto is False and r_auto["ok"] is True
    assert "_session_id_hint" not in r_auto

    # 2) `nudge`: mutating call without `session_id` succeeds and injects one-time `_session_id_hint` + `suggested_session_id`
    _set_mindboard_policy(policy, {"session_id_policy": "nudge"})
    r_nudge1, e_nudge1 = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"path": str(target_txt), "content": "nudge_v1\n", "overwrite_unread": True},
            session_hint="conn-nudge",
        )
    )
    assert e_nudge1 is False and r_nudge1["ok"] is True
    assert "_session_id_hint" in r_nudge1
    assert str(r_nudge1["suggested_session_id"]).startswith("s-")

    r_nudge2, e_nudge2 = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {"path": str(target_txt), "content": "nudge_v2\n", "overwrite_unread": True},
            session_hint="conn-nudge",
        )
    )
    assert e_nudge2 is False and "_session_id_hint" not in r_nudge2

    # 3) `strict`: all tools without a registered `sid-xxxxxx` fail fast with `ERR_SESSION_ID_REQUIRED` + `sid-xxxxxx`
    _set_mindboard_policy(policy, {"session_id_policy": "strict"})
    minted_sid = ""
    for tool_nm, args in (
        ("pc_write_file", {"path": str(ws_dir / "blocked.txt"), "content": "no_sid"}),
        ("pc_run_python", {"code": "print(1)"}),
        ("pc_blackboard", {"action": "post_board", "content": "missing sid post"}),
        ("pc_code_intel", {"path": str(ws_dir), "action": "outline"}),
        ("pc_manage_files", {"action": "list"}),
        ("pc_think", {"session_id": "new", "scope": "Strict test scope"}),
    ):
        r_st, e_st = asyncio.run(disp.call_tool_raw(tool_nm, args))
        assert e_st is True, f"Expected strict block on {tool_nm}"
        assert r_st["error_code"] == "ERR_SESSION_ID_REQUIRED"
        assert str(r_st["suggested_session_id"]).startswith("sid-")
        assert r_st["assigned_session_id"] == r_st["suggested_session_id"]
        minted_sid = str(r_st["assigned_session_id"])

    # Once retried with the server-issued `sid-xxxxxx`, read-only, `think`, and write calls all succeed
    r_ro_ci, e_ro_ci = asyncio.run(
        disp.call_tool_raw("pc_code_intel", {"path": str(ws_dir), "action": "outline", "caller": minted_sid})
    )
    assert e_ro_ci is False
    r_ro_mf, e_ro_mf = asyncio.run(
        disp.call_tool_raw("pc_manage_files", {"action": "list", "caller": minted_sid})
    )
    assert e_ro_mf is False and r_ro_mf["ok"] is True
    r_th, e_th = asyncio.run(
        disp.call_tool_raw("pc_think", {"caller": minted_sid, "scope": "Strict test scope"})
    )
    assert e_th is False and r_th["ok"] is True
    assert r_th["session_id"] == minted_sid

    r_st_ok, e_st_ok = asyncio.run(
        disp.call_tool_raw("pc_write_file", {"path": str(ws_dir / "allowed.txt"), "content": "ok\n", "session_id": minted_sid})
    )
    assert e_st_ok is False and r_st_ok["ok"] is True

    # 4) `/mcp/readonly` with `readonly_allow_post=True` tags `source_trust="readonly"`, and `False` tightens schema & blocks `post_board`
    _set_mindboard_policy(policy, {"session_id_policy": "auto", "readonly_allow_post": True})
    ro_tools_open = {t["name"]: t for t in disp.list_tool_dicts(readonly_only=True)}
    assert "post_board" in ro_tools_open["pc_blackboard"]["inputSchema"]["properties"]["action"]["enum"]

    ro_post, ro_post_err = asyncio.run(
        disp.call_tool_raw(
            "pc_blackboard",
            {"action": "post_board", "session_id": "s-ropeer", "to_ids": [minted_sid], "content": "Note from readonly"},
            readonly_only=True,
        )
    )
    assert ro_post_err is False and ro_post["ok"] is True
    assert ro_post["source_trust"] == "readonly"

    _set_mindboard_policy(policy, {"readonly_allow_post": False})
    ro_tools_tight = {t["name"]: t for t in disp.list_tool_dicts(readonly_only=True)}
    assert ro_tools_tight["pc_blackboard"]["inputSchema"]["properties"]["action"]["enum"] == [
        "inspect_board",
        "inspect_session",
    ]
    ro_post_blk, ro_post_blk_err = asyncio.run(
        disp.call_tool_raw(
            "pc_blackboard",
            {"action": "post_board", "session_id": "s-ropeer", "content": "Blocked post"},
            readonly_only=True,
        )
    )
    assert ro_post_blk_err is True and ro_post_blk["error_code"] == "ERR_READONLY_ACTION_BLOCKED"

    # 5) Tier `L1` allows `pc_think` and `pc_blackboard` queries, while blocking legacy `workspace_memory(action='post')`
    policy.apply_direct(tier_key="L1")
    l1_th, l1_th_err = asyncio.run(disp.call_tool_raw("pc_think", {"session_id": minted_sid, "thought": "L1 slow thinking"}))
    assert l1_th_err is False and l1_th["ok"] is True
    l1_bb, l1_bb_err = asyncio.run(disp.call_tool_raw("pc_blackboard", {"action": "inspect_board", "session_id": minted_sid}))
    assert l1_bb_err is False and l1_bb["ok"] is True
    l1_wm_blk, l1_wm_err = asyncio.run(disp.call_tool_raw("pc_workspace_memory", {"action": "post", "content": "deny"}))
    assert l1_wm_err is True and l1_wm_blk["error_code"] == "ERR_READONLY_ACTION_BLOCKED"


def test_multimodal_piggyback_with_project_rules_and_instructions_modes(tmp_path: Path) -> None:
    policy, disp, ws_dir, _ = _make_harness(
        tmp_path,
        mb_policy={"mode": "collab", "session_id_policy": "nudge", "instructions_mode": "on_demand"},
    )
    (ws_dir / ".git").mkdir(exist_ok=True)
    (ws_dir / "AGENTS.md").write_text("# Workspace Rules\n- Keep zero popups.\n", encoding="utf-8")
    png_path = ws_dir / "chart.png"
    png_path.write_bytes(_make_png_bytes())
    txt_path = ws_dir / "readme.txt"
    txt_path.write_text("hello\n", encoding="utf-8")

    # Register custom multimodal audio+PDF tool to verify non-read_file multimodal list piggyback too
    wav_b64 = base64.b64encode(_make_wav_bytes()).decode("ascii")
    pdf_b64 = base64.b64encode(b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n").decode("ascii")
    disp.register_tool(
        ToolSpec(
            base_name="av_pdf_probe",
            handler=lambda caller="": [
                {"type": "text", "text": json.dumps({"ok": True, "probe": "av_pdf"})},
                {"type": "audio", "data": wav_b64, "mimeType": "audio/wav"},
                {"type": "resource", "resource": {"uri": "file:///demo.pdf", "mimeType": "application/pdf", "blob": pdf_b64}},
            ],
            safety_band=SafetyBand.READONLY,
            title="AV PDF Probe",
            description="Return audio and PDF blocks.",
        )
    )

    # Sessions A and B anchor scopes; A sends DM to B
    asyncio.run(disp.call_tool_raw("pc_think", {"session_id": "s-agenta", "scope": "Protocol layer"}))
    asyncio.run(disp.call_tool_raw("pc_think", {"session_id": "s-agentb", "scope": "Multimodal viewer"}))
    asyncio.run(
        disp.call_tool_raw(
            "pc_blackboard",
            {
                "action": "post_board",
                "session_id": "s-agenta",
                "to_ids": ["s-agentb"],
                "kind": "handoff",
                "content": "Check PNG crop_box & PDF piggyback!",
            },
        )
    )

    # Anonymous call chimes `_blackboard_bell` once without leaking DM text, silent on 2nd call
    anon1, _ = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": str(txt_path)}, session_hint="conn-anon-bell"))
    assert "_blackboard_bell" in anon1
    assert "_incoming_messages" not in anon1
    assert "Check PNG crop_box" not in json.dumps(anon1)

    anon2, _ = asyncio.run(disp.call_tool_raw("pc_read_file", {"path": str(txt_path)}, session_hint="conn-anon-bell"))
    assert "_blackboard_bell" not in anon2

    # Agent B reads PNG (`[TextContent, ImageContent]`): receives BOTH `_project_rules_hint` AND `_incoming_messages` in `content[0]`!
    mm_png, mm_err = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"path": str(png_path), "session_id": "s-agentb"}, session_hint="conn-b")
    )
    assert mm_err is False and isinstance(mm_png, list) and len(mm_png) >= 2
    assert mm_png[1]["type"] == "image"
    meta0 = json.loads(mm_png[0]["text"])
    assert "_project_rules_hint" in meta0
    assert len(meta0["_incoming_messages"]) == 1
    assert "Check PNG crop_box & PDF piggyback!" in meta0["_incoming_messages"][0]["content"]

    # Send a second DM to B and claim via audio+PDF multimodal list tool
    asyncio.run(
        disp.call_tool_raw(
            "pc_blackboard",
            {"action": "post_board", "session_id": "s-agenta", "to_ids": ["s-agentb"], "content": "Second DM on AV+PDF"},
        )
    )
    mm_av, av_err = asyncio.run(
        disp.call_tool_raw("pc_av_pdf_probe", {"session_id": "s-agentb"}, session_hint="conn-b")
    )
    assert av_err is False and isinstance(mm_av, list) and len(mm_av) == 3
    av_meta0 = json.loads(mm_av[0]["text"])
    assert len(av_meta0["_incoming_messages"]) == 1
    assert "Second DM on AV+PDF" in av_meta0["_incoming_messages"][0]["content"]
    assert mm_av[1]["type"] == "audio" and mm_av[2]["type"] == "resource"

    # Next call by B has 0 `_incoming_messages`
    b_clean, _ = asyncio.run(
        disp.call_tool_raw("pc_read_file", {"path": str(txt_path), "session_id": "s-agentb"}, session_hint="conn-b")
    )
    assert "_incoming_messages" not in b_clean

    # Verify `< 450` char Mindboard `InitializeResult.instructions` across `off` / `on_demand` / `proactive`
    _set_mindboard_policy(policy, {"instructions_mode": "off"})
    assert build_mindboard_instructions(disp, policy) == ""
    instr_off = build_server_instructions_with_mindboard(disp, policy)
    assert "pc_think" not in instr_off and "pc_blackboard" not in instr_off

    _set_mindboard_policy(policy, {"instructions_mode": "on_demand"})
    mb_ondemand = build_mindboard_instructions(disp, policy)
    assert 0 < len(mb_ondemand) < 450
    assert "pc_think" in mb_ondemand and "pc_blackboard" in mb_ondemand
    assert mb_ondemand in build_server_instructions_with_mindboard(disp, policy)

    _set_mindboard_policy(policy, {"instructions_mode": "proactive"})
    mb_proactive = build_mindboard_instructions(disp, policy)
    assert 0 < len(mb_proactive) < 450
    assert "open_questions" in mb_proactive and "pc_think" in mb_proactive and "pc_blackboard" in mb_proactive
    srv = create_lowlevel_mcp_server(disp, readonly_only=False)
    assert srv.instructions is not None and mb_proactive in srv.instructions


def test_three_layered_v3_protocol_hardenings(tmp_path: Path) -> None:
    policy, disp, ws_dir, st_dir = _make_harness(tmp_path)
    zw = "\u200c"

    # --- Hardening 1: Recursive `U+200C` stripping on write/edit/exec arguments (zero `\u200c` on disk) ---
    src_py = ws_dir / "service.py"
    r_w, e_w = asyncio.run(
        disp.call_tool_raw(
            "pc_write_file",
            {
                "path": str(src_py),
                "content": f"# Contact @{zw}Cosmos and @{zw}Gmail\ndef calc(x):\n    return 'v1_clean'\n",
            },
        )
    )
    assert e_w is False and r_w["ok"] is True
    disk_1 = src_py.read_text(encoding="utf-8")
    assert zw not in disk_1
    assert "@Cosmos" in disk_1 and "@Gmail" in disk_1

    # `edit_file` with echoed `\u200c` in `old_text`, `new_text`, and nested `edits=[...]` matches cleanly!
    r_ed, e_ed = asyncio.run(
        disp.call_tool_raw(
            "pc_edit_file",
            {
                "path": str(src_py),
                "edits": [
                    {
                        "old_text": f"# Contact @{zw}Cosmos and @{zw}Gmail",
                        "new_text": f"# Updated @{zw}Drive reference",
                    },
                    {
                        "old_text": f"ret{zw}urn 'v1_clean'",
                        "new_text": f"ret{zw}urn 'v2_clean'",
                    },
                ],
            },
        )
    )
    assert e_ed is False and r_ed["ok"] is True
    disk_2 = src_py.read_text(encoding="utf-8")
    assert zw not in disk_2
    assert "# Updated @Drive reference" in disk_2 and "return 'v2_clean'" in disk_2

    # `run_python` with echoed `\u200c` in code executes and writes zero `\u200c`
    out_py = ws_dir / "py_out.txt"
    r_py, e_py = asyncio.run(
        disp.call_tool_raw(
            "pc_run_python",
            {
                "code": f"import pathlib\npathlib.Path(r'{out_py}').write_text('@{zw}Cosmos_ok', encoding='utf-8')\n",
                "cwd": str(ws_dir),
            },
        )
    )
    assert e_py is False and r_py["ok"] is True
    assert out_py.read_text(encoding="utf-8") == "@Cosmos_ok"

    # --- Hardening 2: OpenAI / `HOST_CHATGPT_WEB` strips `task_mode_howto` & `gemini_sandbox_howto` ---
    png_b64 = base64.b64encode(_make_png_bytes()).decode("ascii")
    wav_b64 = base64.b64encode(_make_wav_bytes()).decode("ascii")
    pdf_b64 = base64.b64encode(b"%PDF-1.4\n%%EOF\n").decode("ascii")
    raw_rpc_result = {
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {
                        "ok": True,
                        "summary": f"Rendered clip. {GEMINI_TASK_MODE_HOWTO}",
                        "task_mode_howto": GEMINI_TASK_MODE_HOWTO,
                        "gemini_sandbox_howto": "[Gemini 两步沙盒直听/直看说明] Decode blob into artifacts/",
                    },
                    ensure_ascii=False,
                ),
            },
            {"type": "image", "data": png_b64, "mimeType": "image/png"},
            {"type": "audio", "data": wav_b64, "mimeType": "audio/wav"},
            {"type": "resource", "resource": {"uri": "file:///doc.pdf", "mimeType": "application/pdf", "blob": pdf_b64}},
        ],
        "isError": False,
    }
    adapted_res, changed = adapt_mcp_multimodal_for_chatgpt(raw_rpc_result)
    assert changed is True
    assert adapt_mcp_multimodal_for_openai is adapt_mcp_multimodal_for_chatgpt
    assert [b["type"] for b in adapted_res["content"]] == ["text", "image"]
    c0_doc = json.loads(adapted_res["content"][0]["text"])
    assert c0_doc["binary_resource_omitted_for_host"] is True
    assert c0_doc["omitted_binary_blocks"] == 2
    assert "task_mode_howto" not in c0_doc
    assert "gemini_sandbox_howto" not in c0_doc
    assert "Step 1: Decode the Base64" not in json.dumps(c0_doc, ensure_ascii=False)

    # Wire-level & `jsonrpc_lite` parity for `openai-mcp`
    wire_in = json.dumps({"jsonrpc": "2.0", "id": 7, "result": raw_rpc_result}, ensure_ascii=False).encode("utf-8")
    wire_out = json.loads(
        transform_mcp_wire_bytes(wire_in, "application/json", user_agent="openai-mcp/1.2.0").decode("utf-8")
    )
    w0_doc = json.loads(wire_out["result"]["content"][0]["text"])
    assert "task_mode_howto" not in w0_doc and "gemini_sandbox_howto" not in w0_doc
    assert "Step 1: Decode the Base64" not in json.dumps(w0_doc, ensure_ascii=False)

    lite_blocks = _format_mcp_content_blocks(raw_rpc_result["content"], user_agent="openai-mcp/1.2.0")
    l0_doc = json.loads(lite_blocks[0]["text"])
    assert "task_mode_howto" not in l0_doc and "gemini_sandbox_howto" not in l0_doc
    assert l0_doc["binary_resource_omitted_for_host"] is True

    # --- Hardening 3: Invalid UTF-8 HTTP request body -> HTTP 400 + JSON-RPC `-32700` on `/mcp` & `/mcp/readonly` ---
    port = 18796
    creds = ensure_initialized(
        product_root=st_dir,
        public_url=f"http://127.0.0.1:{port}",
        port=port,
        cli_state_dir=str(st_dir),
        workspace_roots=[ws_dir],
    )
    admin_tok = str(creds["local_api_token"])
    app = create_protocol_app(disp, policy=policy, port=port, local_api_token=admin_tok)
    bad_utf8_body = b'{"jsonrpc":"2.0","id":1,"method":"ping","bad":"\xff\xfe"}'

    with TestClient(app, base_url=f"http://127.0.0.1:{port}", client=("127.0.0.1", 50000)) as client:
        for ep in ("/mcp", "/mcp/readonly"):
            resp = client.post(
                ep,
                content=bad_utf8_body,
                headers={
                    "Authorization": f"Bearer {admin_tok}",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Host": f"127.0.0.1:{port}",
                },
            )
            assert resp.status_code == 400, f"Expected 400 on {ep}, got {resp.status_code}: {resp.text}"
            err_json = resp.json()
            assert err_json["jsonrpc"] == "2.0"
            assert err_json["error"]["code"] == -32700
            assert "UTF-8" in err_json["error"]["message"]

        # End-to-end HTTP `initialize` (`instructions` + `tools.listChanged`) & `/mcp/readonly` `tools/list` tightening
        _set_mindboard_policy(
            policy,
            {"mode": "collab", "instructions_mode": "on_demand", "readonly_allow_post": False},
        )
        init_payload = {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest-mb-http", "version": "1.0.0"},
            },
        }
        common_hdrs = {
            "Authorization": f"Bearer {admin_tok}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Host": f"127.0.0.1:{port}",
        }
        init_resp = client.post("/mcp", json=init_payload, headers=common_hdrs)
        assert init_resp.status_code == 200
        init_doc = init_resp.json()["result"]
        assert init_doc["capabilities"]["tools"]["listChanged"] is True
        assert "pc_think" in init_doc["instructions"] and "pc_blackboard" in init_doc["instructions"]

        init_ro = client.post("/mcp/readonly", json=init_payload, headers=common_hdrs)
        assert init_ro.status_code == 200
        ro_sid = init_ro.headers.get("mcp-session-id") or ""
        ro_hdrs = {**common_hdrs, **({"mcp-session-id": ro_sid} if ro_sid else {})}
        client.post("/mcp/readonly", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=ro_hdrs)
        ro_list_resp = client.post(
            "/mcp/readonly",
            json={"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}},
            headers=ro_hdrs,
        )
        assert ro_list_resp.status_code == 200
        ro_http_tools = {t["name"]: t for t in ro_list_resp.json()["result"]["tools"]}
        assert "pc_think" in ro_http_tools and "pc_blackboard" in ro_http_tools
        assert ro_http_tools["pc_blackboard"]["inputSchema"]["properties"]["action"]["enum"] == [
            "inspect_board",
            "inspect_session",
        ]

