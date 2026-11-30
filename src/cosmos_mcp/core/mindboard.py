from __future__ import annotations

"""
Session slow-thinking working memory (`think`) and cross-session coordination
blackboard (`blackboard`) backed by stdlib SQLite WAL (`mindboard.py`).

Design invariants:
1. Pure Python >=3.9 standard library + `cosmos_mcp.core` ONLY (zero 3rd-party imports,
   zero private host literals, 100% compatible across standalone and multi-session surfaces).
2. Explicit `isolation_level=None` + `BEGIN IMMEDIATE` on all read-modify-write and unread-cursor
   advancement transactions to prevent `SQLITE_BUSY_SNAPSHOT` under concurrent multi-agent access.
3. Strict integer validation on `expected_rev` (rejecting bool/float/str fallback) and structured
   JSON conflict state return (`ERR_REV_CONFLICT`).
4. Per-message provenance (`source_trust`: `'trusted' | 'readonly' | 'human'`) without sticky
   session tainting, plus `<untrusted_peer_message>` boundary wrapping for untrusted/readonly posts.
5. Best-effort, slug-sanitized Markdown mirror generation (`views/<safe_id>.md` & `views/_overview.md`)
   that never blocks SQLite transactions if an editor holds a Windows file handle.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from . import memory as _legacy_wm
from .guard import (
    WorkspaceGuard,
    default_user_state_dir,
    expand_env_and_tilde,
    redact_sensitive_output,
)

DEFAULT_BUSY_TIMEOUT_MS = 5000
MAX_SLOT_CHARS = 16000
MAX_THOUGHT_CHARS = 16000
MAX_POST_CHARS = 12000
MAX_TITLE_CHARS = 200
MAX_SCOPE_CHARS = 1200
MAX_OPEN_QUESTIONS = 50
MAX_REFS = 60
MAX_SLOTS_KEYS = 32
MAX_RECENT_TOOLS = 10
DEFAULT_PIGGYBACK_MAX_CHARS = 4000
BELL_ACTIVE_WINDOW_SEC = 7200.0
PEER_SNAPSHOT_ACTIVE_WINDOW_SEC = 86400.0
OVERVIEW_DEBOUNCE_SEC = 0.25

MINDBOARD_MODES: Tuple[str, ...] = ("off", "solo", "collab")
MINDBOARD_ISOLATION_MODES: Tuple[str, ...] = ("per_workspace", "global")
SESSION_ID_POLICIES: Tuple[str, ...] = ("auto", "nudge", "strict")
MINDBOARD_SESSION_ID_POLICIES: Tuple[str, ...] = SESSION_ID_POLICIES
INSTRUCTIONS_MODES: Tuple[str, ...] = ("off", "on_demand", "proactive")
MINDBOARD_INSTRUCTIONS_MODES: Tuple[str, ...] = INSTRUCTIONS_MODES
PIGGYBACK_MODES: Tuple[str, ...] = ("all_tools", "mindboard_only", "off")
MINDBOARD_PIGGYBACK_MODES: Tuple[str, ...] = PIGGYBACK_MODES
SCOPE_GUARD_MODES: Tuple[str, ...] = ("record_only", "lock_initial")
MINDBOARD_SCOPE_GUARDS: Tuple[str, ...] = SCOPE_GUARD_MODES

_VALID_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{2,80}$")
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9_-]{2,64}$")
_WIN_RESERVED_NAMES: Set[str] = {
    "con", "prn", "aux", "nul",
    "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
}

_PLACEHOLDER_IDS: Set[str] = {
    "", "default", "session", "session_id", "none", "null", "unknown",
    "n/a", "na", "undefined", "your_id", "your_session_id", "placeholder",
    "anonymous", "anon", "empty", "nil", "nan", "true", "false", "id",
    "cid", "conversation_id", "workspace_id", "current_session", "auto",
    "http", "mcp", "string", "xxx", "?",
}

_DB_INIT_LOCK = threading.RLock()
_INITIALIZED_MINDBOARD_DBS: Set[str] = set()
_BELL_SEEN_LOCK = threading.RLock()
_BELL_SEEN_SEQ_BY_CONN: Dict[str, int] = {}
_NUDGE_SEEN_CONNS: Set[str] = set()
_LAST_OVERVIEW_WRITE_MONO: Dict[str, float] = {}


def _utc_iso(ts: Optional[float] = None) -> str:
    eff = time.time() if ts is None else float(ts)
    return datetime.fromtimestamp(eff, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact(text: str, guard: Optional[WorkspaceGuard] = None) -> str:
    if guard is not None:
        return guard.redact_sensitive_output(text)
    return redact_sensitive_output(text)


def _begin_immediate(conn: sqlite3.Connection, *, max_attempts: int = 6) -> None:
    """Acquire a SQLite `BEGIN IMMEDIATE` write lock with bounded retry under bursty multi-thread contention."""
    for attempt in range(max_attempts):
        try:
            conn.execute("BEGIN IMMEDIATE;")
            return
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt + 1 < max_attempts:
                time.sleep(0.015 * (attempt + 1))
                continue
            raise


def _safe_rollback(conn: sqlite3.Connection) -> None:
    try:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
    except sqlite3.Error:
        pass


def mint_session_id() -> str:
    return f"s-{secrets.token_hex(3)}"


def normalize_session_id(raw: Any, *, allow_new: bool = False) -> Tuple[str, bool, Optional[str]]:
    """
    Validate or mint a `session_id`.
    Returns `(clean_session_id, minted_new, error_message)`.
    """
    if raw is None or isinstance(raw, bool):
        return "", False, "session_id must be a non-empty string (pass 'new' to mint one)."
    s = str(raw).strip()
    if not s:
        return "", False, "session_id cannot be empty (pass 'new' to mint one)."
    low = s.lower()
    if low == "new":
        if allow_new:
            return mint_session_id(), True, None
        return "", False, "session_id='new' is only valid when creating/updating via `think`."
    if low in _PLACEHOLDER_IDS:
        return "", False, f"Invalid placeholder session_id `{s}`; pass your real session ID or 'new'."
    if ".." in s or "/" in s or "\\" in s or not _VALID_SESSION_ID_RE.match(s):
        return (
            "",
            False,
            f"Invalid session_id `{s}`; allowed characters: letters, digits, `_`, `-`, `.`, `:` (2..80 chars, no `..` or slashes).",
        )
    return s, False, None


def extract_usable_caller_id(
    explicit_session_id: Any = "",
    caller: Any = "",
    mcp_session_header: Any = "",
    *,
    allow_transport_fallback: bool = False,
) -> str:
    """Resolve explicit `session_id` > `caller` > optional `Mcp-Session-Id` transport fallback."""
    for cand in (explicit_session_id, caller):
        if cand is None or isinstance(cand, bool):
            continue
        s = str(cand).strip()
        if not s or s.lower() in _PLACEHOLDER_IDS or s.lower() == "new":
            continue
        if ".." not in s and "/" not in s and "\\" not in s and _VALID_SESSION_ID_RE.match(s):
            return s
    if allow_transport_fallback and mcp_session_header and not isinstance(mcp_session_header, bool):
        hdr = str(mcp_session_header).strip()[:48]
        if hdr and hdr.lower() not in _PLACEHOLDER_IDS and _VALID_SESSION_ID_RE.match(hdr):
            return f"mcp-{hdr}" if not hdr.startswith("mcp-") else hdr
    return ""


def safe_view_filename(session_id: str) -> str:
    """Convert a validated `session_id` into a traversal-free, Windows-safe `.md` stem."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", session_id.strip())[:52].strip("._") or "session"
    needs_hash = (not _SAFE_SLUG_RE.match(session_id)) or (cleaned.lower() in _WIN_RESERVED_NAMES) or (cleaned != session_id)
    if needs_hash:
        digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:8]
        if cleaned.lower() in _WIN_RESERVED_NAMES:
            cleaned = f"sid_{cleaned}"
        return f"{cleaned}_{digest}.md"
    return f"{cleaned}.md"


def resolve_mindboard_dir(
    *,
    state_root: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    explicit_dir: Optional[Union[Path, str]] = None,
) -> Path:
    """Resolve `<state_root>/mindboard` (global), `<state_root>/mindboard/workspaces/<slug>` (per_workspace), or `COSMOS_MINDBOARD_DIR`."""
    if explicit_dir is not None and str(explicit_dir).strip():
        return Path(expand_env_and_tilde(str(explicit_dir).strip())).expanduser().resolve()

    env_dir = (os.environ.get("COSMOS_MINDBOARD_DIR") or "").strip()
    if env_dir:
        return Path(expand_env_and_tilde(env_dir)).expanduser().resolve()

    if state_root is not None and str(state_root).strip():
        base_state = Path(expand_env_and_tilde(str(state_root).strip())).expanduser().resolve()
    elif guard is not None:
        base_state = guard.effective_state_root()
    else:
        base_state = default_user_state_dir().resolve()

    mb_root = base_state / "mindboard"
    eff_iso = str(isolation or "per_workspace").strip().lower()
    if eff_iso == "per_workspace":
        ws_cand: Optional[Path] = None
        if workspace_root is not None and str(workspace_root).strip():
            ws_cand = Path(expand_env_and_tilde(str(workspace_root).strip())).expanduser().resolve()
        elif guard is not None and guard.workspace_roots:
            ws_cand = guard.workspace_roots[0].resolve()
        if ws_cand is not None:
            norm_ws = os.path.normcase(str(ws_cand))
            ws_hash = hashlib.sha256(norm_ws.encode("utf-8")).hexdigest()[:10]
            ws_slug = re.sub(r"[^A-Za-z0-9_-]", "_", ws_cand.name or "root")[:32] or "ws"
            return mb_root / "workspaces" / f"{ws_slug}_{ws_hash}"
    return mb_root


def resolve_mindboard_db_path(
    *,
    state_root: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    db_path: Optional[Union[Path, str]] = None,
) -> Path:
    if db_path is not None and str(db_path).strip():
        return Path(expand_env_and_tilde(str(db_path).strip())).expanduser().resolve()
    mb_dir = resolve_mindboard_dir(
        state_root=state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
    )
    return mb_dir / "mindboard.sqlite3"


def _open_mindboard_conn(db_path: Path, *, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    norm_k = os.path.normcase(str(db_path.resolve()))
    if norm_k not in _INITIALIZED_MINDBOARD_DBS or not db_path.exists():
        with _DB_INIT_LOCK:
            if norm_k not in _INITIALIZED_MINDBOARD_DBS or not db_path.exists():
                init_c = sqlite3.connect(
                    str(db_path),
                    timeout=max(1.0, busy_timeout_ms / 1000.0),
                    isolation_level=None,
                )
                try:
                    init_c.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
                    init_c.execute("PRAGMA journal_mode = WAL;")
                    init_c.execute("PRAGMA synchronous = NORMAL;")
                    init_c.execute(
                        """
                        CREATE TABLE IF NOT EXISTS sessions (
                            session_id TEXT PRIMARY KEY,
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
                            scope_locked INTEGER NOT NULL DEFAULT 0,
                            rev INTEGER NOT NULL DEFAULT 1,
                            created_at REAL NOT NULL,
                            updated_at REAL NOT NULL
                        );
                        """
                    )
                    init_c.execute(
                        """
                        CREATE TABLE IF NOT EXISTS board_messages (
                            seq INTEGER PRIMARY KEY AUTOINCREMENT,
                            from_id TEXT NOT NULL,
                            to_ids_json TEXT NOT NULL DEFAULT '[]',
                            kind TEXT NOT NULL DEFAULT 'note',
                            content TEXT NOT NULL DEFAULT '',
                            refs_json TEXT NOT NULL DEFAULT '[]',
                            reader_prediction TEXT NOT NULL DEFAULT '',
                            reply_to_seq INTEGER,
                            source_trust TEXT NOT NULL DEFAULT 'trusted',
                            created_at REAL NOT NULL
                        );
                        """
                    )
                    init_c.execute(
                        """
                        CREATE TABLE IF NOT EXISTS delivery_cursors (
                            session_id TEXT PRIMARY KEY,
                            last_dm_seq INTEGER NOT NULL DEFAULT 0,
                            last_public_seq INTEGER NOT NULL DEFAULT 0,
                            recent_tools_json TEXT NOT NULL DEFAULT '[]',
                            peer_snapshot_sent INTEGER NOT NULL DEFAULT 0,
                            last_seen_at REAL NOT NULL
                        );
                        """
                    )
                    init_c.execute("CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at DESC);")
                    init_c.execute("CREATE INDEX IF NOT EXISTS idx_bmsg_created ON board_messages(created_at DESC, seq DESC);")
                    _INITIALIZED_MINDBOARD_DBS.add(norm_k)
                finally:
                    init_c.close()

    conn = sqlite3.connect(
        str(db_path),
        timeout=max(1.0, busy_timeout_ms / 1000.0),
        isolation_level=None,
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


def _loads_list(raw: Any) -> List[Any]:
    if not raw:
        return []
    try:
        val = json.loads(str(raw))
        return val if isinstance(val, list) else []
    except Exception:
        return []


def _loads_dict(raw: Any) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        val = json.loads(str(raw))
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


def _clean_str_list(
    items: Any,
    *,
    max_items: int,
    max_item_chars: int = 500,
    guard: Optional[WorkspaceGuard] = None,
) -> List[str]:
    if items is None:
        return []
    if isinstance(items, str):
        cand_seq: Sequence[Any] = (
            [x.strip() for x in items.split(",") if x.strip()]
            if "," in items
            else ([items.strip()] if items.strip() else [])
        )
    elif isinstance(items, (list, tuple, set)):
        cand_seq = list(items)
    else:
        cand_seq = [str(items)]
    out: List[str] = []
    seen: Set[str] = set()
    for raw in cand_seq:
        if raw is None or isinstance(raw, bool):
            continue
        s = _redact(str(raw).strip(), guard)[:max_item_chars]
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_items:
                break
    return out


def _session_row_to_full_dict(row: sqlite3.Row, *, include_scope_history: bool = True) -> Dict[str, Any]:
    oq = _loads_list(row["open_questions_json"])
    slots = _loads_dict(row["slots_json"])
    refs = _loads_list(row["refs_json"])
    init_sc = str(row["initial_scope"] or "")
    cur_sc = str(row["current_scope"] or "")
    st = str(row["status"] or "exploring")
    out: Dict[str, Any] = {
        "session_id": str(row["session_id"]),
        "title": str(row["title"] or ""),
        "initial_scope": init_sc,
        "current_scope": cur_sc,
        "status": st,
        "session_status": st,
        "retention": str(row["retention"] or "working"),
        "thought": str(row["thought"] or ""),
        "associations": str(row["associations"] or ""),
        "assumptions": str(row["assumptions"] or ""),
        "open_questions": oq,
        "open_questions_count": len(oq),
        "reader_prediction": str(row["reader_prediction"] or ""),
        "skeleton": str(row["skeleton"] or ""),
        "slots": slots,
        "extra_slots": dict(slots),
        "refs": refs,
        "scope_locked": bool(row["scope_locked"]),
        "rev": int(row["rev"]),
        "created_at": float(row["created_at"]),
        "updated_at": float(row["updated_at"]),
        "updated_iso": _utc_iso(float(row["updated_at"])),
    }
    if include_scope_history:
        out["scope_history"] = _loads_list(row["scope_history_json"])
    return out


def _session_row_to_radar_dict(row: sqlite3.Row) -> Dict[str, Any]:
    oq = _loads_list(row["open_questions_json"])
    st = str(row["status"] or "exploring")
    return {
        "session_id": str(row["session_id"]),
        "title": str(row["title"] or ""),
        "initial_scope": str(row["initial_scope"] or ""),
        "current_scope": str(row["current_scope"] or ""),
        "status": st,
        "session_status": st,
        "retention": str(row["retention"] or "working"),
        "open_questions_count": len(oq),
        "open_questions": oq[:5],
        "refs": _loads_list(row["refs_json"]),
        "rev": int(row["rev"]),
        "updated_at": float(row["updated_at"]),
        "updated_iso": _utc_iso(float(row["updated_at"])),
    }


def _msg_row_to_dict(row: sqlite3.Row, *, wrap_untrusted: bool = False) -> Dict[str, Any]:
    to_ids = _loads_list(row["to_ids_json"])
    trust = str(row["source_trust"] or "trusted")
    body = str(row["content"] or "")
    from_id_str = str(row["from_id"] or "")
    if wrap_untrusted and trust not in ("trusted", "human"):
        safe_inner = re.sub(
            r"</\s*untrusted_peer_message\s*>",
            "&lt;/untrusted_peer_message&gt;",
            body,
            flags=re.IGNORECASE,
        )
        body = f'[只读受限来源] <untrusted_peer_message source="{trust}">{safe_inner}</untrusted_peer_message>'
    elif wrap_untrusted and from_id_str != "human":
        safe_peer = re.sub(
            r"</\s*peer_message\s*>",
            "&lt;/peer_message&gt;",
            body,
            flags=re.IGNORECASE,
        )
        body = f'<peer_message from="{from_id_str}">{safe_peer}</peer_message>'
    out: Dict[str, Any] = {
        "seq": int(row["seq"]),
        "from_id": from_id_str,
        "to_ids": to_ids,
        "kind": str(row["kind"] or "note"),
        "content": body,
        "refs": _loads_list(row["refs_json"]),
        "source_trust": trust,
        "created_at": float(row["created_at"]),
        "created_iso": _utc_iso(float(row["created_at"])),
    }
    rp = str(row["reader_prediction"] or "")
    if rp:
        out["reader_prediction"] = rp
    if row["reply_to_seq"] is not None:
        out["reply_to_seq"] = int(row["reply_to_seq"])
    return out


def _atomic_write_view_best_effort(target_path: Path, text: str) -> bool:
    """Write Markdown view file best-effort without raising if locked by editor/antivirus."""
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".mb_view_", suffix=".tmp", dir=str(target_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            os.replace(tmp_name, str(target_path))
            return True
        except OSError:
            try:
                if os.path.exists(tmp_name):
                    os.replace(tmp_name, str(target_path))
                    return True
            except OSError:
                pass
            return False
    except OSError:
        return False


def render_session_markdown(session_doc: Dict[str, Any], recent_tools: Optional[List[Dict[str, Any]]] = None) -> str:
    sid = session_doc.get("session_id", "")
    title = session_doc.get("title") or sid
    lines: List[str] = [
        f"# Session `{sid}` — {title}",
        "",
        f"- **Status**: `{session_doc.get('status', 'exploring')}` | **Retention**: `{session_doc.get('retention', 'working')}` | **Rev**: `{session_doc.get('rev', 1)}` | **Updated**: `{session_doc.get('updated_iso', '')}`",
        f"- **Initial Scope**: {session_doc.get('initial_scope') or '(unset)'}",
        f"- **Current Scope**: {session_doc.get('current_scope') or '(unset)'}",
    ]
    refs = session_doc.get("refs") or []
    if refs:
        lines.append("- **Refs**: " + ", ".join(f"`{r}`" for r in refs))
    hist = session_doc.get("scope_history") or []
    if hist:
        lines.extend(["", "## Scope Evolution"])
        for item in hist[-10:]:
            if isinstance(item, dict):
                lines.append(
                    f"- `{item.get('iso', '')}`: `{item.get('prev_scope', '')}` -> `{item.get('new_scope', '')}` (reason: {item.get('reason') or 'n/a'})"
                )
    for heading, key in (
        ("Core Skeleton (`skeleton`)", "skeleton"),
        ("Thought (`thought`)", "thought"),
        ("Associations & Causal Dependencies (`associations`)", "associations"),
        ("Assumptions & Vocabulary Audit (`assumptions`)", "assumptions"),
        ("Reader Context Prediction (`reader_prediction`)", "reader_prediction"),
    ):
        val = str(session_doc.get(key) or "").strip()
        if val:
            lines.extend(["", f"## {heading}", "", val])

    oq = session_doc.get("open_questions") or []
    if oq:
        lines.extend(["", "## Open Questions (Neutral / Unresolved)"])
        for q in oq:
            lines.append(f"- [ ] {q}")

    slots = session_doc.get("slots") or {}
    if isinstance(slots, dict) and slots:
        lines.extend(["", "## Custom Slots (`slots`)"])
        for k in sorted(slots.keys()):
            lines.extend(["", f"### `{k}`", "", str(slots[k])])

    if recent_tools:
        lines.extend(["", "## Recent MCP Tool Footprint"])
        for entry in recent_tools[-10:]:
            if isinstance(entry, dict):
                lines.append(f"- `{entry.get('iso', '')}` `{entry.get('tool', '')}` {entry.get('target', '')}".rstrip())

    lines.append("")
    return "\n".join(lines)


def _escape_md_cell(raw: str, max_len: int) -> str:
    return raw.replace("|", "\\|").replace("\n", " ")[:max_len]


def refresh_mindboard_views(db_path: Path, *, session_id: Optional[str] = None, force_overview: bool = False) -> None:
    """Best-effort refresh `views/<safe_sid>.md` and debounced `views/_overview.md`."""
    try:
        eff_db = Path(db_path).expanduser().resolve()
        views_dir = eff_db.parent / "views"
        conn = _open_mindboard_conn(eff_db)
        try:
            if session_id:
                row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (session_id,)).fetchone()
                if row is not None:
                    cur_row = conn.execute(
                        "SELECT recent_tools_json FROM delivery_cursors WHERE session_id = ?;",
                        (session_id,),
                    ).fetchone()
                    r_tools = _loads_list(cur_row["recent_tools_json"]) if cur_row is not None else []
                    s_doc = _session_row_to_full_dict(row, include_scope_history=True)
                    _atomic_write_view_best_effort(
                        views_dir / safe_view_filename(session_id),
                        render_session_markdown(s_doc, r_tools),
                    )

            norm_k = os.path.normcase(str(eff_db))
            now_mono = time.monotonic()
            last_mono = _LAST_OVERVIEW_WRITE_MONO.get(norm_k, 0.0)
            if not force_overview and (now_mono - last_mono) < OVERVIEW_DEBOUNCE_SEC:
                return
            _LAST_OVERVIEW_WRITE_MONO[norm_k] = now_mono

            s_rows = conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC LIMIT 40;").fetchall()
            m_rows = conn.execute("SELECT * FROM board_messages ORDER BY seq DESC LIMIT 30;").fetchall()
        finally:
            conn.close()

        ov_lines: List[str] = [
            "# Mindboard Overview (`think + blackboard`)",
            "",
            f"_Generated at `{_utc_iso()}`_",
            "",
            "## Active & Recent Sessions",
            "",
            "| Session ID | Title | Status | Initial -> Current Scope | Open Qs | Rev | Updated |",
            "| :--- | :--- | :--- | :--- | :---: | :---: | :--- |",
        ]
        for sr in s_rows:
            rd = _session_row_to_radar_dict(sr)
            isc = _escape_md_cell(rd["initial_scope"], 80)
            csc = _escape_md_cell(rd["current_scope"], 80)
            sc_disp = f"{isc} -> {csc}" if (isc and isc != csc) else (csc or isc or "-")
            ttl = _escape_md_cell(rd["title"] or "-", 50)
            ov_lines.append(
                f"| `{rd['session_id']}` | {ttl} | `{rd['status']}` | {sc_disp} | {rd['open_questions_count']} | {rd['rev']} | `{rd['updated_iso']}` |"
            )

        ov_lines.extend(["", "## Recent Blackboard Stream (Public & Direct)", ""])
        for mr in m_rows:
            md = _msg_row_to_dict(mr, wrap_untrusted=False)
            target_str = (", ".join(f"`{t}`" for t in md["to_ids"])) if md["to_ids"] else "**PUBLIC**"
            trust_badge = f" `[{md['source_trust']}]`" if md["source_trust"] != "trusted" else ""
            snippet = md["content"].replace("\n", " ")[:240]
            ov_lines.append(
                f"- **#{md['seq']}** `{md['created_iso']}` `{md['from_id']}` -> {target_str} (`{md['kind']}`){trust_badge}: {snippet}"
            )
        ov_lines.append("")
        _atomic_write_view_best_effort(views_dir / "_overview.md", "\n".join(ov_lines))
    except Exception:
        pass


def _consume_unread_in_tx(
    conn: sqlite3.Connection,
    recipient_id: str,
    *,
    max_chars: int = DEFAULT_PIGGYBACK_MAX_CHARS,
    wrap_untrusted: bool = True,
) -> List[Dict[str, Any]]:
    """Must be called inside an active `BEGIN IMMEDIATE` transaction."""
    if not recipient_id:
        return []
    now = time.time()
    cur_row = conn.execute(
        "SELECT last_dm_seq FROM delivery_cursors WHERE session_id = ?;",
        (recipient_id,),
    ).fetchone()
    last_dm = int(cur_row["last_dm_seq"]) if cur_row is not None else 0

    cand_rows = conn.execute(
        "SELECT * FROM board_messages WHERE seq > ? AND to_ids_json != '[]' ORDER BY seq ASC LIMIT 100;",
        (last_dm,),
    ).fetchall()

    matched: List[Dict[str, Any]] = []
    highest_scanned_seq = last_dm
    used_chars = 0
    for r in cand_rows:
        seq = int(r["seq"])
        targets = _loads_list(r["to_ids_json"])
        if recipient_id not in targets:
            if not matched:
                highest_scanned_seq = seq
            continue
        msg_d = _msg_row_to_dict(r, wrap_untrusted=wrap_untrusted)
        est_len = len(msg_d.get("content") or "") + 80
        if matched and (used_chars + est_len) > max(512, int(max_chars)):
            break
        matched.append(msg_d)
        used_chars += est_len
        highest_scanned_seq = seq

    if highest_scanned_seq > last_dm:
        if cur_row is None:
            conn.execute(
                """
                INSERT INTO delivery_cursors (session_id, last_dm_seq, last_public_seq, recent_tools_json, peer_snapshot_sent, last_seen_at)
                VALUES (?, ?, 0, '[]', 0, ?);
                """,
                (recipient_id, highest_scanned_seq, now),
            )
        else:
            conn.execute(
                "UPDATE delivery_cursors SET last_dm_seq = ?, last_seen_at = ? WHERE session_id = ?;",
                (highest_scanned_seq, now, recipient_id),
            )
    return matched


def _unlock_session_in_tx(
    conn: sqlite3.Connection,
    session_id: str,
    now: float,
    *,
    reason: str = "human_unlock",
) -> Optional[sqlite3.Row]:
    """Unlock `scope_locked` and grant one-time scope re-anchoring inside an active `BEGIN IMMEDIATE` tx."""
    row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (session_id,)).fetchone()
    if row is None:
        return None
    cur_sc = str(row["current_scope"] or "")
    sc_hist = _loads_list(row["scope_history_json"])
    already_unlocked = (
        bool(sc_hist)
        and isinstance(sc_hist[-1], dict)
        and bool(sc_hist[-1].get("allow_next_scope_change"))
    )
    if not already_unlocked:
        sc_hist.append(
            {
                "event": "human_scope_unlock",
                "prev_scope": cur_sc,
                "new_scope": cur_sc,
                "reason": _redact(str(reason or "human_unlock").strip())[:400],
                "allow_next_scope_change": True,
                "ts": round(now, 3),
                "iso": _utc_iso(now),
            }
        )
    conn.execute(
        """
        UPDATE sessions
        SET scope_locked = 0, scope_history_json = ?, updated_at = ?
        WHERE session_id = ?;
        """,
        (json.dumps(sc_hist, ensure_ascii=False), now, session_id),
    )
    return conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (session_id,)).fetchone()


def unlock_session_scope(db_path: Path, session_id: str) -> Dict[str, Any]:
    """Unlock `scope_locked` on `session_id` and permit the next `initial_scope`/`current_scope` update."""
    sid, _, sid_err = normalize_session_id(session_id, allow_new=False)
    if sid_err:
        return {"ok": False, "error_code": "ERR_INVALID_SESSION_ID", "error": sid_err}

    eff_db = Path(db_path).expanduser().resolve()
    now = time.time()
    conn = _open_mindboard_conn(eff_db)
    try:
        _begin_immediate(conn)
        try:
            updated_row = _unlock_session_in_tx(conn, sid, now, reason="human_unlock")
            if updated_row is None:
                _safe_rollback(conn)
                return {
                    "ok": False,
                    "error_code": "ERR_SESSION_NOT_FOUND",
                    "session_id": sid,
                    "error": f"Session `{sid}` not found.",
                }
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()

    refresh_mindboard_views(eff_db, session_id=sid, force_overview=True)
    return {
        "ok": True,
        "session_id": sid,
        "scope_locked": False,
        "unlocked": True,
        "initial_scope": str(updated_row["initial_scope"] or ""),
        "current_scope": str(updated_row["current_scope"] or ""),
        "rev": int(updated_row["rev"]),
    }


def post_human_annotation(
    db_path: Path,
    *,
    target_id: str,
    content: str,
    unlock_scope: bool = False,
) -> Dict[str, Any]:
    """Post a directed `from_id='human'` message to `target_id`, optionally unlocking its scope, and refresh views."""
    tid_clean, _, tid_err = normalize_session_id(target_id, allow_new=False)
    if tid_err:
        return {"ok": False, "error_code": "ERR_INVALID_TARGET_ID", "error": tid_err}

    clean_body = _redact(str(content or "").strip())[:MAX_POST_CHARS]
    if not clean_body:
        return {
            "ok": False,
            "error_code": "ERR_EMPTY_CONTENT",
            "error": "`content` cannot be empty for `post_human_annotation`.",
        }

    eff_db = Path(db_path).expanduser().resolve()
    now = time.time()
    scope_unlocked = False
    conn = _open_mindboard_conn(eff_db)
    try:
        _begin_immediate(conn)
        try:
            cur = conn.execute(
                """
                INSERT INTO board_messages (
                    from_id, to_ids_json, kind, content, refs_json, reader_prediction, reply_to_seq, source_trust, created_at
                ) VALUES ('human', ?, 'human_note', ?, '[]', '', NULL, 'human', ?);
                """,
                (json.dumps([tid_clean], ensure_ascii=False), clean_body, now),
            )
            new_seq = int(cur.lastrowid or 0)
            if unlock_scope:
                unlocked_row = _unlock_session_in_tx(conn, tid_clean, now, reason="human_annotation_unlock")
                scope_unlocked = unlocked_row is not None
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()

    refresh_mindboard_views(eff_db, session_id=tid_clean if scope_unlocked else None, force_overview=True)
    return {
        "ok": True,
        "action": "post_human_annotation",
        "seq": new_seq,
        "from_id": "human",
        "target_id": tid_clean,
        "to_ids": [tid_clean],
        "delivery_scope": "direct",
        "kind": "human_note",
        "source_trust": "human",
        "scope_unlocked": scope_unlocked,
    }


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
    state_root: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    guard: Optional[WorkspaceGuard] = None,
    db_path: Optional[Union[Path, str]] = None,
    isolation: str = "per_workspace",
    scope_guard: str = "record_only",
    by_human: bool = False,
    max_piggyback_chars: int = DEFAULT_PIGGYBACK_MAX_CHARS,
    flush_views: bool = False,
) -> Dict[str, Any]:
    """
    Create or update in-place slow-thinking working memory slots for `session_id`.
    """
    if expected_rev is not None:
        if isinstance(expected_rev, bool) or not isinstance(expected_rev, int) or expected_rev < 0:
            return {
                "ok": False,
                "error_code": "ERR_INVALID_EXPECTED_REV",
                "error": f"expected_rev must be a non-negative integer, got {type(expected_rev).__name__} ({expected_rev!r}).",
            }

    sid, minted, sid_err = normalize_session_id(session_id, allow_new=True)
    if sid_err:
        return {"ok": False, "error_code": "ERR_INVALID_SESSION_ID", "error": sid_err}

    eff_db = resolve_mindboard_db_path(
        state_root=state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
        db_path=db_path,
    )

    merged_slot_updates: Optional[Dict[str, Any]] = None
    if slots is not None or extra_slots is not None:
        if (slots is not None and not isinstance(slots, dict)) or (extra_slots is not None and not isinstance(extra_slots, dict)):
            return {
                "ok": False,
                "error_code": "ERR_INVALID_SLOTS",
                "error": "`slots` / `extra_slots` must be a JSON object mapping slot names to text.",
            }
        merged_slot_updates = {}
        if extra_slots:
            merged_slot_updates.update(extra_slots)
        if slots:
            merged_slot_updates.update(slots)

    eff_status_in = status if status is not None else session_status
    sg_lock_initial = str(scope_guard).strip().lower() == "lock_initial"
    now = time.time()
    conn = _open_mindboard_conn(eff_db)
    try:
        _begin_immediate(conn)
        try:
            existing = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
            if existing is None:
                if expected_rev is not None and expected_rev != 0:
                    _safe_rollback(conn)
                    return {
                        "ok": False,
                        "error_code": "ERR_REV_CONFLICT",
                        "session_id": sid,
                        "expected_rev": expected_rev,
                        "current_rev": 0,
                        "current_state": None,
                        "error": f"CAS conflict on `{sid}`: session does not exist yet (current_rev=0, expected_rev={expected_rev}).",
                    }
                clean_sc = _redact(str(scope or "").strip(), guard)[:MAX_SCOPE_CHARS]
                init_sc = clean_sc
                cur_sc = clean_sc
                sc_hist: List[Dict[str, Any]] = []
                if clean_sc:
                    sc_hist.append(
                        {
                            "prev_scope": "",
                            "new_scope": clean_sc,
                            "reason": _redact(str(scope_reason or "initial").strip(), guard)[:400],
                            "ts": round(now, 3),
                            "iso": _utc_iso(now),
                        }
                    )
                cur_slots: Dict[str, str] = {}
                if merged_slot_updates:
                    for k, v in merged_slot_updates.items():
                        ks = str(k).strip()[:64]
                        if ks and v is not None:
                            cur_slots[ks] = _redact(str(v), guard)[:MAX_SLOT_CHARS]
                            if len(cur_slots) >= MAX_SLOTS_KEYS:
                                break

                eff_assoc = _redact(str(associations if associations is not None else cur_slots.get("associations", "")), guard)[:MAX_SLOT_CHARS]
                eff_assump = _redact(str(assumptions if assumptions is not None else cur_slots.get("assumptions", "")), guard)[:MAX_SLOT_CHARS]
                eff_rpred = _redact(str(reader_prediction if reader_prediction is not None else cur_slots.get("reader_prediction", "")), guard)[:MAX_SLOT_CHARS]
                eff_skel = _redact(str(skeleton if skeleton is not None else cur_slots.get("skeleton", "")), guard)[:MAX_SLOT_CHARS]
                eff_thought = _redact(str(thought or ""), guard)[:MAX_THOUGHT_CHARS]
                eff_title = _redact(str(title or "").strip(), guard)[:MAX_TITLE_CHARS]
                eff_st = str(eff_status_in or "exploring").strip()[:40] or "exploring"
                eff_ret = str(retention or "working").strip()[:40] or "working"
                eff_oq = _clean_str_list(open_questions, max_items=MAX_OPEN_QUESTIONS, max_item_chars=600, guard=guard)
                eff_refs = _clean_str_list(refs, max_items=MAX_REFS, max_item_chars=260, guard=guard)
                new_rev = 1

                conn.execute(
                    """
                    INSERT INTO sessions (
                        session_id, title, initial_scope, current_scope, scope_history_json,
                        status, retention, thought, associations, assumptions,
                        open_questions_json, reader_prediction, skeleton, slots_json, refs_json,
                        scope_locked, rev, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        sid,
                        eff_title,
                        init_sc,
                        cur_sc,
                        json.dumps(sc_hist, ensure_ascii=False),
                        eff_st,
                        eff_ret,
                        eff_thought,
                        eff_assoc,
                        eff_assump,
                        json.dumps(eff_oq, ensure_ascii=False),
                        eff_rpred,
                        eff_skel,
                        json.dumps(cur_slots, ensure_ascii=False),
                        json.dumps(eff_refs, ensure_ascii=False),
                        1 if sg_lock_initial and bool(init_sc) else 0,
                        new_rev,
                        now,
                        now,
                    ),
                )
            else:
                cur_rev = int(existing["rev"])
                if expected_rev is not None and cur_rev != expected_rev:
                    cur_state = _session_row_to_full_dict(existing, include_scope_history=True)
                    _safe_rollback(conn)
                    return {
                        "ok": False,
                        "error_code": "ERR_REV_CONFLICT",
                        "session_id": sid,
                        "expected_rev": expected_rev,
                        "current_rev": cur_rev,
                        "current_state": cur_state,
                        "error": f"CAS conflict on `{sid}`: current_rev={cur_rev} != expected_rev={expected_rev}. Inspect `current_state` before retrying.",
                    }

                init_sc = str(existing["initial_scope"] or "")
                cur_sc = str(existing["current_scope"] or "")
                sc_hist = _loads_list(existing["scope_history_json"])
                human_unlock_pending = (
                    bool(sc_hist)
                    and isinstance(sc_hist[-1], dict)
                    and bool(sc_hist[-1].get("allow_next_scope_change"))
                )
                eff_scope_locked_int = int(existing["scope_locked"])
                is_locked = (bool(eff_scope_locked_int) or sg_lock_initial) and not human_unlock_pending

                if scope is not None:
                    cand_sc = _redact(str(scope).strip(), guard)[:MAX_SCOPE_CHARS]
                    if cand_sc and cand_sc != cur_sc:
                        if init_sc and is_locked and not by_human:
                            _safe_rollback(conn)
                            return {
                                "ok": False,
                                "error_code": "ERR_SCOPE_LOCKED",
                                "session_id": sid,
                                "initial_scope": init_sc,
                                "current_scope": cur_sc,
                                "attempted_scope": cand_sc,
                                "error": (
                                    f"Scope guard (`lock_initial`) blocked changing scope on `{sid}` from `{cur_sc}` to `{cand_sc}`. "
                                    "Post to `blackboard` to coordinate across boundaries or request human approval."
                                ),
                            }
                        if not init_sc:
                            init_sc = cand_sc
                        sc_hist.append(
                            {
                                "prev_scope": cur_sc,
                                "new_scope": cand_sc,
                                "reason": _redact(str(scope_reason or "updated").strip(), guard)[:400],
                                "ts": round(now, 3),
                                "iso": _utc_iso(now),
                            }
                        )
                        cur_sc = cand_sc
                        eff_scope_locked_int = 1 if sg_lock_initial else 0

                cur_slots = _loads_dict(existing["slots_json"])
                if merged_slot_updates is not None:
                    for k, v in merged_slot_updates.items():
                        ks = str(k).strip()[:64]
                        if not ks:
                            continue
                        if v is None:
                            cur_slots.pop(ks, None)
                        else:
                            if ks in cur_slots or len(cur_slots) < MAX_SLOTS_KEYS:
                                cur_slots[ks] = _redact(str(v), guard)[:MAX_SLOT_CHARS]

                eff_title = _redact(str(title).strip(), guard)[:MAX_TITLE_CHARS] if title is not None else str(existing["title"] or "")
                eff_st = (str(eff_status_in).strip()[:40] or "exploring") if eff_status_in is not None else str(existing["status"] or "exploring")
                eff_ret = (str(retention).strip()[:40] or "working") if retention is not None else str(existing["retention"] or "working")
                eff_thought = _redact(str(thought), guard)[:MAX_THOUGHT_CHARS] if thought is not None else str(existing["thought"] or "")
                eff_assoc = (
                    _redact(str(associations), guard)[:MAX_SLOT_CHARS]
                    if associations is not None
                    else (
                        _redact(str(merged_slot_updates["associations"]), guard)[:MAX_SLOT_CHARS]
                        if (merged_slot_updates and "associations" in merged_slot_updates and merged_slot_updates["associations"] is not None)
                        else str(existing["associations"] or "")
                    )
                )
                eff_assump = (
                    _redact(str(assumptions), guard)[:MAX_SLOT_CHARS]
                    if assumptions is not None
                    else (
                        _redact(str(merged_slot_updates["assumptions"]), guard)[:MAX_SLOT_CHARS]
                        if (merged_slot_updates and "assumptions" in merged_slot_updates and merged_slot_updates["assumptions"] is not None)
                        else str(existing["assumptions"] or "")
                    )
                )
                eff_rpred = (
                    _redact(str(reader_prediction), guard)[:MAX_SLOT_CHARS]
                    if reader_prediction is not None
                    else (
                        _redact(str(merged_slot_updates["reader_prediction"]), guard)[:MAX_SLOT_CHARS]
                        if (merged_slot_updates and "reader_prediction" in merged_slot_updates and merged_slot_updates["reader_prediction"] is not None)
                        else str(existing["reader_prediction"] or "")
                    )
                )
                eff_skel = (
                    _redact(str(skeleton), guard)[:MAX_SLOT_CHARS]
                    if skeleton is not None
                    else (
                        _redact(str(merged_slot_updates["skeleton"]), guard)[:MAX_SLOT_CHARS]
                        if (merged_slot_updates and "skeleton" in merged_slot_updates and merged_slot_updates["skeleton"] is not None)
                        else str(existing["skeleton"] or "")
                    )
                )
                eff_oq = (
                    _clean_str_list(open_questions, max_items=MAX_OPEN_QUESTIONS, max_item_chars=600, guard=guard)
                    if open_questions is not None
                    else _loads_list(existing["open_questions_json"])
                )
                eff_refs = (
                    _clean_str_list(refs, max_items=MAX_REFS, max_item_chars=260, guard=guard)
                    if refs is not None
                    else _loads_list(existing["refs_json"])
                )
                new_rev = cur_rev + 1

                conn.execute(
                    """
                    UPDATE sessions SET
                        title = ?, initial_scope = ?, current_scope = ?, scope_history_json = ?,
                        status = ?, retention = ?, thought = ?, associations = ?, assumptions = ?,
                        open_questions_json = ?, reader_prediction = ?, skeleton = ?,
                        slots_json = ?, refs_json = ?, scope_locked = ?, rev = ?, updated_at = ?
                    WHERE session_id = ?;
                    """,
                    (
                        eff_title,
                        init_sc,
                        cur_sc,
                        json.dumps(sc_hist, ensure_ascii=False),
                        eff_st,
                        eff_ret,
                        eff_thought,
                        eff_assoc,
                        eff_assump,
                        json.dumps(eff_oq, ensure_ascii=False),
                        eff_rpred,
                        eff_skel,
                        json.dumps(cur_slots, ensure_ascii=False),
                        json.dumps(eff_refs, ensure_ascii=False),
                        eff_scope_locked_int,
                        new_rev,
                        now,
                        sid,
                    ),
                )

            saved_row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
            unread = _consume_unread_in_tx(conn, sid, max_chars=max_piggyback_chars, wrap_untrusted=True)
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()

    refresh_mindboard_views(eff_db, session_id=sid, force_overview=flush_views)

    full_doc = _session_row_to_full_dict(saved_row, include_scope_history=True)
    init_s = full_doc["initial_scope"]
    cur_s = full_doc["current_scope"]
    anchor = f"{init_s} -> {cur_s}" if (init_s and init_s != cur_s) else (cur_s or init_s)
    slot_chars = {
        k: len(str(full_doc.get(k) or ""))
        for k in ("thought", "skeleton", "associations", "assumptions", "reader_prediction")
        if full_doc.get(k)
    }
    for sk, sv in (full_doc.get("slots") or {}).items():
        slot_chars[f"slots.{sk}"] = len(str(sv or ""))

    resp: Dict[str, Any] = {
        "ok": True,
        "session_id": sid,
        "rev": int(full_doc["rev"]),
        "status": full_doc["status"],
        "scope_anchor": anchor,
        "open_questions_count": full_doc["open_questions_count"],
        "slot_chars": slot_chars,
    }
    if minted:
        resp["minted_new_id"] = True
    if return_full_state:
        resp["state"] = full_doc
    if unread:
        resp["_incoming_messages"] = unread
    return resp


def ingest_human_outbox(db_path: Path) -> int:
    """Ingest optional `<mindboard_dir>/human_notes.jsonl` lines into `board_messages` atomically."""
    eff_db = Path(db_path).expanduser().resolve()
    outbox_fp = eff_db.parent / "human_notes.jsonl"
    if not outbox_fp.is_file():
        return 0
    processing_fp = eff_db.parent / f".human_notes_{int(time.time() * 1000)}_{secrets.token_hex(2)}.processing"
    try:
        os.replace(str(outbox_fp), str(processing_fp))
    except OSError:
        return 0
    count = 0
    try:
        raw_lines = processing_fp.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    if not raw_lines:
        return 0
    conn = _open_mindboard_conn(eff_db)
    try:
        _begin_immediate(conn)
        try:
            for ln in raw_lines:
                s = ln.strip()
                if not s:
                    continue
                try:
                    item = json.loads(s)
                except Exception:
                    continue
                if not isinstance(item, dict):
                    continue
                body = _redact(str(item.get("content") or item.get("message") or "").strip())[:MAX_POST_CHARS]
                if not body:
                    continue
                targets = _clean_str_list(item.get("to_ids") or item.get("session_id"), max_items=16, max_item_chars=80)
                conn.execute(
                    """
                    INSERT INTO board_messages (from_id, to_ids_json, kind, content, refs_json, reader_prediction, reply_to_seq, source_trust, created_at)
                    VALUES (?, ?, ?, ?, ?, '', NULL, 'human', ?);
                    """,
                    (
                        str(item.get("from_id") or "human")[:64],
                        json.dumps(targets, ensure_ascii=False),
                        str(item.get("kind") or "human_note")[:40],
                        body,
                        json.dumps(_clean_str_list(item.get("refs"), max_items=16), ensure_ascii=False),
                        time.time(),
                    ),
                )
                count += 1
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()
    return count


def run_blackboard(
    action: str = "inspect_board",
    session_id: str = "",
    target_id: str = "",
    content: str = "",
    to_ids: Optional[Union[List[str], str]] = None,
    kind: str = "note",
    refs: Optional[List[str]] = None,
    reader_prediction: str = "",
    reply_to_seq: Optional[int] = None,
    status_filter: str = "",
    ref_filter: str = "",
    only_open_questions: bool = False,
    include_scope_history: bool = True,
    include_posts: bool = True,
    turn_range: Any = None,
    limit: int = 20,
    # Legacy `workspace_memory` backward-compatibility kwargs:
    topic: str = "",
    author: str = "",
    query: str = "",
    caller: str = "",
    *,
    state_root: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    guard: Optional[WorkspaceGuard] = None,
    db_path: Optional[Union[Path, str]] = None,
    isolation: str = "per_workspace",
    readonly_only: bool = False,
    readonly_allow_post: bool = True,
    tier: str = "L3",
    allow_write: Optional[bool] = None,
    turn_reader: Optional[Callable[[str, Any], Any]] = None,
    max_piggyback_chars: int = DEFAULT_PIGGYBACK_MAX_CHARS,
    flush_views: bool = False,
) -> Dict[str, Any]:
    """
    Execute cross-session `blackboard` (`inspect_board | inspect_session | post_board`),
    plus seamless legacy `workspace_memory` (`read | post | search`) compatibility.
    """
    act = (action or "inspect_board").strip().lower()
    if act in ("read", "post", "write", "search"):
        leg_db = (
            db_path
            if (db_path is not None and str(db_path).strip())
            else (
                _legacy_wm.resolve_memory_db_path(workspace_root, guard=guard, state_root=state_root)
                if (state_root is not None and str(state_root).strip())
                else None
            )
        )
        return _legacy_wm.run_workspace_memory(
            action=act,
            topic=topic,
            content=content,
            author=author or session_id or caller,
            limit=limit,
            query=query,
            workspace_root=workspace_root,
            allow_write=allow_write,
            tier=tier,
            kind=kind if kind != "note" else "",
            guard=guard,
            db_path=leg_db,
        )

    if act not in ("inspect_board", "inspect_session", "post_board"):
        return {
            "ok": False,
            "error_code": "INVALID_PARAMETER",
            "action": action,
            "allowed_actions": ["inspect_board", "inspect_session", "post_board"],
            "error": f"Unknown blackboard action `{action}`; expected 'inspect_board', 'inspect_session', or 'post_board'.",
        }

    eff_db = resolve_mindboard_db_path(
        state_root=state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
        db_path=db_path,
    )
    ingest_human_outbox(eff_db)
    eff_sid = extract_usable_caller_id(session_id, caller or author)
    eff_limit = max(1, min(100, int(limit or 20)))

    if act == "inspect_board":
        conn = _open_mindboard_conn(eff_db)
        try:
            _begin_immediate(conn)
            try:
                st_f = str(status_filter or "").strip().lower()
                rf_f = str(ref_filter or "").strip().lower()
                s_rows = conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC LIMIT 200;").fetchall()
                sessions_out: List[Dict[str, Any]] = []
                for r in s_rows:
                    rd = _session_row_to_radar_dict(r)
                    if st_f and rd["status"].lower() != st_f:
                        continue
                    if only_open_questions and rd["open_questions_count"] <= 0:
                        continue
                    if rf_f and not any(rf_f in str(x).lower() for x in rd["refs"]):
                        continue
                    sessions_out.append(rd)
                    if len(sessions_out) >= eff_limit:
                        break

                p_rows = conn.execute(
                    "SELECT * FROM board_messages WHERE to_ids_json = '[]' ORDER BY seq DESC LIMIT ?;",
                    (eff_limit,),
                ).fetchall()
                public_posts: List[Dict[str, Any]] = []
                for pr in p_rows:
                    pd = _msg_row_to_dict(pr, wrap_untrusted=True)
                    if rf_f and not (rf_f in pd["content"].lower() or any(rf_f in str(x).lower() for x in pd["refs"])):
                        continue
                    public_posts.append(pd)

                unread = _consume_unread_in_tx(conn, eff_sid, max_chars=max_piggyback_chars, wrap_untrusted=True) if eff_sid else []
                conn.execute("COMMIT;")
            except Exception:
                _safe_rollback(conn)
                raise
        finally:
            conn.close()

        out_b: Dict[str, Any] = {
            "ok": True,
            "action": "inspect_board",
            "sessions": sessions_out,
            "public_posts": public_posts,
            "unread_messages": unread,
        }
        if only_open_questions:
            out_b["open_questions_summary"] = [
                {"session_id": s["session_id"], "title": s["title"], "open_questions": s["open_questions"]}
                for s in sessions_out
            ]
        return out_b

    if act == "inspect_session":
        tid_clean, _, tid_err = normalize_session_id(target_id or session_id, allow_new=False)
        if tid_err:
            return {"ok": False, "error_code": "ERR_INVALID_TARGET_ID", "error": tid_err}
        conn = _open_mindboard_conn(eff_db)
        try:
            _begin_immediate(conn)
            try:
                s_row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (tid_clean,)).fetchone()
                cur_row = conn.execute("SELECT * FROM delivery_cursors WHERE session_id = ?;", (tid_clean,)).fetchone()
                posts_out: List[Dict[str, Any]] = []
                if include_posts:
                    m_rows = conn.execute(
                        "SELECT * FROM board_messages WHERE from_id = ? OR to_ids_json LIKE ? ORDER BY seq DESC LIMIT ?;",
                        (tid_clean, f'%"{tid_clean}"%', eff_limit),
                    ).fetchall()
                    for mr in m_rows:
                        t_list = _loads_list(mr["to_ids_json"])
                        if str(mr["from_id"]) == tid_clean or tid_clean in t_list:
                            posts_out.append(_msg_row_to_dict(mr, wrap_untrusted=True))
                unread = _consume_unread_in_tx(conn, eff_sid, max_chars=max_piggyback_chars, wrap_untrusted=True) if eff_sid else []
                conn.execute("COMMIT;")
            except Exception:
                _safe_rollback(conn)
                raise
        finally:
            conn.close()

        turns_payload: Optional[Dict[str, Any]] = None
        if turn_range is not None and callable(turn_reader):
            try:
                turns_payload = turn_reader(tid_clean, turn_range)
            except Exception as tr_exc:
                turns_payload = {"ok": False, "error": f"turn_reader_failed: {tr_exc}"}

        if s_row is None and not posts_out and turns_payload is None:
            return {
                "ok": False,
                "error_code": "ERR_SESSION_NOT_FOUND",
                "target_id": tid_clean,
                "error": f"Session `{tid_clean}` has no recorded mindboard state or posts.",
            }

        res_s: Dict[str, Any] = {
            "ok": True,
            "action": "inspect_session",
            "target_id": tid_clean,
            "session": _session_row_to_full_dict(s_row, include_scope_history=bool(include_scope_history)) if s_row is not None else None,
            "recent_tools": _loads_list(cur_row["recent_tools_json"]) if cur_row is not None else [],
        }
        if include_posts:
            res_s["posts"] = posts_out
        if turns_payload is not None:
            res_s["turns_slice"] = turns_payload
        if unread:
            res_s["_incoming_messages"] = unread
        return res_s

    # `post_board`
    if readonly_only and not readonly_allow_post:
        return {
            "ok": False,
            "error_code": "ERR_READONLY_ACTION_BLOCKED",
            "blocked_by_readonly_endpoint": True,
            "action": "post_board",
            "error": "`blackboard(action='post_board')` is disabled on `/mcp/readonly` by `mindboard_policy.readonly_allow_post=false`.",
        }

    sender = eff_sid
    if not sender:
        if str(session_id or "").strip().lower() == "human":
            sender = "human"
        else:
            return {
                "ok": False,
                "error_code": "ERR_SESSION_ID_REQUIRED",
                "suggested_session_id": mint_session_id(),
                "error": "`post_board` requires a valid sender `session_id` (call `think(session_id='new', ...)` first or pass your session ID).",
            }

    clean_body = _redact(str(content or "").strip(), guard)[:MAX_POST_CHARS]
    if not clean_body:
        return {"ok": False, "error_code": "ERR_EMPTY_CONTENT", "error": "`content` cannot be empty for `post_board`."}

    clean_targets: List[str] = []
    if to_ids:
        raw_t_list = _clean_str_list(to_ids, max_items=20, max_item_chars=80, guard=guard)
        for rt in raw_t_list:
            tsid, _, terr = normalize_session_id(rt, allow_new=False)
            if terr:
                return {"ok": False, "error_code": "ERR_INVALID_TARGET_ID", "error": f"Invalid target in `to_ids`: {terr}"}
            clean_targets.append(tsid)

    eff_trust = "human" if sender == "human" else ("readonly" if readonly_only else "trusted")
    eff_kind = _redact(str(kind or "note").strip(), guard)[:40] or "note"
    eff_refs = _clean_str_list(refs, max_items=MAX_REFS, max_item_chars=260, guard=guard)
    eff_rpred = _redact(str(reader_prediction or "").strip(), guard)[:1200]
    eff_reply: Optional[int] = None
    if reply_to_seq is not None and not isinstance(reply_to_seq, bool):
        try:
            eff_reply = int(reply_to_seq)
        except (TypeError, ValueError):
            return {"ok": False, "error_code": "ERR_INVALID_REPLY_SEQ", "error": "`reply_to_seq` must be an integer."}

    now = time.time()
    conn = _open_mindboard_conn(eff_db)
    try:
        _begin_immediate(conn)
        try:
            cur = conn.execute(
                """
                INSERT INTO board_messages (
                    from_id, to_ids_json, kind, content, refs_json, reader_prediction, reply_to_seq, source_trust, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    sender,
                    json.dumps(clean_targets, ensure_ascii=False),
                    eff_kind,
                    clean_body,
                    json.dumps(eff_refs, ensure_ascii=False),
                    eff_rpred,
                    eff_reply,
                    eff_trust,
                    now,
                ),
            )
            new_seq = int(cur.lastrowid or 0)
            unread = _consume_unread_in_tx(conn, sender, max_chars=max_piggyback_chars, wrap_untrusted=True) if sender != "human" else []
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()

    refresh_mindboard_views(eff_db, session_id=None, force_overview=flush_views)

    post_res: Dict[str, Any] = {
        "ok": True,
        "action": "post_board",
        "seq": new_seq,
        "from_id": sender,
        "to_ids": clean_targets,
        "delivery_scope": "direct" if clean_targets else "public",
        "kind": eff_kind,
        "source_trust": eff_trust,
    }
    if unread:
        post_res["_incoming_messages"] = unread
    return post_res


def collect_sideband_piggyback(
    *,
    db_path: Path,
    session_id: str = "",
    caller: str = "",
    mcp_session_header: str = "",
    transport_hint: str = "http",
    tool_name: str = "",
    target_summary: str = "",
    session_id_policy: str = "auto",
    piggyback_mode: str = "all_tools",
    max_piggyback_chars: int = DEFAULT_PIGGYBACK_MAX_CHARS,
    is_mutating_or_exec: bool = False,
) -> Dict[str, Any]:
    """
    Record recent tool footprint and atomically collect unread `_incoming_messages`,
    first-touch `_active_peers_snapshot`, or single-chime `_blackboard_bell`.
    Returns a small dict of extra `_`-prefixed sideband keys (empty `{}` when silent!).
    """
    eff_pb_mode = str(piggyback_mode or "all_tools").strip().lower()
    is_mb_tool = tool_name in ("think", "blackboard", "workspace_memory") or tool_name.endswith(("_think", "_blackboard", "_workspace_memory"))
    if eff_pb_mode == "off":
        return {}
    if eff_pb_mode == "mindboard_only" and not is_mb_tool:
        return {}

    eff_db = Path(db_path).expanduser().resolve()
    ingest_human_outbox(eff_db)
    allow_auto = str(session_id_policy or "auto").strip().lower() == "auto"
    eff_sid = extract_usable_caller_id(
        session_id,
        caller,
        mcp_session_header,
        allow_transport_fallback=allow_auto,
    )
    conn_key = f"{os.path.normcase(str(eff_db))}:{transport_hint or 'http'}"
    extra: Dict[str, Any] = {}

    if (
        not eff_sid
        and str(session_id_policy or "auto").strip().lower() == "nudge"
        and is_mutating_or_exec
    ):
        with _BELL_SEEN_LOCK:
            if conn_key not in _NUDGE_SEEN_CONNS:
                _NUDGE_SEEN_CONNS.add(conn_key)
                sug = mint_session_id()
                extra["_session_id_hint"] = (
                    "Pass `session_id` (or `caller`) on tool calls to isolate scope and receive peer notes; "
                    f"suggested new ID: `{sug}`."
                )
                extra["suggested_session_id"] = sug

    if not eff_db.is_file() and not eff_sid:
        return extra

    now = time.time()
    conn = _open_mindboard_conn(eff_db)
    try:
        _begin_immediate(conn)
        try:
            if eff_sid:
                cur_row = conn.execute(
                    "SELECT last_dm_seq, recent_tools_json, peer_snapshot_sent FROM delivery_cursors WHERE session_id = ?;",
                    (eff_sid,),
                ).fetchone()
                recent_tools = _loads_list(cur_row["recent_tools_json"]) if cur_row is not None else []
                if tool_name and not is_mb_tool:
                    recent_tools.append(
                        {
                            "ts": round(now, 3),
                            "iso": _utc_iso(now),
                            "tool": str(tool_name)[:64],
                            "target": _redact(str(target_summary or "").strip())[:160],
                        }
                    )
                    recent_tools = recent_tools[-MAX_RECENT_TOOLS:]

                snap_sent = int(cur_row["peer_snapshot_sent"]) if cur_row is not None else 0
                peers_snap: List[Dict[str, Any]] = []
                if snap_sent == 0:
                    peer_rows = conn.execute(
                        """
                        SELECT session_id, title, current_scope, status, updated_at
                        FROM sessions
                        WHERE session_id != ? AND status NOT IN ('done', 'archived') AND updated_at >= ?
                        ORDER BY updated_at DESC LIMIT 8;
                        """,
                        (eff_sid, now - PEER_SNAPSHOT_ACTIVE_WINDOW_SEC),
                    ).fetchall()
                    for pr in peer_rows:
                        peers_snap.append(
                            {
                                "session_id": str(pr["session_id"]),
                                "title": str(pr["title"] or ""),
                                "scope": str(pr["current_scope"] or ""),
                                "status": str(pr["status"] or ""),
                            }
                        )
                    snap_sent = 1

                if cur_row is None:
                    conn.execute(
                        """
                        INSERT INTO delivery_cursors (session_id, last_dm_seq, last_public_seq, recent_tools_json, peer_snapshot_sent, last_seen_at)
                        VALUES (?, 0, 0, ?, ?, ?);
                        """,
                        (eff_sid, json.dumps(recent_tools, ensure_ascii=False), snap_sent, now),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE delivery_cursors
                        SET recent_tools_json = ?, peer_snapshot_sent = ?, last_seen_at = ?
                        WHERE session_id = ?;
                        """,
                        (json.dumps(recent_tools, ensure_ascii=False), snap_sent, now, eff_sid),
                    )

                if not is_mb_tool:
                    unread = _consume_unread_in_tx(conn, eff_sid, max_chars=max_piggyback_chars, wrap_untrusted=True)
                    if unread:
                        extra["_incoming_messages"] = unread
                if peers_snap:
                    extra["_active_peers_snapshot"] = peers_snap
            else:
                # Caller omitted ID: check recent unclaimed DMs (<2h) and chime at most ONCE per (conn_key, latest_seq)!
                recent_dms = conn.execute(
                    "SELECT seq, to_ids_json FROM board_messages WHERE to_ids_json != '[]' AND created_at >= ? ORDER BY seq DESC LIMIT 30;",
                    (now - BELL_ACTIVE_WINDOW_SEC,),
                ).fetchall()
                unclaimed_targets: List[str] = []
                max_unclaimed_seq = 0
                if recent_dms:
                    cursors_map = {
                        str(cr["session_id"]): int(cr["last_dm_seq"])
                        for cr in conn.execute("SELECT session_id, last_dm_seq FROM delivery_cursors;").fetchall()
                    }
                    seen_t: Set[str] = set()
                    for dr in recent_dms:
                        seq = int(dr["seq"])
                        for tid in _loads_list(dr["to_ids_json"]):
                            ts = str(tid)
                            if seq > cursors_map.get(ts, 0):
                                max_unclaimed_seq = max(max_unclaimed_seq, seq)
                                if ts not in seen_t:
                                    seen_t.add(ts)
                                    unclaimed_targets.append(ts)
                if max_unclaimed_seq > 0 and unclaimed_targets:
                    with _BELL_SEEN_LOCK:
                        prev_bell_seq = _BELL_SEEN_SEQ_BY_CONN.get(conn_key, 0)
                        if max_unclaimed_seq > prev_bell_seq:
                            _BELL_SEEN_SEQ_BY_CONN[conn_key] = max_unclaimed_seq
                            preview_ids = ", ".join(unclaimed_targets[:4])
                            extra["_blackboard_bell"] = (
                                f"当前有发给会话 [{preview_ids}] 的未读消息，请传入 `session_id`/`caller` 或调用 `blackboard` 查收。"
                            )
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()

    return extra


def attach_sideband_fields_to_result(result: Any, sideband_fields: Dict[str, Any]) -> Any:
    """
    Safely merge `sideband_fields` into either a `dict` payload or the leading JSON `text`
    block of a multimodal block list (`ImageContent` / `EmbeddedResource` safe!).
    """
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
                        new_list = list(result)
                        new_list[0] = {**first, "text": json.dumps(parsed, ensure_ascii=False)}
                        return new_list
            except Exception:
                pass
    return result


def export_mindboard_snapshot(db_path: Path, *, max_sessions: int = 50, max_messages: int = 60) -> Dict[str, Any]:
    """Export compact JSON snapshot of `sessions` and `board_messages` for cross-node view mirroring."""
    eff_db = Path(db_path).expanduser().resolve()
    if not eff_db.is_file():
        return {"ok": True, "sessions": [], "messages": [], "cursors": {}}
    conn = _open_mindboard_conn(eff_db)
    try:
        s_rows = conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ?;", (int(max_sessions),)).fetchall()
        m_rows = conn.execute("SELECT * FROM board_messages ORDER BY seq DESC LIMIT ?;", (int(max_messages),)).fetchall()
        c_rows = conn.execute("SELECT session_id, recent_tools_json FROM delivery_cursors LIMIT 100;").fetchall()
    finally:
        conn.close()
    return {
        "ok": True,
        "generated_iso": _utc_iso(),
        "sessions": [_session_row_to_full_dict(r, include_scope_history=True) for r in s_rows],
        "messages": [_msg_row_to_dict(r, wrap_untrusted=False) for r in m_rows],
        "recent_tools_by_session": {str(r["session_id"]): _loads_list(r["recent_tools_json"]) for r in c_rows},
    }


def render_snapshot_to_views_dir(snapshot: Dict[str, Any], views_dir: Path) -> int:
    """Render an exported mindboard snapshot directly into a local `views/*.md` directory."""
    sessions = snapshot.get("sessions") if isinstance(snapshot, dict) else None
    messages = snapshot.get("messages") if isinstance(snapshot, dict) else None
    tools_map = (snapshot.get("recent_tools_by_session") or {}) if isinstance(snapshot, dict) else {}
    if not isinstance(sessions, list):
        return 0
    eff_views = Path(views_dir).expanduser().resolve()
    written = 0
    for s_doc in sessions:
        if isinstance(s_doc, dict) and s_doc.get("session_id"):
            sid = str(s_doc["session_id"])
            if _atomic_write_view_best_effort(
                eff_views / safe_view_filename(sid),
                render_session_markdown(s_doc, tools_map.get(sid)),
            ):
                written += 1
    ov_lines: List[str] = [
        "# Mindboard Overview (`think + blackboard`)",
        "",
        f"_Synced at `{_utc_iso()}`_",
        "",
        "## Active & Recent Sessions",
        "",
        "| Session ID | Title | Status | Initial -> Current Scope | Open Qs | Rev | Updated |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :--- |",
    ]
    for s_doc in sessions:
        if not isinstance(s_doc, dict):
            continue
        isc = _escape_md_cell(str(s_doc.get("initial_scope") or ""), 80)
        csc = _escape_md_cell(str(s_doc.get("current_scope") or ""), 80)
        sc_disp = f"{isc} -> {csc}" if (isc and isc != csc) else (csc or isc or "-")
        ttl = _escape_md_cell(str(s_doc.get("title") or "-"), 50)
        ov_lines.append(
            f"| `{s_doc.get('session_id', '')}` | {ttl} | `{s_doc.get('status', '')}` | {sc_disp} | {s_doc.get('open_questions_count', 0)} | {s_doc.get('rev', 1)} | `{s_doc.get('updated_iso', '')}` |"
        )
    if isinstance(messages, list) and messages:
        ov_lines.extend(["", "## Recent Blackboard Stream (Public & Direct)", ""])
        for md in messages:
            if not isinstance(md, dict):
                continue
            t_ids = md.get("to_ids") or []
            target_str = (", ".join(f"`{t}`" for t in t_ids)) if t_ids else "**PUBLIC**"
            trust = str(md.get("source_trust") or "trusted")
            trust_badge = f" `[{trust}]`" if trust != "trusted" else ""
            snippet = str(md.get("content") or "").replace("\n", " ")[:240]
            ov_lines.append(
                f"- **#{md.get('seq', 0)}** `{md.get('created_iso', '')}` `{md.get('from_id', '')}` -> {target_str} (`{md.get('kind', 'note')}`){trust_badge}: {snippet}"
            )
    ov_lines.append("")
    if _atomic_write_view_best_effort(eff_views / "_overview.md", "\n".join(ov_lines)):
        written += 1
    return written


__all__ = [
    "DEFAULT_BUSY_TIMEOUT_MS",
    "DEFAULT_PIGGYBACK_MAX_CHARS",
    "INSTRUCTIONS_MODES",
    "MINDBOARD_INSTRUCTIONS_MODES",
    "MINDBOARD_ISOLATION_MODES",
    "MINDBOARD_MODES",
    "MINDBOARD_PIGGYBACK_MODES",
    "MINDBOARD_SCOPE_GUARDS",
    "MINDBOARD_SESSION_ID_POLICIES",
    "PIGGYBACK_MODES",
    "SCOPE_GUARD_MODES",
    "SESSION_ID_POLICIES",
    "attach_sideband_fields_to_result",
    "collect_sideband_piggyback",
    "export_mindboard_snapshot",
    "extract_usable_caller_id",
    "ingest_human_outbox",
    "mint_session_id",
    "normalize_session_id",
    "post_human_annotation",
    "refresh_mindboard_views",
    "render_session_markdown",
    "render_snapshot_to_views_dir",
    "resolve_mindboard_db_path",
    "resolve_mindboard_dir",
    "run_blackboard",
    "run_think",
    "safe_view_filename",
    "unlock_session_scope",
]
