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
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from . import memory as _legacy_wm
from .guard import (
    WorkspaceGuard,
    canonical_realpath,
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
SESSION_ID_POLICIES: Tuple[str, ...] = ("auto", "nudge", "required_fast", "strict")
MINDBOARD_SESSION_ID_POLICIES: Tuple[str, ...] = SESSION_ID_POLICIES
MINDBOARD_NEW_SESSION_PERMISSIONS: Tuple[str, ...] = ("inherit", "readonly", "deny")
SESSION_LOCK_MODES: Tuple[str, ...] = ("unlocked", "write_fence", "full_jail")
SESSION_MAX_TIERS: Tuple[str, ...] = ("inherit", "readonly")
SESSION_ISSUED_BY_MODES: Tuple[str, ...] = ("server_minted", "human_preset", "auto")
INSTRUCTIONS_MODES: Tuple[str, ...] = ("off", "on_demand", "proactive")
MINDBOARD_INSTRUCTIONS_MODES: Tuple[str, ...] = INSTRUCTIONS_MODES
PIGGYBACK_MODES: Tuple[str, ...] = ("all_tools", "mindboard_only", "off")
MINDBOARD_PIGGYBACK_MODES: Tuple[str, ...] = PIGGYBACK_MODES
SCOPE_GUARD_MODES: Tuple[str, ...] = ("record_only", "lock_initial")
MINDBOARD_SCOPE_GUARDS: Tuple[str, ...] = SCOPE_GUARD_MODES


class SessionPolicyError(PermissionError, ValueError):
    """Raised when session lock/policy parameters violate enum or global workspace intersection rules."""


class _DefaultInheritTier(str):
    """Sentinel `'inherit'` string distinguishing omitted `max_tier` from explicit `max_tier='inherit'`."""


_DEFAULT_MAX_TIER: str = _DefaultInheritTier("inherit")

_SESSION_EXTRA_COLUMN_DEFS: Tuple[Tuple[str, str], ...] = (
    ("issued_by", "TEXT NOT NULL DEFAULT 'auto'"),
    ("custom_label", "TEXT NOT NULL DEFAULT ''"),
    ("default_cwd", "TEXT NOT NULL DEFAULT ''"),
    ("locked_roots_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("lock_mode", "TEXT NOT NULL DEFAULT 'unlocked'"),
    ("max_tier", "TEXT NOT NULL DEFAULT 'inherit'"),
    ("allow_native_shell", "INTEGER NOT NULL DEFAULT 1"),
    ("last_tool", "TEXT NOT NULL DEFAULT ''"),
    ("last_target_path", "TEXT NOT NULL DEFAULT ''"),
)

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
_IN_MEMORY_FALLBACK_LOCK = threading.RLock()
_IN_MEMORY_FALLBACK_STORES: Dict[str, "_InMemoryMindboardFallback"] = {}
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


def _ensure_sessions_columns(conn: sqlite3.Connection) -> None:
    """Idempotently migrate legacy `sessions` tables to include all session security/lock columns."""
    existing_cols = {
        str(col_row[1]).strip().lower()
        for col_row in conn.execute("PRAGMA table_info(sessions);").fetchall()
        if len(col_row) > 1
    }
    for col_name, col_ddl in _SESSION_EXTRA_COLUMN_DEFS:
        if col_name.lower() not in existing_cols:
            conn.execute(f"ALTER TABLE sessions ADD COLUMN {col_name} {col_ddl};")


def _open_mindboard_conn(db_path: Path, *, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_db = db_path.resolve()
    norm_base = os.path.normcase(str(resolved_db))
    stat_sig = ""
    if resolved_db.exists():
        try:
            st = resolved_db.stat()
            stat_sig = f":{st.st_ctime_ns}:{1 if st.st_size > 0 else 0}"
        except OSError:
            stat_sig = ""
    init_key = f"{norm_base}{stat_sig}"
    if init_key not in _INITIALIZED_MINDBOARD_DBS or not resolved_db.exists():
        with _DB_INIT_LOCK:
            if init_key not in _INITIALIZED_MINDBOARD_DBS or not resolved_db.exists():
                init_c = sqlite3.connect(
                    str(resolved_db),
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
                            updated_at REAL NOT NULL,
                            issued_by TEXT NOT NULL DEFAULT 'auto',
                            custom_label TEXT NOT NULL DEFAULT '',
                            default_cwd TEXT NOT NULL DEFAULT '',
                            locked_roots_json TEXT NOT NULL DEFAULT '[]',
                            lock_mode TEXT NOT NULL DEFAULT 'unlocked',
                            max_tier TEXT NOT NULL DEFAULT 'inherit',
                            allow_native_shell INTEGER NOT NULL DEFAULT 1,
                            last_tool TEXT NOT NULL DEFAULT '',
                            last_target_path TEXT NOT NULL DEFAULT ''
                        );
                        """
                    )
                    _ensure_sessions_columns(init_c)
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
                    try:
                        st_after = resolved_db.stat()
                        post_key = f"{norm_base}:{st_after.st_ctime_ns}:{1 if st_after.st_size > 0 else 0}"
                    except OSError:
                        post_key = init_key
                    _INITIALIZED_MINDBOARD_DBS.add(post_key)
                finally:
                    init_c.close()

    conn = sqlite3.connect(
        str(resolved_db),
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


def _row_val(row: Union[sqlite3.Row, Mapping[str, Any]], key: str, default: Any = None) -> Any:
    try:
        val = row[key]
        return default if val is None else val
    except (KeyError, IndexError, TypeError):
        return default


def _extract_session_security_fields(row: Union[sqlite3.Row, Mapping[str, Any]]) -> Dict[str, Any]:
    raw_roots = _row_val(row, "locked_roots", None)
    if isinstance(raw_roots, list):
        locked_roots = [str(x) for x in raw_roots if str(x).strip()]
    else:
        locked_roots = [str(x) for x in _loads_list(_row_val(row, "locked_roots_json", "[]")) if str(x).strip()]
    raw_shell = _row_val(row, "allow_native_shell", 1)
    allow_shell = bool(int(raw_shell)) if isinstance(raw_shell, (int, float, bool)) else (str(raw_shell).strip().lower() not in ("0", "false", "no", "off"))
    return {
        "issued_by": str(_row_val(row, "issued_by", "auto") or "auto"),
        "custom_label": str(_row_val(row, "custom_label", "") or ""),
        "default_cwd": str(_row_val(row, "default_cwd", "") or ""),
        "locked_roots": locked_roots,
        "lock_mode": str(_row_val(row, "lock_mode", "unlocked") or "unlocked"),
        "max_tier": str(_row_val(row, "max_tier", "inherit") or "inherit"),
        "allow_native_shell": allow_shell,
        "last_tool": str(_row_val(row, "last_tool", "") or ""),
        "last_target_path": str(_row_val(row, "last_target_path", "") or ""),
    }


def _session_row_to_full_dict(row: Union[sqlite3.Row, Mapping[str, Any]], *, include_scope_history: bool = True) -> Dict[str, Any]:
    oq = _loads_list(_row_val(row, "open_questions_json", "[]"))
    slots = _loads_dict(_row_val(row, "slots_json", "{}"))
    refs = _loads_list(_row_val(row, "refs_json", "[]"))
    init_sc = str(_row_val(row, "initial_scope", "") or "")
    cur_sc = str(_row_val(row, "current_scope", "") or "")
    st = str(_row_val(row, "status", "exploring") or "exploring")
    upd_ts = float(_row_val(row, "updated_at", 0.0) or 0.0)
    crt_ts = float(_row_val(row, "created_at", upd_ts) or upd_ts)
    out: Dict[str, Any] = {
        "session_id": str(_row_val(row, "session_id", "")),
        "title": str(_row_val(row, "title", "") or ""),
        "initial_scope": init_sc,
        "current_scope": cur_sc,
        "status": st,
        "session_status": st,
        "retention": str(_row_val(row, "retention", "working") or "working"),
        "thought": str(_row_val(row, "thought", "") or ""),
        "associations": str(_row_val(row, "associations", "") or ""),
        "assumptions": str(_row_val(row, "assumptions", "") or ""),
        "open_questions": oq,
        "open_questions_count": len(oq),
        "reader_prediction": str(_row_val(row, "reader_prediction", "") or ""),
        "skeleton": str(_row_val(row, "skeleton", "") or ""),
        "slots": slots,
        "extra_slots": dict(slots),
        "refs": refs,
        "scope_locked": bool(_row_val(row, "scope_locked", 0)),
        "rev": int(_row_val(row, "rev", 1)),
        "created_at": crt_ts,
        "updated_at": upd_ts,
        "updated_iso": _utc_iso(upd_ts),
        **_extract_session_security_fields(row),
    }
    if include_scope_history:
        out["scope_history"] = _loads_list(_row_val(row, "scope_history_json", "[]"))
    return out


def _session_row_to_summary_dict(row: Union[sqlite3.Row, Mapping[str, Any]]) -> Dict[str, Any]:
    oq = _loads_list(_row_val(row, "open_questions_json", "[]"))
    st = str(_row_val(row, "status", "exploring") or "exploring")
    upd_ts = float(_row_val(row, "updated_at", 0.0) or 0.0)
    crt_ts = float(_row_val(row, "created_at", upd_ts) or upd_ts)
    return {
        "session_id": str(_row_val(row, "session_id", "")),
        "title": str(_row_val(row, "title", "") or ""),
        "initial_scope": str(_row_val(row, "initial_scope", "") or ""),
        "current_scope": str(_row_val(row, "current_scope", "") or ""),
        "status": st,
        "session_status": st,
        "retention": str(_row_val(row, "retention", "working") or "working"),
        "scope_locked": bool(_row_val(row, "scope_locked", 0)),
        "open_questions_count": len(oq),
        "open_questions": oq[:5],
        "refs": _loads_list(_row_val(row, "refs_json", "[]")),
        "rev": int(_row_val(row, "rev", 1)),
        "created_at": crt_ts,
        "updated_at": upd_ts,
        "updated_iso": _utc_iso(upd_ts),
        **_extract_session_security_fields(row),
    }


def _session_row_to_radar_dict(row: Union[sqlite3.Row, Mapping[str, Any]]) -> Dict[str, Any]:
    return _session_row_to_summary_dict(row)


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


def _cursor_row_to_synthetic_session_dict(cur_row: Union[sqlite3.Row, Mapping[str, Any]], *, full: bool = False) -> Dict[str, Any]:
    sid = str(_row_val(cur_row, "session_id", ""))
    recent_tools = _loads_list(_row_val(cur_row, "recent_tools_json", "[]"))
    last_seen = float(_row_val(cur_row, "last_seen_at", 0.0) or 0.0)
    last_tool = ""
    last_target = ""
    if recent_tools and isinstance(recent_tools[-1], dict):
        last_tool = str(recent_tools[-1].get("tool") or "")
        last_target = str(recent_tools[-1].get("target") or "")
    synth_row: Dict[str, Any] = {
        "session_id": sid,
        "title": "",
        "initial_scope": "",
        "current_scope": "",
        "scope_history_json": "[]",
        "status": "active",
        "retention": "working",
        "thought": "",
        "associations": "",
        "assumptions": "",
        "open_questions_json": "[]",
        "reader_prediction": "",
        "skeleton": "",
        "slots_json": "{}",
        "refs_json": "[]",
        "scope_locked": 0,
        "rev": 0,
        "created_at": last_seen,
        "updated_at": last_seen,
        "issued_by": "auto",
        "custom_label": "",
        "default_cwd": "",
        "locked_roots_json": "[]",
        "lock_mode": "unlocked",
        "max_tier": "inherit",
        "allow_native_shell": 1,
        "last_tool": last_tool,
        "last_target_path": last_target,
    }
    if full:
        return _session_row_to_full_dict(synth_row, include_scope_history=True)
    return _session_row_to_summary_dict(synth_row)


def _normalize_and_validate_session_paths(
    *,
    default_cwd: Optional[Union[str, Path]] = None,
    locked_roots: Optional[Union[str, Sequence[Union[str, Path]]]] = None,
    guard: Optional[WorkspaceGuard] = None,
) -> Tuple[Optional[str], Optional[List[str]]]:
    """
    Canonicalize `default_cwd` and `locked_roots` via `canonical_realpath` and enforce the
    strict workspace intersection invariant (`guard.restrict_to_workspace` never escalated).
    """
    norm_cwd: Optional[str] = None
    if default_cwd is not None:
        raw_dc = str(default_cwd).strip()
        if not raw_dc:
            norm_cwd = ""
        else:
            dc_real = canonical_realpath(expand_env_and_tilde(raw_dc))
            if guard is not None and guard.restrict_to_workspace and guard.workspace_roots:
                if not guard._is_under_any_workspace(dc_real):
                    ws_disp = ", ".join(f"`{w}`" for w in guard.workspace_roots)
                    raise SessionPolicyError(
                        f"[SESSION POLICY INTERSECTION VIOLATION]: `default_cwd` (`{dc_real}`) escapes authorized global workspace roots [{ws_disp}]."
                    )
            if guard is not None:
                dc_low = str(dc_real).lower().rstrip("\\/")
                if guard._is_state_secret_or_conn_file(dc_real) or any(
                    dc_low == p or dc_low.startswith(p + ("\\" if os.name == "nt" else "/"))
                    for p in guard._read_blocked_prefixes()
                ):
                    raise SessionPolicyError(
                        f"[SESSION POLICY INTERSECTION VIOLATION]: `default_cwd` (`{dc_real}`) points inside protected MCP state/secrets."
                    )
            norm_cwd = str(dc_real)

    norm_roots: Optional[List[str]] = None
    if locked_roots is not None:
        if isinstance(locked_roots, (str, Path)):
            s_lr = str(locked_roots).strip()
            if not s_lr:
                raw_items: List[Any] = []
            elif s_lr.startswith("["):
                parsed_lr = _loads_list(s_lr)
                raw_items = parsed_lr if parsed_lr else [s_lr]
            else:
                raw_items = [s_lr]
        elif isinstance(locked_roots, Sequence):
            raw_items = list(locked_roots)
        else:
            raise SessionPolicyError(f"`locked_roots` must be a sequence of directory paths, got {type(locked_roots).__name__}.")

        dedup_roots: List[str] = []
        seen_keys: Set[str] = set()
        for item in raw_items:
            if item is None or isinstance(item, bool):
                continue
            item_s = str(item).strip()
            if not item_s:
                continue
            lr_real = canonical_realpath(expand_env_and_tilde(item_s))
            if guard is not None and guard.restrict_to_workspace and guard.workspace_roots:
                if not guard._is_under_any_workspace(lr_real):
                    ws_disp = ", ".join(f"`{w}`" for w in guard.workspace_roots)
                    raise SessionPolicyError(
                        f"[SESSION POLICY INTERSECTION VIOLATION]: locked root `{lr_real}` is outside global authorized workspace roots [{ws_disp}]."
                    )
            if guard is not None:
                lr_low = str(lr_real).lower().rstrip("\\/")
                if guard._is_state_secret_or_conn_file(lr_real) or any(
                    lr_low == p or lr_low.startswith(p + ("\\" if os.name == "nt" else "/"))
                    for p in guard._write_blocked_prefixes()
                ):
                    raise SessionPolicyError(
                        f"[SESSION POLICY INTERSECTION VIOLATION]: locked root `{lr_real}` overlaps protected MCP internal state/config directory."
                    )
            k = os.path.normcase(str(lr_real)).rstrip("\\/")
            if k not in seen_keys:
                seen_keys.add(k)
                dedup_roots.append(str(lr_real))
        norm_roots = dedup_roots

    return norm_cwd, norm_roots


def _validate_session_policy_enums(
    *,
    lock_mode: Optional[str] = None,
    max_tier: Optional[str] = None,
    issued_by: Optional[str] = None,
    new_session_permission: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    clean_lm: Optional[str] = None
    if lock_mode is not None:
        clean_lm = str(lock_mode).strip().lower()
        if clean_lm not in SESSION_LOCK_MODES:
            raise SessionPolicyError(f"Invalid `lock_mode` {lock_mode!r}; expected one of {SESSION_LOCK_MODES}.")

    clean_mt: Optional[str] = None
    if max_tier is not None:
        clean_mt = str(max_tier).strip().lower()
        if clean_mt not in SESSION_MAX_TIERS:
            raise SessionPolicyError(f"Invalid `max_tier` {max_tier!r}; expected one of {SESSION_MAX_TIERS}.")

    clean_ib: Optional[str] = None
    if issued_by is not None:
        clean_ib = str(issued_by).strip().lower()
        if clean_ib not in SESSION_ISSUED_BY_MODES:
            raise SessionPolicyError(f"Invalid `issued_by` {issued_by!r}; expected one of {SESSION_ISSUED_BY_MODES}.")

    clean_nsp: Optional[str] = None
    if new_session_permission is not None:
        clean_nsp = str(new_session_permission).strip().lower()
        if clean_nsp not in MINDBOARD_NEW_SESSION_PERMISSIONS:
            raise SessionPolicyError(
                f"Invalid `new_session_permission` {new_session_permission!r}; expected one of {MINDBOARD_NEW_SESSION_PERMISSIONS}."
            )

    return clean_lm, clean_mt, clean_ib, clean_nsp


def _resolve_session_db_candidates(
    state_root: Optional[Union[Path, str]] = None,
    *,
    workspace_root: Optional[Union[Path, str]] = None,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    db_path: Optional[Union[Path, str]] = None,
) -> Tuple[Path, List[Path]]:
    """
    Resolve `(primary_db_path, candidate_db_paths)` so session profiles minted with or without
    `guard` (`per_workspace` vs base `<state_root>/mindboard/mindboard.sqlite3`) remain seamlessly
    discoverable across Protocol and Studio endpoints.
    """
    explicit_db: Optional[Path] = None
    if db_path is not None and str(db_path).strip():
        explicit_db = Path(expand_env_and_tilde(str(db_path).strip())).expanduser().resolve()
    elif state_root is not None and str(state_root).strip():
        sr_cand = Path(expand_env_and_tilde(str(state_root).strip())).expanduser().resolve()
        if sr_cand.suffix.lower() in (".sqlite3", ".db", ".sqlite") or sr_cand.is_file():
            explicit_db = sr_cand

    if explicit_db is not None:
        primary = explicit_db
    else:
        primary = resolve_mindboard_db_path(
            state_root=state_root,
            workspace_root=workspace_root,
            guard=guard,
            isolation=isolation,
        )

    cands: List[Path] = [primary]
    seen_norm: Set[str] = {os.path.normcase(str(primary))}

    def _add_cand(p: Path) -> None:
        nk = os.path.normcase(str(p))
        if nk not in seen_norm:
            seen_norm.add(nk)
            cands.append(p)

    mb_root: Optional[Path] = None
    if explicit_db is not None:
        if explicit_db.parent.parent.name.lower() == "workspaces" and explicit_db.parent.parent.parent.name.lower() == "mindboard":
            mb_root = explicit_db.parent.parent.parent
        elif explicit_db.parent.name.lower() == "mindboard":
            mb_root = explicit_db.parent
    else:
        if state_root is not None and str(state_root).strip():
            mb_root = Path(expand_env_and_tilde(str(state_root).strip())).expanduser().resolve() / "mindboard"
        elif guard is not None:
            mb_root = guard.effective_state_root() / "mindboard"

    if mb_root is not None:
        root_db = mb_root / "mindboard.sqlite3"
        if root_db.is_file():
            _add_cand(root_db)
        ws_parent = mb_root / "workspaces"
        if ws_parent.is_dir():
            try:
                ws_dbs = [
                    sub / "mindboard.sqlite3"
                    for sub in ws_parent.iterdir()
                    if sub.is_dir() and (sub / "mindboard.sqlite3").is_file()
                ]
                ws_dbs.sort(key=lambda p: p.stat().st_mtime_ns if p.exists() else 0, reverse=True)
                for wdb in ws_dbs:
                    _add_cand(wdb)
            except OSError:
                pass

    return primary, cands


class _InMemoryMindboardFallback:
    """Thread-safe in-memory session security & blackboard fallback mirroring the SQLite `sessions` schema."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.board_messages: List[Dict[str, Any]] = []
        self.delivery_cursors: Dict[str, Dict[str, Any]] = {}

    def mint_and_register_session(
        self,
        *,
        prefix: str = "sid",
        custom_label: str = "",
        default_cwd: str = "",
        locked_roots: Optional[Sequence[Union[str, Path]]] = None,
        lock_mode: str = "unlocked",
        max_tier: str = _DEFAULT_MAX_TIER,
        allow_native_shell: bool = True,
        issued_by: str = "server_minted",
        new_session_permission: str = "inherit",
        guard: Optional[WorkspaceGuard] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_lm, _, clean_ib, clean_nsp = _validate_session_policy_enums(
            lock_mode=lock_mode,
            issued_by=issued_by,
            new_session_permission=new_session_permission,
        )
        assert clean_lm is not None and clean_ib is not None and clean_nsp is not None
        if clean_ib == "server_minted" and clean_nsp == "deny":
            raise SessionPolicyError(
                "[PRESET SESSION REQUIRED]: Auto-minting temporary sessions (`issued_by='server_minted'`) "
                "is disabled under `new_session_permission='deny'`."
            )
        if clean_ib == "server_minted" and clean_nsp == "readonly" and max_tier is _DEFAULT_MAX_TIER:
            eff_mt = "readonly"
        else:
            _, validated_mt, _, _ = _validate_session_policy_enums(max_tier=str(max_tier))
            assert validated_mt is not None
            eff_mt = validated_mt

        norm_cwd, norm_roots = _normalize_and_normalize_pair(default_cwd, locked_roots, guard)
        clean_pfx = re.sub(r"[^A-Za-z0-9_]", "", str(prefix or "sid").strip())[:16] or "sid"
        clean_lbl = _redact(str(custom_label or "").strip(), guard)[:MAX_TITLE_CHARS]
        now = time.time()
        with self._lock:
            if session_id is not None and str(session_id).strip() and str(session_id).strip().lower() != "new":
                sid, _, err = normalize_session_id(session_id, allow_new=False)
                if err:
                    raise SessionPolicyError(err)
            else:
                sid = f"{clean_pfx}-{secrets.token_hex(3)}"
                while sid in self.sessions:
                    sid = f"{clean_pfx}-{secrets.token_hex(3)}"
            rec: Dict[str, Any] = {
                "session_id": sid,
                "title": clean_lbl,
                "initial_scope": "",
                "current_scope": "",
                "scope_history_json": "[]",
                "status": "active",
                "retention": "working",
                "thought": "",
                "associations": "",
                "assumptions": "",
                "open_questions_json": "[]",
                "reader_prediction": "",
                "skeleton": "",
                "slots_json": "{}",
                "refs_json": "[]",
                "scope_locked": 0,
                "rev": 0,
                "created_at": now,
                "updated_at": now,
                "issued_by": clean_ib,
                "custom_label": clean_lbl,
                "default_cwd": norm_cwd,
                "locked_roots_json": json.dumps(norm_roots, ensure_ascii=False),
                "lock_mode": clean_lm,
                "max_tier": eff_mt,
                "allow_native_shell": 1 if bool(allow_native_shell) else 0,
                "last_tool": "",
                "last_target_path": "",
            }
            self.sessions[sid] = rec
            return _session_row_to_summary_dict(rec)

    def get_session_security_profile(self, session_id: str) -> Optional[Dict[str, Any]]:
        sid, _, err = normalize_session_id(session_id, allow_new=False)
        if err:
            return None
        with self._lock:
            rec = self.sessions.get(sid)
            if rec is None:
                return None
            return _session_row_to_security_profile(rec)

    def update_session_lock_policy(
        self,
        session_id: str,
        *,
        custom_label: Optional[str] = None,
        default_cwd: Optional[str] = None,
        locked_roots: Optional[Sequence[Union[str, Path]]] = None,
        lock_mode: Optional[str] = None,
        max_tier: Optional[str] = None,
        allow_native_shell: Optional[bool] = None,
        guard: Optional[WorkspaceGuard] = None,
    ) -> Dict[str, Any]:
        sid, _, err = normalize_session_id(session_id, allow_new=False)
        if err:
            raise SessionPolicyError(err)
        clean_lm, clean_mt, _, _ = _validate_session_policy_enums(lock_mode=lock_mode, max_tier=max_tier)
        norm_cwd, norm_roots = _normalize_and_validate_session_paths(
            default_cwd=default_cwd,
            locked_roots=locked_roots,
            guard=guard,
        )
        now = time.time()
        with self._lock:
            rec = self.sessions.get(sid)
            if rec is None:
                lbl_init = _redact(str(custom_label or "").strip(), guard)[:MAX_TITLE_CHARS] if custom_label is not None else ""
                rec = {
                    "session_id": sid,
                    "title": lbl_init,
                    "initial_scope": "",
                    "current_scope": "",
                    "scope_history_json": "[]",
                    "status": "active",
                    "retention": "working",
                    "thought": "",
                    "associations": "",
                    "assumptions": "",
                    "open_questions_json": "[]",
                    "reader_prediction": "",
                    "skeleton": "",
                    "slots_json": "{}",
                    "refs_json": "[]",
                    "scope_locked": 0,
                    "rev": 0,
                    "created_at": now,
                    "updated_at": now,
                    "issued_by": "human_preset",
                    "custom_label": lbl_init,
                    "default_cwd": norm_cwd if norm_cwd is not None else "",
                    "locked_roots_json": json.dumps(norm_roots if norm_roots is not None else [], ensure_ascii=False),
                    "lock_mode": clean_lm if clean_lm is not None else "unlocked",
                    "max_tier": clean_mt if clean_mt is not None else "inherit",
                    "allow_native_shell": (1 if bool(allow_native_shell) else 0) if allow_native_shell is not None else 1,
                    "last_tool": "",
                    "last_target_path": "",
                }
                self.sessions[sid] = rec
            else:
                if custom_label is not None:
                    clean_l = _redact(str(custom_label).strip(), guard)[:MAX_TITLE_CHARS]
                    rec["custom_label"] = clean_l
                    if not rec.get("title"):
                        rec["title"] = clean_l
                if norm_cwd is not None:
                    rec["default_cwd"] = norm_cwd
                if norm_roots is not None:
                    rec["locked_roots_json"] = json.dumps(norm_roots, ensure_ascii=False)
                if clean_lm is not None:
                    rec["lock_mode"] = clean_lm
                if clean_mt is not None:
                    rec["max_tier"] = clean_mt
                if allow_native_shell is not None:
                    rec["allow_native_shell"] = 1 if bool(allow_native_shell) else 0
                rec["updated_at"] = now
            return _session_row_to_summary_dict(rec)

    def record_session_tool_activity(
        self,
        session_id: str,
        *,
        tool_name: str = "",
        target_path: str = "",
        auto_anchor_cwd: bool = True,
        guard: Optional[WorkspaceGuard] = None,
    ) -> None:
        sid, _, err = normalize_session_id(session_id, allow_new=False)
        if err:
            return
        clean_tool = str(tool_name or "").strip()[:80]
        clean_target = _redact(str(target_path or "").strip(), guard)[:500]
        anchor_dir = _infer_auto_anchor_cwd(target_path, guard=guard) if auto_anchor_cwd else ""
        now = time.time()
        with self._lock:
            rec = self.sessions.get(sid)
            if rec is None:
                self.sessions[sid] = {
                    "session_id": sid,
                    "title": "",
                    "initial_scope": "",
                    "current_scope": "",
                    "scope_history_json": "[]",
                    "status": "active",
                    "retention": "working",
                    "thought": "",
                    "associations": "",
                    "assumptions": "",
                    "open_questions_json": "[]",
                    "reader_prediction": "",
                    "skeleton": "",
                    "slots_json": "{}",
                    "refs_json": "[]",
                    "scope_locked": 0,
                    "rev": 0,
                    "created_at": now,
                    "updated_at": now,
                    "issued_by": "auto",
                    "custom_label": "",
                    "default_cwd": anchor_dir,
                    "locked_roots_json": "[]",
                    "lock_mode": "unlocked",
                    "max_tier": "inherit",
                    "allow_native_shell": 1,
                    "last_tool": clean_tool,
                    "last_target_path": clean_target,
                }
            else:
                if clean_tool:
                    rec["last_tool"] = clean_tool
                if clean_target:
                    rec["last_target_path"] = clean_target
                if auto_anchor_cwd and anchor_dir and not str(rec.get("default_cwd") or "").strip():
                    rec["default_cwd"] = anchor_dir
                rec["updated_at"] = now

    def get_mindboard_overview(self, *, max_sessions: int = 50, max_messages: int = 60) -> Dict[str, Any]:
        with self._lock:
            ordered = sorted(self.sessions.values(), key=lambda r: float(r.get("updated_at") or 0.0), reverse=True)
            sess_out = [_session_row_to_summary_dict(r) for r in ordered[: max(1, int(max_sessions))]]
            msgs_out = list(reversed(self.board_messages[-max(1, int(max_messages)) :]))
        return {
            "ok": True,
            "generated_iso": _utc_iso(),
            "sessions": sess_out,
            "active_sessions": [s for s in sess_out if s.get("status") not in ("done", "archived")],
            "messages": msgs_out,
            "recent_tools_by_session": {},
        }


def _normalize_and_normalize_pair(
    default_cwd: str,
    locked_roots: Optional[Sequence[Union[str, Path]]],
    guard: Optional[WorkspaceGuard],
) -> Tuple[str, List[str]]:
    nc, nr = _normalize_and_validate_session_paths(
        default_cwd=default_cwd,
        locked_roots=locked_roots if locked_roots is not None else [],
        guard=guard,
    )
    return (nc or ""), (nr or [])


def _session_row_to_security_profile(row: Union[sqlite3.Row, Mapping[str, Any]]) -> Dict[str, Any]:
    sec = _extract_session_security_fields(row)
    upd_ts = float(_row_val(row, "updated_at", 0.0) or 0.0)
    return {
        "session_id": str(_row_val(row, "session_id", "")),
        **sec,
        "updated_at": upd_ts,
        "updated_iso": _utc_iso(upd_ts),
        "title": str(_row_val(row, "title", "") or ""),
        "status": str(_row_val(row, "status", "exploring") or "exploring"),
    }


def _infer_auto_anchor_cwd(target_path: str, *, guard: Optional[WorkspaceGuard] = None) -> str:
    raw_t = str(target_path or "").strip()
    if not raw_t:
        return ""
    try:
        expanded = expand_env_and_tilde(raw_t)
        p = Path(expanded)
        if not p.is_absolute():
            if guard is not None and callable(getattr(guard, "normalize_target_path", None)):
                rp = guard.normalize_target_path(raw_t)
            elif guard is not None:
                sess_anchor = (
                    guard._resolve_session_default_anchor()
                    if callable(getattr(guard, "_resolve_session_default_anchor", None))
                    else None
                )
                base_root = (
                    sess_anchor
                    if sess_anchor is not None
                    else (guard.workspace_roots[0] if guard.workspace_roots else None)
                )
                if base_root is None:
                    return ""
                rp = canonical_realpath(base_root / p)
            else:
                return ""
        else:
            rp = canonical_realpath(p)
        cand_dir: Optional[Path] = None
        if rp.is_dir():
            cand_dir = rp
        elif rp.parent.is_dir() and (rp.exists() or rp.parent != Path(rp.anchor)):
            cand_dir = canonical_realpath(rp.parent)
        if cand_dir is None:
            return ""
        if guard is not None:
            if guard.restrict_to_workspace and guard.workspace_roots:
                if not guard._is_under_any_workspace(cand_dir):
                    return ""
            if callable(getattr(guard, "check_path_access", None)):
                if guard.check_path_access(str(cand_dir), mode="read") is not None:
                    return ""
        return str(cand_dir)
    except Exception:
        return ""


def _get_in_memory_fallback(db_path: Path) -> _InMemoryMindboardFallback:
    key = os.path.normcase(str(db_path))
    with _IN_MEMORY_FALLBACK_LOCK:
        fb = _IN_MEMORY_FALLBACK_STORES.get(key)
        if fb is None:
            fb = _InMemoryMindboardFallback()
            _IN_MEMORY_FALLBACK_STORES[key] = fb
        return fb


def mint_and_register_session(
    state_root: Optional[Union[Path, str]] = None,
    *,
    prefix: str = "sid",
    custom_label: str = "",
    default_cwd: str = "",
    locked_roots: Optional[Sequence[Union[str, Path]]] = None,
    lock_mode: str = "unlocked",
    max_tier: str = _DEFAULT_MAX_TIER,
    allow_native_shell: bool = True,
    issued_by: str = "server_minted",
    new_session_permission: str = "inherit",
    guard: Optional[WorkspaceGuard] = None,
    session_id: Optional[str] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    isolation: str = "per_workspace",
    db_path: Optional[Union[Path, str]] = None,
) -> Dict[str, Any]:
    """
    Mint a high-entropy short session token (`sid-<6hex>`) and immediately persist its
    initial security/lock profile into `sessions` (with automatic `max_tier='readonly'`
    enforcement when `issued_by=='server_minted'` and `new_session_permission=='readonly'`).
    """
    clean_lm, _, clean_ib, clean_nsp = _validate_session_policy_enums(
        lock_mode=lock_mode,
        issued_by=issued_by,
        new_session_permission=new_session_permission,
    )
    assert clean_lm is not None and clean_ib is not None and clean_nsp is not None
    if clean_ib == "server_minted" and clean_nsp == "deny":
        raise SessionPolicyError(
            "[PRESET SESSION REQUIRED]: Auto-minting temporary sessions (`issued_by='server_minted'`) "
            "is disabled under `new_session_permission='deny'`."
        )
    if clean_ib == "server_minted" and clean_nsp == "readonly" and max_tier is _DEFAULT_MAX_TIER:
        eff_max_tier = "readonly"
    else:
        _, validated_mt, _, _ = _validate_session_policy_enums(max_tier=str(max_tier))
        assert validated_mt is not None
        eff_max_tier = validated_mt

    norm_cwd, norm_roots = _normalize_and_normalize_pair(default_cwd, locked_roots, guard)
    clean_pfx = re.sub(r"[^A-Za-z0-9_]", "", str(prefix or "sid").strip())[:16] or "sid"
    clean_lbl = _redact(str(custom_label or "").strip(), guard)[:MAX_TITLE_CHARS]
    allow_shell_int = 1 if bool(allow_native_shell) else 0

    explicit_sid = ""
    if session_id is not None and str(session_id).strip() and str(session_id).strip().lower() != "new":
        explicit_sid, _, sid_err = normalize_session_id(session_id, allow_new=False)
        if sid_err:
            raise SessionPolicyError(sid_err)

    primary_db, _ = _resolve_session_db_candidates(
        state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
        db_path=db_path,
    )

    try:
        conn = _open_mindboard_conn(primary_db)
    except sqlite3.Error:
        return _get_in_memory_fallback(primary_db).mint_and_register_session(
            prefix=prefix,
            custom_label=custom_label,
            default_cwd=default_cwd,
            locked_roots=locked_roots,
            lock_mode=lock_mode,
            max_tier=max_tier,
            allow_native_shell=allow_native_shell,
            issued_by=issued_by,
            new_session_permission=new_session_permission,
            guard=guard,
            session_id=session_id,
        )

    now = time.time()
    try:
        _begin_immediate(conn)
        try:
            if explicit_sid:
                sid = explicit_sid
                exists = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
                if exists is not None:
                    raise SessionPolicyError(f"Session `{sid}` already exists; use `update_session_lock_policy` to modify it.")
            else:
                sid = f"{clean_pfx}-{secrets.token_hex(3)}"
                for _ in range(16):
                    dup = conn.execute("SELECT 1 FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
                    if dup is None:
                        break
                    sid = f"{clean_pfx}-{secrets.token_hex(3)}"

            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, title, initial_scope, current_scope, scope_history_json,
                    status, retention, thought, associations, assumptions,
                    open_questions_json, reader_prediction, skeleton, slots_json, refs_json,
                    scope_locked, rev, created_at, updated_at,
                    issued_by, custom_label, default_cwd, locked_roots_json,
                    lock_mode, max_tier, allow_native_shell, last_tool, last_target_path
                ) VALUES (?, ?, '', '', '[]', 'active', 'working', '', '', '', '[]', '', '', '{}', '[]', 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '');
                """,
                (
                    sid,
                    clean_lbl,
                    now,
                    now,
                    clean_ib,
                    clean_lbl,
                    norm_cwd,
                    json.dumps(norm_roots, ensure_ascii=False),
                    clean_lm,
                    eff_max_tier,
                    allow_shell_int,
                ),
            )
            saved_row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()

    return _session_row_to_summary_dict(saved_row)


def get_session_security_profile(
    state_root: Optional[Union[Path, str]],
    session_id: str,
    *,
    workspace_root: Optional[Union[Path, str]] = None,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    db_path: Optional[Union[Path, str]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Look up `session_id` in the Mindboard session ledger and return its security/lock profile
    (or `None` if unknown/unregistered).
    """
    sid, _, sid_err = normalize_session_id(session_id, allow_new=False)
    if sid_err:
        return None

    primary_db, cands = _resolve_session_db_candidates(
        state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
        db_path=db_path,
    )
    for cand_db in cands:
        mem_key = os.path.normcase(str(cand_db))
        with _IN_MEMORY_FALLBACK_LOCK:
            mem_fb = _IN_MEMORY_FALLBACK_STORES.get(mem_key)
        if mem_fb is not None:
            hit_mem = mem_fb.get_session_security_profile(sid)
            if hit_mem is not None:
                return hit_mem
        if not cand_db.is_file():
            continue
        try:
            conn = _open_mindboard_conn(cand_db)
            try:
                row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
            finally:
                conn.close()
            if row is not None:
                return _session_row_to_security_profile(row)
        except sqlite3.Error:
            continue

    mem_primary = _IN_MEMORY_FALLBACK_STORES.get(os.path.normcase(str(primary_db)))
    if mem_primary is not None:
        return mem_primary.get_session_security_profile(sid)
    return None


def update_session_lock_policy(
    state_root: Optional[Union[Path, str]],
    session_id: str,
    *,
    custom_label: Optional[str] = None,
    default_cwd: Optional[str] = None,
    locked_roots: Optional[Sequence[Union[str, Path]]] = None,
    lock_mode: Optional[str] = None,
    max_tier: Optional[str] = None,
    allow_native_shell: Optional[bool] = None,
    guard: Optional[WorkspaceGuard] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    isolation: str = "per_workspace",
    db_path: Optional[Union[Path, str]] = None,
) -> Dict[str, Any]:
    """
    Update (or pre-create as `issued_by='human_preset'`) a session's directory lock mode,
    locked roots, default cwd, label, max tier, or native shell permission.
    Enforces strict path canonicalization and global `WorkspaceGuard` intersection.
    """
    sid, _, sid_err = normalize_session_id(session_id, allow_new=False)
    if sid_err:
        raise SessionPolicyError(sid_err)

    clean_lm, clean_mt, _, _ = _validate_session_policy_enums(lock_mode=lock_mode, max_tier=max_tier)
    norm_cwd, norm_roots = _normalize_and_validate_session_paths(
        default_cwd=default_cwd,
        locked_roots=locked_roots,
        guard=guard,
    )

    primary_db, cands = _resolve_session_db_candidates(
        state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
        db_path=db_path,
    )

    target_dbs: List[Path] = []
    for cand_db in cands:
        if not cand_db.is_file():
            continue
        try:
            conn_chk = _open_mindboard_conn(cand_db)
            try:
                found = conn_chk.execute("SELECT 1 FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
            finally:
                conn_chk.close()
            if found is not None:
                target_dbs.append(cand_db)
        except sqlite3.Error:
            continue

    if not target_dbs:
        target_dbs = [primary_db]

    latest_summary: Optional[Dict[str, Any]] = None
    now = time.time()
    for t_db in target_dbs:
        try:
            conn = _open_mindboard_conn(t_db)
        except sqlite3.Error:
            latest_summary = _get_in_memory_fallback(t_db).update_session_lock_policy(
                sid,
                custom_label=custom_label,
                default_cwd=default_cwd,
                locked_roots=locked_roots,
                lock_mode=lock_mode,
                max_tier=max_tier,
                allow_native_shell=allow_native_shell,
                guard=guard,
            )
            continue

        try:
            _begin_immediate(conn)
            try:
                existing = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
                if existing is None:
                    init_lbl = _redact(str(custom_label or "").strip(), guard)[:MAX_TITLE_CHARS] if custom_label is not None else ""
                    conn.execute(
                        """
                        INSERT INTO sessions (
                            session_id, title, initial_scope, current_scope, scope_history_json,
                            status, retention, thought, associations, assumptions,
                            open_questions_json, reader_prediction, skeleton, slots_json, refs_json,
                            scope_locked, rev, created_at, updated_at,
                            issued_by, custom_label, default_cwd, locked_roots_json,
                            lock_mode, max_tier, allow_native_shell, last_tool, last_target_path
                        ) VALUES (?, ?, '', '', '[]', 'active', 'working', '', '', '', '[]', '', '', '{}', '[]', 0, 0, ?, ?, 'human_preset', ?, ?, ?, ?, ?, ?, '', '');
                        """,
                        (
                            sid,
                            init_lbl,
                            now,
                            now,
                            init_lbl,
                            norm_cwd if norm_cwd is not None else "",
                            json.dumps(norm_roots if norm_roots is not None else [], ensure_ascii=False),
                            clean_lm if clean_lm is not None else "unlocked",
                            clean_mt if clean_mt is not None else "inherit",
                            (1 if bool(allow_native_shell) else 0) if allow_native_shell is not None else 1,
                        ),
                    )
                else:
                    cur_sec = _extract_session_security_fields(existing)
                    eff_lbl = (
                        _redact(str(custom_label).strip(), guard)[:MAX_TITLE_CHARS]
                        if custom_label is not None
                        else cur_sec["custom_label"]
                    )
                    cur_title = str(existing["title"] or "")
                    eff_title = eff_lbl if (custom_label is not None and not cur_title) else cur_title
                    eff_cwd = norm_cwd if norm_cwd is not None else cur_sec["default_cwd"]
                    eff_roots = norm_roots if norm_roots is not None else cur_sec["locked_roots"]
                    eff_lm = clean_lm if clean_lm is not None else cur_sec["lock_mode"]
                    eff_mt = clean_mt if clean_mt is not None else cur_sec["max_tier"]
                    eff_sh = (1 if bool(allow_native_shell) else 0) if allow_native_shell is not None else (1 if cur_sec["allow_native_shell"] else 0)
                    conn.execute(
                        """
                        UPDATE sessions SET
                            title = ?, custom_label = ?, default_cwd = ?, locked_roots_json = ?,
                            lock_mode = ?, max_tier = ?, allow_native_shell = ?, updated_at = ?
                        WHERE session_id = ?;
                        """,
                        (
                            eff_title,
                            eff_lbl,
                            eff_cwd,
                            json.dumps(eff_roots, ensure_ascii=False),
                            eff_lm,
                            eff_mt,
                            eff_sh,
                            now,
                            sid,
                        ),
                    )
                updated_row = conn.execute("SELECT * FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
                conn.execute("COMMIT;")
                if latest_summary is None:
                    latest_summary = _session_row_to_summary_dict(updated_row)
            except Exception:
                _safe_rollback(conn)
                raise
        finally:
            conn.close()

    assert latest_summary is not None
    return latest_summary


def record_session_tool_activity(
    state_root: Optional[Union[Path, str]],
    session_id: str,
    *,
    tool_name: str = "",
    target_path: str = "",
    auto_anchor_cwd: bool = True,
    guard: Optional[WorkspaceGuard] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    isolation: str = "per_workspace",
    db_path: Optional[Union[Path, str]] = None,
) -> None:
    """
    Lightweight activity touch recording `last_tool`, `last_target_path`, and `updated_at`
    for `session_id` (including sessions that never called `think`), and gently anchoring
    `default_cwd` on first file/directory target when `default_cwd` is empty.
    """
    sid, _, sid_err = normalize_session_id(session_id, allow_new=False)
    if sid_err:
        return

    clean_tool = str(tool_name or "").strip()[:80]
    clean_target = _redact(str(target_path or "").strip(), guard)[:500]
    anchor_dir = _infer_auto_anchor_cwd(target_path, guard=guard) if auto_anchor_cwd else ""

    primary_db, cands = _resolve_session_db_candidates(
        state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
        db_path=db_path,
    )

    target_db = primary_db
    for cand_db in cands:
        if not cand_db.is_file():
            continue
        try:
            conn_chk = _open_mindboard_conn(cand_db)
            try:
                found = conn_chk.execute("SELECT 1 FROM sessions WHERE session_id = ?;", (sid,)).fetchone()
            finally:
                conn_chk.close()
            if found is not None:
                target_db = cand_db
                break
        except sqlite3.Error:
            continue

    try:
        conn = _open_mindboard_conn(target_db)
    except sqlite3.Error:
        _get_in_memory_fallback(target_db).record_session_tool_activity(
            sid,
            tool_name=tool_name,
            target_path=target_path,
            auto_anchor_cwd=auto_anchor_cwd,
            guard=guard,
        )
        return

    now = time.time()
    try:
        _begin_immediate(conn)
        try:
            existing = conn.execute(
                "SELECT default_cwd, last_tool, last_target_path FROM sessions WHERE session_id = ?;",
                (sid,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO sessions (
                        session_id, title, initial_scope, current_scope, scope_history_json,
                        status, retention, thought, associations, assumptions,
                        open_questions_json, reader_prediction, skeleton, slots_json, refs_json,
                        scope_locked, rev, created_at, updated_at,
                        issued_by, custom_label, default_cwd, locked_roots_json,
                        lock_mode, max_tier, allow_native_shell, last_tool, last_target_path
                    ) VALUES (?, '', '', '', '[]', 'active', 'working', '', '', '', '[]', '', '', '{}', '[]', 0, 0, ?, ?, 'auto', '', ?, '[]', 'unlocked', 'inherit', 1, ?, ?);
                    """,
                    (sid, now, now, anchor_dir, clean_tool, clean_target),
                )
            else:
                cur_dcwd = str(existing["default_cwd"] or "").strip()
                eff_dcwd = anchor_dir if (auto_anchor_cwd and anchor_dir and not cur_dcwd) else cur_dcwd
                eff_tool = clean_tool if clean_tool else str(existing["last_tool"] or "")
                eff_target = clean_target if clean_target else str(existing["last_target_path"] or "")
                conn.execute(
                    """
                    UPDATE sessions SET
                        default_cwd = ?, last_tool = ?, last_target_path = ?, updated_at = ?
                    WHERE session_id = ?;
                    """,
                    (eff_dcwd, eff_tool, eff_target, now, sid),
                )
            conn.execute("COMMIT;")
        except Exception:
            _safe_rollback(conn)
            raise
    finally:
        conn.close()


def get_mindboard_overview(
    state_root: Optional[Union[Path, str]] = None,
    *,
    workspace_root: Optional[Union[Path, str]] = None,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    db_path: Optional[Union[Path, str]] = None,
    max_sessions: int = 50,
    max_messages: int = 60,
) -> Dict[str, Any]:
    """
    Return active/recent Mindboard sessions (including sessions that only called regular
    file/exec tools without `think`), security/directory-lock attributes, and board messages.
    """
    primary_db, cands = _resolve_session_db_candidates(
        state_root,
        workspace_root=workspace_root,
        guard=guard,
        isolation=isolation,
        db_path=db_path,
    )

    sessions_by_id: Dict[str, Dict[str, Any]] = {}
    recent_tools_map: Dict[str, List[Any]] = {}
    messages_out: List[Dict[str, Any]] = []

    scan_dbs: List[Path] = [primary_db]
    for c_db in cands[1:]:
        if c_db.parent.name.lower() == "mindboard":
            scan_dbs.append(c_db)
        elif workspace_root is None and guard is None and db_path is None:
            scan_dbs.append(c_db)

    for idx_db, s_db in enumerate(scan_dbs):
        mem_fb = _IN_MEMORY_FALLBACK_STORES.get(os.path.normcase(str(s_db)))
        if mem_fb is not None:
            mem_ov = mem_fb.get_mindboard_overview(max_sessions=max_sessions, max_messages=max_messages)
            for ms in mem_ov.get("sessions", []):
                ms_id = str(ms.get("session_id") or "")
                if ms_id and ms_id not in sessions_by_id:
                    sessions_by_id[ms_id] = ms
        if not s_db.is_file():
            continue
        try:
            conn = _open_mindboard_conn(s_db)
            try:
                s_rows = conn.execute(
                    "SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ?;",
                    (int(max_sessions),),
                ).fetchall()
                c_rows = conn.execute(
                    "SELECT session_id, recent_tools_json, last_seen_at FROM delivery_cursors ORDER BY last_seen_at DESC LIMIT 100;"
                ).fetchall()
                m_rows = (
                    conn.execute("SELECT * FROM board_messages ORDER BY seq DESC LIMIT ?;", (int(max_messages),)).fetchall()
                    if idx_db == 0
                    else []
                )
            finally:
                conn.close()
        except sqlite3.Error:
            continue

        for sr in s_rows:
            sid_k = str(sr["session_id"])
            cand_summary = _session_row_to_summary_dict(sr)
            prev = sessions_by_id.get(sid_k)
            if prev is None or float(cand_summary.get("updated_at") or 0.0) > float(prev.get("updated_at") or 0.0):
                sessions_by_id[sid_k] = cand_summary

        for cr in c_rows:
            csid = str(cr["session_id"])
            rt_list = _loads_list(cr["recent_tools_json"])
            if csid not in recent_tools_map and rt_list:
                recent_tools_map[csid] = rt_list
            if csid and csid not in sessions_by_id:
                sessions_by_id[csid] = _cursor_row_to_synthetic_session_dict(cr, full=False)
            elif csid in sessions_by_id and rt_list:
                cur_doc = sessions_by_id[csid]
                if not cur_doc.get("last_tool") and isinstance(rt_list[-1], dict):
                    cur_doc["last_tool"] = str(rt_list[-1].get("tool") or "")
                    cur_doc["last_target_path"] = str(rt_list[-1].get("target") or "")

        if idx_db == 0:
            messages_out = [_msg_row_to_dict(r, wrap_untrusted=False) for r in m_rows]

    ordered_sessions = sorted(
        sessions_by_id.values(),
        key=lambda d: float(d.get("updated_at") or 0.0),
        reverse=True,
    )[: max(1, int(max_sessions))]

    return {
        "ok": True,
        "generated_iso": _utc_iso(),
        "db_path": str(primary_db),
        "sessions": ordered_sessions,
        "active_sessions": [s for s in ordered_sessions if s.get("status") not in ("done", "archived")],
        "messages": messages_out,
        "recent_tools_by_session": recent_tools_map,
    }


def export_mindboard_snapshot(db_path: Path, *, max_sessions: int = 50, max_messages: int = 60) -> Dict[str, Any]:
    """Export compact JSON snapshot of `sessions` and `board_messages` for cross-node view mirroring."""
    eff_db = Path(db_path).expanduser().resolve()
    if not eff_db.is_file():
        return {"ok": True, "sessions": [], "messages": [], "cursors": {}}
    conn = _open_mindboard_conn(eff_db)
    try:
        s_rows = conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC LIMIT ?;", (int(max_sessions),)).fetchall()
        m_rows = conn.execute("SELECT * FROM board_messages ORDER BY seq DESC LIMIT ?;", (int(max_messages),)).fetchall()
        c_rows = conn.execute("SELECT session_id, recent_tools_json, last_seen_at FROM delivery_cursors ORDER BY last_seen_at DESC LIMIT 100;").fetchall()
    finally:
        conn.close()

    sessions_list: List[Dict[str, Any]] = [_session_row_to_full_dict(r, include_scope_history=True) for r in s_rows]
    seen_sids = {str(s.get("session_id") or "") for s in sessions_list}
    tools_by_sid: Dict[str, List[Any]] = {}
    for cr in c_rows:
        csid = str(cr["session_id"])
        rt_l = _loads_list(cr["recent_tools_json"])
        tools_by_sid[csid] = rt_l
        if csid and csid not in seen_sids:
            seen_sids.add(csid)
            sessions_list.append(_cursor_row_to_synthetic_session_dict(cr, full=True))

    sessions_list.sort(key=lambda d: float(d.get("updated_at") or 0.0), reverse=True)
    return {
        "ok": True,
        "generated_iso": _utc_iso(),
        "sessions": sessions_list[: max(1, int(max_sessions))],
        "messages": [_msg_row_to_dict(r, wrap_untrusted=False) for r in m_rows],
        "recent_tools_by_session": tools_by_sid,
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
        ttl = _escape_md_cell(str(s_doc.get("title") or s_doc.get("custom_label") or "-"), 50)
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
    "MINDBOARD_NEW_SESSION_PERMISSIONS",
    "MINDBOARD_PIGGYBACK_MODES",
    "MINDBOARD_SCOPE_GUARDS",
    "MINDBOARD_SESSION_ID_POLICIES",
    "PIGGYBACK_MODES",
    "SCOPE_GUARD_MODES",
    "SESSION_ID_POLICIES",
    "SESSION_ISSUED_BY_MODES",
    "SESSION_LOCK_MODES",
    "SESSION_MAX_TIERS",
    "SessionPolicyError",
    "_InMemoryMindboardFallback",
    "_session_row_to_summary_dict",
    "attach_sideband_fields_to_result",
    "collect_sideband_piggyback",
    "export_mindboard_snapshot",
    "extract_usable_caller_id",
    "get_mindboard_overview",
    "get_session_security_profile",
    "ingest_human_outbox",
    "mint_and_register_session",
    "mint_session_id",
    "normalize_session_id",
    "post_human_annotation",
    "record_session_tool_activity",
    "refresh_mindboard_views",
    "render_session_markdown",
    "render_snapshot_to_views_dir",
    "resolve_mindboard_db_path",
    "resolve_mindboard_dir",
    "run_blackboard",
    "run_think",
    "safe_view_filename",
    "unlock_session_scope",
    "update_session_lock_policy",
]
