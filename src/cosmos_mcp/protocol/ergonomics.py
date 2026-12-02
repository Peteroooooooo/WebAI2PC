from __future__ import annotations

"""
Session sideband ergonomics hook implementing `ExecutionHook`:
1. Unread-overwrite guard, legacy `overwrite=False` compatibility, and 300s peer MVCC check.
2. Consecutive error loop detector (`_loop_guard_warning`).
3. Post-edit unverified state reminder (`verification_state`).
4. Unified recognition of `[GUARD ...]` and `[LOCALPC ...]` error prefixes + Office exclusive locks
   (preserving `ok=True` on read-only operations when Office `~$` temp lock files exist).
5. Zero ghost-tool leakage (`sanitize_ghost_tool_mentions` rewrites/strips inactive tool names).

Strictly depends only on Python >=3.9 stdlib and `cosmos_mcp.core`.
"""

from dataclasses import dataclass
import codecs
import contextlib
import contextvars
import fnmatch
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import sys
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

from cosmos_mcp.core.config import (
    DEFAULT_CORE_TOOLS,
    DEFAULT_PROJECT_RULES_MODE,
    MIXED_TOOL_READONLY_ACTIONS,
    is_mixed_tool_readonly_action,
    normalize_project_rules_mode,
    parse_bool_flag,
    resolve_env_project_rules_mode,
)
from cosmos_mcp.core.contracts import ExecutionHook, SafetyBand, ToolCallContext
from cosmos_mcp.core.fs_io import check_office_or_os_file_lock
from cosmos_mcp.core.fs_tx import find_office_temp_lock_file
from cosmos_mcp.core.guard import (
    PROJECT_SECRET_REDACT_PATTERNS,
    WorkspaceGuard,
    get_active_session_confinement,
    redact_sensitive_output,
)

MVCC_WINDOW_SEC = 300.0
LIST_TOOLS_DEBOUNCE_SEC = 3.5
CONCURRENT_BURST_WINDOW_SEC = 2.5
RULE_IDLE_REFRESH_SEC = 300.0
FOLLOWUP_EXEC_AFFINITY_SEC = 45.0
EXPLICIT_CID_MERGE_WINDOW_SEC = 120.0
ANON_TO_CID_INHERIT_WINDOW_SEC = 30.0
RULE_REMINDER_STEP_THRESHOLD = 35
MAX_WINDOW_CREDITS = 8
MAX_RULE_DOC_CACHE_ENTRIES = 256
MAX_RULE_DOC_READ_BYTES = 512 * 1024

PROJECT_RULE_FILENAMES_LOWER: Tuple[str, ...] = (
    "agents.override.md",
    "agents.md",
    "agent.md",
    "claude.local.md",
    "claude.md",
)
PROJECT_RULE_PRIMARY_ORDER_LOWER: Tuple[str, ...] = (
    "agents.override.md",
    "agents.md",
    "agent.md",
    "claude.md",
)
PROJECT_RULE_CANONICAL_NAMES: FrozenSet[str] = frozenset(
    {
        "AGENTS.override.md",
        "AGENTS.md",
        "AGENT.md",
        "CLAUDE.local.md",
        "CLAUDE.md",
    }
)
_NON_CANONICAL_EXCLUDED_DIRS: FrozenSet[str] = frozenset(
    {
        "docs",
        "doc",
        "site",
        "cases",
        "case",
        "examples",
        "example",
        "fixtures",
        "fixture",
        "samples",
        "sample",
        "testdata",
        "benchmarks",
        "templates",
    }
)
_ALLOWED_RULE_FRONTMATTER_KEYS: FrozenSet[str] = frozenset(
    {
        "paths",
        "globs",
        "alwaysapply",
    }
)
PROJECT_RULE_INLINE_MAX_CHARS = 12288
PROJECT_RULE_HEAD_SLICE_CHARS = 9216
_ANCESTOR_BUDGET_RESERVE_CHARS = 1800
_MD_HEADING_RE = re.compile(r"^\s{0,3}(#{1,4})\s+(.+?)\s*$")
_FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_ZW_RULE = "\u200c"
_RULE_AT_CONNECTOR_RE = re.compile(
    r"(?<![\w%+.-])@(Cosmos|Gmail|Google|Workspace|Drive|Calendar|Docs|Sheets|Slides|Keep|Tasks|YouTube|Maps|Flights|Hotels|Slack|Notion|Linear|Jira|Outlook|GitHub|Plugin|[A-Z][A-Za-z0-9_-]{1,31})\b(?![/\\]|\.[A-Za-z0-9_])"
)
_TRAMPOLINE_BARE_RE = re.compile(r'^@?["\'`]?([A-Za-z0-9_./\\-]+?\.(?:md|mdc))["\'`]?\.?$')
_TRAMPOLINE_DIRECTIVE_RE = re.compile(
    r'^(?:see|read|refer\s+to|include|import|->|=>)\s+@?["\'`]?([A-Za-z0-9_./\\-]+?\.(?:md|mdc))["\'`]?\.?$',
    re.IGNORECASE,
)
_TRAMPOLINE_LINK_RE = re.compile(
    r"^(?:see\s+|refer\s+to\s+|->\s*|=>\s*)?\[[^\]]+\]\(@?([A-Za-z0-9_./\\-]+?\.(?:md|mdc))\)\.?$",
    re.IGNORECASE,
)
_PATCH_HEADER_PATH_RE = re.compile(
    r"^(?:\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*|(?:\+\+\+|---)\s+[ab]/)([^\r\n]+)$",
    re.MULTILINE,
)
_QUOTED_WIN_PATH_RE = re.compile(r'["\']([A-Za-z]:(?:\\\\|[\\/])[^"\'\r\n]{1,260})["\']')
_UNQUOTED_WIN_PATH_RE = re.compile(r"(?<![\w])([A-Za-z]:(?:\\\\|[\\/])[^\s\"'`|;&<>()]{1,260})")
_QUOTED_POSIX_PATH_RE = re.compile(r'["\'](/[^"\'\r\n]{2,260})["\']')
_UNQUOTED_POSIX_PATH_RE = re.compile(r"(?:^|[\s=:(])(/[^\s\"'`|;&<>()]{2,260})")
_REL_SUBPATH_TOKEN_RE = re.compile(
    r"(?:(?:^|[\s;&|])cd\s+[\"'`]?([A-Za-z0-9_.-]+(?:[\\/][A-Za-z0-9_.-]+)*)[\"'`]?|(?<![A-Za-z0-9_:/\\.-])([A-Za-z0-9_.-]+(?:[\\/][A-Za-z0-9_.-]+)+))"
)
_DEFAULT_WORKSPACE_TARGET_TOOLS: FrozenSet[str] = frozenset(
    {
        "find_files",
        "list_dir",
        "repo_map",
        "search_code",
        "code_intel",
        "code_outline",
        "get_symbols_overview",
        "find_symbol",
        "find_referencing_symbols",
        "run_command",
        "run_python",
        "batch_probe",
        "workspace_memory",
    }
)

_DIRTY_SESSION_ID_PLACEHOLDERS: FrozenSet[str] = frozenset(
    {
        "default",
        "main",
        "session",
        "session_id",
        "session-1",
        "session_1",
        "session1",
        "none",
        "null",
        "unknown",
        "n/a",
        "na",
        "undefined",
        "test_placeholder",
        "your_id",
        "your_session_id",
        "placeholder",
        "anonymous",
        "anon",
        "empty",
        "nil",
        "nan",
        "true",
        "false",
        "id",
        "cid",
        "conversation_id",
        "workspace_id",
        "current_session",
        "auto",
        "http",
        "mcp",
        "string",
        "xxx",
        "user",
        "gemini",
        "chatgpt",
        "claude",
        "agent",
        "1",
        "0",
        "?",
    }
)

REQUIRED_CALLER_DESCRIPTION: str = (
    "Required persistent session token ('sid-xxxxxx') for this conversation; "
    "on your very first tool call in a new chat before receiving a token, "
    "pass 'new' so the server issues your unique 'sid-xxxxxx' token, then pass "
    "that exact 'sid-xxxxxx' unchanged on every subsequent tool call in this "
    "conversation (never invent placeholders like 'default' or 'main')"
)

PRESET_ONLY_CALLER_DESCRIPTION: str = (
    "Required pre-assigned session token for this task/conversation "
    "(for example 'eval_...' or 'sid-xxxxxx' provided in your prompt). "
    "Temporary session minting is disabled on this server: "
    "copy the exact pre-assigned `caller` token from your task prompt "
    "and supply it unchanged on every tool call (do not use 'new' or placeholders)"
)

VALID_SESSION_LOCK_MODES: Tuple[str, ...] = ("unlocked", "write_fence", "full_jail")
VALID_SESSION_MAX_TIERS: Tuple[str, ...] = ("inherit", "readonly")
VALID_NEW_SESSION_PERMISSIONS: Tuple[str, ...] = ("inherit", "readonly", "deny")


def is_dirty_session_placeholder(raw: Any) -> bool:
    if raw is None or isinstance(raw, bool):
        return True
    s = str(raw).strip()
    if not s:
        return True
    return s.lower() in _DIRTY_SESSION_ID_PLACEHOLDERS


def _normalize_explicit_session_id(raw: Any) -> str:
    """Validate optional model-supplied `session_id` (strip; reject empty, placeholders, whitespace/control chars, or length <3 / >96)."""
    if raw is None or isinstance(raw, bool):
        return ""
    s = str(raw).strip()
    if len(s) < 3 or len(s) > 96:
        return ""
    if s.lower() in _DIRTY_SESSION_ID_PLACEHOLDERS:
        return ""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return ""
    return s


DEFAULT_PUBLIC_MINDBOARD_POLICY: Dict[str, Any] = {
    "mode": "solo",
    "isolation": "per_workspace",
    "session_id_policy": "auto",
    "new_session_permission": "inherit",
    "instructions_mode": "on_demand",
    "piggyback_mode": "all_tools",
    "max_piggyback_chars": 4000,
    "readonly_allow_post": True,
    "scope_guard": "record_only",
}


def apply_dynamic_session_id_schema(
    schema: Dict[str, Any],
    *,
    mb_active: bool,
    mb_pol: Mapping[str, Any],
    base_name: str = "",
) -> Dict[str, Any]:
    """Dynamically decorate a copied tool `inputSchema` without mutating static `ToolSpec.input_schema`."""
    mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
    sid_pol = str(mb_pol.get("session_id_policy") or "auto").strip().lower()
    new_sess_perm = str(mb_pol.get("new_session_permission") or "inherit").strip().lower()
    if mb_active and mb_mode == "off" and base_name not in ("think", "blackboard"):
        props_d = schema.get("properties")
        if isinstance(props_d, dict) and "session_id" in props_d:
            props_d.pop("session_id", None)
        req_l = schema.get("required")
        if isinstance(req_l, list) and "session_id" in req_l:
            req_clean = [x for x in req_l if x != "session_id"]
            if req_clean:
                schema["required"] = req_clean
            else:
                schema.pop("required", None)
        return schema

    if mb_active and mb_mode != "off" and (sid_pol in ("required_fast", "strict") or new_sess_perm == "deny"):
        props_req = dict(schema.get("properties") or {})
        caller_prop = dict(props_req.get("caller") or {"type": "string"})
        caller_prop["type"] = "string"
        caller_prop.pop("default", None)
        caller_prop["description"] = (
            PRESET_ONLY_CALLER_DESCRIPTION if new_sess_perm == "deny" else REQUIRED_CALLER_DESCRIPTION
        )
        props_req["caller"] = caller_prop
        schema["properties"] = props_req
        existing_req = [str(x) for x in (schema.get("required") or []) if str(x) != "caller"]
        schema["required"] = ["caller", *existing_req]
    return schema


def load_mindboard_module() -> Optional[Any]:
    """Dynamically resolve `cosmos_mcp.core.mindboard` (supporting both merged Seat A module and test fixtures)."""
    mod = sys.modules.get("cosmos_mcp.core.mindboard")
    if mod is not None:
        return mod
    try:
        return importlib.import_module("cosmos_mcp.core.mindboard")
    except ImportError:
        return None


def _read_cfg_mindboard_policy(policy_obj: Any) -> Optional[Dict[str, Any]]:
    cfg_p = getattr(policy_obj, "cfg_path", None) if policy_obj is not None else None
    if not cfg_p:
        return None
    try:
        p = Path(cfg_p)
        if p.is_file():
            doc = json.loads(p.read_text(encoding="utf-8-sig"))
            if isinstance(doc, dict) and isinstance(doc.get("mindboard_policy"), dict):
                return dict(doc["mindboard_policy"])
    except Exception:
        pass
    return None


def is_mindboard_configured_or_available(
    policy_obj: Any = None,
    policy_dict: Optional[Dict[str, Any]] = None,
) -> bool:
    """Return True when Mindboard (`think`/`blackboard`) runtime or policy is active/present."""
    if "think" in DEFAULT_CORE_TOOLS or "blackboard" in DEFAULT_CORE_TOOLS:
        return True
    if load_mindboard_module() is not None:
        return True
    if policy_obj is not None:
        if callable(getattr(policy_obj, "get_mindboard_policy", None)):
            return True
        if isinstance(getattr(policy_obj, "mindboard_policy", None), dict):
            return True
        if _read_cfg_mindboard_policy(policy_obj) is not None:
            return True
    if isinstance((policy_dict or {}).get("mindboard_policy"), dict):
        return True
    for env_k in (
        "COSMOS_DISABLE_MINDBOARD",
        "LOCALPC_DISABLE_MINDBOARD",
        "COSMOS_MINDBOARD_MODE",
        "LOCALPC_MINDBOARD_MODE",
    ):
        if (os.environ.get(env_k) or "").strip():
            return True
    return False


def normalize_mindboard_policy_dict(raw: Any = None) -> Dict[str, Any]:
    src = dict(raw) if isinstance(raw, dict) else ({"mode": str(raw)} if isinstance(raw, str) else {})
    mode = str(src.get("mode", DEFAULT_PUBLIC_MINDBOARD_POLICY["mode"]) or "").strip().lower()
    if mode == "think_only":
        mode = "solo"
    elif mode == "full":
        mode = "collab"
    if mode not in ("off", "solo", "collab"):
        mode = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["mode"])
    isolation = str(src.get("isolation", DEFAULT_PUBLIC_MINDBOARD_POLICY["isolation"]) or "").strip().lower()
    if isolation not in ("per_workspace", "global"):
        isolation = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["isolation"])
    raw_sid_pol = str(src.get("session_id_policy", DEFAULT_PUBLIC_MINDBOARD_POLICY["session_id_policy"]) or "").strip().lower()
    sid_is_preset_alias = raw_sid_pol == "preset_only"
    sid_pol = "strict" if sid_is_preset_alias else raw_sid_pol
    if sid_pol not in ("auto", "nudge", "required_fast", "strict"):
        sid_pol = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["session_id_policy"])
    has_explicit_new_perm = "new_session_permission" in src and src.get("new_session_permission") is not None
    new_perm = str(
        src.get(
            "new_session_permission",
            "deny" if sid_is_preset_alias else DEFAULT_PUBLIC_MINDBOARD_POLICY["new_session_permission"],
        )
        or ""
    ).strip().lower()
    if new_perm not in VALID_NEW_SESSION_PERMISSIONS:
        new_perm = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["new_session_permission"])
    if "preset_only" in src and src.get("preset_only") is not None:
        preset_raw = src.get("preset_only")
        preset_on = parse_bool_flag(preset_raw, default=False) if isinstance(preset_raw, str) else bool(preset_raw)
        if preset_on:
            new_perm = "deny"
            if ("session_id_policy" not in src or src.get("session_id_policy") is None) and sid_pol in ("auto", "nudge"):
                sid_pol = "strict"
        elif not has_explicit_new_perm and not sid_is_preset_alias and new_perm == "deny":
            new_perm = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["new_session_permission"])
    instr_mode = str(src.get("instructions_mode", DEFAULT_PUBLIC_MINDBOARD_POLICY["instructions_mode"]) or "").strip().lower()
    if instr_mode not in ("off", "on_demand", "proactive"):
        instr_mode = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["instructions_mode"])
    pb_mode = str(src.get("piggyback_mode", DEFAULT_PUBLIC_MINDBOARD_POLICY["piggyback_mode"]) or "").strip().lower()
    if pb_mode not in ("all_tools", "mindboard_only", "off"):
        pb_mode = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["piggyback_mode"])
    raw_max_pb = src.get("max_piggyback_chars", DEFAULT_PUBLIC_MINDBOARD_POLICY["max_piggyback_chars"])
    try:
        if isinstance(raw_max_pb, bool):
            raise ValueError("bool not allowed")
        max_pb = max(256, min(32000, int(raw_max_pb)))
    except (TypeError, ValueError):
        max_pb = int(DEFAULT_PUBLIC_MINDBOARD_POLICY["max_piggyback_chars"])
    ro_post_raw = src.get("readonly_allow_post", DEFAULT_PUBLIC_MINDBOARD_POLICY["readonly_allow_post"])
    ro_post = parse_bool_flag(ro_post_raw, default=True) if isinstance(ro_post_raw, str) else bool(ro_post_raw)
    scope_guard = str(src.get("scope_guard", DEFAULT_PUBLIC_MINDBOARD_POLICY["scope_guard"]) or "").strip().lower()
    if scope_guard not in ("record_only", "lock_initial"):
        scope_guard = str(DEFAULT_PUBLIC_MINDBOARD_POLICY["scope_guard"])
    return {
        "mode": mode,
        "isolation": isolation,
        "session_id_policy": sid_pol,
        "new_session_permission": new_perm,
        "instructions_mode": instr_mode,
        "piggyback_mode": pb_mode,
        "max_piggyback_chars": max_pb,
        "readonly_allow_post": ro_post,
        "scope_guard": scope_guard,
    }


def resolve_effective_mindboard_policy(
    policy_obj: Any = None,
    policy_dict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Resolve normalized `mindboard_policy` dict across Seat A `ConfigPolicy`, `service.json`, and env vars."""
    merged: Dict[str, Any] = dict(DEFAULT_PUBLIC_MINDBOARD_POLICY)
    has_in_mem_mode = False
    cfg_mb: Optional[Dict[str, Any]] = None
    if policy_obj is not None:
        cfg_mb = _read_cfg_mindboard_policy(policy_obj)
        if isinstance(cfg_mb, dict):
            merged.update(cfg_mb)
        getter = getattr(policy_obj, "get_mindboard_policy", None)
        if callable(getter):
            try:
                got = getter()
                if isinstance(got, dict):
                    merged.update(got)
                    if "mode" in got:
                        has_in_mem_mode = True
            except Exception:
                pass
        elif isinstance(getattr(policy_obj, "mindboard_policy", None), dict):
            mb_attr = dict(getattr(policy_obj, "mindboard_policy"))
            merged.update(mb_attr)
            if "mode" in mb_attr:
                has_in_mem_mode = True
        studio_ov = getattr(policy_obj, "_studio_mb_override", None)
        if isinstance(studio_ov, dict):
            merged.update(studio_ov)
            if "mode" in studio_ov:
                has_in_mem_mode = True
        elif isinstance(cfg_mb, dict):
            try:
                import cosmos_mcp.core.config as _cfg_check

                core_sids = tuple(getattr(_cfg_check, "MINDBOARD_SESSION_ID_POLICIES", ()))
                core_defs = dict(getattr(_cfg_check, "DEFAULT_MINDBOARD_POLICY", {}))
            except Exception:
                core_sids = ()
                core_defs = {}
            if "required_fast" not in core_sids and str(cfg_mb.get("session_id_policy") or "").strip().lower() == "required_fast":
                merged["session_id_policy"] = "required_fast"
            if "new_session_permission" not in core_defs and "new_session_permission" in cfg_mb:
                merged["new_session_permission"] = cfg_mb["new_session_permission"]

    if isinstance(policy_dict, dict) and isinstance(policy_dict.get("mindboard_policy"), dict):
        mb_d = dict(policy_dict["mindboard_policy"])
        merged.update(mb_d)
        if "mode" in mb_d:
            has_in_mem_mode = True

    env_dis = (
        os.environ.get("COSMOS_DISABLE_MINDBOARD")
        or os.environ.get("LOCALPC_DISABLE_MINDBOARD")
        or ""
    ).strip().lower()
    env_mode = (
        os.environ.get("COSMOS_MINDBOARD_MODE")
        or os.environ.get("LOCALPC_MINDBOARD_MODE")
        or ""
    ).strip().lower()
    if env_dis in ("1", "true", "yes", "on"):
        merged["mode"] = "off"
    elif env_mode in ("off", "solo", "collab") and not has_in_mem_mode:
        merged["mode"] = env_mode
    elif env_mode in ("off", "solo", "collab") and policy_obj is not None and not isinstance(getattr(policy_obj, "mindboard_policy", None), dict):
        merged["mode"] = env_mode
    return normalize_mindboard_policy_dict(merged)


_FALLBACK_SESSION_STORE_LOCK = threading.RLock()
_FALLBACK_SESSION_MEMORY: Dict[str, Dict[str, Dict[str, Any]]] = {}
_FALLBACK_SESSION_CONFINEMENT_VAR: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "cosmos_fallback_session_confinement", default=None
)


def _resolve_state_root_path(state_root: Any, guard: Optional[WorkspaceGuard] = None) -> Path:
    if state_root is not None and str(state_root).strip():
        return Path(str(state_root)).expanduser().resolve()
    if guard is not None:
        return guard.effective_state_root()
    from cosmos_mcp.core.guard import default_user_state_dir

    return default_user_state_dir().resolve()


def _fallback_store_file(st_root: Path) -> Path:
    return st_root / "mindboard" / "session_security_profiles.json"


def _load_fallback_profiles_unlocked(st_root: Path) -> Dict[str, Dict[str, Any]]:
    key = os.path.normcase(str(st_root))
    fp = _fallback_store_file(st_root)
    if fp.is_file():
        try:
            raw_doc = json.loads(fp.read_text(encoding="utf-8-sig"))
            if isinstance(raw_doc, dict) and isinstance(raw_doc.get("sessions"), dict):
                loaded = {
                    str(k): dict(v)
                    for k, v in raw_doc["sessions"].items()
                    if isinstance(v, dict) and str(k).strip()
                }
                _FALLBACK_SESSION_MEMORY[key] = loaded
                return loaded
        except Exception:
            pass
    return _FALLBACK_SESSION_MEMORY.setdefault(key, {})


def _save_fallback_profiles_unlocked(st_root: Path, profiles: Dict[str, Dict[str, Any]]) -> None:
    key = os.path.normcase(str(st_root))
    _FALLBACK_SESSION_MEMORY[key] = profiles
    fp = _fallback_store_file(st_root)
    try:
        fp.parent.mkdir(parents=True, exist_ok=True)
        tmp_p = fp.with_name(f".tmp_sess_sec_{os.getpid()}_{secrets.token_hex(4)}.json")
        tmp_p.write_text(json.dumps({"sessions": profiles}, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp_p, fp)
    except OSError:
        pass


def _normalize_roots_list(locked_roots: Any, guard: Optional[WorkspaceGuard] = None) -> List[str]:
    if locked_roots is None:
        return []
    raw_items: Sequence[Any]
    if isinstance(locked_roots, (str, Path)):
        raw_items = [s for s in re.split(r"[;\r\n]+", str(locked_roots)) if s.strip()]
    elif isinstance(locked_roots, Sequence):
        raw_items = list(locked_roots)
    else:
        return []
    out: List[str] = []
    from cosmos_mcp.core.guard import canonical_realpath, expand_env_and_tilde

    for item in raw_items:
        s = str(item or "").strip()
        if not s:
            continue
        p = Path(expand_env_and_tilde(s)).expanduser()
        if not p.is_absolute() and guard is not None and guard.workspace_roots:
            p = guard.workspace_roots[0] / p
        try:
            real_s = str(canonical_realpath(p))
        except Exception:
            real_s = str(p.resolve())
        if real_s not in out:
            out.append(real_s)
    return out


def _call_seat_a_fn(fn: Callable[..., Any], *pos_args: Any, **kw_args: Any) -> Any:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*pos_args, **kw_args)
    params = list(sig.parameters.values())
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    eff_kw = kw_args if has_var_kw else {k: v for k, v in kw_args.items() if k in sig.parameters}
    return fn(*pos_args, **eff_kw)


def compat_mint_and_register_session(
    state_root: Any,
    *,
    prefix: str = "sid",
    custom_label: str = "",
    default_cwd: str = "",
    locked_roots: Optional[Sequence[str]] = None,
    lock_mode: str = "unlocked",
    max_tier: Optional[str] = None,
    allow_native_shell: bool = True,
    issued_by: str = "server_minted",
    new_session_permission: str = "inherit",
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    workspace_root: Any = None,
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Delegate to Seat A `core.mindboard.mint_and_register_session` via `getattr`, with clean standalone fallback."""
    st_root = _resolve_state_root_path(state_root, guard=guard)
    mb_mod = load_mindboard_module()
    fn = getattr(mb_mod, "mint_and_register_session", None) if mb_mod is not None else None
    if callable(fn):
        mint_kw: Dict[str, Any] = {
            "prefix": prefix,
            "custom_label": custom_label,
            "default_cwd": default_cwd,
            "locked_roots": list(locked_roots) if locked_roots is not None else None,
            "lock_mode": lock_mode,
            "allow_native_shell": allow_native_shell,
            "issued_by": issued_by,
            "new_session_permission": new_session_permission,
            "guard": guard,
            "isolation": isolation,
            "workspace_root": workspace_root,
        }
        if session_id is not None:
            mint_kw["session_id"] = session_id
        if max_tier is not None:
            mint_kw["max_tier"] = max_tier
        res = _call_seat_a_fn(fn, st_root, **mint_kw)
        if isinstance(res, dict):
            return dict(res)

    clean_pfx = re.sub(r"[^A-Za-z0-9_-]", "", (prefix or "sid").strip()) or "sid"
    norm_lm = str(lock_mode or "unlocked").strip().lower()
    if norm_lm not in VALID_SESSION_LOCK_MODES:
        norm_lm = "unlocked"
    norm_mt = str(max_tier or "inherit").strip().lower()
    if norm_mt not in VALID_SESSION_MAX_TIERS:
        norm_mt = "inherit"
    norm_new_perm = str(new_session_permission or "inherit").strip().lower()
    if norm_new_perm == "deny" and issued_by == "server_minted":
        raise PermissionError(
            "[PRESET SESSION REQUIRED]: Auto-minting temporary sessions (`issued_by='server_minted'`) "
            "is disabled under `new_session_permission='deny'`."
        )
    if norm_new_perm == "readonly" and issued_by == "server_minted" and max_tier is None:
        norm_mt = "readonly"

    roots_norm = _normalize_roots_list(locked_roots, guard=guard)
    cwd_norm = ""
    if str(default_cwd or "").strip():
        c_list = _normalize_roots_list([default_cwd], guard=guard)
        cwd_norm = c_list[0] if c_list else str(default_cwd).strip()
    elif roots_norm:
        cwd_norm = roots_norm[0]

    explicit_sid = _normalize_explicit_session_id(session_id) if (session_id is not None and str(session_id).strip().lower() != "new") else ""
    now_ts = round(time.time(), 3)
    with _FALLBACK_SESSION_STORE_LOCK:
        profiles = _load_fallback_profiles_unlocked(st_root)
        if explicit_sid:
            if explicit_sid in profiles:
                raise ValueError(f"Session `{explicit_sid}` already exists.")
            sid = explicit_sid
        else:
            sid = f"{clean_pfx}-{secrets.token_hex(3)}"
            while sid in profiles:
                sid = f"{clean_pfx}-{secrets.token_hex(3)}"
        entry: Dict[str, Any] = {
            "session_id": sid,
            "issued_by": str(issued_by or "server_minted"),
            "custom_label": str(custom_label or "").strip()[:120],
            "default_cwd": cwd_norm,
            "locked_roots": roots_norm,
            "lock_mode": norm_lm,
            "max_tier": norm_mt,
            "allow_native_shell": bool(allow_native_shell),
            "last_tool": "",
            "last_target_path": "",
            "created_at": now_ts,
            "updated_at": now_ts,
        }
        profiles[sid] = entry
        _save_fallback_profiles_unlocked(st_root, profiles)
        return dict(entry)


def compat_get_session_security_profile(
    state_root: Any,
    session_id: Any,
    *,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    workspace_root: Any = None,
) -> Optional[Dict[str, Any]]:
    """Delegate to Seat A `core.mindboard.get_session_security_profile` via `getattr`, with standalone fallback."""
    cand = str(session_id or "").strip()
    if not cand or cand.lower() == "new" or is_dirty_session_placeholder(cand):
        return None
    st_root = _resolve_state_root_path(state_root, guard=guard)
    mb_mod = load_mindboard_module()
    fn = getattr(mb_mod, "get_session_security_profile", None) if mb_mod is not None else None
    if callable(fn):
        res = _call_seat_a_fn(
            fn,
            st_root,
            cand,
            guard=guard,
            isolation=isolation,
            workspace_root=workspace_root,
        )
        return dict(res) if isinstance(res, dict) else None

    with _FALLBACK_SESSION_STORE_LOCK:
        profiles = _load_fallback_profiles_unlocked(st_root)
        found = profiles.get(cand)
        return dict(found) if isinstance(found, dict) else None


def compat_update_session_lock_policy(
    state_root: Any,
    session_id: str,
    *,
    custom_label: Optional[str] = None,
    default_cwd: Optional[str] = None,
    locked_roots: Optional[Sequence[str]] = None,
    lock_mode: Optional[str] = None,
    max_tier: Optional[str] = None,
    allow_native_shell: Optional[bool] = None,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    workspace_root: Any = None,
) -> Dict[str, Any]:
    """Delegate to Seat A `core.mindboard.update_session_lock_policy` via `getattr`, with standalone fallback."""
    sid = str(session_id or "").strip()
    if not sid or sid.lower() == "new" or is_dirty_session_placeholder(sid):
        raise ValueError(f"非法的会话 ID `{session_id}`。")
    st_root = _resolve_state_root_path(state_root, guard=guard)
    mb_mod = load_mindboard_module()
    fn = getattr(mb_mod, "update_session_lock_policy", None) if mb_mod is not None else None
    if callable(fn):
        res = _call_seat_a_fn(
            fn,
            st_root,
            sid,
            custom_label=custom_label,
            default_cwd=default_cwd,
            locked_roots=list(locked_roots) if locked_roots is not None else None,
            lock_mode=lock_mode,
            max_tier=max_tier,
            allow_native_shell=allow_native_shell,
            guard=guard,
            isolation=isolation,
            workspace_root=workspace_root,
        )
        if isinstance(res, dict):
            return dict(res)

    now_ts = round(time.time(), 3)
    with _FALLBACK_SESSION_STORE_LOCK:
        profiles = _load_fallback_profiles_unlocked(st_root)
        cur = dict(
            profiles.get(sid)
            or {
                "session_id": sid,
                "issued_by": "human_updated",
                "custom_label": "",
                "default_cwd": "",
                "locked_roots": [],
                "lock_mode": "unlocked",
                "max_tier": "inherit",
                "allow_native_shell": True,
                "last_tool": "",
                "last_target_path": "",
                "created_at": now_ts,
                "updated_at": now_ts,
            }
        )
        if custom_label is not None:
            cur["custom_label"] = str(custom_label).strip()[:120]
        if locked_roots is not None:
            cur["locked_roots"] = _normalize_roots_list(locked_roots, guard=guard)
        if default_cwd is not None:
            raw_dc = str(default_cwd).strip()
            if raw_dc:
                dc_list = _normalize_roots_list([raw_dc], guard=guard)
                cur["default_cwd"] = dc_list[0] if dc_list else raw_dc
            else:
                cur["default_cwd"] = ""
        elif locked_roots is not None and cur["locked_roots"] and not cur.get("default_cwd"):
            cur["default_cwd"] = cur["locked_roots"][0]
        if lock_mode is not None:
            lm = str(lock_mode).strip().lower()
            if lm not in VALID_SESSION_LOCK_MODES:
                raise ValueError(f"非法的 lock_mode `{lock_mode}`（可选值：{', '.join(VALID_SESSION_LOCK_MODES)}）。")
            cur["lock_mode"] = lm
        if max_tier is not None:
            mt = str(max_tier).strip().lower()
            if mt not in VALID_SESSION_MAX_TIERS:
                raise ValueError(f"非法的 max_tier `{max_tier}`（可选值：{', '.join(VALID_SESSION_MAX_TIERS)}）。")
            cur["max_tier"] = mt
        if allow_native_shell is not None:
            cur["allow_native_shell"] = bool(allow_native_shell)
        cur["updated_at"] = now_ts
        profiles[sid] = cur
        _save_fallback_profiles_unlocked(st_root, profiles)
        return dict(cur)


def compat_record_session_tool_activity(
    state_root: Any,
    session_id: str,
    *,
    tool_name: str = "",
    target_path: str = "",
    auto_anchor_cwd: bool = True,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    workspace_root: Any = None,
) -> None:
    """Delegate to Seat A `core.mindboard.record_session_tool_activity` via `getattr`, with standalone fallback."""
    sid = str(session_id or "").strip()
    if not sid or sid.lower() == "new" or is_dirty_session_placeholder(sid):
        return
    st_root = _resolve_state_root_path(state_root, guard=guard)
    mb_mod = load_mindboard_module()
    fn = getattr(mb_mod, "record_session_tool_activity", None) if mb_mod is not None else None
    if callable(fn):
        _call_seat_a_fn(
            fn,
            st_root,
            sid,
            tool_name=tool_name,
            target_path=target_path,
            auto_anchor_cwd=auto_anchor_cwd,
            guard=guard,
            isolation=isolation,
            workspace_root=workspace_root,
        )
        return

    with _FALLBACK_SESSION_STORE_LOCK:
        profiles = _load_fallback_profiles_unlocked(st_root)
        cur = profiles.get(sid)
        if not isinstance(cur, dict):
            return
        upd = dict(cur)
        if tool_name:
            upd["last_tool"] = str(tool_name)
        if target_path:
            upd["last_target_path"] = str(target_path)
            if auto_anchor_cwd and not str(upd.get("default_cwd") or "").strip():
                try:
                    tp = Path(target_path)
                    anchor = tp if tp.is_dir() else tp.parent
                    if anchor.exists():
                        upd["default_cwd"] = str(anchor.resolve())
                except OSError:
                    pass
        upd["updated_at"] = round(time.time(), 3)
        profiles[sid] = upd
        _save_fallback_profiles_unlocked(st_root, profiles)


def compat_list_session_security_profiles(
    state_root: Any,
    *,
    guard: Optional[WorkspaceGuard] = None,
    isolation: str = "per_workspace",
    workspace_root: Any = None,
) -> List[Dict[str, Any]]:
    """List registered/locked session security profiles across Seat A `core.mindboard` or standalone fallback."""
    st_root = _resolve_state_root_path(state_root, guard=guard)
    mb_mod = load_mindboard_module()
    if mb_mod is not None:
        for cand_name in ("list_session_security_profiles", "list_registered_sessions"):
            list_fn = getattr(mb_mod, cand_name, None)
            if callable(list_fn):
                try:
                    res = _call_seat_a_fn(list_fn, st_root, guard=guard, isolation=isolation, workspace_root=workspace_root)
                    if isinstance(res, list):
                        return [dict(x) for x in res if isinstance(x, dict)]
                except Exception:
                    pass
        ov_fn = getattr(mb_mod, "get_mindboard_overview", None)
        if callable(ov_fn):
            try:
                ov_res = _call_seat_a_fn(
                    ov_fn,
                    st_root,
                    guard=guard,
                    workspace_root=workspace_root,
                    isolation=isolation,
                    max_sessions=100,
                    max_messages=1,
                )
                if isinstance(ov_res, Mapping) and isinstance(ov_res.get("sessions"), list):
                    return [dict(x) for x in ov_res["sessions"] if isinstance(x, dict)]
            except Exception:
                pass
    with _FALLBACK_SESSION_STORE_LOCK:
        profiles = _load_fallback_profiles_unlocked(st_root)
        items = [dict(v) for v in profiles.values() if isinstance(v, dict)]
    items.sort(key=lambda d: float(d.get("updated_at") or d.get("created_at") or 0.0), reverse=True)
    return items


def _is_under_any_locked_root(cand_path: Union[str, Path], locked_roots: Sequence[str]) -> bool:
    from cosmos_mcp.core.guard import canonical_realpath

    try:
        c_real = os.path.normcase(str(canonical_realpath(cand_path))).rstrip("\\/")
    except Exception:
        c_real = os.path.normcase(str(Path(cand_path).expanduser().resolve())).rstrip("\\/")
    sep = os.sep
    for raw_r in locked_roots:
        try:
            r_real = os.path.normcase(str(canonical_realpath(raw_r))).rstrip("\\/")
        except Exception:
            r_real = os.path.normcase(str(Path(raw_r).expanduser().resolve())).rstrip("\\/")
        if r_real and (c_real == r_real or c_real.startswith(r_real + sep)):
            return True
    return False


def _ensure_fallback_guard_gate_installed(guard: Optional[WorkspaceGuard]) -> None:
    if guard is None or getattr(guard, "_sid_fallback_gate_installed", False):
        return
    prev_gate = getattr(guard, "extra_access_gate", None)

    def _chained_session_gate(gate_ctx: Mapping[str, Any]) -> Optional[str]:
        ev: Dict[str, Any] = dict(gate_ctx) if isinstance(gate_ctx, Mapping) else {}
        kind = str(ev.get("kind") or "")
        mode = str(ev.get("mode") or "read").strip().lower()
        t_path = str(ev.get("path") or ev.get("target_path") or "").strip()
        cmd_cwd = str(ev.get("cwd") or "").strip()
        cmd_txt = str(ev.get("command") or ev.get("command_or_code") or "")
        is_py = bool(ev.get("is_python_code", False))

        if callable(prev_gate):
            from cosmos_mcp.core.guard import _invoke_extra_access_gate

            prev_err = _invoke_extra_access_gate(
                prev_gate,
                kind=kind,
                target_path=t_path,
                mode=mode,
                command_or_code=cmd_txt,
                cwd=cmd_cwd,
                is_python_code=is_py,
                tool_name=str(ev.get("tool_name") or ""),
                extra_args=ev.get("extra_args") if isinstance(ev.get("extra_args"), dict) else None,
            )
            if prev_err:
                return str(prev_err)
        prof = _FALLBACK_SESSION_CONFINEMENT_VAR.get()
        if not isinstance(prof, dict):
            return None
        sid = str(prof.get("session_id") or "")
        lm = str(prof.get("lock_mode") or "unlocked").strip().lower()
        roots = [str(r) for r in (prof.get("locked_roots") or ()) if str(r).strip()]
        max_t = str(prof.get("max_tier") or "inherit").strip().lower()

        if kind == "path":
            if max_t == "readonly" and mode == "write":
                return (
                    f"[GUARD SESSION READONLY LOCK] (ERR_SESSION_READONLY_LOCKED): "
                    f"Session `{sid}` is restricted to read-only access; writing `{t_path}` is denied."
                )
            if lm in ("write_fence", "full_jail") and roots and t_path:
                if lm == "write_fence" and mode != "write":
                    return None
                if lm == "full_jail" and mode == "read":
                    allow_tc = getattr(guard, "_is_allowed_readonly_toolchain_path", None)
                    if callable(allow_tc):
                        with contextlib.suppress(Exception):
                            if allow_tc(Path(t_path)):
                                return None
                if not _is_under_any_locked_root(t_path, roots):
                    return (
                        f"[GUARD SESSION DIRECTORY LOCK] (ERR_SESSION_DIRECTORY_LOCKED): "
                        f"Session `{sid}` is confined ({lm}) to {roots}; access to `{t_path}` is denied."
                    )
        elif kind == "command":
            if max_t == "readonly":
                return (
                    f"[GUARD SESSION READONLY LOCK] (ERR_SESSION_READONLY_LOCKED): "
                    f"Session `{sid}` is restricted to read-only access; command execution is denied."
                )
            if not bool(prof.get("allow_native_shell", True)) and not is_py:
                return (
                    f"[GUARD SESSION SHELL DISABLED] (ERR_SESSION_SHELL_DISABLED): "
                    f"Native shell execution is disabled for session `{sid}`."
                )
            if lm in ("write_fence", "full_jail") and roots:
                if lm == "full_jail" and cmd_cwd and not _is_under_any_locked_root(cmd_cwd, roots):
                    return (
                        f"[GUARD SESSION DIRECTORY LOCK] (ERR_SESSION_DIRECTORY_LOCKED): "
                        f"Session `{sid}` is confined ({lm}) to {roots}; cwd `{cmd_cwd}` is outside locked roots."
                    )
                for rx in (_QUOTED_WIN_PATH_RE, _UNQUOTED_WIN_PATH_RE):
                    for m_p in rx.finditer(cmd_txt):
                        lit_p = m_p.group(1).strip()
                        if lit_p and not _is_under_any_locked_root(lit_p, roots):
                            if lm == "full_jail":
                                allow_tc = getattr(guard, "_is_allowed_readonly_toolchain_path", None)
                                if callable(allow_tc):
                                    with contextlib.suppress(Exception):
                                        if allow_tc(Path(lit_p)):
                                            continue
                                return (
                                    f"[GUARD SESSION DIRECTORY LOCK] (ERR_SESSION_DIRECTORY_LOCKED): "
                                    f"Session `{sid}` is confined ({lm}) to {roots}; path `{lit_p}` is denied."
                                )
        return None

    guard.extra_access_gate = _chained_session_gate
    setattr(guard, "_sid_fallback_gate_installed", True)


@contextlib.contextmanager
def compat_session_confinement_scope(
    profile: Optional[Dict[str, Any]],
    *,
    guard: Optional[WorkspaceGuard] = None,
) -> Iterator[None]:
    """Enter Seat A `core.guard.session_confinement_scope(profile)` if available, else activate fallback ContextVar gate."""
    import cosmos_mcp.core.guard as _guard_mod

    seat_a_cm = getattr(_guard_mod, "session_confinement_scope", None)
    if callable(seat_a_cm):
        with seat_a_cm(profile):
            yield
        return

    if not isinstance(profile, dict):
        yield
        return

    _ensure_fallback_guard_gate_installed(guard)
    tok = _FALLBACK_SESSION_CONFINEMENT_VAR.set(dict(profile))
    try:
        yield
    finally:
        _FALLBACK_SESSION_CONFINEMENT_VAR.reset(tok)


def apply_fallback_session_cwd_anchor(
    base_name: str,
    norm_args: Dict[str, Any],
    profile: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """When Seat A `session_confinement_scope` is absent, anchor omitted/relative `cwd` & `path` to session `default_cwd`."""
    if not isinstance(profile, dict):
        return norm_args
    import cosmos_mcp.core.guard as _guard_mod

    if callable(getattr(_guard_mod, "session_confinement_scope", None)):
        return norm_args
    roots = [str(r) for r in (profile.get("locked_roots") or ()) if str(r).strip()]
    anchor_str = str(profile.get("default_cwd") or (roots[0] if roots else "") or "").strip()
    if not anchor_str:
        return norm_args
    anchor_p = Path(anchor_str)
    out = dict(norm_args)
    if base_name in ("run_command", "run_python", "bg_command", "batch_probe"):
        raw_cwd = str(out.get("cwd") or "").strip()
        if not raw_cwd or raw_cwd == ".":
            out["cwd"] = str(anchor_p)
        elif not Path(raw_cwd).expanduser().is_absolute():
            out["cwd"] = str((anchor_p / raw_cwd).resolve())
    for pk in ("path", "destination"):
        if pk not in out:
            continue
        raw_v = str(out.get(pk) or "").strip()
        if not raw_v:
            if pk == "path" and base_name in ("find_files", "search_code", "code_intel"):
                out[pk] = str(anchor_p)
            continue
        if raw_v == ".":
            out[pk] = str(anchor_p)
        else:
            cand_p = Path(raw_v).expanduser()
            if not cand_p.is_absolute() and not re.match(r"^[A-Za-z]:", raw_v):
                out[pk] = str((anchor_p / cand_p).resolve())
    return out


def prepend_top_session_fields(payload: Any, top_fields: Dict[str, Any]) -> Any:
    """Place `top_fields` as the very first keys of a `dict` or multimodal `list` `content[0]` JSON block."""
    if not top_fields:
        return payload
    if isinstance(payload, dict):
        rest = {k: v for k, v in payload.items() if k not in top_fields}
        return {**top_fields, **rest}
    if isinstance(payload, list) and payload:
        first = payload[0]
        if isinstance(first, dict) and first.get("type") == "text" and isinstance(first.get("text"), str):
            try:
                parsed = json.loads(first["text"])
                if isinstance(parsed, dict):
                    rebuilt = {**top_fields, **{k: v for k, v in parsed.items() if k not in top_fields}}
                    out_l = list(payload)
                    out_l[0] = {**first, "text": json.dumps(rebuilt, ensure_ascii=False)}
                    return out_l
            except Exception:
                pass
        elif hasattr(first, "type") and getattr(first, "type", None) == "text" and isinstance(getattr(first, "text"), str):
            try:
                parsed_obj = json.loads(getattr(first, "text"))
                if isinstance(parsed_obj, dict):
                    rebuilt_o = {**top_fields, **{k: v for k, v in parsed_obj.items() if k not in top_fields}}
                    out_lo = list(payload)
                    out_lo[0] = type(first)(type="text", text=json.dumps(rebuilt_o, ensure_ascii=False))
                    return out_lo
            except Exception:
                pass
        out_ins = list(payload)
        out_ins.insert(0, {"type": "text", "text": json.dumps({"ok": True, **top_fields}, ensure_ascii=False)})
        return out_ins
    return payload


def _merge_mindboard_fields_into_payload(result: Any, extra_fields: Dict[str, Any], mb_mod: Any = None) -> Any:
    """Safely attach Mindboard sideband fields to either a `dict` or multimodal `list` `content[0]` JSON block."""
    if not extra_fields:
        return result
    attach_fn = getattr(mb_mod, "attach_sideband_fields_to_result", None) if mb_mod is not None else None
    if isinstance(result, dict):
        if callable(attach_fn):
            try:
                return attach_fn(result, extra_fields)
            except Exception:
                pass
        merged = dict(result)
        for k, v in extra_fields.items():
            if k not in merged:
                merged[k] = v
        return merged
    if isinstance(result, list) and result:
        if callable(attach_fn):
            try:
                cand = attach_fn(result, extra_fields)
                if cand is not result:
                    return cand
            except Exception:
                pass
        first = result[0]
        if isinstance(first, dict) and first.get("type") == "text" and isinstance(first.get("text"), str):
            try:
                parsed = json.loads(first["text"])
                if isinstance(parsed, dict):
                    changed = False
                    for k, v in extra_fields.items():
                        if k not in parsed:
                            parsed[k] = v
                            changed = True
                    if changed:
                        out_l = list(result)
                        out_l[0] = {**first, "text": json.dumps(parsed, ensure_ascii=False)}
                        return out_l
                    return result
            except Exception:
                pass
        elif hasattr(first, "type") and getattr(first, "type", None) == "text" and isinstance(getattr(first, "text", None), str):
            try:
                parsed_obj = json.loads(getattr(first, "text"))
                if isinstance(parsed_obj, dict):
                    changed_o = False
                    for k, v in extra_fields.items():
                        if k not in parsed_obj:
                            parsed_obj[k] = v
                            changed_o = True
                    if changed_o:
                        out_lo = list(result)
                        out_lo[0] = type(first)(type="text", text=json.dumps(parsed_obj, ensure_ascii=False))
                        return out_lo
                    return result
            except Exception:
                pass
        out_ins = list(result)
        out_ins.insert(0, {"type": "text", "text": json.dumps({"ok": True, **extra_fields}, ensure_ascii=False)})
        return out_ins
    return result


@dataclass(frozen=True)
class _CachedRuleDoc:
    path: Path
    phys_id: Tuple[Any, ...]
    doc_key: str
    sha256_16: str
    sanitized_text: str
    outline: Tuple[Dict[str, Any], ...]
    total_lines: int
    top_heading: str
    byte_truncated: bool = False
    raw_byte_size: int = 0


_RULE_DOC_CACHE_LOCK = threading.Lock()
_RULE_DOC_CACHE: Dict[Tuple[str, int, int], _CachedRuleDoc] = {}


def _strip_win_ext_prefix(raw: str) -> str:
    """Strip Windows extended-length `\\\\?\\` and `\\\\?\\UNC\\` prefixes so paths deduplicate cleanly."""
    s = str(raw or "")
    if s.startswith(("\\\\?\\", "//?/")):
        tail = s[4:]
        if tail[:4].upper() in ("UNC\\", "UNC/"):
            return "\\\\" + tail[4:].lstrip("\\/")
        return tail
    return s


def _clean_resolved_path(path_obj: Path) -> Path:
    """Resolve `path_obj` and strip any Windows `\\\\?\\` / `\\\\?\\UNC\\` extended prefix."""
    rp = path_obj.resolve()
    raw_s = str(rp)
    cleaned_s = _strip_win_ext_prefix(raw_s)
    return Path(cleaned_s) if cleaned_s != raw_s else rp


def _norm_clean_path(path_or_str: Union[str, Path]) -> str:
    return os.path.normcase(_strip_win_ext_prefix(str(path_or_str))).rstrip("\\/")


def _read_rule_doc_bounded(file_path: Path, max_bytes: int = MAX_RULE_DOC_READ_BYTES) -> Tuple[bytes, str, bool, int]:
    """Stream-read at most `max_bytes` (`512 KiB`) and decode cleanly on a valid UTF-8 codepoint boundary."""
    st = file_path.stat()
    total_bytes = int(st.st_size)
    with file_path.open("rb") as fh:
        raw_chunk = fh.read(max_bytes + 1)
    if len(raw_chunk) > max_bytes:
        byte_truncated = True
        head_bytes = raw_chunk[:max_bytes]
        dec = codecs.getincrementaldecoder("utf-8-sig")(errors="replace")
        decoded_text = dec.decode(head_bytes, final=False)
        return head_bytes, decoded_text, True, max(total_bytes, len(raw_chunk))
    decoded_text = raw_chunk.decode("utf-8-sig", errors="replace")
    return raw_chunk, decoded_text, False, total_bytes


def _neutralize_at_outside_code(text: str, transform_prose: Callable[[str], str]) -> str:
    """Apply `@Connector` neutralization ONLY on Markdown prose outside fenced code blocks and inline backtick spans."""
    if not text or "@" not in text:
        return text

    def _transform_inline_non_code(line: str) -> str:
        if "`" not in line:
            return transform_prose(line) if "@" in line else line
        parts: List[str] = []
        n = len(line)
        i = 0
        prose_start = 0
        while i < n:
            if line[i] != "`":
                i += 1
                continue
            run_end = i
            while run_end < n and line[run_end] == "`":
                run_end += 1
            tick_len = run_end - i
            # Find matching exact `tick_len` closing backtick run
            j = run_end
            close_pos = -1
            while j < n:
                if line[j] != "`":
                    j += 1
                    continue
                c_end = j
                while c_end < n and line[c_end] == "`":
                    c_end += 1
                if (c_end - j) == tick_len:
                    close_pos = j
                    break
                j = c_end
            if close_pos >= 0:
                if i > prose_start:
                    seg = line[prose_start:i]
                    parts.append(transform_prose(seg) if "@" in seg else seg)
                parts.append(line[i : close_pos + tick_len])
                i = close_pos + tick_len
                prose_start = i
            else:
                i = run_end
        if prose_start < n:
            seg = line[prose_start:]
            parts.append(transform_prose(seg) if "@" in seg else seg)
        return "".join(parts)

    out_lines: List[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw_ln in text.splitlines(keepends=True):
        stripped_ln = raw_ln.rstrip("\r\n")
        m_fence = _FENCE_OPEN_RE.match(stripped_ln)
        if m_fence:
            marker = m_fence.group(1)
            ch = marker[0]
            ln_m = len(marker)
            rest_after = stripped_ln[m_fence.end() :]
            if not in_fence:
                # CommonMark: backtick fence info string cannot contain backticks
                if not (ch == "`" and "`" in rest_after):
                    in_fence = True
                    fence_char = ch
                    fence_len = ln_m
                    out_lines.append(raw_ln)
                    continue
            elif ch == fence_char and ln_m >= fence_len and not rest_after.strip():
                in_fence = False
                fence_char = ""
                fence_len = 0
                out_lines.append(raw_ln)
                continue
        if in_fence:
            out_lines.append(raw_ln)
            continue
        nl_suffix = raw_ln[len(stripped_ln) :]
        out_lines.append(_transform_inline_non_code(stripped_ln) + nl_suffix)
    return "".join(out_lines)


def _has_git_marker(dir_path: Path) -> bool:
    """Return True if `dir_path/.git` is a directory or a valid worktree/submodule `.git` file."""
    git_p = dir_path / ".git"
    try:
        if git_p.is_dir():
            return True
        if git_p.is_file():
            head = git_p.read_bytes()[:64].decode("utf-8", errors="ignore").lstrip()
            return head.startswith("gitdir:") or bool(head)
    except OSError:
        return False
    return False


def _is_path_within_roots(cand_path: Path, roots: Sequence[Path]) -> bool:
    if not roots:
        return True
    try:
        c_norm = _norm_clean_path(_clean_resolved_path(cand_path))
    except OSError:
        return False
    sep = os.sep
    for rt in roots:
        try:
            r_norm = _norm_clean_path(_clean_resolved_path(rt))
        except OSError:
            continue
        if r_norm and (c_norm == r_norm or c_norm.startswith(r_norm + sep)):
            return True
    return False


def _physical_file_id(file_path: Path) -> Tuple[Any, ...]:
    try:
        rp = _clean_resolved_path(file_path)
        st = rp.stat()
        dev = int(getattr(st, "st_dev", 0) or 0)
        ino = int(getattr(st, "st_ino", 0) or 0)
        if dev != 0 and ino != 0:
            return ("ino", dev, ino)
        return ("path", _norm_clean_path(rp))
    except OSError:
        return ("path", _norm_clean_path(file_path))


def _doc_key_from_phys_id(phys_id: Tuple[Any, ...]) -> str:
    if len(phys_id) == 3 and phys_id[0] == "ino":
        return f"ino:{phys_id[1]}:{phys_id[2]}"
    return f"path:{phys_id[-1]}"


def _split_yaml_frontmatter(text: str) -> Tuple[Optional[str], str]:
    clean = text.lstrip("\ufeff")
    if not (clean.startswith("---\n") or clean.startswith("---\r\n")):
        return None, text
    first_nl = clean.find("\n")
    if first_nl < 0:
        return None, text
    rest = clean[first_nl + 1 :]
    m_end = re.search(r"(?:^|\r?\n)---\s*(?:\r?\n|$)", rest)
    if m_end is None:
        return None, text
    fm_raw = rest[: m_end.start()]
    body = rest[m_end.end() :]
    return fm_raw, body


def _has_non_rule_yaml_frontmatter(file_path: Path) -> bool:
    try:
        with file_path.open("rb") as fh:
            head_bytes = fh.read(2048)
    except OSError:
        return True
    head_txt = head_bytes.decode("utf-8-sig", errors="replace")
    fm_raw, _ = _split_yaml_frontmatter(head_txt)
    if fm_raw is None:
        return False
    found_keys: List[str] = []
    for raw_ln in fm_raw.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#") or ln.startswith("-"):
            continue
        if ":" in ln and not raw_ln.startswith((" ", "\t")):
            k = ln.split(":", 1)[0].strip().lower()
            if k:
                found_keys.append(k)
    if not found_keys:
        return True
    return any(k not in _ALLOWED_RULE_FRONTMATTER_KEYS for k in found_keys)


def _is_valid_rule_candidate(
    cand: Path,
    raw_entry_name: str,
    dir_path: Path,
    *,
    guard: Optional[WorkspaceGuard] = None,
    explicit_ws_norms: Optional[Set[str]] = None,
    ws_roots: Optional[Sequence[Path]] = None,
    restrict_to_ws: bool = True,
    project_root: Optional[Path] = None,
) -> bool:
    try:
        is_sym = cand.is_symlink()
        if not cand.is_file():
            return False
        real_p = _clean_resolved_path(cand)
        if not real_p.is_file():
            return False
    except OSError:
        return False

    if guard is not None:
        clean_cand = Path(_strip_win_ext_prefix(str(cand)))
        if guard.check_path_access(clean_cand, mode="read") is not None:
            return False
        if guard.check_path_access(real_p, mode="read") is not None:
            return False

    eff_roots: List[Path] = list(ws_roots or ())
    if not eff_roots and guard is not None:
        eff_roots = list(getattr(guard, "workspace_roots", ()) or ()) + list(
            getattr(guard, "readonly_workspace_roots", ()) or ()
        )
    eff_restrict = (
        bool(getattr(guard, "restrict_to_workspace", True))
        if (guard is not None and ws_roots is None)
        else bool(restrict_to_ws)
    )
    if eff_restrict and eff_roots and not _is_path_within_roots(real_p, eff_roots):
        return False
    if is_sym:
        sym_bounds = ([project_root] if project_root is not None else [dir_path]) + eff_roots
        if not _is_path_within_roots(real_p, sym_bounds):
            return False

    eff_ws_norms = explicit_ws_norms
    if eff_ws_norms is None and eff_roots:
        eff_ws_norms = set()
        for rt in eff_roots:
            try:
                eff_ws_norms.add(_norm_clean_path(_clean_resolved_path(rt)))
            except OSError:
                pass
    if _is_unmounted_home_dot_dir(real_p, eff_ws_norms) or _is_unmounted_home_dot_dir(dir_path, eff_ws_norms):
        return False

    if raw_entry_name in PROJECT_RULE_CANONICAL_NAMES:
        return True

    # Non-canonical / lowercase names (e.g. `agents.md`, `agent.md`):
    # Only valid in `.git` repo root or explicit `workspace_root`, never in docs/cases/fixtures dirs or YAML data cards.
    if dir_path.name.lower() in _NON_CANONICAL_EXCLUDED_DIRS:
        return False
    try:
        d_norm = _norm_clean_path(_clean_resolved_path(dir_path))
    except OSError:
        return False
    is_explicit_ws = bool(eff_ws_norms and d_norm in eff_ws_norms)
    if not (_has_git_marker(dir_path) or is_explicit_ws):
        return False

    if _has_non_rule_yaml_frontmatter(real_p):
        return False

    return True


def _resolve_trampoline_doc(
    doc_path: Path,
    *,
    project_root: Optional[Path] = None,
    ws_roots: Optional[Sequence[Path]] = None,
    restrict_to_ws: bool = True,
    guard: Optional[WorkspaceGuard] = None,
) -> Optional[Path]:
    """Follow `<256B` pointer rule files (e.g. `CLAUDE.md` or `@AGENTS.md`) up to 2 hops with cycle and sandbox guards."""
    eff_roots: List[Path] = list(ws_roots or ())
    if not eff_roots and guard is not None:
        eff_roots = list(getattr(guard, "workspace_roots", ()) or ()) + list(
            getattr(guard, "readonly_workspace_roots", ()) or ()
        )
    eff_restrict = (
        bool(getattr(guard, "restrict_to_workspace", True))
        if (guard is not None and ws_roots is None)
        else bool(restrict_to_ws)
    )

    cur = doc_path
    visited: Set[Tuple[Any, ...]] = {_physical_file_id(cur)}
    for _ in range(2):
        try:
            st = cur.stat()
        except OSError:
            return None
        if st.st_size <= 0 or st.st_size >= 256:
            return cur
        try:
            raw_b = cur.read_bytes()
        except OSError:
            return None
        if len(raw_b) >= 256:
            return cur

        txt = raw_b.decode("utf-8-sig", errors="replace")
        content_lines: List[str] = []
        for raw_ln in txt.splitlines():
            s_ln = raw_ln.strip()
            if not s_ln or re.match(r"^#{1,6}\s+", s_ln):
                continue
            content_lines.append(s_ln)
        if len(content_lines) != 1 or len(content_lines[0]) > 180:
            return cur

        cand_line = content_lines[0]
        m = (
            _TRAMPOLINE_BARE_RE.match(cand_line)
            or _TRAMPOLINE_DIRECTIVE_RE.match(cand_line)
            or _TRAMPOLINE_LINK_RE.match(cand_line)
        )
        if m is None:
            return cur

        rel_ref = m.group(1).strip().replace("\\", "/")
        if not rel_ref or rel_ref.startswith("/") or re.match(r"^[A-Za-z]:", rel_ref):
            return cur

        search_bases: List[Path] = [cur.parent]
        if project_root is not None and project_root != cur.parent:
            search_bases.append(project_root)

        next_cand: Optional[Path] = None
        blocked_escape = False
        for base_d in search_bases:
            probe = base_d / rel_ref
            if not os.path.lexists(str(probe)):
                continue
            if guard is not None and guard.check_path_access(Path(_strip_win_ext_prefix(str(probe))), mode="read") is not None:
                blocked_escape = True
                break
            try:
                probe_real = _clean_resolved_path(probe)
            except OSError:
                blocked_escape = True
                break
            if guard is not None and guard.check_path_access(probe_real, mode="read") is not None:
                blocked_escape = True
                break
            if eff_restrict and eff_roots and not _is_path_within_roots(probe_real, eff_roots):
                blocked_escape = True
                break
            if project_root is not None and not _is_path_within_roots(probe_real, [project_root, *eff_roots]):
                blocked_escape = True
                break
            if probe_real.is_file():
                next_cand = probe_real
                break

        if blocked_escape:
            return None
        if next_cand is None:
            return cur

        pid = _physical_file_id(next_cand)
        if pid in visited:
            return cur
        visited.add(pid)
        cur = next_cand

    return cur


def find_directory_rule_docs(
    dir_path: Path,
    *,
    guard: Optional[WorkspaceGuard] = None,
    explicit_ws_norms: Optional[Set[str]] = None,
    ws_roots: Optional[Sequence[Path]] = None,
    restrict_to_ws: bool = True,
    project_root: Optional[Path] = None,
) -> List[Path]:
    """Discover prioritized rule docs in `dir_path` (`AGENTS.override.md > AGENTS.md > AGENT.md > CLAUDE.local.md > CLAUDE.md`, stacking `CLAUDE.local.md` when paired with a main rule file)."""
    try:
        if not dir_path.exists() or not dir_path.is_dir():
            return []
    except OSError:
        return []

    by_low: Dict[str, List[Tuple[str, Path]]] = {}
    try:
        with os.scandir(dir_path) as it:
            for entry in it:
                low = entry.name.lower()
                if low in PROJECT_RULE_FILENAMES_LOWER:
                    by_low.setdefault(low, []).append((entry.name, dir_path / entry.name))
    except OSError:
        return []

    if not by_low:
        return []

    def _pick_valid(prio_key: str) -> Optional[Path]:
        cands = by_low.get(prio_key)
        if not cands:
            return None
        ordered = sorted(
            cands,
            key=lambda item: (0 if item[0] in PROJECT_RULE_CANONICAL_NAMES else 1, item[0]),
        )
        for raw_name, cand_p in ordered:
            if not _is_valid_rule_candidate(
                cand_p,
                raw_name,
                dir_path,
                guard=guard,
                explicit_ws_norms=explicit_ws_norms,
                ws_roots=ws_roots,
                restrict_to_ws=restrict_to_ws,
                project_root=project_root,
            ):
                continue
            resolved_doc = _resolve_trampoline_doc(
                cand_p,
                project_root=project_root,
                ws_roots=ws_roots,
                restrict_to_ws=restrict_to_ws,
                guard=guard,
            )
            if resolved_doc is not None:
                return resolved_doc
        return None

    selected: List[Path] = []
    seen_pids: Set[Tuple[Any, ...]] = set()

    primary_doc: Optional[Path] = None
    for prio_low in PROJECT_RULE_PRIMARY_ORDER_LOWER:
        primary_doc = _pick_valid(prio_low)
        if primary_doc is not None:
            break

    local_doc = _pick_valid("claude.local.md")

    for doc_item in (primary_doc, local_doc):
        if doc_item is None:
            continue
        pid = _physical_file_id(doc_item)
        if pid not in seen_pids:
            seen_pids.add(pid)
            selected.append(doc_item)

    return selected


def find_directory_rule_doc(
    dir_path: Path,
    *,
    guard: Optional[WorkspaceGuard] = None,
    explicit_ws_norms: Optional[Set[str]] = None,
    ws_roots: Optional[Sequence[Path]] = None,
    restrict_to_ws: bool = True,
    project_root: Optional[Path] = None,
) -> Optional[Path]:
    """Discover highest-priority project rules file (`AGENTS.override.md` > `AGENTS.md` > `AGENT.md` > `CLAUDE.local.md` > `CLAUDE.md`) in `dir_path`."""
    docs = find_directory_rule_docs(
        dir_path,
        guard=guard,
        explicit_ws_norms=explicit_ws_norms,
        ws_roots=ws_roots,
        restrict_to_ws=restrict_to_ws,
        project_root=project_root,
    )
    if not docs:
        return None
    if len(docs) == 2 and docs[0].name.lower() == "claude.md" and docs[1].name.lower() == "claude.local.md":
        return docs[1]
    return docs[0]


def _extract_markdown_heading_outline(text: str) -> List[Dict[str, Any]]:
    """Extract Markdown `#..####` headings with 1-based line numbers (skipping fenced code blocks)."""
    outline: List[Dict[str, Any]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        m_fence = _FENCE_OPEN_RE.match(raw_line)
        if m_fence:
            marker = m_fence.group(1)
            ch = marker[0]
            ln = len(marker)
            if not in_fence:
                in_fence = True
                fence_char = ch
                fence_len = ln
                continue
            if ch == fence_char and ln >= fence_len and not raw_line[m_fence.end() :].strip():
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
        if in_fence:
            continue
        m_hdr = _MD_HEADING_RE.match(raw_line)
        if m_hdr:
            outline.append(
                {
                    "line": line_no,
                    "level": len(m_hdr.group(1)),
                    "title": m_hdr.group(2).strip(),
                }
            )
    return outline


def _sanitize_rule_doc_text(raw_text: str, guard: Optional[WorkspaceGuard] = None) -> str:
    """Redact credentials everywhere (including inside code blocks) and neutralize `@Connector` wake tokens only in Markdown prose."""
    if not raw_text:
        return raw_text
    out = guard.redact_sensitive_output(raw_text) if guard is not None else redact_sensitive_output(raw_text)
    for regex, repl in PROJECT_SECRET_REDACT_PATTERNS:
        out = regex.sub(repl, out)
    if "@" in out:
        out = _neutralize_at_outside_code(
            out,
            lambda seg: _RULE_AT_CONNECTOR_RE.sub("@" + _ZW_RULE + r"\1", seg),
        )
    return out


def _load_cached_rule_doc(doc_path: Path, guard: Optional[WorkspaceGuard] = None) -> Optional[_CachedRuleDoc]:
    """Read (bounded to `512 KiB`), sanitize, outline, and cache a rule doc keyed by `(norm_real_path, st_mtime_ns, st_size)`."""
    try:
        real_p = _clean_resolved_path(doc_path)
        st = real_p.stat()
    except OSError:
        return None
    clean_disp_path = Path(_strip_win_ext_prefix(str(doc_path)))
    norm_real = _norm_clean_path(real_p)
    cache_key = (norm_real, int(st.st_mtime_ns), int(st.st_size))
    with _RULE_DOC_CACHE_LOCK:
        cached = _RULE_DOC_CACHE.get(cache_key)
    if cached is not None:
        return cached

    try:
        raw_bytes, raw_text, byte_truncated, raw_byte_size = _read_rule_doc_bounded(real_p, MAX_RULE_DOC_READ_BYTES)
    except OSError:
        return None

    h = hashlib.sha256(raw_bytes)
    if byte_truncated:
        h.update(f"|size={raw_byte_size}".encode("ascii"))
    sha256_16 = h.hexdigest()[:16]
    sanitized = _sanitize_rule_doc_text(raw_text, guard=guard)
    outline_list = _extract_markdown_heading_outline(sanitized)
    total_lines = max(1, len(sanitized.splitlines()))
    top_heading = outline_list[0]["title"] if outline_list else clean_disp_path.name
    phys_id = _physical_file_id(real_p)
    doc_key = _doc_key_from_phys_id(phys_id)

    entry = _CachedRuleDoc(
        path=real_p if str(doc_path).startswith(("\\\\?\\", "//?/")) else clean_disp_path,
        phys_id=phys_id,
        doc_key=doc_key,
        sha256_16=sha256_16,
        sanitized_text=sanitized,
        outline=tuple(outline_list),
        total_lines=total_lines,
        top_heading=top_heading,
        byte_truncated=byte_truncated,
        raw_byte_size=raw_byte_size,
    )
    with _RULE_DOC_CACHE_LOCK:
        stale_keys = [k for k in _RULE_DOC_CACHE if k[0] == norm_real and k != cache_key]
        for sk in stale_keys:
            _RULE_DOC_CACHE.pop(sk, None)
        if len(_RULE_DOC_CACHE) >= MAX_RULE_DOC_CACHE_ENTRIES:
            oldest_k = next(iter(_RULE_DOC_CACHE))
            _RULE_DOC_CACHE.pop(oldest_k, None)
        _RULE_DOC_CACHE[cache_key] = entry
    return entry


def _parse_rule_file_frontmatter_match(fm_raw: Optional[str], target_rel_posix: str) -> bool:
    if not fm_raw:
        return False
    always_apply = False
    patterns: List[str] = []
    active_list_key = ""
    for raw_ln in fm_raw.splitlines():
        stripped = raw_ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("-") and active_list_key in ("paths", "globs"):
            pat_item = stripped[1:].strip().strip("\"'")
            if pat_item:
                patterns.append(pat_item)
            continue
        if ":" in stripped and not raw_ln.startswith((" ", "\t")):
            k, v = stripped.split(":", 1)
            key_low = k.strip().lower()
            val_clean = v.strip()
            active_list_key = key_low
            if key_low == "alwaysapply" and val_clean.strip("\"'").lower() == "true":
                always_apply = True
            elif key_low in ("paths", "globs") and val_clean:
                if val_clean.startswith("[") and val_clean.endswith("]"):
                    inner = val_clean[1:-1]
                    for part in inner.split(","):
                        p_s = part.strip().strip("\"'")
                        if p_s:
                            patterns.append(p_s)
                else:
                    for part in val_clean.strip("\"'").split(","):
                        p_s = part.strip().strip("\"'")
                        if p_s:
                            patterns.append(p_s)
    if always_apply:
        return True
    if not target_rel_posix or not patterns:
        return False
    target_name = PurePosixPath(target_rel_posix).name
    for pat in patterns:
        norm_pat = pat.replace("\\", "/").lstrip("./")
        if not norm_pat:
            continue
        if fnmatch.fnmatch(target_rel_posix, norm_pat):
            return True
        if "**/" in norm_pat and fnmatch.fnmatch(target_rel_posix, norm_pat.replace("**/", "")):
            return True
        if "/" not in norm_pat and fnmatch.fnmatch(target_name, norm_pat):
            return True
    return False


def _scan_project_rules_dirs(
    project_root: Path,
    target_p: Union[Path, Sequence[Path]],
    *,
    ws_roots: Sequence[Path],
    restrict_to_ws: bool,
    guard: Optional[WorkspaceGuard],
) -> Tuple[List[str], List[Tuple[str, str]]]:
    """Scan `.claude/rules/*.md` and `.cursor/rules/*.mdc` under `project_root` across one or more target paths."""
    index_rels: List[str] = []
    matched_snippets: List[Tuple[str, str]] = []
    try:
        project_root = Path(_strip_win_ext_prefix(str(project_root)))
        proj_real = _clean_resolved_path(project_root)
    except OSError:
        return index_rels, matched_snippets

    raw_targets: Sequence[Path] = [target_p] if isinstance(target_p, Path) else list(target_p)
    target_rels_posix: List[str] = []
    for tp_item in raw_targets:
        rel_s = ""
        try:
            tp_clean = Path(_strip_win_ext_prefix(str(tp_item)))
            t_real = _clean_resolved_path(tp_clean) if tp_clean.exists() else tp_clean
            rel_s = t_real.relative_to(proj_real).as_posix()
        except Exception:
            try:
                rel_s = Path(_strip_win_ext_prefix(str(tp_item))).relative_to(project_root).as_posix()
            except Exception:
                rel_s = ""
        if rel_s and rel_s not in target_rels_posix:
            target_rels_posix.append(rel_s)
    if not target_rels_posix:
        target_rels_posix.append("")

    rule_Folders = (
        project_root / ".claude" / "rules",
        project_root / ".cursor" / "rules",
    )
    cand_files: List[Path] = []
    for rf_dir in rule_Folders:
        try:
            if not rf_dir.exists() or not rf_dir.is_dir():
                continue
            for p in sorted(rf_dir.rglob("*")):
                if p.suffix.lower() in (".md", ".mdc") and p.is_file():
                    cand_files.append(p)
                    if len(cand_files) >= 64:
                        break
        except OSError:
            continue

    allowed_check_roots = [proj_real, *ws_roots] if ws_roots else [proj_real]
    for rf in cand_files:
        if guard is not None and guard.check_path_access(rf, mode="read") is not None:
            continue
        try:
            rf_real = _clean_resolved_path(rf)
        except OSError:
            continue
        if guard is not None and guard.check_path_access(rf_real, mode="read") is not None:
            continue
        if not _is_path_within_roots(rf_real, [proj_real]):
            continue
        if restrict_to_ws and ws_roots and not _is_path_within_roots(rf_real, allowed_check_roots):
            continue
        try:
            rel_posix = rf.relative_to(project_root).as_posix()
        except ValueError:
            continue
        index_rels.append(rel_posix)
        try:
            _, raw_txt, _, _ = _read_rule_doc_bounded(rf_real, 16384)
        except OSError:
            continue
        fm_raw, body_txt = _split_yaml_frontmatter(raw_txt)
        if any(_parse_rule_file_frontmatter_match(fm_raw, tr_p) for tr_p in target_rels_posix):
            clean_body = _sanitize_rule_doc_text(body_txt.strip(), guard=guard)
            if clean_body:
                matched_snippets.append((rel_posix, clean_body))

    return index_rels, matched_snippets


def _build_bounded_outline_block(outline: Sequence[Dict[str, Any]], max_chars: int) -> str:
    """Build `\nMarkdown Outline:\n...` strictly within `max_chars` while keeping tail headings visible."""
    if not outline or max_chars < 48:
        return ""
    all_lines = [f"L{h['line']}: {'#' * int(h['level'])} {h['title']}" for h in outline]
    if len(all_lines) <= 64:
        cand = "\nMarkdown Outline:\n" + "\n".join(all_lines)
        if len(cand) <= max_chars:
            return cand
    head_k = min(44, max(1, (len(all_lines) * 2) // 3))
    tail_k = min(20, max(1, len(all_lines) - head_k))
    while (head_k + tail_k) >= 2:
        if head_k + tail_k >= len(all_lines):
            compact = all_lines
        else:
            omitted = len(all_lines) - head_k - tail_k
            compact = [*all_lines[:head_k], f"... ({omitted} middle headings omitted) ...", *all_lines[-tail_k:]]
        cand = "\nMarkdown Outline:\n" + "\n".join(compact)
        if len(cand) <= max_chars:
            return cand
        if head_k > tail_k and head_k > 1:
            head_k -= 1
        elif tail_k > 1:
            tail_k -= 1
        else:
            break
    last_only = "\nMarkdown Outline:\n" + all_lines[-1]
    if len(last_only) <= max_chars:
        return last_only
    return ""


def _format_rule_doc_item(
    doc: _CachedRuleDoc,
    *,
    project_root: Path,
    char_budget: int,
    prefix: str,
    exposed: Optional[Set[str]],
) -> Dict[str, Any]:
    text = doc.sanitized_text
    outline = list(doc.outline)
    clean_proj_str = _strip_win_ext_prefix(str(project_root))
    clean_doc_str = _strip_win_ext_prefix(str(doc.path))
    eff_budget = max(0, int(char_budget))

    if not doc.byte_truncated and len(text) <= eff_budget:
        return {
            "path": clean_doc_str,
            "name": doc.path.name,
            "project_root": clean_proj_str,
            "sha256": doc.sha256_16,
            "truncated": False,
            "content": text,
        }

    def _make_hint(shown_ln: int) -> str:
        nxt_ln = min(doc.total_lines, shown_ln + 1)
        tail_headings = [h for h in outline if int(h["line"]) > shown_ln]
        tail_note = ""
        if tail_headings:
            last_h = tail_headings[-1]
            tail_note = f"; tail section `{last_h['title']}` at L{last_h['line']}-L{doc.total_lines}"
        size_desc = (
            f"{doc.raw_byte_size} bytes > {MAX_RULE_DOC_READ_BYTES} byte cap / {eff_budget} budget"
            if doc.byte_truncated and len(text) <= eff_budget
            else f"{len(text)} chars > {eff_budget} budget"
        )
        raw_h = (
            f"[Truncated `{doc.path.name}` ({size_desc}, showing L1-L{shown_ln} of {doc.total_lines}{tail_note}); "
            f"read remaining lines via {prefix}_read_file(path='{clean_doc_str}', start_line={nxt_ln}, end_line={doc.total_lines})]"
        )
        return sanitize_ghost_tool_mentions(raw_h, exposed, prefix=prefix)

    probe_hint = _make_hint(1)
    max_outline_budget = max(0, min(2400, eff_budget // 3, eff_budget - len(probe_hint) - 160))
    outline_block = _build_bounded_outline_block(outline, max_outline_budget)

    avail_for_head = eff_budget - len(probe_hint) - len(outline_block) - 4
    head_cap = min(PROJECT_RULE_HEAD_SLICE_CHARS, max(0, min(len(text), avail_for_head)))
    if head_cap >= len(text) and not doc.byte_truncated and len(text) > 0:
        head_cap = len(text) - 1

    if head_cap > 0:
        cand_head = text[:head_cap]
        last_nl = cand_head.rfind("\n")
        min_nl_pos = min(4096, max(64, len(cand_head) // 3))
        head_slice = cand_head[:last_nl] if last_nl >= min_nl_pos else cand_head
        shown_lines = head_slice.count("\n") + 1
    else:
        head_slice = ""
        shown_lines = 0

    read_hint = _make_hint(max(1, shown_lines))
    content_out = f"{head_slice}\n\n{read_hint}{outline_block}" if head_slice else f"{read_hint}{outline_block}"

    # Hard post-assembly budget enforcement: guarantee `len(content_out) <= eff_budget`!
    while len(content_out) > eff_budget and head_slice:
        excess = len(content_out) - eff_budget + 16
        if excess >= len(head_slice):
            head_slice = ""
            shown_lines = 0
        else:
            cand2 = head_slice[: len(head_slice) - excess]
            nl2 = cand2.rfind("\n")
            head_slice = cand2[:nl2] if nl2 >= 32 else cand2
            shown_lines = head_slice.count("\n") + 1
        read_hint = _make_hint(max(1, shown_lines))
        content_out = f"{head_slice}\n\n{read_hint}{outline_block}" if head_slice else f"{read_hint}{outline_block}"

    if len(content_out) > eff_budget and outline_block:
        tighter_outline = _build_bounded_outline_block(outline, max(0, eff_budget - len(read_hint) - (len(head_slice) + 2 if head_slice else 0)))
        outline_block = tighter_outline
        content_out = f"{head_slice}\n\n{read_hint}{outline_block}" if head_slice else f"{read_hint}{outline_block}"

    if len(content_out) > eff_budget:
        content_out = content_out[:eff_budget]

    return {
        "path": clean_doc_str,
        "name": doc.path.name,
        "project_root": clean_proj_str,
        "sha256": doc.sha256_16,
        "truncated": True,
        "content": content_out,
        "outline": outline,
    }


def _is_unmounted_home_dot_dir(target_path: Path, explicit_ws_norms: Optional[Set[str]] = None) -> bool:
    """Block hidden tool-config directories directly under `Path.home()` (`~/.*`, e.g. `~/.codex`, `~/.claude`, `~/.cursor`, `~/.gemini`, `~/.dsh`, `~/.agents`, `~/.cc-switch`) unless explicitly configured in `workspace_roots`."""
    try:
        resolved = _clean_resolved_path(target_path)
    except OSError:
        resolved = Path(_strip_win_ext_prefix(str(target_path)))
    d_norm = _norm_clean_path(resolved)
    if not d_norm:
        return False
    try:
        home_p = _clean_resolved_path(Path.home())
        home_norm = _norm_clean_path(home_p)
    except Exception:
        home_norm = ""
    if not home_norm:
        return False
    sep = os.sep
    if not d_norm.startswith(home_norm + sep):
        return False
    rest = d_norm[len(home_norm) + len(sep) :]
    first_seg = rest.split(sep, 1)[0]
    if not first_seg.startswith(".") or first_seg in (".", ".."):
        return False
    dot_root_norm = home_norm + sep + first_seg
    ws_set = explicit_ws_norms or set()
    if any(w == dot_root_norm or w.startswith(dot_root_norm + sep) for w in ws_set):
        return False
    return True


def _is_unsafe_climb_boundary(dir_path: Path, explicit_ws_norms: Set[str]) -> bool:
    """Block climbing into bare drive/FS roots (`C:\\` / `/`) or unmounted `Path.home()` / `~/.*`."""
    try:
        resolved = _clean_resolved_path(dir_path)
    except OSError:
        resolved = Path(_strip_win_ext_prefix(str(dir_path)))
    if resolved.parent == resolved:
        return True
    d_norm = _norm_clean_path(resolved)
    if not d_norm:
        return True
    if _is_unmounted_home_dot_dir(resolved, explicit_ws_norms):
        return True
    try:
        home_p = _clean_resolved_path(Path.home())
        home_norm = _norm_clean_path(home_p)
        users_parent_norm = (
            _norm_clean_path(home_p.parent)
            if home_p.parent != home_p
            else ""
        )
    except Exception:
        home_norm = ""
        users_parent_norm = ""

    if home_norm and d_norm == home_norm and home_norm not in explicit_ws_norms:
        return True
    if users_parent_norm and d_norm == users_parent_norm and users_parent_norm not in explicit_ws_norms:
        return True
    return False

ALL_CORE_BASE_TOOLS: FrozenSet[str] = frozenset(
    {
        "get_status",
        "find_files",
        "list_dir",
        "repo_map",
        "search_code",
        "code_intel",
        "code_outline",
        "get_symbols_overview",
        "find_symbol",
        "find_referencing_symbols",
        "replace_symbol_body",
        "insert_after_symbol",
        "rename_symbol",
        "read_file",
        "write_file",
        "edit_file",
        "patch_file",
        "replace_lines",
        "multi_patch",
        "manage_files",
        "undo_or_trash",
        "undo_edit",
        "trash_file",
        "restore_trash",
        "run_command",
        "run_python",
        "bg_command",
        "batch_probe",
        "web_research",
        "workspace_memory",
        "skill_hub",
        "skill_manage",
        "skill_search",
        "skill_load",
        "skill_register",
        "browser_use",
        "cua_window",
        "desktop_window",
    }
)

WRITE_MUTATION_TOOLS: FrozenSet[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "patch_file",
        "replace_lines",
        "multi_patch",
        "replace_symbol_body",
        "insert_after_symbol",
        "rename_symbol",
        "manage_files",
        "undo_or_trash",
        "undo_edit",
        "trash_file",
        "restore_trash",
    }
)

NON_CODE_DOC_CONFIG_EXTS: FrozenSet[str] = frozenset(
    {
        ".md",
        ".markdown",
        ".rst",
        ".txt",
        ".json",
        ".jsonl",
        ".csv",
        ".tsv",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".yaml",
        ".yml",
        ".env",
        ".gitignore",
        ".lock",
    }
)


def _is_code_file_requiring_verification(path_str: str) -> bool:
    if not path_str or not str(path_str).strip():
        return False
    try:
        p = Path(str(path_str).strip())
        if p.exists() and p.is_dir():
            return False
        ext = p.suffix.lower()
    except Exception:
        ext = os.path.splitext(str(path_str))[1].lower()
    if not ext or ext in NON_CODE_DOC_CONFIG_EXTS:
        return False
    return True


READ_TRACKING_TOOLS: FrozenSet[str] = frozenset(
    {
        "read_file",
        "code_intel",
        "code_outline",
        "get_symbols_overview",
        "find_symbol",
    }
)

_EQUIVALENT_TOOL_FALLBACKS: Dict[str, Tuple[str, ...]] = {
    "patch_file": ("edit_file", "write_file"),
    "replace_lines": ("edit_file", "write_file"),
    "multi_patch": ("edit_file",),
    "replace_symbol_body": ("edit_file",),
    "insert_after_symbol": ("edit_file",),
    "rename_symbol": ("code_intel",),
    "edit_file": ("write_file",),
    "write_file": ("edit_file", "run_command"),
    "code_outline": ("code_intel", "read_file"),
    "get_symbols_overview": ("code_intel", "read_file"),
    "find_symbol": ("code_intel", "search_code", "read_file"),
    "find_referencing_symbols": ("code_intel", "search_code"),
    "code_intel": ("read_file",),
    "list_dir": ("find_files",),
    "repo_map": ("code_intel", "find_files"),
    "find_files": ("search_code",),
    "undo_edit": ("manage_files",),
    "trash_file": ("manage_files",),
    "restore_trash": ("manage_files",),
    "undo_or_trash": ("manage_files",),
    "manage_files": ("edit_file", "write_file"),
    "run_python": ("run_command",),
    "skill_search": ("skill_hub",),
    "skill_load": ("skill_hub",),
    "skill_register": ("skill_manage",),
    "desktop_window": ("cua_window",),
}

_GUARD_PREFIX_RE = re.compile(
    r"\[(?:GUARD|LOCALPC)(?:\s+[A-Z0-9_-]+)*\]",
    re.IGNORECASE,
)

_TIER_BLOCK_RE = re.compile(
    r"\[(?:GUARD\s+TIER\s+POLICY|LOCALPC\s+PERMISSION\s+TIER\s+BLOCKED)\]",
    re.IGNORECASE,
)

_TEST_COMMAND_RE = re.compile(
    r"(?:^|[\s;&|])(?:pytest|py\.test|python(?:3|\.\d+)?\s+-m\s+(?:pytest|unittest)|cargo\s+test|go\s+test|npm\s+test|pnpm\s+test|yarn\s+test|npx\s+(?:vitest|jest)|vitest|jest)\b",
    re.IGNORECASE,
)

VERIFICATION_DIRTY_MESSAGE = (
    "Workspace files were modified since the last passing verification/test run; "
    "run tests or syntax/runtime verification before concluding."
)


def is_verification_command(cmd: str) -> bool:
    s = (cmd or "").strip()
    if not s or re.search(r"\s(?:--version|--help|-h)\s*$", s):
        return False
    return bool(_TEST_COMMAND_RE.search(s))


def strip_tool_prefix(tool_name: str, prefix: str = "pc") -> str:
    clean = (tool_name or "").strip()
    if clean in ALL_CORE_BASE_TOOLS:
        return clean
    for pref in (prefix, "pc", "pc2", "pc3", "server", "vps", "pad"):
        if pref and clean.startswith(f"{pref}_"):
            cand = clean[len(pref) + 1 :]
            if cand in ALL_CORE_BASE_TOOLS:
                return cand
    return clean


def sanitize_ghost_tool_mentions(
    text: str,
    exposed_base_tools: Optional[Iterable[str]],
    *,
    prefix: str = "pc",
) -> str:
    """Ensure sideband hints, guard messages, and loop warnings never mention unexposed tools."""
    if not text or exposed_base_tools is None:
        return text
    active_bases: Set[str] = {strip_tool_prefix(str(t), prefix=prefix) for t in exposed_base_tools if t}
    if not active_bases:
        return text

    eff_pref = (prefix or "").strip().rstrip("_")

    def _fmt_tool(base: str) -> str:
        return f"{eff_pref}_{base}" if eff_pref else base

    def _pick_replacement(base: str) -> str:
        if base in active_bases:
            return _fmt_tool(base)
        for cand in _EQUIVALENT_TOOL_FALLBACKS.get(base, ()):
            if cand in active_bases:
                return _fmt_tool(cand)
        if "read_file" in active_bases:
            return _fmt_tool("read_file")
        return "an active workspace tool"

    sorted_bases = sorted(ALL_CORE_BASE_TOOLS, key=len, reverse=True)
    joined = "|".join(re.escape(b) for b in sorted_bases)
    known_prefixes: Set[str] = {
        p
        for p in (eff_pref.lower(), "pc", "pc1", "pc2", "pc3", "desk", "laptop", "server", "vps", "pad", "cosmos", "localpc")
        if p
    }
    tok_re = re.compile(rf"\b(?:([A-Za-z][A-Za-z0-9]*)_)?({joined})\b")

    def _replace_match(m: re.Match[str]) -> str:
        s_idx, e_idx = m.start(), m.end()
        if s_idx > 0 and e_idx < len(text):
            q_before, q_after = text[s_idx - 1], text[e_idx]
            if (q_before == "'" and q_after == "'") or (q_before == '"' and q_after == '"'):
                return m.group(0)
        had_pref = m.group(1)
        base = m.group(2)
        followed_by_call = bool(re.match(r"^\s*\(", text[e_idx:]))
        if had_pref:
            if had_pref.lower() not in known_prefixes:
                return m.group(0)
            if base in active_bases:
                return _fmt_tool(base)
            return _pick_replacement(base)
        if not followed_by_call:
            return m.group(0)
        if base in active_bases:
            return _fmt_tool(base)
        return _pick_replacement(base)

    rewritten = tok_re.sub(_replace_match, text)
    dedup_slash_re = re.compile(r"\b([A-Za-z0-9_]+)\s*/\s*\1\b")
    while dedup_slash_re.search(rewritten):
        rewritten = dedup_slash_re.sub(r"\1", rewritten)
    return rewritten


def recognize_error_diagnostics(
    payload: Dict[str, Any],
    *,
    target_path: str = "",
    exc: Optional[BaseException] = None,
    prefix: str = "pc",
    exposed_base_tools: Optional[Iterable[str]] = None,
    for_write: bool = False,
) -> Dict[str, Any]:
    """Unify `[GUARD ...]` and `[LOCALPC ...]` guardrail error classification and Office lock diagnostics.

    Read-only operations (`for_write=False` or already-succeeded `ok=True` with `exc is None`) NEVER
    overwrite `ok` to `False` when an Office `~$` temp lock file exists; they keep `ok=True` and only
    attach a lightweight `readonly_lock_notice`.
    """
    out = dict(payload)
    err_str = str(out.get("error") or out.get("stderr") or (str(exc) if exc is not None else "")).strip()
    already_succeeded = (out.get("ok") is True) and (exc is None) and not err_str

    # 1) Office / external process file lock check
    if target_path and not out.get("file_locked_by_external_app"):
        try:
            tp = Path(target_path)
            if not for_write or already_succeeded:
                if exc is None and out.get("ok", True) is not False:
                    lock_temp = find_office_temp_lock_file(tp)
                    if lock_temp is not None and "readonly_lock_notice" not in out:
                        out["readonly_lock_notice"] = (
                            f"提示：`{tp.name}` 当前已在 Excel / WPS / Office 中打开（检测到 `{lock_temp.name}`），"
                            "本次只读读取正常完成；后续如需写入修改请先保存并关闭该文件。"
                        )
                elif exc is not None:
                    lk_ro = check_office_or_os_file_lock(tp, exc=exc, for_write=False)
                    if lk_ro is not None:
                        out.update(lk_ro)
                        err_str = str(out.get("error") or err_str)
            else:
                lk_info = check_office_or_os_file_lock(tp, exc=exc, for_write=True)
                if lk_info is None and (
                    "正被 Excel" in err_str
                    or "WPS" in err_str
                    or ("Office" in err_str and "占用" in err_str)
                    or "being used by another process" in err_str.lower()
                    or "sharing violation" in err_str.lower()
                    or "另一个程序正在使用" in err_str
                ):
                    alt_p = tp.with_name(f"{tp.stem}_更新版{tp.suffix}")
                    lk_info = {
                        "ok": False,
                        "file_locked_by_external_app": True,
                        "path": str(tp),
                        "suggested_save_as": str(alt_p),
                        "error": (
                            f"文件 `{tp.name}` 当前正被 Excel / WPS / Office 等外部程序打开占用，已中止写入以保护未保存内容。"
                            f"请先保存并关闭 `{tp.name}` 后重试，或另存为 `{alt_p.name}`。"
                        ),
                        "hint": f"File `{tp.name}` is locked by an external Office/WPS process; close it or write to `{alt_p}`.",
                    }
                if lk_info is not None:
                    out.update(lk_info)
                    out.setdefault("error_code", "ERR_OFFICE_FILE_LOCKED")
                    err_str = str(out.get("error") or err_str)
        except Exception:
            pass
    elif out.get("file_locked_by_external_app"):
        out.setdefault("error_code", "ERR_OFFICE_FILE_LOCKED")

    # 2) Unified `[GUARD ...]` / `[LOCALPC ...]` / `[SESSION ...]` prefix & session lock error code recognition
    for sess_code in (
        "ERR_SESSION_DIRECTORY_LOCKED",
        "ERR_SESSION_READONLY_LOCKED",
        "ERR_SESSION_SHELL_DISABLED",
        "ERR_SESSION_ID_REQUIRED",
    ):
        if sess_code in err_str:
            out["ok"] = False
            out.setdefault("error_code", sess_code)
            out["blocked_by_guardrail"] = True
            out["blocked_by_session_lock"] = True
            break

    if err_str and _GUARD_PREFIX_RE.search(err_str):
        out["blocked_by_guardrail"] = True
        if _TIER_BLOCK_RE.search(err_str):
            out["blocked_by_permission_tier"] = True
        if "hint" not in out:
            if out.get("blocked_by_session_lock"):
                out["hint"] = "Target path or command is restricted by this session's directory/permission lock; stay within the locked folder."
            elif out.get("blocked_by_permission_tier"):
                out["hint"] = "Operation requires a higher permission tier; stick to read-only inspection tools in L1."
            elif "SANDBOX" in err_str.upper():
                raw_h = f"Target is outside allowed workspace roots; inspect allowed paths via {prefix}_get_status or {prefix}_find_files."
                out["hint"] = sanitize_ghost_tool_mentions(raw_h, exposed_base_tools, prefix=prefix)
            else:
                out["hint"] = "Blocked by host security guardrail; do not retry the same restricted path or command."

    # 3) Scrub any ghost tool references across `error` and `hint`
    if exposed_base_tools is not None:
        for field_k in ("error", "hint"):
            if isinstance(out.get(field_k), str) and out[field_k]:
                out[field_k] = sanitize_ghost_tool_mentions(out[field_k], exposed_base_tools, prefix=prefix)

    return out


def _summarize_skills_for_status(
    *,
    workspace_roots: Sequence[Union[str, Path]],
    state_root: Optional[Union[str, Path]] = None,
    policy: Optional[Any] = None,
    scan_host_global_skills: Optional[bool] = None,
) -> Dict[str, Any]:
    """Scan workspace `.agents/skills`, built-in `host_skills`, `skills_store`, and optional host roots for `get_status`."""
    try:
        from cosmos_mcp.capabilities.skills.models import SkillsConfig
        from cosmos_mcp.capabilities.skills.parser_and_index import scan_local_skills

        explicit_auto: Optional[bool]
        if scan_host_global_skills is not None:
            explicit_auto = bool(scan_host_global_skills)
        elif policy is not None:
            explicit_auto = None
        else:
            explicit_auto = False

        cfg = SkillsConfig(
            workspace_roots=list(workspace_roots),
            state_root=state_root,
            auto_discover_host_roots=explicit_auto,
            policy=policy,
        )
        records = scan_local_skills(cfg, include_disabled=False)
        ws_skills = [
            {"name": r.name, "description": r.description}
            for r in records
            if r.source_scope in ("workspace", "workspace_claude", "project")
        ]
        host_cnt = sum(
            1
            for r in records
            if r.source_scope not in ("managed", "workspace", "workspace_claude", "project", "antigravity_builtin")
        )
        managed_cnt = len(records)
        return {
            "workspace_skills": ws_skills,
            "workspace_skill_count": len(ws_skills),
            "managed_skill_count": managed_cnt,
            "host_skill_count": host_cnt,
            "scan_host_global_skills": bool(cfg.auto_discover_host_roots),
        }
    except Exception:
        return {
            "workspace_skills": [],
            "workspace_skill_count": 0,
            "managed_skill_count": 0,
            "host_skill_count": 0,
            "scan_host_global_skills": bool(
                scan_host_global_skills
                if scan_host_global_skills is not None
                else getattr(policy, "scan_host_global_skills", False)
            ),
        }


def _parse_reset_rules_cache_arg(raw: Any) -> Tuple[bool, bool]:
    """Parse `reset_rules_cache` argument -> `(should_reset, force_global)`."""
    if isinstance(raw, bool):
        return (raw, False)
    if raw is None:
        return (False, False)
    if isinstance(raw, (int, float)):
        return (bool(raw), False)
    s = str(raw).strip().lower()
    if not s or s in ("0", "false", "no", "off", "none"):
        return (False, False)
    if s in ("all", "global"):
        return (True, True)
    return (True, False)


_TOP_RULES_BUNDLE_KEYS: Tuple[str, ...] = ("_project_instructions", "_project_rules_hint", "ctx_rev", "_project_rules_ref")
_ALL_RULES_SIDEBAND_KEYS: frozenset[str] = frozenset(
    {
        "_project_instructions",
        "_project_rules_hint",
        "ctx_rev",
        "_project_rules_ref",
        "_project_instructions_ref",
        "_project_instructions_hint",
        "_project_instructions_reminder",
    }
)


def _merge_rules_bundle_top(bundle: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
    if not bundle:
        return dict(payload)
    out: Dict[str, Any] = {}
    for tk in _TOP_RULES_BUNDLE_KEYS:
        if tk in bundle:
            out[tk] = bundle[tk]
    for pk, pv in payload.items():
        if pk not in out and pk not in bundle:
            out[pk] = pv
    for bk, bv in bundle.items():
        if bk not in out:
            out[bk] = bv
    return out


def _compute_rules_rev(
    discovered_entries: Sequence[Tuple[Path, _CachedRuleDoc, Path]],
    repo_info_by_norm: Dict[str, Dict[str, Any]],
) -> str:
    h = hashlib.sha256()
    seen_repo_norms: Set[str] = set()
    for proj_r, c_doc, _ in discovered_entries:
        h.update(f"doc:{c_doc.doc_key}:{c_doc.sha256_16};".encode("utf-8", errors="replace"))
        pn_k = _norm_clean_path(proj_r)
        if pn_k not in seen_repo_norms:
            seen_repo_norms.add(pn_k)
            rinfo = repo_info_by_norm.get(pn_k) or {}
            for rel_p in (rinfo.get("rule_files_index") or ()):
                h.update(f"idx:{rel_p};".encode("utf-8", errors="replace"))
            for rel_p, body_s in (rinfo.get("matched_rule_snippets") or ()):
                sh_b = hashlib.sha256(str(body_s).encode("utf-8", errors="replace")).hexdigest()[:16]
                h.update(f"snip:{rel_p}:{sh_b};".encode("utf-8", errors="replace"))
    return h.hexdigest()[:12]


def _extract_primary_raw_target(args: Dict[str, Any]) -> str:
    for k in ("path", "file_path", "filepath", "target_path", "project_path", "cwd", "directory", "root", "source", "destination"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    edits_v = args.get("edits")
    if isinstance(edits_v, list):
        for ed in edits_v:
            if isinstance(ed, dict):
                ep = ed.get("path") or ed.get("file_path")
                if isinstance(ep, str) and ep.strip():
                    return ep.strip()
    for lk in ("paths", "files"):
        arr_v = args.get(lk)
        if isinstance(arr_v, (list, tuple)):
            for el in arr_v:
                if isinstance(el, str) and el.strip():
                    return el.strip()
                if isinstance(el, dict):
                    ep2 = el.get("path") or el.get("file_path")
                    if isinstance(ep2, str) and ep2.strip():
                        return ep2.strip()
    return ""


class SessionSidebandTracker(ExecutionHook):
    """Stateful `ExecutionHook` tracking per-session file reads, 300s peer MVCC writes, and loop guards."""

    def __init__(
        self,
        guard: Optional[WorkspaceGuard] = None,
        *,
        policy_getter: Optional[Callable[[], Dict[str, Any]]] = None,
        policy: Optional[Any] = None,
        enforce_unread_overwrite: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._guard = guard
        self._policy_getter = policy_getter
        self._policy = policy
        self._enforce_unread_overwrite = bool(enforce_unread_overwrite)
        self._clock = clock
        self._lock = threading.Lock()
        self._session_known_files: Dict[str, Set[str]] = {}
        self._read_timestamps: Dict[Tuple[str, str], float] = {}
        self._file_last_write: Dict[str, Dict[str, Any]] = {}
        self._mutation_log: List[Dict[str, Any]] = []
        self._peer_cursor: Dict[str, int] = {}
        self._error_streaks: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._dirty_since_last_test: Dict[str, bool] = {}
        self._session_injected_rules: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self._rev_docs_map: Dict[str, Dict[str, str]] = {}
        self._last_list_tools_ts: Dict[str, float] = {}
        self._unstarted_windows: Dict[str, int] = {}
        self._pending_window_tickets: Dict[str, List[float]] = {}
        self._session_last_active_ts: Dict[str, float] = {}
        self._project_last_active_ts: Dict[Tuple[str, str], float] = {}
        self._project_call_counts: Dict[Tuple[str, str], int] = {}
        self._tok_active_cids: Dict[str, Dict[str, float]] = {}
        self._tok_last_anon_inject_ts: Dict[str, float] = {}

    @staticmethod
    def _extract_tok_bucket(session_hint: str) -> str:
        s = (session_hint or "").strip()
        if s.startswith("sess:tok:"):
            return s
        if s.startswith("tok:"):
            return f"sess:{s}"
        return ""

    def snapshot_project_rules_state(
        self,
        policy: Optional[Any] = None,
        *,
        session_key: str = "",
        caller: str = "",
    ) -> Dict[str, Any]:
        """Return a lightweight, read-only snapshot of `project_rules_mode`, tracked sessions, and cached docs."""
        mode, _ = self._get_project_rules_mode(policy=policy)
        enabled = mode == "auto"

        raw_sk = (session_key or "").strip()
        norm_caller = _normalize_explicit_session_id(caller)
        cur_sid = ""
        lookup_keys: List[str] = []
        if raw_sk:
            lookup_keys.append(raw_sk)
            if raw_sk.startswith("sess:cid:"):
                cur_sid = raw_sk[len("sess:cid:"):]
            elif raw_sk.startswith("caller:"):
                cur_sid = raw_sk[len("caller:"):]
            else:
                cur_sid = norm_caller or raw_sk
        elif norm_caller:
            cur_sid = norm_caller
        if cur_sid:
            for alt_k in (f"sess:cid:{cur_sid}", f"caller:{cur_sid}"):
                if alt_k not in lookup_keys:
                    lookup_keys.append(alt_k)

        with self._lock:
            now = float(self._clock())
            tracked_sessions = sum(1 for m in self._session_injected_rules.values() if m)
            total_tracked_rules = sum(len(m) for m in self._session_injected_rules.values())
            active_cids_count = 0
            for cid_map in self._tok_active_cids.values():
                active_cids_count += sum(
                    1 for ts in cid_map.values() if 0.0 <= (now - float(ts)) <= EXPLICIT_CID_MERGE_WINDOW_SEC
                )
            pending_tickets = sum(len(q) for q in self._pending_window_tickets.values())
            seen_paths: Set[str] = set()
            summary_items: List[Dict[str, str]] = []
            for s_map in self._session_injected_rules.values():
                for rec in s_map.values():
                    p_str = str(rec.get("path") or "")
                    if p_str and p_str not in seen_paths:
                        seen_paths.add(p_str)
                        summary_items.append(
                            {
                                "name": str(rec.get("name") or Path(p_str).name),
                                "path": p_str,
                                "sha256": str(rec.get("sha256") or "")[:16],
                            }
                        )
                        if len(summary_items) >= 20:
                            break
                if len(summary_items) >= 20:
                    break
            cur_rules_keys: Set[str] = set()
            if cur_sid:
                for lk in lookup_keys:
                    s_map_cur = self._session_injected_rules.get(lk)
                    if isinstance(s_map_cur, dict):
                        cur_rules_keys.update(s_map_cur.keys())

        with _RULE_DOC_CACHE_LOCK:
            doc_cache_entries = len(_RULE_DOC_CACHE)

        snap: Dict[str, Any] = {
            "project_rules_mode": mode,
            "auto_inject_project_rules": bool(enabled),
            "tracked_sessions_count": tracked_sessions,
            "tracked_rules_count": total_tracked_rules,
            "active_explicit_cids_count": active_cids_count,
            "pending_window_tickets": pending_tickets,
            "doc_cache_entries": doc_cache_entries,
            "tracked_rules_summary": summary_items,
        }
        if cur_sid:
            snap["current_session_id"] = cur_sid
            snap["current_session_rules_count"] = len(cur_rules_keys)
        return snap

    def reset_project_rules_state(
        self,
        session_key: str = "",
        *,
        caller: str = "",
        force_global: bool = False,
        policy: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Clear in-memory project rules seen cursors (single-session or globally) and cached rule docs."""
        raw_sk = (session_key or "").strip()
        raw_c = (caller or "").strip()
        is_global = bool(force_global) or raw_sk.lower() in ("all", "global") or raw_c.lower() in ("all", "global")
        target_keys: List[str] = []
        norm_id = ""
        if not is_global:
            if raw_sk:
                target_keys.append(raw_sk)
                if raw_sk.startswith("sess:cid:"):
                    norm_id = raw_sk[len("sess:cid:"):]
                elif raw_sk.startswith("caller:"):
                    norm_id = raw_sk[len("caller:"):]
                else:
                    norm_id = _normalize_explicit_session_id(raw_c) or raw_sk
                if norm_id:
                    for alt_k in (f"sess:cid:{norm_id}", f"caller:{norm_id}"):
                        if alt_k not in target_keys:
                            target_keys.append(alt_k)
            elif raw_c:
                norm_id = _normalize_explicit_session_id(raw_c)
                if norm_id:
                    target_keys = [f"sess:cid:{norm_id}", f"caller:{norm_id}"]
                else:
                    is_global = True
            else:
                is_global = True

        with self._lock:
            if not is_global:
                cleared_sessions = 0
                cleared_rules = 0
                for tk in target_keys:
                    prev_map = self._session_injected_rules.pop(tk, None)
                    if isinstance(prev_map, dict) and prev_map:
                        cleared_sessions += 1
                        cleared_rules += len(prev_map)
                    self._session_last_active_ts.pop(tk, None)
                    for pk in [k for k in self._project_call_counts if k[0] == tk]:
                        self._project_call_counts.pop(pk, None)
                    for ak in [k for k in self._project_last_active_ts if k[0] == tk]:
                        self._project_last_active_ts.pop(ak, None)
                    for cid_map in self._tok_active_cids.values():
                        cid_map.pop(tk, None)
                reset_scope = f"session:{norm_id}"
            else:
                cleared_sessions = sum(1 for m in self._session_injected_rules.values() if m)
                cleared_rules = sum(len(m) for m in self._session_injected_rules.values())
                self._session_injected_rules.clear()
                self._rev_docs_map.clear()
                self._session_last_active_ts.clear()
                self._pending_window_tickets.clear()
                self._unstarted_windows.clear()
                self._last_list_tools_ts.clear()
                self._project_call_counts.clear()
                self._project_last_active_ts.clear()
                self._tok_active_cids.clear()
                self._tok_last_anon_inject_ts.clear()
                reset_scope = "global"

        with _RULE_DOC_CACHE_LOCK:
            cleared_doc_cache = len(_RULE_DOC_CACHE)
            _RULE_DOC_CACHE.clear()

        snap = self.snapshot_project_rules_state(
            policy=policy,
            session_key=target_keys[0] if (not is_global and target_keys) else "",
            caller=norm_id if not is_global else "",
        )
        return {
            "ok": True,
            "rules_cache_reset": True,
            "reset_scope": reset_scope,
            "scope": reset_scope,
            "cleared_sessions_count": cleared_sessions,
            "cleared_rules_count": cleared_rules,
            "cleared_sessions": cleared_sessions,
            "cleared_rules": cleared_rules,
            "cleared_doc_cache": cleared_doc_cache,
            "project_rules_state": snap,
        }

    def notify_list_tools(self, session_hint: str) -> bool:
        """Advance stateless window injection ticket pool on `tools/list` for `sess:tok:*` sessions (debounced `<3.5s`).

        Protocol note: Streamable HTTP stateless requests sharing the same OAuth Bearer token (`sess:tok:*`, empty
        `Mcp-Session-Id` and `caller=''`) carry no per-tab identifier. Each debounced `tools/list` handshake deposits
        one pending window ticket in `_pending_window_tickets`. Follow-up mutations (`write_file`, `edit_file`, etc.),
        sliced reads, and verification executions (`run_python`/`run_command` within active project affinity) never
        consume pending tickets—even when `expected_sha256` is omitted—so an older active window's follow-up steps do
        not steal a newly opened window's initial-injection ticket. (Physical stateless protocol limit: two completely
        stateless windows issuing identical initial full-read discovery calls on the exact same already-injected
        directory at the exact same second without `caller` cannot be distinguished at the HTTP wire layer.)
        """
        raw_h = (session_hint or "").strip()
        if not raw_h:
            return False
        session_key = raw_h if raw_h.startswith("sess:") else self.resolve_session_key("", raw_h)
        if not session_key.startswith("sess:tok:"):
            return False
        with self._lock:
            now = float(self._clock())
            prev_ts = self._last_list_tools_ts.get(session_key)
            if prev_ts is not None and 0.0 <= (now - prev_ts) < LIST_TOOLS_DEBOUNCE_SEC:
                return False
            self._last_list_tools_ts[session_key] = now
            tickets = self._pending_window_tickets.setdefault(session_key, [])
            tickets.append(now)
            if len(tickets) > MAX_WINDOW_CREDITS:
                del tickets[: len(tickets) - MAX_WINDOW_CREDITS]
            self._unstarted_windows[session_key] = len(tickets)
            return True

    @staticmethod
    def resolve_session_key(caller: str = "", session_hint: str = "", session_id: str = "") -> str:
        norm_sid = _normalize_explicit_session_id(session_id)
        if norm_sid:
            return f"sess:cid:{norm_sid}"
        c = (caller or "").strip()
        if (
            c
            and len(c) <= 96
            and c.lower() not in _DIRTY_SESSION_ID_PLACEHOLDERS
            and not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in c)
        ):
            return f"caller:{c}"
        s = (session_hint or "").strip()
        if s:
            return f"sess:{s}"
        return "sess:default"

    def _resolve_ctx_session_key(self, ctx: ToolCallContext) -> str:
        return self.resolve_session_key(ctx.caller, ctx.session_hint, getattr(ctx, "session_id", ""))

    @staticmethod
    def _norm_path(path_str: str) -> str:
        if not path_str:
            return ""
        cleaned_in = _strip_win_ext_prefix(str(path_str))
        try:
            return _norm_clean_path(_clean_resolved_path(Path(cleaned_in).expanduser()))
        except Exception:
            return _norm_clean_path(cleaned_in)

    def _active_policy_snapshot(self, ctx: Optional[ToolCallContext] = None) -> Tuple[str, Optional[Set[str]], str]:
        prefix = ctx.prefix if (ctx is not None and ctx.prefix) else (self._guard.tool_prefix if self._guard else "pc")
        exposed: Optional[Set[str]] = None
        profile = "standard"
        if self._policy_getter is not None:
            try:
                pol = self._policy_getter() or {}
                if isinstance(pol, dict):
                    if pol.get("prefix"):
                        prefix = str(pol["prefix"])
                    if pol.get("toolset_profile"):
                        profile = str(pol["toolset_profile"])
                    raw_exp = pol.get("exposed_tools")
                    if raw_exp is not None:
                        exposed = {strip_tool_prefix(str(x), prefix=prefix) for x in raw_exp if x}
            except Exception:
                pass
        return prefix, exposed, profile

    def record_read(self, session_key: str, caller: str, path_str: str) -> None:
        np = self._norm_path(path_str)
        if not np:
            return
        now = time.time()
        eff_c = (caller or "").strip()
        with self._lock:
            self._session_known_files.setdefault(session_key, set()).add(np)
            self._read_timestamps[(session_key, np)] = now
            if eff_c:
                self._session_known_files.setdefault(f"caller:{eff_c}", set()).add(np)
                self._read_timestamps[(f"caller:{eff_c}", np)] = now

    def record_write(
        self,
        session_key: str,
        caller: str,
        path_str: str,
        tool_name: str,
        sha256_prefix: str = "",
        *,
        mark_verification_dirty: Optional[bool] = None,
    ) -> None:
        np = self._norm_path(path_str)
        if not np:
            return
        now = time.time()
        eff_c = (caller or "").strip()
        should_mark_dirty = (
            _is_code_file_requiring_verification(path_str)
            if mark_verification_dirty is None
            else bool(mark_verification_dirty)
        )
        with self._lock:
            self._session_known_files.setdefault(session_key, set()).add(np)
            self._read_timestamps[(session_key, np)] = now
            if should_mark_dirty:
                self._dirty_since_last_test[session_key] = True
            if eff_c:
                ck = f"caller:{eff_c}"
                self._session_known_files.setdefault(ck, set()).add(np)
                self._read_timestamps[(ck, np)] = now
                if should_mark_dirty:
                    self._dirty_since_last_test[ck] = True
            rec = {
                "path": path_str,
                "norm_path": np,
                "caller": eff_c,
                "session_key": session_key,
                "tool": tool_name,
                "sha256_prefix": (sha256_prefix or "")[:12],
                "ts": now,
            }
            self._file_last_write[np] = rec
            self._mutation_log.append(rec)
            if len(self._mutation_log) > 400:
                trim = len(self._mutation_log) - 300
                del self._mutation_log[:trim]
                for k in list(self._peer_cursor.keys()):
                    self._peer_cursor[k] = max(0, self._peer_cursor[k] - trim)

    def record_test_pass(self, session_key: str, caller: str = "") -> None:
        eff_c = (caller or "").strip()
        with self._lock:
            self._dirty_since_last_test[session_key] = False
            if eff_c:
                self._dirty_since_last_test[f"caller:{eff_c}"] = False

    def _resolve_strict_write_guards(self) -> Tuple[bool, bool]:
        pol_obj = self._policy if self._policy is not None else getattr(self._guard, "policy", None)
        strict_shrink = bool(getattr(pol_obj, "strict_shrink_guard", False)) if pol_obj is not None else False
        strict_unread = bool(getattr(pol_obj, "strict_unread_guard", False)) if pol_obj is not None else False
        if self._policy_getter is not None:
            try:
                pol_d = self._policy_getter() or {}
                if isinstance(pol_d, dict):
                    if pol_obj is None or not hasattr(pol_obj, "strict_shrink_guard"):
                        if "strict_shrink_guard" in pol_d:
                            strict_shrink = bool(pol_d.get("strict_shrink_guard", False))
                    if pol_obj is None or not hasattr(pol_obj, "strict_unread_guard"):
                        if "strict_unread_guard" in pol_d:
                            strict_unread = bool(pol_d.get("strict_unread_guard", False))
            except Exception:
                pass
        return strict_shrink, strict_unread

    def check_write_guards(
        self,
        *,
        session_key: str,
        caller: str,
        path_str: str,
        existed_before: bool,
        mode: str = "overwrite",
        overwrite: bool = True,
        allow_shrink: bool = False,
        overwrite_unread: bool = False,
        strict_unread_guard: Optional[bool] = None,
        expected_sha256: str = "",
        prefix: str = "pc",
        exposed_tools: Optional[Iterable[str]] = None,
        toolset_profile: str = "standard",
    ) -> Optional[Dict[str, Any]]:
        _ = allow_shrink
        if not existed_before:
            return None
        eff_strict_unread = (
            bool(strict_unread_guard)
            if strict_unread_guard is not None
            else self._resolve_strict_write_guards()[1]
        )
        np = self._norm_path(path_str)
        eff_c = (caller or "").strip()

        if mode == "overwrite" and not overwrite:
            raw_msg = (
                f"[OVERWRITE BLOCKED]: `{Path(path_str).name}` already exists and overwrite=False. "
                f"Use {prefix}_edit_file for surgical changes or pass mode='overwrite'."
            )
            return {
                "ok": False,
                "overwrite_blocked": True,
                "path": path_str,
                "error": sanitize_ghost_tool_mentions(raw_msg, exposed_tools, prefix=prefix),
            }

        now = time.time()
        with self._lock:
            last_w = self._file_last_write.get(np)
            if last_w and not (expected_sha256 or "").strip():
                prev_c = str(last_w.get("caller") or "").strip()
                age = now - float(last_w.get("ts") or 0.0)
                if prev_c and eff_c and prev_c != eff_c and 0.0 <= age <= MVCC_WINDOW_SEC:
                    last_r = max(
                        self._read_timestamps.get((session_key, np), 0.0),
                        self._read_timestamps.get((f"caller:{eff_c}", np), 0.0),
                    )
                    if last_r < float(last_w["ts"]):
                        raw_mvcc = (
                            f"[MVCC PEER CONFLICT]: `{Path(path_str).name}` was modified {age:.1f}s ago by peer "
                            f"`{prev_c}` (sha256={last_w.get('sha256_prefix', '')}). Read latest lines via "
                            f"{prefix}_read_file or pass expected_sha256."
                        )
                        return {
                            "ok": False,
                            "mvcc_peer_conflict": True,
                            "peer_caller": prev_c,
                            "peer_sha256_prefix": last_w.get("sha256_prefix", ""),
                            "path": path_str,
                            "error": sanitize_ghost_tool_mentions(raw_mvcc, exposed_tools, prefix=prefix),
                        }

            prof_low = (toolset_profile or "").strip().lower()
            is_unrestricted_profile = prof_low == "all"
            if (
                eff_strict_unread
                and self._enforce_unread_overwrite
                and not is_unrestricted_profile
                and mode == "overwrite"
                and not overwrite_unread
                and not (expected_sha256 or "").strip()
            ):
                known = np in self._session_known_files.get(session_key, set())
                if not known and eff_c:
                    known = (f"caller:{eff_c}", np) in self._read_timestamps
                if not known:
                    raw_unread = (
                        f"[UNREAD OVERWRITE GUARD]: `{Path(path_str).name}` already exists on disk and has not been "
                        f"read in this session. Read it first with {prefix}_read_file, use {prefix}_edit_file for "
                        f"targeted edits, or pass overwrite_unread=True / expected_sha256."
                    )
                    return {
                        "ok": False,
                        "unread_overwrite_blocked": True,
                        "path": path_str,
                        "error": sanitize_ghost_tool_mentions(raw_unread, exposed_tools, prefix=prefix),
                    }
        return None

    def _resolve_mindboard_policy(self) -> Dict[str, Any]:
        pol_snap: Dict[str, Any] = {}
        if self._policy_getter is not None:
            try:
                raw_p = self._policy_getter()
                if isinstance(raw_p, dict):
                    pol_snap = dict(raw_p)
            except Exception:
                pol_snap = {}
        eff_pol = self._policy or getattr(self._guard, "policy", None)
        return resolve_effective_mindboard_policy(eff_pol, pol_snap)

    @staticmethod
    def _is_ctx_mutating_or_exec(ctx: ToolCallContext) -> bool:
        if ctx.base_name == "blackboard":
            act_l = str(ctx.arguments.get("action") or "").strip().lower()
            return act_l in ("post_board", "post")
        if ctx.base_name in MIXED_TOOL_READONLY_ACTIONS:
            is_ro_sub, _ = is_mixed_tool_readonly_action(ctx.base_name, ctx.arguments)
            if ctx.base_name == "bg_command" and str(ctx.arguments.get("action") or "").strip().lower() == "check_update":
                is_ro_sub = True
            return not is_ro_sub
        return ctx.safety_band in (SafetyBand.WORKSPACE_WRITE, SafetyBand.WORKSPACE_EXEC, SafetyBand.HOST_ADMIN)

    def _attach_mindboard_sideband(
        self,
        ctx: ToolCallContext,
        out_payload: Any,
        *,
        target_summary: str = "",
        is_mutating_or_exec: Optional[bool] = None,
    ) -> Any:
        try:
            mb_mod = load_mindboard_module()
            if mb_mod is None:
                return out_payload
            collect_fn = getattr(mb_mod, "collect_sideband_piggyback", None)
            if not callable(collect_fn):
                return out_payload
            mb_pol = self._resolve_mindboard_policy()
            mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
            pb_mode = str(mb_pol.get("piggyback_mode") or "all_tools").strip().lower()
            if mb_mode == "off" or pb_mode == "off":
                return out_payload
            ws_roots, _ = self._configured_workspace_roots({})
            ws_root = ws_roots[0] if ws_roots else None
            st_root = self._guard.effective_state_root() if self._guard is not None else None
            explicit_sid = str(getattr(ctx, "session_id", "") or ctx.arguments.get("session_id") or "")
            eff_mut = self._is_ctx_mutating_or_exec(ctx) if is_mutating_or_exec is None else bool(is_mutating_or_exec)
            cand_kwargs: Dict[str, Any] = {
                "state_root": st_root,
                "workspace_root": ws_root,
                "guard": self._guard,
                "isolation": str(mb_pol.get("isolation") or "per_workspace"),
                "mode": mb_mode,
                "session_id": explicit_sid,
                "explicit_session_id": explicit_sid,
                "caller": str(ctx.caller or ""),
                "mcp_session_header": str(ctx.session_hint or ""),
                "transport_hint": str(ctx.session_hint or "http"),
                "conn_fingerprint": str(ctx.session_hint or "http"),
                "tool_name": str(ctx.resolved_name or ctx.base_name or ""),
                "tool_base_name": str(ctx.base_name or ""),
                "target_summary": str(target_summary or ""),
                "session_id_policy": str(mb_pol.get("session_id_policy") or "auto"),
                "piggyback_mode": pb_mode,
                "max_piggyback_chars": int(mb_pol.get("max_piggyback_chars") or 4000),
                "is_mutating_or_exec": eff_mut,
            }
            resolve_db_fn = getattr(mb_mod, "resolve_mindboard_db_path", None)
            if callable(resolve_db_fn):
                try:
                    cand_kwargs["db_path"] = resolve_db_fn(
                        state_root=st_root,
                        workspace_root=ws_root,
                        guard=self._guard,
                        isolation=cand_kwargs["isolation"],
                    )
                except Exception:
                    pass
            try:
                sig = inspect.signature(collect_fn)
                has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                call_kw = (
                    cand_kwargs
                    if has_varkw
                    else {
                        k: v
                        for k, v in cand_kwargs.items()
                        if k in sig.parameters
                        and sig.parameters[k].kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
                    }
                )
            except (TypeError, ValueError):
                call_kw = cand_kwargs
            mb_extra = collect_fn(**call_kw)
            if not isinstance(mb_extra, dict) or not mb_extra:
                return out_payload
            return _merge_mindboard_fields_into_payload(out_payload, mb_extra, mb_mod=mb_mod)
        except Exception:
            return out_payload

    def before_call(self, ctx: ToolCallContext) -> Optional[Dict[str, Any]]:
        if not getattr(ctx, "_session_handshake_handled", False) and is_mindboard_configured_or_available(
            self._policy or getattr(self._guard, "policy", None)
        ):
            mb_pol = self._resolve_mindboard_policy()
            mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
            sid_pol = str(mb_pol.get("session_id_policy") or "auto").strip().lower()
            new_sess_perm = str(mb_pol.get("new_session_permission") or "inherit").strip().lower()
            mb_iso = str(mb_pol.get("isolation") or "per_workspace").strip().lower()
            if mb_mode != "off" and (sid_pol == "strict" or new_sess_perm == "deny"):
                cand = str(ctx.caller or getattr(ctx, "session_id", "") or ctx.arguments.get("session_id") or "").strip()
                st_root = self._guard.effective_state_root() if self._guard is not None else None
                prof = compat_get_session_security_profile(
                    st_root, cand, guard=self._guard, isolation=mb_iso
                )
                if prof is None:
                    if new_sess_perm == "deny":
                        is_empty_c = cand == ""
                        is_new_c = cand.lower() == "new"
                        reason_c = (
                            "Missing required `caller` session token"
                            if is_empty_c
                            else (
                                "`caller='new'` is not accepted because temporary session minting is disabled"
                                if is_new_c
                                else f"Session token `{cand}` is not pre-registered on this server"
                            )
                        )
                        return {
                            "ok": False,
                            "error_code": "ERR_SESSION_ID_REQUIRED",
                            "preset_only": True,
                            "blocked_by_guardrail": True,
                            "blocked_by_session_lock": True,
                            "tool": ctx.resolved_name,
                            "assigned_session_id": None,
                            **({"invalid_caller": cand} if not is_empty_c else {}),
                            "error": (
                                f"[PRESET SESSION_ID REQUIRED] (ERR_SESSION_ID_REQUIRED): {reason_c}; "
                                f"this server runs in preset-token-only mode (`new_session_permission='deny'`) and never mints "
                                f"temporary `sid-*` tokens. Look up the exact pre-assigned `caller` token in your task prompt "
                                f"(for example `caller='eval_...'`) and retry `{ctx.resolved_name}` with that exact `caller` unchanged."
                            ),
                        }
                    minted = compat_mint_and_register_session(
                        st_root,
                        prefix="sid",
                        issued_by="server_minted",
                        new_session_permission=new_sess_perm,
                        guard=self._guard,
                        isolation=mb_iso,
                    )
                    sid = str(minted["session_id"])
                    return {
                        "ok": False,
                        "error_code": "ERR_SESSION_ID_REQUIRED",
                        "tool": ctx.resolved_name,
                        "assigned_session_id": sid,
                        "suggested_session_id": sid,
                        "error": (
                            f"[SESSION_ID REQUIRED] (ERR_SESSION_ID_REQUIRED): Server assigned persistent session token "
                            f"`{sid}` for this conversation. Retry `{ctx.resolved_name}` immediately with `caller='{sid}'`, "
                            f"and pass `caller='{sid}'` unchanged on every subsequent tool call in this conversation."
                        ),
                    }
        if ctx.base_name != "write_file":
            return None
        raw_path = str(ctx.arguments.get("path") or "").strip()
        if not raw_path:
            return None
        prefix, exposed, profile = self._active_policy_snapshot(ctx)
        session_key = self._resolve_ctx_session_key(ctx)

        target_p: Optional[Path] = None
        if self._guard is not None:
            try:
                target_p = self._guard.normalize_target_path(raw_path)
            except Exception:
                target_p = None
        if target_p is None:
            target_p = Path(raw_path).expanduser().resolve()

        existed_before = target_p.exists() and target_p.is_file()
        if not existed_before:
            return None

        mode = str(ctx.arguments.get("mode") or "overwrite").strip().lower()
        disallow_ov = bool(ctx.arguments.get("_legacy_disallow_overwrite", False)) or (ctx.arguments.get("overwrite") is False)
        allow_shrink = bool(ctx.arguments.get("allow_shrink", False))
        overwrite_unread = bool(ctx.arguments.get("overwrite_unread", False))
        _strict_shrink_guard, strict_unread_guard = self._resolve_strict_write_guards()
        expected_sha = str(ctx.arguments.get("expected_sha256") or "")

        return self.check_write_guards(
            session_key=session_key,
            caller=ctx.caller,
            path_str=str(target_p),
            existed_before=existed_before,
            mode=mode,
            overwrite=(not disallow_ov),
            allow_shrink=allow_shrink,
            overwrite_unread=overwrite_unread,
            strict_unread_guard=strict_unread_guard,
            expected_sha256=expected_sha,
            prefix=prefix,
            exposed_tools=exposed,
            toolset_profile=profile,
        )

    def after_call(
        self,
        ctx: ToolCallContext,
        result: Any,
        error: Optional[BaseException],
        duration_ms: float,
    ) -> Any:
        _ = duration_ms
        prefix, exposed, _ = self._active_policy_snapshot(ctx)
        session_key = self._resolve_ctx_session_key(ctx)
        base = strip_tool_prefix(ctx.base_name, prefix=prefix)
        raw_target = _extract_primary_raw_target(ctx.arguments)

        act_arg = str(ctx.arguments.get("action") or "").strip().lower()
        is_write_op = (
            base in WRITE_MUTATION_TOOLS
            and act_arg != "list"
            and ctx.safety_band != SafetyBand.READONLY
            and not ctx.readonly_endpoint
        )

        # Handle multimodal block lists `[TextContent-dict, ImageContent/AudioContent/EmbeddedResource, ...]`
        if isinstance(result, list) and error is None:
            if base == "read_file":
                img_meta: Optional[Dict[str, Any]] = None
                first_txt_idx = -1
                for idx, blk in enumerate(result):
                    if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                        try:
                            cand_meta = json.loads(blk["text"])
                            if isinstance(cand_meta, dict):
                                img_meta = cand_meta
                                first_txt_idx = idx
                                break
                        except Exception:
                            pass
                eff_img_path = str((img_meta or {}).get("path") or raw_target).strip()
                if eff_img_path:
                    self.record_read(session_key, ctx.caller, eff_img_path)
                with self._lock:
                    self._error_streaks.pop((session_key, self._norm_path(eff_img_path) or base), None)
                bundle = self._collect_project_instructions_bundle(
                    ctx=ctx,
                    session_key=session_key,
                    base=base,
                    resolved_path=eff_img_path,
                    out=img_meta or {},
                    prefix=prefix,
                    exposed=exposed,
                    is_ok=True,
                )
                out_blocks = list(result)
                if bundle:
                    if first_txt_idx >= 0 and img_meta is not None:
                        merged_meta = _merge_rules_bundle_top(bundle, img_meta)
                        upd_blk = dict(out_blocks[first_txt_idx])
                        upd_blk["text"] = json.dumps(merged_meta, ensure_ascii=False)
                        out_blocks[first_txt_idx] = upd_blk
                    else:
                        out_blocks.insert(0, {"type": "text", "text": json.dumps(_merge_rules_bundle_top(bundle, {}), ensure_ascii=False)})
                return self._attach_mindboard_sideband(
                    ctx,
                    out_blocks,
                    target_summary=eff_img_path or base,
                    is_mutating_or_exec=False,
                )
            return self._attach_mindboard_sideband(
                ctx,
                list(result),
                target_summary=raw_target or base,
                is_mutating_or_exec=is_write_op,
            )

        if not isinstance(result, dict):
            if error is not None:
                err_dict = recognize_error_diagnostics(
                    {"ok": False, "error": f"{type(error).__name__}: {error}"},
                    target_path=raw_target,
                    exc=error,
                    prefix=prefix,
                    exposed_base_tools=exposed,
                    for_write=is_write_op,
                )
                return self._track_streak_and_sidebands(
                    ctx, session_key, base, raw_target, err_dict, prefix, exposed
                )
            return result

        enriched = recognize_error_diagnostics(
            result,
            target_path=str(result.get("path") or result.get("failed_path") or raw_target),
            exc=error,
            prefix=prefix,
            exposed_base_tools=exposed,
            for_write=is_write_op,
        )
        is_ok = bool(enriched.get("ok", error is None)) and error is None

        resolved_path = str(enriched.get("path") or raw_target)
        touched_code_file = False
        if is_ok:
            if base == "get_status" and not str(ctx.arguments.get("job_id") or "").strip():
                pol_snap: Dict[str, Any] = {}
                if self._policy_getter is not None:
                    try:
                        pol_snap = dict(self._policy_getter() or {})
                    except Exception:
                        pol_snap = {}
                sess_conf_st = get_active_session_confinement()
                is_jail_st = (
                    isinstance(sess_conf_st, dict)
                    and str(sess_conf_st.get("lock_mode") or "").strip().lower() == "full_jail"
                    and bool(sess_conf_st.get("locked_roots"))
                )
                ws_roots_snap = (
                    (enriched.get("workspace_roots") or list(sess_conf_st.get("locked_roots") or []))
                    if is_jail_st
                    else (
                        pol_snap.get("workspace_roots")
                        or enriched.get("workspace_roots")
                        or ([str(p) for p in self._guard.workspace_roots] if self._guard is not None else [])
                    )
                )
                st_root_snap = pol_snap.get("state_root") or (
                    str(self._guard.effective_state_root()) if self._guard is not None else None
                )
                eff_pol_obj = self._policy or getattr(self._guard, "policy", None)
                scan_flag_snap: Optional[bool] = (
                    False
                    if is_jail_st
                    else (
                        bool(pol_snap["scan_host_global_skills"])
                        if "scan_host_global_skills" in pol_snap
                        else (bool(getattr(eff_pol_obj, "scan_host_global_skills", False)) if eff_pol_obj is not None else None)
                    )
                )
                enriched.update(
                    _summarize_skills_for_status(
                        workspace_roots=ws_roots_snap,
                        state_root=st_root_snap,
                        policy=eff_pol_obj,
                        scan_host_global_skills=scan_flag_snap,
                    )
                )

                should_reset_rules, force_global_reset = _parse_reset_rules_cache_arg(
                    ctx.arguments.get("reset_rules_cache", False)
                )
                explicit_id = (
                    _normalize_explicit_session_id(
                        getattr(ctx, "session_id", "") or ctx.arguments.get("session_id")
                    )
                    or _normalize_explicit_session_id(ctx.caller)
                )
                if should_reset_rules:
                    if force_global_reset or not explicit_id:
                        rst_res = self.reset_project_rules_state("", force_global=True)
                    else:
                        rst_res = self.reset_project_rules_state(session_key, caller=explicit_id)
                    enriched["rules_cache_reset"] = True
                    enriched["reset_scope"] = rst_res["reset_scope"]
                    enriched["cleared_sessions_count"] = rst_res["cleared_sessions_count"]
                    enriched["cleared_rules_count"] = rst_res["cleared_rules_count"]

                explicit_rules_path = str(ctx.arguments.get("rules_path") or "").strip()
                if explicit_rules_path:
                    explicit_res = self.collect_project_rules_explicit(
                        explicit_rules_path,
                        session_key=session_key,
                        caller=ctx.caller,
                        prefix=prefix,
                        exposed=exposed,
                        session_hint=ctx.session_hint,
                    )
                    if explicit_res.get("blocked_by_guardrail"):
                        return self._track_streak_and_sidebands(
                            ctx,
                            session_key,
                            base,
                            explicit_rules_path,
                            explicit_res,
                            prefix,
                            exposed,
                            skip_auto_rules=True,
                        )
                    if "_project_instructions" in explicit_res:
                        top_exp: Dict[str, Any] = {"_project_instructions": explicit_res["_project_instructions"]}
                        if "ctx_rev" in explicit_res:
                            top_exp["ctx_rev"] = explicit_res["ctx_rev"]
                        enriched = {
                            **top_exp,
                            **enriched,
                            "rules_path": explicit_res["rules_path"],
                            "rules_found": True,
                            "rules_count": explicit_res["rules_count"],
                            "project_rules_mode": explicit_res.get("project_rules_mode", DEFAULT_PROJECT_RULES_MODE),
                        }
                    else:
                        enriched = {
                            **enriched,
                            "rules_path": explicit_res.get("rules_path", explicit_rules_path),
                            "rules_found": False,
                            "rules_count": 0,
                            "rules_message": explicit_res.get("message", ""),
                            "project_rules_mode": explicit_res.get("project_rules_mode", DEFAULT_PROJECT_RULES_MODE),
                        }
                    enriched["project_rules_state"] = self.snapshot_project_rules_state(
                        session_key=session_key if explicit_id else "",
                        caller=explicit_id,
                    )
                    return self._track_streak_and_sidebands(
                        ctx,
                        session_key,
                        base,
                        explicit_rules_path,
                        enriched,
                        prefix,
                        exposed,
                        skip_auto_rules=True,
                    )

                enriched["project_rules_state"] = self.snapshot_project_rules_state(
                    session_key=session_key if explicit_id else "",
                    caller=explicit_id,
                )

            if base == "write_file" and resolved_path:
                eff_mode = str(enriched.get("mode") or ctx.arguments.get("mode") or "overwrite").strip().lower()
                eff_c = (ctx.caller or "").strip()
                np_w = self._norm_path(resolved_path)
                with self._lock:
                    was_known = np_w in self._session_known_files.get(session_key, set())
                    if not was_known and eff_c:
                        was_known = (f"caller:{eff_c}", np_w) in self._read_timestamps
                undo_cmd = sanitize_ghost_tool_mentions(
                    f"{prefix}_manage_files(action='undo', path='{resolved_path}')",
                    exposed,
                    prefix=prefix,
                )
                if enriched.get("shrink_warning"):
                    enriched["undo_hint"] = undo_cmd
                    if isinstance(enriched.get("warning"), str):
                        enriched["warning"] = sanitize_ghost_tool_mentions(enriched["warning"], exposed, prefix=prefix)
                if (
                    self._enforce_unread_overwrite
                    and bool(enriched.get("existed_before"))
                    and eff_mode == "overwrite"
                    and not was_known
                    and not bool(ctx.arguments.get("overwrite_unread", False))
                    and not str(ctx.arguments.get("expected_sha256") or "").strip()
                ):
                    unread_msg = sanitize_ghost_tool_mentions(
                        f"Overwrote existing file `{Path(resolved_path).name}` without reading it first in this session; "
                        f"pre-edit backup snapshot was saved and can be restored anytime via {undo_cmd}.",
                        exposed,
                        prefix=prefix,
                    )
                    enriched["unread_overwrite_warning"] = True
                    enriched["undo_hint"] = undo_cmd
                    prev_warn = str(enriched.get("warning") or "").strip()
                    enriched["warning"] = f"{prev_warn} {unread_msg}".strip() if prev_warn else unread_msg

            if base in READ_TRACKING_TOOLS and resolved_path:
                self.record_read(session_key, ctx.caller, resolved_path)
            elif base in WRITE_MUTATION_TOOLS and not enriched.get("dry_run") and enriched.get("action") not in ("list", "mkdir") and act_arg != "mkdir":
                if isinstance(enriched.get("changes"), list):
                    for ch in enriched["changes"]:
                        if isinstance(ch, dict) and ch.get("path"):
                            p_ch = str(ch["path"])
                            is_code_ch = _is_code_file_requiring_verification(p_ch)
                            touched_code_file = touched_code_file or is_code_ch
                            self.record_write(
                                session_key,
                                ctx.caller,
                                p_ch,
                                ctx.resolved_name,
                                str(ch.get("sha256") or ""),
                                mark_verification_dirty=is_code_ch,
                            )
                elif isinstance(enriched.get("results"), list):
                    for r_it in enriched["results"]:
                        if isinstance(r_it, dict) and r_it.get("path"):
                            p_it = str(r_it["path"])
                            is_code_it = _is_code_file_requiring_verification(p_it)
                            touched_code_file = touched_code_file or is_code_it
                            self.record_write(
                                session_key,
                                ctx.caller,
                                p_it,
                                ctx.resolved_name,
                                str(r_it.get("sha256") or ""),
                                mark_verification_dirty=is_code_it,
                            )
                elif resolved_path:
                    target_for_code_chk = str(enriched.get("destination") or resolved_path)
                    is_code_p = _is_code_file_requiring_verification(target_for_code_chk)
                    touched_code_file = is_code_p
                    self.record_write(
                        session_key,
                        ctx.caller,
                        target_for_code_chk,
                        ctx.resolved_name,
                        str(enriched.get("sha256") or ""),
                        mark_verification_dirty=is_code_p,
                    )
            elif base == "run_command" and int(enriched.get("exit_code", 0) or 0) == 0:
                if is_verification_command(str(ctx.arguments.get("command") or "")):
                    self.record_test_pass(session_key, ctx.caller)
            elif base == "run_python" and int(enriched.get("exit_code", 0) or 0) == 0:
                code_s = str(ctx.arguments.get("code") or "")
                if "pytest" in code_s or "unittest" in code_s or "assert " in code_s:
                    self.record_test_pass(session_key, ctx.caller)

        return self._track_streak_and_sidebands(
            ctx,
            session_key,
            base,
            resolved_path,
            enriched,
            prefix,
            exposed,
            touched_code_file=touched_code_file,
        )

    def _track_streak_and_sidebands(
        self,
        ctx: ToolCallContext,
        session_key: str,
        base: str,
        resolved_path: str,
        payload: Dict[str, Any],
        prefix: str,
        exposed: Optional[Set[str]],
        *,
        touched_code_file: bool = False,
        skip_auto_rules: bool = False,
    ) -> Dict[str, Any]:
        out = dict(payload)
        is_ok = bool(out.get("ok", True))
        act_now = str(out.get("action") or ctx.arguments.get("action") or "").strip().lower()
        is_bg_kill_or_query = (
            (base == "bg_command" and act_now in ("kill", "status", "list"))
            or bool(out.get("killed"))
            or str(out.get("status") or "").strip().lower() == "killed"
        )
        if (
            "exit_code" in out
            and out.get("exit_code") not in (0, None)
            and not out.get("promoted_to_background")
            and not (is_bg_kill_or_query and out.get("ok", True) is not False)
        ):
            is_ok = False

        target_key = self._norm_path(resolved_path) or base
        target_label = Path(resolved_path).name if (resolved_path and Path(resolved_path).name) else base
        args_fp = hashlib.sha256(
            json.dumps(
                {k: v for k, v in sorted(ctx.arguments.items()) if k not in ("caller", "session_id", "ctx_rev")},
                default=str,
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()[:16]

        loop_warn = ""
        peer_items: List[Dict[str, Any]] = []
        attach_dirty = False
        eff_c = (ctx.caller or "").strip()

        with self._lock:
            streak_k = (session_key, target_key)
            if not is_ok:
                prev = self._error_streaks.get(streak_k, {"count": 0, "identical_count": 0, "last_fp": ""})
                new_cnt = int(prev.get("count", 0)) + 1
                same_args = bool(prev.get("last_fp") == args_fp)
                ident_cnt = (int(prev.get("identical_count", 1)) + 1) if same_args else 1
                self._error_streaks[streak_k] = {
                    "count": new_cnt,
                    "identical_count": ident_cnt,
                    "last_fp": args_fp,
                }
                if same_args and ident_cnt >= 2:
                    raw_w = (
                        f"[LOOP GUARD ({ident_cnt} identical failed calls on {target_label})]: "
                        f"Stop retrying identical arguments. Inspect actual disk state with "
                        f"{prefix}_read_file / {prefix}_code_intel or check path via {prefix}_find_files."
                    )
                    loop_warn = sanitize_ghost_tool_mentions(raw_w, exposed, prefix=prefix)
                elif new_cnt >= 2:
                    raw_w = (
                        f"[RETRY HINT ({new_cnt} consecutive errors on {target_label})]: "
                        f"Follow `hint` above or inspect current file lines with {prefix}_read_file / {prefix}_code_intel."
                    )
                    loop_warn = sanitize_ghost_tool_mentions(raw_w, exposed, prefix=prefix)
            else:
                self._error_streaks.pop(streak_k, None)

            if (
                is_ok
                and touched_code_file
                and base in WRITE_MUTATION_TOOLS
                and not out.get("dry_run")
                and act_now not in ("list", "mkdir")
            ):
                attach_dirty = bool(
                    self._dirty_since_last_test.get(session_key, False)
                    or (eff_c and self._dirty_since_last_test.get(f"caller:{eff_c}", False))
                )

            cur_idx = self._peer_cursor.get(session_key, len(self._mutation_log))
            if cur_idx < len(self._mutation_log):
                seen_p: Set[str] = set()
                for item in reversed(self._mutation_log[cur_idx:]):
                    it_c = str(item.get("caller") or "")
                    it_s = str(item.get("session_key") or "")
                    if (eff_c and it_c and it_c != eff_c) or (not eff_c and it_s != session_key):
                        np_i = str(item.get("norm_path") or "")
                        if np_i and np_i not in seen_p:
                            seen_p.add(np_i)
                            peer_items.append(
                                {
                                    "path": item["path"],
                                    "caller": it_c or it_s,
                                    "tool": item["tool"],
                                    "sha256_prefix": item["sha256_prefix"],
                                }
                            )
                peer_items.reverse()
                self._peer_cursor[session_key] = len(self._mutation_log)

        if attach_dirty:
            out["verification_state"] = VERIFICATION_DIRTY_MESSAGE
        if peer_items:
            out["_peer_updates"] = peer_items[:10]
        if loop_warn:
            out["_loop_guard_warning"] = loop_warn

        blocked_by_security = bool(
            out.get("blocked_by_guardrail")
            or out.get("blocked_by_permission_tier")
            or out.get("blocked_by_oauth_scope")
            or out.get("blocked_by_readonly_endpoint")
            or out.get("blocked_by_tool_filter")
        )
        if not blocked_by_security and not skip_auto_rules:
            bundle = self._collect_project_instructions_bundle(
                ctx=ctx,
                session_key=session_key,
                base=base,
                resolved_path=resolved_path,
                out=out,
                prefix=prefix,
                exposed=exposed,
                is_ok=is_ok,
            )
            if bundle:
                out = _merge_rules_bundle_top(bundle, out)
        if not blocked_by_security:
            out = self._attach_mindboard_sideband(
                ctx,
                out,
                target_summary=resolved_path or base,
            )
        return out

    def after_remote_call(
        self,
        ctx: ToolCallContext,
        result: Any,
        duration_ms: float,
    ) -> Any:
        """Ensure `_project_instructions` / `_project_rules_hint` / `ctx_rev` is top-positioned on `route_mode == 'remote'` calls."""
        _ = duration_ms
        if isinstance(result, dict):
            mode, _ = self._get_project_rules_mode()
            if mode == "off":
                if any(k in result for k in _ALL_RULES_SIDEBAND_KEYS):
                    return {k: v for k, v in result.items() if k not in _ALL_RULES_SIDEBAND_KEYS}
                return result
            if mode == "hint" and "_project_instructions" in result:
                result = {k: v for k, v in result.items() if k not in ("_project_instructions", "ctx_rev", "_project_rules_ref")}
            existing_bundle = {k: result[k] for k in _ALL_RULES_SIDEBAND_KEYS if k in result}
            if existing_bundle:
                rest = {k: v for k, v in result.items() if k not in _ALL_RULES_SIDEBAND_KEYS}
                return _merge_rules_bundle_top(existing_bundle, rest)
            blocked_by_security = bool(
                result.get("blocked_by_guardrail")
                or result.get("blocked_by_permission_tier")
                or result.get("blocked_by_oauth_scope")
                or result.get("blocked_by_readonly_endpoint")
                or result.get("blocked_by_tool_filter")
            )
            if blocked_by_security:
                return result
            prefix, exposed, _ = self._active_policy_snapshot(ctx)
            session_key = self._resolve_ctx_session_key(ctx)
            base = strip_tool_prefix(ctx.base_name, prefix=prefix)
            raw_target = str(result.get("path") or _extract_primary_raw_target(ctx.arguments) or "").strip()
            is_ok = bool(result.get("ok", True))
            bundle = self._collect_project_instructions_bundle(
                ctx=ctx,
                session_key=session_key,
                base=base,
                resolved_path=raw_target,
                out=result,
                prefix=prefix,
                exposed=exposed,
                is_ok=is_ok,
            )
            if bundle:
                return _merge_rules_bundle_top(bundle, result)
        return result

    def _get_project_rules_mode(self, policy: Optional[Any] = None) -> Tuple[str, Dict[str, Any]]:
        pol_snap: Dict[str, Any] = {}
        if self._policy_getter is not None:
            try:
                raw_p = self._policy_getter()
                if isinstance(raw_p, dict):
                    pol_snap = dict(raw_p)
            except Exception:
                pol_snap = {}

        env_mode = resolve_env_project_rules_mode()
        if env_mode is not None:
            return env_mode, pol_snap

        if policy is not None:
            if hasattr(policy, "project_rules_mode"):
                return normalize_project_rules_mode(getattr(policy, "project_rules_mode", DEFAULT_PROJECT_RULES_MODE)), pol_snap
            if hasattr(policy, "auto_inject_project_rules"):
                return ("auto" if bool(getattr(policy, "auto_inject_project_rules", False)) else "off"), pol_snap

        if "project_rules_mode" in pol_snap and pol_snap["project_rules_mode"] is not None:
            return normalize_project_rules_mode(pol_snap["project_rules_mode"]), pol_snap
        if "auto_inject_project_rules" in pol_snap and pol_snap["auto_inject_project_rules"] is not None:
            val = pol_snap["auto_inject_project_rules"]
            return ("auto" if parse_bool_flag(val, default=False) else "off"), pol_snap

        eff_pol = self._policy or getattr(self._guard, "policy", None)
        if eff_pol is not None:
            if hasattr(eff_pol, "project_rules_mode"):
                return normalize_project_rules_mode(getattr(eff_pol, "project_rules_mode", DEFAULT_PROJECT_RULES_MODE)), pol_snap
            if hasattr(eff_pol, "auto_inject_project_rules"):
                return ("auto" if bool(getattr(eff_pol, "auto_inject_project_rules", False)) else "off"), pol_snap

        return DEFAULT_PROJECT_RULES_MODE, pol_snap

    def _is_auto_inject_rules_enabled(self) -> Tuple[bool, Dict[str, Any]]:
        mode, pol_snap = self._get_project_rules_mode()
        return mode == "auto", pol_snap

    def _configured_workspace_roots(self, pol_snap: Dict[str, Any]) -> Tuple[List[Path], Set[str]]:
        raw_candidates: List[Any] = []
        for k in ("workspace_roots", "readonly_workspace_roots"):
            v = pol_snap.get(k)
            if isinstance(v, (list, tuple, set)):
                raw_candidates.extend(v)
        eff_pol = self._policy or getattr(self._guard, "policy", None)
        if eff_pol is not None:
            for attr_n in ("workspace_roots", "readonly_workspace_roots"):
                v_attr = getattr(eff_pol, attr_n, None)
                if isinstance(v_attr, (list, tuple, set)):
                    raw_candidates.extend(v_attr)
        if self._guard is not None:
            raw_candidates.extend(getattr(self._guard, "workspace_roots", ()) or ())
            raw_candidates.extend(getattr(self._guard, "readonly_workspace_roots", ()) or ())

        roots: List[Path] = []
        norms: Set[str] = set()
        for item in raw_candidates:
            s = _strip_win_ext_prefix(str(item or "").strip())
            if not s:
                continue
            try:
                rp = _clean_resolved_path(Path(s).expanduser())
            except OSError:
                continue
            if rp.parent == rp:
                continue
            nc = _norm_clean_path(rp)
            if nc and nc not in norms:
                norms.add(nc)
                roots.append(rp)
        return roots, norms

    def _extract_subpaths_from_command_or_code(
        self,
        text_blob: str,
        *,
        base_cwd: Optional[Path],
        ws_roots: Sequence[Path],
        explicit_ws_norms: Set[str],
        restrict_to_ws: bool,
    ) -> List[str]:
        """Extract authorized sub-project paths embedded in `command` or `code` when `cwd` is empty or umbrella root."""
        if not text_blob or not text_blob.strip():
            return []

        raw_found: List[str] = []
        for rx in (_QUOTED_WIN_PATH_RE, _UNQUOTED_WIN_PATH_RE, _QUOTED_POSIX_PATH_RE, _UNQUOTED_POSIX_PATH_RE):
            for m in rx.finditer(text_blob):
                tok = m.group(1).strip().rstrip(".,;:)]}'\"")
                if "\\\\" in tok:
                    tok = tok.replace("\\\\", "\\")
                if tok:
                    raw_found.append(tok)

        if base_cwd is not None:
            for m_rel in _REL_SUBPATH_TOKEN_RE.finditer(text_blob):
                rel_tok = (m_rel.group(1) or m_rel.group(2) or "").strip().strip("\"'`").rstrip(".,;:)]")
                if not rel_tok or rel_tok in (".", "..") or "://" in rel_tok:
                    continue
                if rel_tok.startswith("-"):
                    continue
                cand_rel = base_cwd / rel_tok.replace("\\", os.sep).replace("/", os.sep)
                try:
                    if cand_rel.exists() or (cand_rel.parent != base_cwd and cand_rel.parent.exists()):
                        raw_found.append(str(cand_rel))
                except OSError:
                    continue

        deeper_matches: List[str] = []
        exact_matches: List[str] = []
        seen_norms: Set[str] = set()
        base_cwd_norm = ""
        if base_cwd is not None:
            try:
                base_cwd_norm = os.path.normcase(str(base_cwd.resolve())).rstrip("\\/")
            except OSError:
                base_cwd_norm = ""

        for cand_s in raw_found:
            try:
                p_obj = Path(cand_s).expanduser()
                if not p_obj.is_absolute():
                    if base_cwd is None:
                        continue
                    p_obj = (base_cwd / p_obj).resolve()
                else:
                    p_obj = p_obj.resolve()
            except Exception:
                continue

            p_norm = os.path.normcase(str(p_obj)).rstrip("\\/")
            if not p_norm or p_norm in seen_norms:
                continue
            if restrict_to_ws and ws_roots and not _is_path_within_roots(p_obj, ws_roots):
                continue
            if not restrict_to_ws and not p_obj.exists() and not p_obj.parent.exists():
                continue

            seen_norms.add(p_norm)
            if p_norm not in explicit_ws_norms and (not base_cwd_norm or p_norm != base_cwd_norm):
                deeper_matches.append(str(p_obj))
            else:
                exact_matches.append(str(p_obj))

        if deeper_matches:
            return deeper_matches[:6]
        return exact_matches[:4]

    def _extract_candidate_target_paths(
        self,
        *,
        ctx: ToolCallContext,
        base: str,
        resolved_path: str,
        out: Dict[str, Any],
        ws_roots: Sequence[Path],
        explicit_ws_norms: Set[str],
        primary_ws: Optional[Path],
        restrict_to_ws: bool,
    ) -> List[str]:
        # Pure `get_status()` must NEVER bind `primary_ws` or prematurely consume umbrella rules.
        if base == "get_status":
            explicit_status_p = str(
                ctx.arguments.get("path")
                or ctx.arguments.get("project_path")
                or ctx.arguments.get("directory")
                or ctx.arguments.get("root")
                or ctx.arguments.get("cwd")
                or ctx.arguments.get("workdir")
                or ctx.arguments.get("project_dir")
                or ""
            ).strip()
            if explicit_status_p and explicit_status_p != ".":
                return [explicit_status_p]
            return []

        explicit_targets: List[str] = []
        had_dot_target = False

        def _push_explicit(raw_v: Any) -> None:
            nonlocal had_dot_target
            s_v = str(raw_v or "").strip()
            if not s_v:
                return
            if s_v == ".":
                had_dot_target = True
                return
            if s_v not in explicit_targets:
                explicit_targets.append(s_v)

        for direct_k in (
            "path",
            "file_path",
            "filepath",
            "target_path",
            "project_path",
            "directory",
            "root",
            "source",
            "src",
            "destination",
            "dst",
        ):
            _push_explicit(ctx.arguments.get(direct_k))

        edits_arg = ctx.arguments.get("edits")
        if isinstance(edits_arg, list):
            for ed_item in edits_arg[:64]:
                if isinstance(ed_item, dict):
                    _push_explicit(ed_item.get("path") or ed_item.get("file_path") or ed_item.get("target_path"))

        for list_k in ("paths", "files"):
            arr_v = ctx.arguments.get(list_k)
            if isinstance(arr_v, (list, tuple)):
                for el in arr_v[:64]:
                    if isinstance(el, str):
                        _push_explicit(el)
                    elif isinstance(el, dict):
                        _push_explicit(el.get("path") or el.get("file_path") or el.get("target_path"))

        patch_txt = ctx.arguments.get("patch_text")
        if isinstance(patch_txt, str) and patch_txt.strip():
            for m_p in _PATCH_HEADER_PATH_RE.finditer(patch_txt):
                _push_explicit(m_p.group(1).strip())

        for out_k in ("path", "failed_path", "project_path", "directory", "root"):
            _push_explicit(out.get(out_k))

        for out_list_k in ("changes", "results"):
            out_arr = out.get(out_list_k)
            if isinstance(out_arr, list):
                for ch_it in out_arr[:64]:
                    if isinstance(ch_it, dict):
                        _push_explicit(ch_it.get("path"))

        if explicit_targets:
            return explicit_targets[:32]

        cwd_raw = str(ctx.arguments.get("cwd") or out.get("cwd") or "").strip()
        base_cwd: Optional[Path] = primary_ws
        if cwd_raw and cwd_raw != ".":
            try:
                if self._guard is not None:
                    base_cwd = self._guard.normalize_target_path(cwd_raw)
                else:
                    p_cwd = Path(cwd_raw).expanduser()
                    base_cwd = (primary_ws / p_cwd).resolve() if (not p_cwd.is_absolute() and primary_ws) else p_cwd.resolve()
            except Exception:
                base_cwd = primary_ws

        cwd_is_umbrella = False
        if base_cwd is not None:
            try:
                c_norm = os.path.normcase(str(base_cwd.resolve())).rstrip("\\/")
                cwd_is_umbrella = (c_norm in explicit_ws_norms) and not _has_git_marker(base_cwd)
            except OSError:
                cwd_is_umbrella = False

        cmd_part = str(ctx.arguments.get("command") or "")
        if cmd_part.strip():
            cwd_is_default_or_umbrella = (not cwd_raw or cwd_raw == ".") or cwd_is_umbrella
            if cwd_is_default_or_umbrella:
                extracted_sub = self._extract_subpaths_from_command_or_code(
                    cmd_part,
                    base_cwd=base_cwd,
                    ws_roots=ws_roots,
                    explicit_ws_norms=explicit_ws_norms,
                    restrict_to_ws=restrict_to_ws,
                )
                if extracted_sub:
                    return extracted_sub

        if base in ("run_command", "run_python", "bg_command", "batch_probe") and cwd_is_umbrella:
            return []

        if cwd_raw and cwd_raw != ".":
            return [cwd_raw]
        if resolved_path and resolved_path != ".":
            return [resolved_path]
        if primary_ws is not None and (had_dot_target or base in _DEFAULT_WORKSPACE_TARGET_TOOLS):
            return [str(primary_ws)]
        return []

    @staticmethod
    def _build_first_touch_rules_hint(
        unseen_docs: Sequence[Tuple[Path, _CachedRuleDoc]],
        *,
        prefix: str = "pc",
        exposed: Optional[Set[str]] = None,
    ) -> str:
        eff_p = (prefix or "").strip().rstrip("_")
        p_tool = f"{eff_p}_" if eff_p else ""
        clean_paths: List[str] = []
        for _, doc in unseen_docs:
            cp = _strip_win_ext_prefix(str(doc.path)).replace("\r", "").replace("\n", "")
            if cp and cp not in clean_paths:
                clean_paths.append(cp)
        if not clean_paths:
            return ""
        proj_dir = _strip_win_ext_prefix(str(unseen_docs[0][0])).replace("\r", "").replace("\n", "")

        def _short_tail(raw_s: str, max_len: int = 56) -> str:
            if len(raw_s) <= max_len:
                return raw_s
            p_obj = Path(raw_s)
            parts = p_obj.parts
            tail = "/".join(parts[-2:]) if len(parts) >= 2 else p_obj.name
            s_out = f".../{tail}"
            return s_out if len(s_out) <= max_len else f".../{p_obj.name}"[:max_len]

        def _render(p_disp: str, d_disp: str) -> str:
            raw_msg = (
                f"Project rule file(s) found: {p_disp}. "
                f"Read and follow them via {p_tool}get_status(rules_path='{d_disp}') or {p_tool}read_file if relevant."
            )
            return sanitize_ghost_tool_mentions(raw_msg, exposed, prefix=prefix).replace("\r", " ").replace("\n", " ")

        full_list = ", ".join(clean_paths[:2]) + (f" (+{len(clean_paths) - 2} more)" if len(clean_paths) > 2 else "")
        cand = _render(full_list, proj_dir or "<dir>")
        if len(cand) < 220:
            return cand
        cand2 = _render(full_list, "<dir>")
        if len(cand2) < 220:
            return cand2
        first_only = clean_paths[0] + (f" (+{len(clean_paths) - 1} more)" if len(clean_paths) > 1 else "")
        cand3 = _render(first_only, "<dir>")
        if len(cand3) < 220:
            return cand3
        short_first = _short_tail(clean_paths[0], 54) + (f" (+{len(clean_paths) - 1} more)" if len(clean_paths) > 1 else "")
        cand4 = _render(short_first, "<dir>")
        return cand4[:218]

    @staticmethod
    def _build_lightweight_reminder(doc: _CachedRuleDoc, prefix: str = "pc") -> str:
        eff_p = (prefix or "").strip().rstrip("_")
        p_tool = f"{eff_p}_" if eff_p else ""
        reload_tail = f"; reload via {p_tool}get_status(rules_path='<dir>') if compacted"
        raw_p = str(doc.path)
        if len(raw_p) > 72:
            parts = doc.path.parts
            tail_parts = "/".join(parts[-3:]) if len(parts) >= 3 else doc.path.name
            disp_p = f".../{tail_parts}"
        else:
            disp_p = raw_p
        core = f"[Project Rules Reminder] {disp_p} (sha256={doc.sha256_16[:12]})"
        rem_no_head = core + reload_tail
        if len(rem_no_head) <= 215:
            avail_h = 215 - len(rem_no_head) - 3
            heading = doc.top_heading[: max(0, min(40, avail_h))].strip()
            if heading and avail_h >= 6:
                return f"{core} — {heading}{reload_tail}"[:215]
            return rem_no_head[:215]
        return f"[Project Rules Reminder] {doc.path.name} (sha256={doc.sha256_16[:12]}){reload_tail}"[:215]

    def _discover_rule_docs_for_targets(
        self,
        cand_raw_list: Sequence[str],
        *,
        ws_roots: Sequence[Path],
        explicit_ws_norms: Set[str],
        primary_ws: Optional[Path],
        restrict_to_ws: bool,
    ) -> Tuple[List[Tuple[Path, _CachedRuleDoc, Path]], Dict[str, Dict[str, Any]], Optional[Path]]:
        discovered_entries: List[Tuple[Path, _CachedRuleDoc, Path]] = []
        seen_phys_in_call: Set[Tuple[Any, ...]] = set()
        repo_order: List[str] = []
        repo_info_by_norm: Dict[str, Dict[str, Any]] = {}
        first_target_p: Optional[Path] = None
        sep = os.sep

        for cand_raw in cand_raw_list:
            clean_cand_raw = _strip_win_ext_prefix(str(cand_raw or "").strip())
            if not clean_cand_raw:
                continue
            target_p: Optional[Path] = None
            try:
                if self._guard is not None:
                    target_p = Path(_strip_win_ext_prefix(str(self._guard.normalize_target_path(clean_cand_raw))))
                else:
                    p_in = Path(clean_cand_raw).expanduser()
                    if not p_in.is_absolute() and primary_ws is not None:
                        target_p = _clean_resolved_path(primary_ws / p_in)
                    else:
                        target_p = _clean_resolved_path(p_in)
            except Exception:
                try:
                    raw_san = clean_cand_raw.split("\x00", 1)[0].strip()
                    if raw_san:
                        p_fb = Path(raw_san).expanduser()
                        if not p_fb.is_absolute() and primary_ws is not None:
                            target_p = primary_ws / p_fb
                        else:
                            target_p = p_fb
                except Exception:
                    target_p = None
            if target_p is None:
                continue

            try:
                if target_p.exists():
                    target_dir = target_p if target_p.is_dir() else target_p.parent
                else:
                    cur_anc = target_p.parent
                    while not cur_anc.exists() and cur_anc.parent != cur_anc:
                        cur_anc = cur_anc.parent
                    if not cur_anc.exists() or not cur_anc.is_dir():
                        continue
                    target_dir = cur_anc
                target_dir = _clean_resolved_path(target_dir)
                if self._guard is not None and self._guard.check_path_access(target_dir, mode="read", tool_name="read_file") is not None:
                    continue
            except OSError:
                continue

            td_norm = _norm_clean_path(target_dir)
            matching_ws_root: Optional[Path] = None
            best_len = -1
            for wr in ws_roots:
                wr_norm = _norm_clean_path(wr)
                if td_norm == wr_norm or td_norm.startswith(wr_norm + sep):
                    if len(wr_norm) > best_len:
                        best_len = len(wr_norm)
                        matching_ws_root = wr

            if restrict_to_ws and ws_roots and matching_ws_root is None:
                continue

            chain_up: List[Path] = []
            git_boundary: Optional[Path] = None
            match_ws_norm = _norm_clean_path(matching_ws_root) if matching_ws_root is not None else ""
            curr = target_dir
            for _ in range(64):
                if _is_unsafe_climb_boundary(curr, explicit_ws_norms):
                    break
                chain_up.append(curr)
                if _has_git_marker(curr):
                    git_boundary = curr
                    break
                if match_ws_norm and _norm_clean_path(curr) == match_ws_norm:
                    break
                parent = curr.parent
                if parent == curr:
                    break
                curr = parent

            if not chain_up:
                continue

            dirs_top_down = list(reversed(chain_up))
            cand_proj_root = git_boundary if git_boundary is not None else dirs_top_down[0]
            local_docs: List[Tuple[Path, _CachedRuleDoc]] = []
            for d in dirs_top_down:
                doc_paths = find_directory_rule_docs(
                    d,
                    guard=self._guard,
                    explicit_ws_norms=explicit_ws_norms,
                    ws_roots=ws_roots,
                    restrict_to_ws=restrict_to_ws,
                    project_root=cand_proj_root,
                )
                for dp in doc_paths:
                    cached_doc = _load_cached_rule_doc(dp, guard=self._guard)
                    if cached_doc is None:
                        continue
                    if cached_doc.phys_id in seen_phys_in_call:
                        continue
                    seen_phys_in_call.add(cached_doc.phys_id)
                    local_docs.append((d, cached_doc))

            eff_proj_root = _clean_resolved_path(
                git_boundary if git_boundary is not None else (local_docs[0][0] if local_docs else dirs_top_down[0])
            )
            if first_target_p is None:
                first_target_p = target_p

            p_norm_k = _norm_clean_path(eff_proj_root)
            if p_norm_k not in repo_info_by_norm:
                repo_order.append(p_norm_k)
                repo_info_by_norm[p_norm_k] = {
                    "root": eff_proj_root,
                    "targets": [target_p],
                    "had_primary_docs": bool(local_docs),
                    "rule_files_index": [],
                    "matched_rule_snippets": [],
                }
            else:
                repo_info_by_norm[p_norm_k]["targets"].append(target_p)
                if local_docs:
                    repo_info_by_norm[p_norm_k]["had_primary_docs"] = True

            for _d, c_doc in local_docs:
                discovered_entries.append((eff_proj_root, c_doc, target_p))

        # Scan `.claude/rules` and `.cursor/rules` independently for EVERY distinct `project_root` touched in this call
        for p_norm_k in repo_order:
            rinfo = repo_info_by_norm[p_norm_k]
            r_root: Path = rinfo["root"]
            r_targets: List[Path] = rinfo["targets"]
            r_idx, r_matched = _scan_project_rules_dirs(
                r_root,
                r_targets,
                ws_roots=ws_roots,
                restrict_to_ws=restrict_to_ws,
                guard=self._guard,
            )
            rinfo["rule_files_index"] = r_idx
            rinfo["matched_rule_snippets"] = r_matched
            if not rinfo["had_primary_docs"] and r_idx:
                idx_lines = [f"- `{rel_p}`" for rel_p in r_idx]
                body_parts = ["# Project Rules Directory Index", *idx_lines]
                for m_rel, m_body in r_matched:
                    body_parts.append(f"\n## {m_rel}\n{m_body}")
                synth_text = "\n".join(body_parts) + "\n"
                synth_sha = hashlib.sha256(synth_text.encode("utf-8")).hexdigest()[:16]
                synth_path = r_root / r_idx[0]
                synth_key = f"rules_index:{p_norm_k}"
                synth_doc = _CachedRuleDoc(
                    path=synth_path,
                    phys_id=("synth", synth_key),
                    doc_key=synth_key,
                    sha256_16=synth_sha,
                    sanitized_text=synth_text,
                    outline=tuple(_extract_markdown_heading_outline(synth_text)),
                    total_lines=max(1, len(synth_text.splitlines())),
                    top_heading="Project Rules Directory Index",
                )
                discovered_entries.append((r_root, synth_doc, r_targets[0]))

        return discovered_entries, repo_info_by_norm, first_target_p

    def _format_injected_rule_items(
        self,
        to_inject: Sequence[Tuple[Path, _CachedRuleDoc]],
        *,
        repo_info_by_norm: Dict[str, Dict[str, Any]],
        session_key: str,
        caller: str,
        prefix: str,
        exposed: Optional[Set[str]],
    ) -> List[Dict[str, Any]]:
        # Leaf-First budget allocation: strictly cap total output across all items + snippets at `<= 12,288` chars!
        remaining_budget = PROJECT_RULE_INLINE_MAX_CHARS
        formatted_by_idx: Dict[int, Dict[str, Any]] = {}
        n_inject = len(to_inject)
        for idx in range(n_inject - 1, -1, -1):
            proj_r, c_doc = to_inject[idx]
            if idx == 0:
                doc_budget = remaining_budget
            else:
                per_anc = (
                    _ANCESTOR_BUDGET_RESERVE_CHARS
                    if remaining_budget >= (idx + 1) * _ANCESTOR_BUDGET_RESERVE_CHARS
                    else max(256, remaining_budget // (idx + 1))
                )
                ancestor_reserve = min(remaining_budget, idx * per_anc)
                doc_budget = max(0, min(remaining_budget, remaining_budget - ancestor_reserve))
            formatted_item = _format_rule_doc_item(
                c_doc,
                project_root=proj_r,
                char_budget=doc_budget,
                prefix=prefix,
                exposed=exposed,
            )
            formatted_by_idx[idx] = formatted_item
            remaining_budget = max(0, remaining_budget - len(str(formatted_item.get("content") or "")))

        injected_items: List[Dict[str, Any]] = []
        first_item_by_proj: Dict[str, Tuple[Dict[str, Any], _CachedRuleDoc]] = {}
        for idx in range(n_inject):
            proj_r, c_doc = to_inject[idx]
            self.record_read(session_key, caller, _strip_win_ext_prefix(str(c_doc.path)))
            fmt_it = formatted_by_idx[idx]
            injected_items.append(fmt_it)
            pn_r = _norm_clean_path(proj_r)
            if pn_r not in first_item_by_proj:
                first_item_by_proj[pn_r] = (fmt_it, c_doc)

        # Attach `.claude/rules` and `.cursor/rules` index (and matched snippets strictly within `remaining_budget`) per repo!
        for pn_r, (repo_root_item, repo_root_doc) in first_item_by_proj.items():
            rinfo = repo_info_by_norm.get(pn_r)
            if not rinfo:
                continue
            r_idx_list: List[str] = rinfo["rule_files_index"]
            r_matched_list: List[Tuple[str, str]] = rinfo["matched_rule_snippets"]
            if not r_idx_list:
                continue
            repo_root_item["rule_files_index"] = r_idx_list
            if r_matched_list:
                repo_root_item["matched_rule_files"] = [rel_p for rel_p, _ in r_matched_list]
                if not str(repo_root_doc.doc_key).startswith("rules_index:") and not repo_root_item.get("truncated"):
                    old_content = str(repo_root_item.get("content") or "")
                    base_stripped = old_content.rstrip()
                    # Reclaim any stripped trailing whitespace chars accurately
                    avail_snip = max(0, remaining_budget + (len(old_content) - len(base_stripped)) - 1)
                    snippet_blocks: List[str] = []
                    used_snip = 0
                    for rel_p, m_body in r_matched_list:
                        chunk = f"\n\n[Matched Rule `{rel_p}`]:\n{m_body}"
                        if used_snip + len(chunk) <= avail_snip:
                            snippet_blocks.append(chunk)
                            used_snip += len(chunk)
                    if snippet_blocks:
                        new_content = base_stripped + "".join(snippet_blocks) + "\n"
                        delta = len(new_content) - len(old_content)
                        if delta <= remaining_budget:
                            repo_root_item["content"] = new_content
                            remaining_budget = max(0, remaining_budget - max(0, delta))

        return injected_items

    def collect_project_rules_explicit(
        self,
        rules_path: str,
        *,
        session_key: str,
        caller: str = "",
        prefix: str = "",
        exposed: Optional[Set[str]] = None,
        session_hint: str = "",
    ) -> Dict[str, Any]:
        """L3 on-demand explicit rule retrieval (`get_status(rules_path=...)`).

        Force-returns full project rules (ignoring prior `SEEN` state) while writing fetched `sha256`
        cursors into `SessionSidebandTracker` so subsequent L1 passive calls do not double-inject.
        """
        mode_exp, pol_snap = self._get_project_rules_mode()
        eff_prefix = prefix or (self._guard.tool_prefix if self._guard is not None else "pc")
        ws_roots, explicit_ws_norms = self._configured_workspace_roots(pol_snap)
        primary_ws: Optional[Path] = ws_roots[0] if ws_roots else None
        restrict_to_ws = bool(getattr(self._guard, "restrict_to_workspace", True)) if self._guard is not None else False

        clean_raw = _strip_win_ext_prefix(str(rules_path or "").strip())
        if not clean_raw:
            return {
                "ok": False,
                "rules_path": "",
                "rules_found": False,
                "error": "rules_path must not be empty.",
            }

        try:
            if self._guard is not None:
                target_p = Path(_strip_win_ext_prefix(str(self._guard.normalize_target_path(clean_raw))))
            else:
                p_in = Path(clean_raw).expanduser()
                target_p = _clean_resolved_path(primary_ws / p_in) if (not p_in.is_absolute() and primary_ws is not None) else _clean_resolved_path(p_in)
        except Exception as exc:
            return {
                "ok": False,
                "blocked_by_guardrail": True,
                "rules_path": clean_raw,
                "rules_found": False,
                "error": f"[GUARD PATH]: Invalid rules_path `{clean_raw}` ({exc}).",
            }

        clean_target_str = _strip_win_ext_prefix(str(target_p))
        if self._guard is not None:
            g_err = self._guard.check_path_access(target_p, mode="read", tool_name="get_status")
            if g_err is None and target_p.exists():
                try:
                    real_tp = _clean_resolved_path(target_p)
                    g_err = self._guard.check_path_access(real_tp, mode="read", tool_name="get_status")
                except OSError:
                    pass
            if g_err is not None:
                return {
                    "ok": False,
                    "blocked_by_guardrail": True,
                    "rules_path": clean_target_str,
                    "rules_found": False,
                    "error": sanitize_ghost_tool_mentions(g_err, exposed, prefix=eff_prefix),
                }

        if restrict_to_ws and ws_roots:
            chk_p = target_p
            if not chk_p.exists():
                anc = chk_p.parent
                while not anc.exists() and anc.parent != anc:
                    anc = anc.parent
                chk_p = anc
            if not _is_path_within_roots(chk_p, ws_roots):
                raw_oob = (
                    f"[GUARD SANDBOX]: Path `{clean_target_str}` is outside allowed workspace roots; "
                    f"inspect allowed roots via {eff_prefix}_get_status."
                )
                return {
                    "ok": False,
                    "blocked_by_guardrail": True,
                    "rules_path": clean_target_str,
                    "rules_found": False,
                    "error": sanitize_ghost_tool_mentions(raw_oob, exposed, prefix=eff_prefix),
                }

        discovered_entries, repo_info_by_norm, _ = self._discover_rule_docs_for_targets(
            [clean_target_str],
            ws_roots=ws_roots,
            explicit_ws_norms=explicit_ws_norms,
            primary_ws=primary_ws,
            restrict_to_ws=restrict_to_ws,
        )
        if not discovered_entries:
            return {
                "ok": True,
                "rules_path": clean_target_str,
                "rules_found": False,
                "rules_count": 0,
                "project_rules_mode": mode_exp,
                "message": f"No project rule files (AGENTS.md / CLAUDE.md / .claude/rules) found for `{clean_target_str}`.",
            }

        auto_enabled = mode_exp == "auto"
        rules_rev = _compute_rules_rev(discovered_entries, repo_info_by_norm)
        is_explicit_cid = session_key.startswith("sess:cid:")
        eff_c = "" if is_explicit_cid else (caller or "").strip()
        to_inject: List[Tuple[Path, _CachedRuleDoc]] = [(proj_r, c_doc) for proj_r, c_doc, _ in discovered_entries]

        with self._lock:
            now = float(self._clock())
            self._rev_docs_map[rules_rev] = {c_doc.doc_key: c_doc.sha256_16 for _, c_doc, _ in discovered_entries}
            if len(self._rev_docs_map) > 512:
                self._rev_docs_map.pop(next(iter(self._rev_docs_map)), None)
            self._session_last_active_ts[session_key] = now
            if eff_c:
                self._session_last_active_ts[f"caller:{eff_c}"] = now
            sess_map = self._session_injected_rules.setdefault(session_key, {})
            caller_map = self._session_injected_rules.setdefault(f"caller:{eff_c}", {}) if eff_c else None

            if session_key.startswith("sess:tok:"):
                tok_tickets = self._pending_window_tickets.get(session_key)
                if tok_tickets:
                    tok_tickets.pop(0)
                    self._unstarted_windows[session_key] = len(tok_tickets)
                self._tok_last_anon_inject_ts[session_key] = now
            elif is_explicit_cid:
                tok_b_exp = self._extract_tok_bucket(session_hint)
                if tok_b_exp:
                    self._tok_active_cids.setdefault(tok_b_exp, {})[session_key] = now

            touched_proj_norms: List[str] = []
            for proj_root, c_doc in to_inject:
                pn_it = _norm_clean_path(proj_root)
                if pn_it not in touched_proj_norms:
                    touched_proj_norms.append(pn_it)
                rec = {
                    "sha256": c_doc.sha256_16,
                    "last_inject_ts": 0.0,
                    "path": _strip_win_ext_prefix(str(c_doc.path)),
                    "name": c_doc.path.name,
                    "top_heading": c_doc.top_heading,
                }
                sess_map[c_doc.doc_key] = rec
                if caller_map is not None:
                    caller_map[c_doc.doc_key] = dict(rec)

            for pn in touched_proj_norms:
                self._project_last_active_ts[(session_key, pn)] = now
                self._project_call_counts[(session_key, pn)] = 1
                if eff_c:
                    self._project_last_active_ts[(f"caller:{eff_c}", pn)] = now

        injected_items = self._format_injected_rule_items(
            to_inject,
            repo_info_by_norm=repo_info_by_norm,
            session_key=session_key,
            caller=eff_c,
            prefix=eff_prefix,
            exposed=exposed,
        )
        out_exp: Dict[str, Any] = {
            "ok": True,
            "rules_path": clean_target_str,
            "rules_found": True,
            "rules_count": len(injected_items),
            "project_rules_mode": mode_exp,
            "_project_instructions": injected_items,
        }
        if auto_enabled:
            out_exp["ctx_rev"] = rules_rev
        return out_exp

    def _collect_project_instructions_bundle(
        self,
        *,
        ctx: ToolCallContext,
        session_key: str,
        base: str,
        resolved_path: str,
        out: Dict[str, Any],
        prefix: str,
        exposed: Optional[Set[str]],
        is_ok: bool = True,
    ) -> Dict[str, Any]:
        mode, pol_snap = self._get_project_rules_mode()
        if mode == "off":
            return {}

        ws_roots, explicit_ws_norms = self._configured_workspace_roots(pol_snap)
        primary_ws: Optional[Path] = ws_roots[0] if ws_roots else None
        restrict_to_ws = bool(getattr(self._guard, "restrict_to_workspace", True)) if self._guard is not None else False

        cand_raw_list = self._extract_candidate_target_paths(
            ctx=ctx,
            base=base,
            resolved_path=resolved_path,
            out=out,
            ws_roots=ws_roots,
            explicit_ws_norms=explicit_ws_norms,
            primary_ws=primary_ws,
            restrict_to_ws=restrict_to_ws,
        )
        if not cand_raw_list:
            return {}

        discovered_entries, repo_info_by_norm, first_target_p = self._discover_rule_docs_for_targets(
            cand_raw_list,
            ws_roots=ws_roots,
            explicit_ws_norms=explicit_ws_norms,
            primary_ws=primary_ws,
            restrict_to_ws=restrict_to_ws,
        )
        if not discovered_entries:
            return {}

        rules_rev = _compute_rules_rev(discovered_entries, repo_info_by_norm)
        rule_paths: List[str] = []
        for _, c_doc_p, _ in discovered_entries:
            p_clean = _strip_win_ext_prefix(str(c_doc_p.path))
            if p_clean and p_clean not in rule_paths:
                rule_paths.append(p_clean)
        client_ctx_rev = str(getattr(ctx, "ctx_rev", "") or ctx.arguments.get("ctx_rev") or "").strip()

        is_explicit_cid = session_key.startswith("sess:cid:")
        eff_c = "" if is_explicit_cid else (ctx.caller or "").strip()
        try:
            rf_start = int(ctx.arguments.get("start_line", 1) or 1)
        except (TypeError, ValueError):
            rf_start = 1
        try:
            rf_end = int(ctx.arguments.get("end_line", 0) or 0)
        except (TypeError, ValueError):
            rf_end = 0
        rf_sym = str(ctx.arguments.get("symbol") or "").strip()
        is_full_direct_read = bool(is_ok and base == "read_file" and rf_start <= 1 and rf_end == 0 and not rf_sym)
        direct_read_phys: Optional[Tuple[Any, ...]] = None
        if is_full_direct_read and first_target_p is not None and first_target_p.exists():
            direct_read_phys = _physical_file_id(first_target_p)

        # Case A & B (`mode == "auto"` ONLY): Caller explicitly passed non-empty `ctx_rev` -> 100% stateless deterministic resolution!
        if mode == "auto" and client_ctx_rev:
            to_inject_rev: List[Tuple[Path, _CachedRuleDoc]] = []
            with self._lock:
                now = float(self._clock())
                tok_bucket = self._extract_tok_bucket(ctx.session_hint)
                if tok_bucket and is_explicit_cid:
                    self._tok_active_cids.setdefault(tok_bucket, {})[session_key] = now
                self._session_last_active_ts[session_key] = now
                if eff_c:
                    self._session_last_active_ts[f"caller:{eff_c}"] = now
                sess_map = self._session_injected_rules.setdefault(session_key, {})
                caller_map = self._session_injected_rules.setdefault(f"caller:{eff_c}", {}) if eff_c else None

                prev_rev_docs = self._rev_docs_map.get(client_ctx_rev)
                cur_rev_docs = {c_doc.doc_key: c_doc.sha256_16 for _, c_doc, _ in discovered_entries}
                self._rev_docs_map[rules_rev] = cur_rev_docs
                if len(self._rev_docs_map) > 512:
                    self._rev_docs_map.pop(next(iter(self._rev_docs_map)), None)

                touched_proj_norms_ab: List[str] = []
                for p_root_it, _, _ in discovered_entries:
                    pn_it = _norm_clean_path(p_root_it)
                    if pn_it not in touched_proj_norms_ab:
                        touched_proj_norms_ab.append(pn_it)
                for pn in touched_proj_norms_ab:
                    self._project_last_active_ts[(session_key, pn)] = now
                    if eff_c:
                        self._project_last_active_ts[(f"caller:{eff_c}", pn)] = now

                anchor_proj_norm = _norm_clean_path(discovered_entries[0][0])
                proj_count_key = (session_key, anchor_proj_norm)

                if client_ctx_rev == rules_rev:
                    # Case A: `ctx_rev == rules_rev` -> 100% omit full body (even right after server restart!)
                    for _, c_doc_a, _ in discovered_entries:
                        d_key_a = c_doc_a.doc_key
                        if d_key_a not in sess_map or sess_map[d_key_a].get("sha256") != c_doc_a.sha256_16:
                            rec_warm = {
                                "sha256": c_doc_a.sha256_16,
                                "last_inject_ts": 0.0,
                                "path": _strip_win_ext_prefix(str(c_doc_a.path)),
                                "name": c_doc_a.path.name,
                                "top_heading": c_doc_a.top_heading,
                            }
                            sess_map[d_key_a] = rec_warm
                            if caller_map is not None:
                                caller_map[d_key_a] = dict(rec_warm)
                    self._project_call_counts[proj_count_key] = int(self._project_call_counts.get(proj_count_key, 1)) + 1
                    return {"ctx_rev": rules_rev}

                # Case B: `ctx_rev != rules_rev` -> rule doc edited or switched sub-project -> inject immediately at key #0!
                if isinstance(prev_rev_docs, dict):
                    for proj_r_b, c_doc_b, _ in discovered_entries:
                        if prev_rev_docs.get(c_doc_b.doc_key) != c_doc_b.sha256_16:
                            to_inject_rev.append((proj_r_b, c_doc_b))
                if not to_inject_rev:
                    to_inject_rev = [(proj_r_b, c_doc_b) for proj_r_b, c_doc_b, _ in discovered_entries]

                for _, c_doc_b, _ in discovered_entries:
                    rec_b = {
                        "sha256": c_doc_b.sha256_16,
                        "last_inject_ts": now,
                        "path": _strip_win_ext_prefix(str(c_doc_b.path)),
                        "name": c_doc_b.path.name,
                        "top_heading": c_doc_b.top_heading,
                    }
                    sess_map[c_doc_b.doc_key] = rec_b
                    if caller_map is not None:
                        caller_map[c_doc_b.doc_key] = dict(rec_b)
                self._project_call_counts[proj_count_key] = 1

            injected_b = self._format_injected_rule_items(
                to_inject_rev,
                repo_info_by_norm=repo_info_by_norm,
                session_key=session_key,
                caller=eff_c,
                prefix=prefix,
                exposed=exposed,
            )
            return {"_project_instructions": injected_b, "ctx_rev": rules_rev}

        has_expected_sha = bool(str(ctx.arguments.get("expected_sha256") or "").strip())
        is_sliced_read = bool(base == "read_file" and (rf_start > 1 or rf_end > 0 or bool(rf_sym)))
        act_arg_low = str(ctx.arguments.get("action") or "").strip().lower()
        is_write_mutation = bool(base in WRITE_MUTATION_TOOLS and act_arg_low != "list")
        is_exec_call = bool(base in ("run_command", "run_python", "bg_command"))
        to_inject: List[Tuple[Path, _CachedRuleDoc]] = []
        burst_refs: List[Dict[str, str]] = []
        reminder_text = ""
        direct_read_recorded: List[str] = []

        # Case C: `ctx_rev` omitted or `""` -> check session cursors & `tools/list` window tickets
        with self._lock:
            now = float(self._clock())
            self._rev_docs_map[rules_rev] = {c_doc.doc_key: c_doc.sha256_16 for _, c_doc, _ in discovered_entries}
            if len(self._rev_docs_map) > 512:
                self._rev_docs_map.pop(next(iter(self._rev_docs_map)), None)
            tok_bucket = self._extract_tok_bucket(ctx.session_hint)
            if tok_bucket:
                active_cids = self._tok_active_cids.setdefault(tok_bucket, {})
                for stale_cid in [
                    ck for ck, cts in active_cids.items() if (now - float(cts)) > EXPLICIT_CID_MERGE_WINDOW_SEC
                ]:
                    active_cids.pop(stale_cid, None)
                has_new_list_tickets = bool(self._pending_window_tickets.get(tok_bucket))

                # 1) Dropped `session_id` merge: if this token has ONLY 1 active explicit `sess:cid:*` (<120s)
                #    and no new `tools/list` window-open signal, merge anonymous call into that sole session.
                if (
                    session_key == tok_bucket
                    and not has_new_list_tickets
                    and len(active_cids) == 1
                ):
                    sole_cid = next(iter(active_cids.keys()))
                    session_key = sole_cid
                    is_explicit_cid = True
                    eff_c = ""
                    active_cids[sole_cid] = now

                # 2) First-step anonymous -> Step 2+ starts passing `session_id`: inherit seen cursor if <30s,
                #    no new `tools/list` window-open signal, and no competing explicit `sess:cid:*` on this token.
                elif (
                    is_explicit_cid
                    and not self._session_injected_rules.get(session_key)
                    and not has_new_list_tickets
                    and len(active_cids) == 0
                ):
                    last_anon_ts = float(self._tok_last_anon_inject_ts.get(tok_bucket, 0.0))
                    if last_anon_ts > 0.0 and 0.0 <= (now - last_anon_ts) < ANON_TO_CID_INHERIT_WINDOW_SEC:
                        anon_rules = self._session_injected_rules.get(tok_bucket)
                        if anon_rules:
                            inherited_map: Dict[str, Dict[str, Any]] = {}
                            for dk_a, rec_a in anon_rules.items():
                                inherited_map[dk_a] = {**rec_a, "last_inject_ts": 0.0}
                            self._session_injected_rules[session_key] = inherited_map
                            for (ak_s, ak_p), ak_ts in list(self._project_last_active_ts.items()):
                                if ak_s == tok_bucket:
                                    self._project_last_active_ts[(session_key, ak_p)] = ak_ts
                            for (ck_s, ck_p), ck_cnt in list(self._project_call_counts.items()):
                                if ck_s == tok_bucket:
                                    self._project_call_counts[(session_key, ck_p)] = ck_cnt
                            self._tok_last_anon_inject_ts.pop(tok_bucket, None)

                if is_explicit_cid:
                    active_cids[session_key] = now

            prev_active = self._session_last_active_ts.get(session_key)
            if prev_active is not None and (now - prev_active) > RULE_IDLE_REFRESH_SEC:
                self._session_injected_rules.pop(session_key, None)
                self._unstarted_windows.pop(session_key, None)
                self._pending_window_tickets.pop(session_key, None)
                stale_proj_keys = [pk for pk in self._project_call_counts if pk[0] == session_key]
                for pk in stale_proj_keys:
                    self._project_call_counts.pop(pk, None)
                stale_act_keys = [ak for ak in self._project_last_active_ts if ak[0] == session_key]
                for ak in stale_act_keys:
                    self._project_last_active_ts.pop(ak, None)
            self._session_last_active_ts[session_key] = now
            if eff_c:
                self._session_last_active_ts[f"caller:{eff_c}"] = now

            sess_map = self._session_injected_rules.setdefault(session_key, {})
            caller_map = self._session_injected_rules.setdefault(f"caller:{eff_c}", {}) if eff_c else None

            tickets = self._pending_window_tickets.setdefault(session_key, [])
            claimed_window_ticket = False
            touched_proj_norms: List[str] = []
            for p_root_it, _, _ in discovered_entries:
                pn_it = _norm_clean_path(p_root_it)
                if pn_it not in touched_proj_norms:
                    touched_proj_norms.append(pn_it)

            # Check whether this anonymous call is a follow-up step of an already-active window vs a fresh window entry
            all_docs_already_seen = True
            earliest_prev_inj_ts = 0.0
            for _, c_doc_chk, _ in discovered_entries:
                if is_full_direct_read and direct_read_phys is not None and c_doc_chk.phys_id == direct_read_phys:
                    continue
                ent_chk = sess_map.get(c_doc_chk.doc_key)
                if ent_chk is None and caller_map is not None:
                    ent_chk = caller_map.get(c_doc_chk.doc_key)
                if ent_chk is None or ent_chk.get("sha256") != c_doc_chk.sha256_16:
                    all_docs_already_seen = False
                    break
                t_inj = float(ent_chk.get("last_inject_ts") or 0.0)
                if t_inj > 0.0 and (earliest_prev_inj_ts == 0.0 or t_inj < earliest_prev_inj_ts):
                    earliest_prev_inj_ts = t_inj

            most_recent_proj_act = max(
                (float(self._project_last_active_ts.get((session_key, pn), 0.0)) for pn in touched_proj_norms),
                default=0.0,
            )
            is_followup_exec = bool(
                is_exec_call
                and (
                    (base == "bg_command" and act_arg_low in ("status", "wait", "list", "kill"))
                    or (
                        most_recent_proj_act > 0.0
                        and 0.0 <= (now - most_recent_proj_act) < FOLLOWUP_EXEC_AFFINITY_SEC
                    )
                    or bool(self._dirty_since_last_test.get(session_key, False))
                )
            )
            is_post_inject_followup = bool(
                has_expected_sha
                or (
                    all_docs_already_seen
                    and earliest_prev_inj_ts > 0.0
                    and (is_write_mutation or is_sliced_read or is_followup_exec)
                )
            )

            if not is_explicit_cid and not eff_c and tickets and not is_post_inject_followup:
                # Either first touch on unseen project OR genuine initial discovery call of a new window on seen project
                tickets.pop(0)
                claimed_window_ticket = True
            elif is_explicit_cid and not sess_map and ctx.session_hint:
                # Brand-new explicit `session_id` window on a shared `sess:tok:*` transport consumes its own handshake ticket
                raw_hint = ctx.session_hint.strip()
                hint_key = raw_hint if raw_hint.startswith("sess:") else self.resolve_session_key("", raw_hint)
                hint_tickets = self._pending_window_tickets.get(hint_key)
                if hint_tickets:
                    hint_tickets.pop(0)
                    self._unstarted_windows[hint_key] = len(hint_tickets)
            elif eff_c and caller_map is not None and not caller_map and ctx.session_hint:
                # Brand-new named `caller` on a shared `sess:tok:*` transport claims the handshake ticket it opened
                raw_hint = ctx.session_hint.strip()
                hint_key = raw_hint if raw_hint.startswith("sess:") else self.resolve_session_key("", raw_hint)
                hint_tickets = self._pending_window_tickets.get(hint_key)
                if hint_tickets:
                    hint_tickets.pop(0)
                    self._unstarted_windows[hint_key] = len(hint_tickets)
            self._unstarted_windows[session_key] = len(tickets)

            for proj_root, c_doc, _tp in discovered_entries:
                d_key = c_doc.doc_key
                clean_doc_p = _strip_win_ext_prefix(str(c_doc.path))
                norm_doc_p = self._norm_path(clean_doc_p)
                already_read_in_session = bool(
                    (is_full_direct_read and direct_read_phys is not None and c_doc.phys_id == direct_read_phys)
                    or (
                        mode == "hint"
                        and norm_doc_p
                        and (
                            norm_doc_p in self._session_known_files.get(session_key, set())
                            or (eff_c and (f"caller:{eff_c}", norm_doc_p) in self._read_timestamps)
                        )
                    )
                )
                if already_read_in_session:
                    rec_direct = {
                        "sha256": c_doc.sha256_16,
                        "last_inject_ts": 0.0,
                        "path": clean_doc_p,
                        "name": c_doc.path.name,
                        "top_heading": c_doc.top_heading,
                    }
                    sess_map[d_key] = rec_direct
                    if caller_map is not None:
                        caller_map[d_key] = dict(rec_direct)
                    if is_full_direct_read and direct_read_phys is not None and c_doc.phys_id == direct_read_phys:
                        direct_read_recorded.append(clean_doc_p)
                    continue

                entry = sess_map.get(d_key)
                if entry is None and caller_map is not None:
                    entry = caller_map.get(d_key)

                if entry is None or entry.get("sha256") != c_doc.sha256_16 or claimed_window_ticket:
                    new_rec = {
                        "sha256": c_doc.sha256_16,
                        "last_inject_ts": now,
                        "path": _strip_win_ext_prefix(str(c_doc.path)),
                        "name": c_doc.path.name,
                        "top_heading": c_doc.top_heading,
                    }
                    sess_map[d_key] = new_rec
                    if caller_map is not None:
                        caller_map[d_key] = dict(new_rec)
                    to_inject.append((proj_root, c_doc))
                else:
                    last_inj = float(entry.get("last_inject_ts") or 0.0)
                    if (
                        last_inj > 0.0
                        and not is_post_inject_followup
                        and 0.0 <= (now - last_inj) < CONCURRENT_BURST_WINDOW_SEC
                    ):
                        burst_refs.append(
                            {
                                "path": _strip_win_ext_prefix(str(c_doc.path)),
                                "name": c_doc.path.name,
                                "sha256": c_doc.sha256_16,
                            }
                        )

            for pn in touched_proj_norms:
                self._project_last_active_ts[(session_key, pn)] = now
                if eff_c:
                    self._project_last_active_ts[(f"caller:{eff_c}", pn)] = now

            anchor_proj_root = discovered_entries[0][0]
            proj_norm = _norm_clean_path(anchor_proj_root)
            proj_count_key = (session_key, proj_norm)
            if to_inject or direct_read_recorded:
                self._project_call_counts[proj_count_key] = 1
                if tok_bucket and session_key == tok_bucket:
                    self._tok_last_anon_inject_ts[tok_bucket] = now
            else:
                cur_steps = int(self._project_call_counts.get(proj_count_key, 0)) + 1
                self._project_call_counts[proj_count_key] = cur_steps
                if not burst_refs and (
                    cur_steps in (RULE_REMINDER_STEP_THRESHOLD, RULE_REMINDER_STEP_THRESHOLD + 1)
                    or (cur_steps > RULE_REMINDER_STEP_THRESHOLD + 1 and (cur_steps - RULE_REMINDER_STEP_THRESHOLD) % 25 == 0)
                ):
                    reminder_text = self._build_lightweight_reminder(discovered_entries[-1][1], prefix=prefix)

        for dr_path in direct_read_recorded:
            self.record_read(session_key, eff_c, dr_path)

        if mode == "hint":
            if not to_inject:
                return {}
            hint_str = self._build_first_touch_rules_hint(
                to_inject,
                prefix=prefix,
                exposed=exposed,
            )
            return {"_project_rules_hint": hint_str} if hint_str else {}

        if not to_inject:
            if is_full_direct_read and direct_read_recorded:
                return {}
            if burst_refs:
                raw_ref_hint = (
                    f"Rules auto-loaded once on first touch; only call {prefix}_get_status(rules_path='<dir>') "
                    "if compacted or needing full rules."
                )
                return {
                    "_project_instructions_ref": burst_refs,
                    "_project_instructions_hint": sanitize_ghost_tool_mentions(raw_ref_hint, exposed, prefix=prefix),
                }
            if reminder_text:
                return {"_project_instructions_reminder": reminder_text}
            return {}

        injected_items = self._format_injected_rule_items(
            to_inject,
            repo_info_by_norm=repo_info_by_norm,
            session_key=session_key,
            caller=eff_c,
            prefix=prefix,
            exposed=exposed,
        )
        return {"_project_instructions": injected_items, "ctx_rev": rules_rev}

    def _collect_project_instructions(
        self,
        *,
        ctx: ToolCallContext,
        session_key: str,
        base: str,
        resolved_path: str,
        out: Dict[str, Any],
        prefix: str,
        exposed: Optional[Set[str]],
    ) -> List[Dict[str, Any]]:
        bundle = self._collect_project_instructions_bundle(
            ctx=ctx,
            session_key=session_key,
            base=base,
            resolved_path=resolved_path,
            out=out,
            prefix=prefix,
            exposed=exposed,
            is_ok=bool(out.get("ok", True)),
        )
        pi = bundle.get("_project_instructions")
        return pi if isinstance(pi, list) else []


def collect_project_rules_explicit(
    rules_path: str,
    *,
    tracker: Optional[SessionSidebandTracker] = None,
    guard: Optional[WorkspaceGuard] = None,
    session_key: str = "sess:explicit",
    caller: str = "",
    prefix: str = "pc",
    exposed: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Public SSOT wrapper for L3 on-demand project rules retrieval."""
    eff_tracker = tracker if tracker is not None else SessionSidebandTracker(guard=guard)
    return eff_tracker.collect_project_rules_explicit(
        rules_path,
        session_key=session_key,
        caller=caller,
        prefix=prefix,
        exposed=exposed,
    )


ErgonomicsMiddleware = SessionSidebandTracker
