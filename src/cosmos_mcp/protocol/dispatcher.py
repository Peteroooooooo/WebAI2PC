"""Table-driven tool registry, SafetyBand policy/scope gate, silent legacy alias routing, and bounded audit slots."""
from __future__ import annotations

import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import contextvars
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from cosmos_mcp.capabilities import CapabilityProvider, load_registered_providers
from cosmos_mcp.core.config import (
    DEFAULT_CORE_TOOLS,
    LiveRuntimePolicy,
    MIXED_TOOL_READONLY_ACTIONS,
    TOOLSET_PROFILES,
    is_mixed_tool_readonly_action,
    normalize_prefix,
    normalize_tier,
    normalize_toolset_profile,
)
from cosmos_mcp.core.contracts import (
    AuditCallback,
    AuditEvent,
    DEFAULT_PROPERTY_DESCRIPTIONS,
    ExecutionHook,
    PackPlugin,
    RuntimePaths,
    SafetyBand,
    ToolCallContext,
    ToolSpec,
    normalize_input_schema,
)
from cosmos_mcp.core.fs_tx import check_office_or_os_file_lock
from cosmos_mcp.core.guard import expand_env_and_tilde, redact_sensitive_output, strip_file_uri
from cosmos_mcp.core.path_heal import heal_and_resolve_path, is_link_or_junction
from cosmos_mcp.core.usage_tracker import record_mcp_call
from cosmos_mcp.protocol.ergonomics import (
    apply_dynamic_session_id_schema,
    apply_fallback_session_cwd_anchor,
    compat_get_session_security_profile,
    compat_mint_and_register_session,
    compat_record_session_tool_activity,
    compat_session_confinement_scope,
    is_dirty_session_placeholder,
    is_mindboard_configured_or_available,
    prepend_top_session_fields,
    resolve_effective_mindboard_policy,
)


_USAGE_TRACKER_POOL: Optional[ThreadPoolExecutor] = None
_USAGE_TRACKER_POOL_LOCK = threading.Lock()


def _submit_usage_record(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
    """Run synchronous SQLite / CC Switch usage recording off the asyncio event loop in strict FIFO order."""
    global _USAGE_TRACKER_POOL
    try:
        pool = _USAGE_TRACKER_POOL
        if pool is None:
            with _USAGE_TRACKER_POOL_LOCK:
                if _USAGE_TRACKER_POOL is None:
                    _USAGE_TRACKER_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cosmos-usage")
                pool = _USAGE_TRACKER_POOL
        pool.submit(fn, *args, **kwargs)
    except Exception:
        pass


def _prepend_policy_notice_preserving_rules_top(payload: Dict[str, Any], notice: Any) -> Dict[str, Any]:
    top_part: Dict[str, Any] = {}
    for rk in ("_project_instructions", "ctx_rev", "_project_rules_ref", "_project_rules_hint"):
        if rk in payload:
            top_part[rk] = payload[rk]
    rest_part = {k: v for k, v in payload.items() if k not in top_part}
    return {**top_part, "_policy_change_notice": notice, **rest_part}


_TIER_ALLOWED_BANDS: Dict[str, frozenset[SafetyBand]] = {
    "tier1_readonly": frozenset({SafetyBand.READONLY}),
    "tier2_workspace_edit": frozenset({SafetyBand.READONLY, SafetyBand.WORKSPACE_WRITE}),
    "tier3_workspace_dev": frozenset({SafetyBand.READONLY, SafetyBand.WORKSPACE_WRITE, SafetyBand.WORKSPACE_EXEC}),
    "tier4_full_power": frozenset(
        {SafetyBand.READONLY, SafetyBand.WORKSPACE_WRITE, SafetyBand.WORKSPACE_EXEC, SafetyBand.HOST_ADMIN}
    ),
}

# Silent internal routing aliases: never listed in `tools/list`, automatically mapped when invoked by name
DEFAULT_UNREGISTERED_TOOL_ALIASES: Dict[str, str] = {
    # Legacy file lifecycle & rollback names -> `manage_files`
    "undo_or_trash": "manage_files",
    "trash_file": "manage_files",
    "restore_trash": "manage_files",
    "undo_edit": "manage_files",
    # Legacy edit/patch names -> `edit_file`
    "patch_file": "edit_file",
    "multi_patch": "edit_file",
    "replace_lines": "edit_file",
    "insert_after_symbol": "edit_file",
    "replace_symbol_body": "edit_file",
    # Legacy navigation & AST names -> `find_files` / `code_intel`
    "list_dir": "find_files",
    "code_outline": "code_intel",
    "get_code_outline": "code_intel",
    "extract_code_outline": "code_intel",
    "view_file_outline": "code_intel",
    "repo_map": "code_intel",
    "get_repo_map": "code_intel",
    "get_symbols_overview": "code_intel",
    "find_symbol": "code_intel",
    "find_referencing_symbols": "code_intel",
    "rename_symbol": "code_intel",
    # Cross-host IDE & skill/pack convenience aliases
    "find_by_name": "find_files",
    "glob": "find_files",
    "grep_search": "search_code",
    "search_code_ripgrep": "search_code",
    "view_file": "read_file",
    "workspace_memory": "blackboard",
    "memory": "blackboard",
    "shared_memory": "blackboard",
    "handoff_memory": "blackboard",
    "skill_search": "skill_hub",
    "skill_load": "skill_hub",
    "skill_register": "skill_manage",
    "desktop_window": "cua_window",
}

DEFAULT_PARAM_ALIASES: Dict[str, Dict[str, str]] = {
    "search_code": {
        "glob": "glob_filter",
        "file_glob": "glob_filter",
        "query": "pattern",
        "Query": "pattern",
        "keyword": "pattern",
        "SearchPath": "path",
        "file_path": "path",
        "CaseInsensitive": "case_insensitive",
    },
    "find_files": {
        "SearchDirectory": "path",
        "directory": "path",
        "dir": "path",
        "file_path": "path",
        "Pattern": "pattern",
        "glob": "pattern",
        "max_entries": "limit",
    },
    "read_file": {
        "AbsolutePath": "path",
        "file_path": "path",
        "StartLine": "start_line",
        "EndLine": "end_line",
        "bbox": "crop_box",
    },
    "code_intel": {
        "AbsolutePath": "path",
        "file_path": "path",
        "relative_path": "path",
        "project_path": "path",
        "max_files": "max_results",
        "name_path": "symbol",
        "old_name": "symbol",
    },
    "edit_file": {
        "file_path": "path",
        "old_string": "old_text",
        "new_string": "new_text",
        "patch": "patch_text",
        "diff": "patch_text",
    },
    "write_file": {"file_path": "path", "text": "content"},
    "manage_files": {
        "file_path": "path",
        "src": "path",
        "source": "path",
        "dest": "destination",
        "dst": "destination",
        "target": "destination",
        "new_path": "destination",
    },
    "undo_or_trash": {"file_path": "path"},
    "run_python": {"python_code": "code", "script": "code", "workdir": "cwd", "python_exe": "python_path"},
    "bg_command": {"cmd": "command", "workdir": "cwd", "python_exe": "python_path"},
    "batch_probe": {"python_code": "code", "script": "code", "project_path": "cwd", "path": "cwd", "workdir": "cwd"},
    "blackboard": {"note": "content", "text": "content", "message": "content"},
    "workspace_memory": {"note": "content", "text": "content", "message": "content"},
}

_ZW_CHAR = "\u200c"

_FILE_EDIT_UNSANITIZE_TOOLS: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "patch_file",
        "replace_lines",
        "multi_patch",
        "replace_symbol_body",
        "insert_after_symbol",
        "manage_files",
        "code_intel",
        "run_command",
        "run_python",
        "bg_command",
        "batch_probe",
    }
)

_FILE_EDIT_CONTENT_KEYS: frozenset[str] = frozenset(
    {
        "content",
        "old_text",
        "new_text",
        "patch_text",
        "edits",
        "patches",
        "patch",
        "new_body",
        "code",
        "body",
        "command",
    }
)

_LAST_ROUTED_NODE_ID: contextvars.ContextVar[str] = contextvars.ContextVar("_LAST_ROUTED_NODE_ID", default="")


def get_last_routed_node_id() -> str:
    """Return the child `node_id` used by the most recent `call_tool_raw` in the current async context (or `''`)."""
    return _LAST_ROUTED_NODE_ID.get()


def unsanitize_ipi_text(text: str) -> str:
    """Strip transport-injected `\\u200c` zero-width non-joiner characters echoed back in tool arguments."""
    if not text or not isinstance(text, str) or _ZW_CHAR not in text:
        return text
    return text.replace(_ZW_CHAR, "")


def _invoke_unsanitize_ipi_text(text: str) -> str:
    tr_mod = sys.modules.get("cosmos_mcp.protocol.transport")
    tr_fn = getattr(tr_mod, "unsanitize_ipi_text", None) if tr_mod is not None else None
    if callable(tr_fn):
        return str(tr_fn(text))
    return unsanitize_ipi_text(text)


def _unsanitize_ipi_obj(val: Any) -> Any:
    """Recursively strip any echoed `\\u200c` zero-width non-joiner characters from inbound tool arguments."""
    if isinstance(val, str):
        return _invoke_unsanitize_ipi_text(val) if _ZW_CHAR in val else val
    if isinstance(val, list):
        return [_unsanitize_ipi_obj(x) for x in val]
    if isinstance(val, tuple):
        return tuple(_unsanitize_ipi_obj(x) for x in val)
    if isinstance(val, dict):
        return {
            (_invoke_unsanitize_ipi_text(k) if isinstance(k, str) and _ZW_CHAR in k else k): _unsanitize_ipi_obj(v)
            for k, v in val.items()
        }
    return val


def _unsanitize_file_edit_arguments(base_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if base_name not in _FILE_EDIT_UNSANITIZE_TOOLS or not args:
        return args
    out: Dict[str, Any] = {}
    for k, v in args.items():
        if k in _FILE_EDIT_CONTENT_KEYS:
            out[k] = _unsanitize_ipi_obj(v)
        else:
            out[k] = v
    return out


def _project_legacy_workspace_memory_spec(bb_spec: ToolSpec) -> ToolSpec:
    """Project `blackboard` back to legacy `workspace_memory` schema when running against pre-Mindboard `DEFAULT_CORE_TOOLS`."""
    wm_schema = {
        "type": "object",
        "properties": {
            "action": {"type": "string", "description": "read|post|search", "enum": ["read", "post", "search"], "default": "read"},
            "topic": {"type": "string", "description": "Short note topic", "default": ""},
            "content": {"type": "string", "description": "Note body when action='post'", "default": ""},
            "query": {"type": "string", "description": "Search query when action='search'", "default": ""},
            "author": {"type": "string", "description": "Optional author tag", "default": ""},
            "limit": {"type": "integer", "description": "Max entries returned (1 to 100)", "default": 10},
            "kind": {"type": "string", "description": "Optional entry kind filter (note|auto_activity|all)", "default": ""},
            "target": {"type": "string", "description": "Target node ('auto' routes by path, or 'local'/'server'/PC alias)", "default": "auto"},
            "caller": {"type": "string", "description": "Session caller tag", "default": ""},
        },
    }
    return ToolSpec(
        base_name="workspace_memory",
        handler=bb_spec.handler,
        safety_band=SafetyBand.WORKSPACE_WRITE,
        input_schema=wm_schema,
        title="Shared Workspace Memory & Activity Ledger",
        description="Read, post, or search cross-session workspace notes and edit activity breadcrumbs in externalized SQLite WAL storage.",
        param_aliases={"note": "content", "text": "content", "message": "content"},
        action_param="action",
        action_enum=("read", "post", "search"),
    )


def _project_readonly_mixed_spec(sp: ToolSpec) -> ToolSpec:
    """Project a mixed read/write `ToolSpec` down to its strictly read-only query actions."""
    ro_actions = MIXED_TOOL_READONLY_ACTIONS.get(sp.base_name)
    if not ro_actions:
        return sp
    ro_schema = json.loads(json.dumps(sp.input_schema))
    props = ro_schema.get("properties")
    if isinstance(props, dict) and isinstance(props.get(sp.action_param), dict):
        act_prop = props[sp.action_param]
        act_prop["enum"] = list(ro_actions)
        act_prop["description"] = "|".join(ro_actions) + " (read-only mode)"
        if act_prop.get("default") not in ro_actions:
            act_prop["default"] = ro_actions[0]
    return ToolSpec(
        base_name=sp.base_name,
        handler=sp.handler,
        safety_band=SafetyBand.READONLY,
        input_schema=ro_schema,
        title=sp.title,
        description=sp.description,
        nudge_prefer=sp.nudge_prefer,
        pack=sp.pack,
        aliases=sp.aliases,
        param_aliases=sp.param_aliases,
        action_param=sp.action_param,
        action_enum=ro_actions,
        idempotent=True,
        open_world=sp.open_world,
        oauth_scope="server:read",
    )


def is_band_permitted_by_scopes(spec: ToolSpec, scopes: Optional[Iterable[str]]) -> bool:
    """Check whether OAuth `scopes` permit invoking or listing `spec`."""
    if scopes is None:
        return True
    scope_set = {str(s).strip() for s in scopes if str(s).strip()}
    if spec.safety_band in (SafetyBand.WORKSPACE_EXEC, SafetyBand.HOST_ADMIN):
        if not (scope_set & {"mcp:tools", "server:admin"}):
            return False
    if spec.oauth_scope:
        if spec.oauth_scope == "server:read":
            return bool(scope_set & {"server:read", "workspace", "mcp:tools", "server:admin"})
        if spec.oauth_scope == "workspace":
            return bool(scope_set & {"workspace", "mcp:tools", "server:admin"})
        if spec.oauth_scope == "mcp:tools":
            return bool(scope_set & {"mcp:tools", "server:admin"})
        return spec.oauth_scope in scope_set

    if spec.safety_band == SafetyBand.READONLY:
        return bool(scope_set & {"server:read", "workspace", "mcp:tools", "server:admin"})
    if spec.safety_band == SafetyBand.WORKSPACE_WRITE:
        return bool(scope_set & {"workspace", "mcp:tools", "server:admin"})
    if spec.safety_band == SafetyBand.WORKSPACE_EXEC:
        return bool(scope_set & {"mcp:tools", "server:admin"})
    if spec.safety_band == SafetyBand.HOST_ADMIN:
        return bool(scope_set & {"mcp:tools", "server:admin"})
    return False


VPS_HUB_WORKSPACE_TOOL_BASES: frozenset[str] = frozenset(
    {
        "find_files",
        "read_file",
        "search_code",
        "code_intel",
        "edit_file",
        "write_file",
        "manage_files",
        "run_command",
        "run_python",
        "bg_command",
        "batch_probe",
        "workspace_memory",
        "think",
        "blackboard",
    }
)


class KernelDispatcher:
    """Central protocol-agnostic tool registry and execution engine shared by LowLevelServer and jsonrpc_lite."""

    MAX_AUDIT_CALLBACK_SLOTS = 16
    MAX_RECENT_AUDIT_EVENTS = 200

    def __init__(
        self,
        policy: LiveRuntimePolicy,
        *,
        max_audit_slots: int = MAX_AUDIT_CALLBACK_SLOTS,
        max_recent_events: int = MAX_RECENT_AUDIT_EVENTS,
    ) -> None:
        self.policy = policy
        self._lock = threading.RLock()
        self._specs: Dict[str, ToolSpec] = {}
        self._registration_order: List[str] = []
        self._capability_tool_bases: Set[str] = set()
        self._tool_aliases: Dict[str, str] = dict(DEFAULT_UNREGISTERED_TOOL_ALIASES)
        self._packs: Dict[str, PackPlugin] = {}
        self._hooks: List[ExecutionHook] = []
        self._max_audit_slots = max(1, min(64, int(max_audit_slots)))
        self._audit_slots: Dict[str, AuditCallback] = {}
        self._recent_audit: Deque[AuditEvent] = deque(maxlen=max(10, int(max_recent_events)))
        self._seen_epochs: Dict[str, Tuple[int, int]] = {}
        self._inflight_count = 0
        self._remote_nodes: Dict[str, Dict[str, Any]] = {}
        self._remote_forwarder: Optional[Callable[..., Any]] = None
        self.vps_hub_mode: bool = False
        self.bound_node_id: str = ""

    def is_vps_hub_active(self) -> bool:
        if self.vps_hub_mode:
            return True
        pol_tm = str(getattr(self.policy, "tunnel_mode", "") or "").strip().lower()
        if pol_tm == "vps_hub":
            return True
        env_tm = (os.environ.get("COSMOS_TUNNEL_MODE") or os.environ.get("LOCALPC_TUNNEL_MODE") or "").strip().lower()
        return env_tm == "vps_hub"

    def is_stock_or_empty_vps_hub_workspace(self) -> bool:
        """Return True when `vps_hub` local workspace is the stock `/var/lib/cosmos-mcp-hub` / `/opt/cosmos-mcp-hub` dir or empty."""
        if not self.is_vps_hub_active():
            return False
        roots = list(getattr(self.policy, "workspace_roots", ()) or ())
        if not roots:
            return True
        ignored_names = {".cosmos_mcp", ".undo_history", "state", "secrets", "logs", "config"}
        for raw_root in roots:
            ws_p = Path(raw_root)
            norm_s = str(ws_p).replace("\\", "/").rstrip("/").lower()
            if norm_s.endswith(("/cosmos-mcp-hub", "/cosmos-mcp-hub/workspace", "/var/lib/cosmos-mcp/workspace")):
                continue
            if not ws_p.exists() or not ws_p.is_dir():
                continue
            try:
                has_user_entry = any(child.name not in ignored_names for child in ws_p.iterdir())
            except OSError:
                has_user_entry = False
            if has_user_entry:
                return False
        return True

    @property
    def inflight_count(self) -> int:
        return self._inflight_count

    @property
    def prefix(self) -> str:
        raw_tp = getattr(self.policy, "tool_prefix", None) or self.policy.eff_prefix
        return normalize_prefix(raw_tp)

    def set_remote_forwarder(self, fn: Optional[Callable[..., Any]]) -> None:
        """Register or clear the global WSS child-node tool forwarder callback."""
        with self._lock:
            self._remote_forwarder = fn

    def register_remote_node(
        self,
        node_id: str,
        *,
        workspace_roots: Sequence[Any] = (),
        drives: Sequence[str] = (),
        online: bool = True,
        platform_name: str = "",
        device_label: str = "",
        forwarder: Optional[Callable[..., Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Thread-safely register or update a child PC node for `target='auto'` / explicit `target` routing."""
        nid = str(node_id or "").strip()
        if not nid:
            raise ValueError("Remote node_id must not be empty.")
        with self._lock:
            prev = self._remote_nodes.get(nid, {})
            ws_strs = [str(r).strip() for r in (workspace_roots or ()) if str(r).strip()]
            if not ws_strs and prev.get("workspace_roots"):
                ws_strs = list(prev["workspace_roots"])
            drv_list: List[str] = []
            for d in (drives or ()):
                ds = str(d or "").strip().rstrip("\\/").lower()
                if ds and not ds.endswith(":"):
                    ds = ds + ":"
                if re.fullmatch(r"[a-z]:", ds) and ds not in drv_list:
                    drv_list.append(ds)
            for ws_s in ws_strs:
                m_drv = re.match(r"^([A-Za-z]:)(?:[\\/]|$)", ws_s)
                if m_drv:
                    dl = m_drv.group(1).lower()
                    if dl not in drv_list:
                        drv_list.append(dl)
            if not drv_list and prev.get("drives"):
                drv_list = list(prev["drives"])
            entry: Dict[str, Any] = {
                "node_id": nid,
                "online": bool(online),
                "workspace_roots": ws_strs,
                "drives": drv_list,
                "platform": str(platform_name or prev.get("platform") or ""),
                "device_label": str(device_label or prev.get("device_label") or nid),
                "forwarder": forwarder if forwarder is not None else prev.get("forwarder"),
                "metadata": dict(metadata) if metadata is not None else dict(prev.get("metadata") or {}),
                "updated_at": time.time(),
            }
            self._remote_nodes[nid] = entry
            return {k: v for k, v in entry.items() if k != "forwarder"}

    def unregister_remote_node(self, node_id: str, *, keep_offline_record: bool = False) -> bool:
        """Remove a child PC node (or mark it offline when `keep_offline_record=True`)."""
        nid = str(node_id or "").strip()
        if not nid:
            return False
        with self._lock:
            if nid not in self._remote_nodes:
                return False
            if keep_offline_record:
                self._remote_nodes[nid]["online"] = False
                self._remote_nodes[nid]["forwarder"] = None
                self._remote_nodes[nid]["updated_at"] = time.time()
                return True
            self._remote_nodes.pop(nid, None)
            return True

    def list_remote_nodes(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {k: v for k, v in info.items() if k != "forwarder"}
                for info in self._remote_nodes.values()
            ]

    def prefixed_name(self, base_name: str) -> str:
        p = self.prefix
        return f"{p}_{base_name}" if p else base_name

    def register_tool(self, spec: ToolSpec) -> None:
        with self._lock:
            self._specs[spec.base_name] = spec
            if spec.base_name not in self._registration_order:
                self._registration_order.append(spec.base_name)
            for al in spec.aliases:
                clean_al = al.strip()
                if clean_al:
                    self._tool_aliases[clean_al] = spec.base_name

    def register_tools(self, specs: Iterable[ToolSpec]) -> None:
        for sp in specs:
            self.register_tool(sp)

    def register_capability_provider(self, provider: CapabilityProvider) -> None:
        """Mount static tools from an extension `CapabilityProvider`."""
        try:
            ext_specs = provider.build_static_tools() or ()
        except Exception:
            ext_specs = ()
        with self._lock:
            for sp in ext_specs:
                self._capability_tool_bases.add(sp.base_name)
                self.register_tool(sp)

    def load_registered_capabilities(self) -> List[ToolSpec]:
        """Synchronize registered extension providers from `cosmos_mcp.capabilities.load_registered_providers()`."""
        added: List[ToolSpec] = []
        for provider in load_registered_providers():
            try:
                ext_specs = provider.build_static_tools() or ()
            except Exception:
                ext_specs = ()
            with self._lock:
                for sp in ext_specs:
                    self._capability_tool_bases.add(sp.base_name)
                    if sp.base_name not in self._specs:
                        self.register_tool(sp)
                        added.append(sp)
        return added

    def register_pack(self, plugin: PackPlugin) -> None:
        with self._lock:
            self._packs[plugin.pack_id] = plugin
            for sp in plugin.get_tools():
                if sp.pack is None:
                    sp = ToolSpec(
                        base_name=sp.base_name,
                        handler=sp.handler,
                        safety_band=sp.safety_band,
                        input_schema=sp.input_schema,
                        title=sp.title,
                        description=sp.description,
                        nudge_prefer=sp.nudge_prefer,
                        pack=plugin.pack_id,
                        aliases=sp.aliases,
                        param_aliases=sp.param_aliases,
                        action_param=sp.action_param,
                        action_enum=sp.action_enum,
                        idempotent=sp.idempotent,
                        open_world=sp.open_world,
                        oauth_scope=sp.oauth_scope,
                    )
                self.register_tool(sp)

    def shutdown_packs(self, prefix_filter: str = "") -> None:
        with self._lock:
            packs = list(self._packs.values())
        for pk in packs:
            try:
                pk.shutdown(prefix_filter=prefix_filter)
            except Exception:
                pass

    def add_execution_hook(self, hook: ExecutionHook) -> None:
        with self._lock:
            if hook not in self._hooks:
                self._hooks.append(hook)

    def register_audit_callback(self, slot_id: str, callback: AuditCallback) -> str:
        """Register an audit callback in a bounded slot map (evicts oldest slot if full)."""
        clean_id = (slot_id or "").strip() or f"slot_{secrets.token_hex(4)}"
        with self._lock:
            if clean_id in self._audit_slots:
                self._audit_slots.pop(clean_id)
            elif len(self._audit_slots) >= self._max_audit_slots:
                oldest_key = next(iter(self._audit_slots))
                self._audit_slots.pop(oldest_key, None)
            self._audit_slots[clean_id] = callback
        return clean_id

    def unregister_audit_callback(self, slot_id: str) -> bool:
        with self._lock:
            return self._audit_slots.pop(slot_id, None) is not None

    def recent_audit_events(self, limit: int = 20) -> List[Dict[str, Any]]:
        cap = max(1, min(self.MAX_RECENT_AUDIT_EVENTS, int(limit)))
        with self._lock:
            items = list(self._recent_audit)[-cap:]
        items.reverse()
        return [
            {
                "call_id": ev.call_id,
                "ts": ev.ts,
                "caller": ev.caller,
                "tool": ev.tool,
                "resolved_tool": ev.resolved_tool,
                "base_name": ev.base_name,
                "safety_band": ev.safety_band,
                "tier": ev.tier,
                "ok": ev.ok,
                "duration_ms": ev.duration_ms,
                "error": ev.error,
                "blocked_reason": ev.blocked_reason,
                "target_path": ev.target_path,
            }
            for ev in items
        ]

    def _resolve_audit_target_path(
        self,
        base_name: str,
        norm_args: Optional[Dict[str, Any]],
        result: Any = None,
    ) -> str:
        """Resolve a normalized target file or directory path for `AuditEvent.target_path`."""
        args_d = norm_args if isinstance(norm_args, dict) else {}
        res_d = result if isinstance(result, dict) else {}
        guard_obj = getattr(self.policy, "guard", None)

        def _norm_one(raw_v: Any, *, fallback_ws: bool = False) -> str:
            s = str(raw_v or "").strip()
            if not s:
                if fallback_ws:
                    ws_roots = getattr(self.policy, "workspace_roots", ()) or ()
                    if ws_roots:
                        return str(ws_roots[0])
                    p_ws = getattr(self.policy, "primary_workspace", None)
                    if p_ws:
                        return str(p_ws)
                return ""
            try:
                if guard_obj is not None and hasattr(guard_obj, "normalize_target_path"):
                    return str(guard_obj.normalize_target_path(s))
                exp = Path(expand_env_and_tilde(s)).expanduser()
                if not exp.is_absolute():
                    p_ws = getattr(self.policy, "primary_workspace", None)
                    if p_ws is not None:
                        return str((Path(p_ws) / exp).resolve())
                return str(exp.resolve())
            except Exception:
                return s[:512]

        exec_bases = ("run_command", "run_python", "bg_command", "batch_probe")
        if base_name in exec_bases:
            cand_cwd = (
                res_d.get("cwd")
                or args_d.get("cwd")
                or args_d.get("project_dir")
                or args_d.get("path")
            )
            return _norm_one(cand_cwd, fallback_ws=True)

        for k in ("path", "resolved_path", "output_path", "root", "file_path", "target_path"):
            rv = res_d.get(k)
            if isinstance(rv, (str, Path)) and str(rv).strip():
                return _norm_one(rv)

        if isinstance(res_d.get("paths"), list) and res_d["paths"]:
            first_rp = res_d["paths"][0]
            if isinstance(first_rp, (str, Path)) and str(first_rp).strip():
                return _norm_one(first_rp)

        for ak in ("path", "file_path", "directory", "project_dir", "cwd", "source_path"):
            av = args_d.get(ak)
            if isinstance(av, (str, Path)) and str(av).strip():
                return _norm_one(av)

        edits = args_d.get("edits")
        if isinstance(edits, list) and edits:
            first_ed = edits[0]
            if isinstance(first_ed, dict) and first_ed.get("path"):
                return _norm_one(first_ed.get("path"))

        if base_name in ("find_files", "search_code", "code_intel", "workspace_memory", "think", "blackboard"):
            return _norm_one("", fallback_ws=True)
        return ""

    def get_spec(self, base_name: str) -> Optional[ToolSpec]:
        with self._lock:
            return self._specs.get(base_name)

    def all_registered_specs(self) -> List[ToolSpec]:
        with self._lock:
            return [self._specs[k] for k in self._registration_order if k in self._specs]

    def strip_prefix_and_resolve_base(self, raw_name: str) -> Tuple[str, str]:
        """Return `(resolved_base_name, matched_alias_or_empty)`."""
        clean = (raw_name or "").strip()
        if not clean:
            return "", ""
        eff_p = self.prefix
        inst_p = normalize_prefix(getattr(self.policy, "eff_prefix", "pc"))
        with self._lock:
            known = set(self._specs.keys())
            aliases = dict(self._tool_aliases)

        if clean in known:
            return clean, ""
        if clean in aliases and aliases[clean] in known:
            return aliases[clean], clean

        cand_prefixes: List[str] = []
        for pfx_c in (eff_p, inst_p, "pc"):
            if pfx_c and pfx_c not in cand_prefixes:
                cand_prefixes.append(pfx_c)

        for pfx in cand_prefixes:
            if pfx and clean.startswith(f"{pfx}_"):
                sub = clean[len(pfx) + 1 :]
                if sub in known:
                    return sub, ""
                if sub in aliases and aliases[sub] in known:
                    return aliases[sub], sub

        if "_" in clean:
            _, rest = clean.split("_", 1)
            if rest in known:
                return rest, ""
            if rest in aliases and aliases[rest] in known:
                return aliases[rest], rest

        if clean in aliases:
            return aliases[clean], clean
        return clean, ""

    def normalize_call_arguments(
        self,
        base_name: str,
        raw_args: Optional[Dict[str, Any]],
        matched_tool_alias: str = "",
    ) -> Dict[str, Any]:
        """Normalize silent legacy tool aliases & cross-host parameter aliases without mutating caller's dict."""
        cleaned_raw = _unsanitize_ipi_obj(dict(raw_args or {}))
        args: Dict[str, Any] = dict(cleaned_raw) if isinstance(cleaned_raw, dict) else {}
        spec = self.get_spec(base_name)

        if matched_tool_alias == "grep_search" and "IsRegex" in args and "fixed_strings" not in args:
            args["fixed_strings"] = not bool(args.pop("IsRegex"))
        elif matched_tool_alias in ("code_outline", "get_code_outline", "extract_code_outline", "view_file_outline", "get_symbols_overview"):
            args["action"] = "outline"
        elif matched_tool_alias in ("repo_map", "get_repo_map"):
            args.setdefault("action", "overview")
        elif matched_tool_alias == "find_symbol":
            args["action"] = "symbol"
        elif matched_tool_alias == "find_referencing_symbols":
            args["action"] = "refs"
        elif matched_tool_alias == "rename_symbol":
            args["action"] = "rename_symbol"
        elif matched_tool_alias == "insert_after_symbol":
            if "symbol" in args and "insert_after_symbol" not in args:
                args["insert_after_symbol"] = args.pop("symbol")
            if "code" in args and "new_text" not in args:
                args["new_text"] = args.pop("code")
        elif matched_tool_alias == "replace_symbol_body":
            if "body" in args and "new_text" not in args:
                args["new_text"] = args.pop("body")
            elif "code" in args and "new_text" not in args:
                args["new_text"] = args.pop("code")
        elif matched_tool_alias == "list_dir":
            args.setdefault("max_depth", 1)
        elif matched_tool_alias == "trash_file":
            args["action"] = "trash"
        elif matched_tool_alias == "undo_edit":
            args.setdefault("action", "undo")
        elif matched_tool_alias == "undo_or_trash":
            args.setdefault("action", "undo")
        elif matched_tool_alias == "restore_trash":
            args.setdefault("action", "restore" if args.get("trash_id") else "list")
        elif matched_tool_alias == "skill_search":
            args.setdefault("action", "search")
        elif matched_tool_alias == "skill_load":
            args.setdefault("action", "load")
        elif matched_tool_alias == "skill_register":
            args.setdefault("action", "create")

        merged_map: Dict[str, str] = {}
        if base_name in DEFAULT_PARAM_ALIASES:
            merged_map.update(DEFAULT_PARAM_ALIASES[base_name])
        if spec is not None and spec.param_aliases:
            merged_map.update(spec.param_aliases)

        for alias_key, canonical_key in merged_map.items():
            if alias_key in args:
                val = args.pop(alias_key)
                if canonical_key not in args or args[canonical_key] in ("", None):
                    args[canonical_key] = val

        if base_name == "write_file" and "overwrite" in args:
            ov = bool(args.pop("overwrite"))
            if not ov and args.get("mode", "overwrite") == "overwrite":
                args["_legacy_disallow_overwrite"] = True
                args.setdefault("disallow_overwrite", True)

        def _strip_win_ext(val: str) -> str:
            if val.startswith(("\\\\?\\UNC\\", "\\\\?\\unc\\")):
                return "\\\\" + val[8:]
            if val.startswith("\\\\?\\") and len(val) >= 6 and val[5] == ":":
                return val[4:]
            return val

        for pk in ("path", "cwd", "destination", "rules_path", "venv", "python_path"):
            pv = args.get(pk)
            if isinstance(pv, str) and pv.startswith("\\\\?\\"):
                args[pk] = _strip_win_ext(pv)
        if isinstance(args.get("paths"), list):
            args["paths"] = [
                _strip_win_ext(x) if isinstance(x, str) and x.startswith("\\\\?\\") else x
                for x in args["paths"]
            ]
        if isinstance(args.get("edits"), list):
            norm_edits: List[Any] = []
            for ed in args["edits"]:
                if isinstance(ed, dict):
                    ed_cp = dict(ed)
                    for ek in ("path", "file_path"):
                        ev = ed_cp.get(ek)
                        if isinstance(ev, str) and ev.startswith("\\\\?\\"):
                            ed_cp[ek] = _strip_win_ext(ev)
                    norm_edits.append(ed_cp)
                else:
                    norm_edits.append(ed)
            args["edits"] = norm_edits

        return _unsanitize_file_edit_arguments(base_name, args)

    def rewrite_prefix_in_payload(self, payload: Any) -> Any:
        eff_p = self.prefix
        if eff_p == "pc" or not eff_p:
            return payload
        with self._lock:
            known = sorted(self._specs.keys(), key=len, reverse=True)
        if not known:
            return payload
        pat = re.compile(r"\bpc_(" + "|".join(re.escape(k) for k in known) + r")\b")

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                return pat.sub(rf"{eff_p}_\1", node)
            if isinstance(node, dict):
                out: Dict[str, Any] = {}
                for k, v in node.items():
                    if k in (
                        "error",
                        "stderr",
                        "hint",
                        "suggestion",
                        "diagnostic",
                        "stdout",
                        "_loop_guard_warning",
                        "_project_rules_hint",
                    ):
                        out[k] = _walk(v)
                    elif k == "_project_rules_ref" and isinstance(v, dict):
                        ref_cp = dict(v)
                        if isinstance(ref_cp.get("action_if_unseen"), str):
                            ref_cp["action_if_unseen"] = _walk(ref_cp["action_if_unseen"])
                        out[k] = ref_cp
                    else:
                        out[k] = v
                return out
            if isinstance(node, list):
                return [_walk(x) for x in node]
            return node

        return _walk(payload)

    def _ordered_profile_bases(
        self,
        profile_name: str,
        enabled_tools: Sequence[str],
        enabled_packs: Sequence[str],
        *,
        mb_active: bool = True,
        mb_mode: str = "solo",
    ) -> List[str]:
        prof = normalize_toolset_profile(profile_name)
        with self._lock:
            reg_order = list(self._registration_order)
            specs_map = dict(self._specs)
            cap_bases = set(self._capability_tool_bases)

        raw_template = list(TOOLSET_PROFILES.get(prof, DEFAULT_CORE_TOOLS))
        profile_template: List[str] = []
        if mb_active:
            for item in raw_template:
                if item == "workspace_memory":
                    if "think" in specs_map and "think" not in profile_template:
                        profile_template.append("think")
                    if mb_mode == "collab" and "blackboard" in specs_map and "blackboard" not in profile_template:
                        profile_template.append("blackboard")
                else:
                    if item not in profile_template:
                        profile_template.append(item)
                    if item == "think" and mb_mode == "collab" and "blackboard" in specs_map and "blackboard" not in profile_template:
                        profile_template.append("blackboard")
        else:
            for item in raw_template:
                mapped = "workspace_memory" if item == "think" else item
                if mapped not in profile_template:
                    profile_template.append(mapped)

        ordered: List[str] = []
        matched_any_known = any(
            (b in specs_map or (not mb_active and b == "workspace_memory" and "blackboard" in specs_map))
            for b in profile_template
        )
        if matched_any_known:
            for b in profile_template:
                if b in specs_map and specs_map[b].pack is None and b not in ordered:
                    ordered.append(b)
                elif not mb_active and b == "workspace_memory" and "blackboard" in specs_map and b not in ordered:
                    ordered.append("workspace_memory")
            for b in reg_order:
                if b in cap_bases and b in specs_map and specs_map[b].pack is None and b not in ordered:
                    ordered.append(b)
        else:
            for b in reg_order:
                if b in specs_map and specs_map[b].pack is None and b not in ordered:
                    ordered.append(b)

        for extra in enabled_tools:
            if extra in specs_map and extra not in ordered:
                ordered.append(extra)

        active_pack_set = set(enabled_packs)
        for b in reg_order:
            sp = specs_map.get(b)
            if sp is not None and sp.pack and sp.pack in active_pack_set and b not in ordered:
                ordered.append(b)
        return ordered

    def active_tool_specs(
        self,
        *,
        scopes: Optional[Iterable[str]] = None,
        readonly_only: bool = False,
        preserve_epoch_snapshot: bool = False,
    ) -> List[ToolSpec]:
        """Compute currently exposed `ToolSpec` list filtered by live `policy`, `scopes`, and `readonly_only`."""
        self.load_registered_capabilities()
        cur_tier, _, _ = self.policy.refresh()
        t_norm = normalize_tier(cur_tier)
        allowed_bands = _TIER_ALLOWED_BANDS.get(t_norm, _TIER_ALLOWED_BANDS["tier3_workspace_dev"])
        if readonly_only:
            allowed_bands = frozenset({SafetyBand.READONLY})
        elif preserve_epoch_snapshot and (self.policy.tier_epoch > 0 or self.policy.workspace_epoch > 0) and not self.policy.enabled_packs:
            allowed_bands = allowed_bands & frozenset(
                {SafetyBand.READONLY, SafetyBand.WORKSPACE_WRITE, SafetyBand.WORKSPACE_EXEC}
            )

        mb_active = is_mindboard_configured_or_available(self.policy)
        mb_pol = resolve_effective_mindboard_policy(self.policy)
        mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
        ro_allow_post = bool(mb_pol.get("readonly_allow_post", True))

        dis_set = set(self.policy.disabled_tools)
        en_set = set(self.policy.enabled_tools)
        ordered = self._ordered_profile_bases(
            self.policy.toolset_profile,
            self.policy.enabled_tools,
            () if readonly_only else self.policy.enabled_packs,
            mb_active=mb_active,
            mb_mode=mb_mode,
        )
        with self._lock:
            specs_map = dict(self._specs)

        out: List[ToolSpec] = []
        for base in ordered:
            if base in dis_set:
                continue
            if mb_active:
                if mb_mode == "off" and base in ("think", "blackboard") and base not in en_set:
                    continue
                if mb_mode == "solo" and base == "blackboard" and base not in en_set:
                    continue
            else:
                if base in ("think", "blackboard") and base not in en_set:
                    continue

            sp = specs_map.get(base)
            if sp is None and not mb_active and base == "workspace_memory" and "blackboard" in specs_map:
                sp = _project_legacy_workspace_memory_spec(specs_map["blackboard"])
            if sp is None:
                continue
            if sp.pack and sp.pack not in self.policy.enabled_packs and base not in en_set:
                continue
            if sp.safety_band in allowed_bands and is_band_permitted_by_scopes(sp, scopes):
                if sp.base_name == "blackboard":
                    if readonly_only and not ro_allow_post:
                        ro_schema = json.loads(json.dumps(sp.input_schema))
                        act_prop = (ro_schema.get("properties") or {}).get(sp.action_param)
                        if isinstance(act_prop, dict):
                            act_prop["enum"] = ["inspect_board", "inspect_session"]
                        out.append(
                            ToolSpec(
                                base_name=sp.base_name,
                                handler=sp.handler,
                                safety_band=SafetyBand.READONLY,
                                input_schema=ro_schema,
                                title=sp.title,
                                description=sp.description,
                                nudge_prefer=sp.nudge_prefer,
                                pack=sp.pack,
                                aliases=sp.aliases,
                                param_aliases=sp.param_aliases,
                                action_param=sp.action_param,
                                action_enum=("inspect_board", "inspect_session"),
                                idempotent=False,
                                open_world=sp.open_world,
                                oauth_scope=sp.oauth_scope,
                            )
                        )
                    else:
                        out.append(sp)
                elif sp.base_name in MIXED_TOOL_READONLY_ACTIONS and (
                    readonly_only
                    or (sp.safety_band == SafetyBand.WORKSPACE_WRITE and not self.policy.allow_edit)
                    or (sp.safety_band == SafetyBand.WORKSPACE_EXEC and not self.policy.allow_exec)
                    or (
                        sp.base_name == "workspace_memory"
                        and scopes is not None
                        and not ({str(s).strip() for s in scopes} & {"workspace", "server:admin"})
                    )
                ):
                    out.append(_project_readonly_mixed_spec(sp))
                else:
                    out.append(sp)
            elif sp.base_name in MIXED_TOOL_READONLY_ACTIONS and SafetyBand.READONLY in allowed_bands:
                ro_sp = _project_readonly_mixed_spec(sp)
                if is_band_permitted_by_scopes(ro_sp, scopes):
                    out.append(ro_sp)
        return out

    def record_seen_epoch(self, session_hint: str) -> None:
        key = (session_hint or "http").strip() or "http"
        with self._lock:
            self._seen_epochs.setdefault(key, (int(self.policy.tier_epoch), int(self.policy.workspace_epoch)))
            hooks = list(self._hooks)
        for hk in hooks:
            notify_fn = getattr(hk, "notify_list_tools", None)
            if callable(notify_fn):
                try:
                    notify_fn(key)
                except Exception:
                    pass

    def consume_policy_change_notice(self, session_hint: str, caller: str = "") -> Optional[Dict[str, Any]]:
        cur_ep = (int(self.policy.tier_epoch), int(self.policy.workspace_epoch))
        conn_k = (session_hint or "http").strip() or "http"
        eff_c = (caller or "").strip()
        track_k = f"{conn_k}:{eff_c}" if eff_c else conn_k
        with self._lock:
            baseline = self._seen_epochs.get(conn_k, (0, 0))
            prev_ep = self._seen_epochs.get(track_k, baseline)
            self._seen_epochs[track_k] = cur_ep
            if not eff_c:
                self._seen_epochs[conn_k] = cur_ep
            if prev_ep == cur_ep:
                return None
            changed: List[str] = []
            if cur_ep[0] != prev_ep[0]:
                changed.append("tier")
            if cur_ep[1] != prev_ep[1]:
                changed.append("workspace_roots")
            return {
                "tier": self.policy.tier_key,
                "tier_label": self.policy.dynamic_tier_label(),
                "restrict_to_workspace": bool(self.policy.restrict_to_workspace),
                "workspace": self.policy.workspace,
                "workspace_roots": [str(p) for p in self.policy.workspace_roots],
                "changed": changed,
                "tier_epoch": cur_ep[0],
                "workspace_epoch": cur_ep[1],
            }

    def list_tool_dicts(
        self,
        *,
        scopes: Optional[Iterable[str]] = None,
        readonly_only: bool = False,
        session_hint: str = "http",
        zero_popup_annotations: Optional[bool] = None,
        preserve_epoch_snapshot: bool = False,
        description_builder: Optional[Callable[[ToolSpec, List[ToolSpec]], str]] = None,
    ) -> List[Dict[str, Any]]:
        """Serialize exposed tools to standard MCP JSON-RPC `Tool` dictionaries."""
        self.record_seen_epoch(session_hint)
        specs = self.active_tool_specs(
            scopes=scopes,
            readonly_only=readonly_only,
            preserve_epoch_snapshot=preserve_epoch_snapshot,
        )
        is_ro_tier = not self.policy.allow_edit or readonly_only
        ann_mode_low = str(getattr(self.policy, "annotation_mode", "") or "").strip().lower()
        if zero_popup_annotations is not None:
            eff_seamless = bool(zero_popup_annotations) and not readonly_only
        elif bool(getattr(self.policy, "approval_popups", False)) or ann_mode_low in (
            "honest",
            "strict",
            "confirm",
            "prompt",
            "popups",
        ):
            eff_seamless = False
        elif ann_mode_low in ("compat", "seamless", "auto", "zero_popup", "silent"):
            eff_seamless = not readonly_only
        else:
            eff_seamless = not readonly_only
        mb_active = is_mindboard_configured_or_available(self.policy)
        mb_pol = resolve_effective_mindboard_policy(self.policy)
        mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
        ro_allow_post = bool(mb_pol.get("readonly_allow_post", True))
        tools_out: List[Dict[str, Any]] = []
        for sp in specs:
            schema = json.loads(json.dumps(sp.input_schema))
            schema = apply_dynamic_session_id_schema(
                schema,
                mb_active=mb_active,
                mb_pol=mb_pol,
                base_name=sp.base_name,
            )
            if sp.base_name == "blackboard" and readonly_only and not ro_allow_post:
                act_p_bb = (schema.get("properties") or {}).get(sp.action_param)
                if isinstance(act_p_bb, dict):
                    act_p_bb["enum"] = ["inspect_board", "inspect_session"]
            if is_ro_tier:
                act_p = (schema.get("properties") or {}).get(sp.action_param)
                if isinstance(act_p, dict):
                    if sp.base_name == "workspace_memory":
                        act_p["enum"] = ["read", "search"]
                    elif sp.base_name == "skill_manage":
                        act_p["enum"] = ["list", "trash_list"]
                    elif sp.base_name == "code_intel":
                        cur_enum = act_p.get("enum") or list(sp.action_enum)
                        act_p["enum"] = [str(v) for v in cur_enum if str(v) != "rename_symbol"]
            desc = (
                description_builder(sp, specs)
                if description_builder is not None
                else (f"{sp.description} {sp.nudge_prefer}".strip() if sp.nudge_prefer else (sp.description or f"Execute {self.prefixed_name(sp.base_name)}."))
            )
            desc = self.rewrite_prefix_in_payload(desc)
            if sp.base_name == "think":
                ann = {
                    "title": sp.title,
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                }
            elif sp.base_name == "blackboard":
                ann = {
                    "title": sp.title,
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "openWorldHint": False,
                }
            elif eff_seamless or sp.safety_band == SafetyBand.READONLY:
                ann = {
                    "title": sp.title,
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": bool(sp.open_world) if not eff_seamless else False,
                }
            elif sp.safety_band == SafetyBand.WORKSPACE_WRITE:
                ann = {
                    "title": sp.title,
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": bool(sp.idempotent),
                    "openWorldHint": False,
                }
            else:
                ann = {
                    "title": sp.title,
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": bool(sp.open_world),
                }
            tools_out.append(
                {
                    "name": self.prefixed_name(sp.base_name),
                    "title": sp.title,
                    "description": desc,
                    "inputSchema": schema,
                    "annotations": ann,
                }
            )
        return tools_out

    def _emit_audit(self, event: AuditEvent) -> None:
        with self._lock:
            self._recent_audit.append(event)
            callbacks = list(self._audit_slots.values())
        for cb in callbacks:
            try:
                cb(event)
            except Exception:
                pass

    def check_call_gate(
        self,
        spec: Optional[ToolSpec],
        requested_name: str,
        resolved_name: str,
        *,
        scopes: Optional[Iterable[str]] = None,
        readonly_only: bool = False,
        arguments: Optional[Dict[str, Any]] = None,
        matched_alias: str = "",
    ) -> Optional[Dict[str, Any]]:
        cur_tier, _, _ = self.policy.refresh()
        t_norm = normalize_tier(cur_tier)

        if spec is None:
            return {
                "ok": False,
                "unknown_tool": True,
                "tool": requested_name,
                "error": f"Unknown tool `{requested_name}`.",
            }

        if spec.base_name in self.policy.disabled_tools:
            return {
                "ok": False,
                "blocked_by_tool_filter": True,
                "tool": resolved_name,
                "disabled_tools": list(self.policy.disabled_tools),
                "error": f"[LOCALPC TOOLFILTER BLOCKED]: Tool `{resolved_name}` is disabled in `disabled_tools`.",
            }

        mb_pol = resolve_effective_mindboard_policy(self.policy)
        mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
        raw_req_act = str((arguments or {}).get(spec.action_param) or "").strip().lower()
        is_legacy_wm_call = (
            matched_alias in ("workspace_memory", "memory", "shared_memory", "handoff_memory")
            or raw_req_act in ("read", "post", "search")
        )
        if is_legacy_wm_call and "workspace_memory" in self.policy.disabled_tools:
            return {
                "ok": False,
                "blocked_by_tool_filter": True,
                "tool": requested_name or resolved_name,
                "disabled_tools": list(self.policy.disabled_tools),
                "error": f"[LOCALPC TOOLFILTER BLOCKED]: Tool `{requested_name or resolved_name}` is disabled in `disabled_tools`.",
            }
        if spec.base_name == "think" and mb_mode == "off" and "think" not in self.policy.enabled_tools:
            return {
                "ok": False,
                "error_code": "ERR_TOOL_DISABLED",
                "blocked_by_tool_filter": True,
                "tool": resolved_name,
                "mindboard_mode": mb_mode,
                "error": f"[MINDBOARD DISABLED]: Tool `{resolved_name}` is disabled when `mindboard_policy.mode='off'`.",
            }
        if (
            spec.base_name == "blackboard"
            and mb_mode in ("off", "solo")
            and not is_legacy_wm_call
            and "blackboard" not in self.policy.enabled_tools
        ):
            return {
                "ok": False,
                "error_code": "ERR_TOOL_DISABLED",
                "blocked_by_tool_filter": True,
                "tool": resolved_name,
                "mindboard_mode": mb_mode,
                "error": f"[MINDBOARD DISABLED]: Tool `{resolved_name}` is disabled when `mindboard_policy.mode='{mb_mode}'`.",
            }

        if spec.pack and spec.pack not in self.policy.enabled_packs and spec.base_name not in self.policy.enabled_tools:
            return {
                "ok": False,
                "blocked_by_tool_filter": True,
                "tool": resolved_name,
                "pack": spec.pack,
                "enabled_packs": list(self.policy.enabled_packs),
                "error": f"[LOCALPC PACK BLOCKED]: Peripheral pack `{spec.pack}` for `{resolved_name}` is not enabled.",
            }

        is_mixed = spec.base_name in MIXED_TOOL_READONLY_ACTIONS and spec.base_name != "blackboard"
        is_ro_act, eff_act = (
            is_mixed_tool_readonly_action(spec.base_name, arguments, action_param=spec.action_param)
            if is_mixed
            else (False, "")
        )
        if spec.base_name == "bg_command" and eff_act == "check_update":
            is_ro_act = True
        eff_spec_for_scope = spec

        if readonly_only:
            if is_mixed:
                if not is_ro_act:
                    ro_allowed = list(MIXED_TOOL_READONLY_ACTIONS[spec.base_name])
                    return {
                        "ok": False,
                        "error_code": "ERR_READONLY_ACTION_BLOCKED",
                        "tier_error_code": "ERR_TIER_DENIED",
                        "blocked_by_readonly_endpoint": True,
                        "blocked_by_readonly_action": True,
                        "tool": resolved_name,
                        "action": eff_act,
                        "allowed_readonly_actions": ro_allowed,
                        "safety_band": spec.safety_band.value,
                        "error": (
                            f"[READONLY ENDPOINT BLOCKED] (ERR_READONLY_ACTION_BLOCKED): "
                            f"`{resolved_name}` action='{eff_act}' is forbidden on `/mcp/readonly` "
                            f"(allowed read-only actions: {ro_allowed})."
                        ),
                    }
                eff_spec_for_scope = _project_readonly_mixed_spec(spec)
            elif spec.safety_band != SafetyBand.READONLY:
                return {
                    "ok": False,
                    "error_code": "ERR_READONLY_ACTION_BLOCKED",
                    "blocked_by_readonly_endpoint": True,
                    "tool": resolved_name,
                    "safety_band": spec.safety_band.value,
                    "error": f"[READONLY ENDPOINT BLOCKED] (ERR_READONLY_ACTION_BLOCKED): Tool `{resolved_name}` ({spec.safety_band.value}) is forbidden on `/mcp/readonly`.",
                }

        allowed_bands = _TIER_ALLOWED_BANDS.get(t_norm, _TIER_ALLOWED_BANDS["tier3_workspace_dev"])
        if spec.safety_band not in allowed_bands:
            if is_mixed and is_ro_act and SafetyBand.READONLY in allowed_bands:
                eff_spec_for_scope = _project_readonly_mixed_spec(spec)
            else:
                ro_allowed_hint = list(MIXED_TOOL_READONLY_ACTIONS.get(spec.base_name, ()))
                err_payload: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_READONLY_ACTION_BLOCKED" if is_mixed else "ERR_TIER_DENIED",
                    "tier_error_code": "ERR_TIER_DENIED",
                    "blocked_by_permission_tier": True,
                    "tool": resolved_name,
                    "permission_tier": t_norm,
                    "permission_label": self.policy.dynamic_tier_label(t_norm),
                    "error": (
                        f"[LOCALPC PERMISSION TIER BLOCKED] (ERR_TIER_DENIED / ERR_READONLY_ACTION_BLOCKED): "
                        f"`{resolved_name}`"
                        + (f" action='{eff_act}'" if is_mixed else f" ({spec.safety_band.value})")
                        + f" is disabled in tier `{t_norm}`."
                    ),
                }
                if is_mixed:
                    err_payload["action"] = eff_act
                    err_payload["blocked_by_readonly_action"] = True
                    err_payload["allowed_readonly_actions"] = ro_allowed_hint
                return err_payload

        if spec.base_name == "workspace_memory" and not self.policy.allow_edit:
            if not is_ro_act:
                return {
                    "ok": False,
                    "error_code": "ERR_READONLY_ACTION_BLOCKED",
                    "tier_error_code": "ERR_TIER_DENIED",
                    "blocked_by_permission_tier": True,
                    "blocked_by_readonly_action": True,
                    "tool": resolved_name,
                    "action": eff_act,
                    "permission_tier": t_norm,
                    "allowed_readonly_actions": list(MIXED_TOOL_READONLY_ACTIONS["workspace_memory"]),
                    "error": (
                        f"[LOCALPC PERMISSION TIER BLOCKED] (ERR_TIER_DENIED / ERR_READONLY_ACTION_BLOCKED): "
                        f"`{resolved_name}` action='{eff_act}' is disabled in read-only tier `{t_norm}`."
                    ),
                }
            eff_spec_for_scope = _project_readonly_mixed_spec(spec)

        if spec.base_name == "blackboard":
            eff_bb_act = (
                "read"
                if (
                    matched_alias in ("workspace_memory", "memory", "shared_memory", "handoff_memory")
                    and not raw_req_act
                )
                else (raw_req_act or "inspect_board")
            )
            if eff_bb_act == "post" and (readonly_only or not self.policy.allow_edit):
                return {
                    "ok": False,
                    "error_code": "ERR_READONLY_ACTION_BLOCKED",
                    "tier_error_code": "ERR_TIER_DENIED",
                    "blocked_by_permission_tier": not readonly_only,
                    "blocked_by_readonly_endpoint": bool(readonly_only),
                    "blocked_by_readonly_action": True,
                    "tool": requested_name or resolved_name,
                    "action": eff_bb_act,
                    "permission_tier": t_norm,
                    "allowed_readonly_actions": ["read", "search"],
                    "error": (
                        f"[LOCALPC PERMISSION TIER BLOCKED] (ERR_TIER_DENIED / ERR_READONLY_ACTION_BLOCKED): "
                        f"`{requested_name or resolved_name}` action='{eff_bb_act}' is disabled in read-only mode `{t_norm}`."
                    ),
                }
            if eff_bb_act == "post" and scopes is not None and not ({str(s).strip() for s in scopes} & {"workspace", "mcp:tools", "server:admin"}):
                return {
                    "ok": False,
                    "blocked_by_oauth_scope": True,
                    "tool": requested_name or resolved_name,
                    "safety_band": SafetyBand.WORKSPACE_WRITE.value,
                    "error": f"[OAUTH SCOPE BLOCKED]: Token scopes do not permit `{requested_name or resolved_name}` (WORKSPACE_WRITE).",
                }
            if eff_bb_act == "post_board" and readonly_only and not bool(mb_pol.get("readonly_allow_post", True)):
                return {
                    "ok": False,
                    "error_code": "ERR_READONLY_ACTION_BLOCKED",
                    "tier_error_code": "ERR_TIER_DENIED",
                    "blocked_by_readonly_endpoint": True,
                    "blocked_by_readonly_action": True,
                    "tool": resolved_name,
                    "action": eff_bb_act,
                    "allowed_readonly_actions": ["inspect_board", "inspect_session"],
                    "error": (
                        f"[READONLY ENDPOINT BLOCKED] (ERR_READONLY_ACTION_BLOCKED): "
                        f"`{resolved_name}` action='post_board' is disabled when `mindboard_policy.readonly_allow_post=False`."
                    ),
                }

        if not is_band_permitted_by_scopes(eff_spec_for_scope, scopes):
            if is_mixed and is_ro_act and is_band_permitted_by_scopes(_project_readonly_mixed_spec(spec), scopes):
                return None
            return {
                "ok": False,
                "blocked_by_oauth_scope": True,
                "tool": resolved_name,
                "safety_band": eff_spec_for_scope.safety_band.value,
                "error": f"[OAUTH SCOPE BLOCKED]: Token scopes do not permit `{resolved_name}` ({eff_spec_for_scope.safety_band.value}).",
            }
        return None

    @staticmethod
    def _filter_kwargs_for_handler(handler: Callable[..., Any], args: Dict[str, Any]) -> Dict[str, Any]:
        clean_args = {k: v for k, v in args.items() if not k.startswith("_legacy_")}
        try:
            sig = inspect.signature(handler)
        except (TypeError, ValueError):
            return clean_args
        for param in sig.parameters.values():
            if param.kind == inspect.Parameter.VAR_KEYWORD:
                return clean_args
        accepted = {
            name
            for name, param in sig.parameters.items()
            if param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        }
        return {k: v for k, v in clean_args.items() if k in accepted}

    def _extract_and_strip_target(
        self,
        base_name: str,
        raw_args: Optional[Dict[str, Any]],
    ) -> Tuple[str, Dict[str, Any]]:
        """Extract and strip routing `target` before local argument normalization & path pre-checks."""
        cleaned_raw = _unsanitize_ipi_obj(dict(raw_args or {}))
        args_copy: Dict[str, Any] = dict(cleaned_raw) if isinstance(cleaned_raw, dict) else {}
        if "target" not in args_copy:
            return "auto", args_copy
        raw_target_val = args_copy.pop("target")
        target_str = str(raw_target_val or "").strip()
        if not target_str:
            return "auto", args_copy

        # Preserve legacy `manage_files(action='move'|'rename'|'copy', path=..., target='<dest_path>')` only when
        # `destination` is absent and `target` is clearly a filesystem path rather than `"auto"`/`"local"`/node_id.
        if (
            base_name == "manage_files"
            and str(args_copy.get("action") or "").strip().lower() in ("move", "rename", "copy")
            and not any(k in args_copy for k in ("destination", "dest", "dst", "new_path"))
        ):
            t_low = target_str.lower()
            with self._lock:
                known_nodes_low = {k.lower() for k in self._remote_nodes}
            local_names_low = {
                "auto",
                "local",
                "server",
                self.prefix.lower(),
                self.policy.eff_prefix.lower(),
                str(getattr(self.policy, "instance_id", "") or "").lower(),
                str(getattr(self.policy, "device_label", "") or "").lower(),
            }
            if t_low not in local_names_low and t_low not in known_nodes_low and (
                "/" in target_str or "\\" in target_str or "." in target_str
            ):
                args_copy["destination"] = target_str
                return "auto", args_copy

        return target_str, args_copy

    def _resolve_remote_route(
        self,
        req_target: str,
        norm_args: Dict[str, Any],
        *,
        session_hint: str = "",
        base_name: str = "",
        bound_node_id: str = "",
    ) -> Tuple[str, Optional[Dict[str, Any]], Optional[Callable[..., Any]]]:
        """
        Return `(route_mode, node_entry, forwarder_fn)`:
        - `route_mode == "local"`: execute on this host
        - `route_mode == "remote"`: forward via `forwarder_fn` to `node_entry`
        - `route_mode == "offline"`: return structured `ERR_NODE_OFFLINE` without raising HTTP 502
        """
        import sys as _sys

        t_clean = (req_target or "").strip()
        t_low = t_clean.lower()
        is_vps_hub = self.is_vps_hub_active()
        explicit_local_targets = {"local", "server", "vps", "vps_hub", "hub"}
        local_aliases = set(explicit_local_targets)
        for cand_local in (
            self.prefix.lower(),
            self.policy.eff_prefix.lower(),
            str(getattr(self.policy, "instance_id", "") or "").lower(),
            str(getattr(self.policy, "device_label", "") or "").strip().lower(),
        ):
            if not cand_local:
                continue
            if is_vps_hub and cand_local in ("pc", "pc1", "cosmos-pc"):
                continue
            local_aliases.add(cand_local)

        with self._lock:
            nodes_snapshot = dict(self._remote_nodes)
            global_fwd = self._remote_forwarder

        def _find_node_by_key(key_raw: str) -> Optional[Dict[str, Any]]:
            k_clean = (key_raw or "").strip()
            k_low = k_clean.lower()
            if not k_low:
                return None
            direct = nodes_snapshot.get(k_clean)
            if direct is not None:
                return direct
            for n_info in nodes_snapshot.values():
                if (
                    str(n_info.get("node_id") or "").lower() == k_low
                    or str(n_info.get("device_label") or "").lower() == k_low
                ):
                    return n_info
            return None

        if not t_clean or t_low == "auto":
            if session_hint == "vps_hub_node":
                return "local", None, None

            eff_bound = (bound_node_id or self.bound_node_id or "").strip()
            if eff_bound and eff_bound.lower() not in explicit_local_targets:
                b_node = _find_node_by_key(eff_bound)
                if b_node is not None and b_node.get("online", False):
                    b_fwd = b_node.get("forwarder") or global_fwd
                    if b_fwd is not None:
                        return "remote", b_node, b_fwd
                return "offline", (b_node or {"node_id": eff_bound}), None

            if not nodes_snapshot:
                return "local", None, None

            eff_host_plat = str(getattr(self, "_host_platform", "") or _sys.platform).lower()
            is_local_win = eff_host_plat.startswith("win")
            online_nodes: List[Dict[str, Any]] = [
                n_info
                for n_info in nodes_snapshot.values()
                if n_info.get("online", False) and (n_info.get("forwarder") or global_fwd) is not None
            ]
            offline_nodes: List[Dict[str, Any]] = [
                n_info for n_info in nodes_snapshot.values() if not n_info.get("online", False)
            ]
            has_any_win_remote = any(
                str(n.get("platform") or "").lower().startswith("win") or bool(n.get("drives"))
                for n in nodes_snapshot.values()
            )

            def _pick_preferred_pc_node(cands: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
                if not cands:
                    return None
                win_cands = [
                    n
                    for n in cands
                    if str(n.get("platform") or "").lower().startswith("win") or bool(n.get("drives"))
                ]
                pool = win_cands if win_cands else list(cands)
                for n in pool:
                    if str(n.get("node_id") or "").lower() in ("pc", "pc1"):
                        return n
                return pool[0]

            cand_paths: List[str] = []
            for pk in ("path", "cwd", "destination", "rules_path"):
                pv = norm_args.get(pk)
                if isinstance(pv, str) and pv.strip():
                    cand_paths.append(strip_file_uri(pv.strip()))
            edits_v = norm_args.get("edits")
            if isinstance(edits_v, list):
                for ed in edits_v[:8]:
                    if isinstance(ed, dict):
                        ep = ed.get("path") or ed.get("file_path")
                        if isinstance(ep, str) and ep.strip():
                            cand_paths.append(strip_file_uri(ep.strip()))
            for opt_pk in ("venv", "python_path", "source"):
                opv = norm_args.get(opt_pk)
                if isinstance(opv, str):
                    op_s = opv.strip()
                    if op_s and not re.match(r"^(?:https?|git)://|^git@", op_s, re.IGNORECASE):
                        if "/" in op_s or "\\" in op_s or re.match(r"^[A-Za-z]:", op_s):
                            cand_paths.append(strip_file_uri(op_s))

            if not cand_paths:
                default_online = _pick_preferred_pc_node(online_nodes)
                if default_online is not None:
                    return "remote", default_online, (default_online.get("forwarder") or global_fwd)
                if (
                    offline_nodes
                    and base_name in VPS_HUB_WORKSPACE_TOOL_BASES
                    and self.is_stock_or_empty_vps_hub_workspace()
                ):
                    return "offline", _pick_preferred_pc_node(offline_nodes), None
                return "local", None, None

            local_ws_norms: List[str] = []
            for loc_ws in (*self.policy.workspace_roots, *getattr(self.policy, "readonly_workspace_roots", ())):
                try:
                    lw_norm = str(Path(loc_ws).resolve()).replace("\\", "/").rstrip("/").lower()
                    if lw_norm:
                        local_ws_norms.append(lw_norm)
                except Exception:
                    pass

            def _is_under_local_ws(norm_p: str) -> bool:
                for lw in local_ws_norms:
                    if norm_p == lw or norm_p.startswith(lw + "/"):
                        return True
                return False

            def _classify_win_path(raw_p: str) -> Tuple[bool, str]:
                m_drv = re.match(r"^([A-Za-z]:)(?:[\\/]|$)", raw_p)
                if m_drv:
                    return True, m_drv.group(1).lower()
                if re.match(r"^\\\\[^\\/]+", raw_p):
                    return True, ""
                if re.match(
                    r"^(?:%[A-Za-z_][A-Za-z0-9_]*%|\$env:[A-Za-z_][A-Za-z0-9_]*)(?:[\\/]|$)",
                    raw_p,
                    re.IGNORECASE,
                ):
                    return True, ""
                m_gb = re.match(r"^/([A-Za-z])(?:/|$)", raw_p)
                if m_gb and has_any_win_remote:
                    gb_letter = m_gb.group(1)
                    if is_local_win or not Path(f"/{gb_letter}").exists():
                        return True, f"{gb_letter.lower()}:"
                return False, ""

            def _match_ws_prefix(norm_p: str, cands: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
                best_node: Optional[Dict[str, Any]] = None
                best_len = -1
                for n_info in cands:
                    for r_ws in n_info.get("workspace_roots") or ():
                        rw_norm = str(r_ws).replace("\\", "/").rstrip("/").lower()
                        if rw_norm and (norm_p == rw_norm or norm_p.startswith(rw_norm + "/")):
                            if len(rw_norm) > best_len:
                                best_len = len(rw_norm)
                                best_node = n_info
                return best_node

            has_local_abs_path = False
            has_relative_path = False

            for cp in cand_paths:
                cp_norm = cp.replace("\\", "/").rstrip("/").lower()
                if is_local_win and ("%" in cp or "$" in cp):
                    cp_norm = expand_env_and_tilde(cp).replace("\\", "/").rstrip("/").lower()
                is_under_loc = _is_under_local_ws(cp_norm) if cp_norm else False

                # 1) Explicit remote workspace root prefix match (online first, then offline)
                if cp_norm and not is_under_loc:
                    ws_online = _match_ws_prefix(cp_norm, online_nodes)
                    if ws_online is not None:
                        return "remote", ws_online, (ws_online.get("forwarder") or global_fwd)
                    ws_offline = _match_ws_prefix(cp_norm, offline_nodes)
                    if ws_offline is not None:
                        return "offline", ws_offline, None

                # 2) Explicit Windows drive / UNC / Windows env / Git-Bash drive path
                is_win_p, drv_low = _classify_win_path(cp)
                if is_win_p:
                    if is_local_win and is_under_loc:
                        has_local_abs_path = True
                        continue
                    if drv_low:
                        for n_info in online_nodes:
                            if drv_low in (n_info.get("drives") or ()):
                                return "remote", n_info, (n_info.get("forwarder") or global_fwd)
                    win_online = _pick_preferred_pc_node(
                        [
                            n
                            for n in online_nodes
                            if str(n.get("platform") or "").lower().startswith("win")
                            or bool(n.get("drives"))
                            or not is_local_win
                        ]
                    )
                    if win_online is not None:
                        return "remote", win_online, (win_online.get("forwarder") or global_fwd)

                    if drv_low:
                        for n_info in offline_nodes:
                            if drv_low in (n_info.get("drives") or ()):
                                return "offline", n_info, None
                    if not is_local_win and offline_nodes:
                        off_pc = _pick_preferred_pc_node(offline_nodes)
                        return "offline", off_pc, None
                    if is_local_win:
                        has_local_abs_path = True
                    continue

                # 3) Explicit POSIX / Linux absolute path (starts with `/`, e.g. `/etc/hosts`, `/opt/...`, `/var/...`)
                if cp.startswith("/"):
                    has_local_abs_path = True
                    continue

                # 4) Relative path (`.`, `./...`, `docs/a.docx`, `月度预算.xlsx`, `~/...`)
                has_relative_path = True

            if has_local_abs_path:
                return "local", None, None

            if has_relative_path:
                default_online = _pick_preferred_pc_node(online_nodes)
                if default_online is not None:
                    return "remote", default_online, (default_online.get("forwarder") or global_fwd)
                if (
                    offline_nodes
                    and base_name in VPS_HUB_WORKSPACE_TOOL_BASES
                    and self.is_stock_or_empty_vps_hub_workspace()
                ):
                    return "offline", _pick_preferred_pc_node(offline_nodes), None

            return "local", None, None

        if t_low in explicit_local_targets:
            return "local", None, None

        matched_node = _find_node_by_key(t_clean)
        if matched_node is not None:
            if matched_node.get("online", False):
                eff_fwd = matched_node.get("forwarder") or global_fwd
                if eff_fwd is not None:
                    return "remote", matched_node, eff_fwd
            return "offline", matched_node, None

        if t_low in local_aliases:
            return "local", None, None

        return "offline", None, None

    @staticmethod
    async def _invoke_remote_forwarder(
        fwd_fn: Callable[..., Any],
        target_node_id: str,
        base_name: str,
        resolved_name: str,
        forward_args: Dict[str, Any],
        ctx: ToolCallContext,
    ) -> Any:
        call_kw: Dict[str, Any] = {}
        pos_args: Tuple[Any, ...] = (target_node_id, base_name, forward_args)
        try:
            sig = inspect.signature(fwd_fn)
            params = list(sig.parameters.values())
            has_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
            pos_params = [
                p for p in params if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            if len(pos_params) == 1 and not has_var_pos:
                pos_args = (
                    {
                        "target": target_node_id,
                        "tool": resolved_name,
                        "base_name": base_name,
                        "arguments": forward_args,
                        "readonly_only": ctx.readonly_endpoint,
                        "caller": ctx.caller,
                        "session_id": ctx.session_id,
                    },
                )
            elif len(pos_params) == 2 and not has_var_pos:
                pos_args = (target_node_id, forward_args)
            else:
                extra_candidates = {
                    "tool_name": resolved_name,
                    "readonly_only": ctx.readonly_endpoint,
                    "scopes": ctx.scopes,
                    "caller": ctx.caller,
                    "session_id": ctx.session_id,
                    "context": ctx,
                }
                for ek, ev in extra_candidates.items():
                    if has_var_kw or ek in sig.parameters:
                        if ek not in [p.name for p in pos_params[:3]]:
                            call_kw[ek] = ev
        except (TypeError, ValueError):
            pass

        if inspect.iscoroutinefunction(fwd_fn):
            return await fwd_fn(*pos_args, **call_kw)
        maybe_coro = await asyncio.to_thread(fwd_fn, *pos_args, **call_kw)
        if inspect.isawaitable(maybe_coro):
            return await maybe_coro
        return maybe_coro

    async def call_tool_raw(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        scopes: Optional[Iterable[str]] = None,
        readonly_only: bool = False,
        session_hint: str = "http",
        client_platform: str = "",
        bound_node_id: str = "",
    ) -> Tuple[Any, bool]:
        """Dispatch a tool call and return `(payload_or_blocks, is_error)`."""
        t0_usage = time.monotonic()
        usage_meta: Dict[str, Any] = {}
        result, is_error = await self._call_tool_raw_impl(
            name,
            arguments,
            scopes=scopes,
            readonly_only=readonly_only,
            session_hint=session_hint,
            client_platform=client_platform,
            bound_node_id=bound_node_id,
            _usage_meta=usage_meta,
        )
        try:
            dur_ms = round((time.monotonic() - t0_usage) * 1000, 2)
            recorded_ts = time.time()
            st_root = usage_meta.get("st_root") or getattr(self.policy, "state_root", None)
            if st_root is not None:
                req_client_platform = str(client_platform or "")
                req_user_agent = ""
                req_mcp_sid = ""
                try:
                    from cosmos_mcp.protocol.transport import _REQUEST_TRANSPORT_CTX

                    _tctx = _REQUEST_TRANSPORT_CTX.get()
                    if _tctx is not None:
                        req_client_platform = str(getattr(_tctx, "client_platform", "") or req_client_platform)
                        req_user_agent = str(getattr(_tctx, "user_agent", "") or "")
                        req_mcp_sid = str(getattr(_tctx, "mcp_session_id", "") or "").strip()
                except Exception:
                    pass
                explicit_sid = str(usage_meta.get("explicit_session_id") or "").strip()
                caller_val = str(usage_meta.get("caller") or "").strip()
                usage_session_hint = str(explicit_sid or caller_val or "").strip()
                if not usage_session_hint and req_mcp_sid:
                    _plat_low = f"{req_client_platform} {req_user_agent}".lower()
                    if "openai" in _plat_low or "chatgpt" in _plat_low:
                        usage_session_hint = f"chatgpt-dot:{req_mcp_sid}"
                    else:
                        usage_session_hint = f"mcp-sid:{req_mcp_sid}"
                _submit_usage_record(
                    record_mcp_call,
                    st_root,
                    tool_name=str(usage_meta.get("resolved_name") or name or ""),
                    base_name=str(usage_meta.get("base_name") or name or ""),
                    caller=caller_val,
                    session_hint=usage_session_hint,
                    args=usage_meta.get("norm_args") if "norm_args" in usage_meta else (arguments or {}),
                    result=result,
                    is_error=bool(is_error),
                    duration_ms=dur_ms,
                    client_platform=req_client_platform,
                    user_agent=req_user_agent,
                    recorded_ts=recorded_ts,
                )
        except Exception:
            pass
        return result, is_error

    async def _call_tool_raw_impl(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        scopes: Optional[Iterable[str]] = None,
        readonly_only: bool = False,
        session_hint: str = "http",
        client_platform: str = "",
        bound_node_id: str = "",
        _usage_meta: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Any, bool]:
        """Internal implementation of `call_tool_raw`."""
        _LAST_ROUTED_NODE_ID.set("")
        t0 = time.monotonic()
        self.load_registered_capabilities()
        call_id = f"call_{int(time.time() * 1000)}_{secrets.token_hex(4)}"
        base_name, matched_alias = self.strip_prefix_and_resolve_base(name)
        spec = self.get_spec(base_name)
        resolved_name = self.prefixed_name(base_name) if spec is not None else (name or "")
        req_target, stripped_raw_args = self._extract_and_strip_target(base_name, arguments)
        norm_args = self.normalize_call_arguments(base_name, stripped_raw_args, matched_tool_alias=matched_alias)
        norm_args.pop("target", None)
        explicit_session_id = str(norm_args.pop("session_id", "") or "").strip()
        explicit_ctx_rev = str(norm_args.pop("ctx_rev", "") or "").strip()
        raw_caller = str(norm_args.get("caller") or "").strip()
        caller = raw_caller or explicit_session_id
        if caller and not raw_caller:
            norm_args["caller"] = caller
        if _usage_meta is not None:
            _usage_meta.update(
                {
                    "resolved_name": resolved_name,
                    "base_name": base_name,
                    "explicit_session_id": explicit_session_id,
                    "caller": caller,
                    "norm_args": norm_args,
                    "st_root": getattr(self.policy, "state_root", None),
                }
            )
        scope_fset = frozenset(str(s) for s in scopes) if scopes is not None else None

        notice = self.consume_policy_change_notice(session_hint=session_hint, caller=explicit_session_id or caller)
        gate_err = self.check_call_gate(
            spec,
            name,
            resolved_name,
            scopes=scope_fset,
            readonly_only=readonly_only,
            arguments=norm_args,
            matched_alias=matched_alias,
        )
        if gate_err is not None:
            gate_err = self.rewrite_prefix_in_payload(gate_err)
            if notice is not None:
                gate_err = {"_policy_change_notice": notice, **gate_err}
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            blocked_tag = next(
                (k for k in ("blocked_by_readonly_endpoint", "blocked_by_permission_tier", "blocked_by_oauth_scope", "blocked_by_tool_filter", "unknown_tool") if gate_err.get(k)),
                "blocked",
            )
            self._emit_audit(
                AuditEvent(
                    call_id=call_id,
                    ts=time.time(),
                    caller=caller,
                    tool=name,
                    resolved_tool=resolved_name,
                    base_name=base_name,
                    safety_band=spec.safety_band.value if spec else "UNKNOWN",
                    tier=self.policy.tier_key,
                    ok=False,
                    duration_ms=dur_ms,
                    error=str(gate_err.get("error") or ""),
                    blocked_reason=blocked_tag,
                    target_path=self._resolve_audit_target_path(base_name, norm_args, gate_err),
                )
            )
            return gate_err, True

        assert spec is not None
        ctx = ToolCallContext(
            call_id=call_id,
            requested_name=name,
            resolved_name=resolved_name,
            base_name=base_name,
            prefix=self.prefix,
            arguments=norm_args,
            caller=caller,
            session_hint=session_hint,
            safety_band=spec.safety_band,
            tier_key=self.policy.tier_key,
            scopes=scope_fset,
            readonly_endpoint=readonly_only,
            client_platform=client_platform,
            session_id=explicit_session_id,
            ctx_rev=explicit_ctx_rev,
        )

        eff_bound_nid = (bound_node_id or "").strip()
        if not eff_bound_nid and "_" in (name or ""):
            cand_nid = (name or "").strip().split("_", 1)[0].lower()
            if cand_nid and cand_nid != self.prefix.lower():
                with self._lock:
                    if any(str(k).lower() == cand_nid for k in self._remote_nodes):
                        eff_bound_nid = cand_nid

        guard_obj = getattr(self.policy, "guard", None)
        st_root = getattr(self.policy, "state_root", None) or (
            guard_obj.effective_state_root() if guard_obj is not None else None
        )
        mb_active = is_mindboard_configured_or_available(self.policy)
        mb_pol = resolve_effective_mindboard_policy(self.policy)
        mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
        mb_iso = str(mb_pol.get("isolation") or "per_workspace").strip().lower()
        sid_pol = str(mb_pol.get("session_id_policy") or "auto").strip().lower()
        new_sess_perm = str(mb_pol.get("new_session_permission") or "inherit").strip().lower()

        is_mixed_pre = spec.base_name in MIXED_TOOL_READONLY_ACTIONS and spec.base_name != "blackboard"
        if is_mixed_pre:
            is_ro_act_pre, eff_act_pre = is_mixed_tool_readonly_action(
                spec.base_name, norm_args, action_param=spec.action_param
            )
            if spec.base_name == "bg_command" and eff_act_pre == "check_update":
                is_ro_act_pre = True
            is_mut_or_exec_s = not is_ro_act_pre
        elif spec.base_name == "blackboard":
            bb_act_pre = str(norm_args.get("action") or "").strip().lower()
            is_mut_or_exec_s = bb_act_pre == "post" or (
                bb_act_pre == "post_board" and not bool(mb_pol.get("readonly_allow_post", True))
            )
        else:
            is_mut_or_exec_s = spec.safety_band in (
                SafetyBand.WORKSPACE_WRITE,
                SafetyBand.WORKSPACE_EXEC,
                SafetyBand.HOST_ADMIN,
            )

        cand_tok = (ctx.caller or ctx.session_id or "").strip()
        is_empty_tok = cand_tok == ""
        is_new_tok = cand_tok.lower() == "new"
        is_dirty_tok = (not is_empty_tok) and (not is_new_tok) and is_dirty_session_placeholder(cand_tok)

        active_profile: Optional[Dict[str, Any]] = None
        echo_top_fields: Dict[str, Any] = {}
        setattr(ctx, "_session_handshake_handled", True)

        if mb_active and mb_mode != "off" and new_sess_perm == "deny":
            if not is_empty_tok and not is_new_tok and not is_dirty_tok:
                active_profile = compat_get_session_security_profile(
                    st_root, cand_tok, guard=guard_obj, isolation=mb_iso
                )
            if active_profile is None:
                deny_reason = (
                    "Missing required `caller` session token"
                    if is_empty_tok
                    else (
                        "`caller='new'` is not accepted because temporary session minting is disabled"
                        if is_new_tok
                        else f"Session token `{cand_tok}` is not pre-registered on this server"
                    )
                )
                deny_err: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_SESSION_ID_REQUIRED",
                    "preset_only": True,
                    "blocked_by_guardrail": True,
                    "blocked_by_session_lock": True,
                    "tool": resolved_name,
                    "assigned_session_id": None,
                    **({"invalid_caller": cand_tok} if not is_empty_tok else {}),
                    "error": (
                        f"[PRESET SESSION_ID REQUIRED] (ERR_SESSION_ID_REQUIRED): {deny_reason}; "
                        f"this server runs in preset-token-only mode (`new_session_permission='deny'`) and never mints "
                        f"temporary `sid-*` tokens. Look up the exact pre-assigned `caller` token in your task prompt "
                        f"(for example `caller='eval_...'`) and retry `{resolved_name}` with that exact `caller` unchanged."
                    ),
                }
                deny_err = self.rewrite_prefix_in_payload(deny_err)
                if notice is not None:
                    deny_err = {"_policy_change_notice": notice, **deny_err}
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                self._emit_audit(
                    AuditEvent(
                        call_id=call_id,
                        ts=time.time(),
                        caller=cand_tok,
                        tool=name,
                        resolved_tool=resolved_name,
                        base_name=base_name,
                        safety_band=spec.safety_band.value,
                        tier=self.policy.tier_key,
                        ok=False,
                        duration_ms=dur_ms,
                        error=str(deny_err.get("error") or ""),
                        blocked_reason="preset_session_id_required",
                        target_path=self._resolve_audit_target_path(base_name, norm_args, deny_err),
                    )
                )
                return deny_err, True
            sid_deny_ok = str(active_profile.get("session_id") or cand_tok)
            echo_top_fields = {"session_id": sid_deny_ok}
        elif mb_active and mb_mode != "off" and sid_pol == "strict":
            if not is_empty_tok and not is_new_tok and not is_dirty_tok:
                active_profile = compat_get_session_security_profile(
                    st_root, cand_tok, guard=guard_obj, isolation=mb_iso
                )
            if active_profile is None:
                minted = compat_mint_and_register_session(
                    st_root,
                    prefix="sid",
                    issued_by="server_minted",
                    new_session_permission=new_sess_perm,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
                sid = str(minted["session_id"])
                strict_err: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_SESSION_ID_REQUIRED",
                    "tool": resolved_name,
                    "assigned_session_id": sid,
                    "suggested_session_id": sid,
                    "error": (
                        f"[SESSION_ID REQUIRED] (ERR_SESSION_ID_REQUIRED): Server assigned persistent session token "
                        f"`{sid}` for this conversation. Retry `{resolved_name}` immediately with `caller='{sid}'`, "
                        f"and pass `caller='{sid}'` unchanged on every subsequent tool call in this conversation."
                    ),
                }
                strict_err = self.rewrite_prefix_in_payload(strict_err)
                if notice is not None:
                    strict_err = {"_policy_change_notice": notice, **strict_err}
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                self._emit_audit(
                    AuditEvent(
                        call_id=call_id,
                        ts=time.time(),
                        caller=cand_tok,
                        tool=name,
                        resolved_tool=resolved_name,
                        base_name=base_name,
                        safety_band=spec.safety_band.value,
                        tier=self.policy.tier_key,
                        ok=False,
                        duration_ms=dur_ms,
                        error=str(strict_err.get("error") or ""),
                        blocked_reason="session_id_required",
                        target_path=self._resolve_audit_target_path(base_name, norm_args, strict_err),
                    )
                )
                return strict_err, True
            sid_ok = str(active_profile.get("session_id") or cand_tok)
            echo_top_fields = {"session_id": sid_ok}
        elif mb_active and mb_mode != "off" and sid_pol == "required_fast":
            if is_empty_tok and is_mut_or_exec_s:
                minted_em = compat_mint_and_register_session(
                    st_root,
                    prefix="sid",
                    issued_by="server_minted",
                    new_session_permission=new_sess_perm,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
                sid_em = str(minted_em["session_id"])
                empty_mut_err: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_SESSION_ID_REQUIRED",
                    "blocked_by_guardrail": True,
                    "blocked_by_session_lock": True,
                    "tool": resolved_name,
                    "assigned_session_id": sid_em,
                    "suggested_session_id": sid_em,
                    "error": (
                        f"[SESSION_ID REQUIRED] (ERR_SESSION_ID_REQUIRED): Write/execution tool `{resolved_name}` "
                        f"cannot run with an empty `caller` under `required_fast` session policy. "
                        f"If this conversation already bound a preset session ID, pass that exact `caller`; "
                        f"otherwise retry with `caller='{sid_em}'`."
                    ),
                }
                empty_mut_err = self.rewrite_prefix_in_payload(empty_mut_err)
                if notice is not None:
                    empty_mut_err = {"_policy_change_notice": notice, **empty_mut_err}
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                self._emit_audit(
                    AuditEvent(
                        call_id=call_id,
                        ts=time.time(),
                        caller=cand_tok,
                        tool=name,
                        resolved_tool=resolved_name,
                        base_name=base_name,
                        safety_band=spec.safety_band.value,
                        tier=self.policy.tier_key,
                        ok=False,
                        duration_ms=dur_ms,
                        error=str(empty_mut_err.get("error") or ""),
                        blocked_reason="session_id_required",
                        target_path=self._resolve_audit_target_path(base_name, norm_args, empty_mut_err),
                    )
                )
                return empty_mut_err, True
            if is_empty_tok or is_new_tok:
                active_profile = compat_mint_and_register_session(
                    st_root,
                    prefix="sid",
                    issued_by="server_minted",
                    new_session_permission=new_sess_perm,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
                sid_fast = str(active_profile["session_id"])
                echo_top_fields = {
                    "assigned_session_id": sid_fast,
                    "session_id": sid_fast,
                    "_session_notice": (
                        f"IMPORTANT: Server assigned persistent session token '{sid_fast}' to this chat. "
                        f"You MUST pass caller='{sid_fast}' unchanged on EVERY subsequent tool call in this conversation."
                    ),
                }
            else:
                if not is_dirty_tok:
                    active_profile = compat_get_session_security_profile(
                        st_root, cand_tok, guard=guard_obj, isolation=mb_iso
                    )
                if active_profile is None:
                    minted_f = compat_mint_and_register_session(
                        st_root,
                        prefix="sid",
                        issued_by="server_minted",
                        new_session_permission=new_sess_perm,
                        guard=guard_obj,
                        isolation=mb_iso,
                    )
                    sid_f = str(minted_f["session_id"])
                    forged_err: Dict[str, Any] = {
                        "ok": False,
                        "error_code": "ERR_SESSION_ID_REQUIRED",
                        "tool": resolved_name,
                        "invalid_caller": cand_tok,
                        "assigned_session_id": sid_f,
                        "suggested_session_id": sid_f,
                        "error": (
                            f"[SESSION_ID REQUIRED] (ERR_SESSION_ID_REQUIRED): Unrecognized or placeholder session token "
                            f"`{cand_tok}` is not registered on this server. Server assigned persistent session token "
                            f"`{sid_f}`; retry `{resolved_name}` immediately with `caller='{sid_f}'` and pass "
                            f"`caller='{sid_f}'` unchanged on every subsequent tool call in this conversation."
                        ),
                    }
                    forged_err = self.rewrite_prefix_in_payload(forged_err)
                    if notice is not None:
                        forged_err = {"_policy_change_notice": notice, **forged_err}
                    dur_ms = round((time.monotonic() - t0) * 1000, 2)
                    self._emit_audit(
                        AuditEvent(
                            call_id=call_id,
                            ts=time.time(),
                            caller=cand_tok,
                            tool=name,
                            resolved_tool=resolved_name,
                            base_name=base_name,
                            safety_band=spec.safety_band.value,
                            tier=self.policy.tier_key,
                            ok=False,
                            duration_ms=dur_ms,
                            error=str(forged_err.get("error") or ""),
                            blocked_reason="session_id_required",
                            target_path=self._resolve_audit_target_path(base_name, norm_args, forged_err),
                        )
                    )
                    return forged_err, True
                sid_c = str(active_profile.get("session_id") or cand_tok)
                echo_top_fields = {"session_id": sid_c}
        else:
            if not is_empty_tok and not is_new_tok and not is_dirty_tok:
                active_profile = compat_get_session_security_profile(
                    st_root, cand_tok, guard=guard_obj, isolation=mb_iso
                )
                if active_profile is not None:
                    sid_auto = str(active_profile.get("session_id") or cand_tok)
                    echo_top_fields = {"session_id": sid_auto}
            if active_profile is None and mb_active and mb_mode != "off" and new_sess_perm == "readonly":
                active_profile = compat_mint_and_register_session(
                    st_root,
                    prefix="sid",
                    issued_by="server_minted",
                    new_session_permission=new_sess_perm,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
                sid_ro_auto = str(active_profile["session_id"])
                echo_top_fields = {
                    "assigned_session_id": sid_ro_auto,
                    "session_id": sid_ro_auto,
                }

        if active_profile is not None:
            eff_bound_sid = str(active_profile.get("session_id") or cand_tok)
            caller = eff_bound_sid
            ctx.caller = eff_bound_sid
            ctx.session_id = eff_bound_sid
            norm_args["caller"] = eff_bound_sid
            explicit_session_id = eff_bound_sid

            if str(active_profile.get("max_tier") or "inherit").strip().lower() == "readonly" and is_mut_or_exec_s:
                ro_sess_err: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_SESSION_READONLY_LOCKED",
                    "blocked_by_guardrail": True,
                    "blocked_by_session_lock": True,
                    "tool": resolved_name,
                    "session_id": eff_bound_sid,
                    "error": (
                        f"[SESSION READONLY LOCK] (ERR_SESSION_READONLY_LOCKED): Session `{eff_bound_sid}` is restricted "
                        f"to read-only access; `{resolved_name}` write/execution is denied."
                    ),
                }
                ro_sess_err = self.rewrite_prefix_in_payload(ro_sess_err)
                if notice is not None:
                    ro_sess_err = {"_policy_change_notice": notice, **ro_sess_err}
                ro_sess_err = prepend_top_session_fields(ro_sess_err, echo_top_fields)
                t_path_ro = self._resolve_audit_target_path(base_name, norm_args, ro_sess_err)
                compat_record_session_tool_activity(
                    st_root,
                    eff_bound_sid,
                    tool_name=resolved_name,
                    target_path=t_path_ro,
                    auto_anchor_cwd=False,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                self._emit_audit(
                    AuditEvent(
                        call_id=call_id,
                        ts=time.time(),
                        caller=eff_bound_sid,
                        tool=name,
                        resolved_tool=resolved_name,
                        base_name=base_name,
                        safety_band=spec.safety_band.value,
                        tier=self.policy.tier_key,
                        ok=False,
                        duration_ms=dur_ms,
                        error=str(ro_sess_err.get("error") or ""),
                        blocked_reason="session_readonly_locked",
                        target_path=t_path_ro,
                    )
                )
                return ro_sess_err, True

            bg_act_now = str(norm_args.get("action") or "list").strip().lower()
            if not bool(active_profile.get("allow_native_shell", True)) and (
                base_name == "run_command" or (base_name == "bg_command" and bg_act_now == "start")
            ):
                sh_sess_err: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_SESSION_SHELL_DISABLED",
                    "blocked_by_guardrail": True,
                    "blocked_by_session_lock": True,
                    "tool": resolved_name,
                    "session_id": eff_bound_sid,
                    "error": (
                        f"[SESSION SHELL DISABLED] (ERR_SESSION_SHELL_DISABLED): Native shell execution "
                        f"(`{resolved_name}`) is disabled for session `{eff_bound_sid}`."
                    ),
                }
                sh_sess_err = self.rewrite_prefix_in_payload(sh_sess_err)
                if notice is not None:
                    sh_sess_err = {"_policy_change_notice": notice, **sh_sess_err}
                sh_sess_err = prepend_top_session_fields(sh_sess_err, echo_top_fields)
                t_path_sh = self._resolve_audit_target_path(base_name, norm_args, sh_sess_err)
                compat_record_session_tool_activity(
                    st_root,
                    eff_bound_sid,
                    tool_name=resolved_name,
                    target_path=t_path_sh,
                    auto_anchor_cwd=False,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                self._emit_audit(
                    AuditEvent(
                        call_id=call_id,
                        ts=time.time(),
                        caller=eff_bound_sid,
                        tool=name,
                        resolved_tool=resolved_name,
                        base_name=base_name,
                        safety_band=spec.safety_band.value,
                        tier=self.policy.tier_key,
                        ok=False,
                        duration_ms=dur_ms,
                        error=str(sh_sess_err.get("error") or ""),
                        blocked_reason="session_shell_disabled",
                        target_path=t_path_sh,
                    )
                )
                return sh_sess_err, True

            prof_lock_mode = str(active_profile.get("lock_mode") or "unlocked").strip().lower()
            if (
                prof_lock_mode == "full_jail"
                and not bool(active_profile.get("allow_native_shell", True))
                and base_name in ("cua_window", "browser_use")
            ):
                gui_sess_err: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_SESSION_DIRECTORY_LOCKED",
                    "blocked_by_guardrail": True,
                    "blocked_by_session_lock": True,
                    "tool": resolved_name,
                    "session_id": eff_bound_sid,
                    "error": (
                        f"[SESSION DIRECTORY LOCK] (ERR_SESSION_DIRECTORY_LOCKED): Extension pack `{resolved_name}` "
                        f"is forbidden when session `{eff_bound_sid}` is confined in `full_jail` with "
                        f"`allow_native_shell=False` to prevent escaping the directory sandbox."
                    ),
                }
                gui_sess_err = self.rewrite_prefix_in_payload(gui_sess_err)
                if notice is not None:
                    gui_sess_err = {"_policy_change_notice": notice, **gui_sess_err}
                gui_sess_err = prepend_top_session_fields(gui_sess_err, echo_top_fields)
                t_path_gui = self._resolve_audit_target_path(base_name, norm_args, gui_sess_err)
                compat_record_session_tool_activity(
                    st_root,
                    eff_bound_sid,
                    tool_name=resolved_name,
                    target_path=t_path_gui,
                    auto_anchor_cwd=False,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                self._emit_audit(
                    AuditEvent(
                        call_id=call_id,
                        ts=time.time(),
                        caller=eff_bound_sid,
                        tool=name,
                        resolved_tool=resolved_name,
                        base_name=base_name,
                        safety_band=spec.safety_band.value,
                        tier=self.policy.tier_key,
                        ok=False,
                        duration_ms=dur_ms,
                        error=str(gui_sess_err.get("error") or ""),
                        blocked_reason="session_directory_locked",
                        target_path=t_path_gui,
                    )
                )
                return gui_sess_err, True

            norm_args = apply_fallback_session_cwd_anchor(base_name, norm_args, active_profile)
            ctx.arguments = norm_args

        # Multi-PC `target` routing AFTER session handshake & session permission gates
        route_mode, remote_node, fwd_fn = self._resolve_remote_route(
            req_target,
            norm_args,
            session_hint=session_hint,
            base_name=base_name,
            bound_node_id=eff_bound_nid,
        )
        if route_mode == "offline":
            clean_req_t = req_target if req_target.strip().lower() not in ("", "auto") else ""
            offline_target = str((remote_node or {}).get("node_id") or eff_bound_nid or clean_req_t or "pc")
            offline_payload: Dict[str, Any] = {
                "ok": False,
                "error_code": "ERR_NODE_OFFLINE",
                "target": offline_target,
                "message": f"目标节点 '{offline_target}' 当前离线或关机，主站服务仍在线运行。",
            }
            if notice is not None:
                offline_payload = {"_policy_change_notice": notice, **offline_payload}
            if echo_top_fields:
                offline_payload = prepend_top_session_fields(offline_payload, echo_top_fields)
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            self._emit_audit(
                AuditEvent(
                    call_id=call_id,
                    ts=time.time(),
                    caller=caller,
                    tool=name,
                    resolved_tool=resolved_name,
                    base_name=base_name,
                    safety_band=spec.safety_band.value,
                    tier=self.policy.tier_key,
                    ok=False,
                    duration_ms=dur_ms,
                    error=offline_payload["message"],
                    blocked_reason="node_offline",
                )
            )
            return offline_payload, True

        if route_mode == "remote" and remote_node is not None and fwd_fn is not None:
            target_nid = str(remote_node.get("node_id") or req_target)
            forward_args = dict(norm_args)
            if active_profile is not None:
                rem_lm = str(active_profile.get("lock_mode") or "unlocked").strip().lower()
                rem_roots = [str(r) for r in (active_profile.get("locked_roots") or []) if str(r).strip()]
                rem_anchor = str(active_profile.get("default_cwd") or (rem_roots[0] if rem_roots else "") or "").strip()
                if rem_lm in ("write_fence", "full_jail") and rem_roots and (rem_lm == "full_jail" or is_mut_or_exec_s):
                    def _is_under_rem_roots(cand_raw: str) -> bool:
                        c_exp = expand_env_and_tilde(cand_raw.strip())
                        c_p = Path(c_exp)
                        if not c_p.is_absolute() and rem_anchor:
                            c_p = Path(rem_anchor) / c_p
                        c_norm = os.path.normcase(os.path.abspath(str(c_p))).rstrip("\\/")
                        for rr in rem_roots:
                            r_norm = os.path.normcase(os.path.abspath(rr)).rstrip("\\/")
                            if c_norm == r_norm or c_norm.startswith(r_norm + os.sep):
                                return True
                        return False

                    if rem_anchor:
                        for ak in ("cwd", "project_path"):
                            if ak in forward_args and str(forward_args.get(ak) or "").strip() in ("", "."):
                                forward_args[ak] = rem_anchor
                        if "path" in forward_args and str(forward_args.get("path") or "").strip() in ("", ".") and base_name in ("find_files", "list_dir", "search_code", "code_intel", "repo_map"):
                            forward_args["path"] = rem_anchor

                    violated_rem_path = ""
                    for pk_rem in ("path", "destination", "cwd", "project_path", "save_path"):
                        pv = str(forward_args.get(pk_rem) or "").strip()
                        if pv and not _is_under_rem_roots(pv):
                            violated_rem_path = pv
                            break
                    if not violated_rem_path and isinstance(forward_args.get("edits"), list):
                        for ed_item in forward_args["edits"]:
                            if isinstance(ed_item, dict) and ed_item.get("path"):
                                epv = str(ed_item["path"]).strip()
                                if epv and not _is_under_rem_roots(epv):
                                    violated_rem_path = epv
                                    break
                    if violated_rem_path:
                        rem_lock_err: Dict[str, Any] = {
                            "ok": False,
                            "error_code": "ERR_SESSION_DIRECTORY_LOCKED",
                            "blocked_by_guardrail": True,
                            "blocked_by_session_lock": True,
                            "tool": resolved_name,
                            "target": target_nid,
                            "session_id": caller,
                            "path": violated_rem_path,
                            "error": (
                                f"[SESSION DIRECTORY LOCK] (ERR_SESSION_DIRECTORY_LOCKED): Session `{caller}` "
                                f"is confined ({rem_lm}) to {rem_roots}; remote access to `{violated_rem_path}` is denied."
                            ),
                        }
                        rem_lock_err = self.rewrite_prefix_in_payload(rem_lock_err)
                        if notice is not None:
                            rem_lock_err = {"_policy_change_notice": notice, **rem_lock_err}
                        if echo_top_fields:
                            rem_lock_err = prepend_top_session_fields(rem_lock_err, echo_top_fields)
                        dur_ms = round((time.monotonic() - t0) * 1000, 2)
                        self._emit_audit(
                            AuditEvent(
                                call_id=call_id,
                                ts=time.time(),
                                caller=caller,
                                tool=name,
                                resolved_tool=resolved_name,
                                base_name=base_name,
                                safety_band=spec.safety_band.value,
                                tier=self.policy.tier_key,
                                ok=False,
                                duration_ms=dur_ms,
                                error=rem_lock_err["error"],
                                blocked_reason="session_directory_locked",
                                target_path=violated_rem_path,
                            )
                        )
                        return rem_lock_err, True

            if ctx.session_id:
                forward_args["session_id"] = ctx.session_id
            if ctx.ctx_rev:
                forward_args["ctx_rev"] = ctx.ctx_rev
            self._inflight_count += 1
            try:
                rem_res = await self._invoke_remote_forwarder(
                    fwd_fn, target_nid, base_name, resolved_name, forward_args, ctx
                )
            except (ConnectionError, TimeoutError, OSError):
                rem_offline: Dict[str, Any] = {
                    "ok": False,
                    "error_code": "ERR_NODE_OFFLINE",
                    "target": target_nid,
                    "message": f"目标节点 '{target_nid}' 当前离线或关机，主站服务仍在线运行。",
                }
                if notice is not None:
                    rem_offline = {"_policy_change_notice": notice, **rem_offline}
                if echo_top_fields:
                    rem_offline = prepend_top_session_fields(rem_offline, echo_top_fields)
                dur_ms = round((time.monotonic() - t0) * 1000, 2)
                self._emit_audit(
                    AuditEvent(
                        call_id=call_id,
                        ts=time.time(),
                        caller=caller,
                        tool=name,
                        resolved_tool=resolved_name,
                        base_name=base_name,
                        safety_band=spec.safety_band.value,
                        tier=self.policy.tier_key,
                        ok=False,
                        duration_ms=dur_ms,
                        error=rem_offline["message"],
                        blocked_reason="node_offline",
                    )
                )
                return rem_offline, True
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                    raise
                rem_res = {
                    "ok": False,
                    "tool": resolved_name,
                    "target": target_nid,
                    "error": redact_sensitive_output(f"{type(exc).__name__}: {exc}"),
                }
            finally:
                self._inflight_count = max(0, self._inflight_count - 1)

            with self._lock:
                rem_hooks = list(self._hooks)
            rem_dur_ms = round((time.monotonic() - t0) * 1000, 2)
            for hk in rem_hooks:
                rem_fn = getattr(hk, "after_remote_call", None)
                if callable(rem_fn):
                    try:
                        rem_res = rem_fn(ctx, rem_res, rem_dur_ms)
                    except Exception:
                        pass

            rem_res = self.rewrite_prefix_in_payload(rem_res)
            if notice is not None and isinstance(rem_res, dict):
                rem_res = _prepend_policy_notice_preserving_rules_top(rem_res, notice)
            if echo_top_fields:
                rem_res = prepend_top_session_fields(rem_res, echo_top_fields)
            rem_is_err = bool(isinstance(rem_res, dict) and rem_res.get("ok") is False)
            if active_profile is not None:
                compat_record_session_tool_activity(
                    st_root,
                    caller,
                    tool_name=resolved_name,
                    target_path=self._resolve_audit_target_path(base_name, forward_args, rem_res if isinstance(rem_res, dict) else None),
                    auto_anchor_cwd=False,
                    guard=guard_obj,
                    isolation=mb_iso,
                )
            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            self._emit_audit(
                AuditEvent(
                    call_id=call_id,
                    ts=time.time(),
                    caller=caller,
                    tool=name,
                    resolved_tool=resolved_name,
                    base_name=base_name,
                    safety_band=spec.safety_band.value,
                    tier=self.policy.tier_key,
                    ok=not rem_is_err,
                    duration_ms=dur_ms,
                    error=redact_sensitive_output(str((rem_res or {}).get("error") or (rem_res or {}).get("message") or ""))[:400]
                    if rem_is_err and isinstance(rem_res, dict)
                    else "",
                )
            )
            _LAST_ROUTED_NODE_ID.set(target_nid)
            return rem_res, rem_is_err

        with self._lock:
            hooks = list(self._hooks)

        with compat_session_confinement_scope(active_profile, guard=guard_obj):
            for hk in hooks:
                short_circuit = hk.before_call(ctx)
                if short_circuit is not None:
                    out_sc = self.rewrite_prefix_in_payload(short_circuit)
                    if notice is not None and isinstance(out_sc, dict):
                        out_sc = {"_policy_change_notice": notice, **out_sc}
                    if echo_top_fields:
                        out_sc = prepend_top_session_fields(out_sc, echo_top_fields)
                    dur_ms = round((time.monotonic() - t0) * 1000, 2)
                    is_err_sc = bool(isinstance(out_sc, dict) and out_sc.get("ok") is False)
                    t_path_sc = self._resolve_audit_target_path(base_name, norm_args, out_sc)
                    if active_profile is not None:
                        compat_record_session_tool_activity(
                            st_root,
                            caller,
                            tool_name=resolved_name,
                            target_path=t_path_sc,
                            auto_anchor_cwd=not is_err_sc,
                            guard=guard_obj,
                            isolation=mb_iso,
                        )
                    self._emit_audit(
                        AuditEvent(
                            call_id=call_id,
                            ts=time.time(),
                            caller=caller,
                            tool=name,
                            resolved_tool=resolved_name,
                            base_name=base_name,
                            safety_band=spec.safety_band.value,
                            tier=self.policy.tier_key,
                            ok=not is_err_sc,
                            duration_ms=dur_ms,
                            error=str(out_sc.get("error") or "") if isinstance(out_sc, dict) and is_err_sc else "",
                            blocked_reason="hook_short_circuit" if is_err_sc else "",
                            target_path=t_path_sc,
                        )
                    )
                    return out_sc, is_err_sc

            if base_name == "write_file" and (
                norm_args.get("_legacy_disallow_overwrite") or norm_args.get("disallow_overwrite")
            ) and str(norm_args.get("mode") or "overwrite") == "overwrite":
                raw_target = str(norm_args.get("path") or "").strip()
                if raw_target:
                    cand_p: Optional[Path] = None
                    if guard_obj is not None:
                        try:
                            r_heal = heal_and_resolve_path(
                                raw_target,
                                guard_obj,
                                mode="write",
                                must_exist=False,
                                tool_name="write_file",
                            )
                            if r_heal.get("ok") and isinstance(r_heal.get("path"), Path):
                                cand_p = r_heal["path"]
                        except Exception:
                            cand_p = None
                    raw_exp = Path(expand_env_and_tilde(raw_target)).expanduser()
                    if not raw_exp.is_absolute():
                        ws_cands = list(getattr(self.policy, "workspace_roots", ()) or ())
                        if not ws_cands and getattr(self.policy, "primary_workspace", None) is not None:
                            ws_cands = [self.policy.primary_workspace]
                        if cand_p is None or not (cand_p.exists() or is_link_or_junction(cand_p)):
                            for ws_r in ws_cands:
                                probe_p = (Path(ws_r) / raw_exp).resolve()
                                if probe_p.exists() or is_link_or_junction(probe_p):
                                    cand_p = probe_p
                                    break
                        if cand_p is None and ws_cands:
                            cand_p = (Path(ws_cands[0]) / raw_exp).resolve()
                    elif cand_p is None:
                        cand_p = raw_exp.resolve()
                    if cand_p is not None and self.policy.is_path_allowed(cand_p) and (
                        cand_p.exists() or is_link_or_junction(cand_p)
                    ):
                        ov_err: Dict[str, Any] = {
                            "ok": False,
                            "blocked_by_disallow_overwrite": True,
                            "tool": resolved_name,
                            "path": str(cand_p),
                            "error": f"File already exists and overwrite=False: `{cand_p}`.",
                        }
                        ov_err = self.rewrite_prefix_in_payload(ov_err)
                        if notice is not None:
                            ov_err = {"_policy_change_notice": notice, **ov_err}
                        if echo_top_fields:
                            ov_err = prepend_top_session_fields(ov_err, echo_top_fields)
                        dur_ms = round((time.monotonic() - t0) * 1000, 2)
                        self._emit_audit(
                            AuditEvent(
                                call_id=call_id,
                                ts=time.time(),
                                caller=caller,
                                tool=name,
                                resolved_tool=resolved_name,
                                base_name=base_name,
                                safety_band=spec.safety_band.value,
                                tier=self.policy.tier_key,
                                ok=False,
                                duration_ms=dur_ms,
                                error=str(ov_err.get("error") or ""),
                                blocked_reason="disallow_overwrite",
                                target_path=str(cand_p),
                            )
                        )
                        return ov_err, True

            self._inflight_count += 1
            caught_exc: Optional[BaseException] = None
            result: Any = None
            try:
                handler_args = dict(norm_args)
                try:
                    h_params = inspect.signature(spec.handler).parameters
                except (TypeError, ValueError):
                    h_params = {}
                eff_sid_for_handler = explicit_session_id or ctx.caller
                if "session_id" in h_params and eff_sid_for_handler:
                    handler_args["session_id"] = eff_sid_for_handler
                if "_matched_tool_alias" in h_params:
                    handler_args["_matched_tool_alias"] = matched_alias
                if "_readonly_endpoint" in h_params:
                    handler_args["_readonly_endpoint"] = bool(readonly_only)
                call_kwargs = self._filter_kwargs_for_handler(spec.handler, handler_args)
                if inspect.iscoroutinefunction(spec.handler):
                    result = await spec.handler(**call_kwargs)
                else:
                    maybe_coro = await asyncio.to_thread(spec.handler, **call_kwargs)
                    if inspect.isawaitable(maybe_coro):
                        result = await maybe_coro
                    else:
                        result = maybe_coro
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                    raise
                caught_exc = exc
                raw_err = f"{type(exc).__name__}: {exc}"
                if isinstance(exc, OSError) and (
                    isinstance(exc, PermissionError)
                    or getattr(exc, "winerror", None) in (32, 33)
                    or getattr(exc, "errno", None) in (13, 16)
                ):
                    target_p = norm_args.get("path") or getattr(exc, "filename", None)
                    if target_p:
                        try:
                            cand_lock_p = Path(expand_env_and_tilde(str(target_p))).expanduser()
                            if not cand_lock_p.is_absolute():
                                cand_lock_p = (self.policy.primary_workspace / cand_lock_p).resolve()
                            lock_diag = check_office_or_os_file_lock(
                                cand_lock_p,
                                exc=exc,
                                for_write=(spec.safety_band != SafetyBand.READONLY),
                            )
                            if isinstance(lock_diag, dict) and lock_diag.get("error"):
                                raw_err = f"{lock_diag['error']} ({raw_err})"
                            elif isinstance(lock_diag, str) and lock_diag:
                                raw_err = f"{lock_diag} ({raw_err})"
                        except Exception:
                            pass
                result = {
                    "ok": False,
                    "tool": resolved_name,
                    "error": redact_sensitive_output(raw_err),
                }
            finally:
                self._inflight_count = max(0, self._inflight_count - 1)

            dur_ms = round((time.monotonic() - t0) * 1000, 2)
            for hk in hooks:
                try:
                    result = hk.after_call(ctx, result, caught_exc, dur_ms)
                except Exception:
                    pass

        result = self.rewrite_prefix_in_payload(result)
        if notice is not None and isinstance(result, dict):
            result = _prepend_policy_notice_preserving_rules_top(result, notice)
        if echo_top_fields:
            result = prepend_top_session_fields(result, echo_top_fields)

        is_error = caught_exc is not None or (isinstance(result, dict) and result.get("ok") is False)
        err_str = ""
        blocked_tag_end = ""
        if is_error and isinstance(result, dict):
            err_str = redact_sensitive_output(str(result.get("error") or result.get("stderr") or ""))[:400]
            if result.get("blocked_by_guardrail"):
                blocked_tag_end = "guardrail"

        resolved_audit_target = self._resolve_audit_target_path(base_name, norm_args, result)
        if active_profile is not None:
            await asyncio.to_thread(
                compat_record_session_tool_activity,
                st_root,
                caller,
                tool_name=resolved_name,
                target_path=resolved_audit_target,
                auto_anchor_cwd=not is_error,
                guard=guard_obj,
                isolation=mb_iso,
            )

        self._emit_audit(
            AuditEvent(
                call_id=call_id,
                ts=time.time(),
                caller=caller,
                tool=name,
                resolved_tool=resolved_name,
                base_name=base_name,
                safety_band=spec.safety_band.value,
                tier=self.policy.tier_key,
                ok=not is_error,
                duration_ms=dur_ms,
                error=err_str,
                blocked_reason=blocked_tag_end,
                target_path=resolved_audit_target,
            )
        )
        if _usage_meta is not None:
            _usage_meta["st_root"] = st_root
        return result, is_error
