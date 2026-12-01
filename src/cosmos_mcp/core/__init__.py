"""Cosmos MCP pure-stdlib core subpackage (`cosmos_mcp.core`)."""
from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any, Dict, List, Tuple

if TYPE_CHECKING:
    from . import mindboard
    from .config import (
        DEFAULT_MINDBOARD_POLICY,
        MINDBOARD_INSTRUCTIONS_MODES,
        MINDBOARD_ISOLATION_MODES,
        MINDBOARD_MODES,
        MINDBOARD_NEW_SESSION_PERMISSIONS,
        MINDBOARD_PIGGYBACK_MODES,
        MINDBOARD_SCOPE_GUARDS,
        MINDBOARD_SESSION_ID_POLICIES,
        SESSION_LOCK_MODES,
        SESSION_MAX_TIERS,
        ConfigPolicy,
        LiveRuntimePolicy,
        RuntimePolicy,
        normalize_mindboard_policy,
        resolve_env_mindboard_mode,
    )
    from .guard import (
        ERR_SESSION_DIRECTORY_LOCKED,
        ERR_SESSION_READONLY_LOCKED,
        ERR_SESSION_SHELL_DISABLED,
        WorkspaceGuard,
        get_active_session_confinement,
        session_confinement_scope,
    )
    from .mindboard import (
        SessionPolicyError,
        attach_sideband_fields_to_result,
        collect_sideband_piggyback,
        export_mindboard_snapshot,
        extract_usable_caller_id,
        get_mindboard_overview,
        get_session_security_profile,
        ingest_human_outbox,
        mint_and_register_session,
        mint_session_id,
        normalize_session_id,
        post_human_annotation,
        record_session_tool_activity,
        refresh_mindboard_views,
        render_session_markdown,
        render_snapshot_to_views_dir,
        resolve_mindboard_db_path,
        resolve_mindboard_dir,
        run_blackboard,
        run_think,
        safe_view_filename,
        unlock_session_scope,
        update_session_lock_policy,
    )

_LAZY_EXPORTS: Dict[str, Tuple[str, str]] = {
    "ConfigPolicy": (".config", "ConfigPolicy"),
    "DEFAULT_MINDBOARD_POLICY": (".config", "DEFAULT_MINDBOARD_POLICY"),
    "ERR_SESSION_DIRECTORY_LOCKED": (".guard", "ERR_SESSION_DIRECTORY_LOCKED"),
    "ERR_SESSION_READONLY_LOCKED": (".guard", "ERR_SESSION_READONLY_LOCKED"),
    "ERR_SESSION_SHELL_DISABLED": (".guard", "ERR_SESSION_SHELL_DISABLED"),
    "LiveRuntimePolicy": (".config", "LiveRuntimePolicy"),
    "MINDBOARD_INSTRUCTIONS_MODES": (".config", "MINDBOARD_INSTRUCTIONS_MODES"),
    "MINDBOARD_ISOLATION_MODES": (".config", "MINDBOARD_ISOLATION_MODES"),
    "MINDBOARD_MODES": (".config", "MINDBOARD_MODES"),
    "MINDBOARD_NEW_SESSION_PERMISSIONS": (".config", "MINDBOARD_NEW_SESSION_PERMISSIONS"),
    "MINDBOARD_PIGGYBACK_MODES": (".config", "MINDBOARD_PIGGYBACK_MODES"),
    "MINDBOARD_SCOPE_GUARDS": (".config", "MINDBOARD_SCOPE_GUARDS"),
    "MINDBOARD_SESSION_ID_POLICIES": (".config", "MINDBOARD_SESSION_ID_POLICIES"),
    "RuntimePolicy": (".config", "RuntimePolicy"),
    "SESSION_LOCK_MODES": (".config", "SESSION_LOCK_MODES"),
    "SESSION_MAX_TIERS": (".config", "SESSION_MAX_TIERS"),
    "SessionPolicyError": (".mindboard", "SessionPolicyError"),
    "WorkspaceGuard": (".guard", "WorkspaceGuard"),
    "attach_sideband_fields_to_result": (".mindboard", "attach_sideband_fields_to_result"),
    "collect_sideband_piggyback": (".mindboard", "collect_sideband_piggyback"),
    "export_mindboard_snapshot": (".mindboard", "export_mindboard_snapshot"),
    "extract_usable_caller_id": (".mindboard", "extract_usable_caller_id"),
    "get_active_session_confinement": (".guard", "get_active_session_confinement"),
    "get_mindboard_overview": (".mindboard", "get_mindboard_overview"),
    "get_session_security_profile": (".mindboard", "get_session_security_profile"),
    "ingest_human_outbox": (".mindboard", "ingest_human_outbox"),
    "mint_and_register_session": (".mindboard", "mint_and_register_session"),
    "mint_session_id": (".mindboard", "mint_session_id"),
    "normalize_mindboard_policy": (".config", "normalize_mindboard_policy"),
    "normalize_session_id": (".mindboard", "normalize_session_id"),
    "post_human_annotation": (".mindboard", "post_human_annotation"),
    "record_session_tool_activity": (".mindboard", "record_session_tool_activity"),
    "refresh_mindboard_views": (".mindboard", "refresh_mindboard_views"),
    "render_session_markdown": (".mindboard", "render_session_markdown"),
    "render_snapshot_to_views_dir": (".mindboard", "render_snapshot_to_views_dir"),
    "resolve_env_mindboard_mode": (".config", "resolve_env_mindboard_mode"),
    "resolve_mindboard_db_path": (".mindboard", "resolve_mindboard_db_path"),
    "resolve_mindboard_dir": (".mindboard", "resolve_mindboard_dir"),
    "run_blackboard": (".mindboard", "run_blackboard"),
    "run_think": (".mindboard", "run_think"),
    "safe_view_filename": (".mindboard", "safe_view_filename"),
    "session_confinement_scope": (".guard", "session_confinement_scope"),
    "unlock_session_scope": (".mindboard", "unlock_session_scope"),
    "update_session_lock_policy": (".mindboard", "update_session_lock_policy"),
}

__all__ = ["mindboard", *sorted(_LAZY_EXPORTS.keys())]


def __getattr__(name: str) -> Any:
    if name == "mindboard":
        mod = importlib.import_module(".mindboard", __name__)
        globals()[name] = mod
        return mod
    spec = _LAZY_EXPORTS.get(name)
    if spec is not None:
        rel_mod, attr_name = spec
        mod = importlib.import_module(rel_mod, __name__)
        val = getattr(mod, attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(set(globals().keys()) | set(__all__))
