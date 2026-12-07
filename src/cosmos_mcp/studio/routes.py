"""Cosmos Studio 1.0 local visual control center (`routes.py`), session cookie auth,
directory tree JSON browser, recovery & live task APIs, `/consent` rendering, and `/mcp` browser guide.

Enforces:
- Clean separation of HTML/CSS/JS into `studio/static/{index.html,studio.css,studio.js}`.
- Zero internal benchmark/config jargon: unified 12 core tools display, plain Chinese safety modes.
- Enter management password once per session (`HttpOnly` signed session cookie `cosmos_studio_sid`),
  working across both local loopback (`127.0.0.1`) and password-unlocked mobile/remote sessions.
- Targeted per-pack shutdown (`_shutdown_disabled_packs`): disabling `browser` while keeping `desktop` (`cua`)
  immediately shuts down `BrowserPackPlugin` and closes isolated browser sessions with zero process leak.
- Real `.agents/skills/` filesystem scan (never fabricates fake counts).
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
from datetime import datetime
import hashlib
import hmac
import html
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import string
import sys
import time
import types
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlencode, urlsplit

try:
    from starlette.requests import Request
    from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
except ImportError:
    Request = Any  # type: ignore[assignment,misc]
    HTMLResponse = Any  # type: ignore[assignment,misc]
    JSONResponse = Any  # type: ignore[assignment,misc]
    RedirectResponse = Any  # type: ignore[assignment,misc]
    Response = Any  # type: ignore[assignment,misc]

from cosmos_mcp.core.usage_tracker import (
    build_task_tracker_script,
    clear_usage_history,
    get_usage_overview,
    ingest_browser_turn,
    save_usage_settings,
    sync_unsynced_mcp_sessions_to_cc_switch,
)
from cosmos_mcp.core.config import (
    DEFAULT_PROJECT_RULES_MODE,
    DEFAULT_PUBLIC_GATEWAY_BASE,
    PRODUCT_VERSION,
    PROJECT_RULES_MODES,
    UNAMBIGUOUS_PW_ALPHABET,
    LiveRuntimePolicy,
    apply_endpoint_secret_to_url,
    clear_endpoint_secret,
    conn_info_filename_for_prefix,
    discover_common_code_directories,
    emit_kill_signal,
    ensure_initialized,
    expand_env_and_tilde,
    generate_endpoint_secret,
    is_plaintext_connection_password_wiped,
    load_encrypted_connection_password,
    load_endpoint_secret,
    normalize_prefix,
    normalize_project_rules_mode,
    parse_bool_flag,
    parse_pack_spec,
    parse_strict_annotation_mode,
    parse_strict_tier,
    parse_strict_toolset_profile,
    parse_tool_filter_spec,
    resolve_env_project_rules_mode,
    resolve_service_cfg_path,
    save_endpoint_secret,
    strip_endpoint_secret_from_url,
    wipe_plaintext_connection_password,
)
import difflib
import threading

from cosmos_mcp.capabilities.skills import (
    SkillsCapabilityProvider,
    SkillsMcpService,
    WRITABLE_HOST_IDS,
    audit_skill_directory,
)
from cosmos_mcp.core.fs_tx import (
    _candidate_undo_bases,
    atomic_write_json,
    atomic_write_text,
    list_undo_snapshots,
    restore_from_trash,
    restore_trash_item,
    undo_last_edit,
)
from cosmos_mcp.core.proc import verify_pid_alive
import cosmos_mcp.core.config as _core_cfg

try:
    from ..core import mindboard as _mindboard  # type: ignore[attr-defined]
except Exception:
    _mindboard = None  # type: ignore[assignment]

MINDBOARD_MODES: Tuple[str, ...] = ("off", "solo", "collab")
MINDBOARD_ISOLATIONS: Tuple[str, ...] = ("per_workspace", "global")
MINDBOARD_SESSION_ID_POLICIES: Tuple[str, ...] = ("auto", "nudge", "required_fast", "strict")
MINDBOARD_NEW_SESSION_PERMISSIONS: Tuple[str, ...] = ("inherit", "readonly", "deny")
MINDBOARD_INSTRUCTIONS_MODES: Tuple[str, ...] = ("off", "on_demand", "proactive")
MINDBOARD_PIGGYBACK_MODES: Tuple[str, ...] = ("all_tools", "mindboard_only", "off")
MINDBOARD_SCOPE_GUARDS: Tuple[str, ...] = ("record_only", "lock_initial")
MINDBOARD_MIN_PIGGYBACK_CHARS: int = 256
MINDBOARD_MAX_PIGGYBACK_CHARS: int = 32000

_CORE_HAS_NEW_SESS_PERM: bool = "new_session_permission" in dict(
    getattr(_core_cfg, "DEFAULT_MINDBOARD_POLICY", {}) or {}
)

DEFAULT_MINDBOARD_POLICY: Dict[str, Any] = {
    "mode": "solo",
    "isolation": "per_workspace",
    "session_id_policy": "auto",
    **({"new_session_permission": "inherit"} if _CORE_HAS_NEW_SESS_PERM else {}),
    "instructions_mode": "on_demand",
    "piggyback_mode": "all_tools",
    "max_piggyback_chars": 4000,
    "readonly_allow_post": True,
    "scope_guard": "record_only",
}

ALLOWED_MINDBOARD_POLICY_KEYS: Tuple[str, ...] = tuple(
    dict.fromkeys(
        [
            *DEFAULT_MINDBOARD_POLICY.keys(),
            "new_session_permission",
            "preset_only",
            "requested_session_id_policy",
            "requested_new_session_permission",
        ]
    )
)

from cosmos_mcp.launcher import cf_workers_gateway as cfgw
from cosmos_mcp.launcher import updater as _updater_mod
from cosmos_mcp.launcher.autostart import disable_autostart, enable_autostart, get_autostart_status
from cosmos_mcp.launcher.bootstrap import find_suitable_python
from cosmos_mcp.launcher.daemon import (
    daemon_stop_flag_path,
    request_worker_hot_reload,
    spawn_detached_daemon,
    sync_repo_src_to_app_src,
)
from cosmos_mcp.launcher.doctor import run_connectivity_check
from cosmos_mcp.launcher.folder_picker import pick_directory_native
from cosmos_mcp.launcher.tunnels import (
    QUICK_TUNNEL_REBOOT_NOTICE_ZH,
    hot_refresh_public_url,
    load_or_create_vps_node_secret,
    load_tunnel_token,
    normalize_tunnel_token,
    provision_vps_hub_oneclick,
    save_tunnel_token,
)
from cosmos_mcp.packs import close_all_browser_sessions
from cosmos_mcp.protocol.dispatcher import KernelDispatcher
from cosmos_mcp.protocol.ergonomics import (
    VALID_SESSION_LOCK_MODES,
    VALID_SESSION_MAX_TIERS,
    compat_list_session_security_profiles,
    compat_mint_and_register_session,
    compat_update_session_lock_policy,
    is_dirty_session_placeholder,
)
from cosmos_mcp.protocol.skill_renderer import render_skill_markdown

CLOUDFLARE_TOKEN_TEMPLATE_URL: str = str(
    getattr(
        cfgw,
        "CLOUDFLARE_TOKEN_TEMPLATE_URL",
        (
            "https://dash.cloudflare.com/profile/api-tokens"
            "?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_scripts%22%2C%22type%22%3A%22edit%22%7D"
            "%2C%7B%22key%22%3A%22account_settings%22%2C%22type%22%3A%22read%22%7D%5D"
            "&accountId=*&zoneId=all&name=Cosmos-MCP-Gateway"
        ),
    )
)
ensure_master_seed_identity = cfgw.ensure_master_seed_identity
export_identity_recovery_png = cfgw.export_identity_recovery_png
import_identity_recovery_png = cfgw.import_identity_recovery_png
deploy_cloudflare_workers_gateway = cfgw.deploy_cloudflare_workers_gateway
save_workers_custom_domain_local = cfgw.save_workers_custom_domain_local
probe_public_gateway_online = getattr(cfgw, "probe_public_gateway_online", None)
_extract_policy_chunk_from_png = cfgw.extract_policy_chunk_from_png
_inject_policy_chunk_into_png = cfgw.inject_policy_chunk_into_png

try:
    from cosmos_mcp.protocol.transport import is_strict_direct_loopback
except ImportError:
    def is_strict_direct_loopback(conn: Any, port: int) -> bool:
        client = getattr(conn, "client", None)
        client_host = getattr(client, "host", "") if client else ""
        if client_host not in ("127.0.0.1", "::1"):
            return False
        headers = getattr(conn, "headers", {}) or {}
        host_hdr = str(headers.get("host") or "").strip().lower()
        if host_hdr not in {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            f"[::1]:{port}",
            "127.0.0.1",
            "localhost",
            "[::1]",
        }:
            return False
        for k in headers.keys():
            kl = str(k).lower()
            if kl in {
                "cf-connecting-ip",
                "cf-ray",
                "x-forwarded-for",
                "x-forwarded-host",
                "x-real-ip",
                "forwarded",
                "true-client-ip",
                "via",
                "x-original-host",
            } or kl.startswith(("x-forwarded-", "cf-", "ngrok-")):
                return False
        return True

try:
    from cosmos_mcp.protocol.oauth import (
        OAuthProvider,
        OAuthSQLiteStore,
        derive_consent_pair_code,
        derive_dynamic_pair_code,
        get_current_request_gateway,
        load_consent_template_html,
        render_consent_template_html,
        resolve_request_client_ip,
        verify_dynamic_pair_code,
    )
    from cosmos_mcp.protocol.oauth_web import (
        handle_consent_complete_request,
        handle_oauth_local_bridge_request,
        handle_web_consent_request,
        is_current_request_pure_local,
        is_verified_local_fast_approve,
        mint_local_consent_fast_token,
        render_web_consent_html,
    )
except ImportError:
    OAuthProvider = object  # type: ignore[assignment,misc]
    OAuthSQLiteStore = Any  # type: ignore[assignment,misc]
    get_current_request_gateway = lambda: None  # type: ignore[assignment]
    handle_consent_complete_request = None  # type: ignore[assignment]
    handle_oauth_local_bridge_request = None  # type: ignore[assignment]
    handle_web_consent_request = None  # type: ignore[assignment]
    is_current_request_pure_local = lambda: False  # type: ignore[assignment]
    is_verified_local_fast_approve = lambda: False  # type: ignore[assignment]
    mint_local_consent_fast_token = None  # type: ignore[assignment]
    render_web_consent_html = None  # type: ignore[assignment]

    def derive_consent_pair_code(ticket: str) -> str:
        clean = (ticket or "").strip()
        if not clean:
            return "----"
        digest = hashlib.sha256(f"localpc-consent-pair:{clean}".encode("utf-8")).digest()
        return "".join(UNAMBIGUOUS_PW_ALPHABET[b & 31] for b in digest[:4])

    def derive_dynamic_pair_code(
        password_hash: str,
        salt_hex: str,
        *,
        timestamp: Optional[float] = None,
        step_seconds: int = 30,
    ) -> str:
        if not password_hash or not salt_hex:
            return "000000"
        eff_ts = float(timestamp) if timestamp is not None else time.time()
        slot = int(eff_ts // max(5, int(step_seconds)))
        key = hashlib.sha256(f"cosmos-dynamic-pair-v1:{salt_hex}:{password_hash}".encode("utf-8")).digest()
        mac = hmac.new(key, f"totp:{slot}".encode("ascii"), hashlib.sha256).digest()
        offset = mac[-1] & 0x0F
        code_num = (
            ((mac[offset] & 0x7F) << 24)
            | ((mac[offset + 1] & 0xFF) << 16)
            | ((mac[offset + 2] & 0xFF) << 8)
            | (mac[offset + 3] & 0xFF)
        ) % 1_000_000
        return f"{code_num:06d}"

    def verify_dynamic_pair_code(
        candidate: str,
        password_hash: str,
        salt_hex: str,
        *,
        now: Optional[float] = None,
        step_seconds: int = 30,
        drift_steps: int = 1,
    ) -> bool:
        compact = re.sub(r"[\s-]+", "", str(candidate or ""))
        if len(compact) != 6 or not compact.isdigit() or not password_hash or not salt_hex:
            return False
        base_now = float(now) if now is not None else time.time()
        step = max(5, int(step_seconds))
        matched = False
        for delta in range(-abs(int(drift_steps)), abs(int(drift_steps)) + 1):
            exp = derive_dynamic_pair_code(password_hash, salt_hex, timestamp=base_now + (delta * step), step_seconds=step)
            if hmac.compare_digest(compact, exp):
                matched = True
        return matched

    def load_consent_template_html() -> str:
        tpl_p = Path(__file__).resolve().parents[1] / "protocol" / "templates" / "consent.html"
        return tpl_p.read_text(encoding="utf-8") if tpl_p.is_file() else ""

    def render_consent_template_html(**kwargs: Any) -> str:
        return str(kwargs.get("client_name") or "")

    def resolve_request_client_ip(request: Any, tunnel_mode: str = "") -> Tuple[str, bool]:
        _ = tunnel_mode
        client = getattr(request, "client", None)
        host = getattr(client, "host", "global") if client else "global"
        return str(host or "global"), True


STUDIO_VERSION = "1.2"
STUDIO_SESSION_COOKIE = "cosmos_studio_sid"
STUDIO_SESSION_TTL_SEC = 12 * 3600
ASSETS_PACKAGE = "cosmos_mcp.studio"
_STUDIO_AUTH_SCRYPT_SEMAPHORE = threading.BoundedSemaphore(4)

# Plain Chinese metadata for the 12 default core tools (zero exposed snake_case keys required in UI)
CORE_12_TOOLS_CATALOG: Tuple[Dict[str, str], ...] = (
    {
        "base": "get_status",
        "title_zh": "环境与任务状态查询",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "读取本机系统概况、当前开放工作目录、磁盘空间及后台任务的实时进度。",
    },
    {
        "base": "find_files",
        "title_zh": "文件与目录查找",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "按文件名关键词、后缀类型或目录层级快速定位工作区内的文件与子文件夹。",
    },
    {
        "base": "search_code",
        "title_zh": "跨文件全文与正则搜索",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "在项目源码中高速搜索关键字或正则表达式，并附带所在函数与类上下文。",
    },
    {
        "base": "code_intel",
        "title_zh": "代码结构与引用分析",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "提取文件大纲、查找函数与类定义位置、跨文件引用关系及基础语法检查。",
    },
    {
        "base": "read_file",
        "title_zh": "读取文件、图片与文档",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "按行分段读取代码文本、直接查看本地图片，并支持提取 .docx、.xlsx、.pptx、.pdf 等办公文档文字内容。",
    },
    {
        "base": "web_research",
        "title_zh": "网页与开源资料检索",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "检索公开技术网页与开源代码库文档，自动过滤内网私有地址保障安全。",
    },
    {
        "base": "edit_file",
        "title_zh": "精准局部修改文件",
        "category_zh": "文件修改",
        "band": "write",
        "desc_zh": "对已有文件执行单处或多处上下文匹配修改，支持直接修订 .docx 与 .xlsx 文档，修改前自动保存可撤回快照。",
    },
    {
        "base": "write_file",
        "title_zh": "新建与写入文件",
        "category_zh": "文件修改",
        "band": "write",
        "desc_zh": "创建新文件或追加写入文本内容，内置防误清空保护并自动记录修改历史。",
    },
    {
        "base": "manage_files",
        "title_zh": "文件管理与安全回收箱",
        "category_zh": "文件修改",
        "band": "write",
        "desc_zh": "新建目录、移动重命名、撤回重做最近改动，或将废弃文件移入可恢复回收箱。",
    },
    {
        "base": "run_command",
        "title_zh": "运行终端命令",
        "category_zh": "命令运行",
        "band": "exec",
        "desc_zh": "在后台静默无弹窗运行编译、测试或构建命令，耗时任务自动转为后台跟进。",
    },
    {
        "base": "run_python",
        "title_zh": "运行 Python 脚本代码",
        "category_zh": "命令运行",
        "band": "exec",
        "desc_zh": "通过标准输入直接运行多行 Python 分析或验证代码，不在项目目录遗留临时脚本。",
    },
    {
        "base": "bg_command",
        "title_zh": "后台长任务管理",
        "category_zh": "命令运行",
        "band": "exec",
        "desc_zh": "启动、查询进度、读取实时尾部日志或随时终止长时间运行的训练与构建任务。",
    },
    {
        "base": "batch_probe",
        "title_zh": "批量只读代码探针",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "在隔离只读子进程中一次组合执行多步搜索、大纲提取与结构盘点。",
    },
    {
        "base": "workspace_memory",
        "title_zh": "跨会话项目共享记录",
        "category_zh": "文件修改",
        "band": "write",
        "desc_zh": "读取、检索或写入项目工作区持久共享便签，方便多智能体衔接进度。",
    },
    {
        "base": "skill_hub",
        "title_zh": "技能检索、加载与审计",
        "category_zh": "只读查询",
        "band": "readonly",
        "desc_zh": "搜索本地与公开市场技能包，渐进式加载说明或执行三层静态安全审查。",
    },
    {
        "base": "skill_manage",
        "title_zh": "技能安装、创建与管理",
        "category_zh": "文件修改",
        "band": "write",
        "desc_zh": "新建、安装、启停、同步技能包，并通过可恢复回收箱安全移除与还原。",
    },
)

SAFETY_MODE_LABELS_ZH: Dict[str, str] = {
    "tier1_readonly": "只读浏览模式",
    "tier2_workspace_edit": "仅改文件模式（禁跑命令）",
    "tier3_workspace_dev": "工作区内顺畅开发",
    "tier4_full_power": "全盘顺畅开发（不限目录）",
}

TUNNEL_MODE_LABELS_ZH: Dict[str, str] = {
    "public_gateway": "系统内置 OpenSSH 免登录直连",
    "openssh": "系统内置 OpenSSH 免登录直连",
    "srv_us": "系统内置 OpenSSH 免登录直连",
    "cloudflare": "Cloudflare 临时加密通道（trycloudflare 备用）",
    "trycloudflare": "Cloudflare 临时加密通道（trycloudflare 备用）",
    "workers_dev": "Cloudflare 专属固定网关",
    "cf_workers": "Cloudflare 专属固定网关",
    "cloudflare_workers": "Cloudflare 专属固定网关",
    "cloudflare_token": "Cloudflare Named Tunnel 固定域名",
    "vps_hub": "自有云服务器 24h 主站",
    "vps": "自有云服务器 SSH 反向隧道",
    "custom": "自有固定域名 HTTPS 反代",
    "reverse_proxy": "自有固定域名 HTTPS 反代",
    "local": "本机回环调试（未开公网通道）",
}

ALL_SUPPORTED_TUNNEL_MODES: Tuple[str, ...] = (
    "public_gateway",
    "openssh",
    "srv_us",
    "cloudflare",
    "trycloudflare",
    "workers_dev",
    "cf_workers",
    "cloudflare_workers",
    "vps_hub",
    "vps",
    "cloudflare_token",
    "custom",
    "reverse_proxy",
    "local",
)

STUDIO_GATEWAY_IDS: Tuple[str, ...] = ("instant", "workers_dev", "self_hosted")
GATEWAY_SLOT_LABELS_ZH: Dict[str, str] = {
    "instant": "方式 1 · OpenSSH 免登录直连",
    "workers_dev": "方式 2 · Cloudflare 固定网关",
    "self_hosted": "方式 3 · 自有服务器/域名",
}

_PLACEHOLDER_DEAD_GATEWAY_HOSTS = frozenset(
    {
        "gw.cosmos-mcp.org",
        "gw.cosmos-mcp.workers.dev",
    }
)
_PUBLIC_GW_PROBE_CACHE: Dict[str, Tuple[float, bool]] = {}
_PUBLIC_GW_PROBE_LOCK = threading.Lock()


def _slot_and_submode_for_tunnel_mode(raw_mode: str) -> Tuple[str, str]:
    m = (raw_mode or "").strip().lower()
    if m in ("", "local", "disabled"):
        return ("", "local")
    if m in ("public_gateway", "openssh", "srv_us"):
        return ("instant", "public_gateway")
    if m in ("cloudflare", "trycloudflare"):
        return ("instant", "cloudflare")
    if m in ("workers_dev", "cf_workers", "cloudflare_workers"):
        return ("workers_dev", "workers_dev")
    if m == "vps_hub":
        return ("self_hosted", "vps_hub")
    if m == "vps":
        return ("self_hosted", "vps")
    if m == "cloudflare_token":
        return ("self_hosted", "cloudflare_token")
    if m in ("custom", "reverse_proxy"):
        return ("self_hosted", "custom")
    return ("instant", "public_gateway")


def _clean_https_candidate(raw_u: Any) -> str:
    cand = str(raw_u or "").strip().rstrip("/")
    if not cand.startswith("https://"):
        return ""
    host = (urlsplit(cand).hostname or "").strip().lower()
    if not host or host in ("127.0.0.1", "localhost", "::1"):
        return ""
    return cand


def _normalize_studio_gateways_cfg(
    policy: LiveRuntimePolicy,
    extra_cfg: Dict[str, Any],
    raw_live_pub: str = "",
) -> Tuple[Dict[str, Dict[str, Any]], str, str]:
    """Normalize `gateways` 3-slot config with 100% lossless migration from legacy `service.json`."""
    prev_bases = [str(x).strip().rstrip("/") for x in (extra_cfg.get("previous_public_bases") or []) if str(x).strip()]
    pinned_bases = [str(x).strip().rstrip("/") for x in (extra_cfg.get("pinned_gateway_urls") or []) if str(x).strip()]
    all_hist = [*pinned_bases, *prev_bases]
    hist_srvus = next((u for u in reversed(all_hist) if u.lower().endswith(".srv.us") and u.startswith("https://")), "")

    saved_pub = _clean_https_candidate(extra_cfg.get("public_base") or extra_cfg.get("public_base_url") or raw_live_pub)
    wd_dom = str(
        getattr(policy, "workers_dev_custom_domain", "") or extra_cfg.get("workers_dev_custom_domain") or ""
    ).strip()
    wd_dom_url = _clean_https_candidate(f"https://{wd_dom}" if wd_dom and "://" not in wd_dom else wd_dom)
    wd_raw_url = _clean_https_candidate(extra_cfg.get("workers_dev_url"))
    wd_saved_url = wd_dom_url or wd_raw_url
    vps_saved_url = _clean_https_candidate(extra_cfg.get("vps_hub_url"))

    raw_gws = extra_cfg.get("gateways")
    if not isinstance(raw_gws, dict):
        pol_gws = getattr(policy, "gateways", None)
        if isinstance(pol_gws, dict) and pol_gws:
            raw_gws = pol_gws

    core_norm_fn = getattr(_core_cfg, "normalize_gateways_config", None)
    mirrored_mismatch = bool(
        extra_cfg.get("_gateways_mirrored_mode")
        and extra_cfg.get("tunnel_mode")
        and str(extra_cfg.get("tunnel_mode")).strip().lower()
        != str(extra_cfg.get("_gateways_mirrored_mode")).strip().lower()
    )
    if (not isinstance(raw_gws, dict) or mirrored_mismatch) and callable(core_norm_fn) and extra_cfg:
        try:
            norm_res = core_norm_fn(dict(extra_cfg))
            if isinstance(norm_res, tuple) and len(norm_res) >= 2 and isinstance(norm_res[0], dict):
                raw_gws = norm_res[0]
        except Exception:
            if not isinstance(raw_gws, dict):
                raw_gws = None

    slots: Dict[str, Dict[str, Any]] = {
        "instant": {
            "enabled": False,
            "submode": "public_gateway",
            "public_url": "",
            "updated_at": 0.0,
        },
        "workers_dev": {
            "enabled": False,
            "submode": "workers_dev",
            "public_url": wd_saved_url,
            "script_name": str(
                getattr(policy, "workers_dev_script_name", "") or extra_cfg.get("workers_dev_script_name") or ""
            ).strip(),
            "account_id": str(
                getattr(policy, "workers_dev_account_id", "") or extra_cfg.get("workers_dev_account_id") or ""
            ).strip(),
            "subdomain": str(
                getattr(policy, "workers_dev_subdomain", "") or extra_cfg.get("workers_dev_subdomain") or ""
            ).strip(),
            "custom_domain": wd_dom,
            "updated_at": 0.0,
        },
        "self_hosted": {
            "enabled": False,
            "submode": "vps_hub",
            "public_url": vps_saved_url,
            "custom_domain": "",
            "vps_ssh_target": str(extra_cfg.get("vps_ssh") or "").strip(),
            "vps_ssh_port": int(extra_cfg.get("vps_ssh_port") or 22),
            "vps_remote_port": int(extra_cfg.get("vps_remote_port") or 18096),
            "vps_identity_file": str(extra_cfg.get("vps_identity_file") or "").strip(),
            "updated_at": 0.0,
        },
    }

    if isinstance(raw_gws, dict):
        g_inst = raw_gws.get("instant") if isinstance(raw_gws.get("instant"), dict) else {}
        inst_sub = str(g_inst.get("submode") or "public_gateway").strip().lower()
        if inst_sub in ("openssh", "srv_us"):
            inst_sub = "public_gateway"
        elif inst_sub == "trycloudflare":
            inst_sub = "cloudflare"
        if inst_sub not in ("public_gateway", "cloudflare"):
            inst_sub = "public_gateway"
        inst_pub = _clean_https_candidate(g_inst.get("public_url"))
        if not inst_pub and bool(g_inst.get("enabled")) and saved_pub and (
            saved_pub.lower().endswith(".srv.us") or ".trycloudflare.com" in saved_pub.lower()
        ):
            inst_pub = saved_pub
        slots["instant"].update(
            {
                "enabled": bool(g_inst.get("enabled", False)),
                "submode": inst_sub,
                "trycloudflare_backup": bool(
                    g_inst.get("trycloudflare_backup")
                    if "trycloudflare_backup" in g_inst
                    else extra_cfg.get("instant_trycloudflare_backup", False)
                ),
                "instant_policy": _normalize_instant_policy(
                    g_inst.get("instant_policy") or extra_cfg.get("instant_policy"),
                    prefer_quick_tunnel=extra_cfg.get("prefer_quick_tunnel"),
                    submode=inst_sub,
                ),
                "public_url": "" if (inst_sub == "cloudflare" and inst_pub.lower().endswith(".srv.us")) else inst_pub,
                "updated_at": float(g_inst.get("updated_at") or 0.0),
            }
        )

        g_wd = raw_gws.get("workers_dev") if isinstance(raw_gws.get("workers_dev"), dict) else {}
        wd_pub = _clean_https_candidate(g_wd.get("public_url")) or wd_saved_url
        slots["workers_dev"].update(
            {
                "enabled": bool(g_wd.get("enabled", False)),
                "submode": "workers_dev",
                "public_url": wd_pub,
                "script_name": str(g_wd.get("script_name") or slots["workers_dev"]["script_name"]).strip(),
                "account_id": str(g_wd.get("account_id") or slots["workers_dev"]["account_id"]).strip(),
                "subdomain": str(g_wd.get("subdomain") or slots["workers_dev"]["subdomain"]).strip(),
                "custom_domain": str(g_wd.get("custom_domain") or wd_dom).strip(),
                "updated_at": float(g_wd.get("updated_at") or 0.0),
            }
        )

        g_sh = raw_gws.get("self_hosted") if isinstance(raw_gws.get("self_hosted"), dict) else {}
        sh_sub = str(g_sh.get("submode") or "vps_hub").strip().lower()
        if sh_sub == "reverse_proxy":
            sh_sub = "custom"
        if sh_sub not in ("vps_hub", "vps", "cloudflare_token", "custom"):
            sh_sub = "vps_hub"
        sh_pub = _clean_https_candidate(g_sh.get("public_url")) or (vps_saved_url if sh_sub == "vps_hub" else "")
        slots["self_hosted"].update(
            {
                "enabled": bool(g_sh.get("enabled", False)),
                "submode": sh_sub,
                "public_url": sh_pub,
                "custom_domain": str(g_sh.get("custom_domain") or "").strip(),
                "vps_ssh_target": str(g_sh.get("vps_ssh_target") or slots["self_hosted"]["vps_ssh_target"]).strip(),
                "vps_ssh_port": int(g_sh.get("vps_ssh_port") or slots["self_hosted"]["vps_ssh_port"] or 22),
                "vps_remote_port": int(g_sh.get("vps_remote_port") or slots["self_hosted"]["vps_remote_port"] or 18096),
                "vps_identity_file": str(g_sh.get("vps_identity_file") or slots["self_hosted"]["vps_identity_file"]).strip(),
                "updated_at": float(g_sh.get("updated_at") or 0.0),
            }
        )
    else:
        legacy_tm = str(
            extra_cfg.get("tunnel_mode")
            or getattr(policy, "tunnel_mode", "")
            or ("custom" if saved_pub else "local")
        ).strip().lower()
        act_slot, act_sub = _slot_and_submode_for_tunnel_mode(legacy_tm)
        if act_slot == "instant":
            slots["instant"]["enabled"] = True
            slots["instant"]["submode"] = "cloudflare" if extra_cfg.get("prefer_quick_tunnel") else act_sub
            if saved_pub and not (slots["instant"]["submode"] == "cloudflare" and saved_pub.lower().endswith(".srv.us")):
                slots["instant"]["public_url"] = saved_pub
        elif hist_srvus:
            slots["instant"]["public_url"] = hist_srvus

        if act_slot == "workers_dev":
            slots["workers_dev"]["enabled"] = True
            slots["workers_dev"]["public_url"] = wd_saved_url or saved_pub

        if act_slot == "self_hosted":
            slots["self_hosted"]["enabled"] = True
            slots["self_hosted"]["submode"] = act_sub
            slots["self_hosted"]["public_url"] = saved_pub or (vps_saved_url if act_sub == "vps_hub" else "")

    # Sync unedited (`updated_at == 0`) slots with live running `daemon_status.json` so Studio never drops active daemon tunnels
    d_status_file = policy.state_root / "state" / (
        f"daemon_status_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "daemon_status.json"
    )
    if d_status_file.is_file():
        try:
            live_d = json.loads(d_status_file.read_text(encoding="utf-8-sig"))
            if isinstance(live_d, dict) and str(live_d.get("status") or "") not in ("", "stopped"):
                live_gws = live_d.get("gateways")
                if isinstance(live_gws, dict):
                    for gid in STUDIO_GATEWAY_IDS:
                        gd = live_gws.get(gid)
                        if isinstance(gd, dict) and gd.get("enabled") is True and float(slots[gid].get("updated_at") or 0.0) <= 0.0:
                            slots[gid]["enabled"] = True
                            d_sub = str(gd.get("submode") or "").strip().lower()
                            if d_sub and (gid != "instant" or d_sub in ("public_gateway", "cloudflare")):
                                slots[gid]["submode"] = d_sub
                            d_u = _clean_https_candidate(gd.get("public_url"))
                            if d_u and not slots[gid].get("public_url"):
                                slots[gid]["public_url"] = d_u
                else:
                    d_m = str(live_d.get("mode") or "").strip().lower()
                    d_sl, d_sb = _slot_and_submode_for_tunnel_mode(d_m)
                    if d_sl in STUDIO_GATEWAY_IDS and float(slots[d_sl].get("updated_at") or 0.0) <= 0.0:
                        slots[d_sl]["enabled"] = True
                        if d_sb:
                            slots[d_sl]["submode"] = d_sb
                        d_u = _clean_https_candidate(live_d.get("public_url"))
                        if d_u and not slots[d_sl].get("public_url"):
                            slots[d_sl]["public_url"] = d_u
        except Exception:
            pass

    enabled_ids = [gid for gid in STUDIO_GATEWAY_IDS if slots[gid]["enabled"]]
    raw_sel = str(extra_cfg.get("selected_gateway") or getattr(policy, "selected_gateway", "") or "").strip()
    if raw_sel not in STUDIO_GATEWAY_IDS:
        raw_sel = enabled_ids[0] if enabled_ids else "instant"
    if enabled_ids and raw_sel not in enabled_ids:
        raw_sel = enabled_ids[0]

    user_pinned = str(extra_cfg.get("user_selected_gateway") or "").strip()
    if user_pinned not in enabled_ids:
        user_pinned = ""

    return slots, raw_sel, user_pinned


def _safe_hot_refresh_gateway_url(
    state_root: Path,
    new_public_url: str,
    *,
    port: int,
    prefix: str,
    tunnel_mode: str,
    gateway_id: str,
    other_enabled_count: int = 0,
) -> None:
    """Invoke `hot_refresh_public_url` only when no sibling gateway is active so top-level `d_doc` is never clobbered."""
    if other_enabled_count > 0:
        return
    try:
        sig_params = set(inspect.signature(hot_refresh_public_url).parameters.keys())
    except Exception:
        sig_params = set()

    if "gateway_id" in sig_params:
        hot_refresh_public_url(
            state_root,
            new_public_url,
            port=port,
            prefix=prefix,
            tunnel_mode=tunnel_mode,
            gateway_id=gateway_id,
        )
    else:
        hot_refresh_public_url(
            state_root,
            new_public_url,
            port=port,
            prefix=prefix,
            tunnel_mode=tunnel_mode,
        )


def _update_studio_gateway_slot(
    policy: LiveRuntimePolicy,
    gateway_id: str,
    *,
    enabled: Optional[bool] = None,
    submode: Optional[str] = None,
    public_url: Optional[str] = None,
    select: bool = False,
    user_pin: Optional[str] = None,
    exclusive: bool = False,
    extra_slot_fields: Optional[Dict[str, Any]] = None,
    port: int = 8096,
    set_public_url: Optional[Callable[[str], None]] = None,
) -> Tuple[Dict[str, Dict[str, Any]], str]:
    """Update a single gateway slot atomically via `policy.persist_changes(..., extra_patch=...)`."""
    if policy.cfg_path is None and policy.state_root is not None:
        policy.cfg_path = resolve_service_cfg_path(policy.state_root, policy.eff_prefix)

    extra_cfg = _read_saved_extra_cfg(policy)
    slots, selected_gw, user_pinned_gw = _normalize_studio_gateways_cfg(policy, extra_cfg)

    if exclusive:
        for other_id in STUDIO_GATEWAY_IDS:
            if other_id != gateway_id:
                slots[other_id]["enabled"] = False
        user_pinned_gw = ""

    persist_kw: Dict[str, Any] = {}
    if gateway_id in STUDIO_GATEWAY_IDS:
        target = slots[gateway_id]
        if enabled is not None:
            target["enabled"] = bool(enabled)
        if submode:
            target["submode"] = str(submode).strip().lower()
        if public_url is not None:
            target["public_url"] = _clean_https_candidate(public_url)
        if extra_slot_fields:
            for fk, fv in extra_slot_fields.items():
                if fv is not None:
                    target[fk] = fv
            if gateway_id == "workers_dev":
                if extra_slot_fields.get("account_id"):
                    persist_kw["workers_dev_account_id"] = str(extra_slot_fields["account_id"]).strip()
                if extra_slot_fields.get("script_name"):
                    persist_kw["workers_dev_script_name"] = str(extra_slot_fields["script_name"]).strip()
                if extra_slot_fields.get("subdomain"):
                    persist_kw["workers_dev_subdomain"] = str(extra_slot_fields["subdomain"]).strip()
                if extra_slot_fields.get("custom_domain") is not None:
                    raw_cd_field = str(extra_slot_fields["custom_domain"]).strip().lower()
                    if "://" in raw_cd_field:
                        raw_cd_field = (urlsplit(raw_cd_field).hostname or raw_cd_field).strip().lower()
                    persist_kw["workers_dev_custom_domain"] = raw_cd_field.strip("/")
        target["updated_at"] = round(time.time(), 3)

    enabled_ids = [gid for gid in STUDIO_GATEWAY_IDS if slots[gid]["enabled"]]
    if not enabled_ids:
        selected_gw = "instant"
        user_pinned_gw = ""
        mirror_tm = "local"
        mirror_pub = ""
    else:
        if user_pin is not None:
            user_pinned_gw = user_pin if user_pin in enabled_ids else ""
        elif user_pinned_gw and user_pinned_gw not in enabled_ids:
            user_pinned_gw = ""

        if select and gateway_id in enabled_ids:
            selected_gw = gateway_id
        elif selected_gw not in enabled_ids:
            selected_gw = enabled_ids[0]

        mirror_tm = str(slots[selected_gw].get("submode") or "public_gateway")
        mirror_pub = str(slots[selected_gw].get("public_url") or "")
        if not mirror_pub:
            mirror_pub = next(
                (str(slots[g].get("public_url") or "") for g in enabled_ids if slots[g].get("public_url")),
                "",
            )

    pinned_urls: List[str] = [
        str(x).strip().rstrip("/")
        for x in (extra_cfg.get("pinned_gateway_urls") or [])
        if str(x).strip().startswith("https://")
    ]
    for gid in STUDIO_GATEWAY_IDS:
        cand_u = _clean_https_candidate(slots[gid].get("public_url"))
        if cand_u and ".trycloudflare.com" not in cand_u.lower() and cand_u not in pinned_urls:
            pinned_urls.append(cand_u)

    gw_extra_patch: Dict[str, Any] = {
        "gateways": {gid: dict(slots[gid]) for gid in STUDIO_GATEWAY_IDS},
        "selected_gateway": selected_gw,
        "user_selected_gateway": user_pinned_gw,
        "pinned_gateway_urls": pinned_urls[-16:],
        "tunnel_mode": mirror_tm,
        "_gateways_mirrored_mode": mirror_tm,
    }
    if exclusive or not enabled_ids or mirror_pub:
        gw_extra_patch["public_base"] = mirror_pub
        gw_extra_patch["public_base_url"] = mirror_pub
    if slots["instant"]["submode"] == "cloudflare":
        gw_extra_patch["prefer_quick_tunnel"] = True
    elif gateway_id == "instant" and submode == "public_gateway":
        gw_extra_patch["prefer_quick_tunnel"] = False
    if gateway_id == "workers_dev":
        wd_slot_cur = slots["workers_dev"]
        raw_wd_in_slot = _clean_https_candidate(wd_slot_cur.get("workers_dev_url"))
        pub_wd_in_slot = _clean_https_candidate(wd_slot_cur.get("public_url"))
        existing_wd_cfg = _clean_https_candidate(extra_cfg.get("workers_dev_url"))
        if raw_wd_in_slot and ".workers.dev" in (urlsplit(raw_wd_in_slot).hostname or "").lower():
            gw_extra_patch["workers_dev_url"] = raw_wd_in_slot
        elif pub_wd_in_slot and (
            ".workers.dev" in (urlsplit(pub_wd_in_slot).hostname or "").lower()
            or not existing_wd_cfg
        ):
            gw_extra_patch["workers_dev_url"] = pub_wd_in_slot
    elif gateway_id == "self_hosted":
        sh_slot = slots["self_hosted"]
        if sh_slot.get("submode") in ("vps_hub", "vps") and sh_slot.get("public_url"):
            gw_extra_patch["vps_hub_url"] = sh_slot["public_url"]
        if sh_slot.get("vps_ssh_target"):
            gw_extra_patch["vps_ssh"] = str(sh_slot["vps_ssh_target"])
        if sh_slot.get("vps_ssh_port"):
            gw_extra_patch["vps_ssh_port"] = int(sh_slot["vps_ssh_port"])
        if sh_slot.get("vps_remote_port"):
            gw_extra_patch["vps_remote_port"] = int(sh_slot["vps_remote_port"])
        if sh_slot.get("vps_identity_file") is not None:
            gw_extra_patch["vps_identity_file"] = str(sh_slot["vps_identity_file"])

    policy.persist_changes(
        gateways=slots,
        selected_gateway=selected_gw,
        **persist_kw,
        extra_patch=gw_extra_patch,
    )

    # Surgical `daemon_status.json` update: NEVER clear sibling active gateways!
    d_status_file = policy.state_root / "state" / (
        f"daemon_status_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "daemon_status.json"
    )
    if d_status_file.is_file():
        try:
            d_doc = json.loads(d_status_file.read_text(encoding="utf-8-sig"))
            if isinstance(d_doc, dict):
                changed_d = False
                d_gws = d_doc.get("gateways")
                if isinstance(d_gws, dict) and gateway_id in d_gws and isinstance(d_gws[gateway_id], dict):
                    if enabled is False:
                        d_gws[gateway_id]["enabled"] = False
                        d_gws[gateway_id]["phase"] = "disabled"
                        d_gws[gateway_id]["tunnel_ready"] = False
                        d_gws[gateway_id]["last_error"] = ""
                        d_gws[gateway_id]["last_disconnect_reason_zh"] = ""
                        changed_d = True
                    elif enabled is True and (
                        d_gws[gateway_id].get("enabled") is False or d_gws[gateway_id].get("phase") == "disabled"
                    ):
                        d_gws[gateway_id]["enabled"] = True
                        d_gws[gateway_id]["phase"] = "starting"
                        d_gws[gateway_id]["tunnel_ready"] = False
                        changed_d = True
                    elif gateway_id == "instant" and submode == "cloudflare":
                        if str(d_gws["instant"].get("public_url") or "").lower().endswith(".srv.us"):
                            d_gws["instant"]["public_url"] = ""
                            d_gws["instant"]["tunnel_ready"] = False
                            d_gws["instant"]["srvus_fixed_active"] = False
                            d_gws["instant"]["phase"] = "starting"
                            changed_d = True
                if not enabled_ids and d_doc.get("supervisor_pid"):
                    if callable(set_public_url):
                        set_public_url(f"http://127.0.0.1:{port}")
                    d_doc["mode"] = "local"
                    d_doc["effective_tunnel_mode"] = "local"
                    d_doc["public_url"] = ""
                    d_doc["mcp_url"] = ""
                    d_doc["readonly_mcp_url"] = ""
                    d_doc["tunnel_ready"] = True
                    d_doc["srvus_fixed_active"] = False
                    changed_d = True
                elif exclusive and d_doc.get("supervisor_pid") and gateway_id in STUDIO_GATEWAY_IDS:
                    slot_pub = str(slots[gateway_id].get("public_url") or "")
                    if not slot_pub:
                        if callable(set_public_url):
                            set_public_url(f"http://127.0.0.1:{port}")
                        d_doc["mode"] = mirror_tm
                        d_doc["effective_tunnel_mode"] = mirror_tm
                        d_doc["public_url"] = ""
                        d_doc["public_base_url"] = ""
                        d_doc["mcp_url"] = ""
                        d_doc["readonly_mcp_url"] = ""
                        d_doc["tunnel_ready"] = False
                        d_doc["srvus_fixed_active"] = False
                        d_doc["instant_fallback_active"] = bool(mirror_tm == "cloudflare")
                        changed_d = True
                if changed_d:
                    d_doc["tunnel_updated_at"] = round(time.time(), 3)
                    atomic_write_json(d_status_file, d_doc)
        except Exception:
            pass

    return slots, selected_gw


INSTANT_POLICIES: Tuple[str, ...] = ("auto", "srv_us_only", "quick_only")


def _normalize_instant_policy(
    raw_policy: Any = None,
    *,
    prefer_quick_tunnel: Any = None,
    submode: str = "",
) -> str:
    pol = str(raw_policy or "").strip().lower()
    if pol in ("openssh_only", "openssh_fixed"):
        return "srv_us_only"
    if pol == "trycloudflare_only":
        return "quick_only"
    if pol in ("srv_us_only", "quick_only"):
        return pol
    if bool(prefer_quick_tunnel) or str(submode or "").strip().lower() in ("cloudflare", "trycloudflare"):
        return "quick_only"
    if pol in INSTANT_POLICIES:
        return pol
    return "auto"


_DEBUG_LOG_REDACT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"), "Bearer [REDACTED]"),
    (re.compile(r"\boc_[A-Za-z0-9_-]{8,}"), "oc_[REDACTED]"),
    (re.compile(r"\bcmcp_[A-Za-z0-9_-]{8,}"), "cmcp_[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?"), "[REDACTED_JWT]"),
    (re.compile(r"/c/[A-Za-z0-9_-]{10,}"), "/c/[REDACTED]"),
    (re.compile(r"/u/[a-z0-9]{16,64}\b"), "/u/[REDACTED]"),
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|"
            r"authorization|x-cosmos-local-token|x-cosmos-tunnel-secret|tunnel_token|client_secret)"
            r"\s*[:=]\s*)([^\s\"',;}{]{4,})"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?<![A-Za-z0-9/._-])([A-Fa-f0-9]{32,}|[A-Za-z0-9_-]{40,})(?![A-Za-z0-9/._-])"), "[REDACTED]"),
)


def _sanitize_debug_log_line(raw_line: str) -> str:
    line = str(raw_line or "").rstrip("\r\n")
    for pat, repl in _DEBUG_LOG_REDACT_PATTERNS:
        line = pat.sub(repl, line)
    if len(line) > 500:
        line = line[:497] + "..."
    return line


def _read_sanitized_log_tail(
    paths: Sequence[Path],
    *,
    max_lines: int = 25,
    filter_keywords: Optional[Tuple[str, ...]] = None,
) -> Tuple[str, List[str]]:
    sources: List[str] = []
    collected: List[str] = []
    kw_lower = tuple(k.lower() for k in (filter_keywords or ()) if k)
    for p in paths:
        if not p.is_file():
            continue
        sources.append(p.name)
        try:
            fsize = p.stat().st_size
            with p.open("rb") as fh:
                if fsize > 65536:
                    fh.seek(fsize - 65536)
                chunk = fh.read().decode("utf-8", errors="replace")
            raw_lines = chunk.splitlines()
            if fsize > 65536 and len(raw_lines) > 1:
                raw_lines = raw_lines[1:]
            for ln in raw_lines:
                s_ln = ln.strip()
                if not s_ln:
                    continue
                if kw_lower and not any(k in s_ln.lower() for k in kw_lower):
                    continue
                collected.append(_sanitize_debug_log_line(s_ln))
        except OSError:
            continue
    return (" / ".join(sources) if sources else "", collected[-max_lines:] if max_lines > 0 else [])


def _resolve_studio_gateways_view(
    *,
    policy: LiveRuntimePolicy,
    extra_cfg: Dict[str, Any],
    d_doc: Optional[Dict[str, Any]],
    raw_live_pub: str = "",
) -> Dict[str, Any]:
    """Build independent live status views for `instant`, `workers_dev`, and `self_hosted` plus anti-flush top display."""
    slots_cfg, selected_gw, user_pinned_gw = _normalize_studio_gateways_cfg(policy, extra_cfg, raw_live_pub=raw_live_pub)
    d_running = isinstance(d_doc, dict) and str(d_doc.get("status") or "") not in ("", "stopped")
    d_gateways = d_doc.get("gateways") if (d_running and isinstance(d_doc, dict) and isinstance(d_doc.get("gateways"), dict)) else None
    d_legacy_mode = str((d_doc or {}).get("mode") or "").strip().lower() if d_running else ""
    d_legacy_slot, _ = _slot_and_submode_for_tunnel_mode(d_legacy_mode) if d_running else ("", "")

    gw_base = str(extra_cfg.get("public_gateway_base") or DEFAULT_PUBLIC_GATEWAY_BASE or "").strip().rstrip("/")
    ep_sec = load_endpoint_secret(policy.state_root, prefix=policy.eff_prefix)
    gateways_view: Dict[str, Dict[str, Any]] = {}

    for gid in STUDIO_GATEWAY_IDS:
        scfg = slots_cfg[gid]
        enabled = bool(scfg.get("enabled", False))
        submode = str(
            scfg.get("submode")
            or ("public_gateway" if gid == "instant" else ("workers_dev" if gid == "workers_dev" else "vps_hub"))
        ).strip().lower()

        slot_d: Optional[Dict[str, Any]] = None
        if d_gateways is not None:
            cand_d = d_gateways.get(gid)
            if isinstance(cand_d, dict):
                slot_d = cand_d
        elif d_running and d_legacy_slot == gid and isinstance(d_doc, dict):
            # Ignore stale `public_gateway` `.srv.us` daemon status if user explicitly switched `instant` to `cloudflare`
            if gid == "instant" and submode == "cloudflare" and d_legacy_mode in ("public_gateway", "srv_us"):
                slot_d = None
            elif gid == "self_hosted" and d_legacy_mode and d_legacy_mode != submode:
                slot_d = None
            else:
                slot_d = d_doc

        cfg_url = _clean_https_candidate(scfg.get("public_url"))
        if gid == "instant" and submode == "cloudflare" and cfg_url.lower().endswith(".srv.us"):
            cfg_url = ""

        d_slot_pub = _clean_https_candidate((slot_d or {}).get("public_url"))
        if gid == "instant" and submode == "cloudflare" and d_slot_pub.lower().endswith(".srv.us"):
            d_slot_pub = ""

        cand_url = (d_slot_pub or cfg_url) if enabled else cfg_url
        cand_host = (urlsplit(cand_url).hostname or "").strip().lower()

        if (gid == "instant" and submode == "public_gateway") or (cand_host in _PLACEHOLDER_DEAD_GATEWAY_HOSTS):
            pub_gw_online = _probe_public_gateway_cached(gw_base)
        else:
            pub_gw_online = False

        if cand_host in _PLACEHOLDER_DEAD_GATEWAY_HOSTS and not pub_gw_online:
            cand_url = ""
            cand_host = ""
        if (urlsplit(cfg_url).hostname or "").strip().lower() in _PLACEHOLDER_DEAD_GATEWAY_HOSTS and not pub_gw_online:
            cfg_url = ""

        consec_f = 0
        slot_err = ""
        public_https_ready = False
        observed_state = "unknown"

        if not enabled:
            status = "disabled"
            status_label_zh = "未开启"
            observed_state = "disabled"
        else:
            has_slot_obs = False
            if slot_d is not None:
                consec_f = int(slot_d.get("consecutive_failures") or 0)
                raw_le = str(slot_d.get("last_error") or "").strip()
                raw_disc = str(slot_d.get("last_disconnect_reason_zh") or "").strip()
                d_phase = str(slot_d.get("phase") or "").strip().lower()
                d_tready = slot_d.get("tunnel_ready")
                has_slot_obs = bool(
                    d_tready is not None
                    or d_phase
                    or raw_le
                    or raw_disc
                    or d_slot_pub
                    or slot_d.get("enabled") is False
                    or (isinstance(slot_d.get("subchannels"), dict) and bool(slot_d.get("subchannels")))
                )
                if has_slot_obs:
                    if slot_d.get("enabled") is False or d_phase == "disabled":
                        public_https_ready = False
                        slot_err = raw_le or raw_disc
                    elif d_tready is True and d_phase not in ("reconnecting", "error", "starting", "probing") and bool(cand_url):
                        public_https_ready = True
                        slot_err = ""
                    elif d_tready is False or d_phase in ("reconnecting", "error", "starting", "probing") or not cand_url:
                        public_https_ready = False
                        slot_err = raw_le or raw_disc
                    else:
                        slot_err = raw_le or (raw_disc if consec_f >= 1 else "")
                        public_https_ready = bool(cand_url and not slot_err)

            if not has_slot_obs:
                public_https_ready = False
                status = "unknown"
                status_label_zh = "未确认"
                observed_state = "unknown"
            elif public_https_ready:
                status = "ready"
                status_label_zh = "已连通"
                observed_state = "ready"
            elif slot_err:
                status = "error"
                status_label_zh = "异常"
                observed_state = "error"
            else:
                status = "connecting"
                status_label_zh = "连接中"
                observed_state = "connecting"

        if gid == "instant":
            trycf_backup = bool(
                scfg.get("trycloudflare_backup")
                if "trycloudflare_backup" in scfg
                else extra_cfg.get(
                    "instant_trycloudflare_backup",
                    (slot_d or {}).get("trycloudflare_backup", False) if isinstance(slot_d, dict) else False,
                )
            )
            instant_policy = _normalize_instant_policy(
                scfg.get("instant_policy")
                or extra_cfg.get("instant_policy")
                or ((slot_d or {}).get("instant_policy") if isinstance(slot_d, dict) else None),
                prefer_quick_tunnel=extra_cfg.get("prefer_quick_tunnel"),
                submode=submode,
            )
            d_subch = (slot_d or {}).get("subchannels") if isinstance(slot_d, dict) and isinstance((slot_d or {}).get("subchannels"), dict) else {}
            d_srv = d_subch.get("srv_us") if isinstance(d_subch.get("srv_us"), dict) else {}
            d_cf = d_subch.get("trycloudflare") if isinstance(d_subch.get("trycloudflare"), dict) else {}

            raw_srv_u = _clean_https_candidate(
                d_srv.get("public_url")
                or ((slot_d or {}).get("srvus_url") if isinstance(slot_d, dict) else "")
                or (cand_url if cand_host.endswith(".srv.us") else "")
            )
            raw_cf_u = _clean_https_candidate(
                d_cf.get("public_url")
                or ((slot_d or {}).get("trycloudflare_url") if isinstance(slot_d, dict) else "")
                or (cand_url if ".trycloudflare.com" in cand_host else "")
            )
            srv_st_raw = str(
                d_srv.get("status")
                or ((slot_d or {}).get("srvus_status") if isinstance(slot_d, dict) else "")
                or ""
            ).strip().lower()
            if not enabled:
                srv_st = "disabled"
            elif srv_st_raw in ("ready", "connecting", "error", "disabled", "unknown"):
                srv_st = srv_st_raw
            elif status == "unknown":
                srv_st = "unknown"
            elif raw_srv_u and public_https_ready:
                srv_st = "ready"
            elif raw_srv_u:
                srv_st = "connecting"
            elif slot_err and not raw_cf_u:
                srv_st = "error"
            else:
                srv_st = "connecting"

            srv_err = str(
                d_srv.get("last_error")
                or ((slot_d or {}).get("srvus_error") if isinstance(slot_d, dict) else "")
                or (slot_err if srv_st == "error" else "")
            ).strip()

            cf_en_raw = d_cf.get("enabled")
            cf_enabled = bool(
                enabled
                and (
                    bool(cf_en_raw)
                    if cf_en_raw is not None
                    else (trycf_backup or bool(raw_cf_u) or submode == "cloudflare")
                )
            )
            cf_st_raw = str(
                d_cf.get("status")
                or ((slot_d or {}).get("trycloudflare_status") if isinstance(slot_d, dict) else "")
                or ""
            ).strip().lower()
            if not cf_enabled:
                cf_st = "disabled"
            elif cf_st_raw in ("ready", "connecting", "error", "disabled", "unknown"):
                cf_st = cf_st_raw
            elif status == "unknown":
                cf_st = "unknown"
            elif raw_cf_u and (public_https_ready or srv_st == "ready"):
                cf_st = "ready"
            elif raw_cf_u:
                cf_st = "connecting"
            else:
                cf_st = "connecting"

            cf_err = str(
                d_cf.get("last_error")
                or ((slot_d or {}).get("trycloudflare_error") if isinstance(slot_d, dict) else "")
                or ""
            ).strip()

            # Primary `srv.us` ALWAYS takes precedence over coexisting `trycloudflare` when ready
            if enabled and raw_srv_u and srv_st == "ready":
                cand_url = raw_srv_u
                cand_host = (urlsplit(cand_url).hostname or "").strip().lower()
                public_https_ready = True
                status = "ready"
                status_label_zh = "已连通"
                observed_state = "ready"
                slot_err = ""

            srv_disp_u = (
                apply_endpoint_secret_to_url(raw_srv_u, ep_sec)
                if (ep_sec and raw_srv_u and enabled)
                else (raw_srv_u if enabled else "")
            )
            cf_disp_u = (
                apply_endpoint_secret_to_url(raw_cf_u, ep_sec)
                if (ep_sec and raw_cf_u and cf_enabled)
                else (raw_cf_u if cf_enabled else "")
            )
            instant_subchannels: Dict[str, Dict[str, Any]] = {
                "srv_us": {
                    "label": "系统 OpenSSH 固定地址（srv.us 中继）",
                    "role": "primary",
                    "enabled": bool(enabled),
                    "status": srv_st,
                    "public_url": srv_disp_u,
                    "mcp_url": f"{srv_disp_u}/mcp" if srv_disp_u else "",
                    "readonly_mcp_url": f"{srv_disp_u}/mcp/readonly" if srv_disp_u else "",
                    "last_error": srv_err if enabled else "",
                },
                "trycloudflare": {
                    "label": "Cloudflare 临时加密通道（trycloudflare 备用，重启换址）",
                    "role": "backup",
                    "enabled": cf_enabled,
                    "status": cf_st,
                    "public_url": cf_disp_u,
                    "mcp_url": f"{cf_disp_u}/mcp" if cf_disp_u else "",
                    "readonly_mcp_url": f"{cf_disp_u}/mcp/readonly" if cf_disp_u else "",
                    "last_error": cf_err if cf_enabled else "",
                },
            }

            is_srvus_host = cand_host.endswith(".srv.us") and public_https_ready
            srvus_fixed_active = bool(
                enabled
                and (
                    (srv_st == "ready" and bool(raw_srv_u))
                    or (slot_d is not None and bool(slot_d.get("srvus_fixed_active")) and public_https_ready)
                    or is_srvus_host
                )
            )
            is_ephemeral = any(
                cand_host.endswith(sfx) for sfx in (".trycloudflare.com", ".lhr.life", ".localhost.run")
            )
            instant_fallback_active = bool(
                enabled
                and not srvus_fixed_active
                and (
                    (slot_d is not None and bool(slot_d.get("instant_fallback_active")))
                    or is_ephemeral
                    or (submode == "public_gateway" and not pub_gw_online)
                )
            )
            eff_mode = (
                "srv_us"
                if srvus_fixed_active
                else (
                    str(
                        (slot_d or {}).get("effective_mode")
                        or (slot_d or {}).get("effective_tunnel_mode")
                        or ("cloudflare" if instant_fallback_active else submode)
                    )
                    if enabled
                    else "disabled"
                )
            )
        else:
            trycf_backup = False
            instant_policy = ""
            instant_subchannels = {}
            srvus_fixed_active = False
            instant_fallback_active = False
            eff_mode = submode if enabled else "disabled"

        eff_ready_pub = cand_url if public_https_ready else ""
        eff_ready_disp = (
            apply_endpoint_secret_to_url(eff_ready_pub, ep_sec)
            if (ep_sec and eff_ready_pub)
            else eff_ready_pub
        )
        disp_cfg_pub = cand_url or cfg_url
        disp_cfg_with_sec = (
            apply_endpoint_secret_to_url(disp_cfg_pub, ep_sec)
            if (ep_sec and disp_cfg_pub)
            else disp_cfg_pub
        )
        gw_entry: Dict[str, Any] = {
            "gateway_id": gid,
            "label_zh": GATEWAY_SLOT_LABELS_ZH[gid],
            "enabled": enabled,
            "submode": submode,
            "effective_mode": eff_mode,
            "status": status,
            "status_label_zh": status_label_zh,
            "observed_state": observed_state,
            "public_https_ready": public_https_ready,
            "public_url": eff_ready_disp or (disp_cfg_with_sec if enabled else ""),
            "configured_url": disp_cfg_with_sec,
            "mcp_url": f"{eff_ready_disp}/mcp" if public_https_ready else "",
            "readonly_mcp_url": f"{eff_ready_disp}/mcp/readonly" if public_https_ready else "",
            "mcp_readonly_url": f"{eff_ready_disp}/mcp/readonly" if public_https_ready else "",
            "chatgpt_mcp_url": f"{eff_ready_disp}/mcp" if public_https_ready else "",
            "skill_url": f"{eff_ready_disp}/skill" if public_https_ready else "",
            "srvus_fixed_active": srvus_fixed_active,
            "instant_fallback_active": instant_fallback_active,
            "public_gateway_online": pub_gw_online if gid == "instant" else False,
            "consecutive_failures": consec_f,
            "last_error": slot_err,
        }
        if gid == "instant":
            gw_entry["instant_policy"] = instant_policy
            gw_entry["trycloudflare_backup"] = trycf_backup
            gw_entry["subchannels"] = instant_subchannels
        gateways_view[gid] = gw_entry

    enabled_gateway_ids = [gid for gid in STUDIO_GATEWAY_IDS if gateways_view[gid]["enabled"]]
    ready_gateway_ids = [
        gid for gid in STUDIO_GATEWAY_IDS if gateways_view[gid]["enabled"] and gateways_view[gid]["status"] == "ready"
    ]
    permanent_ready_ids = [gid for gid in ("workers_dev", "self_hosted") if gid in ready_gateway_ids]
    inst_view_tmp = gateways_view["instant"]
    instant_is_temp_fallback = bool(
        inst_view_tmp.get("instant_fallback_active")
        or ".trycloudflare.com" in str(inst_view_tmp.get("public_url") or "").lower()
    )

    if not enabled_gateway_ids:
        display_gateway_id = ""
        top_tunnel_mode = "local"
        top_eff_mode = "local"
        top_ready = False
        top_pub = ""
        top_mcp = ""
        top_ro = ""
        top_skill = ""
        top_err = ""
        top_connecting = False
        top_fallback = False
    else:
        if user_pinned_gw and user_pinned_gw in enabled_gateway_ids:
            display_gateway_id = user_pinned_gw
        elif selected_gw in ready_gateway_ids and not (
            selected_gw == "instant" and instant_is_temp_fallback and permanent_ready_ids
        ):
            display_gateway_id = selected_gw
        elif permanent_ready_ids:
            display_gateway_id = permanent_ready_ids[0]
        elif ready_gateway_ids:
            display_gateway_id = ready_gateway_ids[0]
        elif selected_gw in enabled_gateway_ids:
            display_gateway_id = selected_gw
        else:
            display_gateway_id = enabled_gateway_ids[0]

        disp_slot = gateways_view[display_gateway_id]
        top_tunnel_mode = str(disp_slot["submode"])
        top_eff_mode = str(disp_slot["effective_mode"])
        top_ready = bool(disp_slot["public_https_ready"])
        top_pub = str(disp_slot["public_url"]) if top_ready else ""
        top_mcp = str(disp_slot["mcp_url"])
        top_ro = str(disp_slot["readonly_mcp_url"])
        top_skill = str(disp_slot["skill_url"])
        top_err = str(disp_slot["last_error"] or "")
        top_connecting = bool(not top_ready and not top_err and str(disp_slot.get("status") or "") != "unknown")
        top_fallback = bool(disp_slot["instant_fallback_active"]) if display_gateway_id == "instant" else False

    inst_view = gateways_view["instant"]
    return {
        "gateways": gateways_view,
        "selected_gateway": selected_gw,
        "user_selected_gateway": user_pinned_gw,
        "display_gateway_id": display_gateway_id,
        "enabled_gateway_ids": enabled_gateway_ids,
        "ready_gateway_ids": ready_gateway_ids,
        "tunnel_mode": top_tunnel_mode,
        "effective_tunnel_mode": top_eff_mode,
        "public_https_ready": top_ready,
        "is_loopback_url": not top_ready,
        "public_url": top_pub,
        "mcp_url": top_mcp,
        "mcp_readonly_url": top_ro,
        "readonly_mcp_url": top_ro,
        "skill_url": top_skill,
        "srvus_fixed_active": bool(inst_view["srvus_fixed_active"]),
        "instant_fallback_active": top_fallback if enabled_gateway_ids else False,
        "public_gateway_online": bool(inst_view["public_gateway_online"]),
        "tunnel_connecting": top_connecting,
        "tunnel_error": top_err,
        "reboot_notice": QUICK_TUNNEL_REBOOT_NOTICE_ZH if top_fallback else "",
    }


def _probe_public_gateway_cached(base_url: str = "", ttl_sec: float = 15.0) -> bool:
    """Check whether the public fixed gateway is actually online (with `getattr` fallback for W2A concurrency)."""
    eff_base = (base_url or DEFAULT_PUBLIC_GATEWAY_BASE or "").strip().rstrip("/")
    if not eff_base.startswith("https://"):
        return False
    now = time.monotonic()
    with _PUBLIC_GW_PROBE_LOCK:
        cached = _PUBLIC_GW_PROBE_CACHE.get(eff_base)
        if cached is not None and (now - cached[0]) < ttl_sec:
            return cached[1]

    probe_fn = getattr(cfgw, "probe_public_gateway_online", None) or probe_public_gateway_online
    online = False
    if callable(probe_fn):
        try:
            res = probe_fn(eff_base, timeout_sec=1.2)
            if isinstance(res, dict):
                online = bool(res.get("online") if "online" in res else res.get("ok"))
            else:
                online = bool(res)
        except Exception:
            online = False
    else:
        host = (urlsplit(eff_base).hostname or "").strip().lower()
        online = host not in _PLACEHOLDER_DEAD_GATEWAY_HOSTS and host not in ("127.0.0.1", "localhost", "::1", "")

    with _PUBLIC_GW_PROBE_LOCK:
        _PUBLIC_GW_PROBE_CACHE[eff_base] = (time.monotonic(), online)
    return online


def _resolve_studio_public_https_urls(
    *,
    raw_public_url: str,
    tunnel_mode: str,
    extra_cfg: Dict[str, Any],
    d_doc: Optional[Dict[str, Any]],
    policy: Optional[LiveRuntimePolicy] = None,
    state_root: Optional[Path] = None,
    prefix: str = "pc",
    endpoint_secret: str = "",
) -> Dict[str, Any]:
    """Assemble Studio connection URLs without ever leaking `http://127.0.0.1` or unprovisioned placeholder domains."""
    cand = (raw_public_url or "").strip().rstrip("/")
    d_running = isinstance(d_doc, dict) and str(d_doc.get("status") or "") not in ("", "stopped")
    d_mode = str((d_doc or {}).get("mode") or "").strip().lower() if d_running else ""
    d_mode_matches = (not d_mode) or (d_mode == tunnel_mode)
    eff_d_doc = d_doc if (d_running and d_mode_matches and isinstance(d_doc, dict)) else None
    d_pub = str((eff_d_doc or {}).get("public_url") or "").strip().rstrip("/") if eff_d_doc is not None else ""
    cand_host = (urlsplit(cand).hostname or "").strip().lower()
    if (not cand.startswith("https://") or cand_host in ("127.0.0.1", "localhost", "::1")) and d_pub.startswith("https://"):
        cand = d_pub
        cand_host = (urlsplit(cand).hostname or "").strip().lower()

    gw_base = str(extra_cfg.get("public_gateway_base") or DEFAULT_PUBLIC_GATEWAY_BASE or "").strip().rstrip("/")
    # Only probe network when mode is `public_gateway` or `cand_host` matches placeholder host
    if tunnel_mode == "public_gateway" or cand_host in _PLACEHOLDER_DEAD_GATEWAY_HOSTS:
        pub_gw_online = _probe_public_gateway_cached(gw_base)
    else:
        pub_gw_online = False

    is_loopback_cand = (not cand) or (not cand.startswith("https://")) or cand_host in ("127.0.0.1", "localhost", "::1")
    is_dead_placeholder = bool(cand_host in _PLACEHOLDER_DEAD_GATEWAY_HOSTS and not pub_gw_online)
    daemon_explicit_not_ready = bool(
        eff_d_doc is not None
        and d_pub
        and d_pub == cand
        and eff_d_doc.get("tunnel_ready") is False
    )

    public_https_ready = bool(
        tunnel_mode != "local"
        and cand.startswith("https://")
        and not is_loopback_cand
        and not is_dead_placeholder
        and not daemon_explicit_not_ready
    )
    eff_ep_sec = str(endpoint_secret or "").strip().lower()
    if not eff_ep_sec:
        sr_cand = policy.state_root if policy is not None else state_root
        pfx_cand = policy.eff_prefix if policy is not None else prefix
        if sr_cand is not None:
            eff_ep_sec = load_endpoint_secret(sr_cand, prefix=pfx_cand)
    eff_clean_pub = cand if public_https_ready else ""
    if eff_clean_pub and eff_ep_sec:
        eff_clean_pub = apply_endpoint_secret_to_url(eff_clean_pub, eff_ep_sec)
    is_srvus_host = cand_host.endswith(".srv.us")
    srvus_fixed_active = bool(
        tunnel_mode == "public_gateway"
        and (
            (eff_d_doc is not None and eff_d_doc.get("srvus_fixed_active"))
            or is_srvus_host
        )
    )
    is_ephemeral_host = any(
        cand_host.endswith(sfx)
        for sfx in (".trycloudflare.com", ".lhr.life", ".localhost.run")
    )
    instant_fallback_active = bool(
        (
            (eff_d_doc is not None and eff_d_doc.get("instant_fallback_active"))
            or tunnel_mode == "cloudflare"
            or is_ephemeral_host
            or (tunnel_mode == "public_gateway" and not pub_gw_online and not srvus_fixed_active)
        )
        and not srvus_fixed_active
    )
    effective_tunnel_mode = str(
        (eff_d_doc or {}).get("effective_tunnel_mode")
        or ("srv_us" if srvus_fixed_active else ("cloudflare" if instant_fallback_active else tunnel_mode))
    )

    return {
        "public_https_ready": public_https_ready,
        "is_loopback_url": not public_https_ready,
        "public_url": eff_clean_pub,
        "mcp_url": f"{eff_clean_pub}/mcp" if public_https_ready else "",
        "mcp_readonly_url": f"{eff_clean_pub}/mcp/readonly" if public_https_ready else "",
        "readonly_mcp_url": f"{eff_clean_pub}/mcp/readonly" if public_https_ready else "",
        "skill_url": f"{eff_clean_pub}/skill" if public_https_ready else "",
        "public_gateway_online": pub_gw_online,
        "srvus_fixed_active": srvus_fixed_active,
        "instant_fallback_active": instant_fallback_active,
        "effective_tunnel_mode": effective_tunnel_mode,
        "is_dead_placeholder": is_dead_placeholder,
    }

_FRONTMATTER_RE = re.compile(r"\A---\r?\n[\s\S]*?\r?\n---\r?\n*")


def _extract_skill_description(head_txt: str) -> str:
    """Extract single-line or YAML folded/literal (`>-`, `>`, `|`) `description` from `SKILL.md`."""
    lines = head_txt.splitlines()
    if lines and lines[0].strip() == "---":
        fm_end = -1
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                fm_end = i
                break
        if fm_end > 1:
            fm_lines = lines[1:fm_end]
            for idx, ln in enumerate(fm_lines):
                m_key = re.match(r"^description\s*:\s*(.*)$", ln, flags=re.IGNORECASE)
                if not m_key:
                    continue
                inline_val = m_key.group(1).strip()
                if inline_val in (">", ">-", ">+", "|", "|-", "|+", ""):
                    parts: List[str] = []
                    for sub_ln in fm_lines[idx + 1 :]:
                        if not sub_ln.strip():
                            continue
                        if len(sub_ln) > len(sub_ln.lstrip(" \t")):
                            parts.append(sub_ln.strip())
                        else:
                            break
                    joined = " ".join(parts).strip().strip("\"'")
                    if joined:
                        return joined[:160]
                else:
                    cleaned = inline_val.strip("\"'").strip()
                    if cleaned and cleaned not in (">", ">-", "|", "|-"):
                        return cleaned[:160]
        body_lines = lines[fm_end + 1 :] if fm_end > 0 else lines
    else:
        body_lines = lines

    for ln in body_lines:
        s_ln = ln.strip().lstrip("#").strip()
        if s_ln and not s_ln.startswith("---"):
            return s_ln[:160]
    return ""


def read_asset_text(filename: str, package: str = ASSETS_PACKAGE) -> str:
    _ = package
    name = "index.html" if filename == "status.html" else filename
    clean = name.strip().lstrip("/\\")
    if not clean or ".." in clean:
        raise ValueError(f"Invalid studio asset filename: {filename!r}")
    if clean == "consent.html":
        return load_consent_template_html()
    static_p = Path(__file__).resolve().parent / "static" / clean
    return static_p.read_text(encoding="utf-8")


def _norm_tier_label_zh(label: str) -> str:
    txt = (label or "").replace("L3 工作区开发标准档", "工作区内顺畅开发")
    for k, v in (
        ("L1 只读浏览档", "只读浏览模式"),
        ("L2 工作区读写档", "仅改文件模式（禁跑命令）"),
        ("L3 工作区标准开发档", "工作区内顺畅开发"),
        ("全权限顺畅开发模式", "工作区内顺畅开发"),
        ("L4 全盘最高权限档", "全盘顺畅开发（不限目录）"),
        ("全盘最高权限模式", "全盘顺畅开发（不限目录）"),
    ):
        txt = txt.replace(k, v)
    return txt


def _status_indicator_for_tier(tier_key: str) -> Tuple[str, str]:
    tk = (tier_key or "tier3_workspace_dev").strip()
    if tk == "tier1_readonly":
        return ("readonly", "在线运行 · 只读浏览模式")
    if tk == "tier2_workspace_edit":
        return ("editonly", "在线运行 · 仅改文件（禁跑命令）")
    if tk == "tier4_full_power":
        return ("online", "在线运行 · 全盘顺畅开发（不限目录）")
    return ("online", "在线运行 · 工作区内顺畅开发")


def _safety_mode_code(tier_key: str) -> str:
    tk = (tier_key or "tier3_workspace_dev").strip()
    if tk == "tier1_readonly":
        return "readonly"
    if tk == "tier2_workspace_edit":
        return "edit_only"
    if tk == "tier4_full_power":
        return "full_power"
    return "full_dev"


def _tier_from_safety_mode(raw_mode: str) -> str:
    m = (raw_mode or "").strip().lower()
    mapping = {
        "readonly": "tier1_readonly",
        "read_only": "tier1_readonly",
        "edit_only": "tier2_workspace_edit",
        "edit": "tier2_workspace_edit",
        "full_dev": "tier3_workspace_dev",
        "dev": "tier3_workspace_dev",
        "full_power": "tier4_full_power",
        "unrestricted": "tier4_full_power",
    }
    if m in mapping:
        return mapping[m]
    return parse_strict_tier(raw_mode)


def _emit_kill_signal_resilient(state_root: Path, *, reason: str, prefix_filter: str) -> None:
    """Emit `kill_signal.json` with brief Windows sharing-violation retry when `KillSignalWatchdog` is concurrently polling."""
    for attempt in range(5):
        try:
            emit_kill_signal(state_root, reason=reason, prefix_filter=prefix_filter)
            return
        except PermissionError:
            if attempt < 4:
                time.sleep(0.03 * (attempt + 1))
            else:
                return
        except OSError:
            return


def _shutdown_disabled_packs(
    dispatcher: KernelDispatcher,
    previous_packs: Sequence[str],
    current_packs: Sequence[str],
    prefix_filter: str,
) -> List[str]:
    """Targeted pack cleanup fixing the bug where disabling `browser` alone while keeping `desktop`/`cua` skipped cleanup."""
    _ = previous_packs
    cur_norm = {str(p).strip().lower() for p in current_packs if str(p).strip()}
    browser_enabled = "browser" in cur_norm
    desktop_enabled = bool(cur_norm & {"cua", "desktop"})

    packs_map: Dict[str, Any] = getattr(dispatcher, "_packs", {}) or {}
    cleaned: List[str] = []

    if not cur_norm:
        try:
            dispatcher.shutdown_packs(prefix_filter=prefix_filter)
        except Exception:
            pass
        try:
            close_all_browser_sessions(prefix_filter=prefix_filter)
        except Exception:
            pass
        return ["browser", "desktop"]

    if not browser_enabled:
        b_pk = packs_map.get("browser")
        if b_pk is not None and hasattr(b_pk, "shutdown"):
            try:
                b_pk.shutdown(prefix_filter=prefix_filter)
            except Exception:
                pass
        try:
            close_all_browser_sessions(prefix_filter=prefix_filter)
        except Exception:
            pass
        cleaned.append("browser")

    if not desktop_enabled:
        for dk in ("cua", "desktop"):
            d_pk = packs_map.get(dk)
            if d_pk is not None and hasattr(d_pk, "shutdown"):
                try:
                    d_pk.shutdown(prefix_filter=prefix_filter)
                except Exception:
                    pass
        cleaned.append("desktop")

    return cleaned


def _persist_extra_studio_config(
    policy: LiveRuntimePolicy,
    *,
    python_path: Optional[str] = None,
    annotation_mode: Optional[str] = None,
    tunnel_mode: Optional[str] = None,
    public_url: Optional[str] = None,
    prefer_quick_tunnel: Optional[bool] = None,
    instant_policy: Optional[str] = None,
    instant_trycloudflare_backup: Optional[bool] = None,
    srvus_retry_requested_at: Optional[float] = None,
    gateway_reconnect_requested_at: Optional[Dict[str, float]] = None,
    subchannel_reconnect_requested_at: Optional[Dict[str, float]] = None,
    readonly_workspace_roots: Optional[Sequence[Any]] = None,
    scan_host_global_skills: Optional[bool] = None,
    redact_project_secrets: Optional[bool] = None,
    project_rules_mode: Optional[str] = None,
    auto_inject_project_rules: Optional[bool] = None,
    allow_loopback_dev: Optional[bool] = None,
    protect_dotenv_files: Optional[bool] = None,
    protect_host_credentials: Optional[bool] = None,
    block_destructive_commands: Optional[bool] = None,
    enable_sandbox_hook: Optional[bool] = None,
    tool_prefix: Optional[str] = None,
    tray_enabled: Optional[bool] = None,
    reset_l4_on_reboot: Optional[bool] = None,
    workers_dev_custom_domain: Optional[str] = None,
    workers_dev_account_id: Optional[str] = None,
    workers_dev_script_name: Optional[str] = None,
    workers_dev_subdomain: Optional[str] = None,
    workers_dev_url: Optional[str] = None,
    vps_hub_url: Optional[str] = None,
    vps_node_secret: Optional[str] = None,
    vps_ssh: Optional[str] = None,
    vps_remote_port: Optional[int] = None,
    vps_ssh_port: Optional[int] = None,
    vps_identity_file: Optional[str] = None,
) -> None:
    """Atomically persist Studio runtime & connection fields solely via `policy.persist_changes(..., extra_patch=...)`."""
    if policy.cfg_path is None and policy.state_root is not None:
        policy.cfg_path = resolve_service_cfg_path(policy.state_root, policy.eff_prefix)

    persist_kwargs: Dict[str, Any] = {}
    extra_patch: Dict[str, Any] = {}
    gw_patch: Dict[str, Dict[str, Any]] = {}

    clean_py_to_env: Optional[str] = None
    if python_path is not None:
        clean_py_to_env = str(python_path).strip()
        persist_kwargs["python_path"] = clean_py_to_env

    if annotation_mode is not None:
        clean_ann = str(annotation_mode).strip().lower() or ("strict" if policy.approval_popups else "seamless")
        canon_ann = parse_strict_annotation_mode(clean_ann)
        persist_kwargs["annotation_mode"] = canon_ann
        eff_ann_str = clean_ann if clean_ann in ("seamless", "compat", "strict", "honest") else canon_ann
        extra_patch["annotation_mode"] = eff_ann_str

    if tunnel_mode is not None and str(tunnel_mode).strip():
        persist_kwargs["tunnel_mode"] = str(tunnel_mode).strip().lower()

    if readonly_workspace_roots is not None:
        persist_kwargs["readonly_workspace_roots"] = list(readonly_workspace_roots)
    if scan_host_global_skills is not None:
        persist_kwargs["scan_host_global_skills"] = parse_bool_flag(scan_host_global_skills, default=False)
    if redact_project_secrets is not None:
        persist_kwargs["redact_project_secrets"] = parse_bool_flag(redact_project_secrets, default=False)
    if project_rules_mode is not None:
        norm_prm = normalize_project_rules_mode(project_rules_mode, strict=True)
        persist_kwargs["project_rules_mode"] = norm_prm
    elif auto_inject_project_rules is not None:
        want_bool = parse_bool_flag(auto_inject_project_rules, default=False)
        persist_kwargs["project_rules_mode"] = "auto" if want_bool else "off"
    if allow_loopback_dev is not None:
        persist_kwargs["allow_loopback_dev"] = parse_bool_flag(allow_loopback_dev, default=True)
    if protect_dotenv_files is not None:
        persist_kwargs["protect_dotenv_files"] = parse_bool_flag(protect_dotenv_files, default=False)
    if protect_host_credentials is not None:
        persist_kwargs["protect_host_credentials"] = parse_bool_flag(protect_host_credentials, default=True)
    if block_destructive_commands is not None:
        persist_kwargs["block_destructive_commands"] = parse_bool_flag(block_destructive_commands, default=True)
    if enable_sandbox_hook is not None:
        val_sbx = parse_bool_flag(enable_sandbox_hook, default=False)
        extra_patch["enable_sandbox_hook"] = val_sbx
        with contextlib.suppress(Exception):
            if "enable_sandbox_hook" in inspect.signature(policy.persist_changes).parameters:
                persist_kwargs["enable_sandbox_hook"] = val_sbx
    if tool_prefix is not None and str(tool_prefix).strip():
        persist_kwargs["tool_prefix"] = normalize_prefix(str(tool_prefix).strip())
    if tray_enabled is not None:
        persist_kwargs["tray_enabled"] = parse_bool_flag(tray_enabled, default=True)
    if reset_l4_on_reboot is not None:
        val_reset_l4 = parse_bool_flag(reset_l4_on_reboot, default=True)
        extra_patch["reset_l4_on_reboot"] = val_reset_l4
        with contextlib.suppress(Exception):
            if "reset_l4_on_reboot" in inspect.signature(policy.persist_changes).parameters:
                persist_kwargs["reset_l4_on_reboot"] = val_reset_l4
        with contextlib.suppress(Exception):
            if hasattr(policy, "reset_l4_on_reboot"):
                setattr(policy, "reset_l4_on_reboot", val_reset_l4)

    if workers_dev_custom_domain is not None:
        persist_kwargs["workers_dev_custom_domain"] = str(workers_dev_custom_domain).strip()
    if workers_dev_account_id is not None:
        acc_clean = str(workers_dev_account_id).strip()
        persist_kwargs["workers_dev_account_id"] = acc_clean
        extra_patch["workers_account_id"] = acc_clean
    if workers_dev_script_name is not None:
        scr_clean = str(workers_dev_script_name).strip()
        persist_kwargs["workers_dev_script_name"] = scr_clean
        extra_patch["workers_script_name"] = scr_clean
    if workers_dev_subdomain is not None:
        sub_clean = str(workers_dev_subdomain).strip()
        persist_kwargs["workers_dev_subdomain"] = sub_clean
        extra_patch["workers_subdomain"] = sub_clean

    if prefer_quick_tunnel is not None:
        extra_patch["prefer_quick_tunnel"] = bool(prefer_quick_tunnel)
    if instant_policy is not None:
        norm_ip = _normalize_instant_policy(instant_policy)
        extra_patch["instant_policy"] = norm_ip
        if prefer_quick_tunnel is None:
            extra_patch["prefer_quick_tunnel"] = norm_ip == "quick_only"
        gw_patch.setdefault("instant", {})["instant_policy"] = norm_ip
    if instant_trycloudflare_backup is not None:
        b_val = bool(instant_trycloudflare_backup)
        extra_patch["instant_trycloudflare_backup"] = b_val
        gw_patch.setdefault("instant", {})["trycloudflare_backup"] = b_val
    if srvus_retry_requested_at is not None:
        extra_patch["srvus_retry_requested_at"] = float(srvus_retry_requested_at)
    if isinstance(gateway_reconnect_requested_at, dict) and gateway_reconnect_requested_at:
        recon_clean = {
            rk: float(rv)
            for rk, rv in gateway_reconnect_requested_at.items()
            if rk in STUDIO_GATEWAY_IDS and rv is not None
        }
        if recon_clean:
            extra_patch["gateway_reconnect_requested_at"] = recon_clean
    if isinstance(subchannel_reconnect_requested_at, dict) and subchannel_reconnect_requested_at:
        srec_clean = {
            sk: float(sv)
            for sk, sv in subchannel_reconnect_requested_at.items()
            if sk in ("srv_us", "trycloudflare") and sv is not None
        }
        if srec_clean:
            extra_patch["subchannel_reconnect_requested_at"] = srec_clean
    if public_url is not None:
        extra_patch["public_base"] = public_url
        extra_patch["public_base_url"] = public_url
    if workers_dev_url is not None:
        extra_patch["workers_dev_url"] = str(workers_dev_url).strip()
    if vps_hub_url is not None:
        clean_vh = str(vps_hub_url).strip()
        extra_patch["vps_hub_url"] = clean_vh
        extra_patch["vps_hub_mode"] = bool(clean_vh)
    if vps_node_secret is not None:
        extra_patch["vps_node_secret"] = str(vps_node_secret).strip()
    if vps_ssh is not None:
        extra_patch["vps_ssh"] = str(vps_ssh).strip()
    if vps_remote_port is not None:
        extra_patch["vps_remote_port"] = int(vps_remote_port)
    if vps_ssh_port is not None:
        extra_patch["vps_ssh_port"] = int(vps_ssh_port)
    if vps_identity_file is not None:
        extra_patch["vps_identity_file"] = str(vps_identity_file).strip()
    if gw_patch:
        extra_patch["gateways"] = gw_patch

    policy.persist_changes(**persist_kwargs, extra_patch=extra_patch or None)

    if clean_py_to_env is not None:
        if clean_py_to_env:
            os.environ["COSMOS_PYTHON_PATH"] = clean_py_to_env
            os.environ["LOCALPC_PYTHON_PATH"] = clean_py_to_env
        else:
            os.environ.pop("COSMOS_PYTHON_PATH", None)
            os.environ.pop("LOCALPC_PYTHON_PATH", None)


_AUTHORITATIVE_POLICY_ONLY_KEYS: frozenset[str] = frozenset(
    {
        "permission_tier",
        "previous_non_readonly_tier",
        "policy_revision",
        "policy_updated_at",
        "toolset_profile",
        "prompt_profile",
        "enabled_tools",
        "disabled_tools",
        "enabled_packs",
        "workspace",
        "workspace_root",
        "workspace_roots",
        "readonly_workspace_roots",
        "annotation_mode",
        "approval_popups",
        "keep_awake",
        "scan_host_global_skills",
        "project_rules_mode",
        "auto_inject_project_rules",
        "mindboard_policy",
        "tray_enabled",
        "tool_prefix",
        "device_label",
        "instance_id",
        "gateways",
        "selected_gateway",
        "user_selected_gateway",
        "tunnel_mode",
        "_gateways_mirrored_mode",
        "public_base",
        "public_base_url",
    }
)


def _read_saved_extra_cfg(policy: LiveRuntimePolicy) -> Dict[str, Any]:
    auth_cfg = policy.cfg_path or resolve_service_cfg_path(policy.state_root, policy.eff_prefix)
    if auth_cfg is not None and auth_cfg.is_file():
        auth_doc: Dict[str, Any] = {}
        try:
            loaded_auth = json.loads(auth_cfg.read_text(encoding="utf-8-sig"))
            if isinstance(loaded_auth, dict):
                auth_doc = dict(loaded_auth)
        except Exception:
            auth_doc = {}
        svc_json_name = f"service_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "service.json"
        svc_json_path = policy.state_root / "state" / svc_json_name
        for legacy_f in (policy.state_root / "config.json", svc_json_path):
            if legacy_f.is_file() and os.path.normcase(str(legacy_f.resolve())) != os.path.normcase(str(auth_cfg.resolve())):
                try:
                    loaded_leg = json.loads(legacy_f.read_text(encoding="utf-8-sig"))
                    if isinstance(loaded_leg, dict):
                        for k, v in loaded_leg.items():
                            if k not in _AUTHORITATIVE_POLICY_ONLY_KEYS and k not in auth_doc:
                                auth_doc[k] = v
                except Exception:
                    continue
        return auth_doc

    merged: Dict[str, Any] = {}
    svc_json_name = f"service_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "service.json"
    svc_json_path = policy.state_root / "state" / svc_json_name
    for cfg_file in (policy.state_root / "config.json", svc_json_path):
        if cfg_file is not None and cfg_file.is_file():
            try:
                loaded = json.loads(cfg_file.read_text(encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    merged.update(loaded)
            except Exception:
                continue
    return merged


def _resolve_mindboard_module() -> Any:
    if _mindboard is not None:
        return _mindboard
    try:
        from ..core import mindboard as _dyn_mb  # type: ignore[attr-defined]

        return _dyn_mb
    except Exception:
        return None


def _normalize_mindboard_policy(
    raw: Any,
    *,
    base: Optional[Mapping[str, Any]] = None,
    strict: bool = False,
    apply_collab_linkage: bool = False,
) -> Dict[str, Any]:
    out: Dict[str, Any] = dict(DEFAULT_MINDBOARD_POLICY)
    if isinstance(base, Mapping) and base is not raw:
        base_norm = _normalize_mindboard_policy(base, strict=False, apply_collab_linkage=False)
        out.update(base_norm)

    if raw is None:
        return out
    if not isinstance(raw, Mapping):
        if strict:
            raise ValueError("mindboard_policy 必须是 JSON 对象。")
        return out

    if strict:
        unknown_keys = [str(k) for k in raw.keys() if str(k) not in ALLOWED_MINDBOARD_POLICY_KEYS]
        if unknown_keys:
            raise ValueError(f"未知的思考工作台策略字段：{', '.join(unknown_keys)}")

    prev_mode = str(out.get("mode") or "solo")
    raw_sid_val = raw.get("session_id_policy")
    sid_is_preset_alias = isinstance(raw_sid_val, str) and raw_sid_val.strip().lower() == "preset_only"
    if sid_is_preset_alias:
        out["session_id_policy"] = "strict"
        if "new_session_permission" not in raw or raw["new_session_permission"] is None:
            out["new_session_permission"] = "deny"

    enum_specs: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
        ("mode", MINDBOARD_MODES),
        ("isolation", MINDBOARD_ISOLATIONS),
        ("session_id_policy", MINDBOARD_SESSION_ID_POLICIES),
        ("instructions_mode", MINDBOARD_INSTRUCTIONS_MODES),
        ("piggyback_mode", MINDBOARD_PIGGYBACK_MODES),
        ("scope_guard", MINDBOARD_SCOPE_GUARDS),
    )
    for key, allowed in enum_specs:
        if key == "session_id_policy" and sid_is_preset_alias:
            continue
        if key in raw and raw[key] is not None:
            cand = str(raw[key]).strip().lower()
            if cand in allowed:
                out[key] = cand
            elif strict:
                raise ValueError(f"非法的 {key} 取值 `{raw[key]}`（可选值：{', '.join(allowed)}）。")

    if "new_session_permission" in raw and raw["new_session_permission"] is not None:
        raw_nsp = raw["new_session_permission"]
        if isinstance(raw_nsp, bool):
            if strict:
                raise ValueError(
                    f"非法的 new_session_permission 取值 `{raw_nsp}`（可选值：{', '.join(MINDBOARD_NEW_SESSION_PERMISSIONS)}）。"
                )
        else:
            cand_nsp = str(raw_nsp).strip().lower()
            if cand_nsp in MINDBOARD_NEW_SESSION_PERMISSIONS:
                out["new_session_permission"] = cand_nsp
            elif strict:
                raise ValueError(
                    f"非法的 new_session_permission 取值 `{raw_nsp}`（可选值：{', '.join(MINDBOARD_NEW_SESSION_PERMISSIONS)}）。"
                )

    if "preset_only" in raw and raw["preset_only"] is not None:
        preset_flag = parse_bool_flag(raw["preset_only"], default=False)
        if preset_flag:
            out["new_session_permission"] = "deny"
            if ("session_id_policy" not in raw or raw["session_id_policy"] is None) and out.get("session_id_policy") in ("auto", "nudge"):
                out["session_id_policy"] = "strict"
        elif (
            ("new_session_permission" not in raw or raw["new_session_permission"] is None)
            and not sid_is_preset_alias
            and out.get("new_session_permission") == "deny"
        ):
            out["new_session_permission"] = "inherit"

    if "max_piggyback_chars" in raw and raw["max_piggyback_chars"] is not None:
        raw_chars = raw["max_piggyback_chars"]
        if isinstance(raw_chars, bool):
            if strict:
                raise ValueError("max_piggyback_chars 必须是 256..32000 之间的整数。")
        else:
            try:
                parsed_chars = int(raw_chars)
            except (TypeError, ValueError) as exc:
                if strict:
                    raise ValueError("max_piggyback_chars 必须是 256..32000 之间的整数。") from exc
                parsed_chars = int(out["max_piggyback_chars"])
            if strict and (
                parsed_chars < MINDBOARD_MIN_PIGGYBACK_CHARS
                or parsed_chars > MINDBOARD_MAX_PIGGYBACK_CHARS
            ):
                raise ValueError(
                    f"max_piggyback_chars 必须在 {MINDBOARD_MIN_PIGGYBACK_CHARS}..{MINDBOARD_MAX_PIGGYBACK_CHARS} 之间。"
                )
            out["max_piggyback_chars"] = max(
                MINDBOARD_MIN_PIGGYBACK_CHARS,
                min(MINDBOARD_MAX_PIGGYBACK_CHARS, parsed_chars),
            )

    if "readonly_allow_post" in raw and raw["readonly_allow_post"] is not None:
        raw_ro = raw["readonly_allow_post"]
        if strict:
            if isinstance(raw_ro, bool):
                out["readonly_allow_post"] = raw_ro
            elif isinstance(raw_ro, int) and raw_ro in (0, 1):
                out["readonly_allow_post"] = bool(raw_ro)
            elif isinstance(raw_ro, str) and raw_ro.strip().lower() in (
                "true",
                "false",
                "1",
                "0",
                "yes",
                "no",
                "on",
                "off",
            ):
                out["readonly_allow_post"] = parse_bool_flag(raw_ro, default=True)
            else:
                raise ValueError("readonly_allow_post 必须是布尔值。")
        else:
            out["readonly_allow_post"] = parse_bool_flag(raw_ro, default=True)

    if apply_collab_linkage and "mode" in raw and out["mode"] == "collab" and prev_mode != "collab":
        if "session_id_policy" not in raw and out["session_id_policy"] == "auto":
            out["session_id_policy"] = "nudge"
        if "instructions_mode" not in raw and out["instructions_mode"] == "off":
            out["instructions_mode"] = "on_demand"

    return out


def _policy_has_native_mindboard_support(policy: Any) -> bool:
    if callable(getattr(policy, "update_mindboard_policy", None)):
        return True
    try:
        return "mindboard_policy" in inspect.signature(policy.persist_changes).parameters
    except Exception:
        return False


def _get_effective_mindboard_policy(
    policy: LiveRuntimePolicy,
    extra_cfg: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    studio_ov = getattr(policy, "_studio_mb_override", None)
    if isinstance(studio_ov, Mapping):
        return _normalize_mindboard_policy(studio_ov, strict=False)

    if not _policy_has_native_mindboard_support(policy):
        cfg_p = getattr(policy, "cfg_path", None)
        if cfg_p is None and getattr(policy, "state_root", None) is not None:
            cfg_p = resolve_service_cfg_path(policy.state_root, policy.eff_prefix)
        if cfg_p is not None:
            try:
                p_obj = Path(cfg_p)
                if p_obj.is_file():
                    st = p_obj.stat()
                    cur_sig = f"{st.st_mtime_ns}:{st.st_size}"
                    if cur_sig != getattr(policy, "_studio_mb_cfg_sig", None):
                        src_doc = extra_cfg if isinstance(extra_cfg, Mapping) else _read_saved_extra_cfg(policy)
                        disk_mb = src_doc.get("mindboard_policy") if isinstance(src_doc, Mapping) else None
                        if isinstance(disk_mb, Mapping):
                            setattr(
                                policy,
                                "mindboard_policy",
                                _normalize_mindboard_policy(disk_mb, strict=False),
                            )
                        setattr(policy, "_studio_mb_cfg_sig", cur_sig)
            except Exception:
                pass

    src_disk = extra_cfg if isinstance(extra_cfg, Mapping) else _read_saved_extra_cfg(policy)
    disk_mb_doc = src_disk.get("mindboard_policy") if isinstance(src_disk, Mapping) else None
    raw_pol = getattr(policy, "mindboard_policy", None)
    if isinstance(raw_pol, Mapping):
        merged_pol = dict(raw_pol)
        if isinstance(disk_mb_doc, Mapping):
            core_sids = tuple(getattr(_core_cfg, "MINDBOARD_SESSION_ID_POLICIES", ()))
            if "required_fast" not in core_sids and str(disk_mb_doc.get("session_id_policy") or "").strip().lower() == "required_fast":
                merged_pol["session_id_policy"] = "required_fast"
            if not _CORE_HAS_NEW_SESS_PERM and "new_session_permission" in disk_mb_doc:
                merged_pol["new_session_permission"] = disk_mb_doc["new_session_permission"]
        return _normalize_mindboard_policy(merged_pol, strict=False)
    if isinstance(disk_mb_doc, Mapping):
        return _normalize_mindboard_policy(disk_mb_doc, strict=False)
    return dict(DEFAULT_MINDBOARD_POLICY)


def _save_mindboard_policy(policy: LiveRuntimePolicy, patch_doc: Mapping[str, Any]) -> Dict[str, Any]:
    cur_mb = _get_effective_mindboard_policy(policy)
    next_mb = _normalize_mindboard_policy(
        patch_doc,
        base=cur_mb,
        strict=True,
        apply_collab_linkage=True,
    )
    core_sids = tuple(getattr(_core_cfg, "MINDBOARD_SESSION_ID_POLICIES", ()))
    needs_compat_override = (
        (next_mb.get("session_id_policy") == "required_fast" and "required_fast" not in core_sids)
        or ("new_session_permission" in next_mb and not _CORE_HAS_NEW_SESS_PERM)
    )

    if needs_compat_override:
        core_safe_mb = {k: v for k, v in next_mb.items() if k != "new_session_permission"}
        if core_safe_mb.get("session_id_policy") == "required_fast" and "required_fast" not in core_sids:
            core_safe_mb["session_id_policy"] = "strict"
        setattr(policy, "_studio_mb_override", dict(next_mb))
        try:
            upd_fn_c = getattr(policy, "update_mindboard_policy", None)
            if callable(upd_fn_c):
                upd_fn_c(dict(core_safe_mb))
            policy.persist_changes(extra_patch={"mindboard_policy": dict(next_mb)})
        except BaseException:
            setattr(policy, "_studio_mb_override", None)
            raise
        return dict(next_mb)

    setattr(policy, "_studio_mb_override", None)
    upd_fn = getattr(policy, "update_mindboard_policy", None)
    if callable(upd_fn):
        try:
            upd_fn(dict(next_mb))
        except TypeError:
            upd_fn(**next_mb)
        return _get_effective_mindboard_policy(policy)

    try:
        has_kw = "mindboard_policy" in inspect.signature(policy.persist_changes).parameters
    except Exception:
        has_kw = False

    if has_kw:
        policy.persist_changes(mindboard_policy=dict(next_mb))  # type: ignore[call-arg]
        return _get_effective_mindboard_policy(policy)

    if policy.cfg_path is None and getattr(policy, "state_root", None) is not None:
        policy.cfg_path = resolve_service_cfg_path(policy.state_root, policy.eff_prefix)

    setattr(policy, "mindboard_policy", dict(next_mb))
    try:
        policy.persist_changes(extra_patch={"mindboard_policy": dict(next_mb)})
    except BaseException:
        setattr(policy, "mindboard_policy", dict(cur_mb))
        raise

    if policy.cfg_path is not None and Path(policy.cfg_path).is_file():
        with contextlib.suppress(OSError):
            st = Path(policy.cfg_path).stat()
            setattr(policy, "_studio_mb_cfg_sig", f"{st.st_mtime_ns}:{st.st_size}")
    return dict(next_mb)


def _format_mindboard_policy_toast(
    patch_doc: Mapping[str, Any],
    saved_mb: Mapping[str, Any],
    prev_mb: Optional[Mapping[str, Any]] = None,
) -> str:
    if prev_mb is not None and "session_id_policy" in patch_doc:
        forced_vals = {"required_fast", "strict"}
        prev_forced = str(prev_mb.get("session_id_policy") or "auto").strip().lower() in forced_vals
        next_forced = str(saved_mb.get("session_id_policy") or "auto").strip().lower() in forced_vals
        if prev_forced != next_forced:
            return "已更新会话 ID 策略；若连接器已绑定，建议在 Gemini / ChatGPT 连接器页点一次刷新/同步工具使必填参数立即生效"
    if set(patch_doc.keys()) <= {"mode", "session_id_policy", "instructions_mode"} and "mode" in patch_doc:
        m = str(saved_mb.get("mode") or "solo")
        if m == "off":
            return "思考工作台已切换为：关闭（纯净模式）"
        if m == "collab":
            return "思考工作台已切换为：多会话协同"
        return "思考工作台已切换为：单人慢思考（默认）"
    return "思考工作台与跨会话协同策略已更新"


def _call_mb_flexible(fn: Callable[..., Any], *pos_args: Any, **kw_args: Any) -> Any:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*pos_args, **kw_args)
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(*pos_args, **kw_args)
    filtered = {k: v for k, v in kw_args.items() if k in params}
    return fn(*pos_args, **filtered)


def _call_mb_with_db_path(fn: Callable[..., Any], db_path: Any, **kw_args: Any) -> Any:
    try:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
        has_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        if has_var_pos or (
            params
            and params[0].kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ):
            eff_kw = kw_args if has_var_kw else {k: v for k, v in kw_args.items() if k in sig.parameters}
            return fn(db_path, **eff_kw)
        kw_with_db = {"db_path": db_path, **kw_args}
        eff_kw = kw_with_db if has_var_kw else {k: v for k, v in kw_with_db.items() if k in sig.parameters}
        return fn(**eff_kw)
    except (TypeError, ValueError):
        return fn(db_path, **kw_args)


def _resolve_mindboard_scope_key(policy: LiveRuntimePolicy, mb_pol: Mapping[str, Any]) -> str:
    iso = str(mb_pol.get("isolation") or "per_workspace")
    if iso == "global":
        return "global"
    ws = str(getattr(policy, "primary_workspace", "") or "")
    return f"ws:{os.path.normcase(ws)}"


def _resolve_mindboard_db_for_studio(
    mb_mod: Any,
    policy: LiveRuntimePolicy,
    mb_pol: Mapping[str, Any],
) -> Any:
    res_fn = getattr(mb_mod, "resolve_mindboard_db_path", None)
    ws_root = getattr(policy, "primary_workspace", None)
    iso = str(mb_pol.get("isolation") or "per_workspace")
    if callable(res_fn):
        return _call_mb_flexible(
            res_fn,
            state_root=policy.state_root,
            workspace_root=ws_root,
            isolation=iso,
        )
    base_dir = Path(policy.state_root) / "mindboard"
    if iso == "global" or ws_root is None:
        return base_dir / "global.sqlite3"
    ws_hash = hashlib.sha256(os.path.normcase(str(ws_root)).encode("utf-8")).hexdigest()[:16]
    return base_dir / f"ws_{ws_hash}.sqlite3"


def _merge_session_security_into_overview_sessions(
    policy: LiveRuntimePolicy,
    base_sessions: Sequence[Mapping[str, Any]],
    *,
    cap_s: int = 30,
    isolation: str = "per_workspace",
) -> List[Dict[str, Any]]:
    sec_list = compat_list_session_security_profiles(
        policy.state_root,
        guard=policy.guard,
        isolation=isolation,
        workspace_root=getattr(policy, "primary_workspace", None),
    )
    sec_by_id: Dict[str, Dict[str, Any]] = {
        str(p.get("session_id") or "").strip(): dict(p)
        for p in sec_list
        if isinstance(p, Mapping) and str(p.get("session_id") or "").strip()
    }
    merged_out: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()

    for raw_s in base_sessions:
        s_doc = dict(raw_s)
        sid = str(s_doc.get("session_id") or s_doc.get("id") or s_doc.get("caller") or "").strip()
        if sid:
            seen_ids.add(sid)
        prof = sec_by_id.get(sid) or {}
        s_doc["issued_by"] = str(prof.get("issued_by") or s_doc.get("issued_by") or "mindboard")
        s_doc["custom_label"] = str(prof.get("custom_label") if prof.get("custom_label") is not None else (s_doc.get("custom_label") or ""))
        s_doc["default_cwd"] = str(prof.get("default_cwd") if prof.get("default_cwd") is not None else (s_doc.get("default_cwd") or ""))
        s_doc["locked_roots"] = list(prof.get("locked_roots") if prof.get("locked_roots") is not None else (s_doc.get("locked_roots") or []))
        s_doc["lock_mode"] = str(prof.get("lock_mode") or s_doc.get("lock_mode") or "unlocked")
        s_doc["max_tier"] = str(prof.get("max_tier") or s_doc.get("max_tier") or "inherit")
        s_doc["allow_native_shell"] = bool(
            prof["allow_native_shell"]
            if "allow_native_shell" in prof
            else s_doc.get("allow_native_shell", True)
        )
        s_doc["last_tool"] = str(prof.get("last_tool") or s_doc.get("last_tool") or "")
        s_doc["last_target_path"] = str(prof.get("last_target_path") or s_doc.get("last_target_path") or "")
        if prof.get("updated_at") and float(prof.get("updated_at") or 0.0) > float(s_doc.get("updated_at") or 0.0):
            s_doc["updated_at"] = prof["updated_at"]
        merged_out.append(s_doc)

    for sid, prof in sec_by_id.items():
        if sid in seen_ids:
            continue
        issued = str(prof.get("issued_by") or "server_minted")
        lbl = str(prof.get("custom_label") or "").strip()
        roots = list(prof.get("locked_roots") or [])
        def_cwd = str(prof.get("default_cwd") or (roots[0] if roots else "") or "")
        merged_out.append(
            {
                "session_id": sid,
                "title": lbl or ("人工预锁会话" if issued == "human_preset" else "已领号会话"),
                "initial_scope": def_cwd,
                "current_scope": def_cwd,
                "status": "active",
                "open_questions_count": 0,
                "issued_by": issued,
                "custom_label": lbl,
                "default_cwd": def_cwd,
                "locked_roots": roots,
                "lock_mode": str(prof.get("lock_mode") or "unlocked"),
                "max_tier": str(prof.get("max_tier") or "inherit"),
                "allow_native_shell": bool(prof.get("allow_native_shell", True)),
                "last_tool": str(prof.get("last_tool") or ""),
                "last_target_path": str(prof.get("last_target_path") or ""),
                "created_at": prof.get("created_at") or round(time.time(), 3),
                "updated_at": prof.get("updated_at") or round(time.time(), 3),
            }
        )

    merged_out.sort(key=lambda d: float(d.get("updated_at") or d.get("created_at") or 0.0), reverse=True)
    return merged_out[:cap_s]


def _collect_mindboard_overview(
    policy: LiveRuntimePolicy,
    mb_pol: Mapping[str, Any],
    *,
    fallback_store: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None,
    max_sessions: int = 30,
    max_messages: int = 30,
) -> Dict[str, Any]:
    cap_s = max(1, min(100, int(max_sessions or 30)))
    cap_m = max(1, min(100, int(max_messages or 30)))
    ws_roots_strs = [str(p) for p in getattr(policy, "workspace_roots", ()) or ()]
    mb_mod = _resolve_mindboard_module()
    if mb_mod is not None:
        exp_fn = getattr(mb_mod, "export_mindboard_snapshot", None)
        if callable(exp_fn):
            db_path = _resolve_mindboard_db_for_studio(mb_mod, policy, mb_pol)
            raw_snap = _call_mb_with_db_path(
                exp_fn,
                db_path,
                max_sessions=cap_s,
                max_messages=cap_m,
            )
            if isinstance(raw_snap, Mapping):
                sessions_list = _merge_session_security_into_overview_sessions(
                    policy,
                    list(raw_snap.get("sessions") or []),
                    cap_s=cap_s,
                    isolation=str(mb_pol.get("isolation") or "per_workspace"),
                )
                raw_msgs = (
                    raw_snap.get("messages")
                    if raw_snap.get("messages") is not None
                    else raw_snap.get("public_posts")
                )
                messages_list = list(raw_msgs or [])[:cap_m]
                public_posts_list = (
                    list(raw_snap.get("public_posts") or [])[:cap_m]
                    if raw_snap.get("public_posts") is not None
                    else list(messages_list)
                )
                return {
                    **dict(raw_snap),
                    "ok": True,
                    "backend_available": True,
                    "isolation": str(mb_pol.get("isolation") or "per_workspace"),
                    "mindboard_policy": dict(mb_pol),
                    "workspace_roots": ws_roots_strs,
                    "sessions": sessions_list,
                    "messages": messages_list,
                    "public_posts": public_posts_list,
                }

    scope_key = _resolve_mindboard_scope_key(policy, mb_pol)
    slot = (fallback_store or {}).get(scope_key) or {}
    fb_sessions = _merge_session_security_into_overview_sessions(
        policy,
        list(slot.get("sessions") or []),
        cap_s=cap_s,
        isolation=str(mb_pol.get("isolation") or "per_workspace"),
    )
    fb_messages = list(slot.get("messages") or [])[:cap_m]
    return {
        "ok": True,
        "backend_available": False,
        "isolation": str(mb_pol.get("isolation") or "per_workspace"),
        "mindboard_policy": dict(mb_pol),
        "workspace_roots": ws_roots_strs,
        "sessions": fb_sessions,
        "messages": fb_messages,
        "public_posts": list(fb_messages),
    }


def _post_mindboard_human_annotation(
    policy: LiveRuntimePolicy,
    mb_pol: Mapping[str, Any],
    *,
    target_id: str,
    content: str,
    unlock_scope: bool = False,
    fallback_store: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None,
) -> Dict[str, Any]:
    mb_mod = _resolve_mindboard_module()
    if mb_mod is not None:
        db_path = _resolve_mindboard_db_for_studio(mb_mod, policy, mb_pol)
        post_fn = getattr(mb_mod, "post_human_annotation", None)
        if callable(post_fn):
            res = _call_mb_with_db_path(
                post_fn,
                db_path,
                target_id=target_id,
                session_id=target_id,
                content=content,
                unlock_scope=bool(unlock_scope),
            )
            return dict(res) if isinstance(res, Mapping) else {"ok": True, "result": res}

        bb_fn = getattr(mb_mod, "run_blackboard", None)
        if callable(bb_fn):
            bb_res = _call_mb_flexible(
                bb_fn,
                action="post_board",
                session_id="human",
                to_ids=[target_id],
                content=content,
                db_path=db_path,
            )
            think_res: Any = None
            think_fn = getattr(mb_mod, "run_think", None)
            if bool(unlock_scope) and callable(think_fn):
                think_res = _call_mb_flexible(
                    think_fn,
                    session_id=target_id,
                    thought=f"[Human Scope Unlock] {content}",
                    unlock_scope=True,
                    by_human=True,
                    db_path=db_path,
                )
            out_doc: Dict[str, Any] = {"ok": True, "target_id": target_id, "unlock_scope": bool(unlock_scope)}
            if isinstance(bb_res, Mapping):
                out_doc["blackboard"] = dict(bb_res)
            if isinstance(think_res, Mapping):
                out_doc["think"] = dict(think_res)
            return out_doc

    now_ts = round(time.time(), 3)
    entry = {
        "id": f"human-{int(now_ts * 1000)}",
        "from_id": "human",
        "session_id": "human",
        "to_ids": [target_id],
        "target_id": target_id,
        "kind": "human_annotation",
        "content": content,
        "unlock_scope": bool(unlock_scope),
        "created_at": now_ts,
    }
    if fallback_store is not None:
        scope_key = _resolve_mindboard_scope_key(policy, mb_pol)
        slot = fallback_store.setdefault(scope_key, {"sessions": [], "messages": []})
        slot["messages"] = [entry, *slot.get("messages", [])][:50]
        existing_sessions = list(slot.get("sessions") or [])
        matched = False
        for s in existing_sessions:
            if str(s.get("session_id") or "") == target_id:
                matched = True
                s["updated_at"] = now_ts
                if unlock_scope:
                    s["scope_unlocked"] = True
                    s["scope_locked"] = False
                break
        if not matched:
            existing_sessions.insert(
                0,
                {
                    "session_id": target_id,
                    "title": "",
                    "initial_scope": "",
                    "current_scope": "",
                    "status": "active",
                    "open_questions_count": 0,
                    "scope_unlocked": bool(unlock_scope),
                    "updated_at": now_ts,
                },
            )
        slot["sessions"] = existing_sessions[:30]
    return entry


def _detect_python_candidates(policy: LiveRuntimePolicy) -> List[Dict[str, str]]:
    seen: set[str] = set()
    out: List[Dict[str, str]] = []

    def _add(p_str: str, label: str) -> None:
        s = (p_str or "").strip()
        if not s:
            return
        p = Path(s)
        if not p.is_file():
            return
        nk = os.path.normcase(str(p.resolve()))
        if nk in seen:
            return
        seen.add(nk)
        out.append({"path": str(p.resolve()), "label": label})

    cur_saved = str(getattr(policy, "python_path", "") or _read_saved_extra_cfg(policy).get("python_path") or "").strip()
    if cur_saved:
        _add(cur_saved, "当前已配置的解释器")

    for ws in policy.workspace_roots:
        for sub in (".venv", "venv", ".conda"):
            cand = (ws / sub / "Scripts" / "python.exe") if sys.platform == "win32" else (ws / sub / "bin" / "python")
            _add(str(cand), f"项目虚拟环境 ({ws.name}/{sub})")

    home = Path.home()
    if sys.platform == "win32":
        prog_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        for conda_p, lbl in (
            (home / "miniconda3" / "python.exe", "Miniconda 基础环境"),
            (home / "anaconda3" / "python.exe", "Anaconda 基础环境"),
            (prog_data / "miniconda3" / "python.exe", "Miniconda 系统环境"),
            (prog_data / "anaconda3" / "python.exe", "Anaconda 系统环境"),
        ):
            _add(str(conda_p), lbl)
    else:
        for conda_p, lbl in (
            (home / "miniconda3" / "bin" / "python3", "Miniconda 基础环境"),
            (home / "anaconda3" / "bin" / "python3", "Anaconda 基础环境"),
        ):
            _add(str(conda_p), lbl)

    found_sys = find_suitable_python()
    if found_sys:
        ver_s = ".".join(str(x) for x in found_sys[1])
        _add(found_sys[0], f"系统 Python {ver_s}")

    return out[:12]


_SCOPE_LABELS_ZH: Dict[str, str] = {
    "workspace": "项目工作区 (.agents/skills)",
    "workspace_claude": "项目工作区 (.claude/skills)",
    "project": "项目工作区",
    "managed": "受管技能库",
    "cosmos_skills_store": "历史技能库 (只读)",
    "universal_agents": "通用 Agents 目录",
    "cc_switch": "CC-Switch 技能库 (只读)",
    "claude_code": "Claude Code",
    "cursor": "Cursor",
    "windsurf": "Windsurf",
    "codex": "Codex",
    "gemini_cli": "Gemini CLI",
    "antigravity_global": "Antigravity 全局",
    "hermes": "Hermes",
    "hermes_appdata": "Hermes AppData",
    "hermes_posix": "Hermes",
    "opencode": "OpenCode",
    "grok": "Grok",
    "kimi_code": "Kimi Code",
    "copilot": "GitHub Copilot",
    "antigravity_builtin": "内置技能 (只读)",
}


def _scope_label_zh(scope: str) -> str:
    s = (scope or "").strip()
    if s in _SCOPE_LABELS_ZH:
        return _SCOPE_LABELS_ZH[s]
    if s.startswith("plugin:"):
        return f"插件技能 ({s.split(':', 1)[1]})"
    return s or "本地目录"


def _active_policy_prefixes(pol: Any) -> Tuple[str, ...]:
    out: List[str] = []
    for cand in (getattr(pol, "eff_prefix", ""), getattr(pol, "tool_prefix", "")):
        c = str(cand or "").strip()
        if c and c not in out:
            out.append(c)
    return tuple(out) or ("pc",)


def _scan_local_skills(
    policy_or_roots: Any,
    *,
    skills_service: Optional[SkillsMcpService] = None,
    policy: Optional[Any] = None,
) -> Dict[str, Any]:
    """Scan local skills via native `SkillsMcpService` across workspaces, managed store, and local host roots."""
    svc = skills_service
    if svc is None:
        if hasattr(policy_or_roots, "tier_key") and hasattr(policy_or_roots, "workspace_roots"):
            svc = SkillsMcpService(policy_or_roots)
        else:
            from cosmos_mcp.capabilities.skills import SkillsConfig

            eff_pol_ref = policy if policy is not None else policy_or_roots
            ws_in = (
                list(getattr(policy_or_roots, "workspace_roots", ()) or ())
                if hasattr(policy_or_roots, "workspace_roots")
                else list(policy_or_roots or ())
            )
            svc = SkillsMcpService(
                SkillsConfig(
                    workspace_roots=ws_in,
                    auto_discover_host_roots=bool(getattr(eff_pol_ref, "scan_host_global_skills", False)),
                )
            )

    cfg = svc.config
    scan_roots = cfg.ordered_scan_roots()
    checked_dirs = [str(rp) for _, rp in scan_roots]
    if str(cfg.managed_skills_store()) not in checked_dirs:
        checked_dirs.insert(0, str(cfg.managed_skills_store()))
    existing_dirs = [d for d in checked_dirs if Path(d).is_dir()]

    list_res = svc.handle_skill_manage(action="list", limit=200)
    raw_items = list(list_res.get("skills") or [])
    items_out: List[Dict[str, Any]] = []
    for it in raw_items:
        sc = str(it.get("source_scope") or "")
        items_out.append(
            {
                **it,
                "scope_label": _scope_label_zh(sc),
                "source_dir": str(it.get("source_root") or it.get("skill_dir") or ""),
            }
        )
    total_all = int(list_res.get("total", len(items_out)))
    return {
        "count": total_all,
        "total_all_count": total_all,
        "matched_count": total_all,
        "is_filtered": False,
        "enabled_count": int(list_res.get("enabled_count", sum(1 for x in items_out if x.get("enabled") is not False))),
        "disabled_count": int(list_res.get("disabled_count", sum(1 for x in items_out if x.get("enabled") is False))),
        "managed_store": str(cfg.managed_skills_store()),
        "checked_dirs": checked_dirs,
        "existing_dirs": existing_dirs,
        "items": items_out[:200],
    }


_TOOL_TITLE_ZH_MAP: Dict[str, str] = {
    **{item["base"]: item["title_zh"] for item in CORE_12_TOOLS_CATALOG},
    "manage_files": "修改撤回与安全回收箱",
    "browser_use": "受管浏览器操作",
    "cua_window": "桌面窗口操控",
    "workspace_memory": "工作区共享备忘录",
    "skill_hub": "本地与在线技能检索",
    "skill_manage": "技能创建安装与管理",
}


def _scrub_ui_internal_jargon(text: str) -> str:
    if not text:
        return ""
    out = _norm_tier_label_zh(text)
    for k, v in SAFETY_MODE_LABELS_ZH.items():
        out = out.replace(k, v)
    for raw_k, clean_v in (
        ("cua_window", "desktop_window"),
        ("toolset_profile", "工具配置"),
        ("annotation_mode", "弹窗模式"),
        ("workspace_roots", "开放目录"),
    ):
        out = out.replace(raw_k, clean_v)
    return out


def _format_epoch_local(epoch_ts: Any, *, with_seconds: bool = False) -> str:
    try:
        val = float(epoch_ts)
        if val <= 0:
            return "-"
        if val > 1e14:
            val = val / 1_000_000.0
        elif val > 1e11:
            val = val / 1000.0
        fmt = "%Y-%m-%d %H:%M:%S" if with_seconds else "%Y-%m-%d %H:%M"
        return datetime.fromtimestamp(val).strftime(fmt)
    except Exception:
        return "-"


def _session_tier_scope_label_zh(
    *,
    is_ro: bool,
    is_temp: bool,
    scopes: Sequence[Any],
    raw_scope_label: str,
    tier_key: str,
) -> str:
    sc_tokens = {str(s or "").strip().lower() for s in (scopes or ()) if str(s or "").strip()}
    if is_ro or ("readonly" in sc_tokens) or ("mcp:readonly" in sc_tokens) or ("read_only" in sc_tokens):
        base = "仅只读权限"
    elif ("edit_only" in sc_tokens) or ("mcp:edit_only" in sc_tokens):
        base = "仅改文件（禁跑命令）"
    elif ("full_power" in sc_tokens) or ("mcp:full_power" in sc_tokens):
        base = "全盘顺畅开发（不限目录）"
    elif raw_scope_label and raw_scope_label not in ("工作区标准权限", "读写与执行权限", "标准权限"):
        base = _norm_tier_label_zh(_scrub_ui_internal_jargon(raw_scope_label))
    else:
        tk = (tier_key or "tier3_workspace_dev").strip()
        if tk == "tier1_readonly":
            base = "仅只读权限"
        elif tk == "tier2_workspace_edit":
            base = "仅改文件（禁跑命令）"
        elif tk == "tier4_full_power":
            base = "全盘顺畅开发（不限目录）"
        else:
            base = "工作区内顺畅开发"
    if is_temp and "临时" not in base:
        return f"{base} · 临时会话"
    return base


def _format_authorized_sessions_for_ui(
    raw_sessions: Sequence[Dict[str, Any]],
    *,
    tier_key: str = "tier3_workspace_dev",
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for sess in raw_sessions or ():
        if not isinstance(sess, dict):
            continue
        cid = str(sess.get("client_id") or "").strip()
        if not cid:
            continue
        plat = str(sess.get("platform") or "Custom MCP Client").strip()
        cname = str(sess.get("client_name") or cid).strip()
        scopes_list = list(sess.get("scopes") or [])
        sc_low = {str(s or "").strip().lower() for s in scopes_list}
        is_ro = bool(sess.get("readonly") or ("readonly" in sc_low) or ("mcp:readonly" in sc_low))
        is_temp = bool(sess.get("temporary_session"))
        scope_lbl = _session_tier_scope_label_zh(
            is_ro=is_ro,
            is_temp=is_temp,
            scopes=scopes_list,
            raw_scope_label=str(sess.get("scope_label") or "").strip(),
            tier_key=tier_key,
        )
        latest_exp = float(sess.get("latest_expiry") or 0.0)
        earliest_exp = float(sess.get("earliest_expiry") or 0.0)
        raw_kind = str(sess.get("token_kind") or "").strip().lower()
        cid_low = cid.lower()
        if raw_kind in ("pat", "personal_access_token") or cid_low.startswith("pat_") or ("专用密钥" in plat):
            norm_token_kind = "pat"
        elif raw_kind == "chatgpt_oneclick" or cid_low.startswith("oc_"):
            norm_token_kind = "chatgpt_oneclick"
        else:
            norm_token_kind = raw_kind or "oauth"
        out.append(
            {
                "client_id": cid,
                "client_name": _scrub_ui_internal_jargon(cname),
                "platform": _scrub_ui_internal_jargon(plat),
                "token_kind": norm_token_kind,
                "readonly": is_ro,
                "temporary_session": is_temp,
                "scope_label": _scrub_ui_internal_jargon(scope_lbl),
                "scopes": scopes_list,
                "active_access_count": int(sess.get("active_access_count") or 0),
                "active_refresh_count": int(sess.get("active_refresh_count") or 0),
                "earliest_expiry": earliest_exp,
                "latest_expiry": latest_exp,
                "expires_at_text": _format_epoch_local(latest_exp, with_seconds=False),
            }
        )
    return out


def _count_pat_sessions(ui_sessions: Sequence[Mapping[str, Any]]) -> int:
    return sum(1 for s in (ui_sessions or ()) if str(s.get("token_kind") or "").strip().lower() == "pat")


def _resolve_policy_env_locks(policy: LiveRuntimePolicy) -> Dict[str, Dict[str, str]]:
    if hasattr(policy, "get_env_locks"):
        raw = policy.get_env_locks()
        if isinstance(raw, dict):
            return {
                str(k): {
                    "env_var": str(v.get("env_var") or "").strip(),
                    "reason": str(v.get("reason") or "由启动环境变量锁定").strip(),
                }
                for k, v in raw.items()
                if isinstance(v, Mapping) and str(v.get("env_var") or "").strip()
            }
    return {}


def _compute_studio_state_revision(
    *,
    policy: LiveRuntimePolicy,
    provider: Any,
    ui_sessions: Sequence[Mapping[str, Any]],
    pat_count: int,
    env_locks: Mapping[str, Any],
    gw_view: Mapping[str, Any],
    consent_pair_code: str,
    endpoint_secret_enabled: bool,
) -> str:
    pol_rev = int(getattr(policy, "policy_revision", 0) or 0)
    pol_upd = str(getattr(policy, "policy_updated_at", "") or "")
    cfg_sig = ""
    cfg_p = getattr(policy, "cfg_path", None)
    if cfg_p is not None:
        try:
            st = Path(cfg_p).stat()
            cfg_sig = f"{st.st_mtime_ns}:{st.st_size}"
        except OSError:
            cfg_sig = "missing"

    gw_slots_sig: Dict[str, Any] = {}
    raw_gws = gw_view.get("gateways") if isinstance(gw_view, Mapping) else None
    if isinstance(raw_gws, Mapping):
        for gid in sorted(raw_gws.keys()):
            slot = raw_gws.get(gid)
            if isinstance(slot, Mapping):
                gw_slots_sig[str(gid)] = {
                    "enabled": bool(slot.get("enabled")),
                    "public_https_ready": bool(slot.get("public_https_ready")),
                    "status": str(slot.get("status") or ""),
                    "submode": str(slot.get("submode") or ""),
                    "effective_mode": str(slot.get("effective_mode") or ""),
                    "public_url": str(slot.get("public_url") or ""),
                    "configured_url": str(slot.get("configured_url") or ""),
                    "mcp_url": str(slot.get("mcp_url") or ""),
                    "last_error": str(slot.get("last_error") or ""),
                    "instant_policy": str(slot.get("instant_policy") or ""),
                    "trycloudflare_backup": bool(slot.get("trycloudflare_backup")),
                    "subchannels": dict(slot.get("subchannels")) if isinstance(slot.get("subchannels"), Mapping) else {},
                }

    sess_sig = [
        (
            str(s.get("client_id") or ""),
            str(s.get("token_kind") or ""),
            int(s.get("active_access_count") or 0),
            int(s.get("active_refresh_count") or 0),
            bool(s.get("readonly")),
            bool(s.get("temporary_session")),
            round(float(s.get("latest_expiry") or 0.0), 1),
        )
        for s in (ui_sessions or ())
    ]
    pair_nonce = int(getattr(provider, "_pair_code_nonce", 0) or 0) if provider is not None else 0
    pw_hash_sig = str(getattr(provider, "password_hash", "") or "")[:16] if provider is not None else ""

    fingerprint_payload = {
        "policy_revision": pol_rev,
        "policy_updated_at": pol_upd,
        "cfg_sig": cfg_sig,
        "tier_key": str(policy.tier_key),
        "toolset_profile": str(policy.toolset_profile),
        "enabled_packs": list(policy.enabled_packs),
        "workspace_roots": [str(p) for p in policy.workspace_roots],
        "readonly_workspace_roots": [str(p) for p in getattr(policy, "readonly_workspace_roots", ())],
        "keep_awake": bool(policy.keep_awake),
        "approval_popups": bool(policy.approval_popups),
        "annotation_mode": str(getattr(policy, "annotation_mode", "") or ""),
        "tool_prefix": str(getattr(policy, "tool_prefix", policy.eff_prefix) or policy.eff_prefix),
        "tray_enabled": bool(getattr(policy, "tray_enabled", True)),
        "scan_host_global_skills": bool(getattr(policy, "scan_host_global_skills", False)),
        "redact_project_secrets": bool(getattr(policy, "redact_project_secrets", False)),
        "project_rules_mode": str(getattr(policy, "project_rules_mode", DEFAULT_PROJECT_RULES_MODE) or DEFAULT_PROJECT_RULES_MODE),
        "auto_inject_project_rules": bool(getattr(policy, "auto_inject_project_rules", False)),
        "mindboard_policy": _get_effective_mindboard_policy(policy),
        "allow_loopback_dev": bool(getattr(policy, "allow_loopback_dev", True)),
        "protect_dotenv_files": bool(getattr(policy, "protect_dotenv_files", False)),
        "protect_host_credentials": bool(getattr(policy, "protect_host_credentials", True)),
        "block_destructive_commands": bool(getattr(policy, "block_destructive_commands", True)),
        "enable_sandbox_hook": bool(getattr(policy, "enable_sandbox_hook", False)),
        "python_path": str(getattr(policy, "python_path", "") or ""),
        "env_locks": dict(env_locks),
        "sessions": sess_sig,
        "pat_count": int(pat_count),
        "consent_pair_code": str(consent_pair_code or ""),
        "pair_nonce": pair_nonce,
        "pw_sig": pw_hash_sig,
        "endpoint_secret_enabled": bool(endpoint_secret_enabled),
        "selected_gateway": str(gw_view.get("selected_gateway") or ""),
        "user_selected_gateway": str(gw_view.get("user_selected_gateway") or ""),
        "display_gateway_id": str(gw_view.get("display_gateway_id") or ""),
        "enabled_gateway_ids": list(gw_view.get("enabled_gateway_ids") or []),
        "ready_gateway_ids": list(gw_view.get("ready_gateway_ids") or []),
        "tunnel_mode": str(gw_view.get("tunnel_mode") or ""),
        "effective_tunnel_mode": str(gw_view.get("effective_tunnel_mode") or ""),
        "public_https_ready": bool(gw_view.get("public_https_ready")),
        "public_url": str(gw_view.get("public_url") or ""),
        "mcp_url": str(gw_view.get("mcp_url") or ""),
        "mcp_readonly_url": str(gw_view.get("mcp_readonly_url") or ""),
        "public_gateway_online": bool(gw_view.get("public_gateway_online")),
        "srvus_fixed_active": bool(gw_view.get("srvus_fixed_active")),
        "instant_fallback_active": bool(gw_view.get("instant_fallback_active")),
        "tunnel_connecting": bool(gw_view.get("tunnel_connecting")),
        "tunnel_error": str(gw_view.get("tunnel_error") or ""),
        "gateways": gw_slots_sig,
    }
    raw_bytes = json.dumps(fingerprint_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
    return f"r{pol_rev}:{digest}"


def _read_recent_audit_events(
    policy: LiveRuntimePolicy,
    dispatcher: Optional[KernelDispatcher] = None,
    limit: int = 25,
) -> List[Dict[str, Any]]:
    """Read recent tool call audit records from `<state_root>/logs/audit.jsonl` (plus live memory buffer)."""
    cap = max(1, min(100, int(limit or 25)))
    raw_items: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()

    if dispatcher is not None:
        try:
            for ev in dispatcher.recent_audit_events(limit=cap):
                cid = str(ev.get("call_id") or "")
                if cid and cid not in seen_ids:
                    seen_ids.add(cid)
                    raw_items.append(dict(ev))
        except Exception:
            pass

    for fn in ("audit.jsonl", "mcp_audit.jsonl"):
        ap = policy.state_root / "logs" / fn
        if not ap.is_file():
            continue
        try:
            sz = ap.stat().st_size
            with ap.open("rb") as fh:
                if sz > 65536:
                    fh.seek(sz - 65536)
                    _ = fh.readline()
                chunk = fh.read().decode("utf-8", errors="replace")
            for ln in reversed(chunk.splitlines()):
                s = ln.strip()
                if not s:
                    continue
                try:
                    doc = json.loads(s)
                except Exception:
                    continue
                if not isinstance(doc, dict):
                    continue
                cid = str(doc.get("call_id") or "")
                if cid and cid in seen_ids:
                    continue
                if cid:
                    seen_ids.add(cid)
                raw_items.append(doc)
                if len(raw_items) >= cap * 2:
                    break
        except Exception:
            continue

    def _sort_ts(item: Dict[str, Any]) -> float:
        for k in ("epoch_ts", "ts"):
            v = item.get(k)
            if isinstance(v, (int, float)):
                return float(v)
            if isinstance(v, str) and v.strip():
                try:
                    return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
                except Exception:
                    continue
        return 0.0

    raw_items.sort(key=_sort_ts, reverse=True)
    formatted: List[Dict[str, Any]] = []
    for doc in raw_items[:cap]:
        ts_num = _sort_ts(doc)
        time_str = _format_epoch_local(ts_num, with_seconds=True) if ts_num > 0 else str(doc.get("ts") or "-")[:19]
        raw_tool = str(doc.get("resolved_tool") or doc.get("tool") or "-")
        base_nm = str(doc.get("base_name") or "").strip()
        if not base_nm and "_" in raw_tool:
            base_nm = raw_tool.split("_", 1)[1]
        title_zh = _TOOL_TITLE_ZH_MAP.get(base_nm) or _scrub_ui_internal_jargon(raw_tool)
        ok_flag = bool(doc.get("ok", True))
        blocked_tag = str(doc.get("blocked_reason") or "").strip()
        dur_ms = doc.get("duration_ms")
        dur_val = round(float(dur_ms), 1) if isinstance(dur_ms, (int, float)) else 0.0
        err_txt = _scrub_ui_internal_jargon(str(doc.get("error") or "")[:160])
        formatted.append(
            {
                "call_id": str(doc.get("call_id") or ""),
                "time_text": time_str,
                "tool": _scrub_ui_internal_jargon(raw_tool),
                "title_zh": title_zh,
                "caller": _scrub_ui_internal_jargon(str(doc.get("caller") or "")),
                "ok": ok_flag,
                "blocked": bool(blocked_tag),
                "status_label": "正常完成" if ok_flag else ("安全拦截" if blocked_tag else "执行异常"),
                "duration_ms": dur_val,
                "target_path": str(doc.get("target_path") or ""),
                "error": err_txt,
            }
        )
    return formatted


def _format_any_ts_local(raw_ts: Any) -> str:
    if isinstance(raw_ts, (int, float)):
        return _format_epoch_local(raw_ts, with_seconds=True)
    s = str(raw_ts or "").strip()
    if not s or s == "-":
        return "-"
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return _format_epoch_local(float(s), with_seconds=True)
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return s[:19]


def _collect_recovery_state(
    policy: LiveRuntimePolicy,
    limit: int = 25,
    *,
    dispatcher: Optional[KernelDispatcher] = None,
) -> Dict[str, Any]:
    """Aggregate recent file snapshots, trash items, and `audit.jsonl` events."""
    ws_roots = list(policy.workspace_roots)
    scope_roots = ws_roots if policy.restrict_to_workspace else None
    extra_undo_dirs = [
        policy.state_root / "history",
        policy.state_root / ".undo_history",
    ]
    for w in ws_roots:
        extra_undo_dirs.append(w / "history")

    snapshots: List[Dict[str, Any]] = []
    seen_paths: set[str] = set()
    base_snaps = list_undo_snapshots(limit=limit, workspace_roots=scope_roots, state_root=policy.state_root)
    for item in base_snaps:
        nk = os.path.normcase(str(item.get("path") or ""))
        if nk and nk not in seen_paths:
            seen_paths.add(nk)
            norm_it = dict(item)
            if norm_it.get("latest_at"):
                norm_it["latest_at"] = _format_any_ts_local(norm_it["latest_at"])
            snapshots.append(norm_it)

    for ud in extra_undo_dirs:
        if (ud / "index.json").is_file():
            for item in list_undo_snapshots(limit=limit, workspace_roots=scope_roots, undo_dir=ud, state_root=policy.state_root):
                nk = os.path.normcase(str(item.get("path") or ""))
                if nk and nk not in seen_paths:
                    seen_paths.add(nk)
                    norm_it = dict(item)
                    if norm_it.get("latest_at"):
                        norm_it["latest_at"] = _format_any_ts_local(norm_it["latest_at"])
                    snapshots.append(norm_it)

    trash_items: List[Dict[str, Any]] = []
    seen_tids: set[str] = set()
    base_tr = restore_trash_item(action="list", limit=limit, workspace_roots=scope_roots, state_root=policy.state_root)
    for item in (base_tr.get("items") or []):
        tid = str(item.get("trash_id") or "")
        if tid and tid not in seen_tids:
            seen_tids.add(tid)
            norm_tr = dict(item)
            if norm_tr.get("trashed_at"):
                norm_tr["trashed_at"] = _format_any_ts_local(norm_tr["trashed_at"])
            trash_items.append(norm_tr)

    for ud in extra_undo_dirs:
        if (ud / "trash_index.json").is_file():
            extra_tr = restore_trash_item(action="list", limit=limit, workspace_roots=scope_roots, undo_dir=ud, state_root=policy.state_root)
            for item in (extra_tr.get("items") or []):
                tid = str(item.get("trash_id") or "")
                if tid and tid not in seen_tids:
                    seen_tids.add(tid)
                    norm_tr = dict(item)
                    if norm_tr.get("trashed_at"):
                        norm_tr["trashed_at"] = _format_any_ts_local(norm_tr["trashed_at"])
                    trash_items.append(norm_tr)

    return {
        "snapshots": snapshots[:limit],
        "trash_items": trash_items[:limit],
        "audit_events": _read_recent_audit_events(policy, dispatcher=dispatcher, limit=limit),
    }


def _execute_studio_undo(policy: LiveRuntimePolicy, path_str: str) -> Dict[str, Any]:
    scope_roots = list(policy.workspace_roots) if policy.restrict_to_workspace else None
    res = undo_last_edit(path_str, action="undo", workspace_roots=scope_roots, state_root=policy.state_root, guard=policy.guard)
    if res.get("ok"):
        return res
    for ud in (policy.state_root / "history", policy.state_root / ".undo_history"):
        if (ud / "index.json").is_file():
            alt = undo_last_edit(path_str, action="undo", workspace_roots=scope_roots, undo_dir=ud, state_root=policy.state_root, guard=policy.guard)
            if alt.get("ok"):
                return alt
    return res


def _execute_studio_restore_trash(policy: LiveRuntimePolicy, trash_id: str) -> Dict[str, Any]:
    scope_roots = list(policy.workspace_roots) if policy.restrict_to_workspace else None
    eff_tid = (trash_id or "").strip() or "latest"
    res = restore_from_trash(eff_tid, action="restore", workspace_roots=scope_roots, state_root=policy.state_root, guard=policy.guard)
    if res.get("ok"):
        return res
    for ud in (policy.state_root / "history", policy.state_root / ".undo_history"):
        if (ud / "trash_index.json").is_file():
            alt = restore_from_trash(eff_tid, action="restore", workspace_roots=scope_roots, undo_dir=ud, state_root=policy.state_root, guard=policy.guard)
            if alt.get("ok"):
                return alt
    return res


def _decode_snapshot_preview_bytes(raw_bytes: bytes, max_chars: int = 32000) -> Tuple[Optional[str], bool]:
    """Return `(decoded_text_or_None_if_binary, was_truncated)`."""
    if not raw_bytes:
        return "", False
    sample = raw_bytes[:1024]
    has_utf16_bom = raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff"))
    if not has_utf16_bom and b"\x00" in sample:
        return None, False
    if raw_bytes.startswith(b"\xff\xfe"):
        txt = raw_bytes[2:].decode("utf-16-le", errors="replace")
    elif raw_bytes.startswith(b"\xfe\xff"):
        txt = raw_bytes[2:].decode("utf-16-be", errors="replace")
    else:
        txt = raw_bytes.decode("utf-8-sig", errors="replace")
    txt = txt.replace("\r\n", "\n").replace("\r", "\n")
    if len(txt) > max_chars:
        return txt[:max_chars], True
    return txt, False


def _build_studio_snapshot_diff(policy: LiveRuntimePolicy, raw_target_path: str) -> Dict[str, Any]:
    """Build a unified before/after diff preview from `.undo_history` / `history` `index.json`."""
    clean_p = (raw_target_path or "").strip()
    if not clean_p:
        return {"ok": False, "error": "请指定要预览对比的文件路径。"}
    try:
        target_p = Path(expand_env_and_tilde(clean_p)).expanduser().resolve()
    except Exception as exc:
        return {"ok": False, "error": f"文件路径解析失败：{exc}"}

    ws_roots = list(policy.workspace_roots)
    cand_bases = list(
        _candidate_undo_bases(
            target_p,
            workspace_roots=ws_roots,
            state_root=policy.state_root,
        )
    )
    for extra_ud in (
        policy.state_root / "history",
        policy.state_root / ".undo_history",
        *(w / "history" for w in ws_roots),
        *(w / ".undo_history" for w in ws_roots),
    ):
        if extra_ud not in cand_bases:
            cand_bases.append(extra_ud)

    target_norm = os.path.normcase(str(target_p))
    matched_entry: Optional[Dict[str, Any]] = None
    for base in cand_bases:
        idx_file = base / "index.json"
        if not idx_file.is_file():
            continue
        try:
            raw_map = json.loads(idx_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(raw_map, dict):
            continue
        for raw_k, h_list in raw_map.items():
            if not isinstance(h_list, list) or not h_list:
                continue
            try:
                cand_resolved = os.path.normcase(str(Path(str(raw_k)).resolve()))
            except Exception:
                continue
            if cand_resolved == target_norm and isinstance(h_list[0], dict):
                matched_entry = dict(h_list[0])
                break
        if matched_entry is not None:
            break

    if matched_entry is None:
        return {"ok": False, "error": f"未找到该文件的历史修改快照：{target_p.name}"}

    op_kind = str(matched_entry.get("op") or ("edit" if matched_entry.get("existed_before", True) else "create"))
    existed_before = bool(matched_entry.get("existed_before", op_kind != "create"))
    snap_str = str(matched_entry.get("snap_path") or matched_entry.get("trash_path") or "").strip()

    before_bytes = b""
    if existed_before and snap_str and Path(snap_str).is_file():
        try:
            before_bytes = Path(snap_str).read_bytes()
        except OSError:
            before_bytes = b""

    after_exists = target_p.is_file()
    after_bytes = b""
    if after_exists:
        try:
            after_bytes = target_p.read_bytes()
        except OSError:
            after_bytes = b""

    before_text, trunc_b = _decode_snapshot_preview_bytes(before_bytes)
    after_text, trunc_a = _decode_snapshot_preview_bytes(after_bytes)

    raw_snap_ts: Any = (
        matched_entry.get("ts")
        or matched_entry.get("created_at")
        or matched_entry.get("mtime_str")
        or matched_entry.get("latest_at")
        or ""
    )
    if not raw_snap_ts and snap_str and Path(snap_str).is_file():
        try:
            raw_snap_ts = Path(snap_str).stat().st_mtime
        except OSError:
            raw_snap_ts = ""
    if not raw_snap_ts and after_exists:
        try:
            raw_snap_ts = target_p.stat().st_mtime
        except OSError:
            raw_snap_ts = ""
    snap_time_str = _format_any_ts_local(raw_snap_ts)

    if before_text is None or after_text is None:
        return {
            "ok": True,
            "path": str(target_p),
            "file_name": target_p.name,
            "op": op_kind,
            "existed_before": existed_before,
            "after_exists": after_exists,
            "is_binary": True,
            "before_bytes": len(before_bytes),
            "after_bytes": len(after_bytes),
            "latest_at": snap_time_str,
            "added_lines": 0,
            "removed_lines": 0,
            "diff_text": f"[二进制文件对比] 修改前 {len(before_bytes)} 字节 -> 当前 {len(after_bytes)} 字节",
        }

    b_lines = before_text.splitlines()
    a_lines = after_text.splitlines()
    diff_lines = list(
        difflib.unified_diff(
            b_lines,
            a_lines,
            fromfile=f"修改前快照 ({target_p.name})" if existed_before else "修改前 (新建文件前不存在)",
            tofile=f"当前磁盘文件 ({target_p.name})" if after_exists else "当前磁盘文件 (已移出)",
            lineterm="",
            n=3,
        )
    )
    added_cnt = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
    removed_cnt = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
    diff_str = "\n".join(diff_lines[:600]) if diff_lines else "(快照内容与当前磁盘文件内容一致，无差异行)"
    if len(diff_lines) > 600 or trunc_b or trunc_a:
        diff_str += "\n... [内容较长，已截断预览]"

    return {
        "ok": True,
        "path": str(target_p),
        "file_name": target_p.name,
        "op": op_kind,
        "existed_before": existed_before,
        "after_exists": after_exists,
        "is_binary": False,
        "latest_at": snap_time_str,
        "added_lines": added_cnt,
        "removed_lines": removed_cnt,
        "diff_text": diff_str,
        "before_preview": before_text[:4000],
        "after_preview": after_text[:4000],
    }


def _list_fs_tree(raw_path: str, policy: LiveRuntimePolicy) -> Dict[str, Any]:
    """Return local drives (when `raw_path == ''`) or subdirectories for the Studio directory picker."""
    clean = (raw_path or "").strip()
    sec_norm = os.path.normcase(str((policy.state_root / "secrets").resolve()))
    st_norm = os.path.normcase(str((policy.state_root / "state").resolve()))

    def _is_hidden_or_internal(cand: Path) -> bool:
        nm = cand.name
        if nm in ("$Recycle.Bin", "System Volume Information", "$WinREAgent", "Recovery"):
            return True
        try:
            cn = os.path.normcase(str(cand.resolve()))
            if cn in (sec_norm, st_norm) or cn.startswith(sec_norm + os.sep) or cn.startswith(st_norm + os.sep):
                return True
        except OSError:
            return True
        return False

    shortcuts: List[Dict[str, str]] = [
        {"label": "当前主工作目录", "path": str(policy.primary_workspace)},
    ]
    try:
        home_p = Path.home().resolve()
        shortcuts.append({"label": "用户个人目录", "path": str(home_p)})
        desk_p = home_p / "Desktop"
        if desk_p.is_dir():
            shortcuts.append({"label": "系统桌面", "path": str(desk_p)})
    except Exception:
        pass

    if not clean:
        drives: List[Dict[str, Any]] = []
        if sys.platform == "win32":
            drive_roots: List[str] = []
            if hasattr(os, "listdrives"):
                try:
                    drive_roots = list(os.listdrives())
                except Exception:
                    drive_roots = []
            if not drive_roots:
                for ch in string.ascii_uppercase:
                    dp = f"{ch}:\\"
                    if os.path.exists(dp):
                        drive_roots.append(dp)
            for dr in drive_roots:
                dr_label = dr.rstrip("\\")
                drives.append({"name": f"本地磁盘 ({dr_label})", "path": dr, "is_drive": True})
        else:
            drives.append({"name": "系统根目录 (/)", "path": "/", "is_drive": True})
            drives.append({"name": "用户主目录 (~)", "path": str(Path.home()), "is_drive": True})
        return {
            "ok": True,
            "current_path": "",
            "parent_path": "",
            "shortcuts": shortcuts,
            "entries": drives,
        }

    target = Path(expand_env_and_tilde(clean)).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        raise ValueError(f"目录不存在或无法访问：{clean}")
    if _is_hidden_or_internal(target):
        raise ValueError("内部受保护目录不支持浏览。")

    parent_str = "" if target.parent == target else str(target.parent)
    entries: List[Dict[str, Any]] = []
    try:
        with os.scandir(str(target)) as it:
            raw_dirs = []
            for de in it:
                try:
                    if not de.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                p_obj = Path(de.path)
                if _is_hidden_or_internal(p_obj):
                    continue
                raw_dirs.append(p_obj)
        raw_dirs.sort(key=lambda p: (p.name.startswith("."), p.name.lower()))
        for p_obj in raw_dirs[:300]:
            entries.append(
                {
                    "name": p_obj.name,
                    "path": str(p_obj),
                    "is_drive": False,
                }
            )
    except PermissionError as exc:
        raise ValueError(f"当前系统账户无权读取该目录：{target}") from exc
    except OSError as exc:
        raise ValueError(f"读取目录失败：{exc}") from exc

    return {
        "ok": True,
        "current_path": str(target),
        "parent_path": parent_str,
        "shortcuts": shortcuts,
        "entries": entries,
    }


def _build_resource_metadata_url_fallback(resource_url: str) -> str:
    u = urlsplit(resource_url)
    path_s = (u.path or "").rstrip("/")
    return f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource{path_s}"


class StandaloneOAuthProvider(OAuthProvider):  # type: ignore[misc]
    """`OAuthProvider` subclass sharing `protocol/templates/consent.html` and `protocol/oauth_web.py`."""

    def _get_local_fast_secret(self) -> bytes:
        sec = getattr(self, "_local_fast_secret", None)
        if isinstance(sec, bytes) and len(sec) >= 16:
            return sec

        st_root: Optional[Path] = getattr(self, "_state_root", None) or getattr(self, "state_root", None)
        if st_root is None:
            store_obj = getattr(self, "store", None)
            db_p = getattr(store_obj, "db_path", None)
            if db_p is not None:
                try:
                    cand_db = Path(db_p).resolve()
                    st_root = (
                        cand_db.parent.parent
                        if cand_db.parent.name in ("state", "secrets", "data")
                        else cand_db.parent
                    )
                except Exception:
                    st_root = None

        eff_pfx = str(getattr(self, "_eff_prefix", None) or getattr(self, "tool_prefix", "pc") or "pc").strip() or "pc"
        if st_root is not None:
            try:
                seed_info = ensure_master_seed_identity(Path(st_root), prefix=eff_pfx)
                seed_p_str = str(seed_info.get("seed_path") or "").strip()
                if seed_p_str and Path(seed_p_str).is_file():
                    raw_seed = Path(seed_p_str).read_bytes()
                    if len(raw_seed) >= 16:
                        sec = hmac.new(
                            raw_seed,
                            f"cosmos-local-fast-secret:v1:{eff_pfx}".encode("utf-8"),
                            hashlib.sha256,
                        ).digest()
                        self._local_fast_secret = sec
                        return sec
            except Exception:
                pass

        sec = secrets.token_bytes(32)
        self._local_fast_secret = sec
        return sec

    def authenticate_owner(self, password: str) -> bool:
        if not (password or "").strip() and is_verified_local_fast_approve():
            return True
        return bool(super().authenticate_owner(password))

    def _render_consent_html(
        self,
        *,
        client_name: str,
        consent_path: str,
        ticket: str,
        csrf: str,
        nonce: str,
        pair_code: str,
        error_banner: str = "",
        is_readonly_resource: bool = False,
        selected_scope: str = "default",
        selected_ttl: str = "30d",
        local_fast_token: str = "",
    ) -> str:
        tier_key_s = str(getattr(self, "tier_key", "tier3_workspace_dev"))
        tier_lbl_clean = _norm_tier_label_zh(str(getattr(self, "tier_label", ""))) or SAFETY_MODE_LABELS_ZH.get(
            tier_key_s, "工作区内顺畅开发"
        )
        perm_desc = self._consent_permission_desc_zh(tier_key_s, tier_lbl_clean)
        eff_fast_tok = local_fast_token
        if not eff_fast_tok and is_current_request_pure_local() and mint_local_consent_fast_token is not None and ticket and csrf:
            eff_fast_tok = mint_local_consent_fast_token(self._get_local_fast_secret(), ticket=ticket, csrf=csrf)
        if render_web_consent_html is not None:
            return render_web_consent_html(
                tier_key=tier_key_s,
                tier_label=tier_lbl_clean,
                permission_desc_zh=perm_desc,
                pair_code=pair_code,
                client_name=client_name or "AI 客户端",
                consent_path=consent_path,
                ticket=ticket,
                csrf=csrf,
                nonce=nonce,
                error_banner=error_banner,
                is_readonly_resource=is_readonly_resource,
                selected_scope=selected_scope,
                selected_ttl=selected_ttl,
                local_fast_token=eff_fast_tok,
            )
        prefix_s = str(getattr(self, "tool_prefix", "pc") or "pc")
        conn_fn = conn_info_filename_for_prefix(prefix_s)
        return render_consent_template_html(
            tier_key=tier_key_s,
            tier_label=tier_lbl_clean,
            permission_desc_zh=perm_desc,
            pair_code=pair_code,
            pair_code_path="",
            client_name=client_name or "AI 客户端",
            conn_filename=conn_fn,
            consent_path=consent_path,
            ticket=ticket,
            csrf=csrf,
            nonce=nonce,
            error_banner=error_banner,
            is_readonly_resource=is_readonly_resource,
            selected_scope=selected_scope,
            selected_ttl=selected_ttl,
        )

    async def consent(self, request: Request) -> RedirectResponse | HTMLResponse | JSONResponse:
        if handle_web_consent_request is not None:
            return await handle_web_consent_request(
                self,
                request,
                super_consent_fn=super().consent,
                local_fast_secret=self._get_local_fast_secret(),
                expected_port=getattr(self, "local_port", None),
            )
        return await super().consent(request)


def _extract_saved_connection_password(state_root: Path, eff_prefix: str) -> str:
    conn_fn = conn_info_filename_for_prefix(eff_prefix)
    sec_fn = f"connection_{eff_prefix}.txt" if eff_prefix != "pc" else "connection.txt"
    for cand in (
        state_root / "secrets" / sec_fn,
        state_root / "secrets" / "connection.txt",
        state_root / conn_fn,
        state_root / "连接信息_CONNECTION_INFO.txt",
    ):
        if cand.is_file():
            try:
                m = re.search(r"授权页连接口令\s*:\s*([^\r\n]+)", cand.read_text(encoding="utf-8", errors="replace"))
                if m:
                    val = m.group(1).strip()
                    if val and not val.startswith("("):
                        return val
            except Exception:
                continue
    return load_encrypted_connection_password(state_root, prefix=eff_prefix)


def _read_pair_code(state_root: Path, eff_prefix: str, fallback_seed: str) -> str:
    st_dir = state_root / "state"
    cands = [st_dir / "latest_consent_pair_code.txt"]
    if eff_prefix != "pc":
        cands.append(st_dir / f"latest_consent_pair_code_{eff_prefix}.txt")
    found: List[Tuple[int, int, str]] = []
    for idx, p in enumerate(cands):
        if p.is_file():
            try:
                st = p.stat()
                val = p.read_text(encoding="utf-8", errors="replace").strip()
                if val and len(val) == 4:
                    mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))
                    found.append((mtime_ns, -idx, val))
            except Exception:
                continue
    if found:
        found.sort(reverse=True)
        return found[0][2]
    return derive_consent_pair_code(fallback_seed or f"cosmos-{eff_prefix}")


def _validate_workspace_candidate(raw_path: str, state_root: Path) -> Path:
    cleaned = (raw_path or "").replace("\r", "").replace("\n", "").strip().strip("\"'")
    if not cleaned or "\x00" in cleaned:
        raise ValueError("工作目录路径不能为空。")
    resolved = Path(expand_env_and_tilde(cleaned)).expanduser().resolve()
    cand_norm = Path(os.path.normcase(str(resolved)))
    for sub in ("secrets", "state"):
        sec_norm = Path(os.path.normcase(str((state_root / sub).resolve())))
        if cand_norm == sec_norm or cand_norm.is_relative_to(sec_norm):
            raise ValueError("禁止将内部凭据或状态目录加入开放工作目录。")
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


class AuthorizeBrowserGuideASGI:
    """Render a Chinese guide page when a human opens `GET /authorize` directly without `client_id=`."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and str(scope.get("method") or "GET").upper() == "GET":
            qs = (scope.get("query_string") or b"").decode("latin-1", errors="replace")
            hdrs = {k.decode("latin-1").lower(): v.decode("latin-1", errors="replace").lower() for k, v in (scope.get("headers") or [])}
            acc = hdrs.get("accept", "")
            if "client_id=" not in qs and "application/json" not in acc:
                html_doc = (
                    '<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width,initial-scale=1">'
                    "<title>Cosmos MCP OAuth 授权跳转说明</title>"
                    '<body style="background:#f4f6f9;color:#0f172a;font:15px/1.65 system-ui,sans-serif;max-width:580px;margin:8vh auto;padding:20px">'
                    '<div style="background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;box-shadow:0 8px 24px rgba(15,23,42,.05)">'
                    '<h1 style="font-size:19px;margin:0 0 10px">这是自动授权跳转入口（/authorize）</h1>'
                    '<p style="color:#475569;margin:8px 0">本地址由网页版 Gemini 或网页版 ChatGPT 在绑定连接器时自动携带参数跳转访问，无需在浏览器空参数直接打开。</p>'
                    '<p style="margin:16px 0 0"><a href="/" style="display:inline-block;background:#2563eb;color:#fff;text-decoration:none;padding:9px 16px;border-radius:8px;font-weight:600">返回 Cosmos Studio 首页</a></p>'
                    "</div></body></html>"
                )
                resp = HTMLResponse(html_doc, status_code=400, headers={"Cache-Control": "no-store"})
                await resp(scope, receive, send)
                return
        await self.inner(scope, receive, send)


class McpBrowserGuideASGI:
    """Render a Chinese guide page on direct unauthenticated browser `GET /mcp` while preserving `WWW-Authenticate`."""

    def __init__(self, inner: Any, get_resource_meta_url: Callable[[], str]) -> None:
        self.inner = inner
        self.get_resource_meta_url = get_resource_meta_url

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and str(scope.get("method") or "GET").upper() == "GET":
            hdrs = {k.decode("latin-1").lower(): v.decode("latin-1", errors="replace").lower() for k, v in (scope.get("headers") or [])}
            acc = hdrs.get("accept", "")
            has_auth = bool(hdrs.get("authorization", "").strip())
            if not has_auth and "text/event-stream" not in acc and "application/json" not in acc:
                res_meta = self.get_resource_meta_url()
                html_doc = (
                    '<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
                    '<meta name="viewport" content="width=device-width,initial-scale=1">'
                    "<title>Cosmos MCP 连接器地址说明（/mcp）</title>"
                    '<body style="background:#f4f6f9;color:#0f172a;font:15px/1.65 system-ui,sans-serif;max-width:600px;margin:8vh auto;padding:20px">'
                    '<div style="background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;box-shadow:0 8px 24px rgba(15,23,42,.05)">'
                    '<h1 style="font-size:19px;margin:0 0 10px">这是填写到 AI 平台的连接器接口（/mcp）</h1>'
                    '<p style="color:#475569;margin:8px 0">请复制当前完整 <code>/mcp</code> 地址，粘贴到网页版 Gemini 或网页版 ChatGPT 的自定义连接器地址栏完成绑定，无需在浏览器直接打开。</p>'
                    '<p style="margin:16px 0 0"><a href="/" style="display:inline-block;background:#2563eb;color:#fff;text-decoration:none;padding:9px 16px;border-radius:8px;font-weight:600">打开 Cosmos Studio 查看连接口令</a></p>'
                    "</div></body></html>"
                )
                resp = HTMLResponse(
                    html_doc,
                    status_code=401,
                    headers={
                        "WWW-Authenticate": f'Bearer error="invalid_token", error_description="Authentication required", resource_metadata="{res_meta}"',
                        "Cache-Control": "no-store",
                    },
                )
                await resp(scope, receive, send)
                return
        await self.inner(scope, receive, send)


class _StudioSessionManager:
    """In-memory HMAC-SHA256 session cookie signer (`cosmos_studio_sid`) bound to current password hash."""

    def __init__(self) -> None:
        self._secret = secrets.token_bytes(32)

    def _pw_fp(self, provider: Any) -> str:
        pw_h = str(getattr(provider, "password_hash", "") or "")
        return hashlib.sha256(pw_h.encode("utf-8")).hexdigest()[:16]

    def mint_token(self, provider: Any, *, is_loopback: bool) -> str:
        exp = int(time.time()) + STUDIO_SESSION_TTL_SEC
        scope = "loopback" if is_loopback else "remote"
        payload = f"{exp}.{scope}.{self._pw_fp(provider)}"
        sig = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def verify_token(self, token: str, provider: Any) -> bool:
        if not token or token.count(".") != 3:
            return False
        exp_s, _scope, fp, sig = token.split(".", 3)
        try:
            exp = int(exp_s)
        except ValueError:
            return False
        if exp < int(time.time()):
            return False
        payload = f"{exp_s}.{_scope}.{fp}"
        expected_sig = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False
        return hmac.compare_digest(fp, self._pw_fp(provider))

    def attach_cookie(self, resp: Response, provider: Any, *, is_loopback: bool, is_https: bool = False) -> None:
        tok = self.mint_token(provider, is_loopback=is_loopback)
        resp.set_cookie(
            STUDIO_SESSION_COOKIE,
            tok,
            max_age=STUDIO_SESSION_TTL_SEC,
            httponly=True,
            samesite="lax",
            secure=bool(is_https and not is_loopback),
            path="/",
        )

    def clear_cookie(self, resp: Response) -> None:
        resp.delete_cookie(STUDIO_SESSION_COOKIE, path="/")


def _build_studio_state_payload(
    request: Request,
    *,
    policy: LiveRuntimePolicy,
    dispatcher: KernelDispatcher,
    store: OAuthSQLiteStore,
    provider: Any,
    proc_mgr: Any,
    port: int,
    get_public_url: Callable[[], str],
    local_admin_csrf: str,
    local_api_token: str,
    session_mgr: _StudioSessionManager,
    skills_service: Optional[SkillsMcpService] = None,
    unlock_csrf: str = "",
) -> Dict[str, Any]:
    policy.refresh()
    if provider is not None:
        provider.tier_key = policy.tier_key
        provider.tier_label = _norm_tier_label_zh(policy.dynamic_tier_label())
    is_loopback = is_strict_direct_loopback(request, port)
    cookie_tok = request.cookies.get(STUDIO_SESSION_COOKIE, "")
    has_session_cookie = session_mgr.verify_token(cookie_tok, provider)
    is_unlocked = bool(is_loopback or has_session_cookie)

    if not is_loopback and not is_unlocked:
        eff_unlock_csrf = unlock_csrf or hashlib.sha256(
            f"cosmos-studio-unlock-csrf:{local_admin_csrf}".encode("utf-8")
        ).hexdigest()[:43]
        return {
            "ok": True,
            "studio_version": STUDIO_VERSION,
            "locked": True,
            "unlocked": False,
            "is_loopback": False,
            "csrf_token": eff_unlock_csrf,
            "status_kind": "online",
            "status_text": "在线运行 · 输入管理口令解锁控制面板",
        }

    eff_pub = get_public_url().rstrip("/")
    eff_host = (urlsplit(eff_pub).hostname or "").strip().lower()
    is_loopback_pub = eff_host in ("127.0.0.1", "localhost", "::1")

    extra_cfg = _read_saved_extra_cfg(policy)
    tunnel_mode = str(
        extra_cfg.get("tunnel_mode")
        or getattr(policy, "tunnel_mode", "")
        or getattr(provider, "tunnel_mode", "")
        or ("local" if is_loopback_pub else "custom")
    ).strip().lower()
    if tunnel_mode not in TUNNEL_MODE_LABELS_ZH:
        tunnel_mode = "local" if is_loopback_pub else "custom"

    status_kind, status_text = _status_indicator_for_tier(policy.tier_key)
    mode_code = _safety_mode_code(policy.tier_key)
    allow_edit = bool(policy.allow_edit)
    allow_exec = bool(policy.allow_exec)

    disabled_tools_list: List[str] = [
        str(x) for x in getattr(policy, "disabled_tools", ()) if str(x).strip()
    ]
    enabled_tools_list: List[str] = [
        str(x) for x in getattr(policy, "enabled_tools", ()) if str(x).strip()
    ]
    disabled_tools_set = {x.lower() for x in disabled_tools_list}
    enabled_tools_set = {x.lower() for x in enabled_tools_list}

    core_tools_ui: List[Dict[str, Any]] = []
    for item in CORE_12_TOOLS_CATALOG:
        base_nm = item["base"]
        band = item["band"]
        tier_disabled = (band == "write" and not allow_edit) or (band == "exec" and not allow_exec)
        user_disabled = (base_nm.lower() in disabled_tools_set) or (
            bool(enabled_tools_set) and base_nm.lower() not in enabled_tools_set
        )
        enabled_now = not tier_disabled and not user_disabled
        core_tools_ui.append(
            {
                "base": base_nm,
                "title": item["title_zh"],
                "category": item["category_zh"],
                "band": band,
                "description": item["desc_zh"],
                "enabled": enabled_now,
                "user_disabled": user_disabled,
                "tier_disabled": tier_disabled,
            }
        )

    has_browser = "browser" in policy.enabled_packs
    has_desktop = ("cua" in policy.enabled_packs) or ("desktop" in policy.enabled_packs)
    ann_mode = str(
        extra_cfg.get("annotation_mode")
        or getattr(policy, "annotation_mode", "")
        or ("strict" if policy.approval_popups else "seamless")
    ).strip().lower()
    confirm_popups = bool(policy.approval_popups or ann_mode in ("strict", "honest", "confirm", "prompt"))
    web_compat_mode = not confirm_popups
    eff_confirm_popups = bool(confirm_popups and allow_edit)
    eff_pack_browser = bool(has_browser and allow_exec)
    eff_pack_desktop = bool(has_desktop and allow_exec)

    pw_plain = _extract_saved_connection_password(policy.state_root, policy.eff_prefix)
    has_saved_pw = bool(pw_plain)
    pw_masked = "••••••••••••••••••••" if has_saved_pw else ""
    eff_conn_pw = ""
    ep_sec_cur = load_endpoint_secret(policy.state_root, prefix=policy.eff_prefix)
    ep_sec_masked = (ep_sec_cur[:4] + "••••" + ep_sec_cur[-4:]) if len(ep_sec_cur) >= 10 else ""
    pw_wiped_flag = is_plaintext_connection_password_wiped(policy.state_root, prefix=policy.eff_prefix)
    pair_code = _read_pair_code(policy.state_root, policy.eff_prefix, fallback_seed=local_api_token)
    dynamic_pair_code = ""
    if provider is not None and hasattr(provider, "get_dynamic_pair_code"):
        try:
            dynamic_pair_code = str(provider.get_dynamic_pair_code() or "").strip()
        except Exception:
            dynamic_pair_code = ""

    seed_identity: Dict[str, Any] = {}
    try:
        seed_identity = ensure_master_seed_identity(policy.state_root, prefix=policy.eff_prefix)
    except Exception:
        seed_identity = {}
    node_id = str(
        seed_identity.get("node_id")
        or getattr(policy, "public_gateway_node_id", "")
        or extra_cfg.get("public_gateway_node_id")
        or ""
    ).strip()
    tool_prefix_val = str(getattr(policy, "tool_prefix", policy.eff_prefix) or policy.eff_prefix).strip()
    instance_id_val = str(getattr(policy, "instance_id", policy.eff_prefix) or policy.eff_prefix).strip()
    ro_ws_roots = [str(p) for p in getattr(policy, "readonly_workspace_roots", ())]
    scan_host_global = bool(getattr(policy, "scan_host_global_skills", False))
    redact_proj_secrets_val = bool(getattr(policy, "redact_project_secrets", False))
    env_prm = resolve_env_project_rules_mode()
    if env_prm is not None:
        project_rules_mode_val = env_prm
    elif hasattr(policy, "project_rules_mode"):
        project_rules_mode_val = normalize_project_rules_mode(
            getattr(policy, "project_rules_mode", DEFAULT_PROJECT_RULES_MODE)
        )
    elif hasattr(policy, "auto_inject_project_rules"):
        project_rules_mode_val = "auto" if bool(getattr(policy, "auto_inject_project_rules", False)) else "off"
    else:
        project_rules_mode_val = DEFAULT_PROJECT_RULES_MODE
    auto_inject_rules_val = project_rules_mode_val == "auto"
    proj_rules_state: Dict[str, Any] = {
        "project_rules_mode": project_rules_mode_val,
        "auto_inject_project_rules": auto_inject_rules_val,
        "tracked_sessions_count": 0,
        "tracked_rules_count": 0,
        "active_explicit_cids_count": 0,
        "pending_window_tickets": 0,
        "doc_cache_entries": 0,
        "tracked_rules_summary": [],
    }
    for _hk in getattr(dispatcher, "_hooks", ()) or ():
        _snap_fn = getattr(_hk, "snapshot_project_rules_state", None)
        if callable(_snap_fn):
            with contextlib.suppress(Exception):
                proj_rules_state = dict(_snap_fn(policy))
                proj_rules_state["project_rules_mode"] = project_rules_mode_val
                proj_rules_state["auto_inject_project_rules"] = auto_inject_rules_val
            break
    mindboard_policy_val = _get_effective_mindboard_policy(policy, extra_cfg=extra_cfg)
    allow_loopback_val = bool(getattr(policy, "allow_loopback_dev", True))
    protect_dotenv_val = bool(getattr(policy, "protect_dotenv_files", False))
    protect_cred_val = bool(getattr(policy, "protect_host_credentials", True))
    block_destructive_val = bool(getattr(policy, "block_destructive_commands", True))
    tray_enabled_val = bool(getattr(policy, "tray_enabled", True))
    if hasattr(policy, "reset_l4_on_reboot"):
        reset_l4_val = bool(getattr(policy, "reset_l4_on_reboot", True))
    elif "reset_l4_on_reboot" in extra_cfg:
        reset_l4_val = parse_bool_flag(extra_cfg.get("reset_l4_on_reboot"), default=True)
    else:
        reset_l4_val = True
    workers_custom_dom = str(
        getattr(policy, "workers_dev_custom_domain", "")
        or extra_cfg.get("workers_dev_custom_domain")
        or ""
    ).strip()

    py_saved = str(getattr(policy, "python_path", "") or extra_cfg.get("python_path") or "").strip()
    py_candidates = _detect_python_candidates(policy)

    jobs_list: List[Dict[str, Any]] = []
    if proc_mgr is not None:
        try:
            j_res = proc_mgr.manage_bg_command(action="list")
            jobs_list = list(j_res.get("jobs") or [])[:20]
        except Exception:
            jobs_list = []

    recovery_data = _collect_recovery_state(policy, limit=20, dispatcher=dispatcher)
    skills_data = _scan_local_skills(policy, skills_service=skills_service)
    autostart_st = get_autostart_status(prefix=policy.eff_prefix, state_root=policy.state_root)
    sessions = store.list_authorized_sessions() if store is not None else []
    ui_sessions = _format_authorized_sessions_for_ui(sessions, tier_key=policy.tier_key)
    pat_count = _count_pat_sessions(ui_sessions)
    env_locks = _resolve_policy_env_locks(policy)
    has_cf_tok = bool(load_tunnel_token(policy.state_root, prefix=policy.eff_prefix))

    d_status_file = policy.state_root / "state" / (
        f"daemon_status_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "daemon_status.json"
    )
    d_doc_parsed: Optional[Dict[str, Any]] = None
    if d_status_file.is_file():
        try:
            d_doc = json.loads(d_status_file.read_text(encoding="utf-8-sig"))
            if isinstance(d_doc, dict):
                d_doc_parsed = d_doc
        except Exception:
            d_doc_parsed = None

    gw_view = _resolve_studio_gateways_view(
        policy=policy,
        extra_cfg=extra_cfg,
        d_doc=d_doc_parsed,
        raw_live_pub=eff_pub,
    )
    tunnel_mode = str(gw_view["tunnel_mode"])
    public_https_ready = bool(gw_view["public_https_ready"])
    tunnel_connecting = bool(gw_view["tunnel_connecting"])
    tunnel_err = str(gw_view["tunnel_error"] or "")
    state_revision = _compute_studio_state_revision(
        policy=policy,
        provider=provider,
        ui_sessions=ui_sessions,
        pat_count=pat_count,
        env_locks=env_locks,
        gw_view=gw_view,
        consent_pair_code=pair_code,
        endpoint_secret_enabled=bool(ep_sec_cur),
    )

    raw_skill_zh = render_skill_markdown(dispatcher, policy, port=port, lang="zh", include_frontmatter=False)
    skill_zh = _norm_tier_label_zh(_FRONTMATTER_RE.sub("", raw_skill_zh or "").lstrip())
    raw_skill_full_zh = render_skill_markdown(dispatcher, policy, port=port, lang="zh", include_frontmatter=True)
    skill_full_zh = _norm_tier_label_zh((raw_skill_full_zh or "").strip()) + "\n"

    saved_pub_base = str(extra_cfg.get("public_base") or "").strip().rstrip("/")
    saved_pub_host = (urlsplit(saved_pub_base).hostname or "").strip().lower()
    if saved_pub_host in ("127.0.0.1", "localhost", "::1") or (
        saved_pub_host in _PLACEHOLDER_DEAD_GATEWAY_HOSTS and not gw_view["public_gateway_online"]
    ):
        saved_pub_base = ""

    wd_slot_cfg = gw_view["gateways"]["workers_dev"]
    sh_slot_cfg = gw_view["gateways"]["self_hosted"]
    eff_wd_url = str(extra_cfg.get("workers_dev_url") or wd_slot_cfg.get("configured_url") or "").strip()
    eff_vps_hub_url = str(extra_cfg.get("vps_hub_url") or (sh_slot_cfg.get("configured_url") if sh_slot_cfg.get("submode") == "vps_hub" else "") or "").strip()
    wd_secret_file = cfgw.workers_tunnel_secret_path(policy.state_root, prefix=policy.eff_prefix)
    workers_deployed = bool(wd_secret_file.is_file() and (eff_wd_url or extra_cfg.get("workers_subdomain") or extra_cfg.get("workers_dev_subdomain")))
    last_upd_status: Dict[str, Any] = {}
    with contextlib.suppress(Exception):
        upd_p = _updater_mod.last_update_status_path(policy.state_root, prefix=policy.eff_prefix)
        if upd_p.is_file():
            loaded_u = json.loads(upd_p.read_text(encoding="utf-8-sig"))
            if isinstance(loaded_u, dict):
                last_upd_status = loaded_u

    return {
        "ok": True,
        "studio_version": STUDIO_VERSION,
        "product_version": PRODUCT_VERSION,
        "locked": False,
        "unlocked": is_unlocked,
        "is_loopback": is_loopback,
        "csrf_token": local_admin_csrf,
        "device_label": policy.device_label,
        "port": port,
        "node_id": node_id,
        "tool_prefix": tool_prefix_val,
        "instance_id": instance_id_val,
        "gateways": gw_view["gateways"],
        "selected_gateway": gw_view["selected_gateway"],
        "display_gateway_id": gw_view["display_gateway_id"],
        "enabled_gateway_ids": gw_view["enabled_gateway_ids"],
        "ready_gateway_ids": gw_view["ready_gateway_ids"],
        "public_https_ready": public_https_ready,
        "mcp_url": gw_view["mcp_url"],
        "mcp_readonly_url": gw_view["mcp_readonly_url"],
        "readonly_mcp_url": gw_view["readonly_mcp_url"],
        "dynamic_pair_code": dynamic_pair_code,
        "cloudflare_token_template_url": CLOUDFLARE_TOKEN_TEMPLATE_URL,
        "srvus_fixed_active": gw_view["srvus_fixed_active"],
        "instant_fallback_active": gw_view["instant_fallback_active"],
        "effective_tunnel_mode": gw_view["effective_tunnel_mode"],
        "public_gateway_online": gw_view["public_gateway_online"],
        "tunnel_connecting": tunnel_connecting,
        "tunnel_error": tunnel_err,
        "readonly_workspace_roots": ro_ws_roots,
        "scan_host_global_skills": scan_host_global,
        "redact_project_secrets": redact_proj_secrets_val,
        "project_rules_mode": project_rules_mode_val,
        "auto_inject_project_rules": auto_inject_rules_val,
        "project_rules_state": proj_rules_state,
        "mindboard_policy": mindboard_policy_val,
        "web_compat_mode": web_compat_mode,
        "last_update_status": last_upd_status,
        "allow_loopback_dev": allow_loopback_val,
        "protect_dotenv_files": protect_dotenv_val,
        "protect_host_credentials": protect_cred_val,
        "block_destructive_commands": block_destructive_val,
        "enable_sandbox_hook": bool(getattr(policy, "enable_sandbox_hook", False)),
        "tray_enabled": tray_enabled_val,
        "reset_l4_on_reboot": reset_l4_val,
        "status_kind": status_kind,
        "status_text": status_text,
        "safety_mode": mode_code,
        "safety_mode_label": SAFETY_MODE_LABELS_ZH.get(policy.tier_key, "工作区内顺畅开发"),
        "restrict_to_workspace": bool(policy.restrict_to_workspace),
        "state_revision": state_revision,
        "pat_count": pat_count,
        "env_locks": env_locks,
        "consent_pair_code": pair_code,
        "authorized_sessions_count": len(ui_sessions),
        "authorized_sessions": ui_sessions,
        "connection": {
            "connector_name": "Cosmos",
            "state_revision": state_revision,
            "pat_count": pat_count,
            "env_locks": env_locks,
            "gateways": gw_view["gateways"],
            "selected_gateway": gw_view["selected_gateway"],
            "user_selected_gateway": gw_view["user_selected_gateway"],
            "display_gateway_id": gw_view["display_gateway_id"],
            "enabled_gateway_ids": gw_view["enabled_gateway_ids"],
            "ready_gateway_ids": gw_view["ready_gateway_ids"],
            "tunnel_mode": tunnel_mode,
            "effective_tunnel_mode": gw_view["effective_tunnel_mode"],
            "tunnel_mode_label": TUNNEL_MODE_LABELS_ZH.get(tunnel_mode, "一键上手默认通道"),
            "public_https_ready": public_https_ready,
            "is_loopback_url": bool(gw_view["is_loopback_url"]),
            "public_url": gw_view["public_url"],
            "public_base": saved_pub_base or gw_view["public_url"],
            "workers_dev_url": eff_wd_url,
            "workers_deployed": workers_deployed,
            "workers_dev_custom_domain": workers_custom_dom,
            "workers_dev_subdomain": str(
                getattr(policy, "workers_dev_subdomain", "") or extra_cfg.get("workers_dev_subdomain") or ""
            ),
            "vps_hub_url": eff_vps_hub_url,
            "vps_ssh": str(extra_cfg.get("vps_ssh") or ""),
            "vps_remote_port": int(extra_cfg.get("vps_remote_port") or 18096),
            "vps_ssh_port": int(extra_cfg.get("vps_ssh_port") or 22),
            "vps_identity_file": str(extra_cfg.get("vps_identity_file") or ""),
            "mcp_url": gw_view["mcp_url"],
            "mcp_readonly_url": gw_view["mcp_readonly_url"],
            "readonly_mcp_url": gw_view["readonly_mcp_url"],
            "skill_url": gw_view["skill_url"],
            "cloudflare_token_template_url": CLOUDFLARE_TOKEN_TEMPLATE_URL,
            "srvus_fixed_active": gw_view["srvus_fixed_active"],
            "instant_fallback_active": gw_view["instant_fallback_active"],
            "public_gateway_online": gw_view["public_gateway_online"],
            "node_id": node_id,
            "tunnel_token_configured": has_cf_tok,
            "tunnel_connecting": tunnel_connecting,
            "tunnel_error": tunnel_err,
            "reboot_notice": gw_view["reboot_notice"],
            "connection_password": eff_conn_pw,
            "connection_password_masked": pw_masked,
            "has_saved_password": has_saved_pw,
            "endpoint_secret_enabled": bool(ep_sec_cur),
            "endpoint_secret_masked": ep_sec_masked,
            "plaintext_password_wiped": bool(pw_wiped_flag),
            "pair_code": pair_code,
            "consent_pair_code": pair_code,
            "dynamic_pair_code": dynamic_pair_code,
            "authorized_sessions_count": len(ui_sessions),
            "authorized_sessions": ui_sessions,
            "keep_awake": bool(policy.keep_awake),
            "tray_enabled": tray_enabled_val,
            "reset_l4_on_reboot": reset_l4_val,
            "autostart_enabled": bool(autostart_st.get("enabled")),
            "autostart_notice": str(autostart_st.get("boundary_notice") or ""),
        },
        "workspaces": {
            "primary": str(policy.primary_workspace),
            "roots": [str(p) for p in policy.workspace_roots],
            "readonly_roots": ro_ws_roots,
            "readonly_workspace_roots": ro_ws_roots,
            "access_modes": {
                str(p): (
                    "readonly"
                    if idx > 0
                    and any(
                        os.path.normcase(str(ro)) == os.path.normcase(str(p))
                        for ro in getattr(policy, "readonly_workspace_roots", ())
                    )
                    else "readwrite"
                )
                for idx, p in enumerate(policy.workspace_roots)
            },
            "python_path": py_saved,
            "python_candidates": py_candidates,
        },
        "tools_center": {
            "core_count": len(core_tools_ui),
            "active_total_count": len(dispatcher.active_tool_specs()),
            "core_tools": core_tools_ui,
            "safety_modes": [
                {
                    "code": "full_dev",
                    "tier_key": "tier3_workspace_dev",
                    "label": SAFETY_MODE_LABELS_ZH["tier3_workspace_dev"],
                    "active": bool(mode_code == "full_dev"),
                },
                {
                    "code": "full_power",
                    "tier_key": "tier4_full_power",
                    "label": SAFETY_MODE_LABELS_ZH["tier4_full_power"],
                    "active": bool(mode_code == "full_power"),
                },
                {
                    "code": "edit_only",
                    "tier_key": "tier2_workspace_edit",
                    "label": SAFETY_MODE_LABELS_ZH["tier2_workspace_edit"],
                    "active": bool(mode_code == "edit_only"),
                },
                {
                    "code": "readonly",
                    "tier_key": "tier1_readonly",
                    "label": SAFETY_MODE_LABELS_ZH["tier1_readonly"],
                    "active": bool(mode_code == "readonly"),
                },
            ],
            "pack_browser": eff_pack_browser,
            "pack_desktop": eff_pack_desktop,
            "confirm_popups": eff_confirm_popups,
            "web_compat_mode": web_compat_mode,
            "scan_host_global_skills": scan_host_global,
            "redact_project_secrets": redact_proj_secrets_val,
            "project_rules_mode": project_rules_mode_val,
            "auto_inject_project_rules": auto_inject_rules_val,
            "mindboard_policy": mindboard_policy_val,
            "allow_loopback_dev": allow_loopback_val,
            "protect_dotenv_files": protect_dotenv_val,
            "protect_host_credentials": protect_cred_val,
            "block_destructive_commands": block_destructive_val,
            "enable_sandbox_hook": bool(getattr(policy, "enable_sandbox_hook", False)),
            "tool_prefix": tool_prefix_val,
            "disabled_tools": disabled_tools_list,
            "disabled_tools_count": len(disabled_tools_list),
            "enabled_tools": enabled_tools_list,
            "tray_enabled": tray_enabled_val,
            "reset_l4_on_reboot": reset_l4_val,
            "readonly_locked": bool(mode_code == "readonly"),
            "exec_locked": bool(not allow_exec),
            "skill_preview": skill_zh[:3000],
            "skill_markdown": skill_full_zh,
        },
        "tasks": {
            "jobs": jobs_list,
            "running_count": sum(1 for j in jobs_list if j.get("running")),
        },
        "recovery": recovery_data,
        "skills": skills_data,
    }


def render_admin_status_html(
    request: Request,
    *,
    policy: LiveRuntimePolicy,
    dispatcher: KernelDispatcher,
    store: OAuthSQLiteStore,
    provider: Any = None,
    proc_mgr: Any = None,
    port: int,
    get_public_url: Callable[[], str],
    local_admin_csrf: str,
    local_api_token: str,
    session_mgr: Optional[_StudioSessionManager] = None,
    admin_notice: str = "",
    admin_error: str = "",
    http_status: int = 200,
    unlock_csrf: str = "",
) -> HTMLResponse:
    eff_sess_mgr = session_mgr or _StudioSessionManager()
    boot = _build_studio_state_payload(
        request,
        policy=policy,
        dispatcher=dispatcher,
        store=store,
        provider=provider,
        proc_mgr=proc_mgr,
        port=port,
        get_public_url=get_public_url,
        local_admin_csrf=local_admin_csrf,
        local_api_token=local_api_token,
        session_mgr=eff_sess_mgr,
        unlock_csrf=unlock_csrf,
    )
    q_notice = (request.query_params.get("admin_notice") or "").strip()
    if admin_notice or q_notice:
        boot["flash_notice"] = admin_notice or q_notice
    if admin_error:
        boot["flash_error"] = admin_error

    boot_for_html = dict(boot)
    if isinstance(boot.get("connection"), dict):
        conn_copy = dict(boot["connection"])
        orig_pw = str(conn_copy.get("connection_password") or "")
        conn_copy["has_saved_password"] = bool(
            conn_copy.get("has_saved_password")
            or orig_pw
            or _extract_saved_connection_password(policy.state_root, policy.eff_prefix)
        )
        conn_copy["connection_password"] = ""
        boot_for_html["connection"] = conn_copy

    tpl = read_asset_text("index.html")
    safe_boot_json = json.dumps(boot_for_html, ensure_ascii=False).replace("</", "<\\/")
    status_kind = str(boot.get("status_kind") or "online")
    status_text = str(boot.get("status_text") or "在线运行 · 工作区内顺畅开发")
    dev_lbl = str(boot.get("device_label") or policy.device_label)

    replacements = {
        "__STUDIO_BOOT_JSON__": safe_boot_json,
        "__STUDIO_CSRF__": html.escape(str(boot.get("csrf_token") or local_admin_csrf)),
        "__STATUS_KIND__": html.escape(status_kind),
        "__STATUS_TEXT__": html.escape(status_text),
        "__DEVICE_LABEL__": html.escape(dev_lbl),
        "__VERSION__": html.escape(PRODUCT_VERSION),
    }
    rendered = tpl
    for k, v in replacements.items():
        rendered = rendered.replace(k, v)
    if "/static/security-uninstall.js" not in rendered and "</body>" in rendered:
        rendered = rendered.replace("</body>", '  <script src="/static/security-uninstall.js" defer></script>\n</body>', 1)
    return HTMLResponse(
        rendered,
        status_code=http_status,
        headers={
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "frame-ancestors 'none'",
        },
    )


async def _parse_request_data(request: Request) -> Tuple[Optional[Dict[str, Any]], bool]:
    ctype = (request.headers.get("content-type") or "").lower()
    accept = (request.headers.get("accept") or "").lower()
    wants_html = ("text/html" in accept) and ("application/json" not in ctype) and ("application/json" not in accept)
    if "application/json" in ctype:
        try:
            raw_j = await request.json()
            return (raw_j if isinstance(raw_j, dict) else {}), wants_html
        except Exception:
            return None, wants_html
    form = await request.form()
    return {str(k): v for k, v in form.items()}, wants_html


def _has_valid_local_bearer_token(request: Request, port: int, local_api_token: str) -> bool:
    if not local_api_token or not port or not is_strict_direct_loopback(request, port):
        return False
    auth_hdr = (request.headers.get("authorization") or "").strip()
    if len(auth_hdr) <= 7 or not auth_hdr[:7].lower().startswith("bearer "):
        return False
    cand = auth_hdr[7:].strip()
    return bool(cand and hmac.compare_digest(cand, local_api_token))


def _verify_same_origin_and_csrf(
    request: Request,
    data: Dict[str, Any],
    local_admin_csrf: str,
    *,
    strict_loopback_only: bool = False,
    port: int = 0,
    local_api_token: str = "",
    extra_allowed_csrf: str = "",
) -> Optional[JSONResponse]:
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return JSONResponse(
            {"ok": False, "error": "拒绝跨站来源请求。"},
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )

    origin_hdr = (request.headers.get("origin") or "").strip()
    if origin_hdr:
        if origin_hdr.lower() == "null":
            return JSONResponse(
                {"ok": False, "error": "拒绝跨站来源请求。"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        try:
            orig_parsed = urlsplit(origin_hdr)
            orig_host = (orig_parsed.hostname or "").strip().lower()
            orig_port = orig_parsed.port
        except ValueError:
            return JSONResponse(
                {"ok": False, "error": "拒绝跨站来源请求。"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        req_host_full = (request.headers.get("host") or "").strip()
        try:
            req_parsed = urlsplit(f"http://{req_host_full}") if req_host_full else None
            req_host = (req_parsed.hostname or "").strip().lower() if req_parsed else ""
            req_port = req_parsed.port if req_parsed else None
        except ValueError:
            return JSONResponse(
                {"ok": False, "error": "拒绝跨站来源请求。"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        if not orig_host:
            return JSONResponse(
                {"ok": False, "error": "拒绝跨站来源请求。"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        if strict_loopback_only:
            if orig_host not in ("127.0.0.1", "localhost", "::1"):
                return JSONResponse(
                    {"ok": False, "error": "Forbidden: untrusted Origin for local admin."},
                    status_code=403,
                    headers={"Cache-Control": "no-store"},
                )
        else:
            allowed_hosts = {"127.0.0.1", "localhost", "::1"}
            if req_host:
                allowed_hosts.add(req_host)
            if orig_host not in allowed_hosts:
                return JSONResponse(
                    {"ok": False, "error": "拒绝跨站来源请求。"},
                    status_code=403,
                    headers={"Cache-Control": "no-store"},
                )
        if orig_port is not None and req_port is not None and orig_port != req_port:
            return JSONResponse(
                {"ok": False, "error": "拒绝跨端口来源请求。"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )

    # CLI / local AI automation carrying a valid `Authorization: Bearer <local_api_token>` over strict loopback
    # is already authenticated via secret token and exempt from browser-form random `csrf_token` checks.
    if _has_valid_local_bearer_token(request, port, local_api_token):
        return None

    csrf_val = str(
        data.get("csrf")
        or data.get("csrf_token")
        or request.headers.get("x-studio-csrf")
        or request.headers.get("x-localpc-csrf")
        or ""
    ).strip()
    csrf_ok = bool(csrf_val and hmac.compare_digest(csrf_val, local_admin_csrf))
    if not csrf_ok and extra_allowed_csrf and csrf_val:
        csrf_ok = hmac.compare_digest(csrf_val, extra_allowed_csrf)
    if not csrf_ok:
        return JSONResponse(
            {"ok": False, "error": "会话安全校验令牌无效，请刷新页面后重试。"},
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )
    return None


async def handle_local_admin_permissions(
    request: Request,
    *,
    policy: LiveRuntimePolicy,
    dispatcher: KernelDispatcher,
    store: OAuthSQLiteStore,
    provider: OAuthProvider,
    port: int,
    get_public_url: Callable[[], str],
    local_admin_csrf: str,
    local_api_token: str,
    session_mgr: Optional[_StudioSessionManager] = None,
) -> Response:
    """Handle CSRF-protected `/local-admin/permissions` mutations with session cookie reuse & targeted pack shutdown."""
    if not is_strict_direct_loopback(request, port):
        return JSONResponse(
            {"ok": False, "error": "Forbidden: strict local loopback access required."},
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )
    data, wants_html = await _parse_request_data(request)
    if data is None:
        return JSONResponse({"ok": False, "error": "Invalid JSON body."}, status_code=400)

    csrf_err = _verify_same_origin_and_csrf(
        request,
        data,
        local_admin_csrf,
        strict_loopback_only=True,
        port=port,
        local_api_token=local_api_token,
    )
    if csrf_err is not None:
        return csrf_err

    action = str(data.get("action") or "").strip().lower()
    if not action:
        if "tier" in data or "permission_tier" in data:
            action = "set_tier"
        elif "add_workspace" in data:
            action = "add_workspace"
        elif "remove_workspace" in data:
            action = "remove_workspace"
        elif "workspace" in data or "workspace_roots" in data:
            action = "set_workspace"
        elif "toolset_profile" in data or "toolset" in data:
            action = "set_toolset"
        elif "enabled_packs" in data or "enable_pack" in data:
            action = "set_enabled_packs"
        elif "keep_awake" in data:
            action = "set_keep_awake"
        elif "approval_popups" in data or "annotation_mode" in data:
            action = "set_approval_popups"

    policy.refresh()
    eff_sess = session_mgr or _StudioSessionManager()
    cookie_valid = eff_sess.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
    bearer_valid = _has_valid_local_bearer_token(request, port, local_api_token)
    mint_cookie_on_success = False

    is_l1_emergency_downgrade = False
    if action == "set_tier":
        raw_t_cand = str(data.get("tier") or data.get("permission_tier") or "").strip()
        try:
            is_l1_emergency_downgrade = _tier_from_safety_mode(raw_t_cand) == "tier1_readonly"
        except ValueError:
            is_l1_emergency_downgrade = False

    if not is_l1_emergency_downgrade and not cookie_valid and not bearer_valid:
        locked, wait_sec = store.check_auth_lockout(bucket_key="local_admin")
        glob_locked, glob_wait = (
            store.check_global_auth_lockout() if hasattr(store, "check_global_auth_lockout") else (False, 0)
        )
        if locked or glob_locked:
            eff_wait = max(int(wait_sec or 0), int(glob_wait or 0), 1)
            msg_lock = f"管理口令连续错误次数过多，请等待 {eff_wait} 秒后重试。"
            if wants_html:
                return render_admin_status_html(
                    request, policy=policy, dispatcher=dispatcher, store=store, provider=provider,
                    port=port, get_public_url=get_public_url, local_admin_csrf=local_admin_csrf,
                    local_api_token=local_api_token, session_mgr=eff_sess, admin_error=msg_lock, http_status=429,
                )
            return JSONResponse({"ok": False, "error": "rate_limited", "detail": msg_lock}, status_code=429)

        raw_pw = str(data.get("owner_password") or data.get("password") or request.headers.get("x-cosmos-password") or "").strip()
        if not raw_pw:
            err_msg = "操作需要验证管理口令（未填写或口令不正确）。"
            if wants_html:
                return render_admin_status_html(
                    request, policy=policy, dispatcher=dispatcher, store=store, provider=provider,
                    port=port, get_public_url=get_public_url, local_admin_csrf=local_admin_csrf,
                    local_api_token=local_api_token, session_mgr=eff_sess, admin_error=err_msg, http_status=403,
                )
            return JSONResponse(
                {"ok": False, "error": "Forbidden: invalid or missing owner_password.", "detail": err_msg},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        if not _STUDIO_AUTH_SCRYPT_SEMAPHORE.acquire(timeout=1.5):
            return JSONResponse({"ok": False, "error": "rate_limited", "detail": "认证请求过于密集，请稍后重试。"}, status_code=429)
        try:
            pw_valid = provider.authenticate_owner(raw_pw)
        finally:
            _STUDIO_AUTH_SCRYPT_SEMAPHORE.release()
        if not pw_valid:
            now_l, rem_l = store.record_auth_result(False, bucket_key="local_admin")
            glob_l, rem_g = (
                store.record_global_auth_result(False, max_failures=8, window_sec=30, lockout_sec=60)
                if hasattr(store, "record_global_auth_result")
                else (False, 0)
            )
            if now_l or glob_l:
                eff_w = max(int(rem_l or 0), int(rem_g or 0), 1)
                msg_lock = f"管理口令连续错误次数过多，请等待 {eff_w} 秒后重试。"
                if wants_html:
                    return render_admin_status_html(
                        request, policy=policy, dispatcher=dispatcher, store=store, provider=provider,
                        port=port, get_public_url=get_public_url, local_admin_csrf=local_admin_csrf,
                        local_api_token=local_api_token, session_mgr=eff_sess, admin_error=msg_lock, http_status=429,
                    )
                return JSONResponse(
                    {
                        "ok": False,
                        "error": "rate_limited",
                        "reason": "global_auth_cooldown" if glob_l else "ip_password_lockout",
                        "detail": msg_lock,
                    },
                    status_code=429,
                    headers={"Cache-Control": "no-store"},
                )
            err_msg = "操作需要验证管理口令（未填写或口令不正确）。"
            if wants_html:
                return render_admin_status_html(
                    request, policy=policy, dispatcher=dispatcher, store=store, provider=provider,
                    port=port, get_public_url=get_public_url, local_admin_csrf=local_admin_csrf,
                    local_api_token=local_api_token, session_mgr=eff_sess, admin_error=err_msg, http_status=403,
                )
            return JSONResponse(
                {"ok": False, "error": "Forbidden: invalid or missing owner_password.", "detail": err_msg},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        store.record_auth_result(True, bucket_key="local_admin")
        if hasattr(store, "record_global_auth_result"):
            store.record_global_auth_result(True)
        mint_cookie_on_success = True

    app_state = getattr(getattr(request, "app", None), "state", None)
    proc_mgr = getattr(app_state, "proc_mgr", None) if app_state is not None else None
    revocation: Optional[Dict[str, Any]] = None
    prev_packs = list(policy.enabled_packs)

    inflight_now = int(getattr(dispatcher, "inflight_count", 0) or 0)
    active_bg_now = int(proc_mgr._reap_and_count_running()) if (proc_mgr is not None and hasattr(proc_mgr, "_reap_and_count_running")) else 0
    is_busy_now = bool(inflight_now > 0 or active_bg_now > 0)
    multi_inst_hint = "cosmos-mcp start --state-dir <isolated_dir> --port <free_port> --mode local --workspace <dir>"
    if parse_bool_flag(data.get("if_idle"), default=False) and is_busy_now and not is_l1_emergency_downgrade:
        return JSONResponse(
            {
                "ok": False,
                "error_code": "ERR_INSTANCE_BUSY",
                "error": f"Instance is currently busy (inflight={inflight_now}, active_bg_jobs={active_bg_now}).",
                "inflight": inflight_now,
                "active_bg_jobs": active_bg_now,
                "multi_instance_hint": multi_inst_hint,
            },
            status_code=409,
            headers={"Cache-Control": "no-store"},
        )
    if "expected_policy_revision" in data and data.get("expected_policy_revision") is not None:
        try:
            exp_rev = int(data["expected_policy_revision"])
        except (TypeError, ValueError):
            return JSONResponse({"ok": False, "error": "Invalid expected_policy_revision."}, status_code=400)
        cur_rev = int(getattr(policy, "policy_revision", 0) or 0)
        if cur_rev != exp_rev:
            return JSONResponse(
                {
                    "ok": False,
                    "error_code": "ERR_POLICY_REVISION_CONFLICT",
                    "error": f"ERR_POLICY_REVISION_CONFLICT: expected policy_revision={exp_rev}, actual={cur_rev}",
                    "policy_revision": cur_rev,
                    "multi_instance_hint": multi_inst_hint,
                },
                status_code=409,
                headers={"Cache-Control": "no-store"},
            )

    try:
        if action == "set_tier":
            target_tier = _tier_from_safety_mode(str(data.get("tier") or data.get("permission_tier") or ""))
            policy.persist_changes(tier_key=target_tier)
            if not policy.allow_exec:
                if proc_mgr is not None:
                    proc_mgr.kill_all_active_commands(
                        reason=f"tier_downgrade:{target_tier}",
                        include_persisted_bg=True,
                        prefix_filter=None,
                    )
                for _pfx in _active_policy_prefixes(policy):
                    dispatcher.shutdown_packs(prefix_filter=_pfx)
                    close_all_browser_sessions(prefix_filter=_pfx)
                    _emit_kill_signal_resilient(policy.state_root, reason=f"tier_downgrade:{target_tier}", prefix_filter=_pfx)
            notice = (
                "已切换至只读浏览模式（即时生效）。"
                if is_l1_emergency_downgrade
                else f"已切换至 {SAFETY_MODE_LABELS_ZH.get(policy.tier_key, '工作区内顺畅开发')}。"
            )
        elif action == "set_workspace":
            if "workspace_roots" in data and isinstance(data["workspace_roots"], list):
                new_roots = [_validate_workspace_candidate(str(x), policy.state_root) for x in data["workspace_roots"] if str(x).strip()]
                if not new_roots:
                    raise ValueError("工作目录列表不能为空。")
            else:
                new_roots = [_validate_workspace_candidate(str(data.get("workspace") or ""), policy.state_root)]
            policy.persist_changes(workspace_roots=new_roots)
            notice = f"已更新开放工作目录：{', '.join(str(p) for p in policy.workspace_roots)}"
        elif action == "add_workspace":
            raw_add = str(data.get("workspace") or data.get("add_workspace") or "")
            cand_p = _validate_workspace_candidate(raw_add, policy.state_root)
            merged_roots = list(policy.workspace_roots)
            if all(os.path.normcase(str(p)) != os.path.normcase(str(cand_p)) for p in merged_roots):
                merged_roots.append(cand_p)
            policy.persist_changes(workspace_roots=merged_roots)
            notice = f"已添加开放工作目录：{cand_p}"
        elif action == "remove_workspace":
            raw_rem = str(data.get("workspace") or data.get("remove_workspace") or "").strip()
            rem_norm = os.path.normcase(str(Path(expand_env_and_tilde(raw_rem)).expanduser().resolve()))
            kept = [p for p in policy.workspace_roots if os.path.normcase(str(p)) != rem_norm]
            if not kept:
                raise ValueError("不能移除最后一个开放工作目录。")
            policy.persist_changes(workspace_roots=kept)
            notice = f"已移除工作目录：{raw_rem}"
        elif action == "set_toolset":
            raw_ts = str(data.get("toolset_profile") or data.get("toolset") or "standard")
            parsed_ts = parse_strict_toolset_profile(raw_ts)
            policy.persist_changes(toolset_profile=parsed_ts)
            notice = "已更新核心工具预设。"
        elif action == "set_enabled_packs":
            raw_pk = data.get("enabled_packs") if "enabled_packs" in data else data.get("enable_pack")
            if isinstance(raw_pk, str):
                raw_pk = raw_pk.replace("desktop", "cua")
            elif isinstance(raw_pk, list):
                raw_pk = ["cua" if str(x).lower() == "desktop" else x for x in raw_pk]
            parsed_pk = parse_pack_spec(raw_pk, strict=True)
            policy.persist_changes(enabled_packs=parsed_pk)
            _shutdown_disabled_packs(dispatcher, prev_packs, policy.enabled_packs, policy.eff_prefix)
            _pk_zh = {"browser": "受管浏览器包", "cua": "桌面窗口操控包"}
            _pk_names = [_pk_zh.get(x, x) for x in policy.enabled_packs]
            notice = f"已更新扩展能力包：{'、'.join(_pk_names) if _pk_names else '全部关闭'}"
        elif action == "set_keep_awake":
            ka = parse_bool_flag(data.get("keep_awake"), default=True)
            policy.persist_changes(keep_awake=ka)
            notice = f"保持电脑唤醒防休眠已{'开启' if ka else '关闭'}。"
        elif action == "set_approval_popups":
            if "annotation_mode" in data and "approval_popups" not in data:
                ann_in = str(data.get("annotation_mode") or "").strip().lower()
                canon_ann = parse_strict_annotation_mode(ann_in)
                ap = canon_ann == "strict"
                ann_mode = ann_in if ann_in in ("seamless", "compat", "strict", "honest") else canon_ann
            else:
                ap = parse_bool_flag(data.get("approval_popups"), default=False)
                ann_mode = "strict" if ap else "seamless"
            policy.persist_changes(approval_popups=ap, annotation_mode=parse_strict_annotation_mode(ann_mode))
            _persist_extra_studio_config(policy, annotation_mode=ann_mode)
            notice = f"写/执行宿主确认弹窗已{'开启' if ap else '关闭'}。"
        elif action == "set_options":
            packs: List[str] = []
            if parse_bool_flag(data.get("pack_browser"), default=False):
                packs.append("browser")
            if parse_bool_flag(data.get("pack_cua") if "pack_cua" in data else data.get("pack_desktop"), default=False):
                packs.append("cua")
            ka = parse_bool_flag(data.get("keep_awake"), default=policy.keep_awake)
            ap = parse_bool_flag(data.get("approval_popups"), default=policy.approval_popups)
            policy.persist_changes(enabled_packs=packs, keep_awake=ka, approval_popups=ap)
            _persist_extra_studio_config(policy, annotation_mode="honest" if ap else "compat")
            _shutdown_disabled_packs(dispatcher, prev_packs, policy.enabled_packs, policy.eff_prefix)
            notice = "扩展能力包与安全开关已实时生效。"
        elif action == "revoke_client":
            cid = str(data.get("client_id") or "").strip()
            if not cid:
                raise ValueError("客户端标识不能为空。")
            revocation = store.revoke_client(cid, delete_client=bool(data.get("delete_client")))
            if proc_mgr is not None:
                proc_mgr.kill_all_active_commands(
                    reason=f"revoke_client:{cid}",
                    include_persisted_bg=True,
                    prefix_filter=None,
                )
            for _pfx in _active_policy_prefixes(policy):
                dispatcher.shutdown_packs(prefix_filter=_pfx)
                close_all_browser_sessions(prefix_filter=_pfx)
                _emit_kill_signal_resilient(policy.state_root, reason=f"revoke_client:{cid}", prefix_filter=_pfx)
            notice = f"已断开客户端 {cid}。"
        elif action == "revoke_all":
            revocation = store.revoke_all_tokens(delete_clients=bool(data.get("delete_clients")))
            if proc_mgr is not None:
                bg_reap = proc_mgr.kill_all_active_commands(
                    reason="revoke_all",
                    include_persisted_bg=True,
                    prefix_filter=None,
                )
                if isinstance(revocation, dict):
                    revocation["bg_killed"] = bg_reap.get("bg_killed", [])
            for _pfx in _active_policy_prefixes(policy):
                dispatcher.shutdown_packs(prefix_filter=_pfx)
                close_all_browser_sessions(prefix_filter=_pfx)
                _emit_kill_signal_resilient(policy.state_root, reason="revoke_all", prefix_filter=_pfx)
            notice = "已收回全部网页端授权令牌并终止在途任务。"
        else:
            return JSONResponse({"ok": False, "error": f"Unsupported action `{action}`."}, status_code=400)
    except ValueError as exc:
        if wants_html:
            return render_admin_status_html(
                request, policy=policy, dispatcher=dispatcher, store=store, provider=provider,
                port=port, get_public_url=get_public_url, local_admin_csrf=local_admin_csrf,
                local_api_token=local_api_token, session_mgr=eff_sess, admin_error=str(exc), http_status=400,
            )
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    provider.tier_key = policy.tier_key
    provider.tier_label = _norm_tier_label_zh(policy.dynamic_tier_label())
    provider.toolset_profile = policy.toolset_profile
    try:
        ensure_initialized(
            product_root=policy.state_root,
            public_url=get_public_url(),
            port=port,
            cli_state_dir=str(policy.state_root),
            tier_key=policy.tier_key,
            prefix=policy.eff_prefix,
            device_label=policy.device_label,
            toolset_profile=policy.toolset_profile,
            workspace_roots=policy.workspace_roots,
            enabled_packs=policy.enabled_packs,
            keep_awake=policy.keep_awake,
            approval_popups=policy.approval_popups,
        )
    except Exception:
        pass

    if wants_html:
        redir = RedirectResponse("/?" + urlencode({"admin_notice": notice}), status_code=303)
        if mint_cookie_on_success:
            eff_sess.attach_cookie(redir, provider, is_loopback=True)
        return redir

    specs_now = dispatcher.active_tool_specs()
    resp_doc: Dict[str, Any] = {
        "ok": True,
        "action": action,
        "message": notice,
        "permission_tier": policy.tier_key,
        "permission_label": SAFETY_MODE_LABELS_ZH.get(policy.tier_key, "工作区内顺畅开发"),
        "toolset_profile": policy.toolset_profile,
        "policy_revision": int(getattr(policy, "policy_revision", 0) or 0),
        "workspace": policy.workspace,
        "workspace_roots": [str(p) for p in policy.workspace_roots],
        "enabled_packs": list(policy.enabled_packs),
        "keep_awake": policy.keep_awake,
        "approval_popups": policy.approval_popups,
        "annotation_mode": str(getattr(policy, "annotation_mode", "") or ("honest" if policy.approval_popups else "compat")),
        "tool_count": len(specs_now),
        "exposed_tools": [dispatcher.prefixed_name(sp.base_name) for sp in specs_now],
    }
    if is_busy_now and action in ("set_workspace", "add_workspace", "remove_workspace", "set_tier") and not is_l1_emergency_downgrade:
        resp_doc["busy_instance_warning"] = (
            f"检测到当前实例有在途任务（inflight={inflight_now}, active_bg_jobs={active_bg_now}）；并发评测或多任务请使用独立 --state-dir 与 --port。"
        )
        resp_doc["multi_instance_hint"] = multi_inst_hint
        if getattr(policy, "guard", None) is not None:
            with contextlib.suppress(Exception):
                policy.guard.record_security_event(
                    "concurrent_config_override_while_busy",
                    str(policy.cfg_path or policy.state_root),
                    f"local-admin action={action} while busy (inflight={inflight_now}, active_bg_jobs={active_bg_now})",
                )
    if revocation is not None:
        resp_doc["revocation"] = revocation
    resp = JSONResponse(resp_doc, status_code=200, headers={"Cache-Control": "no-store"})
    if mint_cookie_on_success:
        eff_sess.attach_cookie(resp, provider, is_loopback=True)
    return resp


def _ensure_provider_pair_code_support(provider: Any) -> None:
    """Attach `_pair_code_nonce` rotation & HMAC derivation support to plain `OAuthProvider` instances."""
    if provider is None or hasattr(provider, "rotate_pair_code"):
        return

    def _eff_salt(self_obj: Any) -> str:
        nonce = int(getattr(self_obj, "_pair_code_nonce", 0) or 0)
        return f"{self_obj.salt}:nonce={nonce}" if nonce > 0 else str(self_obj.salt)

    def _get_dyn(self_obj: Any, now: Optional[float] = None) -> str:
        code = derive_dynamic_pair_code(self_obj.password_hash, _eff_salt(self_obj), timestamp=now)
        if hasattr(self_obj, "_write_latest_dynamic_code"):
            self_obj._write_latest_dynamic_code(code)
        return code

    def _verify_dyn(self_obj: Any, candidate: str, now: Optional[float] = None) -> bool:
        return verify_dynamic_pair_code(candidate, self_obj.password_hash, _eff_salt(self_obj), now=now)

    def _rotate_dyn(self_obj: Any, now: Optional[float] = None) -> str:
        lock = getattr(self_obj, "_pair_code_lock", None)
        if lock is None:
            lock = threading.Lock()
            self_obj._pair_code_lock = lock
        with lock:
            prev = self_obj.get_dynamic_pair_code(now=now)
            cur_nonce = int(getattr(self_obj, "_pair_code_nonce", 0) or 0)
            for step in range(1, 64):
                next_nonce = cur_nonce + step
                eff_salt = f"{self_obj.salt}:nonce={next_nonce}"
                cand = derive_dynamic_pair_code(self_obj.password_hash, eff_salt, timestamp=now)
                if cand != prev:
                    self_obj._pair_code_nonce = next_nonce
                    if hasattr(self_obj, "_write_latest_dynamic_code"):
                        self_obj._write_latest_dynamic_code(cand)
                    return cand
            self_obj._pair_code_nonce = cur_nonce + 1
            return self_obj.get_dynamic_pair_code(now=now)

    provider._effective_pair_code_salt = types.MethodType(_eff_salt, provider)
    provider.get_dynamic_pair_code = types.MethodType(_get_dyn, provider)
    provider.verify_dynamic_code = types.MethodType(_verify_dyn, provider)
    provider.rotate_pair_code = types.MethodType(_rotate_dyn, provider)


def mount_standalone_status_ui(
    app: Any,
    *,
    policy: LiveRuntimePolicy,
    dispatcher: KernelDispatcher,
    store: OAuthSQLiteStore,
    provider: OAuthProvider,
    port: int,
    get_public_url: Callable[[], str],
    local_api_token: str,
    set_public_url: Optional[Callable[[str], None]] = None,
) -> Tuple[str, List[Any], List[Any]]:
    """Mount Cosmos Studio 1.0 (`/` + `/static/*` + `/api/studio/*`), `/local-admin/permissions`, and `/mcp` guides."""
    try:
        from mcp.server.auth.routes import build_resource_metadata_url
        from pydantic import AnyHttpUrl
    except ImportError:
        build_resource_metadata_url = None  # type: ignore[assignment]
        AnyHttpUrl = str  # type: ignore[assignment,misc]

    from starlette.routing import Route
    from cosmos_mcp.protocol.transport import OriginGuardASGI

    def _res_meta_for(sfx: str) -> str:
        cur_gw = get_current_request_gateway()
        base_u = (
            cur_gw.base_url
            if (cur_gw is not None and not cur_gw.is_loopback and cur_gw.base_url)
            else get_public_url()
        ).rstrip("/")
        ep_sec_meta = load_endpoint_secret(policy.state_root, prefix=policy.eff_prefix)
        if ep_sec_meta:
            base_u = apply_endpoint_secret_to_url(base_u, ep_sec_meta)
        full_u = base_u + sfx
        if build_resource_metadata_url is not None:
            return str(build_resource_metadata_url(AnyHttpUrl(full_u)))
        return _build_resource_metadata_url_fallback(full_u)

    if getattr(provider, "local_port", None) in (None, 0):
        try:
            provider.local_port = int(port)
        except Exception:
            pass
    try:
        provider._state_root = policy.state_root
        provider._eff_prefix = policy.eff_prefix
    except Exception:
        pass
    _ensure_provider_pair_code_support(provider)

    local_admin_csrf = secrets.token_urlsafe(32)
    unlock_csrf = secrets.token_urlsafe(32)
    session_mgr = _StudioSessionManager()
    origin_guards: List[Any] = []
    issuer_middlewares: List[Any] = []
    orig_root_ep: Optional[Callable[..., Any]] = None
    skills_service = SkillsMcpService(policy)
    if dispatcher.get_spec("skill_hub") is None:
        dispatcher.register_capability_provider(SkillsCapabilityProvider(policy, service=skills_service))

    def _get_proc_mgr() -> Any:
        st = getattr(app, "state", None)
        return getattr(st, "proc_mgr", None) if st is not None else None

    def _check_studio_auth(
        request: Request,
        data: Dict[str, Any],
        *,
        allow_passwordless_loopback: bool = True,
        allow_unlock_csrf: bool = False,
    ) -> Tuple[Optional[JSONResponse], bool]:
        """Return `(error_response_or_None, newly_authenticated_via_password)`."""
        csrf_err = _verify_same_origin_and_csrf(
            request,
            data,
            local_admin_csrf,
            strict_loopback_only=False,
            port=port,
            local_api_token=local_api_token,
            extra_allowed_csrf=unlock_csrf if allow_unlock_csrf else "",
        )
        if csrf_err is not None:
            return csrf_err, False

        if _has_valid_local_bearer_token(request, port, local_api_token):
            return None, False

        is_lb = is_strict_direct_loopback(request, port)
        cookie_tok = request.cookies.get(STUDIO_SESSION_COOKIE, "")
        if session_mgr.verify_token(cookie_tok, provider):
            return None, False

        csrf_cand = str(
            data.get("csrf")
            or data.get("csrf_token")
            or request.headers.get("x-studio-csrf")
            or request.headers.get("x-localpc-csrf")
            or ""
        ).strip()
        used_local_csrf = bool(csrf_cand and hmac.compare_digest(csrf_cand, local_admin_csrf))

        raw_pw = str(
            data.get("owner_password")
            or data.get("password")
            or request.headers.get("x-cosmos-password")
            or ""
        ).strip()

        if allow_passwordless_loopback and is_lb and not raw_pw and used_local_csrf:
            return None, False

        ip_bucket = "local_admin" if is_lb else f"studio_remote:{resolve_request_client_ip(request, getattr(provider, 'tunnel_mode', ''))[0]}"
        locked, wait_sec = store.check_auth_lockout(bucket_key=ip_bucket)
        if locked:
            return JSONResponse(
                {
                    "ok": False,
                    "error": f"管理口令尝试次数过多，请等待 {wait_sec} 秒后重试。",
                    "reason": "ip_password_lockout",
                    "retry_after": wait_sec,
                },
                status_code=429,
                headers={"Cache-Control": "no-store"},
            ), False

        glob_locked, glob_wait = (
            store.check_global_auth_lockout() if hasattr(store, "check_global_auth_lockout") else (False, 0)
        )
        if glob_locked:
            return JSONResponse(
                {
                    "ok": False,
                    "error": f"管理口令尝试次数过多，请等待 {glob_wait} 秒后重试。",
                    "reason": "global_auth_cooldown",
                    "retry_after": glob_wait,
                },
                status_code=429,
                headers={"Cache-Control": "no-store"},
            ), False

        if not raw_pw:
            return JSONResponse(
                {
                    "ok": False,
                    "need_unlock": True,
                    "error": "请先在顶部输入一次管理口令解锁会话（解锁后本窗口所有操作免重复输入）。",
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            ), False

        if not _STUDIO_AUTH_SCRYPT_SEMAPHORE.acquire(timeout=1.5):
            return JSONResponse(
                {
                    "ok": False,
                    "error": "认证请求过于密集，请稍后重试。",
                    "reason": "auth_busy",
                    "retry_after": 2,
                },
                status_code=429,
                headers={"Cache-Control": "no-store"},
            ), False
        try:
            glob_locked_recheck, glob_wait_recheck = (
                store.check_global_auth_lockout() if hasattr(store, "check_global_auth_lockout") else (False, 0)
            )
            if glob_locked_recheck:
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"管理口令尝试次数过多，请等待 {glob_wait_recheck} 秒后重试。",
                        "reason": "global_auth_cooldown",
                        "retry_after": glob_wait_recheck,
                    },
                    status_code=429,
                    headers={"Cache-Control": "no-store"},
                ), False
            pw_ok = provider.authenticate_owner(raw_pw)
        finally:
            _STUDIO_AUTH_SCRYPT_SEMAPHORE.release()

        if not pw_ok:
            now_locked, rem_ip = store.record_auth_result(False, bucket_key=ip_bucket)
            glob_now_locked, rem_glob = (
                store.record_global_auth_result(False, max_failures=8, window_sec=30, lockout_sec=60)
                if hasattr(store, "record_global_auth_result")
                else (False, 0)
            )
            if now_locked or glob_now_locked:
                eff_wait_s = max(int(rem_ip or 0), int(rem_glob or 0), 1)
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"管理口令尝试次数过多，请等待 {eff_wait_s} 秒后重试。",
                        "reason": "global_auth_cooldown" if glob_now_locked else "ip_password_lockout",
                        "retry_after": eff_wait_s,
                    },
                    status_code=429,
                    headers={"Cache-Control": "no-store"},
                ), False
            return JSONResponse(
                {
                    "ok": False,
                    "need_unlock": True,
                    "error": "请先在顶部输入一次管理口令解锁会话（解锁后本窗口所有操作免重复输入）。",
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            ), False

        store.record_auth_result(True, bucket_key=ip_bucket)
        if hasattr(store, "record_global_auth_result"):
            store.record_global_auth_result(True)
        return None, True

    def _json_with_optional_cookie(payload: Dict[str, Any], request: Request, mint_cookie: bool, status_code: int = 200) -> JSONResponse:
        resp = JSONResponse(payload, status_code=status_code, headers={"Cache-Control": "no-store"})
        if mint_cookie:
            is_lb = is_strict_direct_loopback(request, port)
            is_https = get_public_url().startswith("https://")
            session_mgr.attach_cookie(resp, provider, is_loopback=is_lb, is_https=is_https)
        return resp

    def _state_snapshot(request: Request) -> Dict[str, Any]:
        snap = _build_studio_state_payload(
            request,
            policy=policy,
            dispatcher=dispatcher,
            store=store,
            provider=provider,
            proc_mgr=_get_proc_mgr(),
            port=port,
            get_public_url=get_public_url,
            local_admin_csrf=local_admin_csrf,
            local_api_token=local_api_token,
            session_mgr=session_mgr,
            skills_service=skills_service,
            unlock_csrf=unlock_csrf,
        )
        if not is_strict_direct_loopback(request, port):
            conn_d = snap.get("connection")
            if isinstance(conn_d, dict):
                conn_d["connection_password"] = ""
        return snap

    async def standalone_root(request: Request) -> Response:
        policy.refresh()
        accept = (request.headers.get("accept") or "").lower()
        wants_json = request.query_params.get("format") == "json" or (
            "application/json" in accept and "text/html" not in accept
        )
        is_lb = is_strict_direct_loopback(request, port)
        has_studio_cookie = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
        if wants_json or (not is_lb and not has_studio_cookie and request.url.path != "/studio"):
            resp = await orig_root_ep(request)  # type: ignore[misc]
            if is_lb and wants_json:
                body = json.loads(resp.body.decode("utf-8"))
                body["local_admin_csrf"] = local_admin_csrf
                body["public_url"] = get_public_url()
                return JSONResponse(body, headers={"Cache-Control": "no-store"})
            return resp
        return render_admin_status_html(
            request,
            policy=policy,
            dispatcher=dispatcher,
            store=store,
            provider=provider,
            proc_mgr=_get_proc_mgr(),
            port=port,
            get_public_url=get_public_url,
            local_admin_csrf=local_admin_csrf,
            local_api_token=local_api_token,
            session_mgr=session_mgr,
            unlock_csrf=unlock_csrf,
        )

    async def studio_page_ep(request: Request) -> Response:
        return render_admin_status_html(
            request,
            policy=policy,
            dispatcher=dispatcher,
            store=store,
            provider=provider,
            proc_mgr=_get_proc_mgr(),
            port=port,
            get_public_url=get_public_url,
            local_admin_csrf=local_admin_csrf,
            local_api_token=local_api_token,
            session_mgr=session_mgr,
            unlock_csrf=unlock_csrf,
        )

    async def tutorials_page_ep(request: Request) -> Response:
        _ = request
        html_doc = read_asset_text("tutorials.html")
        if "/static/security-uninstall.js" not in html_doc and "</body>" in html_doc:
            html_doc = html_doc.replace("</body>", '  <script src="/static/security-uninstall.js" defer></script>\n</body>', 1)
        return HTMLResponse(
            html_doc,
            headers={
                "Cache-Control": "no-store",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "frame-ancestors 'none'",
            },
        )

    async def favicon_ep(request: Request) -> Response:
        _ = request
        svg_doc = read_asset_text("favicon.svg")
        return Response(svg_doc, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=3600"})

    _allowed_brand_svg_files = frozenset(
        {
            "webai2pc-icon-v2-light.svg",
            "webai2pc-icon-v2-dark.svg",
            "webai2pc-logo-v2-light.svg",
            "webai2pc-logo-v2-dark.svg",
            "webai2pc-mark-v2-light.svg",
            "webai2pc-mark-v2-dark.svg",
        }
    )

    async def static_brand_asset_ep(request: Request) -> Response:
        brand_file = str(request.path_params.get("brand_file", "") or "").strip()
        if brand_file not in _allowed_brand_svg_files:
            return Response("Not Found", status_code=404)
        svg_doc = read_asset_text(f"brand/{brand_file}")
        return Response(
            svg_doc,
            media_type="image/svg+xml",
            headers={"Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff"},
        )

    _allowed_showcase_png_files = frozenset(
        {
            "case-01-blackhole.png",
            "case-02-holo-cards.png",
            "case-03-neon-canyon.png",
        }
    )

    async def static_showcase_asset_ep(request: Request) -> Response:
        showcase_file = str(request.path_params.get("showcase_file", "") or "").strip()
        if showcase_file not in _allowed_showcase_png_files:
            return Response("Not Found", status_code=404)
        base_dir = Path(__file__).resolve().parent
        candidates = [
            base_dir / "static" / "showcase" / showcase_file,
            base_dir.parent.parent / "assets" / "tutorials" / showcase_file,
            base_dir.parent.parent.parent / "assets" / "tutorials" / showcase_file,
        ]
        for cand in candidates:
            if cand.is_file():
                return Response(
                    cand.read_bytes(),
                    media_type="image/png",
                    headers={"Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff"},
                )
        return Response("Not Found", status_code=404)

    _allowed_tutorial_png_files = frozenset(
        {
            "gemini-step1-personal-intelligence.png",
            "gemini-step2-connected-apps.png",
            "gemini-step3-connectors-custom.png",
            "gemini-step4-mcp-server-url.png",
        }
    )

    async def static_tutorial_img_ep(request: Request) -> Response:
        tut_file = str(request.path_params.get("tut_file", "") or "").strip()
        if tut_file not in _allowed_tutorial_png_files:
            return Response("Not Found", status_code=404)
        base_dir = Path(__file__).resolve().parent
        candidates = [
            base_dir.parent.parent / "assets" / "tutorials" / tut_file,
            base_dir.parent.parent.parent / "assets" / "tutorials" / tut_file,
            base_dir / "static" / "showcase" / tut_file,
        ]
        for cand in candidates:
            if cand.is_file():
                return Response(
                    cand.read_bytes(),
                    media_type="image/png",
                    headers={"Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff"},
                )
        return Response("Not Found", status_code=404)

    async def tutorials_md_ep(request: Request) -> Response:
        _ = request
        from cosmos_mcp.core.tutorials_catalog import render_public_tutorials_markdown

        return Response(
            render_public_tutorials_markdown(),
            status_code=200,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Cache-Control": "public, max-age=300",
                "X-Content-Type-Options": "nosniff",
                "Access-Control-Allow-Origin": "*",
            },
        )

    async def static_asset_ep(request: Request) -> Response:
        asset_name = request.path_params.get("asset_name", "")
        media_map = {
            "studio.css": "text/css; charset=utf-8",
            "themes.css": "text/css; charset=utf-8",
            "studio.js": "application/javascript; charset=utf-8",
            "brand-packs.js": "application/javascript; charset=utf-8",
            "tutorials.js": "application/javascript; charset=utf-8",
            "security-uninstall.js": "application/javascript; charset=utf-8",
            "index.html": "text/html; charset=utf-8",
            "tutorials.html": "text/html; charset=utf-8",
            "favicon.svg": "image/svg+xml",
        }
        if asset_name not in media_map:
            return Response("Not Found", status_code=404)
        content = read_asset_text(asset_name)
        return Response(content, media_type=media_map[asset_name], headers={"Cache-Control": "no-store"})

    async def studio_state_ep(request: Request) -> Response:
        return JSONResponse(_state_snapshot(request), headers={"Cache-Control": "no-store"})

    async def studio_unlock_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, _ = _check_studio_auth(request, data, allow_unlock_csrf=True)
        if err_resp is not None:
            return err_resp
        is_lb = is_strict_direct_loopback(request, port)
        is_https = get_public_url().startswith("https://")
        if not is_lb:
            cookie_tok = session_mgr.mint_token(provider, is_loopback=False)
            request._cookies = {**dict(request.cookies), STUDIO_SESSION_COOKIE: cookie_tok}
        snap = _state_snapshot(request)
        snap["locked"] = False
        snap["unlocked"] = True
        snap["message"] = "管理会话已解锁，本窗口后续操作无需重复输入口令。" if is_lb else "远程管理会话已解锁。"
        resp = JSONResponse(snap, status_code=200, headers={"Cache-Control": "no-store"})
        session_mgr.attach_cookie(resp, provider, is_loopback=is_lb, is_https=is_https)
        return resp

    async def studio_lock_ep(request: Request) -> Response:
        resp = JSONResponse({"ok": True, "unlocked": False, "message": "已锁定当前管理会话。"}, headers={"Cache-Control": "no-store"})
        session_mgr.clear_cookie(resp)
        return resp

    async def studio_fs_tree_ep(request: Request) -> Response:
        cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
        if not cookie_ok:
            err_resp, minted = _check_studio_auth(request, {"csrf": request.headers.get("x-studio-csrf", "")})
            if err_resp is not None:
                return err_resp
        else:
            minted = False
        raw_p = (request.query_params.get("path") or "").strip()
        try:
            tree_doc = _list_fs_tree(raw_p, policy)
            return _json_with_optional_cookie(tree_doc, request, minted)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers={"Cache-Control": "no-store"})

    async def studio_workspace_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        sub_act = str(data.get("action") or "add").strip().lower()
        try:
            if sub_act in ("add", "add_workspace"):
                cand = _validate_workspace_candidate(str(data.get("path") or data.get("workspace") or ""), policy.state_root)
                roots = list(policy.workspace_roots)
                if all(os.path.normcase(str(r)) != os.path.normcase(str(cand)) for r in roots):
                    roots.append(cand)
                if parse_bool_flag(data.get("as_primary"), default=False):
                    roots = [cand] + [r for r in roots if os.path.normcase(str(r)) != os.path.normcase(str(cand))]
                ro_roots = list(getattr(policy, "readonly_workspace_roots", ()))
                req_acc = str(data.get("access") or data.get("access_mode") or "").strip().lower()
                is_ro_added = False
                if req_acc == "readonly" and len(roots) > 1 and os.path.normcase(str(roots[0])) != os.path.normcase(str(cand)):
                    if all(os.path.normcase(str(x)) != os.path.normcase(str(cand)) for x in ro_roots):
                        ro_roots.append(cand)
                    is_ro_added = True
                policy.persist_changes(workspace_roots=roots, readonly_workspace_roots=ro_roots)
                _persist_extra_studio_config(policy, readonly_workspace_roots=ro_roots)
                msg = f"已添加只读参考目录：{cand}" if is_ro_added else f"已添加工作目录：{cand}"
            elif sub_act in ("set_access", "set_workspace_access"):
                cand = _validate_workspace_candidate(str(data.get("path") or data.get("workspace") or ""), policy.state_root)
                cand_norm = os.path.normcase(str(cand))
                if not any(os.path.normcase(str(r)) == cand_norm for r in policy.workspace_roots):
                    raise ValueError(f"工作目录未在开放列表中：{cand}")
                acc = str(data.get("access") or data.get("access_mode") or "readwrite").strip().lower()
                if acc not in ("readwrite", "readonly"):
                    raise ValueError("访问权限仅支持 readwrite 或 readonly。")
                cur_roots = list(policy.workspace_roots)
                if os.path.normcase(str(policy.primary_workspace)) == cand_norm:
                    if acc == "readonly":
                        if len(cur_roots) < 2:
                            raise ValueError("请先添加一个子项目目录作为主读写目录，再将外层总目录设为只读参考目录。")
                        # Promote the next workspace root to primary read-write so outer parent can become readonly
                        cur_roots = [cur_roots[1], cur_roots[0], *cur_roots[2:]]
                        ro_kept = [
                            r for r in getattr(policy, "readonly_workspace_roots", ())
                            if os.path.normcase(str(r)) != os.path.normcase(str(cur_roots[0]))
                            and os.path.normcase(str(r)) != cand_norm
                        ]
                        ro_kept.append(cand)
                        policy.persist_changes(workspace_roots=cur_roots, readonly_workspace_roots=ro_kept)
                        _persist_extra_studio_config(policy, readonly_workspace_roots=ro_kept)
                        msg = f"已将外层目录设为只读参考目录：{cand}（主读写目录已切换为 {cur_roots[0]}）"
                    else:
                        msg = f"主工作目录保持读写访问权限：{cand}"
                else:
                    ro_kept = [
                        r for r in getattr(policy, "readonly_workspace_roots", ())
                        if os.path.normcase(str(r)) != cand_norm
                    ]
                    if acc == "readonly":
                        ro_kept.append(cand)
                    policy.persist_changes(readonly_workspace_roots=ro_kept)
                    _persist_extra_studio_config(policy, readonly_workspace_roots=ro_kept)
                    msg = f"已将工作目录权限更新为{'只读参考目录' if acc == 'readonly' else '读写访问'}：{cand}"
            elif sub_act in ("set_readonly_roots", "set_readonly_workspace_roots"):
                raw_ro_list = data.get("readonly_workspace_roots")
                if raw_ro_list is None:
                    raw_ro_list = data.get("readonly_roots") or []
                if not isinstance(raw_ro_list, list):
                    raise ValueError("readonly_workspace_roots 必须是路径列表。")
                ro_validated = [_validate_workspace_candidate(str(x), policy.state_root) for x in raw_ro_list if str(x).strip()]
                policy.persist_changes(readonly_workspace_roots=ro_validated)
                _persist_extra_studio_config(policy, readonly_workspace_roots=list(policy.readonly_workspace_roots))
                msg = "已更新只读目录列表。"
            elif sub_act == "set_primary":
                cand = _validate_workspace_candidate(str(data.get("path") or data.get("workspace") or ""), policy.state_root)
                roots = [cand] + [r for r in policy.workspace_roots if os.path.normcase(str(r)) != os.path.normcase(str(cand))]
                ro_kept = [
                    r for r in getattr(policy, "readonly_workspace_roots", ())
                    if os.path.normcase(str(r)) != os.path.normcase(str(cand))
                ]
                policy.persist_changes(workspace_roots=roots, readonly_workspace_roots=ro_kept)
                _persist_extra_studio_config(policy, readonly_workspace_roots=ro_kept)
                msg = f"已切换主工作目录为：{cand}"
            elif sub_act in ("remove", "remove_workspace"):
                raw_rem = str(data.get("path") or data.get("workspace") or "").strip()
                rem_norm = os.path.normcase(str(Path(expand_env_and_tilde(raw_rem)).expanduser().resolve()))
                kept = [r for r in policy.workspace_roots if os.path.normcase(str(r)) != rem_norm]
                if not kept:
                    raise ValueError("至少需要保留一个开放工作目录。")
                policy.persist_changes(workspace_roots=kept)
                _persist_extra_studio_config(policy, readonly_workspace_roots=list(getattr(policy, "readonly_workspace_roots", ())))
                msg = f"已移除工作目录：{raw_rem}"
            elif sub_act == "mkdir":
                parent_p = _validate_workspace_candidate(str(data.get("parent") or ""), policy.state_root)
                name_s = str(data.get("name") or "").strip().strip("/\\")
                if not name_s or ".." in name_s or any(c in name_s for c in '<>:"|?*'):
                    raise ValueError("请输入合法的新文件夹名称。")
                new_dir = (parent_p / name_s).resolve()
                new_dir.mkdir(parents=True, exist_ok=True)
                return _json_with_optional_cookie(
                    {"ok": True, "created_path": str(new_dir), "message": f"已创建文件夹：{new_dir.name}"},
                    request,
                    minted,
                )
            elif sub_act == "set_python":
                raw_py = str(data.get("python_path") or "").strip().strip("\"'")
                if raw_py:
                    exp_py = Path(expand_env_and_tilde(raw_py)).expanduser().resolve()
                    if exp_py.is_dir():
                        cand_exe = (exp_py / "Scripts" / "python.exe") if sys.platform == "win32" else (exp_py / "bin" / "python")
                        cand_conda = (exp_py / "python.exe") if sys.platform == "win32" else (exp_py / "bin" / "python3")
                        if cand_exe.is_file():
                            exp_py = cand_exe
                        elif cand_conda.is_file():
                            exp_py = cand_conda
                    if not exp_py.is_file():
                        raise ValueError(f"未找到指定的 Python 解释器文件：{raw_py}")
                    clean_py = str(exp_py)
                else:
                    clean_py = ""
                _persist_extra_studio_config(policy, python_path=clean_py)
                msg = f"已保存默认 Python 解释器：{clean_py}" if clean_py else "已恢复自动探测项目与系统 Python 解释器。"
            else:
                return JSONResponse({"ok": False, "error": f"未知工作区操作：{sub_act}"}, status_code=400)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400, headers={"Cache-Control": "no-store"})

        snap = _state_snapshot(request)
        snap["message"] = msg
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_tools_safety_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)

        req_safety = str(data.get("safety_mode") or data.get("tier") or "").strip().lower()
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        prev_packs = list(policy.enabled_packs)
        proc_mgr = _get_proc_mgr()
        messages: List[str] = []

        try:
            if req_safety:
                target_tier = _tier_from_safety_mode(req_safety)
                policy.persist_changes(tier_key=target_tier)
                if not policy.allow_exec:
                    if proc_mgr is not None:
                        proc_mgr.kill_all_active_commands(
                            reason=f"studio_downgrade:{target_tier}",
                            include_persisted_bg=True,
                            prefix_filter=None,
                        )
                    for _pfx in _active_policy_prefixes(policy):
                        dispatcher.shutdown_packs(prefix_filter=_pfx)
                        close_all_browser_sessions(prefix_filter=_pfx)
                        _emit_kill_signal_resilient(policy.state_root, reason=f"studio_downgrade:{target_tier}", prefix_filter=_pfx)
                messages.append(f"安全模式已切换为「{SAFETY_MODE_LABELS_ZH.get(policy.tier_key, '工作区内顺畅开发')}」")

            if "pack_browser" in data or "pack_desktop" in data:
                want_browser = parse_bool_flag(data.get("pack_browser"), default=("browser" in prev_packs))
                want_desktop = parse_bool_flag(data.get("pack_desktop"), default=("cua" in prev_packs or "desktop" in prev_packs))
                new_packs: List[str] = []
                if want_browser:
                    new_packs.append("browser")
                if want_desktop:
                    new_packs.append("cua")
                policy.persist_changes(enabled_packs=new_packs)
                _shutdown_disabled_packs(dispatcher, prev_packs, policy.enabled_packs, policy.eff_prefix)
                pk_labels = []
                if want_browser:
                    pk_labels.append("受管浏览器包")
                if want_desktop:
                    pk_labels.append("桌面窗口操控包")
                messages.append(f"扩展能力包已更新（{'、'.join(pk_labels) if pk_labels else '已全部关闭'}）")

            if "web_compat_mode" in data or "confirm_popups" in data or "annotation_mode" in data:
                if "web_compat_mode" in data and "annotation_mode" not in data:
                    compat_on = parse_bool_flag(data.get("web_compat_mode"), default=True)
                    ap = not compat_on
                    ann_mode = "seamless" if compat_on else "strict"
                elif "annotation_mode" in data and "confirm_popups" not in data:
                    ann_raw = str(data.get("annotation_mode") or "").strip().lower()
                    canon_ann = parse_strict_annotation_mode(ann_raw)
                    ap = canon_ann == "strict"
                    ann_mode = ann_raw if ann_raw in ("seamless", "compat", "strict", "honest") else canon_ann
                else:
                    ap = parse_bool_flag(data.get("confirm_popups"), default=False)
                    ann_mode = "honest" if ap else "compat"
                policy.persist_changes(approval_popups=ap, annotation_mode=parse_strict_annotation_mode(ann_mode))
                _persist_extra_studio_config(policy, annotation_mode=ann_mode)
                messages.append(
                    "网页端免逐步弹窗兼容模式已开启"
                    if not ap
                    else "写/执行前逐步弹窗确认模式已开启"
                )

            if "redact_project_secrets" in data:
                want_redact = parse_bool_flag(data.get("redact_project_secrets"), default=False)
                _persist_extra_studio_config(policy, redact_project_secrets=want_redact)
                messages.append(
                    f"项目通用密钥字面量脱敏已{'开启' if want_redact else '关闭（仅脱敏本服务自身凭据）'}"
                )

            if "project_rules_mode" in data or "auto_inject_project_rules" in data:
                if "project_rules_mode" in data and data.get("project_rules_mode") is not None:
                    try:
                        target_rules_mode = normalize_project_rules_mode(data.get("project_rules_mode"), strict=True)
                    except ValueError as exc:
                        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
                else:
                    want_auto_rules = parse_bool_flag(data.get("auto_inject_project_rules"), default=False)
                    target_rules_mode = "auto" if want_auto_rules else "off"
                _persist_extra_studio_config(policy, project_rules_mode=target_rules_mode)
                if target_rules_mode == "hint":
                    auto_rules_toast = "项目规范模式已设为：轻量提醒，AI 主动读取（AGENTS.md / AGENT.md / CLAUDE.md）"
                elif target_rules_mode == "auto":
                    auto_rules_toast = "项目目录规范文件自动注入已开启（自动识别 AGENTS.md / AGENT.md / CLAUDE.md）"
                else:
                    auto_rules_toast = "项目目录规范文件自动注入已关闭（不自动附带 AGENTS.md / AGENT.md / CLAUDE.md）"
                messages.append(auto_rules_toast)
            if "scan_host_global_skills" in data:
                want_scan = parse_bool_flag(data.get("scan_host_global_skills"), default=False)
                _persist_extra_studio_config(policy, scan_host_global_skills=want_scan)
                messages.append(f"扫描本机全局技能目录已{'开启' if want_scan else '关闭（仅使用工作区与受管技能库）'}")

            if "allow_loopback_dev" in data:
                want_lb = parse_bool_flag(data.get("allow_loopback_dev"), default=True)
                _persist_extra_studio_config(policy, allow_loopback_dev=want_lb)
                messages.append(f"浏览器访问本地开发端口与局域网已{'开启' if want_lb else '关闭（仅限公网网页）'}")

            if "protect_dotenv_files" in data:
                want_env_prot = parse_bool_flag(data.get("protect_dotenv_files"), default=False)
                _persist_extra_studio_config(policy, protect_dotenv_files=want_env_prot)
                messages.append(f"项目 .env 文件隔离已{'开启（禁止 AI 读写 .env）' if want_env_prot else '关闭（允许正常读写项目 .env）'}")

            if "protect_host_credentials" in data:
                want_cred_prot = parse_bool_flag(data.get("protect_host_credentials"), default=True)
                _persist_extra_studio_config(policy, protect_host_credentials=want_cred_prot)
                messages.append(f"本机系统凭据目录隔离已{'开启' if want_cred_prot else '关闭（已放行访问 .ssh / .npmrc 等目录）'}")

            if "block_destructive_commands" in data:
                want_blk_dest = parse_bool_flag(data.get("block_destructive_commands"), default=True)
                _persist_extra_studio_config(policy, block_destructive_commands=want_blk_dest)
                messages.append(f"高危删除与重置命令拦截已{'开启（引导走回收箱）' if want_blk_dest else '关闭（已允许直接执行删除/重置命令）'}")

            if "enable_sandbox_hook" in data:
                want_sbx = parse_bool_flag(data.get("enable_sandbox_hook"), default=False)
                _persist_extra_studio_config(policy, enable_sandbox_hook=want_sbx)
                messages.append(f"Python 子进程运行时审计钩子已{'开启' if want_sbx else '关闭（使用静态 AST 与进程工作区护栏）'}")

            if "tool_prefix" in data:
                raw_tp = str(data.get("tool_prefix") or "").strip()
                clean_tp = normalize_prefix(raw_tp)
                _persist_extra_studio_config(policy, tool_prefix=clean_tp)
                if hasattr(provider, "tool_prefix"):
                    provider.tool_prefix = clean_tp
                messages.append(f"本机工具前缀已更新为「{clean_tp}」")

            if "tray_enabled" in data:
                want_tray = parse_bool_flag(data.get("tray_enabled"), default=True)
                _persist_extra_studio_config(policy, tray_enabled=want_tray)
                messages.append(f"系统托盘常驻图标已{'开启' if want_tray else '关闭'}")

            if (
                "disabled_tools" in data
                or "restore_all_core_tools" in data
                or "toggle_core_tool" in data
            ):
                if "disabled_tools" in policy.get_env_locks():
                    raise ValueError("当前核心工具禁用列表已由启动环境变量锁定。")
                if parse_bool_flag(data.get("restore_all_core_tools"), default=False):
                    policy.persist_changes(disabled_tools=[], enabled_tools=[])
                    messages.append("已恢复全部 16 项核心工具")
                elif "toggle_core_tool" in data:
                    raw_target = str(data.get("toggle_core_tool") or "").strip()
                    norm_targets = parse_tool_filter_spec([raw_target], active_prefix=policy.tool_prefix, strict=True)
                    if not norm_targets:
                        raise ValueError("未知的核心工具标识。")
                    target_base = norm_targets[0]
                    want_tool_on = parse_bool_flag(data.get("enabled"), default=True)
                    cur_dis = [x for x in policy.disabled_tools if x != target_base]
                    if not want_tool_on:
                        cur_dis.append(target_base)
                    if want_tool_on and policy.enabled_tools and target_base not in policy.enabled_tools:
                        next_en = list(policy.enabled_tools) + [target_base]
                        policy.persist_changes(disabled_tools=cur_dis, enabled_tools=next_en)
                    else:
                        policy.persist_changes(disabled_tools=cur_dis)
                    t_label = _TOOL_TITLE_ZH_MAP.get(target_base, target_base)
                    messages.append(f"核心工具「{t_label}」已{'重新启用' if want_tool_on else '禁用'}")
                else:
                    raw_dt = data.get("disabled_tools")
                    parsed_dis = list(
                        parse_tool_filter_spec(
                            raw_dt if raw_dt is not None else [],
                            active_prefix=policy.tool_prefix,
                            strict=True,
                        )
                    )
                    if (
                        not parsed_dis
                        and policy.enabled_tools
                        and parse_bool_flag(data.get("clear_enabled_filter"), default=True)
                    ):
                        policy.persist_changes(disabled_tools=[], enabled_tools=[])
                    else:
                        policy.persist_changes(disabled_tools=parsed_dis)
                    if not policy.disabled_tools:
                        messages.append("已恢复全部 16 项核心工具")
                    else:
                        dis_titles = [_TOOL_TITLE_ZH_MAP.get(x, x) for x in policy.disabled_tools]
                        messages.append(f"已更新禁用核心工具（{'、'.join(dis_titles)}）")

            if "reset_l4_on_reboot" in data:
                want_reset_l4 = parse_bool_flag(data.get("reset_l4_on_reboot"), default=True)
                _persist_extra_studio_config(policy, reset_l4_on_reboot=want_reset_l4)
                messages.append(
                    f"重启后全盘开发（L4）自动回落工作区开发（L3）已{'开启' if want_reset_l4 else '关闭'}"
                )

            if "mindboard_policy" in data and data.get("mindboard_policy") is not None:
                raw_mb_in = data.get("mindboard_policy")
                if not isinstance(raw_mb_in, Mapping):
                    raise ValueError("mindboard_policy 必须是 JSON 对象。")
                prev_mb_in = _get_effective_mindboard_policy(policy)
                saved_mb = _save_mindboard_policy(policy, raw_mb_in)
                messages.append(_format_mindboard_policy_toast(raw_mb_in, saved_mb, prev_mb=prev_mb_in))
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        provider.tier_key = policy.tier_key
        provider.tier_label = _norm_tier_label_zh(policy.dynamic_tier_label())
        provider.toolset_profile = policy.toolset_profile
        snap = _state_snapshot(request)
        snap["message"] = "；".join(messages) + "。" if messages else "设置已更新。"
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_project_rules_reset_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            data = {}
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        target_sk = str(data.get("session_key") or "").strip()
        is_global_req = target_sk.lower() in ("", "all", "global")
        reset_res: Dict[str, Any] = {
            "ok": True,
            "rules_cache_reset": True,
            "reset_scope": "global" if is_global_req else f"session:{target_sk}",
            "scope": "global" if is_global_req else f"session:{target_sk}",
            "cleared_sessions_count": 0,
            "cleared_rules_count": 0,
            "cleared_sessions": 0,
            "cleared_rules": 0,
            "cleared_doc_cache": 0,
        }
        for _hk in getattr(dispatcher, "_hooks", ()) or ():
            _rst_fn = getattr(_hk, "reset_project_rules_state", None)
            if callable(_rst_fn):
                reset_res = dict(
                    _rst_fn(
                        session_key="" if is_global_req else target_sk,
                        force_global=is_global_req,
                    )
                )
                break

        snap = _state_snapshot(request)
        snap["reset_result"] = reset_res
        snap["message"] = "已清空项目规范已读游标与缓存。"
        return _json_with_optional_cookie(snap, request, minted)

    _mb_fallback_store: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}

    async def studio_mindboard_policy_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400, headers={"Cache-Control": "no-store"})
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        if "mindboard_policy" in data and data.get("mindboard_policy") is not None:
            raw_patch = data.get("mindboard_policy")
            if not isinstance(raw_patch, Mapping):
                return JSONResponse(
                    {"ok": False, "error": "mindboard_policy 必须是 JSON 对象。"},
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            patch_doc = dict(raw_patch)
        else:
            auth_meta_keys = {"csrf", "csrf_token", "owner_password", "password"}
            extra_unknown = [
                str(k)
                for k in data.keys()
                if str(k) not in ALLOWED_MINDBOARD_POLICY_KEYS and str(k) not in auth_meta_keys
            ]
            if extra_unknown:
                return JSONResponse(
                    {"ok": False, "error": f"未知的思考工作台策略字段：{', '.join(extra_unknown)}"},
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            patch_doc = {str(k): v for k, v in data.items() if str(k) in ALLOWED_MINDBOARD_POLICY_KEYS}

        if not patch_doc:
            return JSONResponse(
                {"ok": False, "error": "未提供有效的思考工作台策略字段。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        prev_mb = _get_effective_mindboard_policy(policy)
        try:
            saved_mb = _save_mindboard_policy(policy, patch_doc)
        except ValueError as exc:
            return JSONResponse(
                {"ok": False, "error": str(exc)},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        snap = _state_snapshot(request)
        snap["mindboard_policy"] = saved_mb
        if isinstance(snap.get("tools_center"), dict):
            snap["tools_center"]["mindboard_policy"] = dict(saved_mb)
        snap["message"] = _format_mindboard_policy_toast(patch_doc, saved_mb, prev_mb=prev_mb)
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_mindboard_overview_ep(request: Request) -> Response:
        err_resp, minted = _check_studio_auth(
            request,
            {
                "csrf": request.headers.get("x-studio-csrf")
                or request.headers.get("x-localpc-csrf")
                or request.query_params.get("csrf")
                or "",
            },
        )
        if err_resp is not None:
            return err_resp

        policy.refresh()
        extra_cfg = _read_saved_extra_cfg(policy)
        mb_pol = _get_effective_mindboard_policy(policy, extra_cfg=extra_cfg)
        try:
            max_s = int(request.query_params.get("max_sessions") or 30)
        except (TypeError, ValueError):
            max_s = 30
        try:
            max_m = int(request.query_params.get("max_messages") or 30)
        except (TypeError, ValueError):
            max_m = 30

        overview_doc = _collect_mindboard_overview(
            policy,
            mb_pol,
            fallback_store=_mb_fallback_store,
            max_sessions=max_s,
            max_messages=max_m,
        )
        return _json_with_optional_cookie(overview_doc, request, minted)

    async def studio_mindboard_annotate_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400, headers={"Cache-Control": "no-store"})
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        target_id = str(data.get("target_id") or data.get("session_id") or "").strip()
        content = str(data.get("content") or data.get("message") or data.get("note") or "").strip()
        unlock_scope = parse_bool_flag(data.get("unlock_scope"), default=False)

        if not target_id:
            return JSONResponse(
                {"ok": False, "error": "请填写或选择目标会话 ID（session_id）。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        if len(target_id) > 128:
            return JSONResponse(
                {"ok": False, "error": "目标会话 ID 长度不能超过 128 个字符。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        if not content:
            return JSONResponse(
                {"ok": False, "error": "批注内容不能为空。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        if len(content) > 8000:
            return JSONResponse(
                {"ok": False, "error": "批注内容长度不能超过 8000 个字符。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        policy.refresh()
        extra_cfg = _read_saved_extra_cfg(policy)
        mb_pol = _get_effective_mindboard_policy(policy, extra_cfg=extra_cfg)
        try:
            ann_res = _post_mindboard_human_annotation(
                policy,
                mb_pol,
                target_id=target_id,
                content=content,
                unlock_scope=unlock_scope,
                fallback_store=_mb_fallback_store,
            )
        except ValueError as exc:
            return JSONResponse(
                {"ok": False, "error": str(exc)},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        overview_doc = _collect_mindboard_overview(
            policy,
            mb_pol,
            fallback_store=_mb_fallback_store,
            max_sessions=30,
            max_messages=30,
        )
        msg = (
            f"已向会话「{target_id}」发送人工批注（同时解锁责任域）。"
            if unlock_scope
            else f"已向会话「{target_id}」发送人工批注。"
        )
        return _json_with_optional_cookie(
            {
                "ok": True,
                "target_id": target_id,
                "unlock_scope": unlock_scope,
                "annotation": ann_res,
                "overview": overview_doc,
                "message": msg,
            },
            request,
            minted,
        )

    async def studio_mindboard_session_lock_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse(
                {"ok": False, "error": "请求格式无效。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        policy.refresh()
        extra_cfg = _read_saved_extra_cfg(policy)
        mb_pol = _get_effective_mindboard_policy(policy, extra_cfg=extra_cfg)

        act = str(
            data.get("action")
            or ("batch_update" if isinstance(data.get("batch"), list) else ("mint_preset" if not data.get("session_id") else "update"))
        ).strip().lower()
        if act not in ("mint_preset", "update", "batch_update"):
            return JSONResponse(
                {"ok": False, "error": f"不支持的会话锁定操作 `{act}`（可选值：mint_preset, update, batch_update）。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        include_overview = (
            parse_bool_flag(data.get("include_overview"), default=True)
            if "include_overview" in data and data.get("include_overview") is not None
            else (act != "batch_update")
        )

        def _parse_roots_input(raw_roots: Any) -> Optional[List[str]]:
            if raw_roots is None:
                return None
            if isinstance(raw_roots, str):
                items = [x.strip() for x in re.split(r"[;\r\n]+", raw_roots) if x.strip()]
            elif isinstance(raw_roots, Sequence):
                items = [str(x).strip() for x in raw_roots if str(x).strip()]
            else:
                raise ValueError("locked_roots 必须是路径字符串列表。")
            resolved_out: List[str] = []
            for it in items:
                if "\x00" in it:
                    raise ValueError("目录路径包含非法空字节。")
                p_it = Path(it).expanduser()
                if not p_it.is_absolute():
                    p_it = (policy.primary_workspace / p_it).resolve()
                else:
                    p_it = p_it.resolve()
                s_it = str(p_it)
                if s_it not in resolved_out:
                    resolved_out.append(s_it)
            return resolved_out

        try:
            raw_roots_field = (
                data.get("locked_roots")
                if "locked_roots" in data
                else (
                    [data["locked_root"]]
                    if data.get("locked_root")
                    else ([data["path"]] if data.get("path") else None)
                )
            )
            parsed_roots = _parse_roots_input(raw_roots_field)

            raw_lm = data.get("lock_mode")
            raw_mt = data.get("max_tier")
            eff_lm: Optional[str] = None
            eff_mt: Optional[str] = None
            if raw_lm is not None:
                lm_cand = str(raw_lm).strip().lower()
                if lm_cand == "readonly":
                    eff_mt = "readonly"
                    eff_lm = "full_jail" if (parsed_roots and len(parsed_roots) > 0) else "unlocked"
                elif lm_cand in VALID_SESSION_LOCK_MODES:
                    eff_lm = lm_cand
                else:
                    raise ValueError(
                        f"非法的 lock_mode `{raw_lm}`（可选值：unlocked, write_fence, full_jail, readonly）。"
                    )
            if raw_mt is not None:
                mt_cand = str(raw_mt).strip().lower()
                if mt_cand not in VALID_SESSION_MAX_TIERS:
                    raise ValueError(f"非法的 max_tier `{raw_mt}`（可选值：inherit, readonly）。")
                eff_mt = mt_cand
            elif eff_lm in VALID_SESSION_LOCK_MODES and str(raw_lm or "").strip().lower() != "readonly" and "lock_mode" in data and "max_tier" not in data:
                eff_mt = "inherit"

            eff_shell: Optional[bool] = None
            if "allow_native_shell" in data and data.get("allow_native_shell") is not None:
                eff_shell = parse_bool_flag(data.get("allow_native_shell"), default=True)

            if act == "batch_update":
                raw_batch = data.get("batch")
                if not isinstance(raw_batch, list) or not raw_batch:
                    raise ValueError("batch_update 需要提供非空的 batch 列表。")
                batch_out: List[Dict[str, Any]] = []
                iso_val = str(mb_pol.get("isolation") or "per_workspace")
                ws_val = getattr(policy, "primary_workspace", None)
                for item in raw_batch:
                    if not isinstance(item, Mapping):
                        raise ValueError("batch 中的每一项都必须是对象。")
                    b_sid = str(item.get("session_id") or "").strip()
                    if not b_sid or is_dirty_session_placeholder(b_sid) or b_sid.lower() == "new":
                        raise ValueError(f"非法的目标会话 ID `{b_sid}`。")
                    b_roots = _parse_roots_input(item.get("locked_roots")) if "locked_roots" in item else None
                    b_lm_raw = item.get("lock_mode")
                    b_mt_raw = item.get("max_tier")
                    b_lm: Optional[str] = None
                    b_mt: Optional[str] = None
                    if b_lm_raw is not None:
                        b_lm_c = str(b_lm_raw).strip().lower()
                        if b_lm_c == "readonly":
                            b_mt = "readonly"
                            b_lm = "full_jail" if (b_roots and len(b_roots) > 0) else "unlocked"
                        elif b_lm_c in VALID_SESSION_LOCK_MODES:
                            b_lm = b_lm_c
                        else:
                            raise ValueError(f"非法的 lock_mode `{b_lm_raw}`。")
                    if b_mt_raw is not None:
                        b_mt_c = str(b_mt_raw).strip().lower()
                        if b_mt_c not in VALID_SESSION_MAX_TIERS:
                            raise ValueError(f"非法的 max_tier `{b_mt_raw}`。")
                        b_mt = b_mt_c
                    b_shell = (
                        parse_bool_flag(item.get("allow_native_shell"), default=True)
                        if "allow_native_shell" in item and item.get("allow_native_shell") is not None
                        else None
                    )
                    b_lbl = (
                        str(item["custom_label"]).strip()[:120]
                        if "custom_label" in item and item.get("custom_label") is not None
                        else None
                    )
                    b_cwd: Optional[str] = None
                    if "default_cwd" in item and item.get("default_cwd") is not None:
                        raw_bdc = str(item.get("default_cwd") or "").strip()
                        if raw_bdc:
                            bdc_p = _parse_roots_input([raw_bdc])
                            b_cwd = bdc_p[0] if bdc_p else raw_bdc
                        else:
                            b_cwd = ""
                    elif b_roots is not None:
                        b_cwd = b_roots[0] if b_roots else ""
                    prof_b = compat_update_session_lock_policy(
                        policy.state_root,
                        b_sid,
                        custom_label=b_lbl,
                        default_cwd=b_cwd,
                        locked_roots=b_roots,
                        lock_mode=b_lm,
                        max_tier=b_mt,
                        allow_native_shell=b_shell,
                        guard=policy.guard,
                        isolation=iso_val,
                        workspace_root=ws_val,
                    )
                    batch_out.append(prof_b)
                resp_batch: Dict[str, Any] = {
                    "ok": True,
                    "action": "batch_update",
                    "count": len(batch_out),
                    "sessions": batch_out,
                    "mindboard_policy": mb_pol,
                    "message": f"已批量更新 {len(batch_out)} 个会话的锁定策略",
                }
                if include_overview:
                    resp_batch["overview"] = _collect_mindboard_overview(
                        policy, mb_pol, fallback_store=_mb_fallback_store, max_sessions=30, max_messages=30
                    )
                return _json_with_optional_cookie(resp_batch, request, minted)

            if act == "mint_preset":
                mint_roots = parsed_roots if parsed_roots is not None else [str(policy.primary_workspace)]
                if not mint_roots:
                    mint_roots = [str(policy.primary_workspace)]
                mint_lm = eff_lm if eff_lm is not None else "write_fence"
                if mint_lm not in ("unlocked", "write_fence", "full_jail"):
                    mint_lm = "write_fence"
                mint_mt = eff_mt if eff_mt is not None else "inherit"
                mint_shell = eff_shell if eff_shell is not None else True
                mint_cwd = str(data.get("default_cwd") or mint_roots[0]).strip()
                folder_name = Path(mint_roots[0]).name or mint_roots[0]
                mint_label = str(data.get("custom_label") or folder_name).strip()[:120]
                explicit_mint_sid = str(data.get("session_id") or "").strip() or None
                minted_prof = compat_mint_and_register_session(
                    policy.state_root,
                    prefix="sid",
                    custom_label=mint_label,
                    default_cwd=mint_cwd,
                    locked_roots=mint_roots,
                    lock_mode=mint_lm,
                    max_tier=mint_mt,
                    allow_native_shell=mint_shell,
                    issued_by="human_preset",
                    new_session_permission="inherit",
                    guard=policy.guard,
                    isolation=str(mb_pol.get("isolation") or "per_workspace"),
                    workspace_root=getattr(policy, "primary_workspace", None),
                    session_id=explicit_mint_sid,
                )
                sid = str(minted_prof["session_id"])
                eff_pfx = policy.eff_prefix or "pc"
                mode_zh = (
                    "仅只读"
                    if mint_mt == "readonly"
                    else (
                        "读写全锁死"
                        if mint_lm == "full_jail"
                        else ("读放开·写锁死" if mint_lm == "write_fence" else "默认目录锚定")
                    )
                )
                auto_upgraded_sid_pol = False
                if (mint_lm != "unlocked" or mint_mt == "readonly") and str(
                    mb_pol.get("session_id_policy") or "auto"
                ).strip().lower() in ("auto", "nudge"):
                    mb_pol = _save_mindboard_policy(policy, {"session_id_policy": "required_fast"})
                    auto_upgraded_sid_pol = True

                raw_host = str(data.get("host") or "gemini").strip().lower()
                wake_prefix = (chr(64) + "WebAI2PC ") if raw_host == "chatgpt" else (chr(64) + "Cosmos ")
                wake_prompt = (
                    f"{wake_prefix}本对话已绑定本地目录锁定会话（{mode_zh}：{mint_roots[0]}），"
                    f"请在本次及后续所有工具调用中原样传入 caller=\"{sid}\"（切勿改传 'new' 或其他占位值）。"
                    f"请先调用 {eff_pfx}_get_status(caller=\"{sid}\") 核验会话与工作目录。"
                )
                overview_doc = (
                    _collect_mindboard_overview(
                        policy,
                        mb_pol,
                        fallback_store=_mb_fallback_store,
                        max_sessions=30,
                        max_messages=30,
                    )
                    if include_overview
                    else None
                )
                mint_msg = f"已为「{folder_name}」预建锁定会话 {sid}，唤醒提示词已复制"
                if auto_upgraded_sid_pol:
                    mint_msg += "（已同步开启快速强制领号以防未带号调用绕过目录锁）"
                return _json_with_optional_cookie(
                    {
                        "ok": True,
                        "action": "mint_preset",
                        "session_id": sid,
                        "session": minted_prof,
                        "wake_prompt": wake_prompt,
                        "mindboard_policy": mb_pol,
                        "auto_upgraded_session_id_policy": auto_upgraded_sid_pol,
                        "overview": overview_doc,
                        "message": mint_msg,
                    },
                    request,
                    minted,
                )

            sid_upd = str(data.get("session_id") or "").strip()
            if not sid_upd or is_dirty_session_placeholder(sid_upd) or sid_upd.lower() == "new":
                raise ValueError("请提供合法的目标会话 ID（session_id）。")
            if len(sid_upd) > 128:
                raise ValueError("会话 ID 长度不能超过 128 个字符。")

            upd_label = str(data["custom_label"]).strip()[:120] if "custom_label" in data and data.get("custom_label") is not None else None
            upd_cwd: Optional[str] = None
            if "default_cwd" in data and data.get("default_cwd") is not None:
                raw_dc = str(data.get("default_cwd") or "").strip()
                if raw_dc:
                    dc_parsed = _parse_roots_input([raw_dc])
                    upd_cwd = dc_parsed[0] if dc_parsed else raw_dc
                else:
                    upd_cwd = ""
            elif parsed_roots is not None:
                upd_cwd = parsed_roots[0] if parsed_roots else ""

            if eff_lm in ("write_fence", "full_jail") and parsed_roots is not None and len(parsed_roots) == 0:
                raise ValueError("启用目录锁定时请至少指定一个目标目录。")

            updated_prof = compat_update_session_lock_policy(
                policy.state_root,
                sid_upd,
                custom_label=upd_label,
                default_cwd=upd_cwd,
                locked_roots=parsed_roots,
                lock_mode=eff_lm,
                max_tier=eff_mt,
                allow_native_shell=eff_shell,
                guard=policy.guard,
                isolation=str(mb_pol.get("isolation") or "per_workspace"),
                workspace_root=getattr(policy, "primary_workspace", None),
            )
        except ValueError as exc:
            return JSONResponse(
                {"ok": False, "error": str(exc)},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        auto_upgraded_upd = False
        upd_res_lm = str(updated_prof.get("lock_mode") or "unlocked").strip().lower()
        upd_res_mt = str(updated_prof.get("max_tier") or "inherit").strip().lower()
        if (upd_res_lm != "unlocked" or upd_res_mt == "readonly") and str(
            mb_pol.get("session_id_policy") or "auto"
        ).strip().lower() in ("auto", "nudge"):
            mb_pol = _save_mindboard_policy(policy, {"session_id_policy": "required_fast"})
            auto_upgraded_upd = True

        overview_doc = (
            _collect_mindboard_overview(
                policy,
                mb_pol,
                fallback_store=_mb_fallback_store,
                max_sessions=30,
                max_messages=30,
            )
            if include_overview
            else None
        )
        upd_msg = f"已保存会话「{sid_upd}」的目录锁定与权限设置"
        if auto_upgraded_upd:
            upd_msg += "（已同步开启快速强制领号以防未带号调用绕过目录锁）"
        return _json_with_optional_cookie(
            {
                "ok": True,
                "action": "update",
                "session_id": sid_upd,
                "session": updated_prof,
                "mindboard_policy": mb_pol,
                "auto_upgraded_session_id_policy": auto_upgraded_upd,
                "overview": overview_doc,
                "message": upd_msg,
            },
            request,
            minted,
        )

    def _execute_studio_service_control(
        act: str,
        *,
        signal_only: bool = False,
        disable_autostart_flag: bool = False,
    ) -> Dict[str, Any]:
        pm = _get_proc_mgr()
        if act == "stop" or act in ("restart", "service_restart", "restart_service"):
            if pm is not None:
                with contextlib.suppress(Exception):
                    pm.kill_all_active_commands(
                        reason=f"studio_service_{act}",
                        include_persisted_bg=True,
                        prefix_filter=None,
                    )
            for _pfx in _active_policy_prefixes(policy):
                dispatcher.shutdown_packs(prefix_filter=_pfx)
                close_all_browser_sessions(prefix_filter=_pfx)
                _emit_kill_signal_resilient(
                    policy.state_root,
                    reason=f"studio_service_{act}",
                    prefix_filter=_pfx,
                )

        stop_flag = daemon_stop_flag_path(policy.state_root, policy.eff_prefix)
        stop_flag.parent.mkdir(parents=True, exist_ok=True)
        now_ts = round(time.time(), 3)

        d_status_file = policy.state_root / "state" / (
            f"daemon_status_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "daemon_status.json"
        )
        supervised_alive = False
        if d_status_file.is_file():
            try:
                d_doc = json.loads(d_status_file.read_text(encoding="utf-8-sig"))
                if isinstance(d_doc, dict) and str(d_doc.get("status") or "") in ("running", "starting", "restarting"):
                    sup_pid = int(d_doc.get("supervisor_pid") or d_doc.get("pid") or 0)
                    sup_tok = d_doc.get("supervisor_create_token")
                    supervised_alive = bool(verify_pid_alive(sup_pid, sup_tok)[0]) if sup_pid > 0 else False
            except Exception:
                supervised_alive = False

        spawn_res: Optional[Dict[str, Any]] = None
        synced_app_src: Optional[Path] = None
        autostart_disabled_now = False
        if act == "stop":
            if disable_autostart_flag:
                with contextlib.suppress(Exception):
                    disable_autostart(state_root=policy.state_root, prefix=policy.eff_prefix)
                autostart_disabled_now = True
            atomic_write_text(stop_flag, f"STOP:{now_ts}\n")
            if autostart_disabled_now:
                ctrl_msg = "已发出停止服务信号并关闭开机自启：在途任务已清理，下次开机不再自动拉起。"
            else:
                ctrl_msg = "已发出仅本次停止信号：在途任务与扩展包已清理（保留原开机自启设置）。"
        else:
            atomic_write_text(stop_flag, f"CLEAR:{now_ts}\n")
            with contextlib.suppress(Exception):
                synced_app_src = sync_repo_src_to_app_src(policy.state_root, explicit_restart=True)
            policy.refresh(force=True)
            if supervised_alive:
                with contextlib.suppress(Exception):
                    request_worker_hot_reload(policy.state_root, prefix=policy.eff_prefix)
                ctrl_msg = "已发出重启服务信号：配置已重新加载，守护进程即将拉起新工作进程。"
            else:
                if not signal_only:
                    py_found = find_suitable_python()
                    py_exe = py_found[0] if py_found else sys.executable
                    cur_extra = _read_saved_extra_cfg(policy)
                    cur_tm = str(cur_extra.get("tunnel_mode") or getattr(policy, "tunnel_mode", "") or "public_gateway")
                    spawn_res = spawn_detached_daemon(
                        python_exe=py_exe,
                        state_root=policy.state_root,
                        port=port,
                        mode=cur_tm,
                        prefix=policy.eff_prefix,
                        tool_prefix=policy.tool_prefix,
                        no_tray=not bool(getattr(policy, "tray_enabled", True)),
                        wait_ready_sec=1.5 if os.environ.get("PYTEST_CURRENT_TEST") else 12.0,
                        clear_user_stop=True,
                    )
                    ctrl_msg = "已清除停止锁并重新拉起后台守护服务。"
                else:
                    ctrl_msg = "已发出重启服务信号：配置已重新加载，守护进程即将拉起新工作进程。"

        ctrl_record_p = policy.state_root / "state" / "service_control_last.json"
        atomic_write_json(
            ctrl_record_p,
            {
                "action": act,
                "disable_autostart": autostart_disabled_now,
                "ts": now_ts,
                "prefix": policy.eff_prefix,
            },
        )

        allow_process_exit = not bool(os.environ.get("PYTEST_CURRENT_TEST") or signal_only)
        if allow_process_exit and (act == "stop" or (act in ("restart", "service_restart", "restart_service") and supervised_alive)):
            threading.Timer(0.35, lambda: os._exit(0)).start()

        out_doc: Dict[str, Any] = {
            "ok": True,
            "action": act,
            "autostart_disabled": autostart_disabled_now,
            "stop_flag_path": str(stop_flag),
            "supervised": supervised_alive,
            "synced_app_src": str(synced_app_src) if synced_app_src is not None else "",
            "message": ctrl_msg,
        }
        if spawn_res is not None:
            out_doc["spawn_result"] = spawn_res
        return out_doc

    def _sync_provider_endpoint_state() -> None:
        st_obj = getattr(app, "state", None)
        sync_box = getattr(st_obj, "gateway_sync_hook_box", None) if st_obj is not None else None
        if isinstance(sync_box, list) and sync_box and callable(sync_box[0]):
            try:
                sync_box[0](True)
            except Exception:
                pass
        if provider is not None:
            try:
                provider.get_effective_trusted_gateways()
            except Exception:
                pass
            for cb in list(getattr(provider, "_gateway_sync_listeners", ())):
                try:
                    cb()
                except Exception:
                    pass

    async def studio_connection_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        sub_act = str(data.get("action") or "save_tunnel").strip().lower()
        msg = "连接设置已保存。"

        try:
            if sub_act == "rotate_pair_code":
                if not is_strict_direct_loopback(request, port):
                    return JSONResponse(
                        {"ok": False, "error": "安全限制：仅允许在本机浏览器刷新动态配对码。"},
                        status_code=403,
                        headers={"Cache-Control": "no-store"},
                    )
                csrf_tok_chk = str(
                    data.get("csrf")
                    or data.get("csrf_token")
                    or request.headers.get("x-studio-csrf")
                    or request.headers.get("x-localpc-csrf")
                    or ""
                ).strip()
                if not (csrf_tok_chk and hmac.compare_digest(csrf_tok_chk, local_admin_csrf)):
                    return JSONResponse(
                        {"ok": False, "error": "安全校验失败：缺少有效的本机 CSRF 令牌。"},
                        status_code=403,
                        headers={"Cache-Control": "no-store"},
                    )
                _ensure_provider_pair_code_support(provider)
                new_dyn = str(provider.rotate_pair_code() or "").strip() if provider is not None else ""
                pair_code_now = _read_pair_code(policy.state_root, policy.eff_prefix, fallback_seed=local_api_token)
                snap = _state_snapshot(request)
                snap["dynamic_pair_code"] = new_dyn
                snap["consent_pair_code"] = pair_code_now
                if isinstance(snap.get("connection"), dict):
                    snap["connection"]["dynamic_pair_code"] = new_dyn
                    snap["connection"]["consent_pair_code"] = pair_code_now
                    snap["connection"]["pair_code"] = pair_code_now
                snap["message"] = "已刷新 6 位动态配对码（旧配对码已立即失效）。"
                return _json_with_optional_cookie(snap, request, minted)
            elif sub_act in ("service_restart", "restart_service", "start_service"):
                sig_only_conn = parse_bool_flag(data.get("signal_only"), default=False)
                ctrl_res = _execute_studio_service_control(sub_act, signal_only=sig_only_conn)
                return _json_with_optional_cookie(ctrl_res, request, minted)
            elif sub_act == "reveal_password":
                if not is_strict_direct_loopback(request, port):
                    return JSONResponse(
                        {"ok": False, "error": "安全限制：仅允许在本机浏览器查看连接口令。"},
                        status_code=403,
                        headers={"Cache-Control": "no-store"},
                    )
                pw_rev = _extract_saved_connection_password(policy.state_root, policy.eff_prefix)
                return _json_with_optional_cookie(
                    {
                        "ok": True,
                        "connection_password": pw_rev,
                        "has_saved_password": bool(pw_rev),
                    },
                    request,
                    minted,
                )
            elif sub_act == "rotate_password":
                had_valid_cookie = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
                rot_creds = ensure_initialized(
                    product_root=policy.state_root,
                    cli_state_dir=str(policy.state_root),
                    port=port,
                    tier_key=policy.tier_key,
                    reset_password=True,
                    prefix=policy.eff_prefix,
                    tool_prefix=policy.tool_prefix,
                    device_label=policy.device_label,
                    toolset_profile=policy.toolset_profile,
                    workspace_roots=policy.workspace_roots,
                    readonly_workspace_roots=getattr(policy, "readonly_workspace_roots", ()),
                    enabled_packs=policy.enabled_packs,
                    keep_awake=policy.keep_awake,
                    approval_popups=policy.approval_popups,
                    annotation_mode=policy.annotation_mode,
                    python_path=policy.python_path,
                    scan_host_global_skills=getattr(policy, "scan_host_global_skills", False),
                    redact_project_secrets=getattr(policy, "redact_project_secrets", False),
                    tray_enabled=getattr(policy, "tray_enabled", True),
                )
                if provider is not None:
                    provider.password_hash = str(rot_creds["password_hash"])
                    provider.salt = str(rot_creds["salt"])
                policy.refresh(force=True)
                want_rev_pw = parse_bool_flag(data.get("revoke_sessions"), default=False)
                if want_rev_pw:
                    store.revoke_all_tokens(delete_clients=False)
                    pm = _get_proc_mgr()
                    if pm is not None:
                        pm.kill_all_active_commands(
                            reason="studio_rotate_password_revoke",
                            include_persisted_bg=True,
                            prefix_filter=None,
                        )
                    for _pfx in _active_policy_prefixes(policy):
                        dispatcher.shutdown_packs(prefix_filter=_pfx)
                        close_all_browser_sessions(prefix_filter=_pfx)
                        _emit_kill_signal_resilient(
                            policy.state_root,
                            reason="studio_rotate_password_revoke",
                            prefix_filter=_pfx,
                        )
                is_lb_rot = is_strict_direct_loopback(request, port)
                if not is_lb_rot and (minted or had_valid_cookie):
                    new_sid_tok = session_mgr.mint_token(provider, is_loopback=False)
                    request._cookies = {**dict(request.cookies), STUDIO_SESSION_COOKIE: new_sid_tok}
                    minted = True
                msg = (
                    "已生成全新高熵连接口令并吊销全部旧授权会话。"
                    if want_rev_pw
                    else "已生成全新高熵连接口令（旧口令已失效）。"
                )
                snap_rot = _state_snapshot(request)
                new_rot_pw = str(
                    rot_creds.get("connection_password")
                    or _extract_saved_connection_password(policy.state_root, policy.eff_prefix)
                    or ""
                )
                if is_lb_rot and new_rot_pw:
                    snap_rot["connection_password"] = new_rot_pw
                snap_rot["message"] = msg
                return _json_with_optional_cookie(snap_rot, request, minted)
            elif sub_act == "wipe_plaintext_password":
                wipe_res = wipe_plaintext_connection_password(policy.state_root, prefix=policy.eff_prefix)
                if not wipe_res.get("ok"):
                    raise ValueError(str(wipe_res.get("error") or "擦除明文口令文件失败。"))
                snap = _state_snapshot(request)
                snap["wiped_files"] = wipe_res.get("wiped_files", [])
                snap["message"] = "已擦除本地文本文件中的明文口令（口令已受本机加密保险箱保护）。"
                return _json_with_optional_cookie(snap, request, minted)
            elif sub_act in ("save_workers_custom_domain", "clear_workers_custom_domain"):
                raw_dom_in = "" if sub_act == "clear_workers_custom_domain" else str(data.get("custom_domain") or "").strip()
                dom_res = save_workers_custom_domain_local(
                    policy.state_root,
                    raw_dom_in,
                    prefix=policy.eff_prefix,
                )
                if not dom_res.get("ok"):
                    return JSONResponse(dom_res, status_code=400, headers={"Cache-Control": "no-store"})
                policy.refresh(force=True)
                eff_new_pub = str(dom_res.get("public_url") or "").strip()
                eff_raw_wd = str(dom_res.get("workers_dev_url") or "").strip()
                eff_clean_dom = str(dom_res.get("custom_domain") or "").strip()
                cur_slots_dom, _, _ = _normalize_studio_gateways_cfg(policy, _read_saved_extra_cfg(policy))
                other_en_dom = sum(1 for g in STUDIO_GATEWAY_IDS if g != "workers_dev" and cur_slots_dom[g]["enabled"])
                if eff_new_pub.startswith("https://"):
                    _safe_hot_refresh_gateway_url(
                        policy.state_root,
                        eff_new_pub,
                        port=port,
                        prefix=policy.eff_prefix,
                        tunnel_mode="workers_dev",
                        gateway_id="workers_dev",
                        other_enabled_count=other_en_dom,
                    )
                _persist_extra_studio_config(
                    policy,
                    workers_dev_url=eff_raw_wd,
                    workers_dev_custom_domain=eff_clean_dom,
                )
                _update_studio_gateway_slot(
                    policy,
                    "workers_dev",
                    enabled=True,
                    submode="workers_dev",
                    public_url=eff_new_pub,
                    extra_slot_fields={
                        "workers_dev_url": eff_raw_wd,
                        "custom_domain": f"https://{eff_clean_dom}" if eff_clean_dom else "",
                    },
                    port=port,
                    set_public_url=set_public_url,
                )
                policy.refresh(force=True)
                _sync_provider_endpoint_state()
                msg = (
                    f"已保存 Cloudflare 自定义域名：{eff_new_pub}（无需重填 API 令牌）"
                    if eff_clean_dom
                    else f"已清空自定义域名并恢复默认网关地址：{eff_new_pub}"
                )
            elif sub_act == "rotate_endpoint_secret":
                prev_sec = load_endpoint_secret(policy.state_root, prefix=policy.eff_prefix)
                new_sec = save_endpoint_secret(
                    policy.state_root,
                    generate_endpoint_secret(24),
                    prefix=policy.eff_prefix,
                )
                saved_extra_rot = _read_saved_extra_cfg(policy)
                cur_slots_rot, _, _ = _normalize_studio_gateways_cfg(policy, saved_extra_rot)
                raw_wd_slot_pub = str(cur_slots_rot["workers_dev"].get("public_url") or "").strip()
                raw_wd_orig = str(
                    saved_extra_rot.get("workers_dev_url")
                    or cur_slots_rot["workers_dev"].get("workers_dev_url")
                    or ""
                ).strip()
                if not raw_wd_slot_pub and raw_wd_orig:
                    raw_wd_slot_pub = raw_wd_orig
                next_wd_orig = raw_wd_orig
                if raw_wd_orig and ".workers.dev" in (urlsplit(raw_wd_orig).hostname or "").lower():
                    next_wd_orig = apply_endpoint_secret_to_url(raw_wd_orig, new_sec, previous_secret=prev_sec)
                    _persist_extra_studio_config(policy, workers_dev_url=next_wd_orig)
                if raw_wd_slot_pub:
                    next_wd_rot = apply_endpoint_secret_to_url(raw_wd_slot_pub, new_sec, previous_secret=prev_sec)
                    extra_wd_fields = {"workers_dev_url": next_wd_orig} if next_wd_orig else None
                    _update_studio_gateway_slot(
                        policy,
                        "workers_dev",
                        public_url=next_wd_rot,
                        extra_slot_fields=extra_wd_fields,
                        port=port,
                        set_public_url=set_public_url,
                    )
                sh_sub_rot = str(cur_slots_rot["self_hosted"].get("submode") or "").strip().lower()
                raw_sh_slot_pub = str(cur_slots_rot["self_hosted"].get("public_url") or "").strip()
                raw_vps_orig = str(saved_extra_rot.get("vps_hub_url") or "").strip()
                if not raw_sh_slot_pub and raw_vps_orig and sh_sub_rot in ("vps_hub", "vps", ""):
                    raw_sh_slot_pub = raw_vps_orig
                if raw_vps_orig:
                    next_vps_orig = apply_endpoint_secret_to_url(raw_vps_orig, new_sec, previous_secret=prev_sec)
                    _persist_extra_studio_config(policy, vps_hub_url=next_vps_orig)
                if raw_sh_slot_pub:
                    next_sh_rot = apply_endpoint_secret_to_url(raw_sh_slot_pub, new_sec, previous_secret=prev_sec)
                    if not raw_vps_orig and sh_sub_rot in ("vps_hub", "vps"):
                        _persist_extra_studio_config(policy, vps_hub_url=next_sh_rot)
                    _update_studio_gateway_slot(
                        policy,
                        "self_hosted",
                        public_url=next_sh_rot,
                        port=port,
                        set_public_url=set_public_url,
                    )
                raw_inst_pub = str(cur_slots_rot["instant"].get("public_url") or "").strip()
                if raw_inst_pub:
                    _update_studio_gateway_slot(
                        policy,
                        "instant",
                        public_url=apply_endpoint_secret_to_url(raw_inst_pub, new_sec, previous_secret=prev_sec),
                        port=port,
                        set_public_url=set_public_url,
                    )
                want_rev_ep = parse_bool_flag(data.get("revoke_sessions"), default=False)
                if hasattr(store, "revoke_oneclick_tokens"):
                    store.revoke_oneclick_tokens()
                if want_rev_ep:
                    store.revoke_all_tokens(delete_clients=False)
                    if provider is not None and hasattr(provider, "allowed_resources"):
                        stale_res = {
                            r for r in list(provider.allowed_resources)
                            if (prev_sec and f"/u/{prev_sec}" in r.lower())
                        }
                        provider.allowed_resources.difference_update(stale_res)
                        st_obj = getattr(app, "state", None)
                        bb_obj = getattr(st_obj, "bearer_backend", None) if st_obj is not None else None
                        if bb_obj is not None and hasattr(bb_obj, "allowed_resources"):
                            bb_obj.allowed_resources.difference_update(stale_res)
                    pm = _get_proc_mgr()
                    if pm is not None:
                        pm.kill_all_active_commands(
                            reason="studio_rotate_endpoint_secret_revoke",
                            include_persisted_bg=True,
                            prefix_filter=None,
                        )
                    for _pfx in _active_policy_prefixes(policy):
                        dispatcher.shutdown_packs(prefix_filter=_pfx)
                        close_all_browser_sessions(prefix_filter=_pfx)
                        _emit_kill_signal_resilient(
                            policy.state_root,
                            reason="studio_rotate_endpoint_secret_revoke",
                            prefix_filter=_pfx,
                        )
                policy.refresh(force=True)
                _sync_provider_endpoint_state()
                msg = (
                    "已轮换私密连接路径并吊销旧授权令牌。"
                    if want_rev_ep
                    else "已启用/轮换 24 位私密连接路径（裸路径已隐身返回 404，已连接会话保持平滑不断线）。"
                )
            elif sub_act == "disable_endpoint_secret":
                prev_sec_dis = load_endpoint_secret(policy.state_root, prefix=policy.eff_prefix)
                clear_endpoint_secret(policy.state_root, prefix=policy.eff_prefix)
                if prev_sec_dis:
                    saved_extra_dis = _read_saved_extra_cfg(policy)
                    cur_slots_dis, _, _ = _normalize_studio_gateways_cfg(policy, saved_extra_dis)
                    raw_wd_slot_dis = str(cur_slots_dis["workers_dev"].get("public_url") or "").strip()
                    raw_wd_orig_dis = str(
                        saved_extra_dis.get("workers_dev_url")
                        or cur_slots_dis["workers_dev"].get("workers_dev_url")
                        or ""
                    ).strip()
                    if not raw_wd_slot_dis and raw_wd_orig_dis:
                        raw_wd_slot_dis = raw_wd_orig_dis
                    clean_wd_orig_dis = raw_wd_orig_dis
                    if (
                        raw_wd_orig_dis
                        and f"/u/{prev_sec_dis}" in raw_wd_orig_dis.lower()
                        and ".workers.dev" in (urlsplit(raw_wd_orig_dis).hostname or "").lower()
                    ):
                        clean_wd_orig_dis = strip_endpoint_secret_from_url(raw_wd_orig_dis, old_secret=prev_sec_dis)
                        _persist_extra_studio_config(policy, workers_dev_url=clean_wd_orig_dis)
                    if raw_wd_slot_dis and f"/u/{prev_sec_dis}" in raw_wd_slot_dis.lower():
                        clean_wd_dis = strip_endpoint_secret_from_url(raw_wd_slot_dis, old_secret=prev_sec_dis)
                        extra_wd_dis = {"workers_dev_url": clean_wd_orig_dis} if clean_wd_orig_dis else None
                        _update_studio_gateway_slot(
                            policy,
                            "workers_dev",
                            public_url=clean_wd_dis,
                            extra_slot_fields=extra_wd_dis,
                            port=port,
                            set_public_url=set_public_url,
                        )
                    sh_sub_dis = str(cur_slots_dis["self_hosted"].get("submode") or "").strip().lower()
                    raw_sh_slot_dis = str(cur_slots_dis["self_hosted"].get("public_url") or "").strip()
                    raw_vps_orig_dis = str(saved_extra_dis.get("vps_hub_url") or "").strip()
                    if not raw_sh_slot_dis and raw_vps_orig_dis and sh_sub_dis in ("vps_hub", "vps", ""):
                        raw_sh_slot_dis = raw_vps_orig_dis
                    if raw_vps_orig_dis and f"/u/{prev_sec_dis}" in raw_vps_orig_dis.lower():
                        clean_vps_orig_dis = strip_endpoint_secret_from_url(raw_vps_orig_dis, old_secret=prev_sec_dis)
                        _persist_extra_studio_config(policy, vps_hub_url=clean_vps_orig_dis)
                    if raw_sh_slot_dis and f"/u/{prev_sec_dis}" in raw_sh_slot_dis.lower():
                        clean_sh_dis = strip_endpoint_secret_from_url(raw_sh_slot_dis, old_secret=prev_sec_dis)
                        if not raw_vps_orig_dis and sh_sub_dis in ("vps_hub", "vps"):
                            _persist_extra_studio_config(policy, vps_hub_url=clean_sh_dis)
                        _update_studio_gateway_slot(
                            policy,
                            "self_hosted",
                            public_url=clean_sh_dis,
                            port=port,
                            set_public_url=set_public_url,
                        )
                    if provider is not None and hasattr(provider, "allowed_resources"):
                        stale_dis = {r for r in list(provider.allowed_resources) if f"/u/{prev_sec_dis}" in r.lower()}
                        provider.allowed_resources.difference_update(stale_dis)
                        st_obj_d = getattr(app, "state", None)
                        bb_obj_d = getattr(st_obj_d, "bearer_backend", None) if st_obj_d is not None else None
                        if bb_obj_d is not None and hasattr(bb_obj_d, "allowed_resources"):
                            bb_obj_d.allowed_resources.difference_update(stale_dis)
                policy.refresh(force=True)
                _sync_provider_endpoint_state()
                msg = "已关闭私密连接路径并恢复默认短路径 /mcp。"
            elif sub_act in ("revoke_client", "disconnect_client"):
                cid = str(data.get("client_id") or "").strip()
                if not cid:
                    raise ValueError("客户端标识不能为空。")
                rev_single = store.revoke_client(cid, delete_client=bool(data.get("delete_client")))
                snap = _state_snapshot(request)
                snap["revocation"] = rev_single
                snap["message"] = f"已断开客户端 {cid} 的连接授权。"
                return _json_with_optional_cookie(snap, request, minted)
            elif sub_act == "revoke_sessions":
                store.revoke_all_tokens(delete_clients=False)
                pm = _get_proc_mgr()
                if pm is not None:
                    pm.kill_all_active_commands(reason="studio_revoke_all", include_persisted_bg=True, prefix_filter=None)
                for _pfx in _active_policy_prefixes(policy):
                    dispatcher.shutdown_packs(prefix_filter=_pfx)
                    close_all_browser_sessions(prefix_filter=_pfx)
                    _emit_kill_signal_resilient(policy.state_root, reason="studio_revoke_all", prefix_filter=_pfx)
                msg = "已断开全部网页端授权会话并终止在途任务。"
            elif sub_act == "set_runtime_prefs":
                if "keep_awake" in data:
                    ka = parse_bool_flag(data.get("keep_awake"), default=True)
                    policy.persist_changes(keep_awake=ka)
                if "tray_enabled" in data:
                    want_tray = parse_bool_flag(data.get("tray_enabled"), default=True)
                    _persist_extra_studio_config(policy, tray_enabled=want_tray)
                if "reset_l4_on_reboot" in data:
                    want_reset_l4 = parse_bool_flag(data.get("reset_l4_on_reboot"), default=True)
                    _persist_extra_studio_config(policy, reset_l4_on_reboot=want_reset_l4)
                if "scan_host_global_skills" in data:
                    want_scan = parse_bool_flag(data.get("scan_host_global_skills"), default=False)
                    _persist_extra_studio_config(policy, scan_host_global_skills=want_scan)
                if "tool_prefix" in data:
                    clean_tp = normalize_prefix(str(data.get("tool_prefix") or "").strip())
                    _persist_extra_studio_config(policy, tool_prefix=clean_tp)
                    if hasattr(provider, "tool_prefix"):
                        provider.tool_prefix = clean_tp
                if "autostart" in data:
                    want_as = parse_bool_flag(data.get("autostart"), default=False)
                    if want_as:
                        py_found = find_suitable_python()
                        py_exe = py_found[0] if py_found else sys.executable
                        cur_tm = str(_read_saved_extra_cfg(policy).get("tunnel_mode") or "public_gateway")
                        enable_autostart(
                            python_exe=py_exe,
                            state_root=policy.state_root,
                            prefix=policy.eff_prefix,
                            mode=cur_tm,
                            port=port,
                        )
                    else:
                        disable_autostart(state_root=policy.state_root, prefix=policy.eff_prefix)
                msg = "系统运行与常驻开关已更新。"
            elif sub_act == "set_trycloudflare_backup":
                want_backup = parse_bool_flag(data.get("enabled"), default=False)
                saved_extra_tb = _read_saved_extra_cfg(policy)
                cur_slots_tb, _, _ = _normalize_studio_gateways_cfg(policy, saved_extra_tb)
                now_ts_tb = round(time.time(), 3)
                _persist_extra_studio_config(
                    policy,
                    instant_trycloudflare_backup=want_backup,
                    subchannel_reconnect_requested_at={"trycloudflare": now_ts_tb} if want_backup else None,
                )
                _update_studio_gateway_slot(
                    policy,
                    "instant",
                    enabled=bool(cur_slots_tb["instant"]["enabled"]),
                    submode="public_gateway",
                    extra_slot_fields={"trycloudflare_backup": want_backup},
                    port=port,
                    set_public_url=set_public_url,
                )
                policy.refresh(force=True)
                msg = (
                    "已开启 trycloudflare 备用临时通道（与系统 OpenSSH 固定通道同时在线并跑，互不干扰）。"
                    if want_backup
                    else "已关闭 trycloudflare 备用临时通道（保留系统 OpenSSH 首选固定通道）。"
                )
            elif sub_act == "reconnect_subchannel":
                raw_subch = str(data.get("subchannel") or "").strip().lower()
                if raw_subch == "openssh":
                    raw_subch = "srv_us"
                if raw_subch not in ("srv_us", "trycloudflare"):
                    raise ValueError(
                        f"不支持的子通道：{raw_subch or '(空)'}（仅支持 openssh / srv_us 或 trycloudflare）。"
                    )
                now_ts_sc = round(time.time(), 3)
                _persist_extra_studio_config(
                    policy,
                    srvus_retry_requested_at=now_ts_sc if raw_subch == "srv_us" else None,
                    subchannel_reconnect_requested_at={raw_subch: now_ts_sc},
                )
                policy.refresh(force=True)
                sc_label = "系统 OpenSSH 固定地址（srv.us 中继）" if raw_subch == "srv_us" else "trycloudflare 备用临时通道"
                msg = f"已触发「{sc_label}」独立重连（不影响另一条子通道与其他网关）。"
            elif sub_act == "set_instant_policy":
                raw_pol = str(data.get("instant_policy") or "").strip().lower()
                if raw_pol in ("openssh_only", "openssh_fixed"):
                    raw_pol = "srv_us_only"
                elif raw_pol == "trycloudflare_only":
                    raw_pol = "quick_only"
                if raw_pol not in INSTANT_POLICIES:
                    raise ValueError(
                        f"不支持的 instant_policy：{raw_pol or '(空)'}（仅支持 auto / openssh_only / srv_us_only / trycloudflare_only / quick_only）。"
                    )
                saved_extra_ip = _read_saved_extra_cfg(policy)
                cur_slots_ip, _, _ = _normalize_studio_gateways_cfg(policy, saved_extra_ip)
                now_ts_ip = round(time.time(), 3)
                eff_sub_ip = "cloudflare" if raw_pol == "quick_only" else "public_gateway"
                want_en_ip = (
                    parse_bool_flag(data.get("enabled"), default=bool(cur_slots_ip["instant"]["enabled"]))
                    if "enabled" in data
                    else bool(cur_slots_ip["instant"]["enabled"])
                )
                cur_inst_u_ip = str(cur_slots_ip["instant"].get("public_url") or "").strip()
                next_inst_u_ip: Optional[str] = None
                if raw_pol == "quick_only" and cur_inst_u_ip.lower().endswith(".srv.us"):
                    next_inst_u_ip = ""
                elif raw_pol == "srv_us_only" and ".trycloudflare.com" in cur_inst_u_ip.lower():
                    next_inst_u_ip = ""
                _persist_extra_studio_config(
                    policy,
                    instant_policy=raw_pol,
                    prefer_quick_tunnel=(raw_pol == "quick_only"),
                    srvus_retry_requested_at=now_ts_ip,
                    gateway_reconnect_requested_at={"instant": now_ts_ip},
                )
                _update_studio_gateway_slot(
                    policy,
                    "instant",
                    enabled=want_en_ip,
                    submode=eff_sub_ip,
                    public_url=next_inst_u_ip,
                    extra_slot_fields={"instant_policy": raw_pol},
                    port=port,
                    set_public_url=set_public_url,
                )
                policy.refresh(force=True)
                pol_labels = {
                    "auto": "自动优选 srv.us（受阻降级临时通道，空闲时自动回切）",
                    "srv_us_only": "锁定 srv.us 固定网址（不降级临时通道）",
                    "quick_only": "仅使用 trycloudflare 临时通道",
                }
                msg = f"第 1 类通道策略已切换为：{pol_labels[raw_pol]}，已触发重新连接。"
            elif sub_act == "reconnect_gateway":
                gw_id_rec = str(data.get("gateway_id") or "").strip().lower()
                if gw_id_rec not in STUDIO_GATEWAY_IDS:
                    raise ValueError(f"不支持的网关槽位：{gw_id_rec or '(空)'}")
                now_ts_rec = round(time.time(), 3)
                _persist_extra_studio_config(
                    policy,
                    srvus_retry_requested_at=now_ts_rec if gw_id_rec == "instant" else None,
                    gateway_reconnect_requested_at={gw_id_rec: now_ts_rec},
                )
                policy.refresh(force=True)
                msg = f"已触发「{GATEWAY_SLOT_LABELS_ZH[gw_id_rec]}」单通道重连（不影响其他已开启网关）。"
            elif sub_act == "select_copy_gateway":
                gw_id = str(data.get("gateway_id") or "").strip().lower()
                if gw_id not in STUDIO_GATEWAY_IDS:
                    raise ValueError(f"不支持的网关槽位：{gw_id}")
                cur_slots, _, _ = _normalize_studio_gateways_cfg(policy, _read_saved_extra_cfg(policy))
                if not cur_slots[gw_id]["enabled"]:
                    raise ValueError(f"「{GATEWAY_SLOT_LABELS_ZH[gw_id]}」尚未开启，请先打开对应卡片右上角开关。")
                _update_studio_gateway_slot(
                    policy,
                    gw_id,
                    select=True,
                    user_pin=gw_id,
                    port=port,
                    set_public_url=set_public_url,
                )
                policy.refresh(force=True)
                msg = f"顶部复制栏已切换为「{GATEWAY_SLOT_LABELS_ZH[gw_id]}」。"
            elif sub_act == "toggle_gateway":
                gw_id = str(data.get("gateway_id") or "").strip().lower()
                if gw_id not in STUDIO_GATEWAY_IDS:
                    raise ValueError(f"不支持的网关槽位：{gw_id}")
                saved_extra = _read_saved_extra_cfg(policy)
                cur_slots, _, _ = _normalize_studio_gateways_cfg(policy, saved_extra)
                want_en = (
                    parse_bool_flag(data.get("enabled"), default=True)
                    if "enabled" in data
                    else (not bool(cur_slots[gw_id]["enabled"]))
                )
                other_en_cnt = sum(1 for g in STUDIO_GATEWAY_IDS if g != gw_id and cur_slots[g]["enabled"])
                req_sub = str(data.get("submode") or cur_slots[gw_id].get("submode") or "").strip().lower()

                if want_en:
                    eff_slot_pub: Optional[str] = None
                    extra_fields: Dict[str, Any] = {}
                    if gw_id == "instant":
                        if req_sub in ("openssh", "srv_us"):
                            req_sub = "public_gateway"
                        elif req_sub == "trycloudflare":
                            req_sub = "cloudflare"
                        if req_sub not in ("public_gateway", "cloudflare"):
                            req_sub = "public_gateway"
                        if req_sub == "public_gateway":
                            seed_info = ensure_master_seed_identity(policy.state_root, prefix=policy.eff_prefix)
                            gw_base = str(saved_extra.get("public_gateway_base") or DEFAULT_PUBLIC_GATEWAY_BASE or "").strip().rstrip("/")
                            gw_online = _probe_public_gateway_cached(gw_base)
                            if gw_online and gw_base.startswith("https://"):
                                eff_slot_pub = f"{gw_base}/u/{seed_info['node_id']}"
                                _safe_hot_refresh_gateway_url(
                                    policy.state_root,
                                    eff_slot_pub,
                                    port=port,
                                    prefix=policy.eff_prefix,
                                    tunnel_mode="public_gateway",
                                    gateway_id="instant",
                                    other_enabled_count=other_en_cnt,
                                )
                            _persist_extra_studio_config(
                                policy,
                                prefer_quick_tunnel=False,
                                srvus_retry_requested_at=round(time.time(), 3),
                            )
                    elif gw_id == "workers_dev":
                        req_sub = "workers_dev"
                        wd_cand = _clean_https_candidate(
                            data.get("public_url")
                            or data.get("workers_dev_url")
                            or cur_slots["workers_dev"].get("public_url")
                            or saved_extra.get("workers_dev_url")
                        )
                        if not wd_cand:
                            raise ValueError("尚未部署 Cloudflare 固定网关，请先填写一次 API 令牌点击「一键部署并开启」。")
                        eff_slot_pub = wd_cand
                        _safe_hot_refresh_gateway_url(
                            policy.state_root,
                            eff_slot_pub,
                            port=port,
                            prefix=policy.eff_prefix,
                            tunnel_mode="workers_dev",
                            gateway_id="workers_dev",
                            other_enabled_count=other_en_cnt,
                        )
                    elif gw_id == "self_hosted":
                        if req_sub == "reverse_proxy":
                            req_sub = "custom"
                        if req_sub not in ("vps_hub", "vps", "cloudflare_token", "custom"):
                            req_sub = str(cur_slots["self_hosted"].get("submode") or "vps_hub")
                        sh_cand = _clean_https_candidate(
                            data.get("public_url")
                            or cur_slots["self_hosted"].get("public_url")
                            or saved_extra.get("vps_hub_url")
                        )
                        has_tok = bool(load_tunnel_token(policy.state_root, prefix=policy.eff_prefix))
                        has_ssh = bool(cur_slots["self_hosted"].get("vps_ssh_target") or saved_extra.get("vps_ssh"))
                        if not sh_cand and not has_tok and not has_ssh:
                            raise ValueError("请先在第 3 类卡片中部署 24h 主站或填写自有固定域名后再开启。")
                        if sh_cand:
                            eff_slot_pub = sh_cand
                            _safe_hot_refresh_gateway_url(
                                policy.state_root,
                                eff_slot_pub,
                                port=port,
                                prefix=policy.eff_prefix,
                                tunnel_mode=req_sub,
                                gateway_id="self_hosted",
                                other_enabled_count=other_en_cnt,
                            )

                    _update_studio_gateway_slot(
                        policy,
                        gw_id,
                        enabled=True,
                        submode=req_sub,
                        public_url=eff_slot_pub,
                        select=True,
                        extra_slot_fields=extra_fields or None,
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = f"已开启「{GATEWAY_SLOT_LABELS_ZH[gw_id]}」（不影响其他已开启网关）。"
                else:
                    _update_studio_gateway_slot(
                        policy,
                        gw_id,
                        enabled=False,
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = (
                        f"已关闭「{GATEWAY_SLOT_LABELS_ZH[gw_id]}」。"
                        if other_en_cnt > 0
                        else f"已关闭「{GATEWAY_SLOT_LABELS_ZH[gw_id]}」（当前仅保留本机回环访问）。"
                    )
                policy.refresh(force=True)
            elif sub_act == "save_gateway_config":
                gw_id = str(data.get("gateway_id") or "").strip().lower()
                raw_sub = str(data.get("submode") or data.get("tunnel_mode") or "").strip().lower()
                if raw_sub == "reverse_proxy":
                    raw_sub = "custom"
                elif raw_sub == "trycloudflare":
                    raw_sub = "cloudflare"
                elif raw_sub in ("openssh", "srv_us"):
                    raw_sub = "public_gateway"
                elif raw_sub in ("cf_workers", "cloudflare_workers"):
                    raw_sub = "workers_dev"
                if gw_id not in STUDIO_GATEWAY_IDS:
                    gw_id, mapped_sub = _slot_and_submode_for_tunnel_mode(raw_sub or "public_gateway")
                    if not gw_id:
                        gw_id = "instant"
                    if not raw_sub:
                        raw_sub = mapped_sub
                saved_extra = _read_saved_extra_cfg(policy)
                cur_slots, _, _ = _normalize_studio_gateways_cfg(policy, saved_extra)
                other_en_cnt = sum(1 for g in STUDIO_GATEWAY_IDS if g != gw_id and cur_slots[g]["enabled"])
                want_en = parse_bool_flag(data.get("enabled"), default=True) if "enabled" in data else True
                raw_pub = str(data.get("public_url") or data.get("public_base") or "").strip().rstrip("/")
                raw_tok = str(data.get("tunnel_token") or "").strip()

                if gw_id == "instant":
                    eff_sub = raw_sub if raw_sub in ("public_gateway", "cloudflare") else "public_gateway"
                    if eff_sub == "cloudflare":
                        cur_inst_pub = str(cur_slots["instant"].get("public_url") or "").strip()
                        kept_q = cur_inst_pub if ".trycloudflare.com" in cur_inst_pub.lower() else ""
                        _persist_extra_studio_config(policy, prefer_quick_tunnel=True)
                        _update_studio_gateway_slot(
                            policy,
                            "instant",
                            enabled=want_en,
                            submode="cloudflare",
                            public_url=kept_q,
                            select=True,
                            port=port,
                            set_public_url=set_public_url,
                        )
                        msg = f"第 1 类网关已切换为临时快速通道（{QUICK_TUNNEL_REBOOT_NOTICE_ZH}）"
                    else:
                        seed_info = ensure_master_seed_identity(policy.state_root, prefix=policy.eff_prefix)
                        gw_base = str(saved_extra.get("public_gateway_base") or DEFAULT_PUBLIC_GATEWAY_BASE or "").strip().rstrip("/")
                        gw_online = _probe_public_gateway_cached(gw_base)
                        eff_gw_pub = f"{gw_base}/u/{seed_info['node_id']}" if gw_online and gw_base.startswith("https://") else ""
                        cur_inst_pub = str(cur_slots["instant"].get("public_url") or "").strip()
                        next_inst_pub = eff_gw_pub or (cur_inst_pub if cur_inst_pub.lower().endswith(".srv.us") else "")
                        if eff_gw_pub:
                            _safe_hot_refresh_gateway_url(
                                policy.state_root,
                                eff_gw_pub,
                                port=port,
                                prefix=policy.eff_prefix,
                                tunnel_mode="public_gateway",
                                gateway_id="instant",
                                other_enabled_count=other_en_cnt,
                            )
                        _persist_extra_studio_config(
                            policy,
                            prefer_quick_tunnel=False,
                            srvus_retry_requested_at=round(time.time(), 3) if bool(data.get("retry_fixed")) else None,
                        )
                        _update_studio_gateway_slot(
                            policy,
                            "instant",
                            enabled=want_en,
                            submode="public_gateway",
                            public_url=next_inst_pub,
                            select=True,
                            port=port,
                            set_public_url=set_public_url,
                        )
                        msg = "第 1 类网关已开启免登录固定网址模式。"
                elif gw_id == "workers_dev":
                    raw_wd_dom = str(
                        data.get("workers_dev_custom_domain")
                        if "workers_dev_custom_domain" in data
                        else (saved_extra.get("workers_dev_custom_domain") or "")
                    ).strip()
                    cand_wd = _clean_https_candidate(
                        raw_pub or data.get("workers_dev_url") or cur_slots["workers_dev"].get("public_url") or saved_extra.get("workers_dev_url")
                    )
                    if cand_wd:
                        _safe_hot_refresh_gateway_url(
                            policy.state_root,
                            cand_wd,
                            port=port,
                            prefix=policy.eff_prefix,
                            tunnel_mode="workers_dev",
                            gateway_id="workers_dev",
                            other_enabled_count=other_en_cnt,
                        )
                    _persist_extra_studio_config(
                        policy,
                        workers_dev_url=cand_wd or None,
                        workers_dev_custom_domain=raw_wd_dom,
                    )
                    _update_studio_gateway_slot(
                        policy,
                        "workers_dev",
                        enabled=want_en,
                        submode="workers_dev",
                        public_url=cand_wd,
                        select=True,
                        extra_slot_fields={"custom_domain": raw_wd_dom},
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = f"已更新并开启 Cloudflare 固定网关：{cand_wd}" if cand_wd else "已更新 Cloudflare 固定网关配置。"
                else:
                    eff_sub = raw_sub if raw_sub in ("vps_hub", "vps", "cloudflare_token", "custom") else "custom"
                    slot_extra: Dict[str, Any] = {}
                    if eff_sub == "vps":
                        raw_vps_ssh = str(data.get("vps_ssh") or saved_extra.get("vps_ssh") or "").strip()
                        if not raw_vps_ssh:
                            raise ValueError("请填写自有云服务器 SSH 地址（例如 root@vps.example.com）。")
                        raw_rport = data.get("vps_remote_port")
                        if raw_rport is None or str(raw_rport).strip() == "":
                            raw_rport = saved_extra.get("vps_remote_port") or 18096
                        try:
                            eff_vps_port = int(str(raw_rport).strip())
                        except (TypeError, ValueError):
                            raise ValueError("云服务器远端转发端口必须是 1~65535 的整数。")
                        if not (1 <= eff_vps_port <= 65535):
                            raise ValueError("云服务器远端转发端口必须在 1~65535 范围内。")
                        if raw_pub and not raw_pub.startswith(("https://", "http://")):
                            raw_pub = "https://" + raw_pub
                        eff_sh_pub = _clean_https_candidate(raw_pub or cur_slots["self_hosted"].get("public_url"))
                        if eff_sh_pub:
                            _safe_hot_refresh_gateway_url(
                                policy.state_root,
                                eff_sh_pub,
                                port=port,
                                prefix=policy.eff_prefix,
                                tunnel_mode="vps",
                                gateway_id="self_hosted",
                                other_enabled_count=other_en_cnt,
                            )
                        _persist_extra_studio_config(policy, vps_ssh=raw_vps_ssh, vps_remote_port=eff_vps_port)
                        slot_extra = {"vps_ssh_target": raw_vps_ssh, "vps_remote_port": eff_vps_port}
                        msg = (
                            f"已保存并开启自有云服务器 SSH 隧道（{raw_vps_ssh} -> 端口 {eff_vps_port}"
                            + (f"，公网地址 {eff_sh_pub}）" if eff_sh_pub else "）")
                        )
                    elif eff_sub == "cloudflare_token":
                        if raw_tok:
                            save_tunnel_token(policy.state_root, raw_tok, prefix=policy.eff_prefix)
                        elif not load_tunnel_token(policy.state_root, prefix=policy.eff_prefix):
                            raise ValueError("请粘贴 Cloudflare Named Tunnel 固定 Token。")
                        if raw_pub and not raw_pub.startswith(("https://", "http://")):
                            raw_pub = "https://" + raw_pub
                        eff_sh_pub = _clean_https_candidate(raw_pub or cur_slots["self_hosted"].get("public_url"))
                        if eff_sh_pub:
                            _safe_hot_refresh_gateway_url(
                                policy.state_root,
                                eff_sh_pub,
                                port=port,
                                prefix=policy.eff_prefix,
                                tunnel_mode="cloudflare_token",
                                gateway_id="self_hosted",
                                other_enabled_count=other_en_cnt,
                            )
                        slot_extra = {"custom_domain": eff_sh_pub}
                        msg = "已保存并开启 Cloudflare Named Tunnel 固定域名通道。"
                    elif eff_sub == "vps_hub":
                        if raw_pub and not raw_pub.startswith(("https://", "http://")):
                            raw_pub = "https://" + raw_pub
                        eff_sh_pub = _clean_https_candidate(raw_pub or saved_extra.get("vps_hub_url") or cur_slots["self_hosted"].get("public_url"))
                        if eff_sh_pub:
                            _safe_hot_refresh_gateway_url(
                                policy.state_root,
                                eff_sh_pub,
                                port=port,
                                prefix=policy.eff_prefix,
                                tunnel_mode="vps_hub",
                                gateway_id="self_hosted",
                                other_enabled_count=other_en_cnt,
                            )
                            _persist_extra_studio_config(policy, vps_hub_url=eff_sh_pub)
                        msg = f"已保存并开启自有服务器 24h 主站：{eff_sh_pub}" if eff_sh_pub else "已开启自有服务器 24h 主站网关。"
                    else:
                        if not raw_pub:
                            raise ValueError("请填写自有反代 HTTPS 域名地址（如 https://mcp.example.com）。")
                        if not raw_pub.startswith(("https://", "http://")):
                            raw_pub = "https://" + raw_pub
                        eff_sh_pub = _clean_https_candidate(raw_pub)
                        if not eff_sh_pub:
                            raise ValueError("自有固定域名必须为公网 https:// 地址。")
                        _safe_hot_refresh_gateway_url(
                            policy.state_root,
                            eff_sh_pub,
                            port=port,
                            prefix=policy.eff_prefix,
                            tunnel_mode="custom",
                            gateway_id="self_hosted",
                            other_enabled_count=other_en_cnt,
                        )
                        slot_extra = {"custom_domain": eff_sh_pub}
                        msg = f"已保存并开启自有固定域名：{eff_sh_pub}"

                    _update_studio_gateway_slot(
                        policy,
                        "self_hosted",
                        enabled=want_en,
                        submode=eff_sub,
                        public_url=eff_sh_pub,
                        select=True,
                        extra_slot_fields=slot_extra or None,
                        port=port,
                        set_public_url=set_public_url,
                    )
                policy.refresh(force=True)
            else:
                new_mode = str(data.get("tunnel_mode") or "public_gateway").strip().lower()
                if new_mode not in ALL_SUPPORTED_TUNNEL_MODES:
                    raise ValueError(f"不支持的连接通道类型：{new_mode}")
                if new_mode in ("openssh", "srv_us"):
                    new_mode = "public_gateway"
                elif new_mode == "trycloudflare":
                    new_mode = "cloudflare"
                elif new_mode in ("cf_workers", "cloudflare_workers"):
                    new_mode = "workers_dev"
                elif new_mode == "reverse_proxy":
                    new_mode = "custom"
                raw_tok = str(data.get("tunnel_token") or "").strip()
                raw_pub = str(data.get("public_url") or "").strip().rstrip("/")

                def _clear_transient_public_url(target_mode: str) -> None:
                    if callable(set_public_url):
                        set_public_url(f"http://127.0.0.1:{port}")
                    d_status_file = policy.state_root / "state" / (
                        f"daemon_status_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "daemon_status.json"
                    )
                    if d_status_file.is_file():
                        try:
                            d_doc = json.loads(d_status_file.read_text(encoding="utf-8-sig"))
                            if isinstance(d_doc, dict) and d_doc.get("supervisor_pid"):
                                d_doc["mode"] = target_mode
                                d_doc["effective_tunnel_mode"] = target_mode
                                d_doc["public_url"] = ""
                                d_doc["public_base_url"] = ""
                                d_doc["mcp_url"] = ""
                                d_doc["readonly_mcp_url"] = ""
                                d_doc["tunnel_ready"] = False
                                d_doc["srvus_fixed_active"] = False
                                d_doc["instant_fallback_active"] = bool(target_mode == "cloudflare")
                                d_doc["tunnel_updated_at"] = round(time.time(), 3)
                                atomic_write_json(d_status_file, d_doc)
                        except Exception:
                            pass

                if new_mode == "public_gateway":
                    saved_extra = _read_saved_extra_cfg(policy)
                    seed_info = ensure_master_seed_identity(policy.state_root, prefix=policy.eff_prefix)
                    gw_base = str(saved_extra.get("public_gateway_base") or DEFAULT_PUBLIC_GATEWAY_BASE or "").strip().rstrip("/")
                    gw_online = _probe_public_gateway_cached(gw_base)
                    eff_gw_pub = f"{gw_base}/u/{seed_info['node_id']}" if gw_online and gw_base.startswith("https://") else ""
                    cur_saved_pub = str(saved_extra.get("public_base") or "").strip().rstrip("/")
                    retry_fixed_req = bool(data.get("retry_fixed"))
                    is_cur_srvus = cur_saved_pub.lower().endswith(".srv.us")
                    if eff_gw_pub:
                        hot_refresh_public_url(
                            policy.state_root,
                            eff_gw_pub,
                            port=port,
                            prefix=policy.eff_prefix,
                            tunnel_mode="public_gateway",
                        )
                        next_pub = eff_gw_pub
                    else:
                        next_pub = cur_saved_pub if is_cur_srvus else ""
                        if not next_pub:
                            _clear_transient_public_url("public_gateway")
                    _persist_extra_studio_config(
                        policy,
                        tunnel_mode="public_gateway",
                        public_url=next_pub,
                        prefer_quick_tunnel=False,
                        srvus_retry_requested_at=round(time.time(), 3) if (retry_fixed_req and not is_cur_srvus) else None,
                    )
                    _update_studio_gateway_slot(
                        policy,
                        "instant",
                        enabled=True,
                        submode="public_gateway",
                        public_url=next_pub,
                        select=True,
                        exclusive=True,
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = (
                        "已切换为一键上手公共固定网关。"
                        if gw_online
                        else "已切换为一键上手连接模式（优先建立免登录固定网址，不可达时自动切换临时快速通道）。"
                    )
                elif new_mode == "workers_dev":
                    saved_extra = _read_saved_extra_cfg(policy)
                    raw_wd_dom = str(
                        data.get("workers_dev_custom_domain")
                        if "workers_dev_custom_domain" in data
                        else (saved_extra.get("workers_dev_custom_domain") or "")
                    ).strip()
                    eff_wd_pub = str(
                        raw_pub
                        or data.get("workers_dev_url")
                        or saved_extra.get("workers_dev_url")
                        or (saved_extra.get("public_base") if saved_extra.get("tunnel_mode") == "workers_dev" else "")
                        or ""
                    ).strip().rstrip("/")
                    if eff_wd_pub and not eff_wd_pub.startswith(("https://", "http://")):
                        eff_wd_pub = "https://" + eff_wd_pub
                    if eff_wd_pub:
                        hot_refresh_public_url(
                            policy.state_root,
                            eff_wd_pub,
                            port=port,
                            prefix=policy.eff_prefix,
                            tunnel_mode="workers_dev",
                        )
                    else:
                        _clear_transient_public_url("workers_dev")
                    _persist_extra_studio_config(
                        policy,
                        tunnel_mode="workers_dev",
                        public_url=eff_wd_pub or "",
                        workers_dev_url=eff_wd_pub or None,
                        workers_dev_custom_domain=raw_wd_dom,
                    )
                    _update_studio_gateway_slot(
                        policy,
                        "workers_dev",
                        enabled=True,
                        submode="workers_dev",
                        public_url=eff_wd_pub or "",
                        select=True,
                        exclusive=True,
                        extra_slot_fields={"custom_domain": raw_wd_dom},
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = f"已切换至 Cloudflare 固定网关：{eff_wd_pub}" if eff_wd_pub else "已切换至 Cloudflare 固定网关模式。"
                elif new_mode == "vps_hub":
                    saved_extra = _read_saved_extra_cfg(policy)
                    eff_hub_pub = str(
                        raw_pub
                        or data.get("vps_hub_url")
                        or saved_extra.get("vps_hub_url")
                        or (saved_extra.get("public_base") if saved_extra.get("tunnel_mode") == "vps_hub" else "")
                        or ""
                    ).strip().rstrip("/")
                    if eff_hub_pub and not eff_hub_pub.startswith(("https://", "http://")):
                        eff_hub_pub = "https://" + eff_hub_pub
                    if eff_hub_pub:
                        hot_refresh_public_url(
                            policy.state_root,
                            eff_hub_pub,
                            port=port,
                            prefix=policy.eff_prefix,
                            tunnel_mode="vps_hub",
                        )
                    else:
                        _clear_transient_public_url("vps_hub")
                    _persist_extra_studio_config(
                        policy,
                        tunnel_mode="vps_hub",
                        public_url=eff_hub_pub or "",
                        vps_hub_url=eff_hub_pub or None,
                    )
                    _update_studio_gateway_slot(
                        policy,
                        "self_hosted",
                        enabled=True,
                        submode="vps_hub",
                        public_url=eff_hub_pub or "",
                        select=True,
                        exclusive=True,
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = f"已切换至自有服务器 24h 主站：{eff_hub_pub}" if eff_hub_pub else "已切换至自有服务器 24h 主站模式。"
                elif new_mode == "cloudflare_token":
                    if raw_tok:
                        save_tunnel_token(policy.state_root, raw_tok, prefix=policy.eff_prefix)
                    elif not load_tunnel_token(policy.state_root, prefix=policy.eff_prefix):
                        raise ValueError("请粘贴 Cloudflare Named Tunnel 固定 Token。")
                    if raw_pub and not raw_pub.startswith(("https://", "http://")):
                        raw_pub = "https://" + raw_pub
                    saved_cf_extra = _read_saved_extra_cfg(policy)
                    eff_pub_save = raw_pub or str(
                        saved_cf_extra.get("public_base") if saved_cf_extra.get("tunnel_mode") == "cloudflare_token" else ""
                    )
                    if eff_pub_save:
                        hot_refresh_public_url(policy.state_root, eff_pub_save, port=port, prefix=policy.eff_prefix, tunnel_mode="cloudflare_token")
                    else:
                        _clear_transient_public_url("cloudflare_token")
                    _persist_extra_studio_config(policy, tunnel_mode="cloudflare_token", public_url=eff_pub_save or "")
                    _update_studio_gateway_slot(
                        policy,
                        "self_hosted",
                        enabled=True,
                        submode="cloudflare_token",
                        public_url=eff_pub_save or "",
                        select=True,
                        exclusive=True,
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = "已切换为 Cloudflare 固定域名通道（开机自启保持永久固定域名不断联）。"
                elif new_mode == "vps":
                    saved_extra = _read_saved_extra_cfg(policy)
                    raw_vps_ssh = str(data.get("vps_ssh") or saved_extra.get("vps_ssh") or "").strip()
                    if not raw_vps_ssh:
                        raise ValueError("请填写自有云服务器 SSH 地址（例如 root@vps.example.com）。")
                    raw_rport = data.get("vps_remote_port")
                    if raw_rport is None or str(raw_rport).strip() == "":
                        raw_rport = saved_extra.get("vps_remote_port") or 18096
                    try:
                        eff_vps_port = int(str(raw_rport).strip())
                    except (TypeError, ValueError):
                        raise ValueError("云服务器远端转发端口必须是 1~65535 的整数。")
                    if not (1 <= eff_vps_port <= 65535):
                        raise ValueError("云服务器远端转发端口必须在 1~65535 范围内。")
                    raw_vps_pub = str(
                        raw_pub
                        or data.get("public_base")
                        or (saved_extra.get("public_base") if saved_extra.get("tunnel_mode") == "vps" else "")
                        or ""
                    ).strip().rstrip("/")
                    if raw_vps_pub and not raw_vps_pub.startswith(("https://", "http://")):
                        raw_vps_pub = "https://" + raw_vps_pub
                    if raw_vps_pub:
                        hot_refresh_public_url(
                            policy.state_root,
                            raw_vps_pub,
                            port=port,
                            prefix=policy.eff_prefix,
                            tunnel_mode="vps",
                        )
                    else:
                        _clear_transient_public_url("vps")
                    _persist_extra_studio_config(
                        policy,
                        tunnel_mode="vps",
                        public_url=raw_vps_pub,
                        vps_ssh=raw_vps_ssh,
                        vps_remote_port=eff_vps_port,
                    )
                    _update_studio_gateway_slot(
                        policy,
                        "self_hosted",
                        enabled=True,
                        submode="vps",
                        public_url=raw_vps_pub,
                        select=True,
                        exclusive=True,
                        extra_slot_fields={"vps_ssh_target": raw_vps_ssh, "vps_remote_port": eff_vps_port},
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = (
                        f"已切换至自有云服务器 SSH 反向隧道（{raw_vps_ssh} -> 远端端口 {eff_vps_port}"
                        + (f"，公网地址 {raw_vps_pub}）" if raw_vps_pub else "）")
                    )
                elif new_mode == "custom":
                    if not raw_pub:
                        raise ValueError("请填写自有反代 HTTPS 域名地址（如 https://mcp.example.com）。")
                    if not raw_pub.startswith(("https://", "http://")):
                        raw_pub = "https://" + raw_pub
                    hot_refresh_public_url(policy.state_root, raw_pub, port=port, prefix=policy.eff_prefix, tunnel_mode="custom")
                    _persist_extra_studio_config(policy, tunnel_mode="custom", public_url=raw_pub)
                    _update_studio_gateway_slot(
                        policy,
                        "self_hosted",
                        enabled=True,
                        submode="custom",
                        public_url=raw_pub,
                        select=True,
                        exclusive=True,
                        extra_slot_fields={"custom_domain": raw_pub},
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = f"已切换至自有固定域名：{raw_pub}"
                elif new_mode == "cloudflare":
                    cur_saved_pub = str(_read_saved_extra_cfg(policy).get("public_base") or "").strip().rstrip("/")
                    kept_quick_pub = cur_saved_pub if "trycloudflare.com" in cur_saved_pub.lower() else ""
                    if not kept_quick_pub:
                        _clear_transient_public_url("cloudflare")
                    _persist_extra_studio_config(
                        policy,
                        tunnel_mode="cloudflare",
                        public_url=kept_quick_pub,
                        prefer_quick_tunnel=True,
                    )
                    _update_studio_gateway_slot(
                        policy,
                        "instant",
                        enabled=True,
                        submode="cloudflare",
                        public_url=kept_quick_pub,
                        select=True,
                        exclusive=True,
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = f"已切换为临时快速通道（{QUICK_TUNNEL_REBOOT_NOTICE_ZH}）"
                else:
                    local_u = f"http://127.0.0.1:{port}"
                    hot_refresh_public_url(policy.state_root, local_u, port=port, prefix=policy.eff_prefix, tunnel_mode="local")
                    _persist_extra_studio_config(policy, tunnel_mode="local", public_url="")
                    _update_studio_gateway_slot(
                        policy,
                        "instant",
                        enabled=False,
                        exclusive=True,
                        port=port,
                        set_public_url=set_public_url,
                    )
                    msg = "已切换为本机回环调试状态。"
                policy.refresh(force=True)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        snap = _state_snapshot(request)
        snap["message"] = msg
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_tasks_ep(request: Request) -> Response:
        pm = _get_proc_mgr()
        if request.method == "GET":
            cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
            is_lb = is_strict_direct_loopback(request, port)
            if not is_lb and not cookie_ok:
                return JSONResponse({"ok": False, "need_unlock": True, "error": "请先解锁管理会话。"}, status_code=403)
            jid = (request.query_params.get("job_id") or "").strip()
            if pm is None:
                return JSONResponse({"ok": True, "jobs": [], "selected": None}, headers={"Cache-Control": "no-store"})
            list_res = pm.manage_bg_command(action="list")
            selected_detail = None
            if jid:
                st_res = pm.manage_bg_command(action="status", job_id=jid, tail_lines=80)
                if st_res.get("ok"):
                    selected_detail = st_res
            return JSONResponse(
                {
                    "ok": True,
                    "jobs": list_res.get("jobs") or [],
                    "selected": selected_detail,
                },
                headers={"Cache-Control": "no-store"},
            )

        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp
        if pm is None:
            return _json_with_optional_cookie({"ok": False, "error": "进程管理器未就绪。"}, request, minted, status_code=400)

        act = str(data.get("action") or "kill").strip().lower()
        if act == "kill_all":
            k_all = pm.kill_all_active_commands(reason="studio_kill_all", include_persisted_bg=True, prefix_filter=None)
            snap = _state_snapshot(request)
            snap["message"] = f"已终止全部在途任务（共停止 {len(k_all.get('bg_killed') or []) + len(k_all.get('fg_killed') or [])} 个进程）。"
            return _json_with_optional_cookie(snap, request, minted)

        jid = str(data.get("job_id") or "").strip()
        if not jid:
            return JSONResponse({"ok": False, "error": "缺少任务编号。"}, status_code=400)
        k_res = pm.manage_bg_command(action="kill", job_id=jid, tail_lines=60)
        if not k_res.get("ok"):
            return JSONResponse({"ok": False, "error": str(k_res.get("error") or "终止任务失败")}, status_code=400)
        snap = _state_snapshot(request)
        snap["message"] = f"已终止后台任务 {jid}。"
        snap["task_detail"] = k_res
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_recovery_ep(request: Request) -> Response:
        if request.method == "GET":
            cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
            is_lb = is_strict_direct_loopback(request, port)
            if not is_lb and not cookie_ok:
                return JSONResponse({"ok": False, "need_unlock": True, "error": "请先解锁管理会话。"}, status_code=403)
            rec_data = _collect_recovery_state(policy, limit=25, dispatcher=dispatcher)
            return JSONResponse({"ok": True, **rec_data}, headers={"Cache-Control": "no-store"})

        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        act = str(data.get("action") or "").strip().lower()
        if act == "undo":
            target_p = str(data.get("path") or "").strip()
            if not target_p:
                return JSONResponse({"ok": False, "error": "请指定要撤回修改的文件路径。"}, status_code=400)
            u_res = _execute_studio_undo(policy, target_p)
            if not u_res.get("ok"):
                return JSONResponse({"ok": False, "error": str(u_res.get("error") or "撤回修改失败")}, status_code=400)
            snap = _state_snapshot(request)
            snap["message"] = f"已成功撤回文件修改：{Path(target_p).name}"
            return _json_with_optional_cookie(snap, request, minted)

        if act == "diff":
            diff_doc = _build_studio_snapshot_diff(policy, str(data.get("path") or ""))
            status_c = 200 if diff_doc.get("ok") else 400
            return _json_with_optional_cookie(diff_doc, request, minted, status_code=status_c)

        if act == "restore_trash":
            tid = str(data.get("trash_id") or "latest").strip()
            r_res = _execute_studio_restore_trash(policy, tid)
            if not r_res.get("ok"):
                return JSONResponse({"ok": False, "error": str(r_res.get("error") or "从回收箱恢复失败")}, status_code=400)
            restored_p = str(r_res.get("restored_path") or r_res.get("original_path") or "")
            snap = _state_snapshot(request)
            snap["message"] = f"已从回收箱恢复：{Path(restored_p).name if restored_p else tid}"
            return _json_with_optional_cookie(snap, request, minted)

        return JSONResponse({"ok": False, "error": f"不支持的恢复操作：{act}"}, status_code=400)

    async def studio_recovery_diff_ep(request: Request) -> Response:
        cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
        if not cookie_ok:
            err_resp, minted = _check_studio_auth(request, {"csrf": request.headers.get("x-studio-csrf", "")})
            if err_resp is not None:
                return err_resp
        else:
            minted = False
        raw_p = (request.query_params.get("path") or "").strip()
        diff_doc = _build_studio_snapshot_diff(policy, raw_p)
        return _json_with_optional_cookie(diff_doc, request, minted, status_code=200 if diff_doc.get("ok") else 400)

    async def studio_poll_ep(request: Request) -> Response:
        policy.refresh()
        if provider is not None:
            provider.tier_key = policy.tier_key
            provider.tier_label = _norm_tier_label_zh(policy.dynamic_tier_label())
        is_lb = is_strict_direct_loopback(request, port)
        cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
        if not is_lb and not cookie_ok:
            return JSONResponse(
                {"ok": False, "locked": True, "need_unlock": True, "error": "请先解锁管理会话。"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        eff_pub = get_public_url().rstrip("/")
        extra_cfg = _read_saved_extra_cfg(policy)

        status_kind, status_text = _status_indicator_for_tier(policy.tier_key)
        pair_code = _read_pair_code(policy.state_root, policy.eff_prefix, fallback_seed=local_api_token)
        dynamic_pair_code = ""
        if provider is not None and hasattr(provider, "get_dynamic_pair_code"):
            try:
                dynamic_pair_code = str(provider.get_dynamic_pair_code() or "").strip()
            except Exception:
                dynamic_pair_code = ""
        sessions = store.list_authorized_sessions() if store is not None else []
        ui_sessions = _format_authorized_sessions_for_ui(sessions, tier_key=policy.tier_key)
        pat_count = _count_pat_sessions(ui_sessions)
        env_locks = _resolve_policy_env_locks(policy)
        ep_sec_enabled = bool(load_endpoint_secret(policy.state_root, prefix=policy.eff_prefix))

        d_status_file = policy.state_root / "state" / (
            f"daemon_status_{policy.eff_prefix}.json" if policy.eff_prefix != "pc" else "daemon_status.json"
        )
        d_doc_parsed: Optional[Dict[str, Any]] = None
        if d_status_file.is_file():
            try:
                d_doc = json.loads(d_status_file.read_text(encoding="utf-8-sig"))
                if isinstance(d_doc, dict):
                    d_doc_parsed = d_doc
            except Exception:
                d_doc_parsed = None

        gw_view = _resolve_studio_gateways_view(
            policy=policy,
            extra_cfg=extra_cfg,
            d_doc=d_doc_parsed,
            raw_live_pub=eff_pub,
        )
        state_revision = _compute_studio_state_revision(
            policy=policy,
            provider=provider,
            ui_sessions=ui_sessions,
            pat_count=pat_count,
            env_locks=env_locks,
            gw_view=gw_view,
            consent_pair_code=pair_code,
            endpoint_secret_enabled=ep_sec_enabled,
        )

        running_cnt = 0
        pm = _get_proc_mgr()
        if pm is not None:
            try:
                j_res = pm.manage_bg_command(action="list")
                running_cnt = sum(1 for j in (j_res.get("jobs") or []) if j.get("running"))
            except Exception:
                running_cnt = 0

        return JSONResponse(
            {
                "ok": True,
                "state_revision": state_revision,
                "pat_count": pat_count,
                "env_locks": env_locks,
                "consent_pair_code": pair_code,
                "pair_code": pair_code,
                "dynamic_pair_code": dynamic_pair_code,
                "authorized_sessions_count": len(ui_sessions),
                "authorized_sessions": ui_sessions,
                "status_kind": status_kind,
                "status_text": status_text,
                "safety_mode": _safety_mode_code(policy.tier_key),
                "safety_mode_label": SAFETY_MODE_LABELS_ZH.get(policy.tier_key, "工作区内顺畅开发"),
                "restrict_to_workspace": bool(policy.restrict_to_workspace),
                "enable_sandbox_hook": bool(getattr(policy, "enable_sandbox_hook", False)),
                "mindboard_policy": _get_effective_mindboard_policy(policy, extra_cfg=extra_cfg),
                "gateways": gw_view["gateways"],
                "selected_gateway": gw_view["selected_gateway"],
                "user_selected_gateway": gw_view["user_selected_gateway"],
                "display_gateway_id": gw_view["display_gateway_id"],
                "enabled_gateway_ids": gw_view["enabled_gateway_ids"],
                "ready_gateway_ids": gw_view["ready_gateway_ids"],
                "tunnel_mode": gw_view["tunnel_mode"],
                "effective_tunnel_mode": gw_view["effective_tunnel_mode"],
                "public_https_ready": bool(gw_view["public_https_ready"]),
                "is_loopback_url": bool(gw_view["is_loopback_url"]),
                "public_url": gw_view["public_url"],
                "mcp_url": gw_view["mcp_url"],
                "mcp_readonly_url": gw_view["mcp_readonly_url"],
                "endpoint_secret_enabled": ep_sec_enabled,
                "readonly_mcp_url": gw_view["readonly_mcp_url"],
                "skill_url": gw_view["skill_url"],
                "srvus_fixed_active": gw_view["srvus_fixed_active"],
                "instant_fallback_active": gw_view["instant_fallback_active"],
                "public_gateway_online": gw_view["public_gateway_online"],
                "reboot_notice": gw_view["reboot_notice"],
                "tunnel_connecting": bool(gw_view["tunnel_connecting"]),
                "tunnel_error": gw_view["tunnel_error"],
                "running_tasks_count": running_cnt,
            },
            headers={"Cache-Control": "no-store"},
        )

    async def studio_connectivity_check_ep(request: Request) -> Response:
        raw_body = await request.body()
        if not raw_body or not raw_body.strip():
            data: Optional[Dict[str, Any]] = {}
        else:
            data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400, headers={"Cache-Control": "no-store"})
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        raw_gw = str(data.get("gateway_id") or "").strip().lower()
        if raw_gw and raw_gw not in STUDIO_GATEWAY_IDS:
            return JSONResponse(
                {"ok": False, "error": f"未知网关通道标识：{raw_gw}"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        policy.refresh()
        res = await asyncio.to_thread(
            run_connectivity_check,
            policy.state_root,
            prefix=policy.eff_prefix,
            local_port=port,
            gateway_id=raw_gw,
            timeout_sec=3.5,
        )
        return _json_with_optional_cookie(res, request, minted)

    async def studio_service_control_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        act = str(data.get("action") or "").strip().lower()
        dis_auto = parse_bool_flag(data.get("disable_autostart"), default=False)
        if act in ("stop_and_disable_autostart", "stop_disable_autostart"):
            act = "stop"
            dis_auto = True
        if act not in ("stop", "restart", "start", "resume", "service_restart", "restart_service", "start_service"):
            return JSONResponse({"ok": False, "error": f"不支持的服务控制指令：{act!r}"}, status_code=400)

        if parse_bool_flag(data.get("if_idle"), default=False) and act in ("stop", "restart", "service_restart", "restart_service"):
            pm_chk = _get_proc_mgr()
            inf_chk = int(getattr(dispatcher, "inflight_count", 0) or 0)
            bg_chk = int(pm_chk._reap_and_count_running()) if (pm_chk is not None and hasattr(pm_chk, "_reap_and_count_running")) else 0
            if inf_chk > 0 or bg_chk > 0:
                return JSONResponse(
                    {
                        "ok": False,
                        "error_code": "ERR_INSTANCE_BUSY",
                        "error": f"实例正在执行任务（inflight={inf_chk}, active_bg_jobs={bg_chk}），已跳过 {act}。",
                        "inflight": inf_chk,
                        "active_bg_jobs": bg_chk,
                        "multi_instance_hint": "cosmos-mcp start --state-dir <isolated_dir> --port <free_port> --mode local --workspace <dir>",
                    },
                    status_code=409,
                    headers={"Cache-Control": "no-store"},
                )

        sig_only = parse_bool_flag(data.get("signal_only"), default=False)
        res_doc = _execute_studio_service_control(
            act,
            signal_only=sig_only,
            disable_autostart_flag=dis_auto,
        )
        return _json_with_optional_cookie(
            res_doc,
            request,
            minted,
        )

    async def studio_uninstall_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        if not is_strict_direct_loopback(request, port):
            return JSONResponse(
                {"ok": False, "error": "安全限制：仅允许在本机浏览器执行一键卸载。"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        purge = parse_bool_flag(data.get("purge"), default=True)
        dry_run = parse_bool_flag(data.get("dry_run"), default=False)
        cf_api_token = str(data.get("cf_api_token") or "").strip()

        from cosmos_mcp.launcher.doctor import run_uninstall

        if dry_run:
            preview_res = await asyncio.to_thread(
                run_uninstall,
                policy.state_root,
                prefix=policy.eff_prefix,
                purge=purge,
                dry_run=True,
            )
            return _json_with_optional_cookie(preview_res, request, minted)

        cf_cleanup_res: Optional[Dict[str, Any]] = None
        if cf_api_token:
            del_cf_fn = getattr(cfgw, "delete_cloudflare_workers_gateway", None)
            if callable(del_cf_fn):
                try:
                    sig_cf = inspect.signature(del_cf_fn).parameters
                    cf_kw: Dict[str, Any] = {}
                    if "api_token" in sig_cf:
                        cf_kw["api_token"] = cf_api_token
                    elif "cf_api_token" in sig_cf:
                        cf_kw["cf_api_token"] = cf_api_token
                    if "state_root" in sig_cf:
                        cf_kw["state_root"] = policy.state_root
                    if "prefix" in sig_cf:
                        cf_kw["prefix"] = policy.eff_prefix
                    cf_cleanup_res = await asyncio.to_thread(del_cf_fn, **cf_kw)
                except Exception as exc:
                    cf_cleanup_res = {"ok": False, "error": str(exc)}
            else:
                cf_cleanup_res = {"ok": False, "skipped": True, "reason": "delete_cloudflare_workers_gateway_unavailable"}

        if store is not None:
            try:
                store.revoke_all_tokens(delete_clients=True)
            except Exception:
                pass
        pm = _get_proc_mgr()
        if pm is not None:
            try:
                pm.kill_all_active_commands(
                    reason="studio_uninstall",
                    include_persisted_bg=True,
                    prefix_filter=None,
                )
            except Exception:
                pass
        for _pfx in _active_policy_prefixes(policy):
            dispatcher.shutdown_packs(prefix_filter=_pfx)
            close_all_browser_sessions(prefix_filter=_pfx)
            _emit_kill_signal_resilient(
                policy.state_root,
                reason="studio_uninstall",
                prefix_filter=_pfx,
            )
        try:
            stop_flag_u = daemon_stop_flag_path(policy.state_root, policy.eff_prefix)
            stop_flag_u.parent.mkdir(parents=True, exist_ok=True)
            stop_flag_u.write_text(f"STOP:{round(time.time(), 3)}\n", encoding="utf-8")
        except Exception:
            pass

        sync_mode = bool(
            os.environ.get("PYTEST_CURRENT_TEST")
            or parse_bool_flag(data.get("sync_for_test"), default=False)
        )
        if sync_mode:
            final_res = await asyncio.to_thread(
                run_uninstall,
                policy.state_root,
                prefix=policy.eff_prefix,
                purge=purge,
                dry_run=False,
            )
            if cf_cleanup_res is not None:
                final_res["cf_worker_cleanup"] = cf_cleanup_res
            final_res.setdefault("message", "已完成一键卸载与本地状态清理。")
            return _json_with_optional_cookie(final_res, request, minted)

        plan_preview = await asyncio.to_thread(
            run_uninstall,
            policy.state_root,
            prefix=policy.eff_prefix,
            purge=purge,
            dry_run=True,
        )

        def _bg_uninstall_and_exit() -> None:
            time.sleep(0.45)
            try:
                run_uninstall(policy.state_root, prefix=policy.eff_prefix, purge=purge, dry_run=False)
            except Exception:
                pass
            os._exit(0)

        threading.Thread(target=_bg_uninstall_and_exit, name="cosmos-studio-uninstall", daemon=True).start()
        out_async: Dict[str, Any] = {
            **plan_preview,
            "ok": True,
            "dry_run": False,
            "scheduled_async": True,
            "purge": purge,
            "message": "已启动后台一键卸载，正在清理本地文件并退出服务。",
        }
        if cf_cleanup_res is not None:
            out_async["cf_worker_cleanup"] = cf_cleanup_res
        return _json_with_optional_cookie(out_async, request, minted)

    async def studio_skills_ep(request: Request) -> Response:
        subpath = (request.path_params.get("subpath") or "").strip("/").lower()
        if request.method == "GET":
            cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
            if not cookie_ok:
                err_resp, minted = _check_studio_auth(request, {"csrf": request.headers.get("x-studio-csrf", "")})
                if err_resp is not None:
                    return err_resp
            else:
                minted = False

            qp = request.query_params
            q_str = (qp.get("q") or qp.get("query") or "").strip()
            scope_str = (qp.get("scope") or "all").strip()
            cwd_str = (qp.get("cwd") or qp.get("workspace") or "").strip()

            if subpath in ("", "local", "list"):
                all_res = skills_service.handle_skill_manage(
                    action="list",
                    scope="all",
                    cwd=cwd_str,
                    limit=200,
                )
                total_all_count = int(all_res.get("total", len(all_res.get("skills") or [])))
                total_enabled_count = int(all_res.get("enabled_count", 0))
                total_disabled_count = int(all_res.get("disabled_count", 0))

                if q_str:
                    res_s = skills_service.handle_skill_hub(
                        action="search",
                        query=q_str,
                        scope=scope_str,
                        cwd=cwd_str or None,
                        include_disabled=True,
                        limit=int(qp.get("limit") or 200),
                    )
                    raw_rows = list(res_s.get("results") or [])
                    matched_count = int(res_s.get("count", len(raw_rows)))
                else:
                    res_s = skills_service.handle_skill_manage(
                        action="list",
                        scope=scope_str,
                        cwd=cwd_str,
                        limit=int(qp.get("limit") or 200),
                    )
                    raw_rows = list(res_s.get("skills") or [])
                    matched_count = int(res_s.get("total", len(raw_rows)))

                if not res_s.get("ok"):
                    return _json_with_optional_cookie(res_s, request, minted, status_code=400)

                enriched_rows: List[Dict[str, Any]] = []
                for row in raw_rows:
                    sc = str(row.get("source_scope") or "")
                    enriched_rows.append(
                        {
                            **row,
                            "scope_label": _scope_label_zh(sc),
                            "source_dir": str(row.get("source_root") or row.get("skill_dir") or ""),
                        }
                    )

                is_filtered = bool(q_str or (scope_str and scope_str != "all"))
                scan_roots = skills_service.config.ordered_scan_roots(cwd=cwd_str or None)
                hosts_meta = [
                    {
                        "host_id": hid,
                        "label": _scope_label_zh(hid),
                        "path": str(hp),
                        "exists": hp.is_dir(),
                        "writable": hid in WRITABLE_HOST_IDS,
                    }
                    for hid, hp in skills_service.config.host_skill_roots()
                ]
                return _json_with_optional_cookie(
                    {
                        "ok": True,
                        "query": q_str,
                        "scope": scope_str,
                        "is_filtered": is_filtered,
                        "count": total_all_count,
                        "total_all_count": total_all_count,
                        "matched_count": matched_count,
                        "enabled_count": total_enabled_count,
                        "disabled_count": total_disabled_count,
                        "managed_store": str(skills_service.config.managed_skills_store()),
                        "checked_dirs": [str(rp) for _, rp in scan_roots],
                        "hosts": hosts_meta,
                        "items": enriched_rows,
                    },
                    request,
                    minted,
                )

            if subpath == "detail":
                sk_name = (qp.get("skill") or qp.get("name") or "").strip()
                rel_f = (qp.get("file") or qp.get("rel_path") or "SKILL.md").strip() or "SKILL.md"
                if not sk_name:
                    return JSONResponse({"ok": False, "error": "请指定要查看的技能名称。"}, status_code=400)
                load_res = skills_service.handle_skill_hub(
                    action="load" if rel_f.lower() in ("skill.md", "skills.md") else "read_file",
                    skill=sk_name,
                    rel_path=rel_f,
                    cwd=cwd_str or None,
                    include_disabled=True,
                    wrap_untrusted=False,
                    max_chars=48000,
                )
                if not load_res.get("ok"):
                    return _json_with_optional_cookie(load_res, request, minted, status_code=404)

                rec = skills_service._get_index().get_skill(sk_name, cwd=cwd_str or None, include_disabled=True)
                audit_dict: Dict[str, Any] = {}
                host_states: List[Dict[str, Any]] = []
                skill_dir_str = ""
                if rec is not None and Path(rec.skill_dir).is_dir():
                    skill_dir_str = rec.skill_dir
                    rep = audit_skill_directory(Path(rec.skill_dir), skill_name=rec.name, config=skills_service.config)
                    audit_dict = rep.to_dict()
                    if rec.source_scope == "managed":
                        raw_hs = skills_service.package_manager.get_skill_host_states(rec.dir_name)
                        host_states = [
                            {**hs, "label": _scope_label_zh(str(hs.get("host_id") or ""))}
                            for hs in raw_hs
                        ]

                out_det = {
                    **load_res,
                    "skill_dir": skill_dir_str,
                    "scope_label": _scope_label_zh(str(load_res.get("source_scope") or "")),
                    "audit": audit_dict,
                    "host_states": host_states,
                }
                return _json_with_optional_cookie(out_det, request, minted)

            if subpath == "market":
                if not q_str:
                    return JSONResponse({"ok": False, "error": "请输入要搜索的技能关键词。"}, status_code=400)
                srcs_raw = (qp.get("sources") or "").strip()
                srcs_list = [s.strip() for s in srcs_raw.split(",") if s.strip()] if srcs_raw else None
                m_res = skills_service.handle_skill_hub(
                    action="market_search",
                    query=q_str,
                    sources=srcs_list,
                    limit=int(qp.get("limit") or 20),
                )
                return _json_with_optional_cookie(m_res, request, minted, status_code=200 if m_res.get("ok") else 400)

            if subpath in ("trash", "trash_list"):
                tr_res = skills_service.handle_skill_manage(
                    action="trash_list",
                    limit=int(qp.get("limit") or 50),
                )
                if isinstance(tr_res, dict) and tr_res.get("ok"):
                    raw_tr_items = list(tr_res.get("items") or tr_res.get("trashed_skills") or [])
                    fmt_tr_items: List[Dict[str, Any]] = []
                    for it in raw_tr_items:
                        if isinstance(it, dict):
                            raw_t = it.get("removed_at") or it.get("trashed_at") or ""
                            loc_t = _format_any_ts_local(raw_t)
                            fmt_tr_items.append({**it, "removed_at_local": loc_t, "trashed_at_local": loc_t})
                    tr_res = {**tr_res, "items": fmt_tr_items, "trashed_skills": fmt_tr_items}
                return _json_with_optional_cookie(tr_res, request, minted)

            if subpath == "unmanaged":
                un_res = skills_service.handle_skill_manage(action="scan_unmanaged")
                if un_res.get("ok"):
                    un_items = [
                        {**u, "host_label": _scope_label_zh(str(u.get("host_id") or ""))}
                        for u in (un_res.get("unmanaged_skills") or [])
                    ]
                    un_res = {**un_res, "unmanaged_skills": un_items}
                return _json_with_optional_cookie(un_res, request, minted, status_code=200 if un_res.get("ok") else 400)

            return JSONResponse({"ok": False, "error": f"未知技能查询接口：{subpath}"}, status_code=404)

        # POST /api/studio/skills/*
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        if subpath in ("vet", "preview"):
            vet_res = skills_service.handle_skill_hub(
                action="vet",
                source=str(data.get("source") or data.get("source_ref") or data.get("install_ref") or "").strip(),
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                scope=str(data.get("scope") or "").strip() or None,
                cwd=str(data.get("cwd") or data.get("workspace") or "").strip() or None,
            )
            status_c = 200 if (vet_res.get("ok") or vet_res.get("verdict") == "BLOCK") else 400
            return _json_with_optional_cookie(vet_res, request, minted, status_code=status_c)

        if subpath == "install":
            inst_res = skills_service.handle_skill_manage(
                action="install",
                preview_token=str(data.get("preview_token") or "").strip(),
                source=str(data.get("source") or data.get("source_ref") or data.get("install_ref") or "").strip(),
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                scope=str(data.get("scope") or "").strip() or None,
                cwd=str(data.get("cwd") or data.get("workspace") or "").strip(),
                confirm_warn=parse_bool_flag(data.get("confirm_warn"), default=False),
                force=parse_bool_flag(data.get("force") if "force" in data else data.get("overwrite"), default=False),
                dry_run=parse_bool_flag(data.get("dry_run"), default=False) if "dry_run" in data else False,
                sync_hosts=parse_bool_flag(data.get("sync_hosts"), default=False) if "sync_hosts" in data else None,
            )
            status_c = 200 if (inst_res.get("ok") or inst_res.get("requires_confirmation")) else 400
            return _json_with_optional_cookie(inst_res, request, minted, status_code=status_c)

        if subpath == "create":
            cr_res = skills_service.handle_skill_manage(
                action="create",
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                content=str(data.get("content") or ""),
                scope=str(data.get("scope") or "managed").strip(),
                cwd=str(data.get("cwd") or data.get("workspace") or "").strip(),
                confirm_warn=parse_bool_flag(data.get("confirm_warn"), default=False),
                force=parse_bool_flag(data.get("force") if "force" in data else data.get("overwrite"), default=False),
                sync_hosts=parse_bool_flag(data.get("sync_hosts"), default=False) if "sync_hosts" in data else None,
            )
            status_c = 200 if (cr_res.get("ok") or cr_res.get("requires_confirmation")) else 400
            return _json_with_optional_cookie(cr_res, request, minted, status_code=status_c)

        if subpath in ("toggle", "enable", "disable"):
            if subpath == "enable":
                want_en = True
            elif subpath == "disable":
                want_en = False
            else:
                want_en = parse_bool_flag(data.get("enabled"), default=True)
            tg_res = skills_service.handle_skill_manage(
                action="enable" if want_en else "disable",
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                scope=str(data.get("scope") or "").strip() or None,
                cwd=str(data.get("cwd") or data.get("workspace") or "").strip(),
                host_id=str(data.get("host_id") or "").strip(),
                sync_hosts=parse_bool_flag(data.get("sync_hosts"), default=False) if "sync_hosts" in data else None,
            )
            return _json_with_optional_cookie(tg_res, request, minted, status_code=200 if tg_res.get("ok") else 400)

        if subpath == "sync":
            raw_hosts = data.get("hosts")
            hosts_seq = [str(x).strip() for x in raw_hosts if str(x).strip()] if isinstance(raw_hosts, list) else None
            sy_res = skills_service.handle_skill_manage(
                action="sync",
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                hosts=hosts_seq,
                host_id=str(data.get("host_id") or "").strip(),
                force=parse_bool_flag(data.get("force") if "force" in data else data.get("overwrite"), default=False),
            )
            return _json_with_optional_cookie(sy_res, request, minted, status_code=200 if sy_res.get("ok") else 400)

        if subpath in ("trash", "remove"):
            rm_res = skills_service.handle_skill_manage(
                action="trash",
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                scope=str(data.get("scope") or "").strip() or None,
                cwd=str(data.get("cwd") or data.get("workspace") or "").strip(),
                force=parse_bool_flag(data.get("force") if "force" in data else data.get("overwrite"), default=False),
            )
            return _json_with_optional_cookie(rm_res, request, minted, status_code=200 if rm_res.get("ok") else 400)

        if subpath == "restore":
            rs_res = skills_service.handle_skill_manage(
                action="restore",
                trash_id=str(data.get("trash_id") or "latest").strip(),
                force=parse_bool_flag(data.get("force") if "force" in data else data.get("overwrite"), default=False),
            )
            return _json_with_optional_cookie(rs_res, request, minted, status_code=200 if rs_res.get("ok") else 400)

        if subpath in ("check", "relock"):
            ck_res = skills_service.handle_skill_manage(
                action=subpath,
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                scope=str(data.get("scope") or "managed").strip(),
                cwd=str(data.get("cwd") or data.get("workspace") or "").strip(),
            )
            return _json_with_optional_cookie(ck_res, request, minted, status_code=200 if ck_res.get("ok") else 400)

        if subpath == "adopt":
            ad_res = skills_service.handle_skill_manage(
                action="adopt",
                skill=str(data.get("skill") or data.get("name") or "").strip(),
                source=str(data.get("source") or data.get("source_path") or "").strip(),
                host_id=str(data.get("host_id") or "").strip(),
                confirm_warn=parse_bool_flag(data.get("confirm_warn"), default=False),
            )
            return _json_with_optional_cookie(ad_res, request, minted, status_code=200 if ad_res.get("ok") else 400)

        return JSONResponse({"ok": False, "error": f"未知技能管理操作：{subpath}"}, status_code=404)

    async def studio_gateway_cf_deploy_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        raw_tok = str(data.get("api_token") or "").strip()
        raw_acc = str(data.get("account_id") or "").strip()
        raw_dom = str(data.get("custom_domain") or "").strip()
        raw_script = str(data.get("script_name") or "cosmos-mcp-gateway").strip() or "cosmos-mcp-gateway"

        res = await asyncio.to_thread(
            deploy_cloudflare_workers_gateway,
            api_token=raw_tok,
            state_root=policy.state_root,
            prefix=policy.eff_prefix,
            account_id=raw_acc,
            script_name=raw_script,
            custom_domain=raw_dom,
        )
        if res.get("error") == "multiple_accounts_select_required":
            return _json_with_optional_cookie(
                {
                    **res,
                    "multiple_accounts_select_required": True,
                },
                request,
                minted,
                status_code=200,
            )
        if not res.get("ok"):
            err_msg = str(res.get("message") or res.get("error") or "Cloudflare 固定网关部署失败。")
            return _json_with_optional_cookie(
                {**res, "ok": False, "error": err_msg, "error_code": res.get("error") or "deploy_failed"},
                request,
                minted,
                status_code=400,
            )

        pub_url = str(res.get("public_url") or "").strip().rstrip("/")
        wd_url = str(res.get("workers_dev_url") or pub_url).strip().rstrip("/")
        acc_id = str(res.get("account_id") or raw_acc).strip()
        subdom = str(res.get("subdomain") or "").strip()
        scr_nm = str(res.get("script_name") or raw_script).strip()
        cus_dom = str(res.get("custom_domain") or "").strip()

        cur_slots, _, _ = _normalize_studio_gateways_cfg(policy, _read_saved_extra_cfg(policy))
        other_en_cnt = sum(1 for g in STUDIO_GATEWAY_IDS if g != "workers_dev" and cur_slots[g]["enabled"])

        if pub_url:
            _safe_hot_refresh_gateway_url(
                policy.state_root,
                pub_url,
                port=port,
                prefix=policy.eff_prefix,
                tunnel_mode="workers_dev",
                gateway_id="workers_dev",
                other_enabled_count=other_en_cnt,
            )
        _persist_extra_studio_config(
            policy,
            workers_dev_url=wd_url,
            workers_dev_account_id=acc_id,
            workers_dev_script_name=scr_nm,
            workers_dev_subdomain=subdom,
            workers_dev_custom_domain=cus_dom,
        )
        _update_studio_gateway_slot(
            policy,
            "workers_dev",
            enabled=True,
            submode="workers_dev",
            public_url=pub_url,
            select=True,
            extra_slot_fields={
                "script_name": scr_nm,
                "account_id": acc_id,
                "subdomain": subdom,
                "custom_domain": cus_dom,
            },
            port=port,
            set_public_url=set_public_url,
        )
        policy.refresh(force=True)
        snap = _state_snapshot(request)
        snap["deploy_result"] = res
        snap["api_token_shredded"] = bool(res.get("api_token_shredded", True))
        snap["message"] = f"已部署并开启 Cloudflare 固定网关（{pub_url}），API 令牌已自动销毁。"
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_gateway_vps_provision_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        raw_host = str(data.get("host") or data.get("vps_host") or "").strip()
        raw_pw = str(data.get("ssh_password") or "").strip()
        raw_user = str(data.get("ssh_user") or "root").strip() or "root"
        raw_id_file = str(data.get("identity_file") or data.get("ssh_key_path") or "").strip().strip("\"'")
        use_ssh_key = parse_bool_flag(data.get("use_ssh_key"), default=False)
        raw_dom = str(data.get("custom_domain") or "").strip()
        raw_port = data.get("ssh_port")
        if not raw_host:
            return JSONResponse({"ok": False, "error": "请填写服务器公网 IP。"}, status_code=400)
        try:
            eff_ssh_port = int(str(raw_port).strip()) if raw_port is not None and str(raw_port).strip() else 22
        except ValueError:
            return JSONResponse({"ok": False, "error": "SSH 端口必须是 1~65535 的整数。"}, status_code=400)
        if not (1 <= eff_ssh_port <= 65535):
            return JSONResponse({"ok": False, "error": "SSH 端口必须在 1~65535 范围内。"}, status_code=400)

        eff_id_file = ""
        if raw_id_file:
            exp_key = Path(expand_env_and_tilde(raw_id_file)).expanduser()
            if not exp_key.is_file():
                return JSONResponse({"ok": False, "error": f"未找到指定的 SSH 私钥文件：{raw_id_file}"}, status_code=400)
            eff_id_file = str(exp_key.resolve())
        elif not raw_pw or use_ssh_key:
            ssh_dir = Path.home() / ".ssh"
            for key_nm in ("id_ed25519", "id_ecdsa", "id_rsa"):
                cand_k = ssh_dir / key_nm
                if cand_k.is_file():
                    eff_id_file = str(cand_k.resolve())
                    break
            if not raw_pw and not eff_id_file and not use_ssh_key:
                return JSONResponse(
                    {"ok": False, "error": "请填写 SSH 登录密码，或在高级项中勾选使用本机 SSH 密钥 / 填写私钥路径。"},
                    status_code=400,
                )

        res = await asyncio.to_thread(
            provision_vps_hub_oneclick,
            host=raw_host,
            ssh_password=raw_pw,
            ssh_user=raw_user,
            ssh_port=eff_ssh_port,
            identity_file=eff_id_file,
            custom_domain=raw_dom,
            local_port=port,
            state_root=policy.state_root,
            prefix=policy.eff_prefix,
        )
        if not res.get("ok"):
            err_msg = str(
                res.get("message")
                or res.get("firewall_guide")
                or res.get("error")
                or "自有服务器 24h 主站部署失败。"
            )
            return _json_with_optional_cookie(
                {**res, "ok": False, "error": err_msg, "error_code": res.get("error") or "vps_provision_failed"},
                request,
                minted,
                status_code=400,
            )

        pub_url = str(res.get("public_url") or "").strip().rstrip("/")
        node_sec = load_or_create_vps_node_secret(policy.state_root, prefix=policy.eff_prefix)
        clean_host_only = raw_host
        if "://" in clean_host_only:
            clean_host_only = (urlsplit(clean_host_only).hostname or clean_host_only).strip()
        if "@" in clean_host_only:
            clean_host_only = clean_host_only.rsplit("@", 1)[-1].strip()

        cur_slots, _, _ = _normalize_studio_gateways_cfg(policy, _read_saved_extra_cfg(policy))
        other_en_cnt = sum(1 for g in STUDIO_GATEWAY_IDS if g != "self_hosted" and cur_slots[g]["enabled"])
        saved_key_p = str(res.get("ssh_key_path") or eff_id_file or "")

        if pub_url:
            _safe_hot_refresh_gateway_url(
                policy.state_root,
                pub_url,
                port=port,
                prefix=policy.eff_prefix,
                tunnel_mode="vps_hub",
                gateway_id="self_hosted",
                other_enabled_count=other_en_cnt,
            )
        _persist_extra_studio_config(
            policy,
            vps_hub_url=pub_url,
            vps_node_secret=node_sec,
            vps_ssh=f"{raw_user}@{clean_host_only}",
            vps_ssh_port=eff_ssh_port,
            vps_identity_file=saved_key_p,
        )
        _update_studio_gateway_slot(
            policy,
            "self_hosted",
            enabled=True,
            submode="vps_hub",
            public_url=pub_url,
            select=True,
            extra_slot_fields={
                "custom_domain": raw_dom,
                "vps_ssh_target": f"{raw_user}@{clean_host_only}",
                "vps_ssh_port": eff_ssh_port,
                "vps_identity_file": saved_key_p,
            },
            port=port,
            set_public_url=set_public_url,
        )
        policy.refresh(force=True)
        snap = _state_snapshot(request)
        safe_prov = {k: v for k, v in res.items() if k not in ("caddyfile", "systemd_unit")}
        snap["provision_result"] = safe_prov
        snap["message"] = f"已在自有服务器部署 24h 主站并开启此网关：{pub_url}"
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_tokens_mint_ep(request: Request) -> Response:
        if not is_strict_direct_loopback(request, port):
            return JSONResponse(
                {
                    "ok": False,
                    "error": "forbidden_non_loopback",
                    "message": "专用访问密钥仅允许在本机 127.0.0.1 控制台直接生成，禁止通过远程隧道或代理签发。",
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse(
                {"ok": False, "error": "请求格式无效。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        csrf_err = _verify_same_origin_and_csrf(
            request,
            data,
            local_admin_csrf,
            strict_loopback_only=True,
            port=port,
            local_api_token=local_api_token,
        )
        if csrf_err is not None:
            return csrf_err

        raw_label = str(data.get("label") or "").strip()
        is_ro = parse_bool_flag(data.get("readonly"), default=True)
        raw_ttl = data.get("ttl_days", 30)
        if isinstance(raw_ttl, bool):
            return JSONResponse(
                {"ok": False, "error": "密钥有效天数格式无效。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        try:
            ttl_days_val = int(str(raw_ttl).strip() or "30")
        except (TypeError, ValueError):
            return JSONResponse(
                {"ok": False, "error": "密钥有效天数格式无效。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        try:
            if hasattr(provider, "mint_personal_access_token"):
                minted_pat = provider.mint_personal_access_token(
                    label=raw_label,
                    readonly=is_ro,
                    ttl_days=ttl_days_val,
                )
            else:
                minted_pat = store.mint_personal_access_token(
                    label=raw_label,
                    readonly=is_ro,
                    ttl_days=ttl_days_val,
                )
        except ValueError as exc:
            return JSONResponse(
                {"ok": False, "error": str(exc)},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        snap = _state_snapshot(request)
        exp_ts = int(minted_pat.get("expires_at") or 0)
        snap["minted_token"] = {
            "token": str(minted_pat["token"]),
            "client_id": str(minted_pat["client_id"]),
            "client_name": str(minted_pat["client_name"]),
            "platform": str(minted_pat["platform"]),
            "readonly": bool(minted_pat["readonly"]),
            "scopes": list(minted_pat.get("scopes") or []),
            "ttl_days": int(minted_pat["ttl_days"]),
            "expires_at": exp_ts,
            "expires_at_text": _format_epoch_local(exp_ts, with_seconds=False),
        }
        snap["message"] = (
            "已在本机签发专用访问密钥（仅本次显示明文，严禁发进聊天对话框、微信群或公开页面；"
            "仅限填入 ChatGPT Sites 后台环境变量 Secrets 或本地 CLI 配置）。"
        )
        return JSONResponse(snap, status_code=200, headers={"Cache-Control": "no-store"})

    async def studio_gateway_debug_ep(request: Request) -> Response:
        if not is_strict_direct_loopback(request, port):
            return JSONResponse(
                {
                    "ok": False,
                    "error": "forbidden_non_loopback",
                    "message": "通道调试接口仅允许在本机 127.0.0.1 回环访问，禁止远程请求。",
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        snap = _state_snapshot(request)
        gws_snap = snap.get("gateways") if isinstance(snap.get("gateways"), dict) else {}
        conn_snap = snap.get("connection") if isinstance(snap.get("connection"), dict) else {}
        logs_dir = policy.state_root / "logs"
        eff_p = policy.eff_prefix
        srvus_log = logs_dir / (f"srvus_{eff_p}.log" if eff_p != "pc" else "srvus.log")
        cf_log = logs_dir / (f"cloudflared_{eff_p}.log" if eff_p != "pc" else "cloudflared.log")
        sup_log = logs_dir / (f"supervisor_{eff_p}.log" if eff_p != "pc" else "supervisor.log")
        vps_ssh_log = logs_dir / (f"vps_ssh_{eff_p}.log" if eff_p != "pc" else "vps_ssh.log")

        inst_g = gws_snap.get("instant") if isinstance(gws_snap.get("instant"), dict) else {}
        wd_g = gws_snap.get("workers_dev") if isinstance(gws_snap.get("workers_dev"), dict) else {}
        sh_g = gws_snap.get("self_hosted") if isinstance(gws_snap.get("self_hosted"), dict) else {}

        inst_log_src, inst_log_tail = _read_sanitized_log_tail([srvus_log, cf_log], max_lines=25)
        if not inst_log_src:
            inst_log_src = f"{srvus_log.name} / {cf_log.name}"
        wd_log_src, wd_log_tail = _read_sanitized_log_tail(
            [sup_log],
            max_lines=25,
            filter_keywords=("workers", "workers_dev", "cf_workers", "relay", "wss", "1027", "healthz"),
        )
        if not wd_log_src:
            wd_log_src = sup_log.name
        sh_sources: List[Path] = []
        if vps_ssh_log.is_file():
            sh_sources.append(vps_ssh_log)
        if sh_g.get("submode") == "cloudflare_token" and cf_log.is_file():
            sh_sources.append(cf_log)
        sh_log_src, sh_log_tail = _read_sanitized_log_tail(sh_sources, max_lines=25)
        if len(sh_log_tail) < 25 and sup_log.is_file():
            sup_src_sh, sup_tail_sh = _read_sanitized_log_tail(
                [sup_log],
                max_lines=25 - len(sh_log_tail),
                filter_keywords=("self_hosted", "vps", "ssh", "cloudflare_token", "named", "custom"),
            )
            if sup_tail_sh:
                sh_log_tail = (sh_log_tail + sup_tail_sh)[-25:]
                sh_log_src = f"{sh_log_src} / {sup_src_sh}" if sh_log_src else sup_src_sh
        if not sh_log_src:
            sh_log_src = sup_log.name

        return JSONResponse(
            {
                "ok": True,
                "gateways": {
                    "instant": {
                        "gateway_id": "instant",
                        "effective_mode": str(inst_g.get("effective_mode") or "disabled"),
                        "instant_policy": _normalize_instant_policy(inst_g.get("instant_policy")),
                        "trycloudflare_backup": bool(inst_g.get("trycloudflare_backup")),
                        "status": str(inst_g.get("status") or "disabled"),
                        "fallback_active": bool(inst_g.get("instant_fallback_active")),
                        "public_url": str(inst_g.get("public_url") or ""),
                        "last_error": str(inst_g.get("last_error") or ""),
                        "subchannels": inst_g.get("subchannels") if isinstance(inst_g.get("subchannels"), dict) else {},
                        "log_source": inst_log_src,
                        "log_tail": inst_log_tail,
                    },
                    "workers_dev": {
                        "gateway_id": "workers_dev",
                        "effective_mode": str(wd_g.get("effective_mode") or "disabled"),
                        "status": str(wd_g.get("status") or "disabled"),
                        "fallback_active": False,
                        "public_url": str(wd_g.get("public_url") or ""),
                        "last_error": str(wd_g.get("last_error") or ""),
                        "log_source": wd_log_src,
                        "log_tail": wd_log_tail,
                    },
                    "self_hosted": {
                        "gateway_id": "self_hosted",
                        "effective_mode": str(sh_g.get("effective_mode") or "disabled"),
                        "status": str(sh_g.get("status") or "disabled"),
                        "fallback_active": False,
                        "public_url": str(sh_g.get("public_url") or ""),
                        "last_error": str(sh_g.get("last_error") or ""),
                        "log_source": sh_log_src,
                        "log_tail": sh_log_tail,
                    },
                },
                "endpoint_secret_enabled": bool(conn_snap.get("endpoint_secret_enabled")),
                "endpoint_secret_masked": str(conn_snap.get("endpoint_secret_masked") or ""),
            },
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    _oneclick_pat_cache: Dict[str, Dict[str, Any]] = {}

    def _build_chatgpt_oneclick_prompt(
        *,
        chosen_mcp_url: str,
        sites_upstream_url: str,
        sites_workers_dev_only: bool,
        pat_token: str,
        is_ro: bool,
        tool_pfx: str,
        verify_tool_hint: str,
        lang: str,
    ) -> str:
        plugin_creator_tag = (
            "[@Plugin Creator](plugin://plugin-creator@openai-curated-remote"
            "?remotePluginId=plugin_connector_1p_e1a10c53223481918a42f1510ec46c1e)"
        )
        write_tool_names = ", ".join(
            f"{tool_pfx}_{stem}"
            for stem in (
                "edit_file",
                "write_file",
                "manage_files",
                "workspace_memory",
                "skill_manage",
                "run_command",
                "run_python",
                "bg_command",
            )
        )
        if lang == "en":
            scope_desc_en = (
                "read-only inspection of my authorized local directories and status"
                if is_ro
                else "reading/writing files in my authorized local directories and running local dev tools"
            )
            if sites_workers_dev_only:
                upstream_note_en = (
                    " (Note: only a *.workers.dev gateway is currently active; because ChatGPT Sites production also runs on Cloudflare Workers, "
                    "outbound Worker-to-*.workers.dev fetch may hit Cloudflare 1042/403 — if production probing hits 1042/403, ask me to enable "
                    "Option 1 Built-in OpenSSH Direct Connect `srv.us` or bind a custom domain in the local console)"
                )
            elif sites_upstream_url != chosen_mcp_url:
                upstream_note_en = (
                    " (Automatically selected a non-`workers.dev` gateway to avoid Cloudflare Worker-to-`*.workers.dev` 1042/403 blocks — "
                    "use this upstream URL when deploying ChatGPT Sites in Step 2)"
                )
            else:
                upstream_note_en = ""
            write_rule_en = (
                "Keep the read-only tool catalog and `annotations.readOnlyHint: true` from `/mcp/readonly` intact so personal read-only accounts pass policy checks."
                if is_ro
                else (
                    f"When returning `tools/list`, explicitly set `annotations.readOnlyHint` to `false` (keeping `openWorldHint: false`) "
                    f"on write/execution tools ({write_tool_names}, as well as their unprefixed aliases) so workspace write calls are permitted."
                )
            )
            verify_hint_en = (
                "pc_get_status"
                if verify_tool_hint == "pc_get_status"
                else f"{tool_pfx}_get_status (or pc_get_status)"
            )
            return "\n".join(
                [
                    f"{plugin_creator_tag} Set up the WebAI2PC plugin to connect my local computer to this ChatGPT account and run the first live tool verification (run this in a brand-new ChatGPT Work mode chat; once installed, I can invoke it daily in regular Chat mode via @WebAI2PC without using Work/Codex quota).",
                    "",
                    "Mandatory Guardrails:",
                    "- NEVER open the cloud browser (`browser` / computer-use) to visit `chatgpt.com` (the cloud browser is not signed in and will get stuck on the login wall). Use ONLY native `Plugin Creator`, `ChatGPT Sites` (`Sites`), `Plugin Management`, and CLI/shell build tools.",
                    "- Store the dedicated `cmcp_` Bearer token ONLY in server-side `Sites` Secrets (`UPSTREAM_BEARER_TOKEN`); NEVER place it in frontend code, static files, or git history, and NEVER echo the plaintext token in chat replies.",
                    "",
                    "Plugin Name: WebAI2PC",
                    f"MCP URL: {chosen_mcp_url}",
                    f"Preferred Sites Outbound Upstream URL: {sites_upstream_url}{upstream_note_en}",
                    f"Sites Server-Side Dedicated Token (Bearer, server-side Secret ONLY): {pat_token}",
                    f"Service Summary: Standard Streamable HTTP MCP server (JSON-RPC 2.0, standard OAuth 2.1 supported) for {scope_desc_en}; initial verification tool is {verify_hint_en}.",
                    "",
                    "Execution Steps:",
                    "1. Try Direct Standard OAuth First, Fallback Immediately to `ChatGPT Sites` on `403`: First use `@Plugin Creator` to connect directly to `MCP URL` via standard OAuth 2.1 (`/.well-known/oauth-protected-resource` & `/.well-known/oauth-authorization-server`), prompting me if browser consent is needed. If workspace policy blocks external custom MCP URLs (e.g., `403`), do NOT stop, do NOT ask me to contact an admin, and do NOT assume `Sites` is also blocked — immediately use `ChatGPT Sites` to create an owner-only private site named `WebAI2PC`, declare `\"capabilities\": [\"mcp\"]` in `.openai/hosting.json`, save `Preferred Sites Outbound Upstream URL` (`UPSTREAM_MCP_URL`) and `Sites Server-Side Dedicated Token` (`UPSTREAM_BEARER_TOKEN`) in server-side Secrets, and publish so the platform auto-generates the companion `plugin_asdk_app_sites_...` private plugin.",
                    "2. `/mcp` Proxy & Production Worker Compatibility (when using `ChatGPT Sites`): Forward `initialize`, `notifications/initialized`, `tools/list`, and `tools/call` on `/mcp` to `UPSTREAM_MCP_URL` with `Authorization: Bearer <UPSTREAM_BEARER_TOKEN>`, `Content-Type: application/json`, `Accept: application/json, text/event-stream`, explicit `User-Agent: WebAI2PC-Sites-Proxy/1.0`, manual redirect handling (preserving `Authorization`), and strip the incoming browser `Origin` header. Return `202 Accepted` cleanly for `id`-less notifications (such as `notifications/initialized`) or upstream `202` empty bodies without parsing empty JSON. Pre-fetch upstream `tools/list` once during build as a built-in fallback catalog so burst `server/discover` + `tools/list` probes right after publish never fail with `502`. " + write_rule_en,
                    f"3. Bundle Companion `SKILL.md` via `Plugin Creator` (when using `ChatGPT Sites`): After the first publish generates the `plugin_asdk_app_sites_...` private plugin, use `Plugin Creator` to update that plugin (preserving `.app.json` and the existing Sites app binding intact) and add `skills/webai2pc/SKILL.md` documenting when and how to invoke `{tool_pfx}_*` local tools so new `Chat` and `Work` conversations auto-discover tools without manually attaching the plugin each turn.",
                    f"4. Live Verification & Concise Summary: Call `{verify_hint_en}` once via the installed `WebAI2PC` plugin to confirm my computer's hostname and workspace status (if this build session has not refreshed its tool table yet, verify HTTP `200` for `/mcp` `tools/list` in production Worker logs and ask me to open a new `Chat` conversation and send `@WebAI2PC call {verify_hint_en}`). Report the plugin ID, connection route, and local status summary without echoing the `cmcp_` token.",
                ]
            )

        scope_desc = (
            "只读查看我本地授权目录的文件与状态"
            if is_ro
            else "读写我本地授权目录的文件并执行本地开发工具"
        )
        if sites_workers_dev_only:
            upstream_note_zh = (
                "（注意：当前仅开启了 *.workers.dev 通道；由于 ChatGPT Sites 生产环境同样运行在 Cloudflare Workers 上，"
                "Worker 出站直连 *.workers.dev 可能触发 Cloudflare 1042/403 拦截——若生产探活遇到 1042/403，"
                "请提示我在本地控制台开启「方式 1 · 系统内置 OpenSSH 免登录直连（srv.us）」或绑定自定义域名后重试）"
            )
        elif sites_upstream_url != chosen_mcp_url:
            upstream_note_zh = (
                "（已自动避开 Cloudflare Worker 互调 *.workers.dev 的 1042/403 限制，"
                "第 2 步部署 ChatGPT Sites 时请务必使用此上游地址）"
            )
        else:
            upstream_note_zh = ""
        write_rule_zh = (
            "保持上游 `/mcp/readonly` 返回的只读工具列表与 `annotations.readOnlyHint: true` 原样透传，确保个人只读账号合规放行。"
            if is_ro
            else (
                f"在返回 `tools/list` 时，将写入与执行类工具（{write_tool_names}，以及去掉前缀的同名工具）的 "
                "`annotations.readOnlyHint` 显式设为 `false`（保留 `openWorldHint: false`），确保工作区写操作正常放行。"
            )
        )
        return "\n".join(
            [
                f"{plugin_creator_tag} 帮我创建一个插件，把我的本地电脑服务 WebAI2PC 接入当前 ChatGPT 账号，并完成首次调用验证（请在新建的 ChatGPT Work 模式对话中执行；装好后日常可在普通 Chat 模式通过 @WebAI2PC 直接调用，不扣 Work/Codex 额度）。",
                "",
                "硬性守则（必守）：",
                "- 严禁打开云端受控浏览器（browser）去访问 chatgpt.com（云浏览器未登录当前账号，打开必卡登录墙）；请仅使用当前环境内置的 Plugin Creator、ChatGPT Sites（Sites）、Plugin Management 与命令行构建工具。",
                "- 下方 cmcp_ 专用密钥仅限存入 Sites 服务端环境变量 Secret（UPSTREAM_BEARER_TOKEN），严禁写入前端代码、静态文件或版本库，也严禁在聊天回复中明文复述该密钥。",
                "",
                "插件名称：WebAI2PC",
                f"MCP 地址：{chosen_mcp_url}",
                f"Sites 首选出站上游地址：{sites_upstream_url}{upstream_note_zh}",
                f"Sites 服务端专用密钥（Bearer，仅限写入服务端 Secret）：{pat_token}",
                f"服务说明：标准 Streamable HTTP MCP 服务（JSON-RPC 2.0，采用标准 OAuth 2.1 认证），用于{scope_desc}；首次验证工具为 {verify_tool_hint}。",
                "",
                "执行步骤：",
                "1. 优先尝试标准 OAuth 直连，遇 403 立即自动改走 ChatGPT Sites 私有插件：先用 @Plugin Creator 尝试直接接入上述标准 OAuth MCP 地址（按服务端公布的 /.well-known/oauth-protected-resource 与 /.well-known/oauth-authorization-server 元数据自动协商，需要我点击授权确认时请提示我操作）。若当前工作区策略禁止绑定外部自定义 MCP 地址（例如返回 403 或权限受限），切勿停下让我找管理员，也切勿推断 Sites 同样受限——请立即改用内置 ChatGPT Sites 创建一个仅本人可见（owner-only / private）的私有站点 WebAI2PC，在 .openai/hosting.json 声明 `\"capabilities\": [\"mcp\"]`，将上方「Sites 首选出站上游地址」（存入 UPSTREAM_MCP_URL）与「Sites 服务端专用密钥」（存入 UPSTREAM_BEARER_TOKEN）写入服务端 Secret，发布站点让平台自动生成配套的 `plugin_asdk_app_sites_...` 私有插件。",
                "2. ChatGPT Sites 服务端 /mcp 代理与生产 Worker 兼容规范（走 Sites 路线时必做）：将 /mcp 收到的 initialize、notifications/initialized、tools/list、tools/call 转发至 UPSTREAM_MCP_URL，出站请求头固定带齐 `Authorization: Bearer <UPSTREAM_BEARER_TOKEN>`、`Content-Type: application/json`、`Accept: application/json, text/event-stream` 与显式 `User-Agent: WebAI2PC-Sites-Proxy/1.0`，开启手动重定向跟随（保留 Authorization 头），并主动剥离浏览器入站 `Origin` 头；对无 `id` 的 JSON-RPC 通知（如 `notifications/initialized`）或上游 `202` 空响应体直接返回 `202 Accepted`（勿对空体做 JSON 解析以免报 500）；在构建阶段先用上述请求头直连一次上游 `tools/list` 存为内置兜底目录（防止刚发布瞬间平台并发探测 `server/discover` + `tools/list` 偶发超时报 502）；" + write_rule_zh,
                f"3. 用 Plugin Creator 补齐配套 SKILL.md（走 Sites 路线时必做）：站点首次发布拿到自动生成的私有插件 ID（`plugin_asdk_app_sites_...`）后，用 Plugin Creator 更新该私有插件包（务必完整保留 `.app.json` 与已绑定的 Sites 应用关联，切勿断开 MCP 绑定），补入 `skills/webai2pc/SKILL.md` 说明何时触发及 `{tool_pfx}_*` 核心工具用法，使后续在普通 Chat 或 Work 新对话中无需每轮手动点选即可自动发现并调用工具。",
                f"4. 真机调用验收并汇报：安装完成后，请通过已安装的 WebAI2PC 插件实际调用一次 {verify_tool_hint}，确认返回我电脑的主机名与当前工作区状态（若当前构建会话尚未刷新新装插件的工具表，请核验生产 Worker 日志确认平台对 `/mcp` 的 `tools/list` 已返回 200，并提示我新开一个普通 Chat 对话发送 `@WebAI2PC 调用 {verify_tool_hint}` 完成验证）。最后向我简明汇报插件 ID、接入路线及本机状态摘要（切勿回显 cmcp_ 密钥明文）。",
            ]
        )

    async def studio_chatgpt_oneclick_ep(request: Request) -> Response:
        if not is_strict_direct_loopback(request, port):
            return JSONResponse(
                {
                    "ok": False,
                    "error": "forbidden_non_loopback",
                    "message": "ChatGPT 一键配置提示词仅允许在本机 127.0.0.1 控制台生成，禁止远程请求。",
                },
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse(
                {"ok": False, "error": "请求格式无效。"},
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        csrf_err = _verify_same_origin_and_csrf(
            request,
            data,
            local_admin_csrf,
            strict_loopback_only=True,
            port=port,
            local_api_token=local_api_token,
        )
        if csrf_err is not None:
            return csrf_err

        raw_scope = str(data.get("scope") or "").strip().lower()
        raw_kind = str(data.get("kind") or "").strip().lower()
        if raw_scope:
            if raw_scope not in ("full", "readonly"):
                return JSONResponse(
                    {"ok": False, "error": "invalid_scope", "message": "scope 仅支持 full 或 readonly。"},
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            eff_scope = raw_scope
        elif raw_kind:
            if raw_kind not in ("mcp", "full", "readonly"):
                return JSONResponse(
                    {"ok": False, "error": "invalid_kind", "message": "kind 仅支持 mcp 或 readonly。"},
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            eff_scope = "readonly" if raw_kind == "readonly" else "full"
        else:
            eff_scope = "full"

        is_ro = eff_scope == "readonly"
        want_rotate = parse_bool_flag(data.get("rotate"), default=False)
        raw_lang = str(data.get("lang") or "").strip().lower()
        lang = "en" if raw_lang.startswith("en") else "zh"

        snap = _state_snapshot(request)
        gws_snap = snap.get("gateways") if isinstance(snap.get("gateways"), dict) else {}

        def _extract_ready_url(gw_item: Any) -> str:
            if not isinstance(gw_item, dict):
                return ""
            if not gw_item.get("enabled") or not gw_item.get("public_https_ready"):
                return ""
            cand = str(gw_item.get("readonly_mcp_url") if is_ro else gw_item.get("mcp_url") or "").strip()
            p_u = urlsplit(cand)
            h_only = (p_u.hostname or "").strip().lower()
            if p_u.scheme.lower() != "https" or not p_u.netloc or h_only in ("127.0.0.1", "localhost", "::1"):
                return ""
            return cand

        chosen_gid = ""
        chosen_mcp_url = ""
        chosen_is_temp = False

        conn_snap_oc = snap.get("connection") if isinstance(snap.get("connection"), dict) else {}
        preferred_gids: List[str] = []
        for raw_pref_gid in (
            data.get("gateway_id"),
            conn_snap_oc.get("user_selected_gateway"),
            "workers_dev",
            "self_hosted",
            "instant",
        ):
            g_str = str(raw_pref_gid or "").strip().lower()
            if g_str in STUDIO_GATEWAY_IDS and g_str not in preferred_gids:
                preferred_gids.append(g_str)

        for gid_cand in preferred_gids:
            gw_obj = gws_snap.get(gid_cand)
            cand_u = _extract_ready_url(gw_obj)
            if cand_u:
                chosen_gid = gid_cand
                chosen_mcp_url = cand_u
                if gid_cand == "instant":
                    chosen_is_temp = bool(
                        (isinstance(gw_obj, dict) and gw_obj.get("instant_fallback_active"))
                        or ".trycloudflare.com" in cand_u.lower()
                    )
                else:
                    chosen_is_temp = False
                break

        if not chosen_mcp_url:
            fallback_top = str(snap.get("readonly_mcp_url") if is_ro else snap.get("mcp_url") or "").strip()
            p_fb = urlsplit(fallback_top)
            h_fb = (p_fb.hostname or "").strip().lower()
            if snap.get("public_https_ready") and p_fb.scheme.lower() == "https" and p_fb.netloc and h_fb not in ("127.0.0.1", "localhost", "::1"):
                chosen_gid = str(snap.get("display_gateway_id") or "instant")
                chosen_mcp_url = fallback_top
                chosen_is_temp = ".trycloudflare.com" in fallback_top.lower()

        if not chosen_mcp_url:
            return JSONResponse(
                {
                    "ok": False,
                    "error": "gateway_not_ready",
                    "message": "公网 HTTPS 通道尚未就绪，请等待连接就绪后再生成一键配置提示词。",
                },
                status_code=409,
                headers={"Cache-Control": "no-store"},
            )

        sites_upstream_url = chosen_mcp_url
        sites_upstream_gateway_id = chosen_gid
        chosen_host = (urlsplit(chosen_mcp_url).hostname or "").strip().lower()
        if chosen_host.endswith(".workers.dev"):
            for alt_gid in ("self_hosted", "instant"):
                alt_u = _extract_ready_url(gws_snap.get(alt_gid))
                if alt_u and not (urlsplit(alt_u).hostname or "").strip().lower().endswith(".workers.dev"):
                    sites_upstream_url = alt_u
                    sites_upstream_gateway_id = alt_gid
                    break
        sites_workers_dev_only = (urlsplit(sites_upstream_url).hostname or "").strip().lower().endswith(".workers.dev")

        minted_pat: Optional[Dict[str, Any]] = None
        cached_pat = _oneclick_pat_cache.get(eff_scope)
        if not want_rotate and isinstance(cached_pat, dict):
            c_tok = str(cached_pat.get("token") or "").strip()
            if c_tok and "oc_" not in c_tok:
                active_rec = store.get("access", c_tok)
                if isinstance(active_rec, dict) and float(active_rec.get("expires_at") or 0) > time.time() + 86400:
                    minted_pat = cached_pat
        if minted_pat is None:
            pat_label = "ChatGPT-WebAI2PC-Sites-ReadOnly" if is_ro else "ChatGPT-WebAI2PC-Sites"
            if hasattr(provider, "mint_personal_access_token"):
                minted_pat = provider.mint_personal_access_token(
                    label=pat_label,
                    readonly=is_ro,
                    ttl_days=365,
                )
            else:
                minted_pat = store.mint_personal_access_token(
                    label=pat_label,
                    readonly=is_ro,
                    ttl_days=365,
                )
            _oneclick_pat_cache[eff_scope] = dict(minted_pat)

        pat_token = str(minted_pat.get("token") or "")
        pat_client_id = str(minted_pat.get("client_id") or "")

        tool_pfx = str(snap.get("tool_prefix") or policy.tool_prefix or "pc").strip() or "pc"
        status_tool = f"{tool_pfx}_get_status"
        verify_tool_hint = (
            "pc_get_status"
            if status_tool in ("pc_get_status", "get_status")
            else f"{status_tool}（或 pc_get_status）"
        )
        prompt_text = _build_chatgpt_oneclick_prompt(
            chosen_mcp_url=chosen_mcp_url,
            sites_upstream_url=sites_upstream_url,
            sites_workers_dev_only=sites_workers_dev_only,
            pat_token=pat_token,
            is_ro=is_ro,
            tool_pfx=tool_pfx,
            verify_tool_hint=verify_tool_hint,
            lang=lang,
        )
        return JSONResponse(
            {
                "ok": True,
                "scope": eff_scope,
                "readonly": is_ro,
                "lang": lang,
                "gateway_id": chosen_gid,
                "is_temporary": chosen_is_temp,
                "mcp_url": chosen_mcp_url,
                "oneclick_url": chosen_mcp_url,
                "sites_upstream_url": sites_upstream_url,
                "sites_upstream_gateway_id": sites_upstream_gateway_id,
                "sites_workers_dev_only": sites_workers_dev_only,
                "token_client_id": pat_client_id,
                "token_ttl_days": int(minted_pat.get("ttl_days") or 365),
                "plugin_name": "WebAI2PC",
                "verify_tool": status_tool,
                "prompt": prompt_text,
            },
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    async def studio_identity_export_png_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        passphrase = str(data.get("passphrase") or "").strip()
        if not passphrase:
            return JSONResponse({"ok": False, "error": "请设置身份恢复卡加密口令。"}, status_code=400)
        try:
            saved_cfg_exp = _read_saved_extra_cfg(policy)
            policy_doc_exp: Dict[str, Any] = {
                "v": 1,
                "prefix": policy.eff_prefix,
                "tool_prefix": str(policy.tool_prefix or policy.eff_prefix),
                "device_label": str(policy.device_label or ""),
                "permission_tier": str(policy.tier_key or "tier3_workspace_dev"),
                "toolset_profile": str(policy.toolset_profile or "standard"),
                "workspace_roots": [str(p) for p in policy.workspace_roots],
                "readonly_workspace_roots": [str(p) for p in getattr(policy, "readonly_workspace_roots", ())],
                "enabled_packs": list(policy.enabled_packs),
                "disabled_tools": list(getattr(policy, "disabled_tools", ())),
                "scan_host_global_skills": bool(getattr(policy, "scan_host_global_skills", False)),
                "python_path": str(policy.python_path or saved_cfg_exp.get("python_path") or ""),
            }

            def _export_png_with_policy() -> bytes:
                base_png = export_identity_recovery_png(
                    policy.state_root,
                    passphrase,
                    prefix=policy.eff_prefix,
                )
                return _inject_policy_chunk_into_png(base_png, policy_doc_exp, passphrase)

            png_bytes = await asyncio.to_thread(_export_png_with_policy)
            seed_info = ensure_master_seed_identity(policy.state_root, prefix=policy.eff_prefix)
            node_id = str(seed_info.get("node_id") or "node")
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        filename = f"cosmos-identity-{node_id}.png"
        wants_binary = (
            str(data.get("format") or "").strip().lower() in ("binary", "png", "raw")
            or "image/png" in (request.headers.get("accept") or "").lower()
        )
        if wants_binary:
            resp = Response(
                png_bytes,
                status_code=200,
                media_type="image/png",
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}"',
                    "Cache-Control": "no-store",
                },
            )
            if minted:
                is_lb = is_strict_direct_loopback(request, port)
                session_mgr.attach_cookie(resp, provider, is_loopback=is_lb, is_https=get_public_url().startswith("https://"))
            return resp

        return _json_with_optional_cookie(
            {
                "ok": True,
                "node_id": node_id,
                "filename": filename,
                "mime_type": "image/png",
                "png_base64": base64.b64encode(png_bytes).decode("ascii"),
                "message": "已生成加密节点身份恢复卡 PNG。",
            },
            request,
            minted,
        )

    async def studio_identity_import_png_ep(request: Request) -> Response:
        ctype = (request.headers.get("content-type") or "").lower()
        png_bytes = b""
        if "multipart/form-data" in ctype:
            form = await request.form()
            data: Dict[str, Any] = {}
            for fk, fv in form.items():
                if hasattr(fv, "read"):
                    png_bytes = await fv.read()  # type: ignore[misc]
                else:
                    data[str(fk)] = str(fv)
        else:
            parsed_d, _ = await _parse_request_data(request)
            if parsed_d is None:
                return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
            data = parsed_d
            raw_b64 = str(data.get("png_base64") or data.get("png_data") or "").strip()
            if "," in raw_b64 and raw_b64.lower().startswith("data:"):
                raw_b64 = raw_b64.split(",", 1)[1].strip()
            if raw_b64:
                try:
                    png_bytes = base64.b64decode(raw_b64)
                except Exception:
                    return JSONResponse({"ok": False, "error": "PNG Base64 数据解码失败。"}, status_code=400)

        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        passphrase = str(data.get("passphrase") or "").strip()
        if not passphrase:
            return JSONResponse({"ok": False, "error": "请输入导出该身份恢复卡时设置的口令。"}, status_code=400)
        if not png_bytes:
            return JSONResponse({"ok": False, "error": "请上传有效的身份恢复卡 PNG 图片。"}, status_code=400)

        try:
            def _import_png_with_policy() -> Tuple[Dict[str, Any], Dict[str, Any]]:
                imp_res = import_identity_recovery_png(
                    png_bytes,
                    passphrase,
                    policy.state_root,
                    prefix=policy.eff_prefix,
                )
                pol_chunk = _extract_policy_chunk_from_png(png_bytes, passphrase)
                return imp_res, pol_chunk

            restored, cpol_doc = await asyncio.to_thread(_import_png_with_policy)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        restored_node_id = str(restored.get("node_id") or "")
        restored_tm = str(restored.get("restored_tunnel_mode") or "").strip().lower()
        restored_dom = str(restored.get("workers_custom_domain") or "").strip()
        restored_wurl = str(restored.get("workers_dev_url") or "").strip().rstrip("/")
        restored_vurl = str(restored.get("vps_hub_url") or "").strip().rstrip("/")
        restored_sel = str(restored.get("selected_gateway") or "").strip().lower()
        restored_gws = restored.get("gateways") if isinstance(restored.get("gateways"), dict) else {}
        if policy.cfg_path is None:
            cand_cfg_p = resolve_service_cfg_path(policy.state_root, policy.eff_prefix)
            if cand_cfg_p.is_file():
                policy.cfg_path = cand_cfg_p
        policy.refresh(force=True)

        skipped_cpol_ws: List[str] = []
        if isinstance(cpol_doc, dict) and cpol_doc:
            valid_cpol_ws: List[Path] = []
            valid_cpol_ro: List[Path] = []
            for raw_w in (cpol_doc.get("workspace_roots") or []):
                w_str = str(raw_w or "").strip()
                if not w_str:
                    continue
                try:
                    wp = Path(expand_env_and_tilde(w_str)).expanduser().resolve()
                    wp.mkdir(parents=True, exist_ok=True)
                    wp_checked = _validate_workspace_candidate(str(wp), policy.state_root)
                    valid_cpol_ws.append(wp_checked)
                except (OSError, ValueError):
                    skipped_cpol_ws.append(w_str)
            for raw_ro in (cpol_doc.get("readonly_workspace_roots") or []):
                ro_str = str(raw_ro or "").strip()
                if not ro_str:
                    continue
                try:
                    rop = Path(expand_env_and_tilde(ro_str)).expanduser().resolve()
                    rop.mkdir(parents=True, exist_ok=True)
                    rop_checked = _validate_workspace_candidate(str(rop), policy.state_root)
                    valid_cpol_ro.append(rop_checked)
                except (OSError, ValueError):
                    skipped_cpol_ws.append(ro_str)

            cpol_persist_kw: Dict[str, Any] = {}
            raw_cpol_tier = str(cpol_doc.get("permission_tier") or "").strip()
            if raw_cpol_tier:
                with contextlib.suppress(ValueError):
                    cpol_persist_kw["tier_key"] = parse_strict_tier(raw_cpol_tier)
            raw_cpol_tp = str(cpol_doc.get("tool_prefix") or "").strip()
            if raw_cpol_tp:
                cpol_persist_kw["tool_prefix"] = normalize_prefix(raw_cpol_tp)
            raw_cpol_lbl = str(cpol_doc.get("device_label") or "").strip()
            if raw_cpol_lbl:
                cpol_persist_kw["device_label"] = raw_cpol_lbl
            raw_cpol_ts = str(cpol_doc.get("toolset_profile") or "").strip()
            if raw_cpol_ts:
                with contextlib.suppress(ValueError):
                    cpol_persist_kw["toolset_profile"] = parse_strict_toolset_profile(raw_cpol_ts)
            if valid_cpol_ws:
                cpol_persist_kw["workspace_roots"] = valid_cpol_ws
            if "readonly_workspace_roots" in cpol_doc and (valid_cpol_ws or not cpol_doc.get("readonly_workspace_roots")):
                cpol_persist_kw["readonly_workspace_roots"] = valid_cpol_ro
            if isinstance(cpol_doc.get("enabled_packs"), list):
                cpol_persist_kw["enabled_packs"] = list(parse_pack_spec(cpol_doc.get("enabled_packs"), strict=False))
            if "disabled_tools" in cpol_doc and isinstance(cpol_doc.get("disabled_tools"), list):
                cpol_persist_kw["disabled_tools"] = list(
                    parse_tool_filter_spec(cpol_doc.get("disabled_tools"), active_prefix=policy.tool_prefix, strict=False)
                )
            if "scan_host_global_skills" in cpol_doc:
                cpol_persist_kw["scan_host_global_skills"] = parse_bool_flag(
                    cpol_doc.get("scan_host_global_skills"), default=False
                )
            if "python_path" in cpol_doc and str(cpol_doc.get("python_path") or "").strip():
                cpol_persist_kw["python_path"] = str(cpol_doc.get("python_path")).strip()
            if cpol_persist_kw:
                policy.persist_changes(**cpol_persist_kw)
                if hasattr(provider, "tool_prefix"):
                    provider.tool_prefix = policy.tool_prefix
                provider.tier_key = policy.tier_key
                provider.tier_label = _norm_tier_label_zh(policy.dynamic_tier_label())
                provider.toolset_profile = policy.toolset_profile
        extra_after_imp = _read_saved_extra_cfg(policy)
        if not restored_vurl:
            restored_vurl = str(extra_after_imp.get("vps_hub_url") or "").strip().rstrip("/")
        active_ep_imp = load_endpoint_secret(policy.state_root, prefix=policy.eff_prefix)

        wd_restored_slot = restored_gws.get("workers_dev") if isinstance(restored_gws.get("workers_dev"), dict) else {}
        sh_restored_slot = restored_gws.get("self_hosted") if isinstance(restored_gws.get("self_hosted"), dict) else {}

        if (restored_dom or restored_wurl) and (
            restored_tm in ("workers_dev", "cf_workers", "cloudflare_workers")
            or restored_sel == "workers_dev"
            or bool(wd_restored_slot.get("enabled"))
        ):
            eff_restored_pub = (
                f"https://{restored_dom}"
                if restored_dom and "://" not in restored_dom
                else (restored_dom or restored_wurl)
            ).strip().rstrip("/")
            if active_ep_imp:
                eff_restored_pub = apply_endpoint_secret_to_url(eff_restored_pub, active_ep_imp)
                if restored_wurl:
                    restored_wurl = apply_endpoint_secret_to_url(restored_wurl, active_ep_imp)
            cur_slots_imp, _, _ = _normalize_studio_gateways_cfg(policy, _read_saved_extra_cfg(policy))
            other_en_imp = sum(1 for g in STUDIO_GATEWAY_IDS if g != "workers_dev" and cur_slots_imp[g]["enabled"])
            if eff_restored_pub.startswith("https://"):
                _safe_hot_refresh_gateway_url(
                    policy.state_root,
                    eff_restored_pub,
                    port=port,
                    prefix=policy.eff_prefix,
                    tunnel_mode="workers_dev",
                    gateway_id="workers_dev",
                    other_enabled_count=other_en_imp,
                )
            _persist_extra_studio_config(
                policy,
                workers_dev_url=restored_wurl or eff_restored_pub,
                workers_dev_custom_domain=restored_dom,
            )
            _update_studio_gateway_slot(
                policy,
                "workers_dev",
                enabled=True,
                submode="workers_dev",
                public_url=eff_restored_pub,
                select=(restored_tm == "workers_dev" or restored_sel == "workers_dev"),
                extra_slot_fields={"custom_domain": restored_dom, "workers_dev_url": restored_wurl or eff_restored_pub},
                port=port,
                set_public_url=set_public_url,
            )

        sh_cand_url = _clean_https_candidate(sh_restored_slot.get("public_url") or restored_vurl)
        sh_should_enable = bool(
            sh_cand_url
            or sh_restored_slot.get("enabled")
            or restored_tm in ("vps_hub", "vps", "cloudflare_token", "custom", "reverse_proxy", "self_hosted")
            or restored_sel == "self_hosted"
        )
        if sh_should_enable and sh_cand_url:
            if active_ep_imp:
                sh_cand_url = apply_endpoint_secret_to_url(sh_cand_url, active_ep_imp)
            sh_sub_imp = str(
                sh_restored_slot.get("submode")
                or (
                    "custom"
                    if restored_tm == "reverse_proxy"
                    else (restored_tm if restored_tm in ("vps_hub", "vps", "cloudflare_token", "custom") else "vps_hub")
                )
            )
            cur_slots_sh, _, _ = _normalize_studio_gateways_cfg(policy, _read_saved_extra_cfg(policy))
            other_en_sh = sum(1 for g in STUDIO_GATEWAY_IDS if g != "self_hosted" and cur_slots_sh[g]["enabled"])
            if sh_cand_url.startswith("https://"):
                _safe_hot_refresh_gateway_url(
                    policy.state_root,
                    sh_cand_url,
                    port=port,
                    prefix=policy.eff_prefix,
                    tunnel_mode=sh_sub_imp,
                    gateway_id="self_hosted",
                    other_enabled_count=other_en_sh,
                )
            if sh_sub_imp in ("vps_hub", "vps") or restored_vurl:
                _persist_extra_studio_config(policy, vps_hub_url=sh_cand_url)
            _update_studio_gateway_slot(
                policy,
                "self_hosted",
                enabled=True,
                submode=sh_sub_imp,
                public_url=sh_cand_url,
                select=(
                    restored_tm in ("vps_hub", "vps", "cloudflare_token", "custom", "reverse_proxy", "self_hosted")
                    or restored_sel == "self_hosted"
                ),
                port=port,
                set_public_url=set_public_url,
            )

        if restored.get("has_srvus_key") and getattr(policy, "tunnel_mode", "") == "public_gateway":
            _persist_extra_studio_config(policy, public_url="", prefer_quick_tunnel=False)
            _update_studio_gateway_slot(
                policy,
                "instant",
                enabled=True,
                submode="public_gateway",
                public_url="",
                port=port,
                set_public_url=set_public_url,
            )
        policy.refresh(force=True)
        policy.persist_changes(public_gateway_node_id=restored_node_id)
        _sync_provider_endpoint_state()
        snap = _state_snapshot(request)
        snap["restored_identity"] = {
            "node_id": restored_node_id,
            "restored": True,
            "restored_tunnel_mode": restored_tm,
            "has_srvus_key": bool(restored.get("has_srvus_key")),
            "policy_restored": bool(cpol_doc),
            "skipped_workspaces": skipped_cpol_ws,
        }
        snap["message"] = f"已恢复固定节点身份：{restored_node_id}"
        return _json_with_optional_cookie(snap, request, minted)

    async def studio_workspaces_pick_native_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        raw_title = str(data.get("title") or "选择授权编程目录").strip() or "选择授权编程目录"
        raw_init = str(data.get("initial_dir") or policy.primary_workspace or "").strip()
        add_now = parse_bool_flag(data.get("add_immediately"), default=True)

        pick_res = await asyncio.to_thread(
            pick_directory_native,
            title=raw_title,
            initial_dir=raw_init,
        )
        if not pick_res.get("ok") or not pick_res.get("path"):
            return _json_with_optional_cookie(dict(pick_res), request, minted, status_code=200)

        try:
            cand = _validate_workspace_candidate(str(pick_res["path"]), policy.state_root)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        if add_now:
            roots = list(policy.workspace_roots)
            if all(os.path.normcase(str(r)) != os.path.normcase(str(cand)) for r in roots):
                roots.append(cand)
            ro_roots = list(getattr(policy, "readonly_workspace_roots", ()))
            req_acc = str(data.get("access") or "").strip().lower()
            if req_acc == "readonly" and len(roots) > 1 and os.path.normcase(str(roots[0])) != os.path.normcase(str(cand)):
                if all(os.path.normcase(str(x)) != os.path.normcase(str(cand)) for x in ro_roots):
                    ro_roots.append(cand)
            policy.persist_changes(workspace_roots=roots, readonly_workspace_roots=ro_roots)
            _persist_extra_studio_config(policy, readonly_workspace_roots=ro_roots)
            snap = _state_snapshot(request)
            snap["selected_path"] = str(cand)
            snap["path"] = str(cand)
            snap["added"] = True
            snap["message"] = f"已选择并添加工作目录：{cand}"
            return _json_with_optional_cookie(snap, request, minted)

        return _json_with_optional_cookie(
            {"ok": True, "path": str(cand), "selected_path": str(cand), "added": False},
            request,
            minted,
        )

    async def studio_workspaces_discover_ep(request: Request) -> Response:
        cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
        if not cookie_ok:
            err_resp, minted = _check_studio_auth(request, {"csrf": request.headers.get("x-studio-csrf", "")})
            if err_resp is not None:
                return err_resp
        else:
            minted = False

        raw_max = request.query_params.get("max_results")
        try:
            cap = max(1, min(48, int(raw_max))) if raw_max else 24
        except ValueError:
            cap = 24
        found = await asyncio.to_thread(
            discover_common_code_directories,
            state_root=policy.state_root,
            max_results=cap,
        )
        cur_norms = {os.path.normcase(str(p.resolve())) for p in policy.workspace_roots}
        items: List[Dict[str, Any]] = []
        for entry in found or ():
            p_str = str(entry.get("path") or "").strip()
            if not p_str:
                continue
            try:
                p_norm = os.path.normcase(str(Path(p_str).resolve()))
            except OSError:
                p_norm = os.path.normcase(p_str)
            items.append(
                {
                    **entry,
                    "already_added": p_norm in cur_norms,
                }
            )
        return _json_with_optional_cookie(
            {"ok": True, "count": len(items), "directories": items},
            request,
            minted,
        )

    async def oauth_local_bridge_fallback_ep(request: Request) -> Response:
        if handle_oauth_local_bridge_request is not None:
            return await handle_oauth_local_bridge_request(provider, request, expected_port=port)
        return await provider.local_bridge(request, expected_port=port)  # type: ignore[attr-defined]

    async def consent_complete_fallback_ep(request: Request) -> Response:
        if handle_consent_complete_request is not None:
            return await handle_consent_complete_request(provider, request)
        return await provider.consent_complete(request)  # type: ignore[attr-defined]

    async def local_admin_ep(request: Request) -> Response:
        return await handle_local_admin_permissions(
            request,
            policy=policy,
            dispatcher=dispatcher,
            store=store,
            provider=provider,
            port=port,
            get_public_url=get_public_url,
            local_admin_csrf=local_admin_csrf,
            local_api_token=local_api_token,
            session_mgr=session_mgr,
        )

    async def studio_update_ep(request: Request) -> Response:
        if request.method == "GET":
            cookie_ok = session_mgr.verify_token(request.cookies.get(STUDIO_SESSION_COOKIE, ""), provider)
            if not is_strict_direct_loopback(request, port) and not cookie_ok:
                return JSONResponse({"ok": False, "error": "需要先解锁管理会话。"}, status_code=403)
            last_st: Dict[str, Any] = {}
            with contextlib.suppress(Exception):
                up_p = _updater_mod.last_update_status_path(policy.state_root, prefix=policy.eff_prefix)
                if up_p.is_file():
                    raw_u = json.loads(up_p.read_text(encoding="utf-8-sig"))
                    if isinstance(raw_u, dict):
                        last_st = raw_u
            return JSONResponse(
                {
                    "ok": True,
                    "current_version": PRODUCT_VERSION,
                    "last_update_status": last_st,
                },
                headers={"Cache-Control": "no-store"},
            )

        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400)
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp

        upd_act = str(data.get("action") or "check").strip().lower()
        upd_channel = str(data.get("channel") or "release").strip().lower() or "release"
        if upd_act in ("check", "check_update", "status"):
            res = await asyncio.to_thread(
                _updater_mod.check_for_updates,
                policy.state_root,
                prefix=policy.eff_prefix,
                channel=upd_channel,
            )
            return _json_with_optional_cookie(res, request, minted)
        if upd_act in ("apply", "upgrade", "self_update", "stage_and_apply"):
            allow_tr = parse_bool_flag(data.get("allow_tunnel_restart"), default=False)
            force_tasks = parse_bool_flag(data.get("force_active_tasks"), default=False)
            res = await asyncio.to_thread(
                _updater_mod.stage_and_apply_update,
                policy.state_root,
                prefix=policy.eff_prefix,
                channel=upd_channel,
                allow_tunnel_restart=allow_tr,
                force_active_tasks=force_tasks,
            )
            return _json_with_optional_cookie(res, request, minted)
        return JSONResponse(
            {"ok": False, "error": f"不支持的更新操作：{upd_act}"},
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    _ALLOWED_USAGE_ORIGINS = frozenset({
        "https://gemini.google.com",
        "https://chatgpt.com",
        "https://chat.openai.com",
    })

    def _is_allowed_usage_origin(origin: str) -> bool:
        o = str(origin or "").strip().rstrip("/").lower()
        if not o:
            return True
        if o in _ALLOWED_USAGE_ORIGINS:
            return True
        return bool(re.match(r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$", o))

    def _usage_cors_headers(request: Optional[Request] = None) -> Dict[str, str]:
        hdrs: Dict[str, str] = {
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Studio-Csrf",
            "Vary": "Origin",
            "Cache-Control": "no-store",
        }
        origin = str(request.headers.get("origin") or "").strip() if request is not None else ""
        if origin and _is_allowed_usage_origin(origin):
            hdrs["Access-Control-Allow-Origin"] = origin
            hdrs["Access-Control-Allow-Private-Network"] = "true"
        return hdrs

    async def studio_usage_overview_ep(request: Request) -> Response:
        err_resp, minted = _check_studio_auth(
            request,
            {
                "csrf": request.headers.get("x-studio-csrf")
                or request.headers.get("x-localpc-csrf")
                or request.query_params.get("csrf")
                or "",
            },
        )
        if err_resp is not None:
            return err_resp
        policy.refresh()
        doc = await asyncio.to_thread(
            get_usage_overview,
            policy.state_root,
            range_key=str(request.query_params.get("range") or "all"),
            query=str(request.query_params.get("q") or ""),
            account_filter=str(request.query_params.get("account") or ""),
            model_filter=str(request.query_params.get("model") or ""),
            source_filter=str(request.query_params.get("source") or ""),
            status_filter=str(request.query_params.get("status") or ""),
        )
        return _json_with_optional_cookie(doc, request, minted)

    async def studio_usage_export_ep(request: Request) -> Response:
        err_resp, _minted = _check_studio_auth(
            request,
            {
                "csrf": request.headers.get("x-studio-csrf")
                or request.headers.get("x-localpc-csrf")
                or request.query_params.get("csrf")
                or "",
            },
        )
        if err_resp is not None:
            return err_resp
        policy.refresh()
        doc = await asyncio.to_thread(
            get_usage_overview,
            policy.state_root,
            range_key="all",
            limit_sessions=200,
            limit_calls=500,
        )
        raw = json.dumps(doc, ensure_ascii=False, indent=2)
        return Response(
            content=raw,
            status_code=200,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Content-Disposition": 'attachment; filename="webai2pc-usage-export.json"',
                "Cache-Control": "no-store",
            },
        )

    async def studio_usage_settings_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        if data is None:
            return JSONResponse({"ok": False, "error": "请求格式无效。"}, status_code=400, headers={"Cache-Control": "no-store"})
        err_resp, minted = _check_studio_auth(request, data)
        if err_resp is not None:
            return err_resp
        policy.refresh()
        updated = await asyncio.to_thread(save_usage_settings, policy.state_root, data)
        doc = await asyncio.to_thread(get_usage_overview, policy.state_root)
        doc["settings"] = updated
        return _json_with_optional_cookie(doc, request, minted)

    async def studio_usage_sync_cc_switch_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        err_resp, minted = _check_studio_auth(request, data or {})
        if err_resp is not None:
            return err_resp
        policy.refresh()
        res = await asyncio.to_thread(sync_unsynced_mcp_sessions_to_cc_switch, policy.state_root)
        res["overview"] = await asyncio.to_thread(get_usage_overview, policy.state_root)
        return _json_with_optional_cookie(res, request, minted)

    async def studio_usage_clear_ep(request: Request) -> Response:
        data, _ = await _parse_request_data(request)
        err_resp, minted = _check_studio_auth(request, data or {})
        if err_resp is not None:
            return err_resp
        policy.refresh()
        await asyncio.to_thread(clear_usage_history, policy.state_root)
        return _json_with_optional_cookie(await asyncio.to_thread(get_usage_overview, policy.state_root), request, minted)

    async def studio_usage_ingest_ep(request: Request) -> Response:
        origin = str(request.headers.get("origin") or "").strip()
        cors_hdrs = _usage_cors_headers(request)
        if origin and not _is_allowed_usage_origin(origin):
            return JSONResponse({"ok": False, "error": "Origin not allowed"}, status_code=403, headers=cors_hdrs)
        if request.method == "OPTIONS":
            return Response(status_code=204, headers=cors_hdrs)
        # Strictly local loopback only (public gateways already block /api/studio/*)
        client_host = (request.client.host if request.client else "") or ""
        if client_host not in ("127.0.0.1", "::1", "localhost"):
            return JSONResponse({"ok": False, "error": "Loopback only"}, status_code=403, headers=cors_hdrs)
        try:
            body_raw = await request.body()
            payload = json.loads(body_raw.decode("utf-8"))
            if not isinstance(payload, dict):
                return JSONResponse({"ok": False, "error": "JSON object expected"}, status_code=400, headers=cors_hdrs)
        except Exception:
            return JSONResponse({"ok": False, "error": "Invalid JSON"}, status_code=400, headers=cors_hdrs)
        policy.refresh()
        result = await asyncio.to_thread(ingest_browser_turn, policy.state_root, payload)
        return JSONResponse(result, status_code=200, headers=cors_hdrs)

    async def studio_usage_script_ep(request: Request) -> Response:
        req_path = str(request.url.path or "")
        for_ferdium = req_path.endswith("ferdium-user.js")
        host_hdr = str(request.headers.get("host") or f"127.0.0.1:{listen_port}").strip()
        origin = f"http://{host_hdr}"
        js_text = build_task_tracker_script(studio_origin=origin, for_ferdium=for_ferdium)
        hdrs = _usage_cors_headers(request)
        hdrs["Content-Type"] = "application/javascript; charset=utf-8"
        return Response(content=js_text, status_code=200, headers=hdrs)

    rebuilt_routes: List[Any] = [
        Route("/favicon.ico", endpoint=favicon_ep, methods=["GET"]),
        Route("/static/brand/{brand_file}", endpoint=static_brand_asset_ep, methods=["GET"]),
        Route("/static/showcase/{showcase_file}", endpoint=static_showcase_asset_ep, methods=["GET"]),
        Route("/static/tutorials/{tut_file}", endpoint=static_tutorial_img_ep, methods=["GET"]),
        Route("/static/{asset_name}", endpoint=static_asset_ep, methods=["GET"]),
        Route("/studio", endpoint=studio_page_ep, methods=["GET"]),
        Route("/tutorials", endpoint=tutorials_page_ep, methods=["GET"]),
        Route("/tutorials.md", endpoint=tutorials_md_ep, methods=["GET", "HEAD"]),
        Route("/llms.txt", endpoint=tutorials_md_ep, methods=["GET", "HEAD"]),
        Route("/api/studio/state", endpoint=studio_state_ep, methods=["GET"]),
        Route("/api/studio/poll", endpoint=studio_poll_ep, methods=["GET"]),
        Route("/api/studio/gateway-debug", endpoint=studio_gateway_debug_ep, methods=["GET"]),
        Route("/api/studio/unlock", endpoint=studio_unlock_ep, methods=["POST"]),
        Route("/api/studio/lock", endpoint=studio_lock_ep, methods=["POST"]),
        Route("/api/studio/fs-tree", endpoint=studio_fs_tree_ep, methods=["GET"]),
        Route("/api/studio/workspace", endpoint=studio_workspace_ep, methods=["POST"]),
        Route("/api/studio/workspaces/pick_native", endpoint=studio_workspaces_pick_native_ep, methods=["POST"]),
        Route("/api/studio/workspaces/discover", endpoint=studio_workspaces_discover_ep, methods=["GET"]),
        Route("/api/studio/gateway/cloudflare/deploy", endpoint=studio_gateway_cf_deploy_ep, methods=["POST"]),
        Route("/api/studio/gateway/vps/provision", endpoint=studio_gateway_vps_provision_ep, methods=["POST"]),
        Route("/api/studio/identity/export_png", endpoint=studio_identity_export_png_ep, methods=["POST"]),
        Route("/api/studio/identity/import_png", endpoint=studio_identity_import_png_ep, methods=["POST"]),
        Route("/api/studio/tokens/mint", endpoint=studio_tokens_mint_ep, methods=["POST"]),
        Route("/api/studio/chatgpt-oneclick", endpoint=studio_chatgpt_oneclick_ep, methods=["POST"]),
        Route("/api/studio/tools-safety", endpoint=studio_tools_safety_ep, methods=["POST"]),
        Route("/api/studio/tools_safety", endpoint=studio_tools_safety_ep, methods=["POST"]),
        Route("/api/studio/project_rules/reset", endpoint=studio_project_rules_reset_ep, methods=["POST"]),
        Route("/api/studio/mindboard/policy", endpoint=studio_mindboard_policy_ep, methods=["POST"]),
        Route("/api/studio/mindboard/overview", endpoint=studio_mindboard_overview_ep, methods=["GET"]),
        Route("/api/studio/mindboard/annotate", endpoint=studio_mindboard_annotate_ep, methods=["POST"]),
        Route("/api/studio/mindboard/session_lock", endpoint=studio_mindboard_session_lock_ep, methods=["POST"]),
        Route("/api/studio/usage/overview", endpoint=studio_usage_overview_ep, methods=["GET"]),
        Route("/api/studio/usage/export", endpoint=studio_usage_export_ep, methods=["GET"]),
        Route("/api/studio/usage/settings", endpoint=studio_usage_settings_ep, methods=["POST"]),
        Route("/api/studio/usage/sync-cc-switch", endpoint=studio_usage_sync_cc_switch_ep, methods=["POST"]),
        Route("/api/studio/usage/clear", endpoint=studio_usage_clear_ep, methods=["POST"]),
        Route("/api/studio/usage/ingest", endpoint=studio_usage_ingest_ep, methods=["POST", "OPTIONS"]),
        Route("/api/studio/usage/ferdium-user.js", endpoint=studio_usage_script_ep, methods=["GET"]),
        Route("/api/studio/usage/tracker.user.js", endpoint=studio_usage_script_ep, methods=["GET"]),
        Route("/api/studio/connection", endpoint=studio_connection_ep, methods=["POST"]),
        Route("/api/studio/connectivity-check", endpoint=studio_connectivity_check_ep, methods=["POST"]),
        Route("/api/studio/tasks", endpoint=studio_tasks_ep, methods=["GET", "POST"]),
        Route("/api/studio/recovery", endpoint=studio_recovery_ep, methods=["GET", "POST"]),
        Route("/api/studio/recovery/diff", endpoint=studio_recovery_diff_ep, methods=["GET"]),
        Route("/api/studio/service-control", endpoint=studio_service_control_ep, methods=["POST"]),
        Route("/api/studio/update", endpoint=studio_update_ep, methods=["GET", "POST"]),
        Route("/api/studio/uninstall", endpoint=studio_uninstall_ep, methods=["POST"]),
        Route("/api/studio/skills/{subpath:path}", endpoint=studio_skills_ep, methods=["GET", "POST"]),
    ]
    has_status_route = False
    has_local_bridge_route = False
    has_consent_complete_route = False
    for r in app.router.routes:
        if isinstance(r, Route) and r.path == "/":
            orig_root_ep = r.endpoint
            rebuilt_routes.append(Route("/", endpoint=standalone_root, methods=r.methods))
            rebuilt_routes.append(Route("/status", endpoint=standalone_root, methods=r.methods))
            has_status_route = True
        elif isinstance(r, Route) and r.path == "/status":
            if not has_status_route:
                rebuilt_routes.append(Route("/status", endpoint=standalone_root, methods=r.methods))
                has_status_route = True
        elif isinstance(r, Route) and r.path == "/local-admin/permissions":
            rebuilt_routes.append(Route("/local-admin/permissions", endpoint=local_admin_ep, methods=r.methods))
        elif isinstance(r, Route) and r.path in ("/mcp", "/mcp/readonly"):
            if isinstance(r.endpoint, OriginGuardASGI):
                origin_guards.append(r.endpoint)
            sfx = "/mcp/readonly" if r.path == "/mcp/readonly" else "/mcp"
            wrapped_mcp = McpBrowserGuideASGI(
                r.app,
                lambda s=sfx: _res_meta_for(s),
            )
            rebuilt_routes.append(Route(r.path, endpoint=wrapped_mcp, methods=r.methods))
        elif isinstance(r, Route) and r.path == "/authorize":
            issuer_middlewares.append(r.endpoint)
            rebuilt_routes.append(Route("/authorize", endpoint=AuthorizeBrowserGuideASGI(r.app), methods=r.methods))
        else:
            if isinstance(r, Route) and r.path in ("/tutorials.md", "/llms.txt"):
                continue
            if isinstance(r, Route) and r.path == "/oauth/local-bridge":
                has_local_bridge_route = True
            elif isinstance(r, Route) and r.path == "/consent/complete":
                has_consent_complete_route = True
            rebuilt_routes.append(r)
    if not has_local_bridge_route:
        rebuilt_routes.append(Route("/oauth/local-bridge", endpoint=oauth_local_bridge_fallback_ep, methods=["GET"]))
    if not has_consent_complete_route:
        rebuilt_routes.append(Route("/consent/complete", endpoint=consent_complete_fallback_ep, methods=["GET"]))
        rebuilt_routes.append(Route("/u/{node_id}/consent/complete", endpoint=consent_complete_fallback_ep, methods=["GET"]))
    app.router.routes[:] = rebuilt_routes
    app.state.local_admin_csrf = local_admin_csrf
    app.state.unlock_csrf = unlock_csrf
    app.state.studio_session_mgr = session_mgr
    app.state.get_public_url = get_public_url
    return local_admin_csrf, origin_guards, issuer_middlewares
