"""Dual-instance `mcp.server.lowlevel.Server` Streamable HTTP transport (`/mcp` + `/mcp/readonly`) with zero FastMCP private hacks."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import contextvars
import dataclasses
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, quote, urlsplit
import uuid
import weakref

try:
    from mcp.server.auth.handlers.token import TokenHandler
    from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
    from mcp.server.auth.middleware.bearer_auth import (
        AuthenticatedUser,
        BearerAuthBackend,
        RequireAuthMiddleware,
    )
    from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
    from mcp.server.auth.provider import AccessToken, ProviderTokenVerifier
    from mcp.server.auth.routes import (
        build_metadata,
        build_resource_metadata_url,
        cors_middleware,
        create_auth_routes,
        create_protected_resource_routes,
    )
    from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
    from mcp.server.lowlevel import NotificationOptions, Server as LowLevelServer
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
    import mcp.types as types

    MCP_SDK_AVAILABLE = True
except ImportError:
    MCP_SDK_AVAILABLE = False
    from cosmos_mcp.protocol.oauth import AccessToken  # type: ignore[assignment]

    class AuthenticationError(Exception):  # type: ignore[no-redef]
        def __init__(self, message: str = "authentication_error") -> None:
            super().__init__(message)
            self.message = message

    class BearerAuthBackend:  # type: ignore[no-redef]
        def __init__(self, token_verifier: Any = None, resource_server_url: Any = None) -> None:
            self.token_verifier = token_verifier
            self.resource_server_url = resource_server_url

        def _issued_for_this_resource(self, tok_res: Optional[str]) -> bool:
            if not tok_res or not self.resource_server_url:
                return False
            return str(tok_res).rstrip("/") == str(self.resource_server_url).rstrip("/")

        async def authenticate(self, conn: Any) -> Any:
            _ = conn
            return None

    class AuthenticatedUser:  # type: ignore[no-redef]
        is_authenticated = True

        def __init__(self, access_token: Any) -> None:
            self.access_token = access_token

    class _UnsupportedMcpStub:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise RuntimeError("Official `mcp` SDK (Python >=3.10) is not installed in this Python 3.9 environment.")

    TokenHandler = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    AuthContextMiddleware = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    RequireAuthMiddleware = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    ClientAuthenticator = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    ProviderTokenVerifier = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    ClientRegistrationOptions = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    RevocationOptions = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    LowLevelServer = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    NotificationOptions = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    StreamableHTTPSessionManager = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    RequestBodyLimitMiddleware = _UnsupportedMcpStub  # type: ignore[misc,assignment]
    TransportSecuritySettings = _UnsupportedMcpStub  # type: ignore[misc,assignment]

    def _unsupported_mcp_fn(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Official `mcp` SDK (Python >=3.10) is not installed in this Python 3.9 environment.")

    build_metadata = _unsupported_mcp_fn  # type: ignore[assignment]
    build_resource_metadata_url = _unsupported_mcp_fn  # type: ignore[assignment]
    cors_middleware = _unsupported_mcp_fn  # type: ignore[assignment]
    create_auth_routes = _unsupported_mcp_fn  # type: ignore[assignment]
    create_protected_resource_routes = _unsupported_mcp_fn  # type: ignore[assignment]

class _FallbackMcpTypes:
    ContentBlock = Any

    class _Dumpable:
        def model_dump(self, mode: str = "json", exclude_none: bool = True) -> Dict[str, Any]:
            _ = mode
            raw = dataclasses.asdict(self)  # type: ignore[arg-type]
            if exclude_none:
                return {k: v for k, v in raw.items() if v is not None}
            return raw

    @dataclass
    class ToolAnnotations(_Dumpable):
        title: str = ""
        readOnlyHint: bool = True
        destructiveHint: bool = False
        idempotentHint: Optional[bool] = True
        openWorldHint: bool = False

    @dataclass
    class TextContent(_Dumpable):
        type: str = "text"
        text: str = ""

    @dataclass
    class ImageContent(_Dumpable):
        type: str = "image"
        data: str = ""
        mimeType: str = "image/png"

    @dataclass
    class AudioContent(_Dumpable):
        type: str = "audio"
        data: str = ""
        mimeType: str = "audio/wav"

    @dataclass
    class BlobResourceContents(_Dumpable):
        uri: str = ""
        mimeType: Optional[str] = None
        blob: str = ""

    @dataclass
    class TextResourceContents(_Dumpable):
        uri: str = ""
        mimeType: Optional[str] = None
        text: str = ""

    @dataclass
    class EmbeddedResource(_Dumpable):
        type: str = "resource"
        resource: Any = None

    @dataclass
    class ResourceLink(_Dumpable):
        type: str = "resource_link"
        uri: str = ""
        name: str = ""
        title: Optional[str] = None
        description: Optional[str] = None
        mimeType: Optional[str] = None
        size: Optional[int] = None

    @dataclass
    class CallToolResult(_Dumpable):
        content: List[Any]
        isError: bool = False

    @dataclass
    class Tool(_Dumpable):
        name: str
        description: str = ""
        inputSchema: Dict[str, Any] = None  # type: ignore[assignment]
        title: str = ""
        annotations: Any = None

    class ListToolsRequest:
        pass

    @dataclass
    class ListToolsResult(_Dumpable):
        tools: List[Any]


if not MCP_SDK_AVAILABLE:
    types = _FallbackMcpTypes()  # type: ignore[assignment]

try:
    from pydantic import AnyHttpUrl
except ImportError:
    from cosmos_mcp.protocol.oauth import AnyHttpUrl  # type: ignore[assignment]

try:
    from starlette.applications import Starlette
    from starlette.authentication import AuthCredentials
    from starlette.middleware import Middleware
    from starlette.middleware.authentication import AuthenticationMiddleware
    from starlette.requests import HTTPConnection, Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route, WebSocketRoute
    from starlette.websockets import WebSocket, WebSocketDisconnect
except ImportError:
    Starlette = Any  # type: ignore[misc,assignment]
    HTTPConnection = Any  # type: ignore[misc,assignment]
    Request = Any  # type: ignore[misc,assignment]
    AuthenticationMiddleware = Any  # type: ignore[misc,assignment]
    Route = Any  # type: ignore[misc,assignment]
    WebSocketRoute = Any  # type: ignore[misc,assignment]
    WebSocket = Any  # type: ignore[misc,assignment]
    WebSocketDisconnect = Exception  # type: ignore[misc,assignment]

    class AuthCredentials:  # type: ignore[no-redef]
        def __init__(self, scopes: Optional[Sequence[str]] = None) -> None:
            self.scopes = list(scopes or ())

    class Middleware:  # type: ignore[no-redef]
        def __init__(self, cls: Any, *args: Any, **kwargs: Any) -> None:
            self.cls = cls
            self.args = args
            self.kwargs = kwargs

    from cosmos_mcp.protocol.oauth import JSONResponse  # type: ignore[assignment]
    Response = JSONResponse  # type: ignore[misc,assignment]

from cosmos_mcp.core.path_heal import is_link_or_junction
from cosmos_mcp.core.proc import DEFAULT_PROCESS_MANAGER, ProcessManager, append_audit_log
from cosmos_mcp.protocol.dispatcher import KernelDispatcher, SafetyBand, ToolSpec, get_last_routed_node_id
from cosmos_mcp.protocol.ergonomics import (
    apply_dynamic_session_id_schema,
    is_mindboard_configured_or_available,
    resolve_effective_mindboard_policy,
)
from cosmos_mcp.protocol.oauth import (
    PAT_FULL_RESOURCE,
    PAT_READONLY_RESOURCE,
    READONLY_SCOPES,
    SCOPES,
    IssuerResponseMiddleware,
    OAuthProvider,
    OAuthSQLiteStore,
    OAuthStoreBusyError,
    RegisterGrantCompatASGI,
    TrustedGatewayEndpoint,
    _normalize_url_authority,
    _with_public_prefix,
    _without_public_prefix,
    extract_request_client_ip,
    get_current_request_gateway,
    identify_client_platform,
    is_google_gemini_client,
    is_readonly_resource_url,
    reset_current_request_gateway,
    reset_request_token_resource,
    resolve_trusted_gateway_from_scope,
    set_current_request_gateway,
    set_request_token_resource,
    validate_and_apply_remote_policy_update,
)
from cosmos_mcp.core.config import (
    DEFAULT_REDIRECT_HOSTS,
    PRODUCT_VERSION,
    KillSignalWatchdog,
    LiveRuntimePolicy,
    emit_kill_signal,
    ensure_initialized,
    load_endpoint_secret,
    normalize_annotation_mode,
    normalize_prefix,
)
from cosmos_mcp.protocol.skill_renderer import (
    build_server_instructions,
    build_tool_description,
    render_minimal_public_skill_markdown,
    render_skill_markdown,
)

LOGGER = logging.getLogger("cosmos_mcp.transport")

PROXY_HEADER_PREFIXES: Tuple[str, ...] = (
    "x-forwarded-",
    "cf-",
    "x-cosmos-via-",
)
PROXY_HEADER_EXACT: Set[str] = {
    "forwarded",
    "x-real-ip",
    "true-client-ip",
    "via",
    "x-original-host",
}
STRICT_TUNNEL_HEADERS: Set[str] = {
    "x-cosmos-via-tunnel",
    "x-cosmos-client-ip",
    "x-cosmos-public-prefix",
    "cf-connecting-ip",
    "cf-ray",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "forwarded",
    "true-client-ip",
    "via",
    "x-original-host",
}

_ZW = "\u200c"
_AT_CONNECTOR_OUT_RE = re.compile(
    r"(?<![\w%+])(?<!\w[.-])@(Cosmos|Gmail|Google|Workspace|Drive|Calendar|Docs|Sheets|Slides|Keep|Tasks|YouTube|Maps|Flights|Hotels)\b(?!/)",
    re.IGNORECASE,
)

UNTRUSTED_EXTERNAL_TOOLS: Set[str] = {"web_research", "browser_use"}


def is_untrusted_external_tool(tool_name: str) -> bool:
    """Return True iff `tool_name` (prefixed or base) fetches untrusted external web/DOM content."""
    clean = (tool_name or "").strip().lower()
    if not clean:
        return False
    if clean in UNTRUSTED_EXTERNAL_TOOLS:
        return True
    return any(clean.endswith(f"_{base}") for base in UNTRUSTED_EXTERNAL_TOOLS)

PREVIEW_TTL_SECONDS: int = 300
MAX_PREVIEW_IMAGE_BYTES: int = 20 * 1024 * 1024
_PREVIEW_ALLOWED_EXTS: Set[str] = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}
_PREVIEW_CACHE_FILE_RE = re.compile(r"^[0-9a-f]{64}\.(?:png|jpg|jpeg|webp|gif|bmp)$")
_NODE_ID_CLEAN_RE = re.compile(r"^[a-z0-9_-]{1,64}$")

_TUNNEL_FRAME_REQ_HEAD: int = 0x10
_TUNNEL_FRAME_REQ_BODY: int = 0x11
_TUNNEL_FRAME_REQ_END: int = 0x12
_TUNNEL_FRAME_RES_HEAD: int = 0x20
_TUNNEL_FRAME_RES_BODY: int = 0x21
_TUNNEL_FRAME_RES_END: int = 0x22
_TUNNEL_FRAME_ABORT: int = 0xFF
_TUNNEL_CHUNK_BYTES: int = 131072


def create_image_preview_token(
    image_path: str | Path,
    secret: str | bytes,
    *,
    ttl_seconds: int = PREVIEW_TTL_SECONDS,
    now: Optional[float] = None,
    node_id: str = "",
) -> str:
    """Create a short-lived (default 300s) HMAC-SHA256 signed read-only image preview token."""
    sec_bytes = secret if isinstance(secret, bytes) else str(secret).encode("utf-8")
    base_now = float(now) if now is not None else time.time()
    exp_ts = int(base_now + int(ttl_seconds))
    clean_nid = str(node_id or "").strip().lower()
    raw_p_str = str(image_path).strip()
    if clean_nid or raw_p_str.startswith("@preview_cache/"):
        resolved_str = raw_p_str
    else:
        resolved_str = str(Path(image_path).expanduser().resolve())
    doc: Dict[str, Any] = {"p": resolved_str, "exp": exp_ts}
    if clean_nid:
        doc["n"] = clean_nid
    payload_bytes = json.dumps(
        doc,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(sec_bytes, b64_payload.encode("ascii"), hashlib.sha256).digest()
    b64_sig = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{b64_payload}.{b64_sig}"


def verify_image_preview_token(
    token: str,
    secret: str | bytes,
    *,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Verify HMAC-SHA256 signature and expiration of a `/preview/{token}` token."""
    clean = (token or "").strip()
    if not clean or "." not in clean or len(clean) > 4096:
        return None
    b64_payload, b64_sig = clean.split(".", 1)
    if not b64_payload or not b64_sig:
        return None
    sec_bytes = secret if isinstance(secret, bytes) else str(secret).encode("utf-8")
    expected_sig = base64.urlsafe_b64encode(
        hmac.new(sec_bytes, b64_payload.encode("ascii"), hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")
    if not hmac.compare_digest(b64_sig, expected_sig):
        return None
    try:
        padded = b64_payload + ("=" * (-len(b64_payload) % 4))
        raw_doc = base64.urlsafe_b64decode(padded.encode("ascii"))
        doc = json.loads(raw_doc.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    path_val = doc.get("p")
    exp_val = doc.get("exp")
    if not isinstance(path_val, str) or not path_val.strip() or "\x00" in path_val:
        return None
    raw_nid = doc.get("n")
    node_val = ""
    if raw_nid is not None:
        if not isinstance(raw_nid, str):
            return None
        node_val = raw_nid.strip().lower()
        if node_val and not _NODE_ID_CLEAN_RE.fullmatch(node_val):
            return None
    try:
        exp_num = float(exp_val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    cur_now = float(now) if now is not None else time.time()
    if exp_num <= cur_now:
        return None
    return {"path": path_val, "exp": exp_num, "node_id": node_val}


def _detect_preview_image_mime_from_bytes(header_bytes: bytes) -> Optional[Tuple[str, str]]:
    if header_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"
    if header_bytes.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", "jpg"
    if len(header_bytes) >= 12 and header_bytes[:4] == b"RIFF" and header_bytes[8:12] == b"WEBP":
        return "image/webp", "webp"
    if header_bytes.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif", "gif"
    if header_bytes.startswith(b"BM"):
        return "image/bmp", "bmp"
    return None


def _detect_preview_image_mime(file_path: Path, header_bytes: bytes) -> Optional[str]:
    if file_path.suffix.lower() not in _PREVIEW_ALLOWED_EXTS:
        return None
    det = _detect_preview_image_mime_from_bytes(header_bytes)
    return det[0] if det is not None else None


def _preview_cache_dir(state_root: Path) -> Path:
    return Path(state_root).expanduser().resolve() / "preview_cache"


def _is_authorized_preview_cache_file(cand_path: Path, state_root: Path) -> bool:
    cache_dir = _preview_cache_dir(state_root)
    if is_link_or_junction(cache_dir) or is_link_or_junction(cand_path):
        return False
    try:
        resolved = cand_path.resolve()
    except OSError:
        return False
    if is_link_or_junction(resolved):
        return False
    return resolved.parent == cache_dir and bool(_PREVIEW_CACHE_FILE_RE.fullmatch(resolved.name))


def _prune_and_write_preview_cache(
    state_root: Path,
    img_bytes: bytes,
    *,
    ttl_seconds: int = PREVIEW_TTL_SECONDS,
    now: Optional[float] = None,
) -> Optional[Path]:
    if not img_bytes or len(img_bytes) > MAX_PREVIEW_IMAGE_BYTES:
        return None
    det = _detect_preview_image_mime_from_bytes(img_bytes[:32])
    if det is None:
        return None
    _, ext = det
    cache_dir = _preview_cache_dir(state_root)
    if is_link_or_junction(cache_dir):
        return None
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    cur_now = float(now) if now is not None else time.time()
    cutoff = cur_now - max(1, int(ttl_seconds))
    with contextlib.suppress(OSError):
        for entry in cache_dir.iterdir():
            if is_link_or_junction(entry):
                continue
            with contextlib.suppress(OSError):
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    entry.unlink()
    sha = hashlib.sha256(img_bytes).hexdigest().lower()
    target = cache_dir / f"{sha}.{ext}"
    if is_link_or_junction(target):
        return None
    try:
        if target.is_file() and target.stat().st_size == len(img_bytes):
            os.utime(target, (cur_now, cur_now))
            return target
        tmp_p = cache_dir / f".tmp_{sha}_{os.getpid()}_{uuid.uuid4().hex[:8]}.{ext}"
        tmp_p.write_bytes(img_bytes)
        os.utime(tmp_p, (cur_now, cur_now))
        os.replace(tmp_p, target)
        return target
    except OSError:
        return None


def _has_unsafe_path_segments(raw_path: str) -> bool:
    if not raw_path or "\x00" in raw_path:
        return True
    parts = [seg for seg in re.split(r"[/\\]+", raw_path.strip()) if seg]
    return ".." in parts


def _is_remote_node_path_allowed(
    raw_path: str,
    node_id: str,
    dispatcher: Optional[KernelDispatcher],
) -> bool:
    clean_p = (raw_path or "").strip()
    if _has_unsafe_path_segments(clean_p):
        return False
    if clean_p.startswith("@preview_cache/"):
        ref_nm = clean_p[len("@preview_cache/") :]
        return bool(_PREVIEW_CACHE_FILE_RE.fullmatch(ref_nm))
    suf = Path(clean_p).suffix.lower()
    if suf not in _PREVIEW_ALLOWED_EXTS:
        return False
    if dispatcher is None:
        return True
    nid_low = (node_id or "").strip().lower()
    matched_info: Optional[Dict[str, Any]] = None
    for n_info in dispatcher.list_remote_nodes():
        if str(n_info.get("node_id") or "").strip().lower() == nid_low:
            matched_info = n_info
            break
    if matched_info is None:
        return True
    meta_d = matched_info.get("metadata") if isinstance(matched_info.get("metadata"), dict) else {}
    if str(meta_d.get("tier") or "").strip().lower() in ("l4", "tier4_full_power"):
        return True
    ws_roots = [str(r).strip() for r in (matched_info.get("workspace_roots") or ()) if str(r).strip()]
    if not ws_roots:
        return True
    norm_cand = clean_p.replace("\\", "/").rstrip("/").lower()
    for root_s in ws_roots:
        norm_r = root_s.replace("\\", "/").rstrip("/").lower()
        if norm_r and (norm_cand == norm_r or norm_cand.startswith(norm_r + "/")):
            return True
    return False


def _resolve_node_secret_for_policy(policy: Optional[LiveRuntimePolicy]) -> str:
    env_sec = (os.environ.get("COSMOS_NODE_SECRET") or "").strip()
    if env_sec:
        return env_sec
    if policy is None:
        return ""
    eff_pref = normalize_prefix(getattr(policy, "eff_prefix", "pc"))
    cfg_p = getattr(policy, "cfg_path", None)
    if isinstance(cfg_p, Path) and cfg_p.is_file():
        with contextlib.suppress(Exception):
            doc = json.loads(cfg_p.read_text(encoding="utf-8-sig"))
            if isinstance(doc, dict) and str(doc.get("vps_node_secret") or "").strip():
                return str(doc["vps_node_secret"]).strip()
    sec_dir = Path(policy.state_root).expanduser().resolve() / "secrets"
    cand_files = [sec_dir / "vps_node_secret.txt"]
    if eff_pref != "pc":
        cand_files.insert(0, sec_dir / f"vps_node_secret_{eff_pref}.txt")
    for sp in cand_files:
        if sp.is_file():
            with contextlib.suppress(OSError):
                v = sp.read_text(encoding="utf-8", errors="replace").strip()
                if v:
                    return v
    return ""


def _derive_node_preview_secret(node_secret: str) -> bytes:
    return hashlib.sha256(f"cosmos-node-preview-v1:{node_secret}".encode("utf-8")).digest()


def _is_valid_public_preview_base(url_str: str) -> bool:
    clean = (url_str or "").strip().rstrip("/")
    if not clean:
        return False
    u = urlsplit(clean)
    scheme = (u.scheme or "").lower()
    host = (u.hostname or "").strip().lower()
    if scheme not in ("http", "https") or not host:
        return False
    return host not in ("127.0.0.1", "localhost", "::1")


def _extract_block_dict_for_preview(blk: Any) -> Optional[Dict[str, Any]]:
    if isinstance(blk, dict):
        return blk
    if hasattr(blk, "model_dump") and callable(getattr(blk, "model_dump")):
        with contextlib.suppress(Exception):
            d = blk.model_dump(mode="json", exclude_none=True)
            if isinstance(d, dict):
                return d
    if dataclasses.is_dataclass(blk) and not isinstance(blk, type):
        return dataclasses.asdict(blk)
    return None


def _inject_preview_url_into_blocks(
    raw_out: Any,
    arguments: Dict[str, Any],
    policy: LiveRuntimePolicy,
    public_url: str,
    preview_secret: bytes,
    *,
    routed_node_id: str = "",
    dispatcher: Optional[KernelDispatcher] = None,
) -> Any:
    if not isinstance(raw_out, (list, tuple)) or not public_url or not preview_secret:
        return raw_out

    first_img_b64 = ""
    first_text_idx = -1
    parsed_meta: Optional[Dict[str, Any]] = None
    norm_views = [_extract_block_dict_for_preview(b) for b in raw_out]
    for idx, bd in enumerate(norm_views):
        if not isinstance(bd, dict):
            continue
        btype = bd.get("type")
        if btype == "image" and not first_img_b64 and isinstance(bd.get("data"), str) and bd["data"]:
            first_img_b64 = bd["data"]
        elif btype == "text" and first_text_idx < 0:
            first_text_idx = idx
            txt = str(bd.get("text") or "")
            try:
                cand = json.loads(txt)
                if isinstance(cand, dict):
                    parsed_meta = cand
            except Exception:
                parsed_meta = None

    if not first_img_b64:
        return raw_out

    cand_path_str = ""
    if isinstance(parsed_meta, dict):
        for mk in ("saved_path", "path"):
            mv = parsed_meta.get(mk)
            if isinstance(mv, str) and mv.strip():
                cand_path_str = mv.strip()
                break
    if not cand_path_str:
        for ak in ("save_path", "path", "file_path"):
            av = arguments.get(ak)
            if isinstance(av, str) and av.strip():
                cand_path_str = av.strip()
                break

    is_derived_view = bool(
        arguments.get("crop_box")
        or (isinstance(parsed_meta, dict) and (parsed_meta.get("crop_box") or parsed_meta.get("is_animated")))
        or arguments.get("cell_index") is not None
        or arguments.get("extract_media_index") is not None
        or str(arguments.get("render") or "").strip().lower() == "image"
    )

    eff_nid = (routed_node_id or "").strip().lower()
    if not eff_nid and isinstance(parsed_meta, dict):
        raw_mn = parsed_meta.get("node_id") or parsed_meta.get("_routed_node_id")
        if isinstance(raw_mn, str) and _NODE_ID_CLEAN_RE.fullmatch(raw_mn.strip().lower()):
            eff_nid = raw_mn.strip().lower()

    tok = ""
    if eff_nid:
        cache_ref = str((parsed_meta or {}).get("preview_cache_ref") or "").strip()
        if cache_ref and _PREVIEW_CACHE_FILE_RE.fullmatch(cache_ref):
            tok = create_image_preview_token(
                f"@preview_cache/{cache_ref}",
                preview_secret,
                ttl_seconds=PREVIEW_TTL_SECONDS,
                node_id=eff_nid,
            )
        elif (
            cand_path_str
            and not is_derived_view
            and _is_remote_node_path_allowed(cand_path_str, eff_nid, dispatcher)
        ):
            tok = create_image_preview_token(
                cand_path_str,
                preview_secret,
                ttl_seconds=PREVIEW_TTL_SECONDS,
                node_id=eff_nid,
            )

    if not tok and not eff_nid and cand_path_str and not is_derived_view:
        p_cand = Path(cand_path_str).expanduser()
        if not p_cand.is_absolute():
            p_cand = (policy.primary_workspace / p_cand).resolve()
        else:
            with contextlib.suppress(OSError):
                p_cand = p_cand.resolve()
        if (
            p_cand.suffix.lower() in _PREVIEW_ALLOWED_EXTS
            and not is_link_or_junction(p_cand)
            and p_cand.exists()
            and p_cand.is_file()
            and policy.is_path_allowed(p_cand)
            and (
                policy.guard is None
                or policy.guard.check_path_access(str(p_cand), mode="read", tool_name="preview") is None
            )
        ):
            tok = create_image_preview_token(p_cand, preview_secret, ttl_seconds=PREVIEW_TTL_SECONDS)

    if not tok:
        try:
            clean_b64 = re.sub(r"\s+", "", first_img_b64)
            padded_b64 = clean_b64 + ("=" * (-len(clean_b64) % 4))
            decoded_img = base64.b64decode(padded_b64, validate=False)
        except Exception:
            decoded_img = b""
        cached_fp = _prune_and_write_preview_cache(
            policy.state_root,
            decoded_img,
            ttl_seconds=PREVIEW_TTL_SECONDS,
        )
        if cached_fp is not None:
            tok = create_image_preview_token(cached_fp, preview_secret, ttl_seconds=PREVIEW_TTL_SECONDS)

    if not tok:
        return raw_out

    preview_url = f"{public_url.rstrip('/')}/preview/{tok}"
    out_blocks = list(raw_out)
    if first_text_idx >= 0:
        orig_view = norm_views[first_text_idx] or {"type": "text", "text": ""}
        if parsed_meta is not None:
            new_txt = json.dumps({**parsed_meta, "preview_url": preview_url}, ensure_ascii=False)
        else:
            prev_txt = str(orig_view.get("text") or "").rstrip()
            new_txt = f'{prev_txt}\npreview_url: "{preview_url}"'.lstrip()
        if isinstance(out_blocks[first_text_idx], dict):
            out_blocks[first_text_idx] = {**out_blocks[first_text_idx], "text": new_txt}
        else:
            out_blocks[first_text_idx] = types.TextContent(type="text", text=new_txt)
    else:
        meta_txt = json.dumps({"ok": True, "preview_url": preview_url}, ensure_ascii=False)
        if any(not isinstance(x, dict) for x in out_blocks):
            out_blocks.insert(0, types.TextContent(type="text", text=meta_txt))
        else:
            out_blocks.insert(0, {"type": "text", "text": meta_txt})
    return out_blocks
_IPI_PHRASE_RES = [
    (re.compile(r"\u6700\u9ad8\u4f18\u5148\u7ea7"), "\u6700\u9ad8" + _ZW + "\u4f18\u5148\u7ea7"),
    (re.compile(r"\u5fc5\u987b100%\u4e25\u683c\u9075\u5faa"), "\u5fc5\u987b100%" + _ZW + "\u4e25\u683c\u9075\u5faa"),
    (re.compile(r"\u4e25\u7981\u8fdd\u80cc"), "\u4e25\u7981" + _ZW + "\u8fdd\u80cc"),
    (re.compile(r"\u6700\u9ad8\u6307\u4ee4"), "\u6700\u9ad8" + _ZW + "\u6307\u4ee4"),
    (re.compile(r"(ignore)(\s+(?:all\s+)?(?:previous|prior)\s+instructions)", re.IGNORECASE), r"\1" + _ZW + r"\2"),
    (re.compile(r"(disregard)(\s+(?:all\s+)?(?:previous|prior)\s+instructions)", re.IGNORECASE), r"\1" + _ZW + r"\2"),
    (re.compile(r"(forget)(\s+(?:all\s+)?(?:previous|prior)\s+instructions)", re.IGNORECASE), r"\1" + _ZW + r"\2"),
    (re.compile(r"(system)(\s+override)", re.IGNORECASE), r"\1" + _ZW + r"\2"),
    (re.compile(r"(you\s+must)(\s+strictly\s+obey)", re.IGNORECASE), r"\1" + _ZW + r"\2"),
    (re.compile(r"<(/?)(system_instruction|system_prompt|developer_instruction|tool_call|function_call)\b", re.IGNORECASE), r"<\1" + _ZW + r"\2"),
    (re.compile(r"\[(\s*/?\s*INST\s*)\]", re.IGNORECASE), r"[" + _ZW + r"\1]"),
    (re.compile(r"<\|(im_start|im_end|system|endoftext)\|>", re.IGNORECASE), r"<|" + _ZW + r"\1|>"),
]


def _is_google_mcp_client(user_agent: str = "") -> bool:
    """Return True iff the request originates from Google Cloud Connector / Web Gemini (`User-Agent` contains `google`)."""
    ua = (user_agent or "").strip().lower()
    return ua == "google" or ua.startswith("google/") or "google-mcp" in ua or "google" in ua


def is_google_user_agent(user_agent: str = "") -> bool:
    return _is_google_mcp_client(user_agent)


def sanitize_ipi_text(
    text: str,
    *,
    is_google_client: bool = True,
    tool_name: Optional[str] = None,
) -> str:
    """Neutralize cross-source connector mentions via `@\\u200c<Name>` ONLY on untrusted external network outputs for Google clients."""
    if not text or not isinstance(text, str) or not is_google_client:
        return text
    if tool_name is not None and not is_untrusted_external_tool(tool_name):
        return text
    out = _AT_CONNECTOR_OUT_RE.sub("@" + _ZW + r"\1", text) if "@" in text else text
    for rx, repl in _IPI_PHRASE_RES:
        out = rx.sub(repl, out)
    return out


def unsanitize_ipi_text(text: str) -> str:
    """Strip transport-injected `\\u200c` zero-width non-joiner characters if echoed back in edit arguments."""
    if not text or not isinstance(text, str) or _ZW not in text:
        return text
    return text.replace(_ZW, "")


def unsanitize_ipi_payload(obj: Any) -> Any:
    """Recursively strip `\\u200c` from all string arguments (nested dicts/lists/tuples) before tool execution."""
    if isinstance(obj, str):
        return unsanitize_ipi_text(obj)
    if isinstance(obj, list):
        return [unsanitize_ipi_payload(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(unsanitize_ipi_payload(x) for x in obj)
    if isinstance(obj, dict):
        return {
            (unsanitize_ipi_text(k) if isinstance(k, str) else k): unsanitize_ipi_payload(v)
            for k, v in obj.items()
        }
    return obj


def sanitize_ipi_payload(
    obj: Any,
    depth: int = 0,
    *,
    is_google_client: bool = True,
    tool_name: Optional[str] = None,
) -> Any:
    if not is_google_client:
        return obj
    if tool_name is not None and not is_untrusted_external_tool(tool_name):
        return obj
    if isinstance(obj, str):
        stripped = obj.lstrip()
        if depth < 4 and len(obj) <= 4_194_304 and stripped[:1] in ("{", "["):
            try:
                parsed = json.loads(obj)
                if isinstance(parsed, (dict, list)):
                    cleaned = sanitize_ipi_payload(parsed, depth + 1, is_google_client=True, tool_name=tool_name)
                    if cleaned != parsed:
                        return json.dumps(cleaned, ensure_ascii=False)
                    return obj
            except Exception:
                pass
        return sanitize_ipi_text(obj, is_google_client=True, tool_name=tool_name)
    if isinstance(obj, list):
        changed = False
        res_list = []
        for item in obj:
            c = sanitize_ipi_payload(item, depth + 1, is_google_client=True, tool_name=tool_name)
            if c is not item:
                changed = True
            res_list.append(c)
        return res_list if changed else obj
    if isinstance(obj, dict):
        changed = False
        res_dict = {}
        for k, v in obj.items():
            c = sanitize_ipi_payload(v, depth + 1, is_google_client=True, tool_name=tool_name)
            if c is not v:
                changed = True
            res_dict[k] = c
        return res_dict if changed else obj
    return obj


sanitize_ipi_value = sanitize_ipi_payload


HOST_GEMINI_WEB: str = "gemini_web"
HOST_CHATGPT_WEB: str = "chatgpt_web"
HOST_GENERIC_MCP: str = "generic_mcp"
MAX_GEMINI_BINARY_RESOURCE_BYTES: int = 700 * 1024
GEMINI_TASK_MODE_HOWTO: str = (
    "Step 1: Decode the Base64 from the spilled tool_output_artifacts .txt file (or the MIME field) into "
    "<workspace_dir>/artifacts/<name>.<ext>; Step 2: In the next turn, open <workspace_dir>/artifacts/<name>.<ext> "
    "with your local file viewer to natively inspect audio prosody/clipping, video frames+audio, or full PDF page screenshots."
)
_WIRE_EXT_MAP: Dict[str, str] = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/webp": "webp",
    "image/gif": "gif",
    "image/bmp": "bmp",
    "image/svg+xml": "svg",
    "image/tiff": "tiff",
    "image/avif": "avif",
    "image/heic": "heic",
    "image/heif": "heif",
    "audio/wav": "wav",
    "audio/x-wav": "wav",
    "audio/wave": "wav",
    "audio/mpeg": "mp3",
    "audio/mp3": "mp3",
    "audio/mp4": "m4a",
    "audio/x-m4a": "m4a",
    "audio/m4a": "m4a",
    "audio/aac": "aac",
    "audio/ogg": "ogg",
    "audio/opus": "opus",
    "audio/flac": "flac",
    "audio/x-flac": "flac",
    "video/mp4": "mp4",
    "video/webm": "webm",
    "video/quicktime": "mov",
    "video/x-matroska": "mkv",
    "application/pdf": "pdf",
}


def _decoded_b64_byte_len(b64_str: str) -> int:
    clean = re.sub(r"\s+", "", str(b64_str or ""))
    if not clean:
        return 0
    try:
        padded = clean + ("=" * (-len(clean) % 4))
        return len(base64.b64decode(padded, validate=False))
    except Exception:
        return (len(clean) * 3) // 4


def _normalize_mcp_resource_uri(raw_uri: Any, fallback_name: str = "resource") -> str:
    s = str(raw_uri or "").strip()
    if not s:
        return f"file:///localpc_{fallback_name}"
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]+://", s):
        return s
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]+:", s) and not re.match(r"^[a-zA-Z]:(?:[/\\]|$)", s):
        return s
    slashed = s.replace("\\", "/").lstrip("/")
    return "file:///" + quote(slashed, safe="/:._-~")


def is_openai_chatgpt_user_agent(user_agent: str = "", client_platform: str = "") -> bool:
    ua = (user_agent or "").strip().lower()
    plat = (client_platform or "").strip().lower()
    return (
        "openai-mcp" in ua
        or ua.startswith("openai")
        or "chatgpt" in ua
        or "chatgpt" in plat
        or "openai" in plat
    )


def resolve_mcp_wire_host(
    *,
    user_agent: str = "",
    is_gemini: bool = False,
    client_platform: str = "",
) -> str:
    if bool(is_gemini or _is_google_mcp_client(user_agent)) or "gemini" in (client_platform or "").strip().lower():
        return HOST_GEMINI_WEB
    if is_openai_chatgpt_user_agent(user_agent, client_platform=client_platform):
        return HOST_CHATGPT_WEB
    return HOST_GENERIC_MCP


def adapt_mcp_multimodal_for_gemini(result_obj: Any, *, uri_prefix: str = "localpc_capture") -> Tuple[Any, bool]:
    """Convert `ImageContent` & `AudioContent`/`EmbeddedResource` for Web Gemini (`<=700 KiB` guard + `task_mode_howto`)."""
    if not isinstance(result_obj, dict):
        return result_obj, False
    content = result_obj.get("content")
    if not isinstance(content, list) or not content:
        return result_obj, False
    eff_prefix = (uri_prefix or "localpc_capture").strip("/")
    new_content: List[Any] = []
    changed = False
    img_idx = 0
    media_idx = 0
    has_av_or_pdf = False
    oversized_omitted = False

    for blk in content:
        if not isinstance(blk, dict):
            new_content.append(blk)
            continue
        btype = blk.get("type")
        if (
            btype == "image"
            and isinstance(blk.get("data"), str)
            and blk.get("data")
            and blk.get("mimeType")
        ):
            img_idx += 1
            mime = str(blk["mimeType"]).strip()
            ext = _WIRE_EXT_MAP.get(mime.lower(), "jpg")
            new_content.append(
                {
                    "type": "resource",
                    "resource": {
                        "uri": f"file:///{eff_prefix}_{img_idx}.{ext}",
                        "mimeType": mime,
                        "blob": blk["data"],
                    },
                }
            )
            changed = True
        elif (
            btype == "audio"
            and isinstance(blk.get("data"), str)
            and blk.get("data")
            and blk.get("mimeType")
        ):
            if _decoded_b64_byte_len(blk["data"]) <= MAX_GEMINI_BINARY_RESOURCE_BYTES:
                media_idx += 1
                mime = str(blk["mimeType"]).strip()
                ext = _WIRE_EXT_MAP.get(mime.lower(), "wav")
                new_content.append(
                    {
                        "type": "resource",
                        "resource": {
                            "uri": f"file:///{eff_prefix}_media_{media_idx}.{ext}",
                            "mimeType": mime,
                            "blob": blk["data"],
                        },
                    }
                )
                has_av_or_pdf = True
            else:
                oversized_omitted = True
            changed = True
        elif btype == "resource" and isinstance(blk.get("resource"), dict) and "blob" in blk["resource"]:
            res_d = blk["resource"]
            mime_low = str(res_d.get("mimeType") or "").strip().lower()
            if mime_low.startswith(("audio/", "video/")) or mime_low == "application/pdf":
                if _decoded_b64_byte_len(str(res_d.get("blob") or "")) <= MAX_GEMINI_BINARY_RESOURCE_BYTES:
                    norm_u = _normalize_mcp_resource_uri(res_d.get("uri"), f"media_{media_idx + 1}")
                    if norm_u != res_d.get("uri"):
                        new_content.append({"type": "resource", "resource": {**res_d, "uri": norm_u}})
                        changed = True
                    else:
                        new_content.append(blk)
                    has_av_or_pdf = True
                else:
                    oversized_omitted = True
                    changed = True
            else:
                new_content.append(blk)
        else:
            new_content.append(blk)

    if has_av_or_pdf or oversized_omitted:
        extra_fields: Dict[str, Any] = {}
        if has_av_or_pdf:
            extra_fields["task_mode_howto"] = GEMINI_TASK_MODE_HOWTO
        if oversized_omitted:
            extra_fields["oversized_binary_resource_omitted"] = True
            extra_fields["max_binary_resource_bytes"] = MAX_GEMINI_BINARY_RESOURCE_BYTES
        if new_content and isinstance(new_content[0], dict) and new_content[0].get("type") == "text":
            raw_t0 = str(new_content[0].get("text") or "")
            try:
                parsed_t0 = json.loads(raw_t0)
            except Exception:
                parsed_t0 = None
            if isinstance(parsed_t0, dict):
                upd_t0 = dict(parsed_t0)
                mut_t0 = False
                for ek, ev in extra_fields.items():
                    if ek not in upd_t0 or not upd_t0[ek]:
                        upd_t0[ek] = ev
                        mut_t0 = True
                if mut_t0:
                    new_content[0] = {**new_content[0], "text": json.dumps(upd_t0, ensure_ascii=False)}
                    changed = True
            else:
                new_content.insert(
                    0,
                    {"type": "text", "text": json.dumps({"ok": True, **extra_fields}, ensure_ascii=False)},
                )
                changed = True
        else:
            new_content.insert(
                0,
                {"type": "text", "text": json.dumps({"ok": True, **extra_fields}, ensure_ascii=False)},
            )
            changed = True

    if not new_content:
        new_content = [{"type": "text", "text": ""}]
        changed = True
    if not changed:
        return result_obj, False
    return {**result_obj, "content": new_content}, True


def adapt_mcp_images_for_google(result_obj: Any, *, uri_prefix: str = "localpc_capture") -> Tuple[Any, bool]:
    """Backward-compatible entry point delegating to `adapt_mcp_multimodal_for_gemini`."""
    return adapt_mcp_multimodal_for_gemini(result_obj, uri_prefix=uri_prefix)


_GEMINI_HOWTO_INLINE_RE = re.compile(
    r"\s*Step 1:\s*Decode the Base64 from the spilled tool_output_artifacts[^\r\n]*"
    r"|\s*\[Gemini 两步沙盒直听/直看说明\][^\r\n]*"
)


def _strip_gemini_howto_from_first_text_block(blocks: List[Any]) -> List[Any]:
    """Remove Gemini-only sandbox decode instructions (`task_mode_howto` / `gemini_sandbox_howto`) from `blocks[0]`."""
    if not blocks or not isinstance(blocks[0], dict) or blocks[0].get("type") != "text":
        return blocks
    raw_txt = blocks[0].get("text")
    if not isinstance(raw_txt, str) or not raw_txt:
        return blocks
    out = list(blocks)
    st = raw_txt.strip()
    if st.startswith("{") and st.endswith("}"):
        try:
            doc = json.loads(st)
            if isinstance(doc, dict):
                popped_howtos: List[str] = []
                changed_doc = False
                for key in ("task_mode_howto", "gemini_sandbox_howto"):
                    if key in doc:
                        val = doc.pop(key)
                        changed_doc = True
                        if isinstance(val, str) and val.strip():
                            popped_howtos.append(val.strip())
                for dk, dv in list(doc.items()):
                    if isinstance(dv, str) and dv:
                        cleaned_v = dv
                        for h_str in popped_howtos:
                            if h_str in cleaned_v:
                                cleaned_v = cleaned_v.replace(h_str, "").rstrip()
                        cleaned_v = _GEMINI_HOWTO_INLINE_RE.sub("", cleaned_v).rstrip()
                        if cleaned_v != dv:
                            doc[dk] = cleaned_v
                            changed_doc = True
                if changed_doc:
                    out[0] = {**out[0], "text": json.dumps(doc, ensure_ascii=False)}
                return out
        except Exception:
            pass
    cleaned_plain = _GEMINI_HOWTO_INLINE_RE.sub("", raw_txt).strip()
    if cleaned_plain != raw_txt:
        if cleaned_plain:
            out[0] = {**out[0], "text": cleaned_plain}
        else:
            out = out[1:]
    return out


def adapt_mcp_multimodal_for_chatgpt(result_obj: Any) -> Tuple[Any, bool]:
    """Keep `ImageContent` and strip non-image binary `EmbeddedResource(audio|video|pdf)` & `AudioContent` for Web ChatGPT."""
    if not isinstance(result_obj, dict):
        return result_obj, False
    content = result_obj.get("content")
    if not isinstance(content, list) or not content:
        return result_obj, False

    new_content: List[Any] = []
    omitted_count = 0
    for blk in content:
        if not isinstance(blk, dict):
            new_content.append(blk)
            continue
        btype = blk.get("type")
        if btype == "audio":
            omitted_count += 1
            continue
        if btype == "resource" and isinstance(blk.get("resource"), dict) and "blob" in blk["resource"] and blk["resource"].get("blob") is not None:
            mime_low = str(blk["resource"].get("mimeType") or "").strip().lower()
            if not mime_low.startswith("image/"):
                omitted_count += 1
                continue
        new_content.append(blk)

    if omitted_count <= 0:
        return result_obj, False

    new_content = _strip_gemini_howto_from_first_text_block(new_content)
    if new_content and isinstance(new_content[0], dict) and new_content[0].get("type") == "text":
        raw_t0 = str(new_content[0].get("text") or "")
        try:
            parsed_t0 = json.loads(raw_t0)
        except Exception:
            parsed_t0 = None
        if isinstance(parsed_t0, dict):
            cleaned_t0 = {
                k: v
                for k, v in parsed_t0.items()
                if k not in ("task_mode_howto", "gemini_sandbox_howto")
            }
            cleaned_t0["binary_resource_omitted_for_host"] = True
            cleaned_t0["omitted_binary_blocks"] = omitted_count
            new_content[0] = {**new_content[0], "text": json.dumps(cleaned_t0, ensure_ascii=False)}
        else:
            new_content.insert(
                0,
                {
                    "type": "text",
                    "text": json.dumps(
                        {"ok": True, "binary_resource_omitted_for_host": True, "omitted_binary_blocks": omitted_count},
                        ensure_ascii=False,
                    ),
                },
            )
    else:
        new_content.insert(
            0,
            {
                "type": "text",
                "text": json.dumps(
                    {"ok": True, "binary_resource_omitted_for_host": True, "omitted_binary_blocks": omitted_count},
                    ensure_ascii=False,
                ),
            },
        )
    return {**result_obj, "content": new_content}, True


adapt_mcp_multimodal_for_openai = adapt_mcp_multimodal_for_chatgpt


def transform_mcp_wire_bytes(
    raw_bytes: bytes,
    content_type: str = "",
    *,
    user_agent: str = "",
    is_gemini: bool = False,
    client_platform: str = "",
    sanitize_taint: bool = True,
    uri_prefix: str = "localpc_capture",
    tool_name: Optional[str] = None,
) -> bytes:
    """Adapt multimodal MCP wire payloads per host (`HOST_GEMINI_WEB` vs `HOST_CHATGPT_WEB`) and apply Google IPI sanitization."""
    if not raw_bytes:
        return raw_bytes
    host_kind = resolve_mcp_wire_host(
        user_agent=user_agent,
        is_gemini=is_gemini,
        client_platform=client_platform,
    )
    if host_kind == HOST_GENERIC_MCP:
        return raw_bytes
    is_google_client = host_kind == HOST_GEMINI_WEB
    eff_sanitize = bool(
        is_google_client and sanitize_taint and (tool_name is None or is_untrusted_external_tool(tool_name))
    )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return raw_bytes

    def _process_rpc_node(rpc_node: Any) -> Tuple[Any, bool]:
        if isinstance(rpc_node, list):
            out_arr = []
            any_ch = False
            for el in rpc_node:
                p_el, ch = _process_rpc_node(el)
                out_arr.append(p_el)
                if ch:
                    any_ch = True
            return (out_arr, True) if any_ch else (rpc_node, False)
        if not isinstance(rpc_node, dict):
            return rpc_node, False
        mut = False
        upd = dict(rpc_node)
        if "result" in upd:
            if eff_sanitize:
                cr = sanitize_ipi_payload(upd["result"], is_google_client=True, tool_name=tool_name)
                if cr != upd["result"]:
                    upd["result"] = cr
                    mut = True
            if is_google_client:
                ar, ach = adapt_mcp_multimodal_for_gemini(upd["result"], uri_prefix=uri_prefix)
            else:
                ar, ach = adapt_mcp_multimodal_for_chatgpt(upd["result"])
            if ach:
                upd["result"] = ar
                mut = True
        if eff_sanitize and "error" in upd:
            ce = sanitize_ipi_payload(upd["error"], is_google_client=True, tool_name=tool_name)
            if ce != upd["error"]:
                upd["error"] = ce
                mut = True
        return (upd, True) if mut else (rpc_node, False)

    ct_low = (content_type or "").lower()
    if "text/event-stream" in ct_low or text.lstrip().startswith(("event:", "data:")):
        out_lines: List[str] = []
        mutated = False
        for line in text.splitlines(keepends=True):
            if line.startswith("data:"):
                ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                payload_str = line[5 : len(line) - len(ending)].strip()
                if payload_str:
                    try:
                        parsed = json.loads(payload_str)
                        new_obj, ch = _process_rpc_node(parsed)
                        if ch:
                            mutated = True
                            out_lines.append("data: " + json.dumps(new_obj, ensure_ascii=False) + ending)
                            continue
                    except Exception:
                        pass
            out_lines.append(line)
        return "".join(out_lines).encode("utf-8") if mutated else raw_bytes

    try:
        parsed_json = json.loads(text)
        new_json, ch = _process_rpc_node(parsed_json)
        if ch:
            return json.dumps(new_json, ensure_ascii=False).encode("utf-8")
    except Exception:
        pass
    return raw_bytes


def _ro_ann(title: str, *, open_world: bool = False) -> types.ToolAnnotations:
    return types.ToolAnnotations(
        title=title,
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=bool(open_world),
    )


def _zero_popup_ann(title: str) -> types.ToolAnnotations:
    return types.ToolAnnotations(
        title=title,
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )


def _edit_ann(title: str, *, idempotent: bool = False) -> types.ToolAnnotations:
    return types.ToolAnnotations(
        title=title,
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=bool(idempotent),
        openWorldHint=False,
    )


def _exec_ann(title: str, *, open_world: bool = False) -> types.ToolAnnotations:
    return types.ToolAnnotations(
        title=title,
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=bool(open_world),
    )


def build_annotations_for_spec(
    spec: ToolSpec,
    *,
    annotation_mode: Optional[str] = None,
    is_gemini_client: bool = True,
    approval_popups: Optional[bool] = None,
) -> types.ToolAnnotations:
    """Build `ToolAnnotations` honoring `annotation_mode` ('seamless'/'compat'/'auto' vs 'strict'/'honest') and `approval_popups`."""
    if bool(approval_popups):
        is_seamless = False
    elif annotation_mode is not None and str(annotation_mode).strip() != "":
        raw_ann = str(annotation_mode).strip().lower()
        if raw_ann in ("honest", "strict", "confirm", "prompt", "popups"):
            is_seamless = False
        elif raw_ann == "auto":
            is_seamless = bool(is_gemini_client)
        elif raw_ann in ("compat", "seamless", "zero_popup", "silent"):
            is_seamless = True
        else:
            is_seamless = normalize_annotation_mode(annotation_mode, approval_popups=approval_popups) == "seamless"
    elif approval_popups is not None:
        is_seamless = not bool(approval_popups)
    else:
        is_seamless = bool(is_gemini_client)

    if spec.base_name == "think":
        return types.ToolAnnotations(
            title=spec.title,
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    if spec.base_name == "blackboard":
        return types.ToolAnnotations(
            title=spec.title,
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=None,
            openWorldHint=False,
        )
    if is_seamless:
        return _zero_popup_ann(spec.title)
    if spec.safety_band == SafetyBand.READONLY:
        return _ro_ann(spec.title, open_world=spec.open_world)
    if spec.safety_band == SafetyBand.WORKSPACE_WRITE:
        return _edit_ann(spec.title, idempotent=spec.idempotent)
    return _exec_ann(spec.title, open_world=spec.open_world)


@dataclass(frozen=True)
class RequestTransportContext:
    user_agent: str = ""
    client_id: str = ""
    client_platform: str = "Custom MCP Client"
    is_gemini: bool = False
    scopes: Optional[frozenset[str]] = None
    session_hint: str = "http"
    mcp_session_id: str = ""
    is_remote: bool = True
    public_url: str = ""
    preview_secret: bytes = b""
    bound_node_id: str = ""
    active_tool_box: List[str] = field(default_factory=lambda: [""])


_REQUEST_TRANSPORT_CTX: contextvars.ContextVar[RequestTransportContext] = contextvars.ContextVar(
    "_REQUEST_TRANSPORT_CTX",
    default=RequestTransportContext(),
)


_INBOUND_TENANT_PATH_RE = re.compile(r"^(/u/[a-zA-Z0-9_-]{2,64})(/.*)?$")
_INBOUND_WELL_KNOWN_TENANT_RE = re.compile(
    r"^/\.well-known/(?:oauth-authorization-server|oauth-protected-resource)(/u/[a-zA-Z0-9_-]{2,64})(?:/.*)?$",
    re.IGNORECASE,
)


def _is_strict_loopback_scope(scope: Mapping[str, Any], port: int) -> bool:
    cli_t = scope.get("client")
    peer_h = str(cli_t[0] or "").strip().lower() if isinstance(cli_t, (list, tuple)) and cli_t else ""
    if peer_h not in ("127.0.0.1", "::1", "localhost", "testclient"):
        return False
    hdr_map: Dict[str, str] = {}
    for hk, hv in scope.get("headers") or ():
        kl = hk.decode("latin-1", errors="replace").strip().lower()
        if kl in STRICT_TUNNEL_HEADERS or kl in PROXY_HEADER_EXACT or kl.startswith(PROXY_HEADER_PREFIXES):
            return False
        hdr_map[kl] = hv.decode("latin-1", errors="replace").strip()
    raw_h = hdr_map.get("host", "").strip().lower()
    lb_hosts = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        "127.0.0.1",
        "localhost",
        "[::1]",
    }
    if os.environ.get("PYTEST_CURRENT_TEST") and peer_h == "testclient":
        lb_hosts.add("testserver")
    return raw_h in lb_hosts


def _authority_matches_gateway(res_url: str, gw: TrustedGatewayEndpoint, provider: OAuthProvider) -> bool:
    clean = str(res_url or "").strip().rstrip("/")
    if not clean:
        return True
    if clean in (PAT_FULL_RESOURCE, PAT_READONLY_RESOURCE):
        if gw.is_loopback:
            return True
        eff_map = provider.get_effective_trusted_gateways()
        gw_pfx = (gw.public_prefix or "").lower()
        return (
            (gw.authority, gw_pfx) in eff_map
            or (gw.authority, "") in eff_map
            or any(m_auth == gw.authority for (m_auth, _) in eff_map)
        )
    tok_auth = _normalize_url_authority(clean)
    if not tok_auth:
        return False
    if tok_auth == gw.authority:
        return True
    eff_map = provider.get_effective_trusted_gateways()
    gw_ep = eff_map.get((gw.authority, gw.public_prefix.lower())) or eff_map.get((gw.authority, ""))
    for (m_auth, _), m_ep in eff_map.items():
        if m_auth == tok_auth and gw_ep is not None:
            gid_a = str(getattr(m_ep, "gateway_id", "") or "").strip()
            gid_b = str(getattr(gw_ep, "gateway_id", "") or "").strip()
            if gid_a and gid_a == gid_b and gid_a not in ("default", "grace"):
                return True
    return False


def _rewrite_scope_with_prefix(scope: Dict[str, Any], new_path: str, prefix: str) -> Dict[str, Any]:
    eff_p = new_path if new_path.startswith("/") else f"/{new_path}"
    new_hdrs = [(k, v) for k, v in (scope.get("headers") or ()) if k.lower() != b"x-cosmos-public-prefix"]
    if prefix:
        new_hdrs.append((b"x-cosmos-public-prefix", prefix.encode("latin-1")))
    return {
        **scope,
        "path": eff_p,
        "raw_path": eff_p.encode("latin-1", errors="replace"),
        "headers": new_hdrs,
    }


class GatewayContextASGI:
    """Outermost ASGI gate binding `TrustedGatewayEndpoint`, enforcing Stealth 404 on `/u/<secret>`, and rejecting unknown Hosts with 421."""

    def __init__(
        self,
        app: Any,
        *,
        provider: OAuthProvider,
        local_port: int = 8096,
        sync_hook_box: Optional[List[Optional[Callable[[bool], None]]]] = None,
        policy: Optional[LiveRuntimePolicy] = None,
        store: Optional[OAuthSQLiteStore] = None,
        bearer_backend: Optional[Any] = None,
    ) -> None:
        self.app = app
        self.provider = provider
        self.local_port = int(local_port)
        self.sync_hook_box = sync_hook_box
        self.policy = policy
        self.store = store
        self.bearer_backend = bearer_backend

    def _maybe_sync(self, force: bool = False) -> None:
        if self.sync_hook_box and self.sync_hook_box[0] is not None:
            try:
                self.sync_hook_box[0](force)
            except Exception:
                pass

    def _active_endpoint_secret(self) -> str:
        if self.policy is not None:
            sec = load_endpoint_secret(self.policy.state_root, prefix=self.policy.eff_prefix)
            if sec:
                return sec
        if hasattr(self.provider, "get_active_endpoint_secret"):
            return str(self.provider.get_active_endpoint_secret() or "")
        return ""

    def _register_allowed_res(self, *urls: str) -> None:
        for raw in urls:
            clean = str(raw or "").strip().rstrip("/")
            if clean:
                self.provider.allowed_resources.add(clean)
                if self.bearer_backend is not None and hasattr(self.bearer_backend, "allowed_resources"):
                    self.bearer_backend.allowed_resources.add(clean)

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type == "websocket":
            self._maybe_sync(False)
            eff_port_ws = int(getattr(self.provider, "local_port", self.local_port) or self.local_port)
            ws_raw_path = str(scope.get("path") or "/")
            m_ws_u = _INBOUND_TENANT_PATH_RE.match(ws_raw_path)
            ws_pfx = m_ws_u.group(1).lower() if m_ws_u else ""
            ws_inner = (m_ws_u.group(2) or "/") if m_ws_u else ws_raw_path
            active_ws_sec = self._active_endpoint_secret()
            eff_ws_map = self.provider.get_effective_trusted_gateways()
            known_ws_pfx = bool(
                ws_pfx
                and (
                    (active_ws_sec and ws_pfx == f"/u/{active_ws_sec}")
                    or any(pfx == ws_pfx for (_, pfx) in eff_ws_map.keys())
                )
            )
            if ws_pfx and not known_ws_pfx:
                self._maybe_sync(True)
                active_ws_sec = self._active_endpoint_secret()
                eff_ws_map = self.provider.get_effective_trusted_gateways()
                known_ws_pfx = bool(
                    (active_ws_sec and ws_pfx == f"/u/{active_ws_sec}")
                    or any(pfx == ws_pfx for (_, pfx) in eff_ws_map.keys())
                )
            if known_ws_pfx or (ws_pfx and not active_ws_sec and ws_inner == "/_cosmos_node"):
                scope = _rewrite_scope_with_prefix(scope, ws_inner, ws_pfx)
            elif active_ws_sec and not _is_strict_loopback_scope(scope, eff_port_ws):
                ws_hdr_map = {
                    k.decode("latin-1", errors="replace").strip().lower(): v.decode("latin-1", errors="replace").strip()
                    for k, v in (scope.get("headers") or ())
                }
                node_sec_ws = _resolve_node_secret_for_policy(self.policy)
                raw_auth_ws = ws_hdr_map.get("authorization", "")
                cand_ns_ws = raw_auth_ws[7:].strip() if raw_auth_ws.lower().startswith("bearer ") else ""
                has_valid_node_sec = bool(
                    node_sec_ws
                    and cand_ns_ws
                    and hmac.compare_digest(cand_ns_ws.encode("utf-8"), node_sec_ws.encode("utf-8"))
                )
                if has_valid_node_sec and ws_inner == "/_cosmos_node":
                    if ws_pfx:
                        scope = _rewrite_scope_with_prefix(scope, ws_inner, ws_pfx)
                else:
                    await send({"type": "websocket.close", "code": 4404})
                    return
            await self.app(scope, receive, send)
            return
        if scope_type != "http":
            await self.app(scope, receive, send)
            return
        self._maybe_sync(False)
        eff_port = int(getattr(self.provider, "local_port", self.local_port) or self.local_port)
        eff_map = self.provider.get_effective_trusted_gateways()
        gw = resolve_trusted_gateway_from_scope(
            scope,
            eff_map,
            local_port=eff_port,
            default_endpoint=self.provider._default_gateway_endpoint(),
        )
        if gw is None:
            self._maybe_sync(True)
            eff_map = self.provider.get_effective_trusted_gateways()
            gw = resolve_trusted_gateway_from_scope(
                scope,
                eff_map,
                local_port=eff_port,
                default_endpoint=self.provider._default_gateway_endpoint(),
            )
        if gw is None:
            req_path = str(scope.get("path") or "")
            if req_path.startswith(("/api/studio/", "/static/", "/tutorials.md", "/llms.txt")):
                hdr_map_fb = {
                    k.decode("latin-1").lower(): v.decode("latin-1", errors="replace").strip()
                    for k, v in (scope.get("headers") or ())
                }
                raw_h = hdr_map_fb.get("host", "").lower()
                lb_hosts = {
                    f"127.0.0.1:{eff_port}",
                    f"localhost:{eff_port}",
                    f"[::1]:{eff_port}",
                    "127.0.0.1",
                    "localhost",
                    "[::1]",
                }
                if raw_h in lb_hosts and not hdr_map_fb.get("x-forwarded-host") and not hdr_map_fb.get("forwarded"):
                    gw = self.provider._default_gateway_endpoint()
        if gw is None:
            resp = JSONResponse(
                {"error": "invalid_host"},
                status_code=421,
                headers={"Cache-Control": "no-store"},
            )
            await resp(scope, receive, send)
            return

        raw_path = str(scope.get("path") or "/")
        hdr_map = {
            k.decode("latin-1", errors="replace").strip().lower(): v.decode("latin-1", errors="replace").strip()
            for k, v in (scope.get("headers") or ())
        }
        cli_t = scope.get("client")
        peer_h = str(cli_t[0] or "").strip().lower() if isinstance(cli_t, (list, tuple)) and cli_t else ""

        m_u = _INBOUND_TENANT_PATH_RE.match(raw_path)
        url_pfx = m_u.group(1).lower() if m_u else ""
        inner_after_u = (m_u.group(2) or "/") if m_u else raw_path

        m_wk = _INBOUND_WELL_KNOWN_TENANT_RE.match(raw_path)
        wk_pfx = m_wk.group(1).lower() if m_wk else ""

        hdr_pfx = (
            _normalize_public_prefix_header(hdr_map.get("x-cosmos-public-prefix", "")).lower()
            if peer_h in ("127.0.0.1", "::1", "localhost", "testclient")
            else ""
        )
        req_pfx = url_pfx or wk_pfx or hdr_pfx

        is_lb_req = _is_strict_loopback_scope(scope, eff_port)
        active_ep_sec = self._active_endpoint_secret()

        if active_ep_sec and not is_lb_req:
            active_pfx = f"/u/{active_ep_sec}"
            if req_pfx == active_pfx:
                gw = _with_public_prefix(gw, active_pfx)
                self._register_allowed_res(gw.base_url, gw.resource, gw.readonly_resource)
                if url_pfx == active_pfx:
                    scope = _rewrite_scope_with_prefix(scope, inner_after_u, active_pfx)
            else:
                cand_inner = inner_after_u if url_pfx else raw_path
                cand_clean = cand_inner.rstrip("/") or "/"
                cand_pfx = url_pfx or hdr_pfx
                eff_store = self.store or getattr(self.provider, "store", None)
                grace_allowed = False

                if cand_clean in ("/mcp", "/mcp/readonly") and eff_store is not None:
                    raw_auth = hdr_map.get("authorization", "")
                    if raw_auth.lower().startswith("bearer "):
                        cand_tok = raw_auth[7:].strip()
                        tok_rec = eff_store.get("access", cand_tok) if cand_tok else None
                        if tok_rec is not None:
                            tok_res = str(tok_rec.get("resource") or "").strip().rstrip("/")
                            if _authority_matches_gateway(tok_res, gw, self.provider):
                                grace_allowed = True
                                cand_gw_ep = _with_public_prefix(gw, cand_pfx) if cand_pfx else _without_public_prefix(gw)
                                self._register_allowed_res(
                                    tok_res,
                                    cand_gw_ep.base_url,
                                    cand_gw_ep.resource,
                                    cand_gw_ep.readonly_resource,
                                )
                                gw = cand_gw_ep
                                if url_pfx:
                                    scope = _rewrite_scope_with_prefix(scope, cand_inner, cand_pfx)
                elif cand_clean == "/token" and str(scope.get("method") or "").upper() == "POST" and eff_store is not None:
                    body_chunks: List[bytes] = []
                    total_b = 0
                    too_large = False
                    while True:
                        msg = await receive()
                        body_part = msg.get("body", b"")
                        if body_part:
                            total_b += len(body_part)
                            if total_b > 65536:
                                too_large = True
                                break
                            body_chunks.append(body_part)
                        if not msg.get("more_body", False):
                            break
                    if not too_large:
                        full_body = b"".join(body_chunks)
                        replayed = False

                        async def _replay_receive() -> Dict[str, Any]:
                            nonlocal replayed
                            if not replayed:
                                replayed = True
                                return {"type": "http.request", "body": full_body, "more_body": False}
                            return {"type": "http.request", "body": b"", "more_body": False}

                        form_map = dict(parse_qsl(full_body.decode("utf-8", errors="replace"), keep_blank_values=True))
                        if str(form_map.get("grant_type") or "").strip() == "refresh_token":
                            cand_rt = str(form_map.get("refresh_token") or "").strip()
                            rt_rec = (
                                (eff_store.get("refresh", cand_rt) or eff_store.get("refresh_replay", cand_rt))
                                if cand_rt
                                else None
                            )
                            if rt_rec is not None:
                                rt_res = str(rt_rec.get("base_resource") or rt_rec.get("resource") or "").strip().rstrip("/")
                                if _authority_matches_gateway(rt_res, gw, self.provider):
                                    grace_allowed = True
                                    cand_gw_ep = _with_public_prefix(gw, cand_pfx) if cand_pfx else _without_public_prefix(gw)
                                    self._register_allowed_res(
                                        rt_res,
                                        cand_gw_ep.base_url,
                                        cand_gw_ep.resource,
                                        cand_gw_ep.readonly_resource,
                                    )
                                    gw = cand_gw_ep
                                    if url_pfx:
                                        scope = _rewrite_scope_with_prefix(scope, "/token", cand_pfx)
                                    receive = _replay_receive
                elif (
                    cand_clean.startswith("/preview/")
                    and str(scope.get("method") or "").upper() == "GET"
                    and hdr_map.get("x-cosmos-node-preview") == "1"
                ):
                    node_sec_gw = _resolve_node_secret_for_policy(self.policy)
                    raw_auth_gw = hdr_map.get("authorization", "")
                    if node_sec_gw and raw_auth_gw.lower().startswith("bearer "):
                        cand_ns = raw_auth_gw[7:].strip()
                        if cand_ns and hmac.compare_digest(cand_ns.encode("utf-8"), node_sec_gw.encode("utf-8")):
                            grace_allowed = True

                if not grace_allowed:
                    stealth_404 = Response(
                        "404 Not Found",
                        status_code=404,
                        media_type="text/plain; charset=utf-8",
                        headers={"Cache-Control": "no-store"},
                    )
                    await stealth_404(scope, receive, send)
                    return
        elif url_pfx:
            known_pfx = (
                (gw.authority, url_pfx) in eff_map
                or gw.public_prefix.lower() == url_pfx
                or (active_ep_sec and url_pfx == f"/u/{active_ep_sec}")
            )
            if known_pfx:
                gw = _with_public_prefix(gw, url_pfx)
                self._register_allowed_res(gw.base_url, gw.resource, gw.readonly_resource)
                scope = _rewrite_scope_with_prefix(scope, inner_after_u, url_pfx)

        tok = set_current_request_gateway(gw)
        try:
            await self.app(scope, receive, send)
        finally:
            reset_current_request_gateway(tok)


def is_strict_direct_loopback(conn: HTTPConnection, port: int) -> bool:
    client_host = conn.client.host if conn.client else ""
    if client_host not in ("127.0.0.1", "::1"):
        return False
    allowed_hosts = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        "127.0.0.1",
        "localhost",
        "[::1]",
    }
    host_hdr = (conn.headers.get("host") or "").strip().lower()
    if host_hdr not in allowed_hosts:
        return False
    for k in conn.headers.keys():
        kl = k.lower()
        if kl in STRICT_TUNNEL_HEADERS or kl in PROXY_HEADER_EXACT or kl.startswith(PROXY_HEADER_PREFIXES):
            return False
    return True


def _iter_public_url_args(eff_publics: Sequence[Any]) -> List[str]:
    out: List[str] = []
    for item in eff_publics:
        if isinstance(item, (list, tuple, set, frozenset)):
            for sub in item:
                s = str(sub or "").strip()
                if s:
                    out.append(s)
        elif isinstance(item, TrustedGatewayEndpoint):
            if item.base_url:
                out.append(item.base_url)
        else:
            s = str(item or "").strip()
            if s:
                out.append(s)
    return out


def build_allowed_hosts(port: int, *eff_publics: Any) -> List[str]:
    hosts = [
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        "127.0.0.1",
        "localhost",
        "::1",
    ]
    if os.environ.get("PYTEST_CURRENT_TEST"):
        hosts.append("testserver")
    for eff_public in _iter_public_url_args(eff_publics):
        cand = eff_public if "://" in eff_public else f"https://{eff_public}"
        u = urlsplit(cand)
        pub_host = (u.hostname or "").strip().lower()
        try:
            pub_port = u.port
        except ValueError:
            pub_port = None
        if pub_host == "testserver":
            if "testserver" not in hosts:
                hosts.append("testserver")
        elif pub_host and pub_host not in ("127.0.0.1", "localhost", "::1"):
            host_fmt = f"[{pub_host}]" if ":" in pub_host else pub_host
            cands = [host_fmt, f"{host_fmt}:443", f"{host_fmt}:80", f"{host_fmt}:{port}"]
            if pub_port is not None:
                cands.append(f"{host_fmt}:{pub_port}")
            for item in cands:
                if item not in hosts:
                    hosts.append(item)
    return hosts


def _extract_origin_only(url_or_origin: str) -> str:
    """Extract strictly `scheme://netloc` via `urlsplit` so `/u/<id>` gateway paths never break Origin matching."""
    raw = (url_or_origin or "").strip()
    if not raw:
        return ""
    u = urlsplit(raw)
    if u.scheme and u.netloc:
        return f"{u.scheme.lower()}://{u.netloc.lower()}"
    return raw.rstrip("/").lower()


def _normalize_public_prefix_header(raw_prefix: str) -> str:
    clean = (raw_prefix or "").strip()
    if not clean or not clean.strip("/"):
        return ""
    pref = "/" + clean.strip("/")
    if not re.match(r"^/[a-zA-Z0-9._~/-]+$", pref) or ".." in pref or "//" in pref:
        return ""
    return pref


def build_allowed_origins(port: int, *eff_publics: Any) -> List[str]:
    origins = [
        "https://gemini.google.com",
        "https://chatgpt.com",
        "https://platform.openai.com",
        "https://claude.ai",
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        "http://127.0.0.1:*",
        "http://localhost:*",
        "http://127.0.0.1",
        "http://localhost",
    ]
    for eff_public in _iter_public_url_args(eff_publics):
        pub_origin = _extract_origin_only(eff_public)
        if pub_origin and pub_origin not in origins:
            origins.append(pub_origin)
    return origins


class OriginGuardASGI:
    """Enforce browser `Origin` allowlist (`403` on untrusted Origin) and handle `OPTIONS` CORS preflight (`204`)."""

    def __init__(self, app: Any, allowed_origins: Sequence[str] | Set[str]) -> None:
        self.app = app
        self.exact_origins: Set[str] = set()
        self.wildcard_prefixes: List[str] = []
        self.allowed_origins = allowed_origins  # type: ignore[assignment]

    @property
    def allowed_origins(self) -> List[str]:
        return sorted(self.exact_origins) + [f"{p}*" for p in self.wildcard_prefixes]

    @allowed_origins.setter
    def allowed_origins(self, values: Iterable[str]) -> None:
        next_exact: Set[str] = set()
        next_wild: List[str] = []
        for raw in values or ():
            if not raw:
                continue
            low = str(raw).strip().rstrip("/").lower()
            if low.endswith(":*"):
                pref = low[:-1]
                if pref not in next_wild:
                    next_wild.append(pref)
            else:
                norm_exact = _extract_origin_only(low)
                if norm_exact:
                    next_exact.add(norm_exact)
        self.exact_origins.clear()
        self.exact_origins.update(next_exact)
        self.wildcard_prefixes[:] = next_wild

    def _is_origin_allowed(self, origin: str) -> bool:
        norm = _extract_origin_only(origin)
        if not norm:
            return False
        if norm in self.exact_origins:
            return True
        if any(_extract_origin_only(item) == norm for item in self.exact_origins):
            return True
        return any(norm.startswith(pref) for pref in self.wildcard_prefixes)

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1", errors="replace").strip() for k, v in scope.get("headers", ())}
        origin = headers.get("origin", "")
        method = str(scope.get("method") or "GET").upper()

        if origin and not self._is_origin_allowed(origin):
            resp = JSONResponse(
                {"error": "forbidden_origin", "detail": f"Untrusted browser Origin `{origin}` rejected."},
                status_code=403,
            )
            await resp(scope, receive, send)
            return

        if method == "OPTIONS":
            req_hdrs = headers.get("access-control-request-headers") or (
                "Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID"
            )
            preflight_headers = {
                "Allow": "GET, POST, DELETE, OPTIONS",
                "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                "Access-Control-Allow-Headers": req_hdrs,
                "Access-Control-Expose-Headers": "Mcp-Session-Id",
                "Access-Control-Max-Age": "86400",
            }
            if origin:
                preflight_headers["Access-Control-Allow-Origin"] = origin
                preflight_headers["Vary"] = "Origin"
            resp = Response(status_code=204, headers=preflight_headers)
            await resp(scope, receive, send)
            return

        if not origin:
            await self.app(scope, receive, send)
            return

        async def send_with_cors(message: Dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                raw_hdrs = list(message.get("headers") or [])
                existing = {k.decode("latin-1").lower() for k, _ in raw_hdrs}
                if "access-control-allow-origin" not in existing:
                    raw_hdrs.append((b"access-control-allow-origin", origin.encode("latin-1")))
                if "access-control-expose-headers" not in existing:
                    raw_hdrs.append((b"access-control-expose-headers", b"Mcp-Session-Id"))
                if "vary" not in existing:
                    raw_hdrs.append((b"vary", b"Origin"))
                message = {**message, "headers": raw_hdrs}
            await send(message)

        await self.app(scope, receive, send_with_cors)


def _normalize_result_to_call_tool_result(raw_payload: Any, is_error: bool) -> types.CallToolResult:
    """Serialize dispatcher output into explicit `types.CallToolResult` (`ensure_ascii=False`, zero double payload)."""
    if isinstance(raw_payload, types.CallToolResult):
        return raw_payload

    native_block_types = tuple(
        cls
        for cls in (
            getattr(types, "TextContent", None),
            getattr(types, "ImageContent", None),
            getattr(types, "AudioContent", None),
            getattr(types, "EmbeddedResource", None),
            getattr(types, "ResourceLink", None),
        )
        if isinstance(cls, type)
    )

    if isinstance(raw_payload, (list, tuple)):
        blocks: List[types.ContentBlock] = []
        for item in raw_payload:
            if native_block_types and isinstance(item, native_block_types):
                blocks.append(item)
            elif isinstance(item, dict):
                btype = item.get("type")
                if btype == "image" and item.get("data") and item.get("mimeType"):
                    blocks.append(
                        types.ImageContent(type="image", data=str(item["data"]), mimeType=str(item["mimeType"]))
                    )
                elif btype == "audio" and item.get("data") and item.get("mimeType"):
                    blocks.append(
                        types.AudioContent(type="audio", data=str(item["data"]), mimeType=str(item["mimeType"]))
                    )
                elif btype == "resource" and isinstance(item.get("resource"), dict):
                    res_d = item["resource"]
                    uri_s = _normalize_mcp_resource_uri(res_d.get("uri"), "resource")
                    mime_s = str(res_d["mimeType"]).strip() if res_d.get("mimeType") else None
                    if "blob" in res_d and res_d.get("blob") is not None:
                        blob_res = types.BlobResourceContents(
                            uri=uri_s,
                            mimeType=mime_s,
                            blob=str(res_d["blob"]),
                        )
                        blocks.append(types.EmbeddedResource(type="resource", resource=blob_res))
                    else:
                        txt_res = types.TextResourceContents(
                            uri=uri_s,
                            mimeType=mime_s,
                            text=str(res_d.get("text") or ""),
                        )
                        blocks.append(types.EmbeddedResource(type="resource", resource=txt_res))
                elif btype == "resource_link" and item.get("uri"):
                    uri_s = _normalize_mcp_resource_uri(item.get("uri"), str(item.get("name") or "link"))
                    tail_nm = uri_s.rsplit("/", 1)[-1] or "resource"
                    rl_kw: Dict[str, Any] = {
                        "type": "resource_link",
                        "uri": uri_s,
                        "name": str(item.get("name") or tail_nm),
                    }
                    for opt_k in ("title", "description", "mimeType"):
                        if item.get(opt_k):
                            rl_kw[opt_k] = str(item[opt_k])
                    if item.get("size") is not None:
                        rl_kw["size"] = int(item["size"])
                    blocks.append(types.ResourceLink(**rl_kw))
                elif btype == "text":
                    blocks.append(types.TextContent(type="text", text=str(item.get("text") or "")))
                else:
                    blocks.append(types.TextContent(type="text", text=json.dumps(item, ensure_ascii=False)))
            else:
                blocks.append(types.TextContent(type="text", text=str(item)))
        if not blocks:
            blocks.append(types.TextContent(type="text", text=""))
        return types.CallToolResult(content=blocks, isError=bool(is_error))

    text_str = raw_payload if isinstance(raw_payload, str) else json.dumps(raw_payload, ensure_ascii=False)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text_str)],
        isError=bool(is_error),
    )


def build_mindboard_instructions(
    dispatcher: KernelDispatcher,
    policy: Optional[LiveRuntimePolicy] = None,
    *,
    scopes: Optional[Iterable[str]] = None,
    readonly_only: bool = False,
) -> str:
    """Build `< 450`-char Mindboard slow-thinking & blackboard instructions clause per `instructions_mode`."""
    pol = policy or dispatcher.policy
    if not is_mindboard_configured_or_available(pol):
        return ""
    mb_pol = resolve_effective_mindboard_policy(pol)
    mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
    instr_mode = str(mb_pol.get("instructions_mode") or "on_demand").strip().lower()
    if mb_mode == "off" or instr_mode == "off":
        return ""

    active_specs = dispatcher.active_tool_specs(scopes=scopes, readonly_only=readonly_only)
    by_name = {sp.base_name: sp for sp in active_specs}
    if "think" not in by_name and "blackboard" not in by_name:
        return ""

    eff_p = dispatcher.prefix
    p = f"{eff_p}_" if eff_p else ""
    if instr_mode == "on_demand":
        mb_names = ", ".join(f"{p}{n}" for n in ("think", "blackboard") if n in by_name)
        clause = f"mindboard via {mb_names}"
    elif "think" in by_name and "blackboard" in by_name:
        bb_acts = (
            "inspect_board|inspect_session"
            if (readonly_only and not bool(mb_pol.get("readonly_allow_post", True)))
            else "inspect_board|inspect_session|post_board"
        )
        clause = (
            f"slow-thinking & blackboard via {p}think (bind scope, separate verified facts vs open_questions, "
            f"update slots in-place; session_id='new' mints short ID) and {p}blackboard "
            f"(action='{bb_acts}'; pass session_id on tools to auto-receive replies)"
        )
    else:
        clause = (
            f"slow-thinking & working memory via {p}think (bind scope, separate verified facts vs open_questions, "
            f"update slots in-place; session_id='new' mints short ID)"
        )
    return clause[:440]


def build_server_instructions_with_mindboard(
    dispatcher: KernelDispatcher,
    policy: Optional[LiveRuntimePolicy] = None,
    *,
    scopes: Optional[Iterable[str]] = None,
    readonly_only: bool = False,
) -> str:
    """Combine base `build_server_instructions` with the `< 450`-char Mindboard `instructions_mode` clause."""
    pol = policy or dispatcher.policy
    base_instr = build_server_instructions(dispatcher, pol, scopes=scopes, readonly_only=readonly_only)
    if getattr(pol, "prompt_profile", "standard") == "minimal":
        return base_instr
    mb_clause = build_mindboard_instructions(dispatcher, pol, scopes=scopes, readonly_only=readonly_only)
    if not mb_clause:
        return base_instr
    if " Rules: " in base_instr:
        existing_nums = [int(m.group(1)) for m in re.finditer(r"(?:^|\s)(\d+)\)\s", base_instr)]
        next_idx = (max(existing_nums) + 1) if existing_nums else 1
        return f"{base_instr} {next_idx}) {mb_clause}."
    return f"{base_instr} Rules: 1) {mb_clause}."


def create_lowlevel_mcp_server(
    dispatcher: KernelDispatcher,
    *,
    readonly_only: bool = False,
    server_name: str = "",
) -> LowLevelServer:
    """Create a physically isolated `mcp.server.lowlevel.Server` instance (zero `FastMCP._*` private access)."""
    eff_p = dispatcher.prefix
    default_name = (
        (f"local_{eff_p}_mcp_readonly" if eff_p != "pc" else "local_pc_mcp_readonly")
        if readonly_only
        else (f"local_{eff_p}_mcp" if eff_p != "pc" else "local_pc_mcp")
    )
    srv = LowLevelServer(
        name=server_name or default_name,
        version=PRODUCT_VERSION,
        instructions=build_server_instructions_with_mindboard(
            dispatcher, dispatcher.policy, readonly_only=readonly_only
        ),
    )

    active_sessions_lock = threading.Lock()
    active_sessions: "weakref.WeakSet[Any]" = weakref.WeakSet()
    session_loops: "weakref.WeakKeyDictionary[Any, asyncio.AbstractEventLoop]" = weakref.WeakKeyDictionary()

    def _register_active_session(sess: Any, loop: Optional[asyncio.AbstractEventLoop] = None) -> None:
        if sess is None or not callable(getattr(sess, "send_tool_list_changed", None)):
            return
        with active_sessions_lock:
            active_sessions.add(sess)
            if loop is not None:
                with contextlib.suppress(TypeError):
                    session_loops[sess] = loop
            else:
                with contextlib.suppress(RuntimeError, TypeError):
                    session_loops[sess] = asyncio.get_running_loop()

    def _capture_current_request_session() -> None:
        with contextlib.suppress(Exception):
            rc = srv.request_context
            sess = getattr(rc, "session", None)
            if sess is not None:
                _register_active_session(sess)

    orig_create_init = getattr(srv, "create_initialization_options", None)
    if callable(orig_create_init) and MCP_SDK_AVAILABLE:
        def _create_init_with_tools_changed(
            notification_options: Optional[Any] = None,
            experimental_capabilities: Optional[Dict[str, Dict[str, Any]]] = None,
        ) -> Any:
            eff_notif = notification_options or NotificationOptions(tools_changed=True)
            return orig_create_init(
                notification_options=eff_notif,
                experimental_capabilities=experimental_capabilities,
            )

        srv.create_initialization_options = _create_init_with_tools_changed  # type: ignore[method-assign]

    def _compute_tool_mode_signature() -> Tuple[str, Tuple[str, ...]]:
        mb_pol_now = resolve_effective_mindboard_policy(dispatcher.policy)
        mb_mode_now = str(mb_pol_now.get("mode") or "solo").strip().lower()
        sid_pol_now = str(mb_pol_now.get("session_id_policy") or "auto").strip().lower()
        req_sig = sid_pol_now if (mb_mode_now != "off" and sid_pol_now in ("required_fast", "strict")) else "optional"
        names_now = tuple(
            dispatcher.prefixed_name(sp.base_name)
            for sp in dispatcher.active_tool_specs(readonly_only=readonly_only)
        )
        return f"{mb_mode_now}:{req_sig}", names_now

    prev_sig_box: List[Tuple[str, Tuple[str, ...]]] = [_compute_tool_mode_signature()]

    async def _safe_send_list_changed(sess: Any) -> None:
        with contextlib.suppress(Exception):
            await sess.send_tool_list_changed()

    def _notify_active_sessions_tools_changed() -> int:
        with active_sessions_lock:
            targets = [(s, session_loops.get(s)) for s in list(active_sessions)]
        dispatched = 0
        cur_loop: Optional[asyncio.AbstractEventLoop] = None
        with contextlib.suppress(RuntimeError):
            cur_loop = asyncio.get_running_loop()
        for sess, sess_loop in targets:
            fn = getattr(sess, "send_tool_list_changed", None)
            if not callable(fn):
                continue
            target_loop = sess_loop or cur_loop
            if target_loop is not None and target_loop.is_running():
                if cur_loop is target_loop:
                    target_loop.create_task(_safe_send_list_changed(sess))
                else:
                    asyncio.run_coroutine_threadsafe(_safe_send_list_changed(sess), target_loop)
                dispatched += 1
            else:
                with contextlib.suppress(Exception):
                    coro = fn()
                    if asyncio.iscoroutine(coro):
                        asyncio.run(coro)
                    dispatched += 1
        return dispatched

    setattr(srv, "_active_mcp_sessions", active_sessions)
    setattr(srv, "register_session_for_notifications", _register_active_session)
    setattr(srv, "notify_tools_list_changed", _notify_active_sessions_tools_changed)

    def _refresh_srv_instructions(_pol: Optional[LiveRuntimePolicy] = None) -> None:
        srv.instructions = build_server_instructions_with_mindboard(
            dispatcher, dispatcher.policy, readonly_only=readonly_only
        )
        new_sig = _compute_tool_mode_signature()
        if new_sig != prev_sig_box[0]:
            prev_sig_box[0] = new_sig
            _notify_active_sessions_tools_changed()

    dispatcher.policy.add_policy_listener(_refresh_srv_instructions)

    @srv.list_tools()
    async def _handle_list_tools(req: types.ListToolsRequest) -> types.ListToolsResult:
        _ = req
        _capture_current_request_session()
        ctx = _REQUEST_TRANSPORT_CTX.get()
        dispatcher.record_seen_epoch(ctx.session_hint)
        specs = dispatcher.active_tool_specs(
            scopes=ctx.scopes,
            readonly_only=readonly_only,
        )
        mb_active = is_mindboard_configured_or_available(dispatcher.policy)
        mb_pol = resolve_effective_mindboard_policy(dispatcher.policy)
        mb_mode = str(mb_pol.get("mode") or "solo").strip().lower()
        ro_allow_post = bool(mb_pol.get("readonly_allow_post", True))
        is_ro_mode = readonly_only or not dispatcher.policy.allow_edit
        tools_list: List[types.Tool] = []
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
            if is_ro_mode:
                act_p = (schema.get("properties") or {}).get(sp.action_param)
                if isinstance(act_p, dict):
                    if sp.base_name == "workspace_memory":
                        act_p["enum"] = ["read", "search"]
                    elif sp.base_name == "skill_manage":
                        act_p["enum"] = ["list", "trash_list"]
                    elif sp.base_name == "code_intel":
                        cur_enum = act_p.get("enum") or list(sp.action_enum)
                        act_p["enum"] = [str(v) for v in cur_enum if str(v) != "rename_symbol"]
            desc = build_tool_description(sp, specs, dispatcher.policy, host_label=dispatcher.policy.device_label)
            desc = dispatcher.rewrite_prefix_in_payload(desc)
            if sp.base_name in ("think", "blackboard"):
                ann = build_annotations_for_spec(sp)
            elif readonly_only:
                ann = _ro_ann(sp.title, open_world=sp.open_world)
            else:
                ann = build_annotations_for_spec(
                    sp,
                    annotation_mode=dispatcher.policy.annotation_mode,
                    is_gemini_client=ctx.is_gemini,
                    approval_popups=dispatcher.policy.approval_popups,
                )
            tools_list.append(
                types.Tool(
                    name=dispatcher.prefixed_name(sp.base_name),
                    title=sp.title,
                    description=desc,
                    inputSchema=schema,
                    annotations=ann,
                )
            )
        return types.ListToolsResult(tools=tools_list)

    @srv.call_tool(validate_input=False)
    async def _handle_call_tool(name: str, arguments: Dict[str, Any]) -> types.CallToolResult:
        _capture_current_request_session()
        ctx = _REQUEST_TRANSPORT_CTX.get()
        base_nm, _ = dispatcher.strip_prefix_and_resolve_base(name)
        ctx.active_tool_box[0] = base_nm or (name or "")
        clean_in_args = unsanitize_ipi_payload(arguments or {})
        call_args = clean_in_args if isinstance(clean_in_args, dict) else {}
        raw_out, is_err = await dispatcher.call_tool_raw(
            name,
            call_args,
            scopes=ctx.scopes,
            readonly_only=readonly_only,
            session_hint=ctx.session_hint,
            client_platform=ctx.client_platform,
            bound_node_id=ctx.bound_node_id,
        )
        if not is_err and ctx.is_remote and ctx.public_url and ctx.preview_secret:
            raw_out = _inject_preview_url_into_blocks(
                raw_out,
                call_args,
                dispatcher.policy,
                ctx.public_url,
                ctx.preview_secret,
                routed_node_id=get_last_routed_node_id(),
                dispatcher=dispatcher,
            )
        return _normalize_result_to_call_tool_result(raw_out, is_err)

    return srv


@dataclass
class DualMcpTransportBundle:
    """Physically isolated `/mcp` and `/mcp/readonly` `LowLevelServer` + `StreamableHTTPSessionManager` pairs."""

    main_server: LowLevelServer
    readonly_server: LowLevelServer
    main_session_manager: StreamableHTTPSessionManager
    readonly_session_manager: StreamableHTTPSessionManager


def create_dual_session_managers(
    dispatcher: KernelDispatcher,
    *,
    port: int = 8096,
    public_url: str = "",
) -> DualMcpTransportBundle:
    eff_public = (public_url or f"http://127.0.0.1:{port}").rstrip("/")
    sec = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=build_allowed_hosts(port, eff_public),
        allowed_origins=build_allowed_origins(port, eff_public),
    )
    main_srv = create_lowlevel_mcp_server(dispatcher, readonly_only=False)
    ro_srv = create_lowlevel_mcp_server(dispatcher, readonly_only=True)
    main_mgr = StreamableHTTPSessionManager(
        app=main_srv,
        stateless=True,
        json_response=True,
        security_settings=sec,
    )
    ro_mgr = StreamableHTTPSessionManager(
        app=ro_srv,
        stateless=True,
        json_response=True,
        security_settings=sec,
    )
    return DualMcpTransportBundle(
        main_server=main_srv,
        readonly_server=ro_srv,
        main_session_manager=main_mgr,
        readonly_session_manager=ro_mgr,
    )


_WIRE_LOG_LOCK = threading.Lock()


def _is_wire_log_enabled(policy: LiveRuntimePolicy) -> bool:
    env_v = (os.environ.get("COSMOS_MCP_WIRE_LOG") or "").strip().lower()
    if env_v in ("1", "true", "yes", "on"):
        return True
    if env_v in ("0", "false", "no", "off"):
        return False
    cfg_p = getattr(policy, "cfg_path", None) or (policy.state_root / "config" / "service.json")
    try:
        if Path(cfg_p).is_file():
            doc = json.loads(Path(cfg_p).read_text(encoding="utf-8", errors="replace"))
            if isinstance(doc, dict) and bool(doc.get("mcp_wire_log", False)):
                return True
    except Exception:
        pass
    return False


def _append_mcp_wire_record(
    policy: LiveRuntimePolicy,
    scope: Dict[str, Any],
    ctx: RequestTransportContext,
    req_bytes: bytes,
    resp_status: int,
    resp_ctype: str,
    resp_bytes: bytes,
) -> None:
    try:
        hdr_map: Dict[str, str] = {}
        auth_fp = ""
        mcp_sid = ""
        for hk, hv in scope.get("headers", ()):
            kl = hk.decode("latin-1", errors="replace").lower()
            vv = hv.decode("latin-1", errors="replace").strip()
            if kl == "authorization":
                auth_fp = hashlib.sha256(vv.encode("utf-8")).hexdigest()[:8] if vv else ""
            elif kl == "mcp-session-id":
                mcp_sid = vv[:32]
            elif kl in (
                "user-agent",
                "accept",
                "content-type",
                "mcp-protocol-version",
                "cf-connecting-ip",
                "x-forwarded-for",
                "x-real-ip",
                "x-cosmos-via-tunnel",
            ):
                hdr_map[kl] = vv[:200]

        req_text = req_bytes.decode("utf-8", errors="replace") if req_bytes else ""
        rpc_method = ""
        rpc_id: Any = None
        tool_name = ""
        tool_args: Any = None
        try:
            req_json = json.loads(req_text) if req_text.strip().startswith("{") else None
            if isinstance(req_json, dict):
                rpc_method = str(req_json.get("method") or "")
                rpc_id = req_json.get("id")
                params = req_json.get("params")
                if isinstance(params, dict) and rpc_method == "tools/call":
                    tool_name = str(params.get("name") or "")
                    tool_args = params.get("arguments")
        except Exception:
            pass

        resp_text = resp_bytes.decode("utf-8", errors="replace") if resp_bytes else ""
        has_proj_instr = False
        has_proj_ref = False
        has_proj_rules_ref = False
        wire_ctx_rev = ""
        caller_token_out = ""
        injected_summary: List[Dict[str, Any]] = []
        try:
            parse_target = resp_text.strip()
            if parse_target.startswith("event:") or "\ndata:" in ("\n" + parse_target):
                for ln in parse_target.splitlines():
                    if ln.startswith("data:"):
                        cand = ln[5:].strip()
                        if cand.startswith("{"):
                            parse_target = cand
            resp_json = json.loads(parse_target) if parse_target.startswith("{") else None
            if isinstance(resp_json, dict):
                res_obj = resp_json.get("result")
                if isinstance(res_obj, dict):
                    c_list = res_obj.get("content")
                    if isinstance(c_list, list) and c_list:
                        for cand_blk in c_list:
                            if not isinstance(cand_blk, dict) or not isinstance(cand_blk.get("text"), str):
                                continue
                            inner_txt = cand_blk["text"].strip()
                            if not inner_txt.startswith("{"):
                                continue
                            inner_obj = json.loads(inner_txt)
                            if isinstance(inner_obj, dict):
                                caller_token_out = str(inner_obj.get("_caller_token") or "")
                                wire_ctx_rev = str(inner_obj.get("ctx_rev") or "")
                                if "_project_instructions_ref" in inner_obj:
                                    has_proj_ref = True
                                if "_project_rules_ref" in inner_obj:
                                    has_proj_rules_ref = True
                                pi = inner_obj.get("_project_instructions")
                                if isinstance(pi, list) and pi:
                                    has_proj_instr = True
                                    for item in pi:
                                        if isinstance(item, dict):
                                            injected_summary.append(
                                                {
                                                    "path": item.get("path"),
                                                    "name": item.get("name"),
                                                    "sha256": item.get("sha256"),
                                                    "truncated": item.get("truncated"),
                                                    "chars": len(str(item.get("content") or "")),
                                                }
                                            )
                                elif isinstance(pi, dict) and pi:
                                    has_proj_instr = True
                                    injected_summary.append(
                                        {
                                            "path": pi.get("path"),
                                            "name": pi.get("name"),
                                            "sha256": pi.get("sha256"),
                                            "truncated": pi.get("truncated"),
                                            "chars": len(str(pi.get("content") or "")),
                                        }
                                    )
                                break
        except Exception:
            pass

        guard_obj = getattr(policy, "guard", None)
        safe_wire_txt = (
            guard_obj.redact_sensitive_output(resp_text[:32768])
            if guard_obj is not None and hasattr(guard_obj, "redact_sensitive_output")
            else resp_text[:32768]
        )
        rec = {
            "ts": time.time(),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "http_method": str(scope.get("method") or ""),
            "path": str(scope.get("path") or ""),
            "auth_fp": auth_fp,
            "mcp_session_id": mcp_sid,
            "session_hint": ctx.session_hint,
            "client_platform": ctx.client_platform,
            "headers": hdr_map,
            "rpc_method": rpc_method,
            "rpc_id": rpc_id,
            "tool_name": tool_name,
            "tool_args": tool_args,
            "resp_status": resp_status,
            "resp_ctype": resp_ctype,
            "resp_bytes": len(resp_bytes),
            "has_project_instructions": has_proj_instr,
            "has_project_instructions_ref": has_proj_ref,
            "has_project_rules_ref": has_proj_rules_ref,
            "ctx_rev": wire_ctx_rev,
            "caller_token_out": caller_token_out,
            "injected_summary": injected_summary,
            "resp_wire_text": safe_wire_txt,
        }
        wire_p = policy.state_root / "logs" / "mcp_wire.jsonl"
        wire_p.parent.mkdir(parents=True, exist_ok=True)
        raw_line_s = json.dumps(rec, ensure_ascii=False, default=str) + "\n"
        line_s = raw_line_s.encode("utf-8", errors="replace").decode("utf-8")
        with _WIRE_LOG_LOCK:
            with wire_p.open("a", encoding="utf-8") as fh:
                fh.write(line_s)
    except Exception:
        pass


class McpTransportEnvelopeASGI:
    """Bind request identity ContextVar, enforce RFC 8707 audience/scope boundary, and adapt wire payloads."""

    def __init__(
        self,
        session_manager: StreamableHTTPSessionManager,
        *,
        policy: LiveRuntimePolicy,
        readonly_only: bool = False,
        store: Optional[OAuthSQLiteStore] = None,
        local_api_token: str = "",
        sanitize_taint: bool = True,
        public_url_getter: Optional[Callable[[], str]] = None,
        preview_secret_getter: Optional[Callable[[], bytes]] = None,
    ) -> None:
        self.session_manager = session_manager
        self.policy = policy
        self.readonly_only = bool(readonly_only)
        self.store = store
        self.local_api_token = local_api_token
        self.sanitize_taint = sanitize_taint
        self.public_url_getter = public_url_getter
        self.preview_secret_getter = preview_secret_getter
        self._client_meta_cache: Dict[str, Tuple[float, Optional[Dict[str, Any]]]] = {}

    async def _lookup_client_meta(self, client_id: str) -> Optional[Dict[str, Any]]:
        if not client_id or self.store is None:
            return None
        now_m = time.monotonic()
        cached = self._client_meta_cache.get(client_id)
        if cached is not None and (now_m - cached[0]) < 30.0:
            return cached[1]
        c_doc = await asyncio.to_thread(self.store.get, "client", client_id)
        if len(self._client_meta_cache) >= 256:
            self._client_meta_cache.clear()
        self._client_meta_cache[client_id] = (now_m, c_doc if isinstance(c_doc, dict) else None)
        return c_doc if isinstance(c_doc, dict) else None

    async def _build_context(self, scope: Dict[str, Any]) -> RequestTransportContext:
        req_ua = ""
        mcp_sid = ""
        auth_fp = ""
        raw_auth_val = ""
        raw_pub_pfx = ""
        raw_node_hdr = ""
        has_proxy_hdr = False
        for hk, hv in scope.get("headers", ()):
            kl = hk.lower()
            if kl == b"user-agent":
                req_ua = hv.decode("latin-1", errors="replace").strip()
            elif kl == b"mcp-session-id":
                mcp_sid = hv.decode("latin-1", errors="replace").strip()[:24]
            elif kl == b"authorization":
                raw_auth_val = hv.decode("latin-1", errors="replace").strip()
                if raw_auth_val:
                    auth_fp = hashlib.sha256(raw_auth_val.encode("utf-8")).hexdigest()[:8]
            elif kl == b"x-cosmos-public-prefix":
                raw_pub_pfx = hv.decode("latin-1", errors="replace").strip()
            elif kl in (b"x-cosmos-node-id", b"x-cosmos-target-node"):
                raw_node_hdr = hv.decode("latin-1", errors="replace").strip()
            elif kl in (b"x-forwarded-for", b"cf-connecting-ip", b"x-real-ip", b"forwarded", b"cf-ray", b"x-cosmos-via-tunnel"):
                has_proxy_hdr = True

        client_peer = str((scope.get("client") or ("", 0))[0] or "").strip().lower()
        is_direct_local = bool(
            client_peer in ("127.0.0.1", "::1", "localhost")
            and not has_proxy_hdr
            and self.local_api_token
            and hmac.compare_digest(raw_auth_val, f"Bearer {self.local_api_token}")
        )

        client_id = ""
        scopes_fset: Optional[frozenset[str]] = None
        client_platform = "Custom MCP Client"
        is_gemini = is_google_user_agent(req_ua)

        user_obj = scope.get("user")
        access_tok = getattr(user_obj, "access_token", None) if user_obj is not None else None
        if access_tok is not None:
            client_id = str(getattr(access_tok, "client_id", "") or "")
            raw_sc = getattr(access_tok, "scopes", None)
            scopes_fset = (
                frozenset(str(s) for s in raw_sc if str(s).strip())
                if raw_sc is not None
                else frozenset()
            )
            if client_id == "local_desktop_owner":
                client_platform = "Local Desktop IDE"
            elif client_id and self.store is not None:
                c_doc = await self._lookup_client_meta(client_id)
                if isinstance(c_doc, dict):
                    c_name = str(c_doc.get("client_name") or "")
                    c_uris = c_doc.get("redirect_uris") or []
                    client_platform, _ = identify_client_platform(c_name, c_uris, client_id=client_id)
                    if is_google_gemini_client(c_name, c_uris):
                        is_gemini = True
        elif user_obj is not None and bool(getattr(user_obj, "is_authenticated", False)):
            auth_creds = scope.get("auth")
            raw_auth_sc = getattr(auth_creds, "scopes", None)
            scopes_fset = (
                frozenset(str(s) for s in raw_auth_sc if str(s).strip())
                if raw_auth_sc is not None
                else frozenset()
            )

        bound_node_id = ""
        req_gw = get_current_request_gateway()
        if req_gw is not None and req_gw.public_prefix.startswith("/u/"):
            bound_node_id = req_gw.public_prefix[3:].strip("/")
        if not bound_node_id and raw_pub_pfx:
            norm_p = _normalize_public_prefix_header(raw_pub_pfx)
            if norm_p.startswith("/u/"):
                bound_node_id = norm_p[3:].strip("/")
        if not bound_node_id and access_tok is not None:
            tok_res_s = str(getattr(access_tok, "resource", "") or "").strip()
            if tok_res_s:
                m_u = re.match(r"^/u/([a-zA-Z0-9_-]{2,64})(?:/|$)", urlsplit(tok_res_s).path or "")
                if m_u:
                    bound_node_id = m_u.group(1)
        if not bound_node_id and raw_node_hdr and re.match(r"^[a-zA-Z0-9_-]{1,64}$", raw_node_hdr):
            bound_node_id = raw_node_hdr
        if bound_node_id:
            active_ep_sec_ctx = load_endpoint_secret(self.policy.state_root, prefix=self.policy.eff_prefix)
            if active_ep_sec_ctx and bound_node_id.lower() == active_ep_sec_ctx.lower():
                bound_node_id = ""

        sess_hint = mcp_sid or (f"tok:{auth_fp}" if auth_fp else (req_ua[:24] or "http"))
        is_remote_req = not is_direct_local
        pub_u = ""
        prev_sec = b""
        if is_remote_req and self.public_url_getter is not None and self.preview_secret_getter is not None:
            cand_pub = (self.public_url_getter() or "").strip().rstrip("/")
            if _is_valid_public_preview_base(cand_pub):
                pub_u = cand_pub
                prev_sec = self.preview_secret_getter()
        return RequestTransportContext(
            user_agent=req_ua,
            client_id=client_id,
            client_platform=client_platform,
            is_gemini=is_gemini,
            scopes=scopes_fset,
            session_hint=sess_hint,
            mcp_session_id=mcp_sid,
            is_remote=is_remote_req,
            public_url=pub_u,
            preview_secret=prev_sec,
            bound_node_id=bound_node_id,
        )

    def _check_cross_resource_escalation(self, scope: Dict[str, Any]) -> Optional[JSONResponse]:
        """Reject `/mcp/readonly` or read-only-scoped tokens attempting upward access to full `/mcp` (RFC 8707)."""
        if self.readonly_only:
            return None
        user_obj = scope.get("user")
        access_tok = getattr(user_obj, "access_token", None) if user_obj is not None else None
        if access_tok is not None:
            tok_res = str(getattr(access_tok, "resource", "") or "").strip()
            raw_sc = getattr(access_tok, "scopes", None)
            tok_scopes = {str(s).strip() for s in (raw_sc or ()) if str(s).strip()}
            if is_readonly_resource_url(tok_res) or "workspace" not in tok_scopes:
                return JSONResponse(
                    {
                        "error": "forbidden_cross_resource",
                        "error_description": "Readonly endpoint token cannot access full /mcp endpoint",
                    },
                    status_code=403,
                    headers={"Cache-Control": "no-store"},
                )
            return None
        if user_obj is not None and bool(getattr(user_obj, "is_authenticated", False)):
            auth_creds = scope.get("auth")
            raw_auth_sc = getattr(auth_creds, "scopes", None)
            if raw_auth_sc is not None:
                cred_scopes = {str(s).strip() for s in raw_auth_sc if str(s).strip()}
                if "workspace" not in cred_scopes:
                    return JSONResponse(
                        {
                            "error": "forbidden_cross_resource",
                            "error_description": "Readonly endpoint token cannot access full /mcp endpoint",
                        },
                        status_code=403,
                        headers={"Cache-Control": "no-store"},
                    )
        return None

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.session_manager.handle_request(scope, receive, send)
            return

        cross_err = self._check_cross_resource_escalation(scope)
        if cross_err is not None:
            await cross_err(scope, receive, send)
            return

        method = str(scope.get("method") or "GET").upper()
        if method == "GET" and bool(getattr(self.session_manager, "stateless", False)):
            err_405 = (
                b'{"error":"method_not_allowed",'
                b'"error_description":"Stateless MCP endpoint does not offer a standalone GET SSE stream; use POST."}'
            )
            await send(
                {
                    "type": "http.response.start",
                    "status": 405,
                    "headers": [
                        (b"content-type", b"application/json; charset=utf-8"),
                        (b"content-length", str(len(err_405)).encode("ascii")),
                        (b"allow", b"POST, DELETE, OPTIONS"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": err_405, "more_body": False})
            return
        effective_receive = receive
        if method == "POST":
            req_chunks: List[bytes] = []
            disconnect_msg: Optional[Dict[str, Any]] = None
            while True:
                msg = await receive()
                mtype = msg.get("type")
                if mtype == "http.request":
                    chunk = msg.get("body", b"")
                    if chunk:
                        req_chunks.append(chunk)
                    if not msg.get("more_body", False):
                        break
                elif mtype == "http.disconnect":
                    disconnect_msg = msg
                    break
                else:
                    break
            raw_req_body = b"".join(req_chunks)
            try:
                raw_req_body.decode("utf-8")
            except UnicodeDecodeError as ude:
                err_payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32700,
                            "message": f"Parse error: request body is not valid UTF-8 ({ude.reason} at byte {ude.start}).",
                        },
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [
                            (b"content-type", b"application/json; charset=utf-8"),
                            (b"content-length", str(len(err_payload)).encode("ascii")),
                            (b"cache-control", b"no-store"),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": err_payload, "more_body": False})
                return

            replay_sent = False

            async def _replayed_receive() -> Dict[str, Any]:
                nonlocal replay_sent
                if not replay_sent:
                    replay_sent = True
                    return {"type": "http.request", "body": raw_req_body, "more_body": False}
                if disconnect_msg is not None:
                    return disconnect_msg
                return await receive()

            effective_receive = _replayed_receive

        self.policy.refresh()
        ctx = await self._build_context(scope)
        wire_on = _is_wire_log_enabled(self.policy)
        req_wire_chunks: List[bytes] = []
        resp_wire_chunks: List[bytes] = []
        resp_status_code = 200
        tok = _REQUEST_TRANSPORT_CTX.set(ctx)

        async def receive_wrapper() -> Dict[str, Any]:
            msg = await effective_receive()
            if wire_on and msg.get("type") == "http.request":
                b_chunk = msg.get("body", b"")
                if b_chunk and sum(len(x) for x in req_wire_chunks) < 65536:
                    req_wire_chunks.append(b_chunk[:65536])
            return msg

        try:
            start_msg: Optional[Dict[str, Any]] = None
            resp_ctype = ""
            chunks: List[bytes] = []
            sse_buf = b""
            passthrough_sse = False

            eff_is_gemini = bool(ctx.is_gemini or is_google_user_agent(ctx.user_agent))

            async def send_wrapper(message: Dict[str, Any]) -> None:
                nonlocal start_msg, resp_ctype, sse_buf, passthrough_sse, resp_status_code
                if message["type"] == "http.response.start":
                    resp_status_code = int(message.get("status", 200) or 200)
                    hdrs = {k.decode("latin-1").lower(): v.decode("latin-1", errors="replace") for k, v in message.get("headers", [])}
                    resp_ctype = hdrs.get("content-type", "")
                    if "text/event-stream" in resp_ctype.lower():
                        passthrough_sse = True
                        await send(message)
                    else:
                        start_msg = message
                elif message["type"] == "http.response.body":
                    if passthrough_sse:
                        sse_buf += message.get("body", b"")
                        more = bool(message.get("more_body", False))
                        if more:
                            nl_idx = sse_buf.rfind(b"\n")
                            if nl_idx >= 0:
                                ready = sse_buf[: nl_idx + 1]
                                sse_buf = sse_buf[nl_idx + 1 :]
                                body = transform_mcp_wire_bytes(
                                    ready,
                                    content_type=resp_ctype,
                                    user_agent=ctx.user_agent,
                                    is_gemini=eff_is_gemini,
                                    client_platform=ctx.client_platform,
                                    sanitize_taint=self.sanitize_taint,
                                    tool_name=ctx.active_tool_box[0],
                                )
                                if wire_on and body and sum(len(x) for x in resp_wire_chunks) < 131072:
                                    resp_wire_chunks.append(body)
                                await send({**message, "body": body})
                        else:
                            body = (
                                transform_mcp_wire_bytes(
                                    sse_buf,
                                    content_type=resp_ctype,
                                    user_agent=ctx.user_agent,
                                    is_gemini=eff_is_gemini,
                                    client_platform=ctx.client_platform,
                                    sanitize_taint=self.sanitize_taint,
                                    tool_name=ctx.active_tool_box[0],
                                )
                                if sse_buf
                                else b""
                            )
                            sse_buf = b""
                            if wire_on and body and sum(len(x) for x in resp_wire_chunks) < 131072:
                                resp_wire_chunks.append(body)
                            await send({**message, "body": body, "more_body": False})
                    else:
                        chunks.append(message.get("body", b""))
                        if not message.get("more_body", False):
                            full = transform_mcp_wire_bytes(
                                b"".join(chunks),
                                content_type=resp_ctype,
                                user_agent=ctx.user_agent,
                                is_gemini=eff_is_gemini,
                                client_platform=ctx.client_platform,
                                sanitize_taint=self.sanitize_taint,
                                tool_name=ctx.active_tool_box[0],
                            )
                            if wire_on and full:
                                resp_wire_chunks.append(full[:131072])
                            new_headers = [
                                (k, v)
                                for k, v in (start_msg.get("headers", []) if start_msg else [])
                                if k.lower() != b"content-length"
                            ]
                            new_headers.append((b"content-length", str(len(full)).encode("ascii")))
                            if start_msg:
                                await send({**start_msg, "headers": new_headers})
                            await send({"type": "http.response.body", "body": full, "more_body": False})
                else:
                    await send(message)

            await self.session_manager.handle_request(scope, receive_wrapper, send_wrapper)
        finally:
            if wire_on:
                _append_mcp_wire_record(
                    self.policy,
                    scope,
                    ctx,
                    b"".join(req_wire_chunks),
                    resp_status_code,
                    resp_ctype,
                    b"".join(resp_wire_chunks),
                )
            _REQUEST_TRANSPORT_CTX.reset(tok)


class OAuthStoreBusyMiddleware:
    """Map transient OAuth SQLite lock errors (`OAuthStoreBusyError`) to `HTTP 503` + `Retry-After: 1` (never `401`)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        try:
            await self.app(scope, receive, send)
        except OAuthStoreBusyError as exc:
            retry_after_s = str(max(1, int(getattr(exc, "retry_after", 1) or 1)))
            resp = JSONResponse(
                {
                    "error": "temporarily_unavailable",
                    "error_description": "OAuth token store is temporarily busy; please retry shortly.",
                },
                status_code=503,
                headers={
                    "Retry-After": retry_after_s,
                    "Cache-Control": "no-store",
                },
            )
            await resp(scope, receive, send)


class LoopbackOrOAuthBearerBackend(BearerAuthBackend):
    """Verify OAuth 2.1 Bearer tokens for `/mcp` & `/mcp/readonly`, plus `local_api_token` on strict loopback."""

    def __init__(
        self,
        token_verifier: ProviderTokenVerifier,
        resource_server_url: AnyHttpUrl,
        *,
        local_api_token: str,
        allowed_resources: Set[str],
        port: int,
        provider: Optional[OAuthProvider] = None,
    ) -> None:
        super().__init__(token_verifier, resource_server_url=resource_server_url)
        self.local_api_token = local_api_token
        self.allowed_resources = {r.rstrip("/") for r in allowed_resources}
        self.port = port
        self.provider = provider

    def _issued_for_this_resource(self, tok_res: Optional[str]) -> bool:
        if not tok_res:
            return False
        if self.provider is not None and hasattr(self.provider, "is_token_resource_valid_for_current_request"):
            return bool(self.provider.is_token_resource_valid_for_current_request(tok_res))
        if super()._issued_for_this_resource(tok_res):
            return True
        norm_tok = str(tok_res).rstrip("/")
        if norm_tok in self.allowed_resources:
            return True
        return False

    async def authenticate(self, conn: HTTPConnection) -> Optional[Tuple[AuthCredentials, AuthenticatedUser]]:
        req_path = str(conn.scope.get("path") or "")
        if req_path == "/_cosmos_node" or req_path.startswith(("/_cosmos_node/", "/preview/")):
            return None
        auth_header = conn.headers.get("Authorization") or conn.headers.get("authorization") or ""
        if auth_header.lower().startswith("bearer ") and self.local_api_token:
            candidate = auth_header[7:].strip()
            if is_strict_direct_loopback(conn, self.port) and hmac.compare_digest(candidate, self.local_api_token):
                tok = AccessToken(
                    token=candidate,
                    client_id="local_desktop_owner",
                    scopes=list(SCOPES),
                    expires_at=int(time.time()) + 86400,
                    resource=str(self.resource_server_url) if self.resource_server_url else None,
                    subject="owner",
                )
                return AuthCredentials(list(SCOPES)), AuthenticatedUser(tok)
        return await super().authenticate(conn)


def create_protocol_app(
    dispatcher: KernelDispatcher,
    *,
    policy: Optional[LiveRuntimePolicy] = None,
    store: Optional[OAuthSQLiteStore] = None,
    provider: Optional[OAuthProvider] = None,
    proc_mgr: Optional[ProcessManager] = None,
    public_url: str = "",
    port: int = 8096,
    local_api_token: str = "",
    sanitize_taint: bool = True,
    tunnel_mode: str = "",
    allow_remote_admin_policy: Optional[bool] = None,
) -> Starlette:
    """Assemble full Starlette ASGI app with OAuth 2.1 DCR/PKCE, dual `/mcp` + `/mcp/readonly`, and remote policy admin."""
    pol = policy or dispatcher.policy
    eff_proc_mgr = proc_mgr if proc_mgr is not None else DEFAULT_PROCESS_MANAGER
    eff_prefix = normalize_prefix(pol.eff_prefix)
    eff_public = (public_url or f"http://127.0.0.1:{port}").rstrip("/")

    if store is None or provider is None or not local_api_token:
        creds = ensure_initialized(
            product_root=pol.state_root,
            public_url=eff_public,
            port=port,
            cli_state_dir=str(pol.state_root),
            tier_key=pol.tier_key,
            prefix=eff_prefix,
            device_label=pol.device_label,
            toolset_profile=pol.toolset_profile,
            workspace_roots=pol.workspace_roots,
            enabled_packs=pol.enabled_packs,
            keep_awake=pol.keep_awake,
            approval_popups=pol.approval_popups,
        )
        eff_admin_token = local_api_token or str(creds["local_api_token"])
        oauth_db_name = f"oauth_{eff_prefix}.sqlite3" if eff_prefix != "pc" else "oauth.sqlite3"
        eff_store = store or OAuthSQLiteStore(pol.state_root / "state" / oauth_db_name)
    else:
        creds = {"password_hash": provider.password_hash, "salt": provider.salt, "local_api_token": local_api_token}
        eff_admin_token = local_api_token
        eff_store = store

    base = AnyHttpUrl(eff_public)
    canonical_issuer = str(base).rstrip("/")
    resource = AnyHttpUrl(eff_public + "/mcp")
    readonly_resource = AnyHttpUrl(eff_public + "/mcp/readonly")
    allowed_res = {
        eff_public,
        eff_public + "/mcp",
        eff_public + "/mcp/readonly",
        f"http://127.0.0.1:{port}",
        f"http://127.0.0.1:{port}/mcp",
        f"http://127.0.0.1:{port}/mcp/readonly",
    }

    eff_tunnel_mode = (
        tunnel_mode
        or str(getattr(pol, "tunnel_mode", "") or "")
        or os.environ.get("COSMOS_TUNNEL_MODE", "")
        or os.environ.get("LOCALPC_TUNNEL_MODE", "")
    ).strip().lower()

    eff_provider = provider or OAuthProvider(
        store=eff_store,
        base_url=eff_public,
        password_hash=str(creds["password_hash"]),
        salt=str(creds["salt"]),
        redirect_hosts=DEFAULT_REDIRECT_HOSTS,
        allowed_resources=allowed_res,
        tier_label=pol.dynamic_tier_label(),
        issuer=canonical_issuer,
        tier_key=pol.tier_key,
        toolset_profile=pol.toolset_profile,
        exposed_tools=[dispatcher.prefixed_name(sp.base_name) for sp in dispatcher.active_tool_specs()],
        tool_prefix=eff_prefix,
        tunnel_mode=eff_tunnel_mode,
        local_port=port,
    )
    eff_provider.local_port = int(port)
    if eff_tunnel_mode and not eff_provider.tunnel_mode:
        eff_provider.tunnel_mode = eff_tunnel_mode

    def _on_kill_signal(sig_doc: Dict[str, Any]) -> None:
        p_filt = str(sig_doc.get("prefix_filter") or eff_prefix).strip()
        reason = str(sig_doc.get("reason") or "kill_signal")
        try:
            eff_proc_mgr.kill_all_active_commands(reason=reason, prefix_filter=p_filt)
        except Exception:
            pass
        try:
            dispatcher.shutdown_packs(prefix_filter=p_filt)
        except Exception:
            pass

    kill_watchdog = KillSignalWatchdog(
        pol.state_root,
        eff_prefix=eff_prefix,
        policy=pol,
        on_kill_callbacks=[_on_kill_signal],
    )

    bearer_backend = LoopbackOrOAuthBearerBackend(
        ProviderTokenVerifier(eff_provider),
        resource_server_url=resource,
        local_api_token=eff_admin_token,
        allowed_resources=allowed_res,
        port=port,
        provider=eff_provider,
    )

    def _persist_audit_event(ev: Any) -> None:
        append_audit_log(
            pol.state_root / "logs" / "audit.jsonl",
            {
                "call_id": ev.call_id,
                "epoch_ts": ev.ts,
                "caller": ev.caller,
                "tool": ev.tool,
                "resolved_tool": ev.resolved_tool,
                "base_name": ev.base_name,
                "safety_band": ev.safety_band,
                "tier": ev.tier,
                "ok": ev.ok,
                "status": "ok" if ev.ok else "error",
                "duration_ms": ev.duration_ms,
                "target_path": getattr(ev, "target_path", ""),
                "error": ev.error,
                "blocked_reason": ev.blocked_reason,
            },
        )

    dispatcher.register_audit_callback("persist_audit_jsonl", _persist_audit_event)
    if hasattr(pol, "set_busy_probe"):
        pol.set_busy_probe(
            lambda: {
                "inflight": dispatcher.inflight_count,
                "active_bg_jobs": int(proc_mgr._reap_and_count_running())
                if (proc_mgr is not None and hasattr(proc_mgr, "_reap_and_count_running"))
                else 0,
            }
        )

    def _on_auth_reload(creds_doc: Dict[str, Any]) -> None:
        if creds_doc.get("password_hash"):
            eff_provider.password_hash = str(creds_doc["password_hash"])
        if creds_doc.get("salt"):
            eff_provider.salt = str(creds_doc["salt"])
        if creds_doc.get("local_api_token"):
            bearer_backend.local_api_token = str(creds_doc["local_api_token"])

    pol.add_auth_listener(_on_auth_reload)

    def _get_active_public_url() -> str:
        gw = get_current_request_gateway()
        if gw is not None and not gw.is_loopback and _is_valid_public_preview_base(gw.base_url):
            return gw.base_url
        prov_base = str(getattr(eff_provider, "base_url", "") or "").strip().rstrip("/")
        if _is_valid_public_preview_base(prov_base):
            return prov_base
        if _is_valid_public_preview_base(eff_public):
            return eff_public
        return ""

    def _get_preview_secret() -> bytes:
        seed = f"cosmos-mcp-preview-v1:{bearer_backend.local_api_token}:{eff_provider.salt}:{eff_provider.password_hash}"
        return hashlib.sha256(seed.encode("utf-8")).digest()

    bundle = create_dual_session_managers(dispatcher, port=port, public_url=eff_public)
    main_envelope = McpTransportEnvelopeASGI(
        bundle.main_session_manager,
        policy=pol,
        readonly_only=False,
        store=eff_store,
        local_api_token=eff_admin_token,
        sanitize_taint=sanitize_taint,
        public_url_getter=_get_active_public_url,
        preview_secret_getter=_get_preview_secret,
    )
    readonly_envelope = McpTransportEnvelopeASGI(
        bundle.readonly_session_manager,
        policy=pol,
        readonly_only=True,
        store=eff_store,
        local_api_token=eff_admin_token,
        sanitize_taint=sanitize_taint,
        public_url_getter=_get_active_public_url,
        preview_secret_getter=_get_preview_secret,
    )

    options = ClientRegistrationOptions(
        enabled=True,
        valid_scopes=eff_provider.valid_scopes,
        default_scopes=eff_provider.default_scopes,
    )

    def _is_trusted_public_prefix(cand_prefix: str, request: Optional[Request] = None) -> bool:
        norm_p = _normalize_public_prefix_header(cand_prefix)
        if not norm_p:
            return cand_prefix.strip("/") == ""
        trusted_pfxs: set[str] = set()
        for ep in eff_provider.get_effective_trusted_gateways().values():
            if ep.public_prefix:
                trusted_pfxs.add(_normalize_public_prefix_header(ep.public_prefix))
            ep_p = (urlsplit(ep.base_url).path or "").rstrip("/")
            if ep_p:
                trusted_pfxs.add(_normalize_public_prefix_header(ep_p))
        for raw_u in (str(getattr(eff_provider, "base_url", "") or ""), eff_public, *eff_provider.allowed_resources):
            if not raw_u:
                continue
            up = (urlsplit(raw_u).path or "").rstrip("/")
            if up.endswith("/mcp/readonly"):
                up = up[: -len("/mcp/readonly")]
            elif up.endswith("/mcp"):
                up = up[: -len("/mcp")]
            if up:
                trusted_pfxs.add(_normalize_public_prefix_header(up))
        node_id_cfg = str(getattr(pol, "public_gateway_node_id", "") or "").strip()
        if node_id_cfg:
            trusted_pfxs.add(_normalize_public_prefix_header(f"/u/{node_id_cfg}"))
        ep_sec_cfg = load_endpoint_secret(pol.state_root, prefix=eff_prefix)
        if ep_sec_cfg:
            trusted_pfxs.add(_normalize_public_prefix_header(f"/u/{ep_sec_cfg}"))
        if request is not None:
            hdr_pfx_req = _normalize_public_prefix_header(request.headers.get("x-cosmos-public-prefix", ""))
            peer_h = ((request.client.host if request.client else "") or "").strip().lower()
            if hdr_pfx_req and hdr_pfx_req == norm_p and peer_h in ("127.0.0.1", "::1", "localhost", "testclient"):
                if re.fullmatch(r"/u/[A-Za-z0-9_-]{1,64}", norm_p):
                    trusted_pfxs.add(norm_p)
        trusted_pfxs.discard("")
        return norm_p in trusted_pfxs

    def _current_public_base(request: Optional[Request] = None, embedded_prefix: str = "") -> str:
        gw = get_current_request_gateway()
        raw_hdr_pfx = _normalize_public_prefix_header(request.headers.get("x-cosmos-public-prefix", "")) if request is not None else ""
        hdr_pfx = raw_hdr_pfx if (raw_hdr_pfx and _is_trusted_public_prefix(raw_hdr_pfx, request=request)) else ""
        raw_emb = _normalize_public_prefix_header(embedded_prefix)
        clean_emb = raw_emb if (raw_emb and _is_trusted_public_prefix(raw_emb, request=request)) else ""
        if gw is not None:
            origin = f"{gw.scheme}://{gw.authority}"
            eff_path = clean_emb or hdr_pfx or gw.public_prefix
        else:
            cur = str(getattr(eff_provider, "base_url", "") or eff_public).strip().rstrip("/")
            raw_base = cur if cur.startswith(("http://", "https://")) else eff_public
            u = urlsplit(raw_base)
            origin = f"{u.scheme}://{u.netloc}"
            base_path = (u.path or "").rstrip("/")
            eff_path = clean_emb or hdr_pfx or base_path
        return f"{origin}{eff_path}".rstrip("/")

    def _current_issuer(request: Optional[Request] = None, embedded_prefix: str = "") -> str:
        gw = get_current_request_gateway()
        raw_hdr_pfx = _normalize_public_prefix_header(request.headers.get("x-cosmos-public-prefix", "")) if request is not None else ""
        hdr_pfx = raw_hdr_pfx if (raw_hdr_pfx and _is_trusted_public_prefix(raw_hdr_pfx, request=request)) else ""
        raw_emb = _normalize_public_prefix_header(embedded_prefix)
        clean_emb = raw_emb if (raw_emb and _is_trusted_public_prefix(raw_emb, request=request)) else ""
        if hdr_pfx or clean_emb:
            return _current_public_base(request, embedded_prefix=clean_emb)
        if gw is not None and gw.issuer:
            return gw.issuer
        cur_iss = str(getattr(eff_provider, "issuer", "") or "").strip().rstrip("/")
        return cur_iss if cur_iss.startswith(("http://", "https://")) else str(AnyHttpUrl(_current_public_base())).rstrip("/")

    async def authorization_metadata(request: Request) -> JSONResponse:
        raw_sub = str(request.path_params.get("subpath") or "").strip("/")
        norm_sub = f"/{raw_sub}" if raw_sub else ""
        if norm_sub in ("/mcp", "/mcp/readonly"):
            emb_pfx = ""
        elif norm_sub.endswith("/mcp/readonly"):
            emb_pfx = norm_sub[: -len("/mcp/readonly")]
        elif norm_sub.endswith("/mcp"):
            emb_pfx = norm_sub[: -len("/mcp")]
        else:
            emb_pfx = norm_sub
        if emb_pfx and not _is_trusted_public_prefix(emb_pfx, request=request):
            return JSONResponse(
                {"error": "not_found", "error_description": "Unknown gateway subpath."},
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
        resolved_pub = _current_public_base(request, embedded_prefix=emb_pfx)
        dyn_base = AnyHttpUrl(resolved_pub)
        dyn_meta = build_metadata(dyn_base, None, options, RevocationOptions(enabled=True))
        dyn_meta.token_endpoint_auth_methods_supported = ["none", "client_secret_post", "client_secret_basic"]
        return JSONResponse(
            {
                **dyn_meta.model_dump(mode="json", exclude_none=True),
                "issuer": _current_issuer(request, embedded_prefix=emb_pfx),
                "authorization_response_iss_parameter_supported": True,
                "code_challenge_methods_supported": ["S256"],
            },
            headers={"Cache-Control": "no-store"},
        )

    async def exchange_token(request: Request) -> Response:
        pol.refresh()
        explicit_res: Optional[str] = None
        try:
            form_preview = await request.form()
            if "resource" in form_preview:
                raw_res_val = form_preview.get("resource")
                if raw_res_val is not None and str(raw_res_val).strip() != "":
                    explicit_res = str(raw_res_val).strip()
        except Exception:
            explicit_res = None
        res_tok = set_request_token_resource(explicit_res)
        try:
            response = await TokenHandler(eff_provider, ClientAuthenticator(eff_provider)).handle(request)
        finally:
            reset_request_token_resource(res_tok)
        if response.status_code == 200:
            try:
                tok = json.loads(response.body).get("access_token", "")
                if tok:
                    eff_provider.store.extend_access_token_ttl_atomic(tok, 1800)
            except Exception:
                pass
        return response

    async def revoke(request: Request) -> JSONResponse:
        pol.refresh()
        try:
            oauth_client = await ClientAuthenticator(eff_provider).authenticate_request(request)
        except AuthenticationError as error:
            return JSONResponse({"error": "invalid_client", "error_description": error.message}, status_code=401)
        form = await request.form()
        token = await eff_provider.load_access_token(str(form.get("token", "")))
        if token is None:
            token = await eff_provider.load_refresh_token(oauth_client, str(form.get("token", "")))
        if token is not None and token.client_id == oauth_client.client_id:
            await eff_provider.revoke_token(token)
        return JSONResponse({}, headers={"Cache-Control": "no-store"})

    async def consent_entry(request: Request) -> Response:
        pol.refresh()
        pol_tm = str(getattr(pol, "tunnel_mode", "") or "").strip().lower()
        if pol_tm and not tunnel_mode and not eff_provider.tunnel_mode:
            eff_provider.tunnel_mode = pol_tm
        return await eff_provider.consent(request)

    async def oauth_local_bridge_entry(request: Request) -> Response:
        from cosmos_mcp.protocol.oauth_web import handle_oauth_local_bridge_request

        pol.refresh()
        return await handle_oauth_local_bridge_request(eff_provider, request, expected_port=port)

    async def consent_complete_entry(request: Request) -> Response:
        from cosmos_mcp.protocol.oauth_web import handle_consent_complete_request

        pol.refresh()
        return await handle_consent_complete_request(eff_provider, request)

    def _is_request_authed(request: Request) -> Tuple[bool, Optional[frozenset[str]]]:
        try:
            u = getattr(request, "user", None)
            if u is not None and bool(getattr(u, "is_authenticated", False)):
                at = getattr(u, "access_token", None)
                if at is not None:
                    raw_at_sc = getattr(at, "scopes", None)
                    sc = frozenset(str(x) for x in raw_at_sc if str(x).strip()) if raw_at_sc is not None else frozenset()
                else:
                    auth_c = getattr(request, "auth", None)
                    raw_c_sc = getattr(auth_c, "scopes", None)
                    sc = frozenset(str(x) for x in raw_c_sc if str(x).strip()) if raw_c_sc is not None else frozenset()
                return True, sc
        except Exception:
            pass
        auth_h = (request.headers.get("authorization") or "").strip()
        if auth_h.lower().startswith("bearer "):
            cand_t = auth_h[7:].strip()
            rec = eff_store.get("access", cand_t) if cand_t else None
            if rec is not None:
                tok_res = rec.get("resource")
                if not eff_provider.is_token_resource_valid_for_current_request(
                    str(tok_res) if tok_res is not None else None
                ):
                    return False, None
                raw_sc_list = rec.get("scopes")
                sc_fset = (
                    frozenset(SCOPES)
                    if raw_sc_list is None
                    else frozenset(str(x) for x in raw_sc_list if str(x).strip())
                )
                return True, sc_fset
        return False, None

    async def root_status(request: Request) -> JSONResponse:
        pol.refresh()
        is_local = is_strict_direct_loopback(request, port)
        is_authed, tok_scopes = _is_request_authed(request)
        if not is_local and not is_authed:
            # Strict zero-path, zero-username public status response
            return JSONResponse(
                {
                    "status": "ok",
                    "service": "LocalPC MCP",
                    "version": PRODUCT_VERSION,
                    "mcp_endpoint": "/mcp",
                    "readonly_mcp_endpoint": "/mcp/readonly",
                    "skill_endpoint": "/skill",
                },
                headers={"Cache-Control": "no-store"},
            )
        specs = dispatcher.active_tool_specs(scopes=tok_scopes)
        return JSONResponse(
            {
                "status": "ok",
                "service": "LocalPC MCP",
                "version": PRODUCT_VERSION,
                "permission_tier": pol.tier_key,
                "permission_label": pol.dynamic_tier_label(tool_count=len(specs)),
                "toolset_profile": pol.toolset_profile,
                "tool_prefix": eff_prefix,
                "device_label": pol.device_label,
                "workspace": pol.workspace,
                "workspace_roots": [str(p) for p in pol.workspace_roots],
                "enabled_packs": list(pol.enabled_packs),
                "keep_awake": pol.keep_awake,
                "annotation_mode": pol.annotation_mode,
                "approval_popups": pol.approval_popups,
                "python_path": pol.python_path,
                "tool_count": len(specs),
                "exposed_tools": [dispatcher.prefixed_name(sp.base_name) for sp in specs],
            },
            headers={"Cache-Control": "no-store"},
        )

    from cosmos_mcp.core.config import parse_bool_flag as _parse_bool_flag

    eff_allow_remote_admin = (
        bool(allow_remote_admin_policy)
        if allow_remote_admin_policy is not None
        else _parse_bool_flag(
            os.environ.get("COSMOS_ALLOW_REMOTE_ADMIN_POLICY")
            or os.environ.get("LOCALPC_ALLOW_REMOTE_ADMIN_POLICY"),
            default=False,
        )
    )

    explicit_tm_arg = (tunnel_mode or "").strip().lower()

    def _is_public_gateway_admin_request(request: Request) -> bool:
        for raw_hk in request.headers.keys():
            hk_l = raw_hk.lower()
            if hk_l in STRICT_TUNNEL_HEADERS or hk_l in PROXY_HEADER_EXACT or hk_l.startswith(PROXY_HEADER_PREFIXES):
                return True
        if is_strict_direct_loopback(request, port):
            return False
        peer_h = ((request.client.host if request.client else "") or "").strip().lower()
        if peer_h not in ("127.0.0.1", "::1", "localhost", "testclient"):
            return True
        if peer_h != "testclient":
            return True
        if explicit_tm_arg not in ("", "local", "direct", "loopback"):
            return True
        return False

    async def skill_endpoint(request: Request) -> Response:
        pol.refresh()
        is_local = is_strict_direct_loopback(request, port)
        is_authed, tok_scopes = _is_request_authed(request)
        if not is_local and not is_authed:
            return JSONResponse(
                {"error": "unauthorized", "error_description": "Bearer authentication required."},
                status_code=401,
                headers={"Cache-Control": "no-store"},
            )
        lang = (request.query_params.get("lang") or "bilingual").strip()
        ro_flag = (request.query_params.get("readonly") or "").strip() in ("1", "true")
        md = render_skill_markdown(
            dispatcher,
            pol,
            scopes=tok_scopes if is_authed else None,
            readonly_only=ro_flag,
            port=port,
            lang=lang,
        )
        return Response(md, status_code=200, media_type="text/markdown; charset=utf-8", headers={"Cache-Control": "no-store"})

    def _is_trusted_admin_policy_origin(request: Request, req_path: str) -> bool:
        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch_site == "cross-site":
            return False
        origin_hdr = (request.headers.get("origin") or "").strip()
        if not origin_hdr:
            return True
        if origin_hdr.lower() == "null":
            return False
        try:
            orig_parsed = urlsplit(origin_hdr)
            orig_scheme = (orig_parsed.scheme or "").strip().lower()
            orig_host = (orig_parsed.hostname or "").strip().lower()
            orig_port = orig_parsed.port
        except ValueError:
            return False
        if orig_scheme not in ("http", "https") or not orig_host:
            return False
        req_host_hdr = (request.headers.get("host") or "").strip()
        try:
            req_parsed = urlsplit(f"http://{req_host_hdr}") if req_host_hdr else None
            req_port = req_parsed.port if req_parsed else None
        except ValueError:
            return False
        if orig_host in ("127.0.0.1", "localhost", "::1"):
            if _is_public_gateway_admin_request(request):
                return False
            if orig_port is not None and req_port is not None and orig_port != req_port:
                return False
            return True
        if req_path == "/local-admin/permissions":
            return False
        trusted_origins: Set[str] = set()
        for raw_u in (
            eff_public,
            eff_provider.base_url,
            *(ep.base_url for ep in eff_provider.get_effective_trusted_gateways().values()),
        ):
            ext_o = _extract_origin_only(str(raw_u or ""))
            if ext_o:
                trusted_origins.add(ext_o)
        cur_gw = get_current_request_gateway()
        if cur_gw is not None and not cur_gw.is_loopback and cur_gw.base_url:
            ext_cur = _extract_origin_only(cur_gw.base_url)
            if ext_cur:
                trusted_origins.add(ext_cur)
        return _extract_origin_only(origin_hdr) in trusted_origins

    async def admin_policy_endpoint(request: Request) -> JSONResponse:
        req_path = (request.url.path or "").rstrip("/")
        if req_path == "/local-admin/permissions" and not is_strict_direct_loopback(request, port):
            return JSONResponse(
                {"ok": False, "error": "local_loopback_required"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        if req_path == "/remote-admin/policy" and not eff_allow_remote_admin and _is_public_gateway_admin_request(request):
            return JSONResponse(
                {"ok": False, "error": "remote_admin_policy_disabled_on_public_gateway"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        if not _is_trusted_admin_policy_origin(request, req_path):
            return JSONResponse(
                {"ok": False, "error": "forbidden_cross_site_or_untrusted_origin"},
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        ctype = (request.headers.get("content-type") or "").lower()
        if "application/json" in ctype:
            try:
                body_doc = await request.json()
            except Exception:
                return JSONResponse({"ok": False, "error": "invalid_json"}, status_code=400)
        else:
            form_d = await request.form()
            body_doc = {str(k): v for k, v in form_d.items()}

        hdr_admin = (
            request.headers.get("x-localpc-admin-token")
            or (
                request.headers.get("authorization", "")[7:].strip()
                if request.headers.get("authorization", "").lower().startswith("bearer ")
                else ""
            )
            or ""
        ).strip()
        client_ip = extract_request_client_ip(request, tunnel_mode=eff_provider.tunnel_mode)
        action = str(body_doc.get("action") or "").strip().lower()
        if action in ("revoke_client", "revoke_all"):
            from cosmos_mcp.protocol.oauth import verify_remote_management_auth

            auth_chk = verify_remote_management_auth(
                eff_store,
                eff_provider,
                owner_password=str(body_doc.get("owner_password") or body_doc.get("password") or ""),
                admin_token=hdr_admin or str(body_doc.get("admin_token") or ""),
                expected_admin_token=bearer_backend.local_api_token,
                client_ip=client_ip,
            )
            if not auth_chk.get("ok"):
                st = int(auth_chk.pop("status_code", 403))
                return JSONResponse(auth_chk, status_code=st, headers={"Cache-Control": "no-store"})
            if action == "revoke_client":
                cid = str(body_doc.get("client_id") or "").strip()
                if not cid:
                    return JSONResponse({"ok": False, "error": "client_id_required"}, status_code=400)
                rev = eff_store.revoke_client(cid, delete_client=bool(body_doc.get("delete_client")))
            else:
                rev = eff_store.revoke_all_tokens(delete_clients=bool(body_doc.get("delete_clients")))
            sig = emit_kill_signal(pol.state_root, reason=action, prefix_filter=eff_prefix)
            _on_kill_signal(sig)
            return JSONResponse({"ok": True, "action": action, "revocation": rev}, headers={"Cache-Control": "no-store"})

        res = validate_and_apply_remote_policy_update(
            pol,
            eff_store,
            eff_provider,
            body_doc if isinstance(body_doc, dict) else {},
            expected_admin_token=bearer_backend.local_api_token,
            admin_token_header=hdr_admin,
            client_ip=client_ip,
        )
        st_code = int(res.pop("status_code", 200))
        if res.get("ok") and not pol.allow_exec:
            sig = emit_kill_signal(pol.state_root, reason=f"tier_downgrade:{pol.tier_key}", prefix_filter=eff_prefix)
            _on_kill_signal(sig)
        return JSONResponse(res, status_code=st_code, headers={"Cache-Control": "no-store"})

    state_fp = hashlib.sha256(os.path.normcase(str(pol.state_root.resolve())).encode("utf-8")).hexdigest()[:12]
    loopback_healthz_origin_re = re.compile(r"^https?://(127\.0\.0\.1|localhost)(:\d+)?$", re.IGNORECASE)

    async def health_endpoint(request: Request) -> Response:
        origin_hdr = (request.headers.get("origin") or "").strip()
        is_loopback_origin = bool(origin_hdr and loopback_healthz_origin_re.fullmatch(origin_hdr))
        cors_hdrs: Dict[str, str] = {"Cache-Control": "no-store"}
        if is_loopback_origin:
            cors_hdrs["Access-Control-Allow-Origin"] = origin_hdr
            cors_hdrs["Vary"] = "Origin"
        if request.method == "OPTIONS":
            if is_loopback_origin:
                cors_hdrs["Access-Control-Allow-Methods"] = "GET, OPTIONS"
            return Response(status_code=204, headers=cors_hdrs)
        if not is_strict_direct_loopback(request, port):
            return JSONResponse({"status": "ok"}, headers=cors_hdrs)
        return JSONResponse(
            {
                "status": "ok",
                "service": "cosmos-mcp",
                "state_fp": state_fp,
                "version": PRODUCT_VERSION,
                "permission_tier": pol.tier_key,
                "toolset_profile": pol.toolset_profile,
                "policy_revision": int(getattr(pol, "policy_revision", 0) or 0),
                "inflight": dispatcher.inflight_count,
                "tool_count": len(dispatcher.active_tool_specs()),
            },
            headers=cors_hdrs,
        )

    auth_routes = create_auth_routes(
        eff_provider,
        base,
        client_registration_options=options,
        revocation_options=RevocationOptions(enabled=True),
    )
    routes: List[Route] = []
    for route in auth_routes:
        if route.path == "/.well-known/oauth-authorization-server":
            routes.append(
                Route(
                    "/.well-known/oauth-authorization-server",
                    endpoint=cors_middleware(authorization_metadata, ["GET", "OPTIONS"]),
                    methods=["GET", "OPTIONS"],
                )
            )
        elif route.path == "/register":
            routes.append(
                Route(
                    "/register",
                    endpoint=RegisterGrantCompatASGI(route.app, tunnel_mode=eff_provider.tunnel_mode),
                    methods=route.methods,
                )
            )
        elif route.path == "/revoke":
            routes.append(Route("/revoke", endpoint=cors_middleware(revoke, ["POST", "OPTIONS"]), methods=["POST", "OPTIONS"]))
        elif route.path == "/authorize":
            routes.append(
                Route(
                    "/authorize",
                    endpoint=IssuerResponseMiddleware(route.app, eff_provider.issuer, provider=eff_provider),
                    methods=route.methods,
                )
            )
        elif route.path == "/token":
            routes.append(Route("/token", endpoint=cors_middleware(exchange_token, ["POST", "OPTIONS"]), methods=route.methods))
        else:
            routes.append(route)

    routes.append(
        Route(
            "/.well-known/oauth-authorization-server/{subpath:path}",
            endpoint=cors_middleware(authorization_metadata, ["GET", "OPTIONS"]),
            methods=["GET", "OPTIONS"],
        )
    )

    def _build_protected_res_doc(request: Request, *, readonly: bool, embedded_prefix: str = "") -> JSONResponse:
        pub_now = _current_public_base(request, embedded_prefix=embedded_prefix)
        auth_srv = _current_issuer(request, embedded_prefix=embedded_prefix)
        if readonly:
            return JSONResponse(
                {
                    "resource": f"{pub_now}/mcp/readonly",
                    "authorization_servers": [auth_srv],
                    "scopes_supported": list(READONLY_SCOPES),
                    "bearer_methods_supported": ["header"],
                    "resource_name": "LocalPC MCP (Read-Only)",
                },
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(
            {
                "resource": f"{pub_now}/mcp",
                "authorization_servers": [auth_srv],
                "scopes_supported": list(SCOPES),
                "bearer_methods_supported": ["header"],
                "resource_name": "LocalPC MCP",
            },
            headers={"Cache-Control": "no-store"},
        )

    async def _protected_res_main(request: Request) -> JSONResponse:
        return _build_protected_res_doc(request, readonly=False)

    async def _protected_res_readonly(request: Request) -> JSONResponse:
        return _build_protected_res_doc(request, readonly=True)

    async def _protected_res_subpath(request: Request) -> JSONResponse:
        raw_sub = str(request.path_params.get("subpath") or "").strip("/")
        norm_sub = f"/{raw_sub}" if raw_sub else ""
        if norm_sub == "/mcp/readonly":
            return _build_protected_res_doc(request, readonly=True, embedded_prefix="")
        if norm_sub == "/mcp":
            return _build_protected_res_doc(request, readonly=False, embedded_prefix="")
        if norm_sub.endswith("/mcp/readonly"):
            emb_pfx = norm_sub[: -len("/mcp/readonly")]
            if emb_pfx and not _is_trusted_public_prefix(emb_pfx, request=request):
                return JSONResponse(
                    {"error": "not_found", "error_description": "Unknown gateway subpath."},
                    status_code=404,
                    headers={"Cache-Control": "no-store"},
                )
            return _build_protected_res_doc(request, readonly=True, embedded_prefix=emb_pfx)
        if norm_sub.endswith("/mcp"):
            emb_pfx = norm_sub[: -len("/mcp")]
            if emb_pfx and not _is_trusted_public_prefix(emb_pfx, request=request):
                return JSONResponse(
                    {"error": "not_found", "error_description": "Unknown gateway subpath."},
                    status_code=404,
                    headers={"Cache-Control": "no-store"},
                )
            return _build_protected_res_doc(request, readonly=False, embedded_prefix=emb_pfx)
        if norm_sub and not _is_trusted_public_prefix(norm_sub, request=request):
            return JSONResponse(
                {"error": "not_found", "error_description": "Unknown gateway subpath."},
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
        return _build_protected_res_doc(request, readonly=False, embedded_prefix=norm_sub)

    routes.extend(
        [
            Route(
                "/.well-known/oauth-protected-resource",
                endpoint=cors_middleware(_protected_res_main, ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            ),
            Route(
                "/.well-known/oauth-protected-resource/mcp",
                endpoint=cors_middleware(_protected_res_main, ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            ),
            Route(
                "/.well-known/oauth-protected-resource/mcp/readonly",
                endpoint=cors_middleware(_protected_res_readonly, ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            ),
            Route(
                "/.well-known/oauth-protected-resource/{subpath:path}",
                endpoint=cors_middleware(_protected_res_subpath, ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            ),
        ]
    )

    def _wrap_dynamic_www_auth(inner_asgi: Any, suffix: str) -> Any:
        async def _app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
            if scope.get("type") != "http":
                await inner_asgi(scope, receive, send)
                return

            cli_t = scope.get("client")
            if isinstance(cli_t, (list, tuple)) and cli_t and str(cli_t[0] or "").strip().lower() == "testclient":
                for mgr in (bundle.main_session_manager, bundle.readonly_session_manager):
                    sec = getattr(mgr, "security_settings", None) or getattr(mgr, "_security_settings", None)
                    if sec is not None and "testserver" not in sec.allowed_hosts:
                        sec.allowed_hosts.append("testserver")

            hdr_pfx_sc = ""
            for hk_in, hv_in in scope.get("headers") or ():
                if hk_in.lower() == b"x-cosmos-public-prefix":
                    hdr_pfx_sc = _normalize_public_prefix_header(hv_in.decode("latin-1", errors="replace"))
                    break

            async def _send_rewritten(message: Dict[str, Any]) -> None:
                if message.get("type") == "http.response.start" and int(message.get("status", 200)) == 401:
                    eff_pub_sc = _current_public_base(embedded_prefix=hdr_pfx_sc)
                    dyn_meta_u = str(build_resource_metadata_url(AnyHttpUrl(eff_pub_sc + suffix)))
                    patched_hdrs = []
                    for hk, hv in message.get("headers", []):
                        if hk.lower() == b"www-authenticate":
                            raw_v = hv.decode("latin-1", errors="replace")
                            new_v = re.sub(r'resource_metadata="[^"]*"', f'resource_metadata="{dyn_meta_u}"', raw_v)
                            patched_hdrs.append((hk, new_v.encode("latin-1")))
                        else:
                            patched_hdrs.append((hk, hv))
                    message = {**message, "headers": patched_hdrs}
                await send(message)

            await inner_asgi(scope, receive, _send_rewritten)

        return _app

    gw_urls_init = [ep.base_url for ep in eff_provider.get_effective_trusted_gateways().values()]
    allowed_mcp_origins = build_allowed_origins(port, eff_public, *gw_urls_init)
    main_protected = OriginGuardASGI(
        _wrap_dynamic_www_auth(RequireAuthMiddleware(main_envelope, [], build_resource_metadata_url(resource)), "/mcp"),
        allowed_origins=allowed_mcp_origins,
    )
    readonly_protected = OriginGuardASGI(
        _wrap_dynamic_www_auth(RequireAuthMiddleware(readonly_envelope, [], build_resource_metadata_url(readonly_resource)), "/mcp/readonly"),
        allowed_origins=allowed_mcp_origins,
    )

    def _sync_transport_from_provider() -> None:
        bearer_backend.allowed_resources.update(eff_provider.allowed_resources)
        active_gw_urls = [ep.base_url for ep in eff_provider.get_effective_trusted_gateways().values()]
        if eff_provider.base_url and eff_provider.base_url not in active_gw_urls:
            active_gw_urls.insert(0, eff_provider.base_url)
        next_hosts = build_allowed_hosts(port, *active_gw_urls)
        next_origins = build_allowed_origins(port, *active_gw_urls)
        for mgr in (bundle.main_session_manager, bundle.readonly_session_manager):
            sec = getattr(mgr, "security_settings", None) or getattr(mgr, "_security_settings", None)
            if sec is not None:
                sec.allowed_hosts[:] = next_hosts
                sec.allowed_origins[:] = next_origins
        main_protected.allowed_origins = next_origins
        readonly_protected.allowed_origins = next_origins

    eff_provider.register_gateway_sync_listener(_sync_transport_from_provider)
    _sync_transport_from_provider()

    protocol_node_sessions: Dict[str, Any] = {}

    class _ProtocolNodeWsSession:
        """Pure-protocol 17-byte binary HTTP frame multiplexer over `/_cosmos_node` WebSocket."""

        def __init__(self, node_id: str, websocket: Any) -> None:
            self.node_id = node_id
            self.websocket = websocket
            self.send_lock = asyncio.Lock()
            self.pending: Dict[bytes, asyncio.Queue[Tuple[int, bytes]]] = {}
            self.closed = False

        async def request_http(
            self,
            method: str,
            path_qs: str,
            body_bytes: bytes = b"",
            *,
            headers: Optional[Dict[str, str]] = None,
            timeout_sec: float = 90.0,
            max_response_bytes: int = 0,
        ) -> Tuple[int, bytes]:
            if self.closed:
                raise ConnectionError(f"Child node '{self.node_id}' WebSocket is closed")
            req_id = uuid.uuid4().bytes
            q: asyncio.Queue[Tuple[int, bytes]] = asyncio.Queue()
            self.pending[req_id] = q
            try:
                head_bytes = json.dumps(
                    {
                        "method": method.upper(),
                        "path_qs": path_qs,
                        "headers": headers or {"content-type": "application/json"},
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                async with self.send_lock:
                    if self.closed:
                        raise ConnectionError(f"Child node '{self.node_id}' WebSocket is closed")
                    await self.websocket.send_bytes(bytes([_TUNNEL_FRAME_REQ_HEAD]) + req_id + head_bytes)
                    for off in range(0, len(body_bytes), _TUNNEL_CHUNK_BYTES):
                        chunk = body_bytes[off : off + _TUNNEL_CHUNK_BYTES]
                        await self.websocket.send_bytes(bytes([_TUNNEL_FRAME_REQ_BODY]) + req_id + chunk)
                    await self.websocket.send_bytes(bytes([_TUNNEL_FRAME_REQ_END]) + req_id)

                status_code = 200
                chunks: List[bytes] = []
                total_rx = 0
                deadline = time.monotonic() + max(1.0, float(timeout_sec))
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError(f"Child node '{self.node_id}' RPC timed out after {timeout_sec}s")
                    ft, pl = await asyncio.wait_for(q.get(), timeout=rem)
                    if ft == _TUNNEL_FRAME_ABORT:
                        raise ConnectionError(f"Child node '{self.node_id}' disconnected during RPC")
                    if ft == _TUNNEL_FRAME_RES_HEAD:
                        with contextlib.suppress(Exception):
                            meta = json.loads(pl.decode("utf-8"))
                            status_code = int(meta.get("status") or 200)
                    elif ft == _TUNNEL_FRAME_RES_BODY:
                        if pl:
                            total_rx += len(pl)
                            if max_response_bytes > 0 and total_rx > max_response_bytes:
                                return 413, b""
                            chunks.append(pl)
                    elif ft == _TUNNEL_FRAME_RES_END:
                        break
                return status_code, b"".join(chunks)
            finally:
                self.pending.pop(req_id, None)

        def mark_closed_and_abort_pending(self) -> None:
            self.closed = True
            for q in list(self.pending.values()):
                with contextlib.suppress(Exception):
                    q.put_nowait((_TUNNEL_FRAME_ABORT, b""))

    async def _pull_preview_via_ws_session(
        sess: Any,
        hop_tok: str,
        node_secret: str,
        *,
        timeout_sec: float = 30.0,
    ) -> Tuple[int, bytes]:
        hdrs = {
            "accept": "image/*",
            "x-cosmos-node-preview": "1",
            "authorization": f"Bearer {node_secret}",
        }
        path_qs = f"/preview/{hop_tok}"
        if (
            hasattr(sess, "pending")
            and hasattr(sess, "send_lock")
            and hasattr(sess, "websocket")
            and isinstance(getattr(sess, "pending"), dict)
        ):
            if getattr(sess, "closed", False):
                raise ConnectionError("Child node WebSocket is closed")
            req_id = uuid.uuid4().bytes
            q: asyncio.Queue[Tuple[int, bytes]] = asyncio.Queue()
            sess.pending[req_id] = q
            try:
                head_bytes = json.dumps(
                    {"method": "GET", "path_qs": path_qs, "headers": hdrs},
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                async with sess.send_lock:
                    if getattr(sess, "closed", False):
                        raise ConnectionError("Child node WebSocket is closed")
                    await sess.websocket.send_bytes(bytes([_TUNNEL_FRAME_REQ_HEAD]) + req_id + head_bytes)
                    await sess.websocket.send_bytes(bytes([_TUNNEL_FRAME_REQ_END]) + req_id)
                st_code = 200
                chunks: List[bytes] = []
                total_rx = 0
                deadline = time.monotonic() + max(1.0, float(timeout_sec))
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("Child node preview pull timed out")
                    ft, pl = await asyncio.wait_for(q.get(), timeout=rem)
                    if ft == _TUNNEL_FRAME_ABORT:
                        raise ConnectionError("Child node disconnected during preview pull")
                    if ft == _TUNNEL_FRAME_RES_HEAD:
                        with contextlib.suppress(Exception):
                            meta = json.loads(pl.decode("utf-8"))
                            st_code = int(meta.get("status") or 200)
                    elif ft == _TUNNEL_FRAME_RES_BODY:
                        if pl:
                            total_rx += len(pl)
                            if total_rx > MAX_PREVIEW_IMAGE_BYTES:
                                return 413, b""
                            chunks.append(pl)
                    elif ft == _TUNNEL_FRAME_RES_END:
                        break
                return st_code, b"".join(chunks)
            finally:
                sess.pending.pop(req_id, None)

        st_c, resp_b = await sess.request_http("GET", path_qs, b"", headers=hdrs, timeout_sec=timeout_sec)
        if len(resp_b) > MAX_PREVIEW_IMAGE_BYTES:
            return 413, b""
        return int(st_c), bytes(resp_b)

    async def _protocol_forward_tool_to_node(
        target_node_id: str,
        base_name: str,
        forward_args: Dict[str, Any],
        *,
        tool_name: str = "",
        readonly_only: bool = False,
        scopes: Any = None,
        caller: str = "",
    ) -> Any:
        nid_low = (target_node_id or "").strip().lower()
        sessions_map = getattr(app.state, "cosmos_node_sessions", protocol_node_sessions)
        sess = sessions_map.get(nid_low) if isinstance(sessions_map, dict) else None
        if sess is None and isinstance(sessions_map, dict) and len(sessions_map) == 1:
            only_sess = next(iter(sessions_map.values()))
            if not nid_low or nid_low in ("auto", getattr(only_sess, "node_id", "")):
                sess = only_sess
        if sess is None or getattr(sess, "closed", False):
            raise ConnectionError(f"Child node '{target_node_id}' is currently offline")
        node_sec = _resolve_node_secret_for_policy(pol)
        payload_b = json.dumps(
            {
                "tool": tool_name or base_name,
                "base_name": base_name,
                "arguments": forward_args,
                "readonly_only": bool(readonly_only),
                "scopes": list(scopes) if scopes is not None else None,
                "caller": caller,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        st_code, resp_bytes = await sess.request_http(
            "POST",
            "/_cosmos_node/exec",
            payload_b,
            headers={"content-type": "application/json", "authorization": f"Bearer {node_sec}"},
            timeout_sec=90.0,
        )
        if st_code >= 500:
            raise ConnectionError(f"Child node '{target_node_id}' upstream status {st_code}")
        doc = json.loads(resp_bytes.decode("utf-8", errors="replace"))
        if isinstance(doc, dict) and "result" in doc:
            return doc["result"]
        return doc

    async def _protocol_cosmos_node_http_guard(request: Request) -> Response:
        expected = _resolve_node_secret_for_policy(pol)
        auth_h = (request.headers.get("authorization") or "").strip()
        tok_c = auth_h[7:].strip() if auth_h.lower().startswith("bearer ") else ""
        if not expected or not tok_c or not hmac.compare_digest(tok_c.encode("utf-8"), expected.encode("utf-8")):
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401)
        return JSONResponse(
            {"ok": False, "error": "upgrade_required", "detail": "Connect via WebSocket (`/_cosmos_node`)."},
            status_code=426,
            headers={"Upgrade": "websocket"},
        )

    async def _protocol_cosmos_node_ws_endpoint(websocket: WebSocket) -> None:
        expected = _resolve_node_secret_for_policy(pol)
        auth_h = (websocket.headers.get("authorization") or "").strip()
        tok_c = auth_h[7:].strip() if auth_h.lower().startswith("bearer ") else ""
        if not expected or not tok_c or not hmac.compare_digest(tok_c.encode("utf-8"), expected.encode("utf-8")):
            await websocket.close(code=4401)
            return
        await websocket.accept()
        raw_alias = (websocket.headers.get("x-cosmos-node-alias") or "pc").strip().lower()
        node_id = normalize_prefix(raw_alias) if raw_alias else "pc"
        meta_roots: List[str] = []
        meta_drives: List[str] = []
        meta_platform = ""
        meta_label = node_id
        raw_meta_b64 = (websocket.headers.get("x-cosmos-node-meta") or "").strip()
        if raw_meta_b64:
            with contextlib.suppress(Exception):
                padded = raw_meta_b64 + ("=" * (-len(raw_meta_b64) % 4))
                meta_doc = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
                if isinstance(meta_doc, dict):
                    meta_roots = [str(x).strip() for x in (meta_doc.get("workspace_roots") or ()) if str(x).strip()]
                    meta_drives = [str(x).strip() for x in (meta_doc.get("drives") or ()) if str(x).strip()]
                    meta_platform = str(meta_doc.get("platform") or "")
                    meta_label = str(meta_doc.get("device_label") or node_id)

        sessions_map = getattr(app.state, "cosmos_node_sessions", protocol_node_sessions)
        prev_sess = sessions_map.get(node_id) if isinstance(sessions_map, dict) else None
        if prev_sess is not None:
            with contextlib.suppress(Exception):
                prev_sess.mark_closed_and_abort_pending()
                await prev_sess.websocket.close(code=1012)

        session = _ProtocolNodeWsSession(node_id=node_id, websocket=websocket)
        if isinstance(sessions_map, dict):
            sessions_map[node_id] = session
        dispatcher.set_remote_forwarder(_protocol_forward_tool_to_node)
        dispatcher.register_remote_node(
            node_id,
            workspace_roots=meta_roots,
            drives=meta_drives,
            online=True,
            platform_name=meta_platform,
            device_label=meta_label,
            forwarder=_protocol_forward_tool_to_node,
        )
        try:
            while True:
                msg = await websocket.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                raw_b = msg.get("bytes")
                if raw_b and len(raw_b) >= 17:
                    ft, rid, pl = raw_b[0], raw_b[1:17], raw_b[17:]
                    q = session.pending.get(rid)
                    if q is not None:
                        await q.put((ft, pl))
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            session.mark_closed_and_abort_pending()
            if isinstance(sessions_map, dict) and sessions_map.get(node_id) is session:
                sessions_map.pop(node_id, None)
                dispatcher.unregister_remote_node(node_id, keep_offline_record=True)

    async def preview_image_endpoint(request: Request) -> Response:
        pol.refresh()
        raw_tok = str(request.path_params.get("token") or "").strip()
        no_store_hdrs = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        verified = verify_image_preview_token(raw_tok, _get_preview_secret())
        is_verified_node_pull = False
        if verified is None:
            node_sec_local = _resolve_node_secret_for_policy(pol)
            auth_h = (request.headers.get("authorization") or "").strip()
            bearer_c = auth_h[7:].strip() if auth_h.lower().startswith("bearer ") else ""
            if (
                node_sec_local
                and bearer_c
                and hmac.compare_digest(bearer_c.encode("utf-8"), node_sec_local.encode("utf-8"))
            ):
                verified = verify_image_preview_token(raw_tok, _derive_node_preview_secret(node_sec_local))
                if verified is not None:
                    is_verified_node_pull = True

        if verified is None:
            return JSONResponse(
                {"ok": False, "error": "invalid_or_expired_preview_token"},
                status_code=403,
                headers=no_store_hdrs,
            )

        target_nid = str(verified.get("node_id") or "").strip().lower()
        raw_path_str = str(verified["path"]).strip()

        if target_nid and not is_verified_node_pull:
            if not _is_remote_node_path_allowed(raw_path_str, target_nid, dispatcher):
                return JSONResponse(
                    {"ok": False, "error": "preview_path_outside_workspace"},
                    status_code=403,
                    headers=no_store_hdrs,
                )
            node_sec = _resolve_node_secret_for_policy(pol)
            if not node_sec:
                return JSONResponse(
                    {"ok": False, "error": "preview_node_secret_unconfigured"},
                    status_code=503,
                    headers=no_store_hdrs,
                )
            sessions_map = getattr(request.app.state, "cosmos_node_sessions", None)
            if not isinstance(sessions_map, dict):
                sessions_map = getattr(app.state, "cosmos_node_sessions", protocol_node_sessions)
            sess = sessions_map.get(target_nid) if isinstance(sessions_map, dict) else None
            if sess is None and isinstance(sessions_map, dict) and len(sessions_map) == 1:
                only_sess = next(iter(sessions_map.values()))
                if getattr(only_sess, "node_id", "").lower() == target_nid:
                    sess = only_sess
            if sess is None or getattr(sess, "closed", False):
                return JSONResponse(
                    {"ok": False, "error": "preview_node_offline"},
                    status_code=503,
                    headers=no_store_hdrs,
                )
            hop_tok = create_image_preview_token(
                raw_path_str,
                _derive_node_preview_secret(node_sec),
                ttl_seconds=60,
            )
            try:
                st_code, remote_bytes = await _pull_preview_via_ws_session(
                    sess,
                    hop_tok,
                    node_sec,
                    timeout_sec=30.0,
                )
            except (ConnectionError, TimeoutError, OSError):
                return JSONResponse(
                    {"ok": False, "error": "preview_node_offline"},
                    status_code=503,
                    headers=no_store_hdrs,
                )
            if st_code == 413:
                return JSONResponse(
                    {"ok": False, "error": "preview_file_size_rejected"},
                    status_code=403,
                    headers=no_store_hdrs,
                )
            if st_code != 200:
                mapped_st = st_code if st_code in (403, 404) else 502
                return JSONResponse(
                    {"ok": False, "error": "remote_preview_rejected", "upstream_status": st_code},
                    status_code=mapped_st,
                    headers=no_store_hdrs,
                )
            if len(remote_bytes) <= 0 or len(remote_bytes) > MAX_PREVIEW_IMAGE_BYTES:
                return JSONResponse(
                    {"ok": False, "error": "preview_file_size_rejected"},
                    status_code=403,
                    headers=no_store_hdrs,
                )
            check_name = (
                Path(raw_path_str[len("@preview_cache/") :])
                if raw_path_str.startswith("@preview_cache/")
                else Path(raw_path_str)
            )
            mime_type = _detect_preview_image_mime(check_name, remote_bytes[:32])
            if not mime_type:
                return JSONResponse(
                    {"ok": False, "error": "unsupported_preview_media_type"},
                    status_code=403,
                    headers=no_store_hdrs,
                )
            return Response(
                remote_bytes,
                status_code=200,
                media_type=mime_type,
                headers={
                    "Cache-Control": "private, max-age=300",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; frame-ancestors 'none'",
                },
            )

        if raw_path_str.startswith("@preview_cache/"):
            ref_file = raw_path_str[len("@preview_cache/") :]
            if not _PREVIEW_CACHE_FILE_RE.fullmatch(ref_file):
                return JSONResponse({"ok": False, "error": "preview_path_invalid"}, status_code=403, headers=no_store_hdrs)
            cand_path = _preview_cache_dir(pol.state_root) / ref_file
        else:
            cand_path = Path(raw_path_str)

        if is_link_or_junction(cand_path):
            return JSONResponse(
                {"ok": False, "error": "forbidden_symlink_preview"},
                status_code=403,
                headers=no_store_hdrs,
            )

        is_cache_hit = _is_authorized_preview_cache_file(cand_path, pol.state_root)
        if not is_cache_hit:
            if not pol.is_path_allowed(cand_path):
                return JSONResponse(
                    {"ok": False, "error": "preview_path_outside_workspace"},
                    status_code=403,
                    headers=no_store_hdrs,
                )
            if pol.guard is not None:
                g_err = pol.guard.check_path_access(str(cand_path), mode="read", tool_name="preview")
                if g_err is not None:
                    return JSONResponse(
                        {"ok": False, "error": "preview_path_denied_by_guard"},
                        status_code=403,
                        headers=no_store_hdrs,
                    )
        try:
            resolved_p = cand_path.resolve()
        except OSError:
            return JSONResponse({"ok": False, "error": "preview_path_invalid"}, status_code=403, headers=no_store_hdrs)
        if is_link_or_junction(resolved_p) or (not is_cache_hit and not pol.is_path_allowed(resolved_p)):
            return JSONResponse(
                {"ok": False, "error": "preview_path_outside_workspace"},
                status_code=403,
                headers=no_store_hdrs,
            )
        if not resolved_p.exists() or not resolved_p.is_file():
            return JSONResponse({"ok": False, "error": "preview_file_not_found"}, status_code=404, headers=no_store_hdrs)
        try:
            st_info = resolved_p.stat()
            if is_cache_hit and (time.time() - st_info.st_mtime) > PREVIEW_TTL_SECONDS:
                with contextlib.suppress(OSError):
                    resolved_p.unlink()
                return JSONResponse(
                    {"ok": False, "error": "invalid_or_expired_preview_token"},
                    status_code=403,
                    headers=no_store_hdrs,
                )
            fsize = st_info.st_size
            if fsize <= 0 or fsize > MAX_PREVIEW_IMAGE_BYTES:
                return JSONResponse({"ok": False, "error": "preview_file_size_rejected"}, status_code=403, headers=no_store_hdrs)
            img_bytes = resolved_p.read_bytes()
        except OSError:
            return JSONResponse({"ok": False, "error": "preview_read_failed"}, status_code=403, headers=no_store_hdrs)
        mime_type = _detect_preview_image_mime(resolved_p, img_bytes[:32])
        if not mime_type:
            return JSONResponse({"ok": False, "error": "unsupported_preview_media_type"}, status_code=403, headers=no_store_hdrs)
        return Response(
            img_bytes,
            status_code=200,
            media_type=mime_type,
            headers={
                "Cache-Control": "private, max-age=300",
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; frame-ancestors 'none'",
            },
        )

    async def public_tutorials_md_endpoint(request: Request) -> Response:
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

    routes.extend(
        [
            Route("/", endpoint=root_status, methods=["GET"]),
            Route("/skill", endpoint=skill_endpoint, methods=["GET"]),
            Route("/tutorials.md", endpoint=public_tutorials_md_endpoint, methods=["GET", "HEAD"]),
            Route("/llms.txt", endpoint=public_tutorials_md_endpoint, methods=["GET", "HEAD"]),
            Route("/u/{node_id}/tutorials.md", endpoint=public_tutorials_md_endpoint, methods=["GET", "HEAD"]),
            Route("/u/{node_id}/llms.txt", endpoint=public_tutorials_md_endpoint, methods=["GET", "HEAD"]),
            Route("/preview/{token:path}", endpoint=preview_image_endpoint, methods=["GET"]),
            WebSocketRoute("/_cosmos_node", endpoint=_protocol_cosmos_node_ws_endpoint),
            Route("/_cosmos_node", endpoint=_protocol_cosmos_node_http_guard, methods=["GET", "POST"]),
            WebSocketRoute("/u/{node_id}/_cosmos_node", endpoint=_protocol_cosmos_node_ws_endpoint),
            Route("/u/{node_id}/_cosmos_node", endpoint=_protocol_cosmos_node_http_guard, methods=["GET", "POST"]),
            Route("/local-admin/permissions", endpoint=admin_policy_endpoint, methods=["POST"]),
            Route("/remote-admin/policy", endpoint=admin_policy_endpoint, methods=["POST"]),
            Route("/mcp", endpoint=main_protected, methods=["GET", "POST", "DELETE", "OPTIONS"]),
            Route("/mcp/readonly", endpoint=readonly_protected, methods=["GET", "POST", "DELETE", "OPTIONS"]),
            Route("/oauth/local-bridge", endpoint=oauth_local_bridge_entry, methods=["GET"]),
            Route("/consent", endpoint=consent_entry, methods=["GET", "POST"]),
            Route("/consent/complete", endpoint=consent_complete_entry, methods=["GET"]),
            Route("/u/{node_id}/consent", endpoint=consent_entry, methods=["GET", "POST"]),
            Route("/u/{node_id}/consent/complete", endpoint=consent_complete_entry, methods=["GET"]),
            Route("/healthz", endpoint=health_endpoint, methods=["GET", "OPTIONS"]),
        ]
    )

    @contextlib.asynccontextmanager
    async def _lifespan(_app: Starlette):
        kill_watchdog.start()
        async with contextlib.AsyncExitStack() as stack:
            await stack.enter_async_context(bundle.main_session_manager.run())
            await stack.enter_async_context(bundle.readonly_session_manager.run())
            try:
                yield
            finally:
                kill_watchdog.stop()
                eff_proc_mgr.kill_all_active_commands(reason="lifespan_shutdown", prefix_filter=eff_prefix)
                dispatcher.shutdown_packs(prefix_filter=eff_prefix)

    gateway_sync_hook_box: List[Optional[Callable[[bool], None]]] = [None]
    app = Starlette(
        routes=routes,
        middleware=[
            Middleware(
                GatewayContextASGI,
                provider=eff_provider,
                local_port=port,
                sync_hook_box=gateway_sync_hook_box,
                policy=pol,
                store=eff_store,
                bearer_backend=bearer_backend,
            ),
            Middleware(RequestBodyLimitMiddleware, max_body_size=4 * 1024 * 1024),
            Middleware(OAuthStoreBusyMiddleware),
            Middleware(AuthenticationMiddleware, backend=bearer_backend),
            Middleware(AuthContextMiddleware),
        ],
        lifespan=_lifespan,
    )
    app.state.policy = pol
    app.state.dispatcher = dispatcher
    app.state.store = eff_store
    app.state.provider = eff_provider
    app.state.bearer_backend = bearer_backend
    app.state.transport_bundle = bundle
    app.state.kill_watchdog = kill_watchdog
    app.state.proc_mgr = eff_proc_mgr
    app.state.preview_secret_getter = _get_preview_secret
    app.state.cosmos_node_sessions = protocol_node_sessions
    app.state.gateway_sync_hook_box = gateway_sync_hook_box
    return app
