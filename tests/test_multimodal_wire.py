from __future__ import annotations

import ast
import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import time
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, urlsplit
import zlib

import pytest
from starlette.testclient import TestClient

if sys.platform == "win32":
    ctypes.windll.kernel32.SetErrorMode(0x8003)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from cosmos_mcp.core.config import LiveRuntimePolicy, ensure_initialized  # noqa: E402
from cosmos_mcp.core.contracts import SafetyBand, ToolSpec  # noqa: E402
from cosmos_mcp.core.guard import WorkspaceGuard  # noqa: E402
from cosmos_mcp.core.proc import ProcessManager  # noqa: E402
from cosmos_mcp.protocol import tools as tools_mod  # noqa: E402
from cosmos_mcp.protocol import transport as transport_mod  # noqa: E402
from cosmos_mcp.protocol.dispatcher import KernelDispatcher  # noqa: E402
from cosmos_mcp.protocol.jsonrpc_lite import (  # noqa: E402
    GEMINI_TASK_MODE_HOWTO as LITE_HOWTO,
    JsonRpcLiteServer,
    _format_mcp_content_blocks,
)
from cosmos_mcp.protocol.oauth import OAuthProvider, OAuthSQLiteStore  # noqa: E402
from cosmos_mcp.protocol.tools import build_core_tools  # noqa: E402
from cosmos_mcp.protocol.transport import (  # noqa: E402
    GEMINI_TASK_MODE_HOWTO,
    HOST_CHATGPT_WEB,
    HOST_GEMINI_WEB,
    HOST_GENERIC_MCP,
    MAX_GEMINI_BINARY_RESOURCE_BYTES,
    MAX_PREVIEW_IMAGE_BYTES,
    PREVIEW_TTL_SECONDS,
    _normalize_result_to_call_tool_result,
    create_image_preview_token,
    create_protocol_app,
    resolve_mcp_wire_host,
    transform_mcp_wire_bytes,
    verify_image_preview_token,
)

FRAME_REQ_HEAD = 0x10
FRAME_REQ_BODY = 0x11
FRAME_REQ_END = 0x12
FRAME_RES_HEAD = 0x20
FRAME_RES_BODY = 0x21
FRAME_RES_END = 0x22


def _make_png_bytes(rgb: Tuple[int, int, int] = (18, 128, 220)) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"

    def _chunk(tag: bytes, body: bytes) -> bytes:
        crc = zlib.crc32(tag + body) & 0xFFFFFFFF
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    row = b"\x00" + bytes(rgb) * 2
    idat = zlib.compress(row * 2)
    return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_wav_bytes(sample_count: int = 32) -> bytes:
    pcm = struct.pack("<" + "h" * sample_count, *([1200, -1200] * (sample_count // 2)))
    data_len = len(pcm)
    riff_len = 36 + data_len
    return (
        b"RIFF"
        + struct.pack("<I", riff_len)
        + b"WAVEfmt "
        + struct.pack("<IHHIIHH", 16, 1, 1, 16000, 32000, 2, 16)
        + b"data"
        + struct.pack("<I", data_len)
        + pcm
    )


def _pkce_pair(seed: str = "mm_wire_pkce_seed_0123456789abcdef_xyz") -> Tuple[str, str]:
    verifier = f"{seed}_verifier_padding_0123456789"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


def _build_dispatcher(ws_dir: Path, st_dir: Path, tier: str = "tier3_workspace_dev") -> Tuple[LiveRuntimePolicy, KernelDispatcher]:
    guard = WorkspaceGuard(
        workspace_roots=[ws_dir],
        restrict_to_workspace=(tier != "tier4_full_power"),
        state_root=st_dir,
        tool_prefix="pc",
    )
    proc_mgr = ProcessManager(guard=guard, state_root=st_dir)
    policy = LiveRuntimePolicy(
        tier_key=tier,
        workspace_roots=[ws_dir],
        cfg_path=st_dir / "config" / "service.json",
        state_root=st_dir,
        guard=guard,
    )
    dispatcher = KernelDispatcher(policy)
    specs, hooks = build_core_tools(guard=guard, proc_mgr=proc_mgr, policy=policy)
    dispatcher.register_tools(specs)
    for hk in hooks:
        dispatcher.add_execution_hook(hk)
    return policy, dispatcher


def _issue_oauth_token(
    client: TestClient,
    *,
    owner_password: str,
    client_name: str,
    redirect_uri: str,
) -> str:
    reg = client.post(
        "/register",
        json={
            "client_name": client_name,
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert reg.status_code in (200, 201), reg.text
    cid = reg.json()["client_id"]
    verifier, challenge = _pkce_pair(cid[:12])
    auth_r = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st_mm",
        },
        follow_redirects=False,
    )
    assert auth_r.status_code in (302, 307)
    loc = auth_r.headers["location"]
    path_qs = urlsplit(loc).path + "?" + urlsplit(loc).query
    html = client.get(path_qs, headers={"Accept": "text/html"}).text
    m_ticket = re.search(r'name="ticket"\s+value="([^"]+)"', html)
    m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html)
    assert m_ticket and m_csrf
    post_r = client.post(
        path_qs,
        data={
            "ticket": m_ticket.group(1),
            "csrf": m_csrf.group(1),
            "password": owner_password,
            "decision": "approve",
        },
        headers={"Accept": "text/html"},
        follow_redirects=False,
    )
    assert post_r.status_code == 302
    code = parse_qs(urlsplit(post_r.headers["location"]).query)["code"][0]
    tok_r = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert tok_r.status_code == 200, tok_r.text
    return str(tok_r.json()["access_token"])


def test_five_multimodal_block_types_unpack_in_transport_and_jsonrpc_lite(tmp_path: Path) -> None:
    png_b64 = base64.b64encode(_make_png_bytes()).decode("ascii")
    wav_b64 = base64.b64encode(_make_wav_bytes()).decode("ascii")
    pdf_b64 = base64.b64encode(b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n").decode("ascii")

    raw_blocks: List[Dict[str, Any]] = [
        {"type": "text", "text": json.dumps({"ok": True, "kind": "bundle"}, ensure_ascii=False)},
        {"type": "image", "data": png_b64, "mimeType": "image/png"},
        {"type": "audio", "data": wav_b64, "mimeType": "audio/wav"},
        {
            "type": "resource",
            "resource": {
                "uri": "C:/workspace_demo/slice.pdf",
                "mimeType": "application/pdf",
                "blob": pdf_b64,
            },
        },
        {
            "type": "resource",
            "resource": {
                "uri": "file:///workspace_demo/notes.txt",
                "mimeType": "text/plain",
                "text": "line 1\nline 2",
            },
        },
        {
            "type": "resource_link",
            "uri": "file:///workspace_demo/report.pdf",
            "name": "report.pdf",
            "title": "Report",
            "description": "Rendered report link",
            "mimeType": "application/pdf",
            "size": 2048,
        },
    ]

    res = _normalize_result_to_call_tool_result(raw_blocks, is_error=False)
    assert res.isError is False
    assert len(res.content) == 6
    dumped = [
        b.model_dump(mode="json", exclude_none=True) if hasattr(b, "model_dump") else dict(b)
        for b in res.content
    ]
    assert [d["type"] for d in dumped] == ["text", "image", "audio", "resource", "resource", "resource_link"]
    assert dumped[1]["mimeType"] == "image/png" and dumped[1]["data"] == png_b64
    assert dumped[2]["mimeType"] == "audio/wav" and dumped[2]["data"] == wav_b64
    assert str(dumped[3]["resource"]["uri"]).startswith("file:///")
    assert dumped[3]["resource"]["blob"] == pdf_b64
    assert dumped[4]["resource"]["text"] == "line 1\nline 2"
    assert dumped[5]["name"] == "report.pdf" and dumped[5]["size"] == 2048

    # Also verify `_FallbackMcpTypes` dataclasses (`AudioContent`, `BlobResourceContents`, `TextResourceContents`, `ResourceLink`)
    fb_types = transport_mod._FallbackMcpTypes()
    orig_types = transport_mod.types
    try:
        transport_mod.types = fb_types  # type: ignore[assignment]
        fb_res = _normalize_result_to_call_tool_result(raw_blocks, is_error=False)
        assert isinstance(fb_res.content[2], fb_types.AudioContent)
        assert isinstance(fb_res.content[3], fb_types.EmbeddedResource)
        assert isinstance(fb_res.content[3].resource, fb_types.BlobResourceContents)
        assert isinstance(fb_res.content[4].resource, fb_types.TextResourceContents)
        assert isinstance(fb_res.content[5], fb_types.ResourceLink)
        fb_dumped = [b.model_dump(mode="json", exclude_none=True) for b in fb_res.content]
        assert [d["type"] for d in fb_dumped] == ["text", "image", "audio", "resource", "resource", "resource_link"]
    finally:
        transport_mod.types = orig_types

    # Verify `jsonrpc_lite._format_mcp_content_blocks` & `JsonRpcLiteServer` preserve all 5 block types (never JSON-stringified)
    lite_generic = _format_mcp_content_blocks(raw_blocks, adapt_google_images=False, user_agent="GenericClient/1.0")
    assert [b["type"] for b in lite_generic] == ["text", "image", "audio", "resource", "resource", "resource_link"]

    _, dispatcher = _build_dispatcher(tmp_path / "ws", tmp_path / "st")
    dispatcher.register_tool(
        ToolSpec(
            base_name="mm_echo",
            handler=lambda caller="": raw_blocks,
            safety_band=SafetyBand.READONLY,
            title="Multimodal Echo",
            description="Return 5 MCP block types for testing.",
        )
    )
    lite_srv = JsonRpcLiteServer(dispatcher)
    st_gen, body_gen = asyncio.run(
        lite_srv.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "pc_mm_echo", "arguments": {}}},
            user_agent="Claude-Desktop/1.0",
        )
    )
    assert st_gen == 200 and body_gen is not None
    c_gen = body_gen["result"]["content"]
    assert [b["type"] for b in c_gen] == ["text", "image", "audio", "resource", "resource", "resource_link"]

    st_gem, body_gem = asyncio.run(
        lite_srv.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "pc_mm_echo", "arguments": {}}},
            user_agent="Google-MCP/1.0",
        )
    )
    assert st_gem == 200 and body_gem is not None
    c_gem = body_gem["result"]["content"]
    assert c_gem[1]["type"] == "resource" and c_gem[1]["resource"]["mimeType"] == "image/png"
    assert c_gem[2]["type"] == "resource" and c_gem[2]["resource"]["mimeType"] == "audio/wav"
    assert json.loads(c_gem[0]["text"])["task_mode_howto"] == LITE_HOWTO

    st_cgpt, body_cgpt = asyncio.run(
        lite_srv.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "pc_mm_echo", "arguments": {}}},
            user_agent="openai-mcp/1.0.0",
        )
    )
    assert st_cgpt == 200 and body_cgpt is not None
    c_cgpt = body_cgpt["result"]["content"]
    assert [b["type"] for b in c_cgpt] == ["text", "image", "resource", "resource_link"]
    assert c_cgpt[1]["type"] == "image"
    assert "text" in c_cgpt[2]["resource"] and "blob" not in c_cgpt[2]["resource"]
    assert json.loads(c_cgpt[0]["text"])["binary_resource_omitted_for_host"] is True


def test_dual_host_wire_adaptation_gemini_oauth_proxy_vs_chatgpt_and_sse(tmp_path: Path) -> None:
    assert resolve_mcp_wire_host(user_agent="nginx/1.25", is_gemini=True) == HOST_GEMINI_WEB
    assert resolve_mcp_wire_host(user_agent="Google-Cloud-Connector/1.0", is_gemini=False) == HOST_GEMINI_WEB
    assert resolve_mcp_wire_host(user_agent="openai-mcp/1.2.0", is_gemini=False) == HOST_CHATGPT_WEB
    assert resolve_mcp_wire_host(user_agent="python-httpx/0.27", client_platform="OpenAI ChatGPT") == HOST_CHATGPT_WEB
    assert resolve_mcp_wire_host(user_agent="Claude-Desktop/1.0") == HOST_GENERIC_MCP

    png_b64 = base64.b64encode(_make_png_bytes()).decode("ascii")
    wav_b64 = base64.b64encode(_make_wav_bytes(64)).decode("ascii")
    mp4_b64 = base64.b64encode(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom").decode("ascii")

    # 1) Direct wire-level SSE & JSON check (including >700 KiB oversized binary guard)
    oversized_b64 = base64.b64encode(b"A" * (MAX_GEMINI_BINARY_RESOURCE_BYTES + 2048)).decode("ascii")
    sse_payload = (
        "event: message\r\n"
        "data: "
        + json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps({"ok": True, "peak_dbfs": -1.2})},
                        {"type": "image", "data": png_b64, "mimeType": "image/png"},
                        {"type": "audio", "data": wav_b64, "mimeType": "audio/wav"},
                        {"type": "audio", "data": oversized_b64, "mimeType": "audio/mpeg"},
                    ],
                    "isError": False,
                },
            }
        )
        + "\r\n\r\n"
    ).encode("utf-8")

    sse_gemini_raw = transform_mcp_wire_bytes(
        sse_payload,
        "text/event-stream",
        user_agent="envoy-proxy/1.0",
        is_gemini=True,
        tool_name="read_file",
    ).decode("utf-8")
    data_line = [ln for ln in sse_gemini_raw.splitlines() if ln.startswith("data:")][0]
    gem_sse_doc = json.loads(data_line[5:].strip())["result"]["content"]
    assert len(gem_sse_doc) == 3  # oversized >700 KiB audio dropped, <=700 KiB audio + image kept
    gem_meta = json.loads(gem_sse_doc[0]["text"])
    assert gem_meta["task_mode_howto"] == GEMINI_TASK_MODE_HOWTO
    assert gem_meta["oversized_binary_resource_omitted"] is True
    assert gem_sse_doc[1]["type"] == "resource" and gem_sse_doc[1]["resource"]["uri"] == "file:///localpc_capture_1.png"
    assert gem_sse_doc[2]["type"] == "resource" and gem_sse_doc[2]["resource"]["mimeType"] == "audio/wav"

    # 2) Full ASGI HTTP test: OAuth DCR Gemini client behind rewritten proxy UA vs ChatGPT client (`openai-mcp`)
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True)
    st_dir = tmp_path / "st"
    pub_url = "https://connector-demo.example.org"
    creds = ensure_initialized(
        product_root=st_dir,
        public_url=pub_url,
        port=18196,
        cli_state_dir=str(st_dir),
        workspace_roots=[ws_dir],
    )
    conn_txt = (st_dir / "连接信息_CONNECTION_INFO.txt").read_text(encoding="utf-8")
    m_pw = re.search(r"授权页连接口令\s*:\s*([^\r\n]+)", conn_txt)
    assert m_pw is not None
    owner_pw = m_pw.group(1).strip()

    policy, dispatcher = _build_dispatcher(ws_dir, st_dir)
    dispatcher.register_tool(
        ToolSpec(
            base_name="media_bundle",
            handler=lambda caller="": [
                {"type": "text", "text": json.dumps({"ok": True, "clipping_samples": 4, "duration_sec": 3.5})},
                {"type": "image", "data": png_b64, "mimeType": "image/png"},
                {"type": "audio", "data": wav_b64, "mimeType": "audio/wav"},
                {
                    "type": "resource",
                    "resource": {"uri": "file:///demo/clip.mp4", "mimeType": "video/mp4", "blob": mp4_b64},
                },
            ],
            safety_band=SafetyBand.READONLY,
            title="Media Bundle",
            description="Synthetic multimodal bundle.",
        )
    )

    store = OAuthSQLiteStore(st_dir / "state" / "oauth.sqlite3")
    provider = OAuthProvider(
        store=store,
        base_url=pub_url,
        password_hash=str(creds["password_hash"]),
        salt=str(creds["salt"]),
        tier_label=policy.dynamic_tier_label(),
        tier_key=policy.tier_key,
        toolset_profile=policy.toolset_profile,
        tool_prefix="pc",
    )
    app = create_protocol_app(
        dispatcher,
        policy=policy,
        store=store,
        provider=provider,
        public_url=pub_url,
        port=18196,
        local_api_token=str(creds["local_api_token"]),
    )

    with TestClient(app, base_url=pub_url) as client:
        gemini_tok = _issue_oauth_token(
            client,
            owner_password=owner_pw,
            client_name="Web Gemini Connector",
            redirect_uri="https://oauth-redirect.googleusercontent.com/r/demo-connector",
        )
        chatgpt_tok = _issue_oauth_token(
            client,
            owner_password=owner_pw,
            client_name="Web ChatGPT Connector",
            redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
        )

        # Gemini client with proxy-rewritten non-Google User-Agent STILL receives EmbeddedResource + task_mode_howto!
        r_gem = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "pc_media_bundle", "arguments": {}}},
            headers={
                "Authorization": f"Bearer {gemini_tok}",
                "Accept": "application/json, text/event-stream",
                "User-Agent": "Cloudflare-Worker-Proxy/1.0",
            },
        )
        assert r_gem.status_code == 200, r_gem.text
        gem_content = r_gem.json()["result"]["content"]
        assert len(gem_content) == 4
        gem_m0 = json.loads(gem_content[0]["text"])
        assert gem_m0["task_mode_howto"] == GEMINI_TASK_MODE_HOWTO
        assert gem_m0["preview_url"].startswith(f"{pub_url}/preview/")
        assert all(blk["type"] == "resource" for blk in gem_content[1:])
        assert gem_content[1]["resource"]["mimeType"] == "image/png"
        assert gem_content[2]["resource"]["mimeType"] == "audio/wav"
        assert gem_content[3]["resource"]["mimeType"] == "video/mp4"

        # ChatGPT client (`openai-mcp`) keeps ImageContent (`type=='image'`) and strips audio/video binary blobs!
        r_cgpt = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "pc_media_bundle", "arguments": {}}},
            headers={
                "Authorization": f"Bearer {chatgpt_tok}",
                "Accept": "application/json, text/event-stream",
                "User-Agent": "openai-mcp/1.0.0",
            },
        )
        assert r_cgpt.status_code == 200, r_cgpt.text
        cgpt_content = r_cgpt.json()["result"]["content"]
        assert len(cgpt_content) == 2
        assert cgpt_content[0]["type"] == "text"
        assert cgpt_content[1]["type"] == "image"
        assert cgpt_content[1]["data"] == png_b64
        cgpt_m0 = json.loads(cgpt_content[0]["text"])
        assert cgpt_m0["binary_resource_omitted_for_host"] is True
        assert cgpt_m0["omitted_binary_blocks"] == 2
        assert "task_mode_howto" not in cgpt_m0
        assert wav_b64 not in r_cgpt.text and mp4_b64 not in r_cgpt.text

        # Dynamic in-memory image (`media_bundle` has no disk path) was written to `state_root/preview_cache` with 300s HMAC
        prev_path = urlsplit(cgpt_m0["preview_url"]).path
        r_prev = client.get(prev_path)
        assert r_prev.status_code == 200
        assert r_prev.headers["content-type"].startswith("image/png")
        assert r_prev.content == _make_png_bytes()


def test_preview_cache_300s_ttl_all_tools_and_lazy_eviction(tmp_path: Path) -> None:
    assert PREVIEW_TTL_SECONDS == 300
    secret = b"unit_test_preview_secret_32bytes"
    sample_img = tmp_path / "sample.png"
    sample_img.write_bytes(_make_png_bytes())

    t0 = 1_700_000_000.0
    tok = create_image_preview_token(sample_img, secret, now=t0)
    assert verify_image_preview_token(tok, secret, now=t0 + 299.0) is not None
    assert verify_image_preview_token(tok, secret, now=t0 + 301.0) is None

    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True)
    st_dir = tmp_path / "st"
    pub_url = "https://preview-test.example.org"
    creds = ensure_initialized(
        product_root=st_dir,
        public_url=pub_url,
        port=18296,
        cli_state_dir=str(st_dir),
        workspace_roots=[ws_dir],
    )
    conn_txt = (st_dir / "连接信息_CONNECTION_INFO.txt").read_text(encoding="utf-8")
    owner_pw = re.search(r"授权页连接口令\s*:\s*([^\r\n]+)", conn_txt).group(1).strip()  # type: ignore[union-attr]

    policy, dispatcher = _build_dispatcher(ws_dir, st_dir, tier="tier3_workspace_dev")
    png_shot = _make_png_bytes((220, 40, 60))
    png_cua = _make_png_bytes((40, 190, 90))
    dispatcher.register_tools(
        [
            ToolSpec(
                base_name="browser_use",
                handler=lambda action="screenshot", caller="": [
                    {"type": "text", "text": json.dumps({"ok": True, "pack": "browser", "action": action})},
                    {"type": "image", "data": base64.b64encode(png_shot).decode("ascii"), "mimeType": "image/png"},
                ],
                safety_band=SafetyBand.READONLY,
                title="Stub Browser Screenshot",
                description="Stub screenshot tool.",
            ),
            ToolSpec(
                base_name="cua_window",
                handler=lambda action="capture", caller="": [
                    {"type": "text", "text": json.dumps({"ok": True, "pack": "cua", "action": action})},
                    {"type": "image", "data": base64.b64encode(png_cua).decode("ascii"), "mimeType": "image/png"},
                ],
                safety_band=SafetyBand.READONLY,
                title="Stub Window Capture",
                description="Stub capture tool.",
            ),
        ]
    )

    # Plant an expired file (>300s old) inside `state_root/preview_cache` to verify lazy cleanup
    cache_dir = st_dir / "preview_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    stale_bytes = _make_png_bytes((1, 2, 3))
    stale_sha = hashlib.sha256(stale_bytes).hexdigest()
    stale_file = cache_dir / f"{stale_sha}.png"
    stale_file.write_bytes(stale_bytes)
    old_ts = time.time() - 400.0
    os.utime(stale_file, (old_ts, old_ts))

    store = OAuthSQLiteStore(st_dir / "state" / "oauth.sqlite3")
    provider = OAuthProvider(
        store=store,
        base_url=pub_url,
        password_hash=str(creds["password_hash"]),
        salt=str(creds["salt"]),
        tier_label=policy.dynamic_tier_label(),
        tier_key=policy.tier_key,
        toolset_profile=policy.toolset_profile,
        tool_prefix="pc",
    )
    app = create_protocol_app(
        dispatcher,
        policy=policy,
        store=store,
        provider=provider,
        public_url=pub_url,
        port=18296,
        local_api_token=str(creds["local_api_token"]),
    )

    with TestClient(app, base_url=pub_url) as client:
        bearer = _issue_oauth_token(
            client,
            owner_password=owner_pw,
            client_name="ChatGPT Preview Check",
            redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
        )
        hdrs = {
            "Authorization": f"Bearer {bearer}",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "openai-mcp/1.0.0",
        }
        for idx, (tool_nm, expected_bytes) in enumerate((("pc_browser_use", png_shot), ("pc_cua_window", png_cua)), 1):
            r_call = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool_nm, "arguments": {}}},
                headers=hdrs,
            )
            assert r_call.status_code == 200
            meta = json.loads(r_call.json()["result"]["content"][0]["text"])
            assert meta["preview_url"].startswith(f"{pub_url}/preview/")
            r_img = client.get(urlsplit(meta["preview_url"]).path)
            assert r_img.status_code == 200
            assert r_img.content == expected_bytes

        # Stale cache entry (>300s) was lazily evicted during new preview_cache write
        assert not stale_file.exists()


def test_vps_hub_cosmos_node_websocket_preview_relay_and_red_cases(tmp_path: Path) -> None:
    hub_ws = tmp_path / "hub_ws"
    hub_st = tmp_path / "hub_state"
    child_ws = tmp_path / "child_ws"
    child_outside = tmp_path / "child_outside"
    child_st = tmp_path / "child_state"
    for d in (hub_ws, child_ws, child_outside):
        d.mkdir(parents=True)

    shared_node_secret = "n" * 64
    (hub_st / "secrets").mkdir(parents=True, exist_ok=True)
    (hub_st / "secrets" / "vps_node_secret.txt").write_text(shared_node_secret + "\n", encoding="utf-8")
    (child_st / "secrets").mkdir(parents=True, exist_ok=True)
    (child_st / "secrets" / "vps_node_secret.txt").write_text(shared_node_secret + "\n", encoding="utf-8")

    # Child PC node has the real image file on its own disk (not inside `hub_ws`)
    child_png_bytes = _make_png_bytes((99, 45, 210))
    child_img_path = child_ws / "figure_hd.png"
    child_img_path.write_bytes(child_png_bytes)
    outside_img_path = child_outside / "secret.png"
    outside_img_path.write_bytes(child_png_bytes)

    # Build child PC protocol app to verify real end-to-end `hop_tok` HMAC verification on the node side!
    child_creds = ensure_initialized(
        product_root=child_st,
        public_url="http://127.0.0.1:18397",
        port=18397,
        cli_state_dir=str(child_st),
        workspace_roots=[child_ws],
    )
    child_policy, child_disp = _build_dispatcher(child_ws, child_st, tier="tier3_workspace_dev")
    child_app = create_protocol_app(
        child_disp,
        policy=child_policy,
        public_url="http://127.0.0.1:18397",
        port=18397,
        local_api_token=str(child_creds["local_api_token"]),
    )

    # Build VPS Hub protocol app (`tunnel_mode="vps_hub"`, distinct credentials/local_api_token from child!)
    hub_pub = "https://vps-hub.example.org"
    hub_creds = ensure_initialized(
        product_root=hub_st,
        public_url=hub_pub,
        port=18396,
        cli_state_dir=str(hub_st),
        workspace_roots=[hub_ws],
    )
    conn_txt = (hub_st / "连接信息_CONNECTION_INFO.txt").read_text(encoding="utf-8")
    hub_pw = re.search(r"授权页连接口令\s*:\s*([^\r\n]+)", conn_txt).group(1).strip()  # type: ignore[union-attr]

    hub_policy, hub_disp = _build_dispatcher(hub_ws, hub_st, tier="tier3_workspace_dev")
    hub_disp.vps_hub_mode = True
    hub_store = OAuthSQLiteStore(hub_st / "state" / "oauth.sqlite3")
    hub_provider = OAuthProvider(
        store=hub_store,
        base_url=hub_pub,
        password_hash=str(hub_creds["password_hash"]),
        salt=str(hub_creds["salt"]),
        tier_label=hub_policy.dynamic_tier_label(),
        tier_key=hub_policy.tier_key,
        toolset_profile=hub_policy.toolset_profile,
        tool_prefix="pc",
        tunnel_mode="vps_hub",
    )
    hub_app = create_protocol_app(
        hub_disp,
        policy=hub_policy,
        store=hub_store,
        provider=hub_provider,
        public_url=hub_pub,
        port=18396,
        local_api_token=str(hub_creds["local_api_token"]),
        tunnel_mode="vps_hub",
    )

    meta_b64 = base64.urlsafe_b64encode(
        json.dumps(
            {
                "node_id": "workpc",
                "workspace_roots": [str(child_ws)],
                "drives": [],
                "platform": "win32",
                "device_label": "WorkPC",
            }
        ).encode("utf-8")
    ).decode("ascii")

    ws_requests_seen: List[Dict[str, Any]] = []

    with TestClient(child_app, base_url="http://127.0.0.1:18397") as child_client, TestClient(
        hub_app, base_url=hub_pub
    ) as hub_client:
        bearer = _issue_oauth_token(
            hub_client,
            owner_password=hub_pw,
            client_name="ChatGPT Hub Client",
            redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
        )
        mcp_hdrs = {
            "Authorization": f"Bearer {bearer}",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "openai-mcp/1.0.0",
        }

        with ThreadPoolExecutor(max_workers=2) as pool, hub_client.websocket_connect(
            "/_cosmos_node",
            headers={
                "Authorization": f"Bearer {shared_node_secret}",
                "X-Cosmos-Node-Alias": "workpc",
                "X-Cosmos-Node-Meta": meta_b64,
            },
        ) as ws_conn:
            # 1) Invoke `pc_read_file` targeting `child_img_path` on remote child node `workpc`
            call_fut = pool.submit(
                hub_client.post,
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {"name": "pc_read_file", "arguments": {"path": str(child_img_path), "target": "workpc"}},
                },
                headers=mcp_hdrs,
            )

            raw_h = ws_conn.receive_bytes()
            assert raw_h[0] == FRAME_REQ_HEAD
            exec_rid = raw_h[1:17]
            exec_head = json.loads(raw_h[17:].decode("utf-8"))
            assert exec_head["path_qs"] == "/_cosmos_node/exec"
            while True:
                fr = ws_conn.receive_bytes()
                if fr[0] == FRAME_REQ_END and fr[1:17] == exec_rid:
                    break

            # Child node returns thumbnail ImageContent + remote `path`
            thumb_b64 = base64.b64encode(_make_png_bytes((10, 10, 10))).decode("ascii")
            node_exec_res = {
                "ok": True,
                "result": [
                    {"type": "text", "text": json.dumps({"ok": True, "path": str(child_img_path), "is_image": True})},
                    {"type": "image", "data": thumb_b64, "mimeType": "image/png"},
                ],
                "is_error": False,
            }
            ws_conn.send_bytes(
                bytes([FRAME_RES_HEAD])
                + exec_rid
                + json.dumps({"status": 200, "headers": [["content-type", "application/json"]]}).encode("utf-8")
            )
            ws_conn.send_bytes(bytes([FRAME_RES_BODY]) + exec_rid + json.dumps(node_exec_res).encode("utf-8"))
            ws_conn.send_bytes(bytes([FRAME_RES_END]) + exec_rid)

            mcp_resp = call_fut.result(timeout=5.0)
            assert mcp_resp.status_code == 200, mcp_resp.text
            res_meta = json.loads(mcp_resp.json()["result"]["content"][0]["text"])
            preview_url = res_meta["preview_url"]
            assert preview_url.startswith(f"{hub_pub}/preview/")

            hub_secret = hub_app.state.preview_secret_getter()
            raw_tok = urlsplit(preview_url).path.split("/preview/", 1)[1]
            verified_tok = verify_image_preview_token(raw_tok, hub_secret)
            assert verified_tok is not None
            assert verified_tok["node_id"] == "workpc"
            assert verified_tok["path"] == str(child_img_path)

            # 2) `GET /preview/{token}` on VPS Hub relays over `/_cosmos_node` WebSocket to real `child_client`!
            prev_fut = pool.submit(hub_client.get, urlsplit(preview_url).path)
            p_head_frame = ws_conn.receive_bytes()
            assert p_head_frame[0] == FRAME_REQ_HEAD
            p_rid = p_head_frame[1:17]
            p_head = json.loads(p_head_frame[17:].decode("utf-8"))
            ws_requests_seen.append(p_head)
            while True:
                p_end = ws_conn.receive_bytes()
                if p_end[0] == FRAME_REQ_END and p_end[1:17] == p_rid:
                    break

            assert p_head["method"] == "GET"
            assert p_head["path_qs"].startswith("/preview/")
            child_resp = child_client.get(p_head["path_qs"], headers=p_head["headers"])
            assert child_resp.status_code == 200

            ws_conn.send_bytes(
                bytes([FRAME_RES_HEAD])
                + p_rid
                + json.dumps({"status": child_resp.status_code, "headers": [["content-type", "image/png"]]}).encode("utf-8")
            )
            ws_conn.send_bytes(bytes([FRAME_RES_BODY]) + p_rid + child_resp.content)
            ws_conn.send_bytes(bytes([FRAME_RES_END]) + p_rid)

            hub_prev_resp = prev_fut.result(timeout=5.0)
            assert hub_prev_resp.status_code == 200
            assert hub_prev_resp.headers["content-type"].startswith("image/png")
            assert hub_prev_resp.content == child_png_bytes

            # 2b) Node-side `@preview_cache/<sha256>.png` cache reference also relays cleanly over `/_cosmos_node`
            child_cache_dir = child_st / "preview_cache"
            child_cache_dir.mkdir(parents=True, exist_ok=True)
            cache_img_bytes = _make_png_bytes((200, 180, 15))
            cache_ref_name = f"{hashlib.sha256(cache_img_bytes).hexdigest()}.png"
            (child_cache_dir / cache_ref_name).write_bytes(cache_img_bytes)
            cache_tok = create_image_preview_token(
                f"@preview_cache/{cache_ref_name}", hub_secret, ttl_seconds=300, node_id="workpc"
            )
            cache_fut = pool.submit(hub_client.get, f"/preview/{cache_tok}")
            c_hf = ws_conn.receive_bytes()
            c_rid = c_hf[1:17]
            c_head = json.loads(c_hf[17:].decode("utf-8"))
            while True:
                c_end = ws_conn.receive_bytes()
                if c_end[0] == FRAME_REQ_END and c_end[1:17] == c_rid:
                    break
            c_child_resp = child_client.get(c_head["path_qs"], headers=c_head["headers"])
            assert c_child_resp.status_code == 200
            ws_conn.send_bytes(bytes([FRAME_RES_HEAD]) + c_rid + json.dumps({"status": 200}).encode("utf-8"))
            ws_conn.send_bytes(bytes([FRAME_RES_BODY]) + c_rid + c_child_resp.content)
            ws_conn.send_bytes(bytes([FRAME_RES_END]) + c_rid)
            r_cache_ok = cache_fut.result(timeout=5.0)
            assert r_cache_ok.status_code == 200
            assert r_cache_ok.content == cache_img_bytes

            # 3) Red cases: tampered token, expired token, out-of-workspace path, traversal `..` -> immediate 403 (zero WS traffic)
            flip = "X" if not raw_tok.endswith("X") else "Y"
            assert hub_client.get(f"/preview/{raw_tok[:-1]}{flip}").status_code == 403

            exp_tok = create_image_preview_token(str(child_img_path), hub_secret, ttl_seconds=-5, node_id="workpc")
            assert hub_client.get(f"/preview/{exp_tok}").status_code == 403

            oob_tok = create_image_preview_token(str(outside_img_path), hub_secret, ttl_seconds=300, node_id="workpc")
            r_oob = hub_client.get(f"/preview/{oob_tok}")
            assert r_oob.status_code == 403
            assert r_oob.json()["error"] == "preview_path_outside_workspace"

            trav_tok = create_image_preview_token(
                f"{child_ws}/../child_outside/secret.png", hub_secret, ttl_seconds=300, node_id="workpc"
            )
            assert hub_client.get(f"/preview/{trav_tok}").status_code == 403

            # 4) Red case: >20 MiB oversized response streamed from child node -> 403 `preview_file_size_rejected`
            big_fut = pool.submit(hub_client.get, urlsplit(preview_url).path)
            b_hf = ws_conn.receive_bytes()
            b_rid = b_hf[1:17]
            while True:
                bf_end = ws_conn.receive_bytes()
                if bf_end[0] == FRAME_REQ_END and bf_end[1:17] == b_rid:
                    break
            ws_conn.send_bytes(bytes([FRAME_RES_HEAD]) + b_rid + json.dumps({"status": 200}).encode("utf-8"))
            chunk_1mb = b"\x89PNG\r\n\x1a\n" + (b"\x00" * (1024 * 1024))
            for _ in range(21):
                ws_conn.send_bytes(bytes([FRAME_RES_BODY]) + b_rid + chunk_1mb)
            ws_conn.send_bytes(bytes([FRAME_RES_END]) + b_rid)
            r_big = big_fut.result(timeout=8.0)
            assert r_big.status_code == 403
            assert r_big.json()["error"] == "preview_file_size_rejected"
            assert MAX_PREVIEW_IMAGE_BYTES == 20 * 1024 * 1024

            # 5) Red case: non-image magic header returned by child node -> 403 `unsupported_preview_media_type`
            bad_mime_fut = pool.submit(hub_client.get, urlsplit(preview_url).path)
            m_hf = ws_conn.receive_bytes()
            m_rid = m_hf[1:17]
            while True:
                mf_end = ws_conn.receive_bytes()
                if mf_end[0] == FRAME_REQ_END and mf_end[1:17] == m_rid:
                    break
            ws_conn.send_bytes(bytes([FRAME_RES_HEAD]) + m_rid + json.dumps({"status": 200}).encode("utf-8"))
            ws_conn.send_bytes(bytes([FRAME_RES_BODY]) + m_rid + b"<html>not an image</html>")
            ws_conn.send_bytes(bytes([FRAME_RES_END]) + m_rid)
            r_bad_mime = bad_mime_fut.result(timeout=5.0)
            assert r_bad_mime.status_code == 403
            assert r_bad_mime.json()["error"] == "unsupported_preview_media_type"

        # 6) Red case: child node disconnected -> 503 `preview_node_offline`
        r_offline = hub_client.get(urlsplit(preview_url).path)
        assert r_offline.status_code == 503
        assert r_offline.json()["error"] == "preview_node_offline"


def test_tool_schemas_dispatcher_passthrough_skill_doc_and_hygiene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True)
    st_dir = tmp_path / "st"
    _, dispatcher = _build_dispatcher(ws_dir, st_dir)

    by_name = {t["name"]: t for t in dispatcher.list_tool_dicts()}
    rf = by_name["pc_read_file"]
    rf_props = rf["inputSchema"]["properties"]
    for expected_key in (
        "pages",
        "render",
        "crop_box",
        "start_sec",
        "end_sec",
        "fps",
        "cell_index",
        "extract_media_index",
    ):
        assert expected_key in rf_props, f"Missing `{expected_key}` in read_file schema"
    assert rf_props["render"]["enum"] == ["auto", "text", "image", "pdf"]
    assert rf_props["crop_box"]["minItems"] == 4 and rf_props["crop_box"]["maxItems"] == 4
    assert "artifacts/" in rf["description"]

    wf = by_name["pc_write_file"]
    wf_props = wf["inputSchema"]["properties"]
    assert wf_props["mode"]["enum"] == ["overwrite", "append", "append_base64"]
    assert "base64" in wf_props["encoding"]["description"]
    assert "append_base64" in wf_props["expected_sha256"]["description"]
    assert "append_base64" in wf["description"]

    # 1) Old `core/fs.py` compatibility: passing new multimodal kwargs does NOT raise TypeError on legacy `fs.read_file`
    txt_p = ws_dir / "note.txt"
    txt_p.write_text("alpha\nbeta\n", encoding="utf-8")
    legacy_res, legacy_err = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_read_file",
            {
                "path": str(txt_p),
                "pages": "1-2",
                "render": "image",
                "crop_box": [100, 100, 500, 500],
                "start_sec": 1.5,
                "end_sec": 8.0,
                "fps": 10.0,
                "cell_index": 2,
                "extract_media_index": 0,
            },
        )
    )
    assert legacy_err is False and legacy_res["ok"] is True

    # 2) Forward-compatibility: once `file_ops.read_file` & `file_ops.write_file` accept multimodal kwargs, all pass through!
    captured_read: Dict[str, Any] = {}
    captured_write: Dict[str, Any] = {}

    def _spy_read_file(**kwargs: Any) -> Dict[str, Any]:
        captured_read.update(kwargs)
        return {"ok": True, "path": str(kwargs.get("path") or "")}

    def _spy_write_file(**kwargs: Any) -> Dict[str, Any]:
        captured_write.update(kwargs)
        return {"ok": True, "path": str(kwargs.get("path") or ""), "mode": kwargs.get("mode")}

    monkeypatch.setattr(tools_mod.file_ops, "read_file", _spy_read_file)
    monkeypatch.setattr(tools_mod.file_ops, "write_file", _spy_write_file)

    _, err_r = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_read_file",
            {
                "path": str(txt_p),
                "pages": "1-4",
                "render": "pdf",
                "bbox": [50, 60, 700, 800],
                "start_sec": 2.0,
                "end_sec": 12.5,
                "fps": 12.0,
                "cell_index": 3,
                "extract_media_index": 1,
            },
        )
    )
    assert err_r is False
    assert captured_read["pages"] == "1-4"
    assert captured_read["render"] == "pdf"
    assert captured_read["crop_box"] == [50, 60, 700, 800]
    assert captured_read["start_sec"] == 2.0 and captured_read["end_sec"] == 12.5 and captured_read["fps"] == 12.0
    assert captured_read["cell_index"] == 3 and captured_read["extract_media_index"] == 1

    out_bin = ws_dir / "chunked.bin"
    _, err_w = asyncio.run(
        dispatcher.call_tool_raw(
            "pc_write_file",
            {
                "path": str(out_bin),
                "content": base64.b64encode(b"chunk-data").decode("ascii"),
                "mode": "append_base64",
                "encoding": "base64",
                "expected_sha256": "a" * 64,
            },
        )
    )
    assert err_w is False
    assert captured_write["mode"] == "append_base64"
    assert captured_write["encoding"] == "base64"
    assert captured_write["expected_sha256"] == "a" * 64

    # 3) `host_skills/SKILL.md` contract & pure-stdlib / zero-private-leak hygiene check
    skill_md = (REPO_ROOT / "host_skills" / "SKILL.md").read_text(encoding="utf-8")
    for token in ("crop_box", "render=", "start_sec", "task_mode_howto", "artifacts/", "append_base64", "expected_sha256"):
        assert token in skill_md, f"Expected `{token}` in host_skills/SKILL.md"

    stdlib_names = set(sys.stdlib_module_names) | {"__future__", "cosmos_mcp"}
    for rel in ("src/cosmos_mcp/protocol/dispatcher.py", "src/cosmos_mcp/protocol/jsonrpc_lite.py"):
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for al in node.names:
                    assert al.name.split(".")[0] in stdlib_names, f"Non-stdlib import `{al.name}` in {rel}"
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                assert node.module.split(".")[0] in stdlib_names, f"Non-stdlib import `{node.module}` in {rel}"

    # 4) Cross-platform Python compatibility & public-repo privacy hygiene check across all touched files
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    from ci_preflight import check_python_source_compat

    touched_py = (
        "src/cosmos_mcp/protocol/transport.py",
        "src/cosmos_mcp/protocol/jsonrpc_lite.py",
        "src/cosmos_mcp/protocol/tools.py",
        "src/cosmos_mcp/protocol/dispatcher.py",
        "src/cosmos_mcp/packs/browser.py",
        "src/cosmos_mcp/packs/desktop.py",
        "tests/test_multimodal_wire.py",
    )
    conn_hash_re = re.compile(r"custom" + r"_mcp__[0-9a-f]{16,}", re.IGNORECASE)
    for rel_py in touched_py:
        src_txt = (REPO_ROOT / rel_py).read_text(encoding="utf-8")
        issues = check_python_source_compat(src_txt, rel_py)
        assert not issues, f"Source compat issues in {rel_py}: {issues}"
        assert conn_hash_re.search(src_txt) is None, f"Private connector hash leaked in {rel_py}"

