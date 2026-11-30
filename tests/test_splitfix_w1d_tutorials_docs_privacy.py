"""Wave 1 Track D Regression Suite: `open_page="auth"`, Secrecy UI Wiring, Docs & Screenshot Redaction."""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from typing import Dict, List

import pytest
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from cosmos_mcp.core import tutorials_catalog  # noqa: E402

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def test_open_page_auth_and_appearance_catalog_and_guides_aligned() -> None:
    """Verify 6th settings category `auth` (`#settings/auth`) and `appearance` across catalog, skills, and guides."""
    assert "auth" in tutorials_catalog.ALLOWED_STUDIO_PAGE_KEYS
    assert "appearance" in tutorials_catalog.ALLOWED_STUDIO_PAGE_KEYS
    assert set(tutorials_catalog._STUDIO_PAGE_MAP.keys()) == set(tutorials_catalog.ALLOWED_STUDIO_PAGE_KEYS)

    for raw_key in ("auth", "#settings/auth", "/#settings/auth", "settings/auth"):
        resolved = tutorials_catalog.resolve_local_studio_page(raw_key, port=18961)
        assert resolved["canonical_page"] == "auth"
        assert resolved["url"] == "http://127.0.0.1:18961/#settings/auth"
        assert resolved["guide_topic"] in tutorials_catalog.CANONICAL_GUIDE_TOPICS

    deep_links = tutorials_catalog.build_studio_deep_links(18961)
    assert deep_links["auth"] == "http://127.0.0.1:18961/#settings/auth"
    assert deep_links["appearance"] == "http://127.0.0.1:18961/#settings/appearance"

    opened: List[str] = []
    res_open = tutorials_catalog.open_local_studio_page_safely(
        "auth",
        port=18961,
        opener=lambda u: (opened.append(u) or True),
    )
    assert res_open["ok"] is True
    assert res_open["page"] == "auth"
    if res_open["opened"]:
        assert opened == ["http://127.0.0.1:18961/#settings/auth"]

    overview_md = tutorials_catalog.get_tutorial_guide("overview", port=18961)["markdown"]
    assert "左侧含 6 个分类页签" in overview_md
    assert "左侧含 5 个分类页签" not in overview_md
    assert "`鉴权与凭据`（`#settings/auth`）" in overview_md

    pub_md = tutorials_catalog.render_public_tutorials_markdown()
    assert "左侧含 6 个分类页签" in pub_md
    assert "#settings/auth" in pub_md

    for rel_path in (
        "host_skills/SKILL.md",
        "host_skills/webai2pc-setup-tutorial/SKILL.md",
        "docs/AI_SETUP_GUIDE.md",
        "docs/en/AI_SETUP_GUIDE.md",
    ):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert '"auth"' in text, f"Missing 'auth' in {rel_path}"
        assert '"appearance"' in text, f"Missing 'appearance' in {rel_path}"

    tut_skill = (REPO_ROOT / "host_skills/webai2pc-setup-tutorial/SKILL.md").read_text(encoding="utf-8")
    assert "#settings/auth" in tut_skill
    assert "#settings/appearance" in tut_skill
    assert "左侧六分类设置中心" in tut_skill
    assert "左侧五分类设置中心" not in tut_skill


def test_tutorials_html_anti_share_visible_and_studio_v2_labels() -> None:
    """Verify `#tut-anti-share-strip` is not CSS-hidden and legacy Studio 1.0 / `.undo_history` strings are gone."""
    tut_html = (REPO_ROOT / "src/cosmos_mcp/studio/static/tutorials.html").read_text(encoding="utf-8")
    assert not re.search(r"#tut-anti-share-strip\s*\{[^}]*display\s*:\s*none", tut_html)
    assert ".undo_history" not in tut_html
    assert "&lt;state_root&gt;/history" in tut_html
    assert "&lt;state_root&gt;/trash" in tut_html

    for legacy_tab in (
        "总览与网页连接",
        "工作区与 Python 环境",
        "工具中心与安全开关",
        "技能中心",
        "实时任务与修改恢复",
        "首屏右上角",
    ):
        assert legacy_tab not in tut_html, f"Found stale Studio 1.0 label {legacy_tab!r} in tutorials.html"


def test_security_uninstall_js_selectors_bilingual_copy_guard_and_state_paths() -> None:
    """Verify `security-uninstall.js` binds real `index.html` IDs, decorates ZH/EN prompts, and drops `.undo_history`."""
    js_path = REPO_ROOT / "src/cosmos_mcp/studio/static/security-uninstall.js"
    js_src = js_path.read_text(encoding="utf-8")

    assert ".undo_history" not in js_src
    assert "<state_root>/history" in js_src
    assert "<state_root>/trash" in js_src
    assert "更换私密地址" not in js_src
    assert "开启 / 更换路径" in js_src
    assert "cmcp_*" in js_src

    for real_id in (
        "gw-endpoint-secret-status-pill",
        "auth-endpoint-secret-pill",
        "gw-rotate-endpoint-secret-btn",
        "auth-rotate-endpoint-secret-btn",
        "gw-disable-endpoint-secret-btn",
        "auth-disable-endpoint-secret-btn",
    ):
        assert real_id in js_src, f"Missing index.html element ID {real_id!r} in security-uninstall.js"

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not installed")

    harness = r"""
const fs = require("fs");
const vm = require("vm");

const jsCode = fs.readFileSync(process.argv[1], "utf8");

function makeEl(id, tag = "DIV", text = "") {
  const attrs = {};
  const listeners = {};
  return {
    id,
    tagName: tag,
    textContent: text,
    className: "",
    disabled: false,
    style: { display: "" },
    children: [],
    firstChild: null,
    parentElement: null,
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    removeAttribute(k) { delete attrs[k]; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    insertBefore(child) { this.children.unshift(child); this.firstChild = child; els[child.id] = child; },
    appendChild(child) { this.children.push(child); els[child.id] = child; },
    _listeners: listeners,
  };
}

const els = {
  "studio-boot-data": makeEl("studio-boot-data", "SCRIPT", JSON.stringify({
    csrf_token: "csrf_test_123",
    connection: {
      endpoint_secret_enabled: true,
      endpoint_secret_masked: "ab12••••yz90",
      plaintext_password_wiped: true,
    }
  })),
  "gw-endpoint-secret-status-pill": makeEl("gw-endpoint-secret-status-pill", "SPAN"),
  "auth-endpoint-secret-pill": makeEl("auth-endpoint-secret-pill", "SPAN"),
  "gw-rotate-endpoint-secret-btn": makeEl("gw-rotate-endpoint-secret-btn", "BUTTON"),
  "auth-rotate-endpoint-secret-btn": makeEl("auth-rotate-endpoint-secret-btn", "BUTTON"),
  "gw-disable-endpoint-secret-btn": makeEl("gw-disable-endpoint-secret-btn", "BUTTON", "关闭并恢复 /mcp"),
  "auth-disable-endpoint-secret-btn": makeEl("auth-disable-endpoint-secret-btn", "BUTTON", "关闭并恢复 /mcp"),
  "auth-wipe-plaintext-pw-btn": makeEl("auth-wipe-plaintext-pw-btn", "BUTTON"),
};
const tutMain = makeEl("tut-modules-container", "MAIN");

let lastCopied = "";
const nav = {
  clipboard: {
    writeText(txt) { lastCopied = String(txt); return Promise.resolve(); }
  }
};
const doc = {
  readyState: "complete",
  getElementById(id) { return els[id] || null; },
  querySelector(sel) {
    if (sel === ".tut-main") return tutMain;
    return null;
  },
  createElement(tag) { return makeEl("", tag.toUpperCase()); },
  execCommand() { return true; },
};

vm.runInNewContext(jsCode, {
  window: {},
  document: doc,
  navigator: nav,
  fetch: () => Promise.resolve({ ok: false }),
  Promise,
  JSON,
  Object,
  String,
  Boolean,
  setTimeout: () => 0,
  clearTimeout: () => {},
});

nav.clipboard.writeText("插件名称：WebAI2PC\nMCP 地址：https://demo.srv.us/mcp");
const copiedZh = lastCopied;
nav.clipboard.writeText(copiedZh);
const copiedZhTwice = lastCopied;

nav.clipboard.writeText("Plugin Name: WebAI2PC\nMCP URL: https://demo.srv.us/mcp");
const copiedEn = lastCopied;
nav.clipboard.writeText(copiedEn);
const copiedEnTwice = lastCopied;

console.log(JSON.stringify({
  copiedZh,
  copiedZhIdempotent: copiedZh === copiedZhTwice,
  copiedEn,
  copiedEnIdempotent: copiedEn === copiedEnTwice,
  gwPillText: els["gw-endpoint-secret-status-pill"].textContent,
  authPillText: els["auth-endpoint-secret-pill"].textContent,
  gwPillClass: els["gw-endpoint-secret-status-pill"].className,
  gwRotText: els["gw-rotate-endpoint-secret-btn"].textContent,
  authRotText: els["auth-rotate-endpoint-secret-btn"].textContent,
  gwDisDisplay: els["gw-disable-endpoint-secret-btn"].style.display,
  authDisDisplay: els["auth-disable-endpoint-secret-btn"].style.display,
  tutStripText: els["tut-anti-share-strip"] ? els["tut-anti-share-strip"].textContent : "",
}));
"""
    proc = subprocess.run(
        [node_bin, "-e", harness, str(js_path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=True,
        creationflags=CREATE_NO_WINDOW,
    )
    out: Dict[str, object] = json.loads(proc.stdout.strip())
    assert out["copiedZhIdempotent"] is True
    assert out["copiedEnIdempotent"] is True
    assert "安全提醒：" in str(out["copiedZh"])
    assert "开启 / 更换路径" in str(out["copiedZh"])
    assert "鉴权与凭据" in str(out["copiedZh"])
    assert "cmcp_*" in str(out["copiedZh"])
    assert "Security Reminder:" in str(out["copiedEn"])
    assert "Enable / Rotate Path" in str(out["copiedEn"])
    assert "Auth & Credentials" in str(out["copiedEn"])
    assert "cmcp_*" in str(out["copiedEn"])

    assert out["gwPillText"] == "已开启（/u/ab12••••yz90/mcp）"
    assert out["authPillText"] == "已开启（/u/ab12••••yz90/mcp）"
    assert out["gwPillClass"] == "tag tag-ok"
    assert out["gwRotText"] == "开启 / 更换路径"
    assert out["authRotText"] == "开启 / 更换路径"
    assert out["gwDisDisplay"] == "inline-flex"
    assert out["authDisDisplay"] == "inline-flex"
    assert "开启 / 更换路径" in str(out["tutStripText"])
    assert "cmcp_*" in str(out["tutStripText"])


def test_bilingual_docs_and_privacy_statements_aligned() -> None:
    """Verify docs 02..04, en/03..04, CONTRIBUTING, PRIVACY, and PRIVACY_EN match Studio 2.0 & disk boundaries."""
    doc02 = (REPO_ROOT / "docs/02_网页版ChatGPT工作区与个人只读接入教程.md").read_text(encoding="utf-8")
    assert "`browser` 与 `desktop` 扩展包" in doc02
    assert "`cua` 扩展包" not in doc02

    doc03_zh = (REPO_ROOT / "docs/03_Cosmos_Studio面板与扩展包指南.md").read_text(encoding="utf-8")
    doc04_zh = (REPO_ROOT / "docs/04_三大连接通道选型与网络排障手册.md").read_text(encoding="utf-8")
    doc03_en = (REPO_ROOT / "docs/en/03_studio_console_and_extensions.md").read_text(encoding="utf-8")
    doc04_en = (REPO_ROOT / "docs/en/04_gateways_and_troubleshooting.md").read_text(encoding="utf-8")

    for zh_doc in (doc03_zh, doc04_zh):
        for stale in ("总览与网页连接", "工作区与 Python 环境", "工具中心与安全开关", "实时任务与修改恢复", "技能中心", "12 小时"):
            assert stale not in zh_doc
        assert "HTTP 403" in zh_doc
        assert "环境与系统" in zh_doc
        assert "鉴权与凭据" in zh_doc

    for en_doc in (doc03_en, doc04_en):
        for stale_en in (
            "Overview & Web Connection",
            "Workspace & Python Environment",
            "Tool Center & Safety Switches",
            "Live Jobs & Change Recovery",
            "Skill Center",
            "Tools & Security",
            "12-hour",
        ):
            assert stale_en not in en_doc
        assert "HTTP 403" in en_doc
        assert "Environment & System" in en_doc
        assert "Auth & Credentials" in en_doc

    contrib = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    priv_zh = (REPO_ROOT / "PRIVACY.md").read_text(encoding="utf-8")
    priv_en = (REPO_ROOT / "PRIVACY_EN.md").read_text(encoding="utf-8")

    for p_txt in (contrib, priv_zh, priv_en):
        assert ".undo_history" not in p_txt
        assert "<state_root>/history" in p_txt
        assert "<state_root>/trash" in p_txt

    for priv_txt in (priv_zh, priv_en):
        assert "连接信息_CONNECTION_INFO.txt" in priv_txt
        assert "secrets/connection.txt" in priv_txt
    assert "设置 -> 鉴权与凭据" in priv_zh
    assert "Settings -> Auth & Credentials" in priv_en

    # Ensure no horizontal rule dividers (`---`) were introduced in non-frontmatter docs
    for md_rel in (
        "CONTRIBUTING.md",
        "PRIVACY.md",
        "PRIVACY_EN.md",
        "docs/AI_SETUP_GUIDE.md",
        "docs/en/AI_SETUP_GUIDE.md",
        "docs/02_网页版ChatGPT工作区与个人只读接入教程.md",
        "docs/03_Cosmos_Studio面板与扩展包指南.md",
        "docs/04_三大连接通道选型与网络排障手册.md",
        "docs/en/03_studio_console_and_extensions.md",
        "docs/en/04_gateways_and_troubleshooting.md",
    ):
        lines = (REPO_ROOT / md_rel).read_text(encoding="utf-8").splitlines()
        assert not any(line.strip() == "---" for line in lines), f"Horizontal rule found in {md_rel}"


def _list_png_chunk_types(png_bytes: bytes) -> List[str]:
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    pos = 8
    chunks: List[str] = []
    while pos + 8 <= len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        ctype = png_bytes[pos + 4 : pos + 8].decode("latin1")
        chunks.append(ctype)
        pos += 12 + length
    return chunks


def test_readme_console_screenshots_redacted_and_metadata_stripped() -> None:
    """Verify `studio-console.png` & `studio-console-en.png` strip EXIF/tEXt chunks and contain zero host path bytes."""
    import importlib.util

    br_spec = importlib.util.spec_from_file_location("br_img_gate", REPO_ROOT / "scripts" / "build_release.py")
    assert br_spec is not None and br_spec.loader is not None
    br_mod = importlib.util.module_from_spec(br_spec)
    br_spec.loader.exec_module(br_mod)

    priv_drive_bytes_re = re.compile(rb"[C-Z]:\\(?:" + b"Users|" + b"program)", re.IGNORECASE)
    for png_name in ("studio-console.png", "studio-console-en.png"):
        png_path = REPO_ROOT / "assets" / "readme" / png_name
        raw = png_path.read_bytes()
        chunks = _list_png_chunk_types(raw)
        for meta_chunk in ("tEXt", "zTXt", "iTXt", "eXIf", "tIME"):
            assert meta_chunk not in chunks, f"Unexpected metadata chunk {meta_chunk} in {png_name}"
        assert priv_drive_bytes_re.search(raw) is None
        assert br_mod.scan_image_bytes_integrity_and_metadata(raw, rel_path=f"assets/readme/{png_name}") == []

        with Image.open(png_path) as im:
            assert im.size == (1552, 1000)
            assert im.mode == "RGB"
            assert im.info == {}
