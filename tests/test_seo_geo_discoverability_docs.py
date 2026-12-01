"""SEO, GEO & Discoverability Documentation Contract Suite (Seat C).

Verifies structural search/LLM discoverability invariants across repository docs & registry metadata:
1. Standard `# H1` Markdown heading on line 1 of `README.md`, `README_CN.md`, `README_EN.md`, and `COMPATIBILITY.md`;
2. Non-empty semantic `alt` attributes on every `<img>` tag across root READMEs and `docs/`;
3. 100% valid internal relative file links across `README.md`, `README_CN.md`, `README_EN.md`, `COMPATIBILITY.md`, and `docs/`;
4. Official MCP Registry `server.json` schema hygiene (`description` <= 100 chars, valid JSON) and `pyproject.toml` keyword coverage;
5. Zero ZWNJ (`\\u200c`), zero `---` horizontal dividers in root READMEs, and presence of GEO FAQ sections.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import tomllib

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_root_readmes_and_compatibility_have_line1_h1_and_geo_faq() -> None:
    for rel in ("README.md", "README_CN.md", "README_EN.md", "COMPATIBILITY.md"):
        fp = REPO_ROOT / rel
        assert fp.is_file(), f"Missing required root documentation file: {rel}"
        txt = fp.read_text(encoding="utf-8")
        assert "\u200c" not in txt, f"Forbidden ZWNJ character in {rel}"
        first_line = txt.splitlines()[0].strip()
        assert first_line.startswith("# ") and "WebAI2PC" in first_line, (
            f"{rel} must open with a standard `# H1` heading containing `WebAI2PC` on line 1; got: {first_line!r}"
        )

    for readme_rel in ("README.md", "README_CN.md", "README_EN.md"):
        r_txt = (REPO_ROOT / readme_rel).read_text(encoding="utf-8")
        assert "\n---\n" not in r_txt, f"Horizontal rule `---` forbidden in {readme_rel}"
        assert "FAQ" in r_txt, f"{readme_rel} missing GEO FAQ section"
        assert "COMPATIBILITY.md" in r_txt, f"{readme_rel} must link to COMPATIBILITY.md"

    en_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Give Web AI Real Access to Your Computer" in en_txt
    assert "README_CN.md" in en_txt

    cn_txt = (REPO_ROOT / "README_CN.md").read_text(encoding="utf-8")
    assert "让网页版 AI 直接获得本地电脑真实执行力" in cn_txt
    assert "README.md" in cn_txt


def test_all_doc_img_tags_have_descriptive_alt_and_relative_links_resolve() -> None:
    doc_files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "README_CN.md",
        REPO_ROOT / "README_EN.md",
        REPO_ROOT / "COMPATIBILITY.md",
        REPO_ROOT / "PRIVACY.md",
        REPO_ROOT / "PRIVACY_EN.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "SECURITY_EN.md",
        *sorted((REPO_ROOT / "docs").rglob("*.md")),
    ]
    img_tag_re = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
    alt_attr_re = re.compile(r'\balt="([^"]*)"', re.IGNORECASE)
    fenced_code_re = re.compile(r"```.*?```", re.DOTALL)
    link_re = re.compile(r'\[([^\]]*)\]\(([^)]+)\)|src="([^"]+)"|href="([^"]+)"')

    for fp in doc_files:
        raw = fp.read_text(encoding="utf-8")
        rel = fp.relative_to(REPO_ROOT).as_posix()

        for img_m in img_tag_re.finditer(raw):
            tag = img_m.group(0)
            alt_m = alt_attr_re.search(tag)
            assert alt_m is not None and len(alt_m.group(1).strip()) >= 8, (
                f"{rel} has `<img>` missing a descriptive `alt` attribute: {tag}"
            )

        stripped = fenced_code_re.sub("", raw)
        for m in link_re.finditer(stripped):
            target = (m.group(2) or m.group(3) or m.group(4) or "").strip()
            if not target or target.startswith(("#", "http://", "https://", "mailto:", "plugin://")):
                continue
            clean_rel = target.split("#")[0].split("?")[0].strip()
            if not clean_rel:
                continue
            resolved = (fp.parent / clean_rel).resolve()
            assert resolved.exists(), f"Broken relative link `{target}` in `{rel}` -> `{resolved}`"


def test_english_intent_guides_and_registry_metadata_aligned() -> None:
    expected_en_guides = (
        "docs/en/connect-gemini-web-to-windows-pc.md",
        "docs/en/chatgpt-local-file-and-office-access.md",
        "docs/en/self-hosted-remote-mcp-server-oauth2-guide.md",
        "docs/en/security-oauth2-and-directory-confinement.md",
        "docs/en/webai2pc-vs-cli-agents.md",
    )
    readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    docs_en_hub = (REPO_ROOT / "docs/en/README.md").read_text(encoding="utf-8")

    for guide_rel in expected_en_guides:
        gp = REPO_ROOT / guide_rel
        assert gp.is_file() and gp.stat().st_size > 1500, f"Missing or stub intent guide: {guide_rel}"
        g_txt = gp.read_text(encoding="utf-8")
        assert "\u200c" not in g_txt
        assert g_txt.splitlines()[0].startswith("# ")
        assert guide_rel in readme_txt, f"README.md missing link to `{guide_rel}`"
        assert Path(guide_rel).name in docs_en_hub, f"docs/en/README.md missing link to `{guide_rel}`"

    server_meta = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    assert server_meta["name"] == "io.github.cosmosomo/webai2pc"
    assert "WebAI2PC" in server_meta["title"]
    assert 20 <= len(server_meta["description"]) <= 100, (
        f"MCP Registry server.json description must be <= 100 chars; got {len(server_meta['description'])}"
    )
    assert "MCP" in server_meta["description"] and "Gemini" in server_meta["description"]

    pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    kw_set = set(pyproj["project"]["keywords"])
    for req_kw in (
        "mcp",
        "mcp-server",
        "model-context-protocol",
        "remote-mcp",
        "gemini",
        "chatgpt",
        "computer-use",
        "windows",
        "macos",
        "linux",
        "oauth2",
        "streamable-http",
        "self-hosted",
    ):
        assert req_kw in kw_set, f"pyproject.toml keywords missing `{req_kw}`"
