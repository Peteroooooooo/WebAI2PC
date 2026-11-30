"""Unit tests for hardened release security, privacy, image integrity, and diff-range gates."""
from __future__ import annotations

import importlib.util
import io
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from PIL import Image
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BUILD_RELEASE_PATH = REPO_ROOT / "scripts" / "build_release.py"


def _load_build_release():
    spec = importlib.util.spec_from_file_location("build_release_sec_test", BUILD_RELEASE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_clean_png_bytes(size=(16, 16), color=(30, 60, 90)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def _inject_png_text_chunk(png_bytes: bytes, key: str, val: str) -> bytes:
    payload = key.encode("latin1") + b"\x00" + val.encode("latin1")
    chunk = struct.pack(">I", len(payload)) + b"tEXt" + payload + struct.pack(">I", zlib.crc32(b"tEXt" + payload) & 0xFFFFFFFF)
    return png_bytes[:-12] + chunk + png_bytes[-12:]


def test_credential_leak_scanner_catches_all_high_risk_patterns():
    br = _load_build_release()
    samples = [
        ("github_token", "token = " + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ("github_token", "pat = " + "github_" + "pat_" + "11ABCDEFG_0123456789abcdef"),
        ("api_sk_token", "key = " + "sk-" + "proj-9fR4mK8vQ2pL7xZ5wN3bT6yH1jC0dG8s"),
        ("google_api_key", "g = " + "AI" + "za" + "SyD1234567890abcdefghijklmnopqrs"),
        ("slack_token", "s = " + "xox" + "b-1234567890-abcdef123456"),
        ("cf_tunnel_token", "cf = " + "eyJ" + "hIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaCJ9"),
        ("jwt_token", "j = " + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.signaturePart12345"),
        ("private_key_block", "-----" + "BEGIN " + "OPENSSH " + "PRIVATE KEY" + "-----"),
        ("cosmos_mcp_token", "pat = " + "cm" + "cp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"),
        ("im_webhook_url", "https://" + "hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXX"),
    ]
    for expected_tag, text in samples:
        hits = br.scan_text_credential_leaks(text)
        assert expected_tag in hits, f"Expected `{expected_tag}` for sample, got {hits}"

    assert br.scan_text_credential_leaks("api_key = " + "sk-" + "xxxxxxxxxxxxxxxxxxxxxxxxxxxx") == []
    assert br.scan_text_credential_leaks("Normal documentation text without any secrets.") == []


def test_cross_machine_paths_and_internal_refs_scanner():
    br = _load_build_release()
    hits_win = br.scan_text_cross_machine_and_internal_leaks(r"path = C:\Us" + r"ers\RealDev99\project")
    assert any(h.startswith("user_home_path:") for h in hits_win)

    hits_mac = br.scan_text_cross_machine_and_internal_leaks("/Us" + "ers/realperson/work")
    assert any(h.startswith("user_home_path:") for h in hits_mac)

    assert br.scan_text_cross_machine_and_internal_leaks(r"C:\Users\Alice\Desktop\demo.txt") == []
    assert br.scan_text_cross_machine_and_internal_leaks("/Users/yourname/project") == []

    assert "windows_auto_hostname" in br.scan_text_cross_machine_and_internal_leaks("host=" + "DESK" + "TOP-1A2B3C4")
    assert "windows_auto_hostname" in br.scan_text_cross_machine_and_internal_leaks("host=" + "LAP" + "TOP-9A8B7C")
    assert br.scan_text_cross_machine_and_internal_leaks('<details id="desktop-local-clients-fold">') == []
    assert "private_dev_drive_path" in br.scan_text_cross_machine_and_internal_leaks("ws=" + "D:\\\\" + "program" + "1\\\\repo")
    assert "srvus_base32_subdomain" in br.scan_text_cross_machine_and_internal_leaks(
        "https://" + "abcdefghijklmnopqrstuvwxyz" + ".srv.us/mcp"
    )
    assert br.scan_text_cross_machine_and_internal_leaks("https://demo01fixedexample7x9k2m4p.srv.us/mcp") == []
    assert br.scan_text_cross_machine_and_internal_leaks("https://sec-test.srv.us/mcp") == []
    assert ("DESK" + "TOP-1A2B3C4") in br._extract_python_concat_strings('x = "DESK" + "TOP-1A2B3C4"\n')

    for sample in (
        "HUB-" + "EXP-0000AAAA",
        "custom_" + "mcp__0123456789abcdef0123456789abcdef",
        "path/" + "_work" + "trees/tmp",
        "dir/" + ".run" + "time/handoff.md",
    ):
        hits = br.scan_text_cross_machine_and_internal_leaks(sample)
        assert "internal_agent_or_worktree_ref" in hits, f"Expected internal leak hit for {sample!r}"


def test_image_integrity_and_metadata_gate(monkeypatch):
    br = _load_build_release()
    clean_png = _make_clean_png_bytes()
    assert br.scan_image_bytes_integrity_and_metadata(clean_png, rel_path="assets/clean.png") == []

    # Standard harmless screenshot/editor metadata keys with benign values pass cleanly
    for benign_key, benign_val in (
        ("Software", "Snipaste 2.8.9"),
        ("Creation Time", "2026-11-28T00:00:00Z"),
        ("Description", "UI quickstart diagram"),
        ("Comment", "Exported for docs"),
        ("Author", "WebAI2PC Docs"),
        ("Title", "Studio Console"),
        ("Copyright", "MIT"),
        ("Source", "Display"),
    ):
        benign_png = _inject_png_text_chunk(clean_png, benign_key, benign_val)
        assert br.scan_image_bytes_integrity_and_metadata(benign_png, rel_path="assets/benign.png") == [], benign_key

    # Whitelisted metadata key whose value leaks private path, hostname, email, or custom forbidden token must be blocked
    leak_path_png = _inject_png_text_chunk(clean_png, "Comment", r"Saved from C:\Us" + r"ers\RealDev99\Desktop\shot.png")
    leak_path_issues = br.scan_image_bytes_integrity_and_metadata(leak_path_png, rel_path="assets/leak_path.png")
    assert any("Sensitive" in x and "Comment" in x for x in leak_path_issues), leak_path_issues

    monkeypatch.setenv("COSMOS_EXTRA_FORBIDDEN_TOKENS", "PrivateOwnerHandle99")
    leak_tok_png = _inject_png_text_chunk(clean_png, "Author", "Captured by PrivateOwnerHandle99")
    leak_tok_issues = br.scan_image_bytes_integrity_and_metadata(leak_tok_png, rel_path="assets/leak_tok.png")
    assert any("Sensitive" in x and "Author" in x for x in leak_tok_issues), leak_tok_issues

    # Unknown / non-whitelisted metadata chunk keys are still rejected
    unknown_key_png = _inject_png_text_chunk(clean_png, "Raw profile type exif", "00112233")
    unknown_issues = br.scan_image_bytes_integrity_and_metadata(unknown_key_png, rel_path="assets/unknown.png")
    assert any("Forbidden PNG metadata chunk `tEXt`" in x for x in unknown_issues), unknown_issues

    trunc_png = clean_png[:-20]
    trunc_issues = br.scan_image_bytes_integrity_and_metadata(trunc_png, rel_path="assets/trunc.png")
    assert len(trunc_issues) >= 1


def test_git_diff_range_scanner_catches_added_secret_and_internal_ref(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    br = _load_build_release()
    # Poison outer GIT_DIR to prove test git subprocesses strip inherited hook `GIT_*` env vars!
    poison_git_dir = tmp_path / "poison_outer_git_dir"
    monkeypatch.setenv("GIT_DIR", str(poison_git_dir))
    clean_git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    git_cflags = 0x08000000 if sys.platform == "win32" else 0
    repo_dir = tmp_path / "isolated_repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", *args],
            cwd=repo_dir,
            env=clean_git_env,
            stdin=subprocess.DEVNULL,
            creationflags=git_cflags,
            check=True,
        )

    _git("init", "-q")
    _git("config", "user.name", "Test")
    _git("config", "user.email", "test@example.com")

    f = repo_dir / "README.md"
    f.write_text("# Clean baseline\n", encoding="utf-8")
    _git("add", "README.md")
    _git("commit", "-q", "-m", "base")

    f.write_text(
        "# Updated\n"
        + "leak = " + "gh" + "p_" + "Z9y8X7w6V5u4T3s2R1q0P9o8\n"
        + "ref = " + "HUB-" + "EXP-1234ABCD\n",
        encoding="utf-8",
    )
    _git("add", "README.md")
    _git("commit", "-q", "-m", "leak")

    assert not poison_git_dir.exists()
    errs = br.scan_git_diff_range(repo_dir, "HEAD~1..HEAD")
    assert any("github_token" in e for e in errs), errs
    assert any("internal_agent_or_worktree_ref" in e for e in errs), errs


def test_ci_preflight_catches_py311_fstring_backslash_winreg_and_pwsh_continuation():
    pf_path = REPO_ROOT / "scripts" / "ci_preflight.py"
    spec = importlib.util.spec_from_file_location("ci_preflight_sec_test", pf_path)
    assert spec is not None and spec.loader is not None
    pf = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = pf
    spec.loader.exec_module(pf)

    # 1) Bad sample: backslash inside f-string expression (valid PEP 701 on 3.12+, SyntaxError on Python <3.12)
    bad_fstr = "val = f\"{'\\\\n'.join(items)}\"\n"
    fstr_errs = pf.check_python_source_compat(bad_fstr, "sample_fstr.py")
    assert any("[PY311-FSTRING]" in e for e in fstr_errs), fstr_errs

    # 2) Bad sample: unguarded top-level `import winreg`
    bad_winreg = "import os\nimport winreg\n"
    winreg_errs = pf.check_python_source_compat(bad_winreg, "sample_winreg.py")
    assert any("[POSIX-IMPORT]" in e for e in winreg_errs), winreg_errs

    # Guarded `import winreg` inside `if sys.platform == "win32":` passes cleanly
    ok_winreg = 'import sys\nif sys.platform == "win32":\n    import winreg\n'
    assert pf.check_python_source_compat(ok_winreg, "ok_winreg.py") == []

    # 3) Bad sample: trailing `\` continuation in cross-platform workflow step without `shell: bash`
    bad_wf = (
        "jobs:\n"
        "  test:\n"
        "    runs-on: ${{ matrix.os }}\n"
        "    steps:\n"
        "      - run: |\n"
        "          python -m pytest tests/a.py \\\n"
        "            tests/b.py\n"
    )
    wf_errs = pf.check_workflow_yaml_compat(bad_wf, ".github/workflows/ci.yml")
    assert any("[WORKFLOW-PWSH]" in e for e in wf_errs), wf_errs

    # 4) Bad sample: unguarded `creationflags=0x08000000` crashes Linux/macOS `subprocess` with ValueError
    bad_cflags = "import subprocess\nCREATE_NO_WINDOW = 0x08000000\nsubprocess.Popen(['echo', 'hi'], creationflags=CREATE_NO_WINDOW)\n"
    cf_errs = pf.check_python_source_compat(bad_cflags, "sample_cflags.py")
    assert any("[POSIX-CREATIONFLAGS]" in e for e in cf_errs), cf_errs

    ok_cflags = (
        "import subprocess, sys\n"
        "CREATE_NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0\n"
        "subprocess.Popen(['echo', 'hi'], creationflags=CREATE_NO_WINDOW)\n"
    )
    assert pf.check_python_source_compat(ok_cflags, "ok_cflags.py") == []

    # 5) Diff-based impacted pytest selector maps Studio CSS/JS changes to `test_studio_ui_hygiene.py`
    suites = pf.select_impacted_test_files(["src/cosmos_mcp/studio/static/brand-packs.js"])
    assert "tests/test_studio_ui_hygiene.py" in suites

