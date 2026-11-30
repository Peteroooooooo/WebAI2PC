from __future__ import annotations

"""
Targeted unit tests for WebAI2PC multimodal core (`cosmos_mcp.core.multimodal`),
binary mojibake prevention & chunked Base64 writing (`fs_io` / `fs` / `code`),
peripheral wiring (`web`, `skills.loader`, `exec`), and dependency readiness gates (`bootstrap`, `build_release`).

Covers both Full-Wheel Mode and L0 Bare-Stdlib Mode (monkeypatching optional wheels & ffmpeg out).
"""

import array
import ast
import base64
import hashlib
import importlib
import io
import json
import math
from pathlib import Path
import shutil
import struct
import sys
from typing import Any, Dict, List
import wave
import zipfile

import pytest

from cosmos_mcp.capabilities.skills.loader import load_skill_content
from cosmos_mcp.capabilities.skills.models import SkillsConfig
from cosmos_mcp.core import code as code_ops
from cosmos_mcp.core import exec as exec_ops
from cosmos_mcp.core import fs as file_ops
from cosmos_mcp.core import fs_io, multimodal
from cosmos_mcp.core import web as web_ops
from cosmos_mcp.core.guard import WorkspaceGuard
from cosmos_mcp.launcher import bootstrap

REPO_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_TASK_MODE_HOWTO = (
    "Step 1: Decode the Base64 from the spilled tool_output_artifacts .txt file (or the MIME field) "
    "into <workspace_dir>/artifacts/<name>.<ext>; Step 2: In the next turn, open <workspace_dir>/artifacts/<name>.<ext> "
    "with your local file viewer to natively inspect audio prosody/clipping, video frames+audio, or full PDF page screenshots."
)


def _make_guard(ws_dir: Path, state_dir: Path) -> WorkspaceGuard:
    ws_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    return WorkspaceGuard(
        workspace_roots=[ws_dir],
        restrict_to_workspace=True,
        tier="L3",
        state_root=state_dir,
    )


def _block_all_multimodal_wheels(monkeypatch: pytest.MonkeyPatch) -> None:
    blocked_prefixes = (
        "PIL",
        "pypdf",
        "pypdfium2",
        "resvg_py",
        "tinytag",
        "av",
        "openpyxl",
        "pillow_heif",
        "pillow_avif",
    )
    for mod_key in list(sys.modules.keys()):
        if any(mod_key == p or mod_key.startswith(p + ".") for p in blocked_prefixes):
            monkeypatch.setitem(sys.modules, mod_key, None)
    for p in blocked_prefixes:
        monkeypatch.setitem(sys.modules, p, None)
    monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: None)
    monkeypatch.delenv("FFMPEG_BINARY", raising=False)
    monkeypatch.delenv("COSMOS_FFMPEG_PATH", raising=False)


def _make_tiny_rgb_png(width: int = 8, height: int = 6, rgb: tuple[int, int, int] = (24, 140, 220)) -> bytes:
    raw = bytes(rgb) * (width * height)
    return fs_io.encode_rgb_png_stdlib(raw, width, height)


def _make_uncompressed_bmp(width: int = 6, height: int = 4) -> bytes:
    row_stride = ((width * 3 + 3) // 4) * 4
    pixel_bytes = bytearray(row_stride * height)
    for y in range(height):
        for x in range(width):
            off = y * row_stride + x * 3
            pixel_bytes[off : off + 3] = bytes((200, 100, 40))
    total_size = 54 + len(pixel_bytes)
    header = struct.pack("<2sIHHI", b"BM", total_size, 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixel_bytes), 2835, 2835, 0, 0)
    return header + dib + bytes(pixel_bytes)


def _build_xlsx_with_xfd_bloat_formula_and_media(target: Path, png_bytes: bytes) -> None:
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Default Extension="png" ContentType="image/png"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Metrics" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<dimension ref="A1:XFD5"/>'
        "<sheetData>"
        '<row r="1"><c r="A1"><v>12</v></c><c r="B1"><v>18</v></c>'
        '<c r="C1"><f>SUM(A1:B1)</f><v>30</v></c></row>'
        "</sheetData>"
        "</worksheet>"
    )
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/workbook.xml", wb_xml)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
        zf.writestr("xl/media/chart_preview.png", png_bytes)


def _build_docx_with_embedded_media(target: Path, png_bytes: bytes) -> None:
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body><w:p><w:r><w:t>Architecture Spec v2</w:t></w:r></w:p></w:body>"
        "</w:document>"
    )
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml)
        zf.writestr("word/media/diagram1.png", png_bytes)


def _build_wav_with_clipping_and_silence(target: Path, *, sample_rate: int = 16000, duration_sec: float = 1.2) -> None:
    total = int(sample_rate * duration_sec)
    samples = array.array("h", [0] * total)
    # 0.0..0.35s: clean 440Hz tone; 0.35..0.55s: clipped square peaks; 0.55..1.05s: digital silence; 1.05..end: tone
    for i in range(total):
        t = i / float(sample_rate)
        if t < 0.35:
            samples[i] = int(14000 * math.sin(2.0 * math.pi * 440.0 * t))
        elif t < 0.55:
            samples[i] = 32767 if (i % 8) < 4 else -32768
        elif t < 1.05:
            samples[i] = 0
        else:
            samples[i] = int(12000 * math.sin(2.0 * math.pi * 660.0 * t))
    if sys.byteorder != "little":
        samples.byteswap()
    with wave.open(str(target), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(samples.tobytes())


def _build_synthetic_mp3_frames(target: Path, *, min_bytes: int = 760 * 1024) -> None:
    # MPEG1 Layer3 128kbps 44100Hz stereo frame: header 0xFF 0xFB 0x90 0x00 -> frame_len = int(144 * 128000 / 44100) = 417 bytes
    frame_hdr = bytes([0xFF, 0xFB, 0x90, 0x00])
    payload = bytes((i * 37 + 19) & 0x7F for i in range(417 - 4))
    single_frame = frame_hdr + payload
    count = (min_bytes // len(single_frame)) + 8
    id3_header = b"ID3\x03\x00\x00\x00\x00\x00\x0a" + (b"\x00" * 10)
    target.write_bytes(id3_header + single_frame * count)


# ---------------------------------------------------------------------------
# 1. Dependency Alignment, Zero Top-Level Third-Party Imports & Release Gates
# ---------------------------------------------------------------------------


def test_dependency_alignment_zero_toplevel_imports_and_bootstrap_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for spec in (
        "Pillow>=12.2.0",
        "pypdf>=6.0.0",
        "openpyxl>=3.1.5",
        "pypdfium2>=5.0.0",
        "resvg-py>=0.5.0",
        "tinytag>=2.1.0",
    ):
        assert spec in pyproject_txt

    assert "office-script" in pyproject_txt
    assert "python-docx>=1.2.0" in pyproject_txt
    assert "media" in pyproject_txt
    assert "av>=14.0.0" in pyproject_txt
    assert "lxml" not in pyproject_txt

    # Verify `core/multimodal.py` has strictly zero top-level third-party imports
    mm_src = (REPO_ROOT / "src" / "cosmos_mcp" / "core" / "multimodal.py").read_text(encoding="utf-8")
    tree = ast.parse(mm_src)
    forbidden_top = {"PIL", "pypdf", "pypdfium2", "resvg_py", "tinytag", "av", "openpyxl"}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_top
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_top

    # Verify `build_release.py` removed deadweight `lxml`/`docx`/`pptx` and checks new core packages
    spec_br = importlib.util.spec_from_file_location("build_release_mod", REPO_ROOT / "scripts" / "build_release.py")
    assert spec_br is not None and spec_br.loader is not None
    br_mod = importlib.util.module_from_spec(spec_br)
    spec_br.loader.exec_module(br_mod)
    assert "lxml" not in br_mod.REQUIRED_EMBED_PACKAGES
    assert "docx" not in br_mod.REQUIRED_EMBED_PACKAGES
    assert "pptx" not in br_mod.REQUIRED_EMBED_PACKAGES
    for req_mod in ("PIL", "pypdf", "openpyxl", "pypdfium2", "resvg_py", "tinytag"):
        assert req_mod in br_mod.REQUIRED_EMBED_PACKAGES

        # Verify `bootstrap.check_runtime_deps_ready` succeeds on current host Python and fails when a doc wheel is missing
    assert bootstrap.check_runtime_deps_ready(Path(sys.executable)) is True
    assert bootstrap.check_runtime_deps_ready(Path(sys.executable), extra_imports=["_missing_multimodal_wheel_xyz"]) is False

    orig_subproc_run = bootstrap.subprocess.run

    def _fake_missing_resvg(cmd: List[str], *args: Any, **kwargs: Any) -> Any:
        joined = " ".join(str(c) for c in cmd)
        if "resvg_py" in joined:
            class _FailProc:
                returncode = 1
                stdout = ""
                stderr = "ModuleNotFoundError: No module named 'resvg_py'"
            return _FailProc()
        return orig_subproc_run(cmd, *args, **kwargs)

    monkeypatch.setattr(bootstrap.subprocess, "run", _fake_missing_resvg)
    assert bootstrap.check_runtime_deps_ready(Path(sys.executable)) is False
    assert bootstrap.check_runtime_deps_ready(Path(sys.executable), include_docs=False) is True


# ---------------------------------------------------------------------------
# 2. Module 1: Binary Magic, GB18030 Mojibake Interception, `extract_outline` & `append_base64`
# ---------------------------------------------------------------------------


def test_module1_binary_magic_mojibake_guard_outline_and_append_base64(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    g = _make_guard(ws, st)

    # 1) Exhaustive magic byte signatures
    magic_cases = [
        (b"%PDF-1.7\n", "", "application/pdf"),
        (b"PK\x03\x04" + b"\x00" * 28, ".docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 16, ".doc", "application/msword"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 16, "", "application/x-ole-storage"),
        (b"RIFF\x24\x08\x00\x00WAVEfmt ", ".wav", "audio/wav"),
        (b"RIFF\x24\x08\x00\x00AVI LIST", ".avi", "video/x-msvideo"),
        (b"RIFF\x24\x08\x00\x00WEBP", ".webp", "image/webp"),
        (b"ID3\x04\x00\x00\x00\x00\x00\x10", ".mp3", "audio/mpeg"),
        (b"\xff\xfb\x90\x64\x00\x00", ".mp3", "audio/mpeg"),
        (b"\xff\xf1\x50\x80\x02\x1f\xfc", ".aac", "audio/aac"),
        (b"fLaC\x00\x00\x00\x22" + b"\x00" * 16, ".flac", "audio/flac"),
        (b"OggS\x00\x02" + b"\x00" * 22 + b"OpusHead", ".opus", "audio/opus"),
        (b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00", ".mp4", "video/mp4"),
        (b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00", ".m4a", "audio/mp4"),
        (b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00", ".heic", "image/heic"),
        (b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00", ".avif", "image/avif"),
        (b"\x1a\x45\xdf\xa3\x93\x42\x82\x88matroska", ".mkv", "video/x-matroska"),
        (b"SQLite format 3\x00" + b"\x00" * 16, ".sqlite", "application/vnd.sqlite3"),
        (b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16, "", "application/x-elf"),
        (b"MZ\x90\x00\x03\x00\x00\x00", ".exe", "application/vnd.microsoft.portable-executable"),
        (b"\xcf\xfa\xed\xfe\x07\x00\x00\x01", "", "application/x-mach-binary"),
        (b"\x1f\x8b\x08\x00\x00\x00\x00\x00", ".gz", "application/gzip"),
        (b"\x28\xb5\x2f\xfd\x20\x00\x00\x00", ".zst", "application/zstd"),
        (b"7z\xbc\xaf\x27\x1c\x00\x04", ".7z", "application/x-7z-compressed"),
        (b"Rar!\x1a\x07\x01\x00", ".rar", "application/vnd.rar"),
    ]
    for hdr, sfx, exp_mime in magic_cases:
        det = fs_io.detect_known_binary_magic(hdr, suffix=sfx)
        assert det is not None, f"Failed to detect {exp_mime}"
        assert det[0] == exp_mime

    # 2) RED TEST: Non-text binaries & random pseudo-GB18030 high-byte streams MUST return ok=False ERR_BINARY_UNSUPPORTED_AS_TEXT
    sqlite_fp = ws / "cache.sqlite"
    sqlite_fp.write_bytes(b"SQLite format 3\x00" + bytes((i * 73) & 0xFF for i in range(512)))
    res_sql = file_ops.read_file(sqlite_fp, guard=g)
    assert res_sql["ok"] is False
    assert res_sql["error_code"] == "ERR_BINARY_UNSUPPORTED_AS_TEXT"
    assert res_sql["mime_type"] == "application/vnd.sqlite3"
    assert "recommended_params" in res_sql

    # High-byte stream without NULs that previously decoded silently as GB18030 PUA/unassigned mojibake
    pseudo_gb = ws / "corrupt_weights.dat"
    pseudo_bytes = bytes(0x81 + ((i * 29 + 7) % 125) for i in range(4096))
    txt_dec, enc_dec = fs_io.detect_and_decode_bytes(pseudo_bytes, strict_for_edit=False)
    assert txt_dec == "" and enc_dec == "binary"
    pseudo_gb.write_bytes(pseudo_bytes)
    res_pseudo = file_ops.read_file(pseudo_gb, guard=g)
    assert res_pseudo["ok"] is False
    assert res_pseudo["error_code"] == "ERR_BINARY_UNSUPPORTED_AS_TEXT"

    # Tail read (`start_line=-5`) on binary stream must also reject with ERR_BINARY_UNSUPPORTED_AS_TEXT
    res_tail_bin = file_ops.read_file(pseudo_gb, start_line=-5, guard=g)
    assert res_tail_bin["ok"] is False
    assert res_tail_bin["error_code"] == "ERR_BINARY_UNSUPPORTED_AS_TEXT"

    # Real GB18030 Chinese prose must STILL decode cleanly without false positive
    gb_fp = ws / "notes_gbk.txt"
    gb_text = "多模态文档解析与声学削波检测方案：支持扫描版 PDF 自动 180 DPI 渲染与无损局部裁剪。\n" * 8
    gb_fp.write_bytes(gb_text.encode("gb18030"))
    res_gb = file_ops.read_file(gb_fp, include_line_numbers=False, guard=g)
    assert res_gb["ok"] is True
    assert "多模态文档解析" in res_gb["content"]

    # 3) `code.extract_outline` fast-fails on binary magic and >4 MiB files
    fake_py = ws / "compiled_ext.py"
    fake_py.write_bytes(b"MZ\x90\x00\x03\x00" + b"\x00" * 256)
    out_bin = code_ops.extract_outline(fake_py, guard=g)
    assert out_bin["ok"] is False
    assert out_bin["error_code"] == "ERR_NOT_TEXT_SOURCE_FILE"

    huge_py = ws / "giant_generated.py"
    with huge_py.open("wb") as fh:
        fh.seek(4 * 1024 * 1024 + 128)
        fh.write(b"\n")
    out_huge = code_ops.extract_outline(huge_py, guard=g)
    assert out_huge["ok"] is False
    assert out_huge["error_code"] == "ERR_NOT_TEXT_SOURCE_FILE"

    # 4) Plain-text write to binary suffix MUST fail with ERR_BINARY_EXT_REQUIRES_BASE64
    for bad_name in ("report.pdf", "slides.pptx", "sheet.xlsx", "doc.docx", "icon.png", "clip.mp3", "demo.mp4"):
        bad_w = file_ops.write_file(ws / bad_name, "plain text corruption", guard=g)
        assert bad_w["ok"] is False
        assert bad_w["error_code"] == "ERR_BINARY_EXT_REQUIRES_BASE64"

    # 5) 3-chunk `mode="append_base64"` assembly + `expected_sha256` verification + undo snapshot safety
    target_png = ws / "assembled.png"
    original_bytes = _make_tiny_rgb_png(4, 4, (10, 20, 30))
    file_ops.write_file(target_png, base64.b64encode(original_bytes).decode("ascii"), encoding="base64", guard=g)

    full_payload = _make_tiny_rgb_png(32, 24, (120, 45, 210)) + (b"\x11\x22\x33\x44" * 900)
    expected_digest = hashlib.sha256(full_payload).hexdigest()
    c1, c2, c3 = full_payload[:600], full_payload[600:2100], full_payload[2100:]

    r1 = file_ops.write_file(target_png, base64.b64encode(c1).decode("ascii"), mode="overwrite", encoding="base64", allow_shrink=True, guard=g)
    assert r1["ok"] is True and r1.get("undo_snapshot")

    r2 = file_ops.write_file(target_png, base64.b64encode(c2).decode("ascii"), mode="append_base64", guard=g)
    assert r2["ok"] is True

    # Mismatched expected_sha256 on final chunk must abort without corrupting partial file
    r_bad_sha = file_ops.write_file(
        target_png,
        base64.b64encode(c3).decode("ascii"),
        mode="append_base64",
        expected_sha256="0" * 64,
        guard=g,
    )
    assert r_bad_sha["ok"] is False
    assert r_bad_sha["error_code"] == "ERR_SHA256_MISMATCH"
    assert target_png.read_bytes() == c1 + c2

    # Valid expected_sha256 completes assembly cleanly
    r3 = file_ops.write_file(
        target_png,
        base64.b64encode(c3).decode("ascii"),
        mode="append_base64",
        expected_sha256=expected_digest,
        guard=g,
    )
    assert r3["ok"] is True
    assert r3["sha256"] == expected_digest
    assert target_png.read_bytes() == full_payload


# ---------------------------------------------------------------------------
# 3. Module 2 Full-Wheel Mode: All 7 Multimodal Capabilities & Seat A2 Contract
# ---------------------------------------------------------------------------


def test_full_wheel_images_crop_animated_and_svg(tmp_path: Path) -> None:
    from PIL import Image

    ws = tmp_path / "ws_img"
    st = tmp_path / "state_img"
    g = _make_guard(ws, st)

    # Cap 1a: Large JPEG (`1800x1200`) resizes long edge `<=1440` while reporting `original_width`/`original_height`
    jpg_fp = ws / "photo_large.jpg"
    Image.new("RGB", (1800, 1200), (60, 110, 170)).save(jpg_fp, format="JPEG", quality=92)
    ov_jpg = file_ops.read_file(jpg_fp, guard=g)
    assert isinstance(ov_jpg, list) and len(ov_jpg) == 2
    ov_jpg_meta = json.loads(ov_jpg[0]["text"])
    assert ov_jpg_meta["original_width"] == 1800 and ov_jpg_meta["original_height"] == 1200
    assert max(ov_jpg_meta["width"], ov_jpg_meta["height"]) <= 1440

    # Cap 1b: RGBA static overview (`original_width`/`original_height`) + lossless RGBA `crop_box`
    rgba_fp = ws / "blueprint.png"
    im = Image.new("RGBA", (1600, 1200), (20, 40, 80, 255))
    # Paint a semi-transparent patch in the center `[300..900, 400..1200]` -> normalized `[250, 250, 750, 750]`
    patch = Image.new("RGBA", (800, 600), (250, 90, 40, 128))
    im.paste(patch, (400, 300))
    im.save(rgba_fp, format="PNG")

    overview = file_ops.read_file(rgba_fp, guard=g)
    assert isinstance(overview, list) and len(overview) == 2
    ov_meta = json.loads(overview[0]["text"])
    assert ov_meta["original_width"] == 1600 and ov_meta["original_height"] == 1200

    cropped = file_ops.read_file(rgba_fp, crop_box=[250, 250, 750, 750], guard=g)
    assert isinstance(cropped, list) and len(cropped) == 2
    cr_meta = json.loads(cropped[0]["text"])
    assert cr_meta["mime_type"] == "image/png"
    assert cr_meta.get("has_alpha") is True
    assert cr_meta["width"] == 800 and cr_meta["height"] == 600
    assert cr_meta["original_width"] == 1600 and cr_meta["original_height"] == 1200
    assert cropped[1]["type"] == "image" and cropped[1]["mimeType"] == "image/png"
    with Image.open(io.BytesIO(base64.b64decode(cropped[1]["data"]))) as dec_cr:
        assert dec_cr.mode == "RGBA"
        assert dec_cr.getpixel((400, 300)) == (250, 90, 40, 128)

    # Forced `render="text"` on image returns ERR_BINARY_UNSUPPORTED_AS_TEXT
    forced_txt = file_ops.read_file(rgba_fp, render="text", guard=g)
    assert isinstance(forced_txt, dict) and forced_txt["ok"] is False
    assert forced_txt["error_code"] == "ERR_BINARY_UNSUPPORTED_AS_TEXT"

    # Bad crop_box returns structured error
    bad_crop = file_ops.read_file(rgba_fp, crop_box=[900, 100, 200, 800], guard=g)
    assert isinstance(bad_crop, dict) and bad_crop["ok"] is False
    assert bad_crop["error_code"] == "INVALID_CROP_BOX"

    # Multi-page `.tiff` & `.ico`
    tiff_fp = ws / "scans.tiff"
    f1 = Image.new("RGB", (200, 150), (30, 60, 90))
    f2 = Image.new("RGB", (200, 150), (180, 70, 50))
    f1.save(tiff_fp, format="TIFF", save_all=True, append_images=[f2])
    tiff_res = file_ops.read_file(tiff_fp, pages="2", guard=g)
    assert isinstance(tiff_res, list) and len(tiff_res) == 2
    assert json.loads(tiff_res[0]["text"])["rendered_pages"] == [2]

    ico_fp = ws / "app.ico"
    Image.new("RGBA", (32, 32), (10, 180, 90, 200)).save(ico_fp, format="ICO")
    ico_res = file_ops.read_file(ico_fp, guard=g)
    assert isinstance(ico_res, list) and len(ico_res) == 2

    # Cap 2: Multi-frame animated `.gif` & `.webp` storyboard (`<=380 KiB`)
    frames = [Image.new("RGB", (240, 180), (30 * k, 80, 200 - 20 * k)) for k in range(6)]
    gif_fp = ws / "demo_anim.gif"
    frames[0].save(gif_fp, format="GIF", save_all=True, append_images=frames[1:], duration=120, loop=0)
    gif_res = file_ops.read_file(gif_fp, guard=g)
    assert isinstance(gif_res, list) and len(gif_res) == 2
    gif_meta = json.loads(gif_res[0]["text"])
    assert gif_meta["is_animated"] is True
    assert gif_meta["total_frames"] == 6
    assert gif_meta["duration_ms"] >= 600
    assert gif_meta["grid_layout"] == "3x3"
    assert len(base64.b64decode(gif_res[1]["data"])) <= 380 * 1024

    # Cap 3: `.svg` returns `[TextContent(line-numbered XML), ImageContent(resvg_py PNG <=1440px)]`
    svg_fp = ws / "arch.svg"
    svg_fp.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="1800" height="900" viewBox="0 0 1800 900">'
        '<rect width="1800" height="900" fill="#0f172a"/>'
        '<circle cx="450" cy="450" r="260" fill="#38bdf8"/>'
        '<rect x="900" y="220" width="620" height="460" rx="24" fill="#22c55e"/>'
        "</svg>\n",
        encoding="utf-8",
    )
    svg_res = file_ops.read_file(svg_fp, guard=g)
    assert isinstance(svg_res, list) and len(svg_res) == 2
    svg_meta = json.loads(svg_res[0]["text"])
    assert svg_meta["is_svg"] is True and svg_meta["rendered_png"] is True
    assert "1| <svg" in svg_meta["content"]
    assert max(svg_meta["rendered_width"], svg_meta["rendered_height"]) <= 1440
    assert svg_res[1]["type"] == "image" and svg_res[1]["mimeType"] == "image/png"


def test_full_wheel_pdf_auto_render_slice_and_office_ipynb(tmp_path: Path) -> None:
    import pypdf

    ws = tmp_path / "ws_doc"
    st = tmp_path / "state_doc"
    g = _make_guard(ws, st)

    # Cap 4: 7-page 0-text scanned/blank PDF -> `render="auto"` renders first 4 pages at 180 DPI via pypdfium2
    scanned_pdf = ws / "scanned_slides.pdf"
    writer = pypdf.PdfWriter()
    for _ in range(7):
        writer.add_blank_page(width=612, height=792)
    with scanned_pdf.open("wb") as fh:
        writer.write(fh)

    auto_pdf = file_ops.read_file(scanned_pdf, guard=g)
    assert isinstance(auto_pdf, list) and len(auto_pdf) == 5  # 1 TextContent + 4 ImageContent pages
    auto_meta = json.loads(auto_pdf[0]["text"])
    assert auto_meta["render"] == "image"
    assert auto_meta["auto_visual_fallback"] is True
    assert auto_meta["dpi"] == 180
    assert auto_meta["rendered_pages"] == [1, 2, 3, 4]
    assert auto_meta["pages_truncated"] is True

    # Requesting 7 pages in `render="image"` caps at 6 pages per call
    cap6_pdf = file_ops.read_file(scanned_pdf, pages="1-7", render="image", guard=g)
    assert isinstance(cap6_pdf, list) and len(cap6_pdf) == 7  # 1 TextContent + 6 ImageContent pages
    assert json.loads(cap6_pdf[0]["text"])["rendered_pages"] == [1, 2, 3, 4, 5, 6]

    # Forced `render="text"` on 0-text scanned PDF returns ERR_BINARY_UNSUPPORTED_AS_TEXT
    forced_pdf_txt = file_ops.read_file(scanned_pdf, render="text", guard=g)
    assert isinstance(forced_pdf_txt, dict) and forced_pdf_txt["ok"] is False
    assert forced_pdf_txt["error_code"] == "ERR_BINARY_UNSUPPORTED_AS_TEXT"

    # `render="pdf"` slices pages 2-3 into EmbeddedResource (`<=700 KiB`) + exact `task_mode_howto`
    sliced_pdf = file_ops.read_file(scanned_pdf, pages="2-3", render="pdf", guard=g)
    assert isinstance(sliced_pdf, list) and len(sliced_pdf) == 2
    sl_meta = json.loads(sliced_pdf[0]["text"])
    assert sl_meta["selected_pages"] == [2, 3]
    assert sl_meta["task_mode_howto"] == EXPECTED_TASK_MODE_HOWTO
    res_blk = sliced_pdf[1]
    assert res_blk["type"] == "resource"
    assert res_blk["resource"]["uri"].startswith("file:///localpc_media_")
    assert res_blk["resource"]["mimeType"] == "application/pdf"
    sub_bytes = base64.b64decode(res_blk["resource"]["blob"])
    assert len(sub_bytes) <= 700 * 1024
    assert len(pypdf.PdfReader(io.BytesIO(sub_bytes)).pages) == 2

    # Cap 5: Office media inventory + `extract_media_index` + `.xlsx` `XFD` bloat warning & `<f>` formula + `.ipynb` `cell_index`
    sample_png = _make_tiny_rgb_png(16, 12, (40, 190, 120))
    xlsx_fp = ws / "bloat_formula.xlsx"
    _build_xlsx_with_xfd_bloat_formula_and_media(xlsx_fp, sample_png)

    xlsx_sum = file_ops.read_file(xlsx_fp, include_line_numbers=False, guard=g)
    assert isinstance(xlsx_sum, dict) and xlsx_sum["ok"] is True
    assert xlsx_sum["embedded_media_count"] == 1
    assert "XFD" in xlsx_sum.get("print_area_warning", "")
    assert any(f["formula"] == "=SUM(A1:B1)" for f in xlsx_sum.get("formulas", []))
    assert "extract_media_index=0" in xlsx_sum["content"]

    xlsx_img = file_ops.read_file(xlsx_fp, extract_media_index=0, guard=g)
    assert isinstance(xlsx_img, list) and len(xlsx_img) == 2
    assert xlsx_img[1]["type"] == "image"

    docx_fp = ws / "spec_with_img.docx"
    _build_docx_with_embedded_media(docx_fp, sample_png)
    docx_sum = file_ops.read_file(docx_fp, include_line_numbers=False, guard=g)
    assert docx_sum["embedded_media_count"] == 1
    docx_img = file_ops.read_file(docx_fp, extract_media_index=0, guard=g)
    assert isinstance(docx_img, list) and len(docx_img) == 2

    ipynb_fp = ws / "plot.ipynb"
    nb_payload = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {},
        "cells": [
            {"cell_type": "markdown", "metadata": {}, "source": ["# Intro\n"]},
            {
                "cell_type": "code",
                "execution_count": 1,
                "metadata": {},
                "source": ["plt.plot([1, 2, 3])\n"],
                "outputs": [
                    {
                        "output_type": "display_data",
                        "data": {
                            "image/png": base64.b64encode(sample_png).decode("ascii"),
                            "text/plain": ["<Figure size 640x480>"],
                        },
                        "metadata": {},
                    }
                ],
            },
        ],
    }
    ipynb_fp.write_text(json.dumps(nb_payload), encoding="utf-8")
    nb_sum = file_ops.read_file(ipynb_fp, include_line_numbers=False, guard=g)
    assert "[Cell #1 Output Image #0: image/png — pass cell_index=1 to view]" in nb_sum["content"]
    nb_img = file_ops.read_file(ipynb_fp, cell_index=1, guard=g)
    assert isinstance(nb_img, list) and len(nb_img) == 2
    assert nb_img[1]["type"] == "image" and nb_img[1]["mimeType"] == "image/png"


def test_full_wheel_audio_video_web_skills_and_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import av

    ws = tmp_path / "ws_av"
    st = tmp_path / "state_av"
    g = _make_guard(ws, st)

    # Cap 6a: `.wav` acoustic waveform PNG (`<=50 KiB`) + clipping & silence stats + EmbeddedResource (`<=700 KiB`)
    wav_fp = ws / "clipping_demo.wav"
    _build_wav_with_clipping_and_silence(wav_fp)
    wav_res = file_ops.read_file(wav_fp, guard=g)
    assert isinstance(wav_res, list) and len(wav_res) == 3
    wav_meta = json.loads(wav_res[0]["text"])
    assert wav_meta["is_audio"] is True
    assert wav_meta["task_mode_howto"] == EXPECTED_TASK_MODE_HOWTO
    assert wav_meta["acoustic_stats"]["has_clipping"] is True
    assert len(wav_meta["acoustic_stats"]["silence_intervals_sec"]) >= 1
    assert wav_res[1]["type"] == "image" and wav_res[1]["mimeType"] == "image/png"
    assert len(base64.b64decode(wav_res[1]["data"])) <= 50 * 1024
    assert wav_res[2]["type"] == "resource"
    assert wav_res[2]["resource"]["mimeType"] == "audio/wav"

    # Cap 6b: Synthetic `.mp4` video generated with PyAV -> storyboard + resource
    mp4_fp = ws / "synth_clip.mp4"
    with av.open(str(mp4_fp), mode="w") as container:
        v_stream = container.add_stream("mpeg4", rate=10)
        v_stream.width = 160
        v_stream.height = 120
        v_stream.pix_fmt = "yuv420p"
        for idx in range(15):
            arr_rgb = bytes([20 * idx % 255, 90, 180]) * (160 * 120)
            from PIL import Image

            pil_f = Image.frombytes("RGB", (160, 120), arr_rgb)
            frame = av.VideoFrame.from_image(pil_f)
            for pkt in v_stream.encode(frame):
                container.mux(pkt)
        for pkt in v_stream.encode():
            container.mux(pkt)

    vid_small = file_ops.read_file(mp4_fp, guard=g)
    assert isinstance(vid_small, list) and len(vid_small) >= 2
    vid_meta = json.loads(vid_small[0]["text"])
    assert vid_meta["is_video"] is True
    assert vid_meta["task_mode_howto"] == EXPECTED_TASK_MODE_HOWTO
    assert any(b["type"] == "resource" and b["resource"]["mimeType"] == "video/mp4" for b in vid_small)

    # Exercise PyAV storyboard path explicitly (`start_sec`/`end_sec` slice without ffmpeg)
    monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: None)
    vid_sliced = file_ops.read_file(mp4_fp, start_sec=0.1, end_sec=1.2, fps=5.0, guard=g)
    assert isinstance(vid_sliced, list) and len(vid_sliced) >= 2
    assert json.loads(vid_sliced[0]["text"])["encoder"] == "pyav_storyboard"

    # Cap 7a: `web.fetch_public_page` handles `image/png` and `application/pdf` without binary mojibake
    png_payload = _make_tiny_rgb_png(12, 10, (50, 120, 240))

    def _fake_img_transport(url: str, **_kw: Any) -> Dict[str, Any]:
        return {
            "ok": True,
            "status": 200,
            "url": url,
            "headers": {"Content-Type": "image/png"},
            "body_bytes": png_payload,
            "text": "",
        }

    web_img = web_ops.fetch_public_page(
        "https://example.com/diagram.png",
        resolver=lambda _h: ["93.184.216.34"],
        transport_fn=_fake_img_transport,
        guard=g,
    )
    assert isinstance(web_img, list) and len(web_img) == 2
    assert web_img[1]["type"] == "image" and web_img[1]["mimeType"] == "image/png"

    pdf_bytes = b"%PDF-1.4\n1 0 obj << /Length 44 >>\nstream\nBT (Public Spec Document 2026) Tj ET\nendstream\nendobj\n%%EOF\n"

    def _fake_pdf_transport(url: str, **_kw: Any) -> Dict[str, Any]:
        return {
            "ok": True,
            "status": 200,
            "url": url,
            "headers": {"Content-Type": "application/pdf"},
            "body_bytes": pdf_bytes,
            "text": "",
        }

    web_pdf = web_ops.fetch_public_page(
        "https://example.com/paper.pdf",
        resolver=lambda _h: ["93.184.216.34"],
        transport_fn=_fake_pdf_transport,
        guard=g,
    )
    assert isinstance(web_pdf, dict) and web_pdf["ok"] is True
    assert web_pdf["is_pdf"] is True

    # Cap 7b: `skills/loader.py:load_skill_content` reads binary sample PNG/PDF cleanly as Dict with `content_blocks`
    sk_dir = ws / ".agents" / "skills" / "vision-guide"
    (sk_dir / "assets").mkdir(parents=True)
    (sk_dir / "SKILL.md").write_text("---\nname: vision-guide\ndescription: Visual skill\n---\n# Guide\n", encoding="utf-8")
    (sk_dir / "assets" / "sample.png").write_bytes(png_payload)
    (sk_dir / "assets" / "sample.pdf").write_bytes(pdf_bytes)
    (sk_dir / "assets" / "raw.sqlite").write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)

    sk_cfg = SkillsConfig(workspace_roots=[ws], state_root=st, auto_discover_host_roots=False)
    sk_img = load_skill_content(sk_cfg, "vision-guide", file="assets/sample.png")
    assert isinstance(sk_img, dict) and sk_img["ok"] is True
    assert sk_img["is_multimodal"] is True
    assert len(sk_img["content_blocks"]) == 2
    assert dict(sk_img)["mime_type"] == "image/png"

    sk_pdf = load_skill_content(sk_cfg, "vision-guide", file="assets/sample.pdf")
    assert isinstance(sk_pdf, dict) and sk_pdf["ok"] is True
    assert sk_pdf["is_multimodal"] is True and sk_pdf["mime_type"] == "application/pdf"

    sk_bin_err = load_skill_content(sk_cfg, "vision-guide", file="assets/raw.sqlite")
    assert isinstance(sk_bin_err, dict) and sk_bin_err["ok"] is False
    assert sk_bin_err["error_code"] == "ERR_BINARY_UNSUPPORTED_AS_TEXT"

    # Cap 7c: `exec.get_status` exposes `multimodal_capabilities` boolean dictionary
    status_out = exec_ops.get_status(guard=g)
    caps = status_out.get("multimodal_capabilities")
    assert isinstance(caps, dict)
    for key in ("pillow", "pypdf", "pypdfium2", "resvg_py", "tinytag", "pyav", "ffmpeg_cli"):
        assert isinstance(caps.get(key), bool)
    assert caps["pillow"] is True
    assert caps["pypdf"] is True
    assert caps["pypdfium2"] is True
    assert caps["resvg_py"] is True
    assert caps["tinytag"] is True


# ---------------------------------------------------------------------------
# 4. L0 Bare-Stdlib Mode: 100% Functional Degradation Without Third-Party Wheels
# ---------------------------------------------------------------------------


def test_l0_bare_stdlib_mode_degrades_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _block_all_multimodal_wheels(monkeypatch)

    ws = tmp_path / "ws_l0"
    st = tmp_path / "state_l0"
    g = _make_guard(ws, st)

    caps_l0 = multimodal.get_multimodal_capabilities()
    assert caps_l0 == {
        "pillow": False,
        "pypdf": False,
        "pypdfium2": False,
        "resvg_py": False,
        "tinytag": False,
        "pyav": False,
        "ffmpeg_cli": False,
    }

    # 1) BMP -> pure-stdlib PNG encoder; >2 MiB image without Pillow -> clear structured guidance
    bmp_fp = ws / "frame.bmp"
    bmp_fp.write_bytes(_make_uncompressed_bmp(8, 6))
    bmp_res = file_ops.read_file(bmp_fp, guard=g)
    assert isinstance(bmp_res, list) and len(bmp_res) == 2
    assert json.loads(bmp_res[0]["text"])["encoder"] == "stdlib_png"

    big_jpg = ws / "huge_photo.jpg"
    big_jpg.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * (2 * 1024 * 1024 + 512))
    big_res = file_ops.read_file(big_jpg, guard=g)
    assert isinstance(big_res, dict) and big_res["ok"] is False
    assert big_res["error_code"] == "ERR_IMAGE_REQUIRES_PILLOW"
    assert "Pillow" in big_res["error"]

    # 2) `.svg` in L0 mode returns XML dict with `rendered_png=False`
    svg_fp = ws / "icon.svg"
    svg_fp.write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle r="20"/></svg>', encoding="utf-8")
    svg_l0 = file_ops.read_file(svg_fp, guard=g)
    assert isinstance(svg_l0, dict) and svg_l0["ok"] is True
    assert svg_l0["rendered_png"] is False and "<svg" in svg_l0["content"]

    # 3) `.xlsx` stdlib XML extraction preserves `<f>` formula + `XFD` bloat warning + `extract_media_index=0`
    png_small = _make_tiny_rgb_png(6, 6, (90, 140, 60))
    xlsx_l0 = ws / "stdlib_sheet.xlsx"
    _build_xlsx_with_xfd_bloat_formula_and_media(xlsx_l0, png_small)
    rx_l0 = file_ops.read_file(xlsx_l0, include_line_numbers=False, guard=g)
    assert rx_l0["ok"] is True
    assert "=SUM(A1:B1)" in rx_l0["content"]
    assert "XFD" in rx_l0["print_area_warning"]
    rx_media_l0 = file_ops.read_file(xlsx_l0, extract_media_index=0, guard=g)
    assert isinstance(rx_media_l0, list) and len(rx_media_l0) == 2

    # 4) `>700 KiB` `.wav` (48kHz stereo) slices & downsamples to `16kHz` mono `<=700 KiB` via pure stdlib `wave`
    big_wav = ws / "long_stereo.wav"
    sr48 = 48000
    n_frames = sr48 * 5  # 48000 * 5 * 4 bytes = 960,000 bytes (> 700 KiB)
    stereo_pcm = array.array("h", [12000 if (i % 40) < 20 else -12000 for i in range(n_frames * 2)])
    if sys.byteorder != "little":
        stereo_pcm.byteswap()
    with wave.open(str(big_wav), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr48)
        wf.writeframes(stereo_pcm.tobytes())

    wav_l0 = file_ops.read_file(big_wav, start_sec=0.5, end_sec=3.0, guard=g)
    assert isinstance(wav_l0, list) and len(wav_l0) == 3
    w_meta = json.loads(wav_l0[0]["text"])
    assert w_meta["encoder"] == "stdlib_wav_16k_mono"
    assert w_meta["byte_size"] <= 700 * 1024
    assert wav_l0[2]["type"] == "resource" and wav_l0[2]["resource"]["mimeType"] == "audio/wav"

    # 5) `>700 KiB` `.mp3` slices clean MPEG frame-sync boundary (`<=700 KiB`) via pure stdlib
    big_mp3 = ws / "podcast.mp3"
    _build_synthetic_mp3_frames(big_mp3, min_bytes=780 * 1024)
    mp3_l0 = file_ops.read_file(big_mp3, start_sec=1.0, end_sec=8.0, guard=g)
    assert isinstance(mp3_l0, list) and len(mp3_l0) == 3
    m_meta = json.loads(mp3_l0[0]["text"])
    assert m_meta["encoder"] == "stdlib_mp3_frame_slice"
    assert m_meta["byte_size"] <= 700 * 1024
    assert mp3_l0[2]["resource"]["mimeType"] == "audio/mpeg"

    # 6) `>700 KiB` `.mp4` in L0 mode returns metadata + `optional_media_hint` without crashing
    big_mp4 = ws / "lecture.mp4"
    big_mp4.write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + b"\x00" * (740 * 1024))
    mp4_l0 = file_ops.read_file(big_mp4, guard=g)
    assert isinstance(mp4_l0, list) and len(mp4_l0) == 1
    assert "optional_media_hint" in json.loads(mp4_l0[0]["text"])
