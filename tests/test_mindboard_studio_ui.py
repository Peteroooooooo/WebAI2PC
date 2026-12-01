"""Tests for Studio Mindboard & Cross-Session Collaboration UI, APIs, Auth & i18n.

Covers:
1. Three-preset linkage (`off` / `solo` / `collab` auto-upgrading `session_id_policy: "auto" -> "nudge"`
   and `instructions_mode: "off" -> "on_demand"`), six-dimension enum validation, `max_piggyback_chars`
   range guard (`256..32000`), `service.json` persistence, `_notify_policy_listeners()` notification,
   and `/api/studio/state` <-> `/api/studio/poll` revision symmetry.
2. Strict CSRF & `Authorization: Bearer <local_api_token>` local admin authentication across
   `POST /api/studio/mindboard/policy`, `GET /api/studio/mindboard/overview`, and
   `POST /api/studio/mindboard/annotate`, plus Seat A `core.mindboard` contract integration
   (`resolve_mindboard_db_path`, `export_mindboard_snapshot`, `post_human_annotation`, and
   `run_blackboard` + `run_think(..., by_human=True)` fallback).
3. Bilingual `ZH_TO_EN` / `PATTERNS` completeness in `brand-packs.js`, README documentation hygiene,
   and headless dual-viewport (`1440x900` & `390x844`, `zh` & `en`) zero-overflow & UI interaction checks.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import re
import types
from typing import Any, Dict, Iterator, List

import pytest
from starlette.testclient import TestClient

from cosmos_mcp.launcher.app import create_standalone_app
from cosmos_mcp.packs.browser import find_system_chromium_binary
from cosmos_mcp.studio import routes as studio_routes
from _studio_driver import LiveStudioServer, StudioPageDriver

REPO_ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def _studio_app_harness(tmp_path: Path, port: int = 18976) -> Iterator[tuple[Any, TestClient, Dict[str, str], str]]:
    ws = tmp_path / "mb_ws"
    st = tmp_path / "mb_state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    app = create_standalone_app(
        state_dir=str(st),
        port=port,
        workspace=str(ws),
        tunnel_mode="local",
    )
    auth_doc = json.loads((st / "secrets" / "auth.json").read_text(encoding="utf-8"))
    local_api_token = str(auth_doc["local_api_token"])
    origin_hdr = {"Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port}"}
    try:
        with TestClient(app, base_url=f"http://127.0.0.1:{port}", client=("127.0.0.1", 54210)) as client:
            yield app, client, origin_hdr, local_api_token
    finally:
        if hasattr(app.state, "watchdog"):
            app.state.watchdog.stop()
        if hasattr(app.state, "kill_watchdog"):
            app.state.kill_watchdog.stop()
        if hasattr(app.state, "sleep_inhibitor"):
            app.state.sleep_inhibitor.disable()
        if hasattr(app.state, "dispatcher"):
            app.state.dispatcher.shutdown_packs(prefix_filter="pc")
        if hasattr(app.state, "close_srv_log") and callable(app.state.close_srv_log):
            app.state.close_srv_log()


def test_mindboard_presets_six_dims_persistence_and_poll_symmetry(tmp_path: Path) -> None:
    """Verify 3-preset linkage, 6-dim validation, service.json persistence, listener notification & poll symmetry."""
    with _studio_app_harness(tmp_path) as (app, client, origin_hdr, _local_tok):
        policy = app.state.policy
        listener_hits: List[Dict[str, Any]] = []
        policy.add_policy_listener(
            lambda p=policy: listener_hits.append(dict(getattr(p, "mindboard_policy", {}) or {}))
        )

        st_init = client.get("/api/studio/state", headers=origin_hdr).json()
        poll_init = client.get("/api/studio/poll", headers=origin_hdr).json()
        assert st_init["ok"] is True
        assert poll_init["ok"] is True
        assert st_init["mindboard_policy"] == studio_routes.DEFAULT_MINDBOARD_POLICY
        assert st_init["tools_center"]["mindboard_policy"] == studio_routes.DEFAULT_MINDBOARD_POLICY
        assert poll_init["mindboard_policy"] == studio_routes.DEFAULT_MINDBOARD_POLICY
        assert poll_init["state_revision"] == st_init["state_revision"]

        csrf_hdr = {**origin_hdr, "X-Studio-Csrf": st_init["csrf_token"]}

        # Step 1: Set mode="off" and instructions_mode="off" while keeping session_id_policy="auto"
        r_off = client.post(
            "/api/studio/mindboard/policy",
            headers=csrf_hdr,
            json={"mindboard_policy": {"mode": "off", "instructions_mode": "off", "session_id_policy": "auto"}},
        )
        assert r_off.status_code == 200
        off_doc = r_off.json()
        assert off_doc["mindboard_policy"]["mode"] == "off"
        assert off_doc["mindboard_policy"]["instructions_mode"] == "off"
        assert off_doc["mindboard_policy"]["session_id_policy"] == "auto"
        assert len(listener_hits) >= 1
        rev_after_off = off_doc["state_revision"]
        assert rev_after_off != st_init["state_revision"]

        # Step 2: Switch preset to mode="collab" -> auto-upgrades session_id_policy="nudge" & instructions_mode="on_demand"
        r_collab = client.post(
            "/api/studio/mindboard/policy",
            headers=csrf_hdr,
            json={"mode": "collab"},
        )
        assert r_collab.status_code == 200
        collab_doc = r_collab.json()
        assert collab_doc["mindboard_policy"]["mode"] == "collab"
        assert collab_doc["mindboard_policy"]["session_id_policy"] == "nudge"
        assert collab_doc["mindboard_policy"]["instructions_mode"] == "on_demand"
        assert collab_doc["state_revision"] != rev_after_off

        # Step 3: Save full policy (including `new_session_permission`) & verify service.json + /api/studio/poll symmetry
        custom_policy = {
            "mode": "collab",
            "isolation": "global",
            "session_id_policy": "strict",
            "new_session_permission": "inherit",
            "instructions_mode": "proactive",
            "piggyback_mode": "mindboard_only",
            "max_piggyback_chars": 8192,
            "readonly_allow_post": False,
            "scope_guard": "lock_initial",
        }
        r_full = client.post(
            "/api/studio/mindboard/policy",
            headers=csrf_hdr,
            json={"mindboard_policy": custom_policy},
        )
        assert r_full.status_code == 200
        full_doc = r_full.json()
        assert full_doc["mindboard_policy"] == custom_policy
        assert full_doc["tools_center"]["mindboard_policy"] == custom_policy

        svc_cfg_path = Path(policy.state_root) / "config" / "service.json"
        saved_disk = json.loads(svc_cfg_path.read_text(encoding="utf-8"))
        assert saved_disk["mindboard_policy"] == custom_policy
        assert listener_hits[-1] == custom_policy

        poll_after = client.get("/api/studio/poll", headers=origin_hdr).json()
        assert poll_after["mindboard_policy"] == custom_policy
        assert poll_after["state_revision"] == full_doc["state_revision"]

        # Step 4: Also support saving via `/api/studio/tools-safety`
        r_via_tools = client.post(
            "/api/studio/tools-safety",
            headers=csrf_hdr,
            json={"mindboard_policy": {"mode": "solo", "scope_guard": "record_only"}},
        )
        assert r_via_tools.status_code == 200
        assert r_via_tools.json()["mindboard_policy"]["mode"] == "solo"
        assert r_via_tools.json()["mindboard_policy"]["scope_guard"] == "record_only"

        # Step 5: Reject invalid enum values, out-of-bounds chars, and unknown keys with HTTP 400 (zero partial mutation)
        snap_before_bad = client.get("/api/studio/poll", headers=origin_hdr).json()["mindboard_policy"]
        bad_payloads = [
            {"mode": "invalid_mode"},
            {"isolation": "per_thread"},
            {"session_id_policy": "forced"},
            {"instructions_mode": "always"},
            {"piggyback_mode": "none_at_all"},
            {"scope_guard": "hard_deny"},
            {"max_piggyback_chars": 128},
            {"max_piggyback_chars": 64000},
            {"max_piggyback_chars": True},
            {"readonly_allow_post": "maybe"},
            {"unknown_dimension": "x"},
            {},
        ]
        for bad in bad_payloads:
            resp_bad = client.post("/api/studio/mindboard/policy", headers=csrf_hdr, json=bad)
            assert resp_bad.status_code == 400, f"Expected 400 for bad payload {bad}, got {resp_bad.status_code}"

        assert client.get("/api/studio/poll", headers=origin_hdr).json()["mindboard_policy"] == snap_before_bad

        # Step 6: Seat A `policy.update_mindboard_policy` hook compatibility
        hook_calls: List[Dict[str, Any]] = []

        def _fake_update_mb(new_pol: Dict[str, Any]) -> Dict[str, Any]:
            hook_calls.append(dict(new_pol))
            setattr(policy, "mindboard_policy", dict(new_pol))
            policy._notify_policy_listeners()
            return dict(new_pol)

        setattr(policy, "update_mindboard_policy", _fake_update_mb)
        try:
            r_hook = client.post(
                "/api/studio/mindboard/policy",
                headers=csrf_hdr,
                json={"piggyback_mode": "all_tools", "max_piggyback_chars": 4096},
            )
            assert r_hook.status_code == 200
            assert len(hook_calls) == 1
            assert hook_calls[0]["piggyback_mode"] == "all_tools"
            assert hook_calls[0]["max_piggyback_chars"] == 4096
        finally:
            delattr(policy, "update_mindboard_policy")


def test_mindboard_auth_and_human_annotation_contract_closed_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify CSRF & Bearer auth gates and `core.mindboard` primary + fallback contract calls."""
    with _studio_app_harness(tmp_path, port=18977) as (_app, client, origin_hdr, local_tok):
        st_init = client.get("/api/studio/state", headers=origin_hdr).json()
        csrf_hdr = {**origin_hdr, "X-Studio-Csrf": st_init["csrf_token"]}
        bearer_hdr = {"Host": origin_hdr["Host"], "Authorization": f"Bearer {local_tok}"}
        bad_bearer_hdr = {"Host": origin_hdr["Host"], "Authorization": "Bearer cmcp_wrong_token"}
        evil_origin_hdr = {
            "Host": origin_hdr["Host"],
            "Origin": "https://evil.example",
            "X-Studio-Csrf": st_init["csrf_token"],
        }

        # 1. Unauthenticated / bad-token / cross-origin requests MUST be rejected (403)
        assert client.get("/api/studio/mindboard/overview", headers=origin_hdr).status_code == 403
        assert client.get("/api/studio/mindboard/overview", headers=bad_bearer_hdr).status_code == 403
        assert client.get("/api/studio/mindboard/overview", headers=evil_origin_hdr).status_code == 403
        assert client.post("/api/studio/mindboard/policy", headers=origin_hdr, json={"mode": "solo"}).status_code == 403
        assert client.post(
            "/api/studio/mindboard/annotate",
            headers=origin_hdr,
            json={"target_id": "c_1", "content": "hi"},
        ).status_code == 403
        assert client.post(
            "/api/studio/mindboard/annotate",
            headers=evil_origin_hdr,
            json={"target_id": "c_1", "content": "hi"},
        ).status_code == 403

        # 2. Standalone graceful empty snapshot before Seat A `core.mindboard` is merged
        monkeypatch.setattr(studio_routes, "_mindboard", None)
        ov_empty = client.get("/api/studio/mindboard/overview", headers=bearer_hdr)
        assert ov_empty.status_code == 200
        ov_empty_doc = ov_empty.json()
        assert ov_empty_doc["ok"] is True
        assert ov_empty_doc["sessions"] == []
        assert ov_empty_doc["messages"] == []

        # Validate missing target_id / content returns 400
        assert client.post(
            "/api/studio/mindboard/annotate",
            headers=csrf_hdr,
            json={"target_id": "", "content": "note"},
        ).status_code == 400
        assert client.post(
            "/api/studio/mindboard/annotate",
            headers=csrf_hdr,
            json={"target_id": "c_1", "content": "   "},
        ).status_code == 400

        # 3. Verify Seat A `core.mindboard` primary contract (`post_human_annotation` + `export_mindboard_snapshot`)
        recorded_calls: List[tuple[str, Dict[str, Any]]] = []
        fake_sessions = [
            {
                "session_id": "c_alpha01",
                "title": "排查网关重连时序",
                "initial_scope": "launcher/*",
                "current_scope": "launcher/*",
                "status": "active",
                "open_questions_count": 2,
            }
        ]
        fake_posts: List[Dict[str, Any]] = []

        fake_mb = types.SimpleNamespace()

        def _resolve_db(*, state_root: Path, workspace_root: Any = None, isolation: str = "per_workspace") -> Path:
            recorded_calls.append(
                (
                    "resolve_db",
                    {
                        "state_root": str(state_root),
                        "workspace_root": str(workspace_root),
                        "isolation": isolation,
                    },
                )
            )
            return Path(state_root) / "mindboard" / f"{isolation}.sqlite3"

        def _export_snap(db_path: Path, max_sessions: int = 30, max_messages: int = 30) -> Dict[str, Any]:
            recorded_calls.append(
                ("export", {"db_path": str(db_path), "max_sessions": max_sessions, "max_messages": max_messages})
            )
            return {
                "sessions": list(fake_sessions)[:max_sessions],
                "public_posts": list(fake_posts)[:max_messages],
            }

        def _post_human(
            db_path: Path,
            *,
            target_id: str,
            content: str,
            unlock_scope: bool = False,
        ) -> Dict[str, Any]:
            entry = {
                "from_id": "human",
                "to_ids": [target_id],
                "content": content,
                "unlock_scope": unlock_scope,
                "created_at": 1796060000.0,
            }
            fake_posts.insert(0, entry)
            recorded_calls.append(("post_human", {"db_path": str(db_path), **entry}))
            return {"ok": True, "entry": entry}

        fake_mb.resolve_mindboard_db_path = _resolve_db
        fake_mb.export_mindboard_snapshot = _export_snap
        fake_mb.post_human_annotation = _post_human
        monkeypatch.setattr(studio_routes, "_mindboard", fake_mb)

        r_ann = client.post(
            "/api/studio/mindboard/annotate",
            headers=bearer_hdr,
            json={"target_id": "c_alpha01", "content": "允许临时读取 protocol/ergonomics.py", "unlock_scope": True},
        )
        assert r_ann.status_code == 200
        ann_doc = r_ann.json()
        assert ann_doc["ok"] is True
        assert ann_doc["unlock_scope"] is True
        assert len(ann_doc["overview"]["sessions"]) == 1
        assert ann_doc["overview"]["messages"][0]["content"] == "允许临时读取 protocol/ergonomics.py"
        assert any(name == "post_human" and payload["unlock_scope"] is True for name, payload in recorded_calls)

        # 4. Verify fallback to `run_blackboard` + `run_think(..., by_human=True)` when `post_human_annotation` is absent
        fallback_calls: List[tuple[str, Dict[str, Any]]] = []
        fake_mb_fallback = types.SimpleNamespace(
            resolve_mindboard_db_path=_resolve_db,
            export_mindboard_snapshot=_export_snap,
            run_blackboard=lambda **kw: fallback_calls.append(("run_blackboard", kw)) or {"ok": True},
            run_think=lambda **kw: fallback_calls.append(("run_think", kw)) or {"ok": True},
        )
        monkeypatch.setattr(studio_routes, "_mindboard", fake_mb_fallback)

        r_ann_fb = client.post(
            "/api/studio/mindboard/annotate",
            headers=csrf_hdr,
            json={"target_id": "c_alpha01", "content": "请收敛修改范围", "unlock_scope": True},
        )
        assert r_ann_fb.status_code == 200
        assert any(
            name == "run_blackboard"
            and kw.get("action") == "post_board"
            and kw.get("session_id") == "human"
            and kw.get("to_ids") == ["c_alpha01"]
            for name, kw in fallback_calls
        )
        assert any(name == "run_think" and kw.get("by_human") is True for name, kw in fallback_calls)


def test_mindboard_i18n_and_docs_static_hygiene() -> None:
    """Verify i18n dictionary completeness, zero ZWNJ, and bilingual README parity."""
    touched_rels = [
        "src/cosmos_mcp/studio/routes.py",
        "src/cosmos_mcp/studio/static/index.html",
        "src/cosmos_mcp/studio/static/studio.css",
        "src/cosmos_mcp/studio/static/studio.js",
        "src/cosmos_mcp/studio/static/brand-packs.js",
        "README.md",
        "README_EN.md",
    ]
    for rel in touched_rels:
        raw = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "\u200c" not in raw, f"Forbidden ZWNJ character found in {rel}"

    readme_zh = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO_ROOT / "README_EN.md").read_text(encoding="utf-8")
    assert "think + blackboard" in readme_zh and "多会话协同" in readme_zh
    assert "think + blackboard" in readme_en and "Multi-Session Collaboration" in readme_en
    assert "\n---\n" not in readme_zh and "\n---\n" not in readme_en

    brand_js = (REPO_ROOT / "src/cosmos_mcp/studio/static/brand-packs.js").read_text(encoding="utf-8")
    required_zh_phrases = [
        "思考工作台与跨会话协同",
        "关闭（纯净模式）",
        "单人慢思考（默认）",
        "多会话协同",
        "高级协同与 MCP 策略",
        "会话 ID 注入策略",
        "黑板隔离范围",
        "慢思考引导强度",
        "顺路收信范围",
        "允许只读连接器（/mcp/readonly）使用思考与黑板留言",
        "锁定初始责任域（禁止子会话自行扩大范围）",
        "活跃会话雷达与人工批注",
        "刷新会话雷达",
        "近期活跃会话",
        "最近公开黑板消息",
        "可选：同时解锁责任域",
        "发送批注",
    ]
    for zh_key in required_zh_phrases:
        assert f'"{zh_key}":' in brand_js, f"Missing ZH_TO_EN entry for `{zh_key}` in brand-packs.js"


@pytest.mark.skipif(
    not find_system_chromium_binary(),
    reason="No local Chromium/Edge/Chrome binary available for headless viewport verification.",
)
def test_mindboard_headless_dual_viewport_ui(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 1440x900 + 390x844 zh/en headless Studio rendering, zero overflow, and radar annotations."""

    # 2. Headless Studio UI interaction & dual-viewport (1440x900 & 390x844, zh & en) zero-overflow check
    fake_posts: List[Dict[str, Any]] = [
        {
            "from_id": "c_peer_proto",
            "to_ids": [],
            "content": "已完成 piggyback 捎带头部字段对齐",
            "created_at": 1796061200.0,
        }
    ]
    fake_sessions: List[Dict[str, Any]] = [
        {
            "session_id": "c_studio_01",
            "title": "校验三档协同预设与会话雷达",
            "initial_scope": "studio/*",
            "current_scope": "studio/*, README.md",
            "status": "blocked",
            "open_questions_count": 3,
            "scope_locked": True,
        }
    ]

    ui_fake_mb = types.SimpleNamespace(
        resolve_mindboard_db_path=lambda **kw: tmp_path / "ui_mb.sqlite3",
        export_mindboard_snapshot=lambda db_path, max_sessions=30, max_messages=30: {
            "sessions": list(fake_sessions)[:max_sessions],
            "messages": list(fake_posts)[:max_messages],
        },
        post_human_annotation=lambda db_path, *, target_id, content, unlock_scope=False: (
            fake_posts.insert(
                0,
                {
                    "from_id": "human",
                    "to_ids": [target_id],
                    "content": content,
                    "unlock_scope": unlock_scope,
                    "created_at": 1796061300.0,
                },
            )
            or {"ok": True}
        ),
    )
    monkeypatch.setattr(studio_routes, "_mindboard", ui_fake_mb)

    st_dir = tmp_path / "ui_mb_state"
    ws_dir = tmp_path / "ui_mb_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)

    with LiveStudioServer(st_dir, ws_dir, tunnel_mode="local", thread_prefix="mb-studio-ui") as srv:
        with StudioPageDriver(tmp_path / "cdp_mb_ui") as driver:
            driver.set_viewport(1440, 900, mobile=False, device_scale_factor=1)
            driver.goto(f"{srv.base_url}/")
            driver.open_settings("tools")

            # Verify card placement right after `#project-rules-settings-group` (`#auto-inject-rules-box`)
            order_ok = driver.evaluate(
                """() => {
                    const rules = document.getElementById('project-rules-settings-group');
                    const mb = document.getElementById('mindboard-settings-group');
                    return Boolean(rules && mb && rules.nextElementSibling === mb);
                }"""
            )
            assert order_ok is True

            # Click `collab` preset from default `solo` -> auto-upgrades `session_id_policy` to `nudge`
            driver.evaluate("""() => document.querySelector('[data-mindboard-mode="collab"]').click()""")
            driver.wait_until(
                """() => {
                    const cBtn = document.querySelector('[data-mindboard-mode="collab"]');
                    const nBtn = document.querySelector('[data-mb-field="session_id_policy"][data-mb-val="nudge"]');
                    return Boolean(cBtn && cBtn.classList.contains('active') && nBtn && nBtn.classList.contains('active'));
                }""",
                description="collab preset active and session_id_policy auto-linked to nudge",
            )

            # Expand both details sections, trigger radar load, select session & send human annotation
            driver.evaluate(
                """() => {
                    document.getElementById('mindboard-advanced-details').open = true;
                    document.getElementById('mindboard-radar-details').open = true;
                    document.getElementById('mindboard-refresh-radar-btn').click();
                }"""
            )
            driver.wait_until(
                """() => document.querySelectorAll('#mindboard-sessions-list .mb-session-row').length === 1""",
                description="radar session row rendered",
            )
            driver.evaluate(
                """() => {
                    document.querySelector('#mindboard-sessions-list .mb-pick-session-btn').click();
                    const inp = document.getElementById('mindboard-annotate-content-input');
                    inp.value = 'Approved temporary README sync';
                    document.getElementById('chk-mindboard-unlock-scope').checked = true;
                    document.getElementById('mindboard-send-annotate-btn').click();
                }"""
            )
            driver.wait_until(
                """() => document.getElementById('mindboard-messages-list').innerText.includes('Approved temporary README sync')""",
                description="human annotation rendered in blackboard messages list",
            )

            # Verify tabular-nums on numeric counters and zero hover-hidden buttons
            ui_invariants = driver.evaluate(
                """() => {
                    const qEl = document.querySelector('#mindboard-sessions-list .mb-q-count');
                    const fvn = qEl ? getComputedStyle(qEl).fontVariantNumeric : '';
                    const btns = Array.from(document.querySelectorAll('#mindboard-studio-card button'));
                    const hiddenBtns = btns.filter(b => {
                        const cs = getComputedStyle(b);
                        return cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) === 0;
                    });
                    return { fvn, hiddenBtnCount: hiddenBtns.length };
                }"""
            )
            assert "tabular-nums" in ui_invariants["fvn"]
            assert ui_invariants["hiddenBtnCount"] == 0

            # Sweep 1440x900 & 390x844 in both zh and en with both details expanded
            for lang in ("zh", "en"):
                driver.evaluate(
                    """(l) => {
                        window.WebAI2PCI18n.setLang(l);
                        window.WebAI2PCI18n.apply(l);
                    }""",
                    lang,
                )
                for vw, vh, is_mob, dpr in ((1440, 900, False, 1), (390, 844, True, 2)):
                    driver.set_viewport(vw, vh, mobile=is_mob, device_scale_factor=dpr)
                    geom = driver.evaluate(
                        """() => {
                            const iw = window.innerWidth;
                            const sw = document.documentElement.scrollWidth;
                            const card = document.getElementById('mindboard-settings-group');
                            const rect = card.getBoundingClientRect();
                            return {
                                iw,
                                sw,
                                cardRight: Math.round(rect.right),
                                cardText: card.innerText,
                            };
                        }"""
                    )
                    assert geom["sw"] <= geom["iw"] + 1, (
                        f"Horizontal overflow at {lang}@{vw}x{vh}: scrollWidth={geom['sw']} > innerWidth={geom['iw']}"
                    )
                    assert geom["cardRight"] <= geom["iw"] + 1, (
                        f"Card right overflow at {lang}@{vw}x{vh}: right={geom['cardRight']} > iw={geom['iw']}"
                    )
                    if lang == "en":
                        # Exclude user/session data lines containing Chinese test fixture title/post
                        static_ui_labels = driver.evaluate(
                            """() => Array.from(
                                document.querySelectorAll(
                                    '#mindboard-settings-group .settings-group-title, ' +
                                    '#mindboard-preset-box *, ' +
                                    '#mindboard-advanced-details *, ' +
                                    '#mindboard-radar-details summary *, ' +
                                    '#mindboard-radar-details .mb-radar-toolbar *, ' +
                                    '#mindboard-radar-details .mb-section-head *, ' +
                                    '#mindboard-annotate-bar *'
                                )
                            ).map(el => (el.childNodes.length === 1 && el.childNodes[0].nodeType === 3) ? el.textContent.trim() : '')
                             .filter(Boolean)"""
                        )
                        untranslated = [s for s in static_ui_labels if re.search(r"[\u4e00-\u9fff]", s)]
                        assert untranslated == [], f"Untranslated static UI strings in English mode: {untranslated}"

            diag = driver.get_runtime_diagnostics()
            assert diag["jsErrors"] == []
            assert diag["consoleErrors"] == []
            assert diag["copiedHistory"] == []
