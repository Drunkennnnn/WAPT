"""
WAPT Console — 웹 애플리케이션 취약점 점검 운영 콘솔.

실행:  streamlit run app.py

browser-use + Burp + OpenRouter 에이전트를 조작·관측하는 패널. 실제 진단은
agent_runner.py 가 수행하며(DEMO=False), DEMO=True 면 더미 데이터로 UI 가 돈다.

화면 구조(browser-use web-ui 방식):
  사이드바   = 페이지 이동(진단/결과/파일) + 맨 아래 모델·사용량 한 줄.
  진단 페이지 = 탭 5개(실행 / 진단 설정 / 브라우저·Burp / 모델·API / 설정 저장·불러오기).
    - 실행 탭  : 상태 줄 + 좌(채팅) · 우(브라우저·진행 로그·발견 사항) 2:3 배치.
  깜빡임 제거 = 폴링(time.sleep+rerun) 대신 st.fragment(run_every=...) 로 부분 갱신.
                영상 iframe 은 프래그먼트 '밖'(main run)에 둬 WebSocket 이 끊기지 않게 한다.
"""
import base64
import csv
import io
import json
import os
import re
import threading
import uuid
from datetime import datetime

import streamlit as st
from streamlit.runtime.scriptrunner import add_script_run_ctx, get_script_run_ctx

import theme
import agent_runner
import scan_parse
import chat_agent
import scan_store
import state_store
import file_store
import config
import model_config
import crawler
import report_fill
import presets_store
from jutonggi import load_items

st.set_page_config(page_title="WAPT Console", layout="wide")
st.markdown(theme.css(), unsafe_allow_html=True)
# 헤더는 '네이티브 그대로' 둔다 — display:none 으로 숨기면 사이드바 펼침(>>) 버튼까지
# 사라져 다시 못 연다. 그래서 헤더는 건드리지 않고 툴바(Deploy/메뉴)·푸터만 숨긴다.
# 추가로 '접힌 사이드바 펼침' 버튼은 버전별 testid 를 모두 강제 노출한다.
st.markdown(
    "<style>"
    "[data-testid='stAppDeployButton']{display:none;}"
    "#MainMenu,[data-testid='stMainMenu']{display:none;}"
    "footer{display:none;}"
    "[data-testid='stExpandSidebarButton']{"
    "display:inline-flex !important;visibility:visible !important;opacity:1 !important;}"
    ".block-container{padding-top:3rem !important;}"
    "</style>", unsafe_allow_html=True)

ITEMS = load_items()
CODES = {it["code"].upper(): it for it in ITEMS}
_ALL_CODE = "__ALL__"                       # '전체 항목' 선택 센티넬(항목 목록 맨 아래)
_ALL_LABEL = f"전체 {len(ITEMS)}개 항목 (순차 진단)"

# 백그라운드 채팅 잡(응답 중지용) — job_id -> {status, reply, stop}
_chat_jobs: dict[str, dict] = {}
GO_WORDS = ("ㄱ", "ㄱㄱ", "go", "GO", "시작", "점검", "ㅅㅈ")


# ── 세션 상태 ────────────────────────────────────────────
def init_state():
    ss = st.session_state
    # 저장된 진단 기록 복원 (새로고침해도 결과 유지)
    saved = state_store.load()
    ss.setdefault("env", saved.get("env", "조치 전"))
    ss.setdefault("host", saved.get("host", "54.116.236.139"))
    ss.setdefault("selected", ITEMS[0]["code"])
    ss.setdefault("max_rounds", 25)
    ss.setdefault("safe_scope", True)
    ss.setdefault("intensity", "중간")           # 낮음 | 중간 | 높음
    ss.setdefault("scope_mode", "전체 자동 순회")  # 전체 자동 순회 | 특정 구역 집중
    ss.setdefault("scope_focus", "")             # 특정 구역 집중 시 자유 설명
    ss.setdefault("running", False)
    ss.setdefault("messages", [])          # 채팅
    # steps 는 저장 시 튜플이 리스트로 변환됨 → 튜플로 되돌려 일관되게 사용
    ss.setdefault("steps", [tuple(s) if isinstance(s, list) else s
                            for s in saved.get("steps", [])])
    ss.setdefault("burp_count", saved.get("burp_count", 0))
    ss.setdefault("results", saved.get("results", {}))   # {code: {verdict, confidence, endpoint, param, payload, evidence, remediation, findings:[...], wire_evidence:[...]}}
    ss.setdefault("current_action", saved.get("current_action", "대기 중"))
    ss.setdefault("last_error", None)       # 마지막 진단 오류(화면 표시용)
    # 도는 스캔 id 를 복원 → 새로고침해도 진행 중 진단에 다시 붙어 결과가 유실되지 않음
    ss.setdefault("active_scan", saved.get("active_scan"))
    ss.setdefault("scan_queue", [])         # 채팅으로 여러 항목 요청 시 순차 실행 대기열(세션 한정)
    ss.setdefault("chat_active", None)       # 처리 중인 채팅 job_id (중지 가능)
    ss.setdefault("model_list", None)       # OpenRouter 에서 불러온 모델 id 목록
    ss.setdefault("usage_info", None)       # OpenRouter 키 사용량·잔여 크레딧 조회 결과
    ss.setdefault("crawled_urls", [])        # 크롤러가 수집한 점검 대상 URL
    ss.setdefault("login_id", "")            # 대상 사이트 로그인 계정 (세션 보관)
    ss.setdefault("login_pw", "")
    ss.setdefault("login_url", "")
    ss.setdefault("chrome_mode", "launch")   # launch 로 고정 (콘솔이 크롬 직접 띄움 + 실시간 화면)
    ss.setdefault("attach_cdp", "http://127.0.0.1:9222")  # 기존 크롬 CDP 주소
    ss.setdefault("live_shot", None)         # 최신 크롬 스크린샷(data URL)
    ss.setdefault("live_cdp_ws", None)       # 브라우저 CDP ws (실시간 영상용)
    ss.setdefault("use_burp", True)          # 트래픽을 Burp 프록시로 보냄 (기본 켜짐)
    ss.setdefault("page", "진단")             # 진단 | 결과 | 파일


init_state()
ss = st.session_state


# ── 백그라운드 진단 상태를 store 에서 읽어 반영 (라이브 뷰) ──
def sync_active_scan():
    """실행 중이면 라이브 스텝을, 끝났으면 결과를 상태에 반영한다."""
    if not ss.active_scan:
        return
    snap = scan_store.snapshot(ss.active_scan)
    if snap is None:
        ss.active_scan = None
        ss.running = False
        return
    if snap["status"] == "running":
        if snap["steps"]:
            ss.steps = snap["steps"]
        ss.live_shot = snap.get("shot")
        ss.live_cdp_ws = snap.get("cdp_ws")
        ss.current_action = f"[{snap['code']}] 점검 중… ({len(snap['steps'])} 스텝)"
        ss.running = True
        return
    ss.live_shot = None
    ss.live_cdp_ws = None
    # 완료 / 중지 / 오류 → 반영하고 종료
    if snap["status"] == "done" and snap["outcome"]:
        o = snap["outcome"]
        ss.steps = o["steps"]
        ss.burp_count += o["burp_requests"]
        ss.current_action = o["action"]
        ss.results[snap["code"]] = o["result"]
        ss.last_error = None
    elif snap.get("stopped") or snap["status"] == "stopped":
        if snap["steps"]:
            ss.steps = snap["steps"]
        ss.current_action = f"[{snap['code']}] 진단 중지됨 (사용자)"
        ss.last_error = None
        ss.scan_queue = []          # 중지했으니 대기열도 비움
    else:
        if snap["steps"]:
            ss.steps = snap["steps"]
        ss.current_action = f"[{snap['code']}] 오류"
        ss.last_error = snap["error"]
    scan_store.clear(ss.active_scan)
    ss.active_scan = None
    ss.running = False
    state_store.save(ss)   # 완료/오류 결과를 파일에 저장 → 새로고침해도 유지


def sync_chat():
    """백그라운드 채팅 잡이 끝났으면 응답을 대화에 반영한다(메인 스레드 전용)."""
    jid = ss.get("chat_active")
    if not jid:
        return
    j = _chat_jobs.get(jid)
    if j is None:
        ss.chat_active = None
        return
    if j.get("status") == "done":
        ss.messages.append({"role": "assistant",
                            "content": j.get("reply") or "(빈 응답)"})
        _chat_jobs.pop(jid, None)
        ss.chat_active = None


# 매 main run 마다 한 번 즉시 반영(상호작용·새로고침 시 바로 최신 상태로).
# 주기적 폴링은 아래 render_poller() 프래그먼트가 담당한다.
sync_active_scan()
sync_chat()


# ── API 키 · 모델 설정 ──────────────────────────────────────
def _render_model_panel(s=None, show_select=True):
    """모델·API 키 설정 패널(사용량은 _render_usage 로 분리).

    show_select=False 면 모델 '선택' 위젯은 그리지 않는다(선택은 채팅 입력창 아래
    _render_model_footer 가 담당 — 클로드식). 대신 현재 모델 .env 저장 버튼만 둔다.
    """
    s = s or config.get_settings()

    # 키가 이미 .env/환경에 있으면 입력창을 숨기고, 바꿀 때만 펼친다
    def _key_form():
        key_in = st.text_input("새 OpenRouter API 키", type="password",
                               placeholder="sk-or-...", key="key_input")
        persist_key = st.checkbox(".env 에 저장", key="persist_key")
        if st.button("키 적용", use_container_width=True) and key_in.strip():
            model_config.apply_runtime(api_key=key_in.strip())
            if persist_key:
                model_config.save_to_env(OPENROUTER_API_KEY=key_in.strip())
            st.rerun()

    if s.has_api_key:
        st.caption("OpenRouter 키: ● 설정됨 — 입력 불필요")
        with st.expander("키 변경"):
            _key_form()
    else:
        st.caption("OpenRouter 키: ✕ 없음 — 입력 필요")
        _key_form()

    st.divider()

    if st.button("OpenRouter 모델 목록 불러오기", use_container_width=True,
                 disabled=not s.has_api_key):
        try:
            with st.spinner("모델 목록 가져오는 중…"):
                ss.model_list = model_config.fetch_models(
                    s.openrouter_api_key, s.openrouter_base_url)
            st.success(f"{len(ss.model_list)}개 모델 로드")
        except Exception as e:
            st.error(f"실패: {type(e).__name__} — {e}")

    if show_select:
        opts = list(ss.model_list) if ss.model_list else list(model_config.CURATED)
        if s.llm_model not in opts:
            opts = [s.llm_model] + opts
        model_sel = st.selectbox("모델", opts, index=opts.index(s.llm_model))
        persist_model = st.checkbox(".env 에 모델 저장", key="persist_model")
        if model_sel != s.llm_model:
            model_config.apply_runtime(model=model_sel)
            if persist_model:
                model_config.save_to_env(LLM_MODEL=model_sel)
            st.rerun()
    else:
        # 모델 선택은 채팅 입력창 아래가 담당 → 여기선 현재 모델 .env 저장만.
        st.caption(f"현재 모델: `{s.llm_model}`")
        if st.button("현재 모델을 .env 에 저장", use_container_width=True):
            model_config.save_to_env(LLM_MODEL=s.llm_model)
            st.success("저장됨")


def _render_usage(s):
    """OpenRouter 키의 사용량·잔여 크레딧 패널."""
    st.caption("API 사용량 (OpenRouter)")
    if not s.has_api_key:
        st.caption("키가 없어 조회할 수 없습니다.")
        return
    if st.button("사용량 새로고침", use_container_width=True, key="refresh_usage"):
        try:
            with st.spinner("조회 중…"):
                ss.usage_info = model_config.fetch_usage(
                    s.openrouter_api_key, s.openrouter_base_url)
        except Exception as e:
            ss.usage_info = None
            st.error(f"조회 실패: {type(e).__name__} — {e}")

    info = ss.get("usage_info")
    if not info:
        st.markdown(theme.usage_donut(None, None, empty=True), unsafe_allow_html=True)
        st.caption("‘사용량 새로고침’을 눌러 현재 사용액·잔여 크레딧을 확인하세요.")
        return

    used = info.get("usage")
    limit = info.get("limit")
    remaining = info.get("limit_remaining")
    # 사용률 도넛(한도 있으면 비율 링+%, 무제한이면 사용액 폴백 — theme.usage_donut).
    st.markdown(theme.usage_donut(used, limit), unsafe_allow_html=True)
    if isinstance(used, (int, float)):
        st.caption(f"사용액: ${used:.4f}")
    if isinstance(remaining, (int, float)):
        st.caption(f"잔여 크레딧: ${remaining:.4f}")
    if isinstance(limit, (int, float)):
        st.caption(f"키 한도: ${limit:.2f}")
    else:
        st.caption("한도: 무제한(계정 잔액까지)")
    if info.get("is_free_tier"):
        st.caption("무료 등급 키입니다.")
    st.caption("※ 전체 내역은 openrouter.ai/activity 에서 확인하세요.")


# 진단 대상 프리셋 (사용자/관리자 사이트)
# TODO(범용화): 이 고정 IP 와 scan_prompt._AUTHORIZATION 의 'JM Collection' 문구는
#   '엔게이지먼트(진단 대상) 설정'이다. 저장 묶음(presets_store)으로 분리 중 —
#   저장한 묶음의 host 도 아래 _all_targets() 가 대상 선택지에 함께 올린다.
TARGETS = {"사용자 사이트": "54.116.236.139",
           "관리자 사이트": "3.37.85.177",
           "직접 입력": None}


def _all_targets() -> dict:
    """기본 대상 2개 + 저장한 설정 묶음의 host 를 합친 '대상 선택지' dict.

    순서: 기본 2개 → 저장 묶음 host → '직접 입력'(센티넬 None, 항상 맨 끝).
    """
    out = {"사용자 사이트": "54.116.236.139", "관리자 사이트": "3.37.85.177"}
    for p in presets_store.list_presets():
        h = (p.get("host") or "").strip()
        if h and h not in out.values():
            label = f"{p.get('name') or h} ({h})"
            out[label] = h
    out["직접 입력"] = None
    return out


def scan_options() -> dict:
    """현재 UI 설정을 에이전트 옵션 dict 로 만든다. 버튼·채팅 양쪽이 공유한다."""
    return {
        "intensity": ss.intensity,          # 낮음 | 중간 | 높음
        "scope_mode": ss.scope_mode,        # 전체 자동 순회 | 특정 구역 집중
        "scope_focus": ss.scope_focus,
        "block_destructive": ss.intensity != "높음",  # '높음'일 때만 파괴적 행위 허용
        "block_out_of_scope": ss.safe_scope,
        "login_id": ss.login_id, "login_pw": ss.login_pw, "login_url": ss.login_url,
        "crawled_urls": ss.crawled_urls,
        "chrome_mode": ss.chrome_mode,
        "attach_cdp": ss.attach_cdp,
        "use_burp": ss.use_burp,
        "burp_proxy": config.get_settings().burp_proxy,
    }


# ── 진단 실행 ────────────────────────────────────────────
def run_scan(code: str):
    """agent_runner 를 호출해 결과를 상태에 반영. 실제 진단은 agent_runner 책임."""
    ss.running = True
    outcome = agent_runner.start_scan(
        target=ss.host,
        item_code=code,
        max_rounds=ss.max_rounds,
        options=scan_options(),
    )
    ss.steps = outcome["steps"]
    ss.burp_count += outcome["burp_requests"]
    ss.current_action = outcome["action"]
    ss.results[code] = outcome["result"]
    ss.running = False
    state_store.save(ss)   # 결과 저장 → 새로고침해도 유지


def _begin_item_scan(code: str, goto_live: bool = False) -> bool:
    """항목 하나를 백그라운드 스캔으로 시작한다. 이미 진행 중이면 False.

    goto_live=True 면 라이브 화면을 볼 수 있게 '진단' 페이지로 전환한다
    (네비 위젯 key 'page_nav' 도 함께 맞춰 전환이 실제로 반영되게 한다).
    """
    if ss.active_scan:
        return False
    ss.selected = code
    sid = uuid.uuid4().hex
    scan_store.new_run(sid, code, ss.host)
    ss.active_scan = sid
    state_store.save(ss)   # 진행 중 id 저장 → 새로고침해도 이 진단에 다시 붙음
    threading.Thread(
        target=agent_runner.run_scan_live,
        args=(sid, ss.host, code, ss.max_rounds, scan_options()),
        daemon=True,
    ).start()
    if goto_live:
        # 위젯(page_nav)이 이미 생성된 뒤 여기서 바로 바꾸면 Streamlit 예외가 난다.
        # 다음 런 상단(위젯 생성 전)에서 적용하도록 예약한다.
        ss._pending_page = "진단"
    return True


def _delete_result(code: str) -> None:
    """특정 항목의 진단 결과를 지우고 파일에 반영한다."""
    ss.results.pop(code, None)
    state_store.save(ss)


def _clear_all_results() -> None:
    """모든 진단 기록을 지운다(파일까지 삭제)."""
    ss.results = {}
    ss.steps = []
    ss.burp_count = 0
    ss.current_action = "대기 중"
    ss.last_error = None
    state_store.clear()   # scan_history.json 삭제


def compute_grade(results: dict) -> str:
    """점검 결과로 종합 등급(A/B/C/–)을 산출한다.

    항목 중요도(상/중/하)를 카탈로그에서 읽어 취약의 심각도로 등급을 정한다:
      · 상 취약 1건 이상            → C
      · 중 취약(상 없음)           → B
      · 하 취약 또는 추가확인만     → B
      · 전부 양호                  → A
      · 점검 전                    → –
    ※ 팀 공식 등급표가 있으면 이 로직을 교체. (지금은 기본 가중 규칙)
    """
    if not results:
        return "–"
    sev = {c: CODES.get(c, {}).get("severity", "상") for c in results}
    vuln = [c for c, r in results.items() if r["verdict"] == "취약"]
    review = [c for c, r in results.items() if r["verdict"] == "추가확인"]
    if any(sev.get(c) in ("상", "") for c in vuln):
        return "C"
    if any(sev.get(c) == "중" for c in vuln):
        return "B"
    if vuln or review:
        return "B"
    return "A"


def status_summary() -> dict:
    vuln = [c for c, r in ss.results.items() if r["verdict"] == "취약"]
    return {
        "host": ss.host,
        "env": ss.env,
        "selected": ss.selected,
        "done": len(ss.results),
        "total": len(ITEMS),
        "vulnerable": vuln,
        "results": {c: r["verdict"] for c, r in ss.results.items()},
        "not_scanned": [it["code"] for it in ITEMS if it["code"] not in ss.results],
    }


# ── LLM 채팅이 호출하는 도구들 ────────────────────────────
def tool_start_scan(codes: list | None = None, intensity: str | None = None,
                    scope_mode: str | None = None, scope_focus: str | None = None,
                    host: str | None = None, env: str | None = None) -> dict:
    """채팅이 항목(들)을 '실제로 진단 시작'한다. 백그라운드로 돌고 라이브 화면에 보인다.

    현재 '진단 설정' 패널 값(ss.*)을 그대로 쓰되, 프롬프트에서 넘어온 옵션
    (강도·범위·대상·환경)이 있으면 그것만 덮어쓴다 — 설정 + 프롬프트 옵션이 한 번에 반영.
    여러 항목이면 첫 항목을 시작하고 나머지는 대기열(ss.scan_queue)에 순차 실행.
    """
    if ss.active_scan:
        return {"error": "이미 진단이 진행 중입니다 — 끝난 뒤 다시 요청하세요.",
                "running": ss.current_action}
    # 프롬프트로 들어온 추가 옵션만 현재 설정 위에 덮어쓴다(나머지는 패널 설정 유지)
    if intensity in ("낮음", "중간", "높음"):
        ss.intensity = intensity
    if scope_mode in ("전체 자동 순회", "특정 구역 집중"):
        ss.scope_mode = scope_mode
    if scope_focus is not None:
        ss.scope_focus = scope_focus.strip()
        if ss.scope_focus:
            ss.scope_mode = "특정 구역 집중"
    if host:
        ss.host = host.strip()
    if env in ("조치 전", "조치 후"):
        ss.env = env
    if not codes:                 # 항목 미지정 → 제어판에서 선택된 항목 사용
        codes = ([it["code"] for it in ITEMS] if ss.selected == _ALL_CODE
                 else [ss.selected])
    valid, unknown = [], []
    for raw in codes:
        code = str(raw).strip().upper()
        if code in CODES:
            if CODES[code]["code"] not in valid:
                valid.append(CODES[code]["code"])
        else:
            unknown.append(raw)
    if not valid:
        return {"error": "점검할 항목을 찾지 못했습니다.", "unknown_codes": unknown}
    first, rest = valid[0], valid[1:]
    ss.scan_queue = rest                     # 나머지는 대기열 → 완료 시 자동 연쇄
    _begin_item_scan(first, goto_live=True)   # 백그라운드 시작 + 라이브 화면 전환
    return {"started": first, "queued": rest, "unknown_codes": unknown,
            "demo": agent_runner.DEMO,
            "note": "백그라운드로 진단을 시작했습니다. 라이브 화면에서 진행이 보이고, "
                    "여러 항목이면 하나씩 순차로 돕니다. 결과는 끝난 뒤 '결과' 페이지 또는 "
                    "'○○ 결과 알려줘'로 확인하세요."}


def tool_select_item(code: str) -> dict:
    c = str(code).strip().upper()
    if c not in CODES:
        return {"error": f"없는 항목 코드: {code}"}
    ss.selected = CODES[c]["code"]
    return {"selected": ss.selected, "name": CODES[c]["name"]}


def tool_set_target(host: str | None = None, env: str | None = None) -> dict:
    if host:
        ss.host = host.strip()
    if env in ("조치 전", "조치 후"):
        ss.env = env
    return {"host": ss.host, "env": ss.env}


def tool_explain_result(code: str) -> dict:
    """저장된 진단 결과(판단·근거·조치)를 돌려준다. 채팅이 근거를 요약·설명하는 근거 자료."""
    c = str(code).strip().upper()
    if c not in CODES:
        return {"error": f"없는 항목 코드: {code}"}
    ss.selected = CODES[c]["code"]
    r = ss.results.get(c)
    if not r:
        return {"scanned": False, "code": c, "name": CODES[c]["name"],
                "note": "아직 점검되지 않음 — '진단 설정' 탭에서 먼저 점검 필요"}
    return {"scanned": True, "demo": agent_runner.DEMO, "code": c,
            "name": CODES[c]["name"], "verdict": r["verdict"],
            "confidence": r.get("confidence", ""),
            "endpoint": r["endpoint"], "param": r.get("param", ""),
            "payload": r.get("payload", ""), "evidence": r["evidence"],
            "remediation": r["remediation"]}


def tool_run_task(task: str) -> dict:
    """자유 지시를 브라우저 에이전트로 백그라운드 실행(라이브 뷰 표시)."""
    if ss.active_scan:
        return {"error": "이미 다른 작업이 진행 중 — 끝난 뒤 다시"}
    sid = uuid.uuid4().hex
    scan_store.new_run(sid, "작업", ss.host)
    ss.active_scan = sid
    state_store.save(ss)   # 진행 중 id 저장 → 새로고침해도 이 작업에 다시 붙음
    threading.Thread(
        target=agent_runner.run_scan_live,
        args=(sid, ss.host, "", ss.max_rounds,
              {**scan_options(), "free_task": task}),
        daemon=True,
    ).start()
    ss._pending_page = "진단"
    return {"started": True, "task": task, "note": "라이브 뷰에서 진행 화면 확인"}


def _session_results_data() -> dict:
    """이번 세션의 진단 결과를 report_fill 이 쓰는 {target,env,results[...]} 형태로."""
    return {"target": ss.host, "env": ss.env, "results": _result_rows()}


def _pick_upload(exts: tuple[str, ...], hint: str | None, prefer: list[str]) -> str | None:
    """prefer(이번 턴 첨부) → 전체 uploads 최신순에서 확장자(+이름 힌트) 맞는 파일 경로를 고른다."""
    pools = [prefer or [], file_store.uploads_paths()]
    for pool in pools:
        if hint:
            for p in pool:
                b = os.path.basename(p).lower()
                if b.endswith(exts) and hint.lower() in b:
                    return p
        for p in pool:
            if os.path.basename(p).lower().endswith(exts):
                return p
    return None


def tool_fill_report(results_file: str | None = None,
                     template_file: str | None = None) -> dict:
    """첨부된 빈 워드 양식(.docx)을 결과(json/csv 또는 세션 결과)로 채워 생성 파일로 저장."""
    prefer = list(ss.get("last_upload_paths") or [])
    tpl = _pick_upload((".docx",), template_file, prefer)
    if not tpl:
        return {"error": "채울 워드 양식(.docx)이 첨부되지 않았습니다. 빈 양식 문서를 첨부해 주세요."}
    res = _pick_upload((".json", ".csv"), results_file, prefer)
    try:
        if res:
            data = report_fill.load_results(res)
            src = os.path.basename(res)
        elif ss.results:
            data = _session_results_data()
            src = "이번 세션 진단 결과"
        else:
            return {"error": "결과 데이터가 없습니다. 결과 json/csv 를 첨부하거나 먼저 진단하세요."}
        items = report_fill.detail_items(data)
        if not items:
            return {"error": "취약/추가확인 항목이 없어 채울 내용이 없습니다.", "source": src}
        out = file_store.export_path("보고서_" + os.path.basename(tpl))
        info = report_fill.build_report(tpl, data, out)
    except Exception as e:
        return {"error": f"보고서 생성 실패: {type(e).__name__} — {e}"}
    return {"ok": True, "source": src, "template": os.path.basename(tpl),
            "saved": os.path.basename(out), "target": info.get("target"),
            "env": info.get("env"), "filled_items": info.get("items"),
            "summary_filled": info.get("summary_filled"),
            "detail_filled": info.get("detail_filled"),
            "note": "'파일 → 생성 파일'에서 내려받을 수 있습니다. "
                    "상세결과는 실제 취약·추가확인 항목 기준으로 채웠습니다."}


CHAT_HANDLERS = {
    "start_scan": tool_start_scan,     # 항목 진단 시작(백그라운드·대기열)
    "run_task": tool_run_task,         # 자유 지시(프롬프트 기반 진단)
    "fill_report": tool_fill_report,   # 빈 워드 양식 → 결과로 채움
    "explain_result": tool_explain_result,
    "select_item": tool_select_item,
    "get_status": status_summary,
    "set_target": tool_set_target,
}


def current_settings() -> dict:
    """제어판 설정을 채팅 LLM 에 넘길 컨텍스트로 묶는다."""
    return {"host": ss.host, "intensity": ss.intensity,
            "scope_mode": ss.scope_mode, "scope_focus": ss.scope_focus,
            "selected": ss.selected}


def handle_chat(text: str, history: list, images: list | None = None,
                stop_check=None, attachments: list | None = None) -> str:
    if chat_agent.is_available():
        try:
            return chat_agent.chat(text, history, ITEMS, CHAT_HANDLERS,
                                   settings=current_settings(), images=images,
                                   stop_check=stop_check, attachments=attachments)
        except Exception as e:                  # 어떤 경우에도 답이 뜨게(조용한 실패 금지)
            return f"처리 중 오류: `{type(e).__name__}` — {e}"
    # 키가 없으면 예전 규칙 기반 명령으로 대체
    return handle_command(text) + (
        "\n\n_LLM 대화를 쓰려면 `.env` 에 `OPENROUTER_API_KEY` 를 넣고 재시작해._")


def handle_command(text: str) -> str:
    """API 키가 없을 때 쓰는 규칙 기반 대체 명령."""
    t = text.strip()
    tokens = t.replace(",", " ").split()
    found = next((tok.upper() for tok in tokens if tok.upper() in CODES), None)

    if t in ("상태", "status"):
        done = len(ss.results)
        vuln = sum(1 for r in ss.results.values() if r["verdict"] == "취약")
        return f"진행 {done}/{len(ITEMS)} · 취약 {vuln}건 · 대상 {ss.host} ({ss.env})"
    if found and any(w in tokens for w in GO_WORDS):
        ss.selected = found
        run_scan(found)
        r = ss.results[found]
        return f"[{found}] {CODES[found]['name']} 점검 완료 — 판단: **{r['verdict']}** (데모)"
    if found:
        ss.selected = found
        return f"[{found}] {CODES[found]['name']} 선택됨. 'ㄱ' 또는 '점검'을 붙이면 시작해."
    return ("명령을 못 알아들었어. 예) `SI ㄱ` SQL 인젝션 점검 시작 · "
            "`FD` 항목 선택 · `상태` 진행 현황")


# ── 사이트 크롤(브라우저·Burp 탭에서 사용) ──────────────────
def render_crawl():
    """사이트 크롤(URL 수집) 패널.

    URL 을 미리 모아 에이전트가 그 페이지들을 우선 점검한다.
    로그인 계정이 있으면 로그인한 상태로 크롤(로그인 뒤 페이지까지).
    """
    _has_login = bool(ss.login_id and ss.login_pw)
    _crawl_label = "사이트 크롤 (로그인 후)" if _has_login else "사이트 크롤 (URL 수집)"
    if st.button(_crawl_label, use_container_width=True):
        proxy = config.get_settings().burp_proxy if ss.use_burp else None
        login = ({"id": ss.login_id, "pw": ss.login_pw, "url": ss.login_url}
                 if _has_login else None)
        rep: dict = {}
        with st.spinner("크롤 중…"):
            ss.crawled_urls = crawler.crawl(f"http://{ss.host}/", max_pages=40,
                                            proxy=proxy, login=login, report=rep)
        st.success(f"{len(ss.crawled_urls)}개 페이지 수집"
                   + (" (로그인 세션)" if _has_login else ""))
        if rep.get("attempted"):
            if rep.get("likely_success"):
                st.caption(f"로그인 성공 추정 — 랜딩: {rep.get('landing')}")
            else:
                st.warning(f"로그인 실패/미확인 — 랜딩: {rep.get('landing')}\n\n"
                           f"({rep.get('note')}) 계정/로그인 URL을 확인하세요. "
                           f"메뉴가 JS로 그려지면 수집이 적을 수 있습니다.")
    if ss.crawled_urls:
        with st.expander(f"수집 페이지 {len(ss.crawled_urls)}개"):
            st.caption("  \n".join(ss.crawled_urls[:60]))
        if st.button("수집 목록 비우기", use_container_width=True):
            ss.crawled_urls = []
            st.rerun()


# ── 사이드바 ──────────────────────────────────────────────
def _go_page():
    """사이드바 네비 콜백 — 위젯값(page_nav)을 ss.page 로 반영.

    (key + on_change 로 단일화해야 default 와 외부 상태가 어긋나 전환이 튕기지 않는다.
     선택이 해제되면 현재 페이지를 유지한다.)
    """
    if ss.page_nav:
        ss.page = ss.page_nav
    else:
        ss.page_nav = ss.page


def _usage_short() -> str:
    """사이드바 맨 아래 한 줄용 사용량 요약 — 한도 있으면 %, 없으면 사용액, 미조회면 '미조회'."""
    info = ss.get("usage_info")
    if info:
        used, limit = info.get("usage"), info.get("limit")
        if isinstance(limit, (int, float)) and limit > 0 and isinstance(used, (int, float)):
            return f"{used / limit * 100:.0f}%"
        if isinstance(used, (int, float)):
            return f"${used:.2f}"
    return "미조회"


def render_sidebar():
    """좌측 사이드바: 페이지 네비(진단/결과/파일) + 맨 아래 모델·사용량 한 줄."""
    if "page_nav" not in ss:
        ss.page_nav = ss.page
    with st.sidebar:
        st.markdown(
            f"<div style='font-size:15px; font-weight:600; color:{theme.INK};"
            f" margin:4px 0 10px;'>WAPT Console</div>", unsafe_allow_html=True)
        st.radio("페이지", ["진단", "결과", "파일"], key="page_nav",
                 on_change=_go_page, label_visibility="collapsed")
        # 맨 아래로 밀어내는 여백(사이드바 상·하 분리)
        st.markdown("<div style='height:40vh;'></div>", unsafe_allow_html=True)
        st.markdown(f"<hr style='border:none; border-top:1px solid {theme.BORDER};"
                    f" margin:8px 0;'>", unsafe_allow_html=True)
        _mshort = config.get_settings().llm_model.split("/")[-1]
        st.markdown(
            f"<div style='font-size:11px; color:{theme.MUTE}; line-height:1.7;'>"
            f"<div>모델 · <span style='color:{theme.INK};'>{_mshort}</span></div>"
            f"<div>사용량 · <span style='color:{theme.INK};'>{_usage_short()}</span></div>"
            f"</div>", unsafe_allow_html=True)


def _start_scan_from_compose():
    """'진단 시작'. '전체 항목' 선택 시 21개를 순차 큐로 돌린다."""
    if ss.selected == _ALL_CODE:
        codes = [it["code"] for it in ITEMS]
        ss.scan_queue = codes[1:]            # 나머지는 큐 → 완료 시 자동 연쇄
        _begin_item_scan(codes[0], goto_live=True)
        return
    sid = uuid.uuid4().hex
    scan_store.new_run(sid, ss.selected, ss.host)
    ss.active_scan = sid
    state_store.save(ss)
    threading.Thread(
        target=agent_runner.run_scan_live,
        args=(sid, ss.host, ss.selected, ss.max_rounds, scan_options()),
        daemon=True,
    ).start()


def _hr(margin="8px 0"):
    st.markdown(f"<hr style='border:none;border-top:1px solid {theme.BORDER};"
                f"margin:{margin};'>", unsafe_allow_html=True)


# ── 깜빡임 제거: 폴링 프래그먼트 ────────────────────────────
def _tick() -> None:
    """프래그먼트가 주기적으로 부르는 폴링 코어(= 예전 time.sleep+rerun 대체).

    진행 중인 진단·채팅 상태를 store 에서 읽어 ss 에 반영하고, '화면 전체를 다시
    그려야 하는 변화'가 생기면 전체 rerun(scope="app") 을 건다 — 영상 iframe·입력창처럼
    프래그먼트 '밖'(main run)에 그린 것들을 그때만 다시 그리기 위해서다.
    할 일이 없으면(진단·채팅 둘 다 없음) 즉시 반환해 가볍게 끝낸다.
    """
    if not ss.active_scan and not ss.get("chat_active"):
        return
    prev_ws = ss.live_cdp_ws
    prev_active = bool(ss.active_scan)
    prev_chat = bool(ss.get("chat_active"))
    if ss.active_scan:
        sync_active_scan()
    if ss.get("chat_active"):
        sync_chat()
    scan_ended = prev_active and not ss.active_scan
    # 대기열 자동 이어가기 — 진단이 '지금 막' 끝났고 다음 항목이 있으면 바로 시작.
    if scan_ended and ss.get("scan_queue"):
        _begin_item_scan(ss.scan_queue.pop(0))
    big = (ss.live_cdp_ws != prev_ws            # 영상 주소가 새로 생김/바뀜
           or scan_ended                         # 진단 끝/중지/오류
           or (prev_chat and not ss.get("chat_active")))  # 채팅 응답 도착
    if big:
        st.rerun(scope="app")


def _poller():
    """숨은 하트비트 프래그먼트 본체 — 상태만 폴링하고 아무것도 그리지 않는다."""
    _tick()


def render_poller():
    """페이지와 무관하게 '진단·채팅이 도는 동안'만 상태를 폴링하는 숨은 프래그먼트.

    진단이 다른 페이지(결과·파일)에서도 진행·완료되고 대기열이 이어지게 한다.
    활동이 없으면 run_every=None 이라 아예 돌지 않는다(유휴 시 부하 0).
    """
    every = 1.0 if (ss.active_scan or ss.get("chat_active")) else None
    st.fragment(_poller, run_every=every, key="wapt_poller")()


# ── 진단 페이지: 탭 내용들 ─────────────────────────────────
def _render_settings_tab():
    """진단 설정 — 대상·환경·항목·범위·강도·상한·로그인(예전 칩 팝오버+고급 패널을 한곳에)."""
    tgts = _all_targets()
    tnames = list(tgts)
    cur_t = next((n for n, h in tgts.items() if h == ss.host), "직접 입력")
    tsel = st.radio("대상", tnames, index=tnames.index(cur_t), horizontal=True)
    ss.host = (st.text_input("호스트 직접 입력", ss.host)
               if tgts[tsel] is None else tgts[tsel])

    ss.env = st.radio("대상 환경", ["조치 전", "조치 후"],
                      index=0 if ss.env == "조치 전" else 1, horizontal=True)

    _hr()
    labels = [f"{it['code']} · {it['name']}" for it in ITEMS] + [_ALL_LABEL]
    if ss.selected == _ALL_CODE:
        idx = len(labels) - 1
    else:
        idx = next((i for i, it in enumerate(ITEMS) if it["code"] == ss.selected), 0)
    choice = st.selectbox("진단 항목", labels, index=idx)
    ss.selected = (_ALL_CODE if choice == _ALL_LABEL
                   else ITEMS[labels.index(choice)]["code"])
    if ss.selected == _ALL_CODE:
        st.caption(f"전체 {len(ITEMS)}개를 하나씩 순차 진단합니다 · 항목당 max rounds "
                   f"{ss.max_rounds} · 소요가 길어 자리를 비우지 않을 때 권장")

    _hr()
    modes = ["전체 자동 순회", "특정 구역 집중"]
    ss.scope_mode = st.radio("순회 범위", modes, index=modes.index(ss.scope_mode),
                             horizontal=True)
    ss.scope_focus = (st.text_input("집중 구역", ss.scope_focus,
                                    placeholder="예: 로그인/검색 페이지 위주")
                      if ss.scope_mode == "특정 구역 집중" else "")

    _hr()
    lvls = ["낮음", "중간", "높음"]
    v = st.segmented_control("강도", lvls, default=ss.intensity)
    ss.intensity = v or ss.intensity
    st.caption("낮음=안전(비파괴) · 중간=표준 · 높음=공세적(‘높음’일 때만 파괴적 행위 허용)")

    ss.max_rounds = st.slider("max rounds (항목당 스텝 상한)", 5, 1000, ss.max_rounds, step=5)
    ss.safe_scope = st.checkbox("범위 밖 호스트 차단", ss.safe_scope)

    _hr()
    with st.expander("로그인 계정 " + ("설정됨" if ss.login_id else "(선택)")):
        ss.login_id = st.text_input("아이디", ss.login_id)
        ss.login_pw = st.text_input("비밀번호", ss.login_pw, type="password")
        ss.login_url = st.text_input("로그인 URL (비우면 자동 탐색)", ss.login_url,
                                     placeholder="예: /loginForm.do")
        st.caption("계정은 세션에만 보관(저장 안 함). 비밀번호는 설정 묶음에도 저장되지 "
                   "않습니다. 입력값은 LLM 에 전달됩니다.")


def _render_browser_burp_tab():
    """브라우저·Burp — Burp 경유 토글 + 현재 프록시 주소 + 사이트 크롤."""
    ss.use_burp = st.toggle("Burp 프록시 경유", ss.use_burp,
                            help="켜면 진단 트래픽이 Burp 를 거칩니다(캡처·증적용).")
    st.caption(f"현재 Burp 프록시 주소: `{config.get_settings().burp_proxy}` · "
               "Burp 를 먼저 띄워 두세요(기본 127.0.0.1:8080).")
    _hr("12px 0")
    st.markdown(theme.panel_label("사이트 크롤"), unsafe_allow_html=True)
    st.caption("점검 전 URL 을 미리 모아 두면 에이전트가 그 페이지들을 우선 점검합니다. "
               "로그인 계정이 있으면 로그인 세션으로 크롤합니다.")
    render_crawl()


def _render_model_footer():
    """채팅 입력창 바로 아래 모델 선택(클로드식) — 작은 selectbox + ⚙ 팝오버.

    ⚙ 팝오버 안에 키 설정·모델 목록 불러오기·현재 모델 .env 저장·사용량을 모은다
    (예전 '모델·API' 탭 내용). 긴 버튼들이 좁은 팝오버 안으로 들어가 가로로 안 길어진다.
    """
    s = config.get_settings()
    opts = list(ss.model_list) if ss.model_list else list(model_config.CURATED)
    if s.llm_model not in opts:
        opts = [s.llm_model] + opts
    c1, c2 = st.columns([6, 1], gap="small")
    sel = c1.selectbox("모델", opts, index=opts.index(s.llm_model),
                       label_visibility="collapsed", key="model_footer_sel")
    if sel != s.llm_model:
        model_config.apply_runtime(model=sel)
        st.rerun()
    with c2.popover("⚙", use_container_width=True, help="API 키 · 모델 목록 · 사용량"):
        with st.container(height=360):
            _render_model_panel(s, show_select=False)
            _hr("10px 0")
            _render_usage(s)


def _preset_summary(p: dict) -> str:
    """저장 묶음 한 줄 요약."""
    item = "전체" if p.get("selected") == _ALL_CODE else (p.get("selected") or "?")
    bits = [p.get("host", "?"), p.get("env", ""), item, p.get("intensity", ""),
            "Burp " + ("켜짐" if p.get("use_burp") else "꺼짐")]
    if p.get("login_id"):
        bits.append(f"계정 {p['login_id']}")
    return " · ".join(b for b in bits if b)


def _render_presets_tab():
    """설정 저장/불러오기 — 현재 '진단 설정'을 이름 붙여 저장·불러오기·삭제·파일 교환."""
    st.caption("자주 쓰는 ‘진단 설정’ 한 벌을 이름 붙여 저장하고, 골라서 불러옵니다. "
               "비밀번호는 저장되지 않습니다.")

    c1, c2 = st.columns([3, 1])
    nm = c1.text_input("묶음 이름", key="preset_name",
                       placeholder="예: 사용자사이트-중간-로그인")
    if c2.button("현재 설정 저장", use_container_width=True, type="primary"):
        if nm.strip():
            presets_store.save(nm.strip(), presets_store.collect(ss))
            st.success(f"‘{nm.strip()}’ 저장됨")
            st.rerun()
        else:
            st.warning("묶음 이름을 입력하세요.")

    _hr("12px 0")
    items = presets_store.list_presets()
    if not items:
        st.caption("저장된 설정 묶음이 없습니다. 위에서 현재 설정을 저장해 보세요.")
    else:
        names = [p["name"] for p in items]
        sel = st.selectbox("저장된 묶음", names, key="preset_select")
        p = next((x for x in items if x["name"] == sel), None)
        if p:
            st.caption(_preset_summary(p))
            b1, b2, b3 = st.columns(3)
            if b1.button("불러오기", type="primary", use_container_width=True):
                presets_store.apply_to(ss, p)
                st.success(f"‘{sel}’ 설정을 불러왔습니다.")
                st.rerun()
            b2.download_button("JSON 내려받기", data=presets_store.to_bytes(p),
                               file_name=f"preset_{presets_store._safe_name(sel)}.json",
                               mime="application/json", use_container_width=True)
            with b3.popover("삭제", use_container_width=True):
                st.caption(f"‘{sel}’ 묶음을 삭제합니다.")
                if st.button("삭제 확정", type="primary", key="del_preset",
                             use_container_width=True):
                    presets_store.delete(sel)
                    st.rerun()

    _hr("12px 0")
    up = st.file_uploader("설정 묶음 JSON 올리기", type=["json"], key="preset_upload")
    if up is not None:
        d = presets_store.from_bytes(up.getvalue())
        if not d:
            st.error("JSON 형식이 올바르지 않습니다.")
        else:
            st.caption(f"‘{d['name']}’ — {_preset_summary(d)}")
            if st.button(f"‘{d['name']}’ 저장", key="save_uploaded_preset"):
                presets_store.save(d["name"], d)
                st.success("저장됨")
                st.rerun()


# ── 실행 탭: 라이브 영상 / 로그 / 발견 / 채팅 ──────────────
# 실시간 영상: 브라우저가 크롬 CDP ws 에 직접 붙어 Page.startScreencast 로 프레임을 받는다.
# screencast 는 컴포지터가 이미 만든 프레임을 넘겨받는 방식이라 창을 강제로 다시 그리지
# 않는다(= 헤드풀 창이 깜빡이지 않음). 단 '보이는(앞) 탭'만 프레임을 내므로, 에이전트가
# 작업하는 host 탭을 bringToFront 로 한 번 앞에 세운 뒤 그 탭을 screencast 한다
# (앞으로 세우는 건 '대상 탭이 바뀔 때만' 1회 → 포커스 뺏는 루프가 아니라 안정적).
_VIDEO_TMPL = """<!doctype html><html><head><meta charset="utf-8">
<style>html,body{margin:0;height:100%;background:#000;font:11px -apple-system,sans-serif}
#v{width:100%;height:100%;object-fit:contain;background:#000;display:block}
#s{position:absolute;left:8px;bottom:5px;color:#9a8f80;pointer-events:none}</style>
</head><body>
<img id="v"/><div id="s">영상 연결 중…</div>
<script>
(function(){
  var WS="__WS__", HOST="__HOST__";
  var img=document.getElementById('v'), st=document.getElementById('s');
  var ws, idc=0, urls={}, cur=null;
  function send(sess,method,params){var id=++idc;var m={id:id,method:method,params:params||{}};
    if(sess)m.sessionId=sess; ws.send(JSON.stringify(m)); return id;}
  function preferred(){var k=Object.keys(urls);
    for(var i=k.length-1;i>=0;i--){if(HOST&&(urls[k[i]]||'').indexOf(HOST)>=0)return k[i];}
    for(var j=k.length-1;j>=0;j--){if((urls[k[j]]||'').indexOf('http')===0)return k[j];}
    return k.length?k[k.length-1]:null;}
  function retarget(){ if(!ws||ws.readyState!==1)return; var sid=preferred();
    if(sid===cur)return;                              // 대상 탭 안 바뀌면 아무것도 안 함
    if(cur){try{send(cur,'Page.stopScreencast',{});}catch(e){}}
    cur=sid;
    if(cur){ send(cur,'Page.bringToFront',{});        // 그 탭을 앞으로(실제 창에도 보이게) — 1회
      send(cur,'Page.startScreencast',
           {format:'jpeg',quality:55,everyNthFrame:1,maxWidth:1280,maxHeight:720}); }
  }
  function start(){
    ws=new WebSocket(WS);
    ws.onopen=function(){ st.textContent='연결됨 — 화면 수신 중…';
      send(null,'Target.setAutoAttach',{autoAttach:true,waitForDebuggerOnStart:false,flatten:true}); };
    ws.onmessage=function(e){ var m;try{m=JSON.parse(e.data);}catch(x){return;}
      if(m.method==='Target.attachedToTarget'){ var ti=m.params.targetInfo,sid=m.params.sessionId;
        if(ti.type==='page'){urls[sid]=ti.url||''; send(sid,'Page.enable'); retarget();} }
      else if(m.method==='Target.detachedFromTarget'){ var d=m.params.sessionId;
        delete urls[d]; if(d===cur)cur=null; retarget(); }
      else if(m.method==='Page.frameNavigated'){ var f=m.params.frame;
        if(f&&!f.parentId&&m.sessionId){urls[m.sessionId]=f.url; retarget();} }
      else if(m.method==='Page.screencastFrame'){
        // 반드시 ack 해야 다음 프레임이 온다(backpressure 제어)
        send(m.sessionId,'Page.screencastFrameAck',{sessionId:m.params.sessionId});
        if(m.sessionId===cur && m.params && m.params.data){
          img.src='data:image/jpeg;base64,'+m.params.data; st.textContent='실시간 영상'; }
      }
    };
    ws.onclose=function(){ st.textContent='재연결 중…'; cur=null; setTimeout(start,1000); };
    ws.onerror=function(){ try{ws.close();}catch(e){} };
  }
  start();
})();
</script></body></html>"""

# 라이브 뷰 표시 박스 — 16:9 고정(폭 가변 대신 합리적 상한으로 clamp).
_LIVE_W, _LIVE_H = 818, 460   # 818/460 ≈ 1.778 (16:9)


def _render_browser():
    """실행 탭 '브라우저' 하위 탭 — 실시간 영상/스크린샷/대기 화면.

    ★ 자동 갱신 프래그먼트 '밖'(main run)에서만 그린다. 1~3초마다 iframe 을 다시
    그리면 WebSocket 이 끊겼다 붙으며 영상이 깜빡이므로, live_cdp_ws 가 바뀔 때
    (= _tick 이 전체 rerun 을 걸 때)만 다시 그려진다.
    """
    if ss.active_scan and ss.live_cdp_ws:
        html = _VIDEO_TMPL.replace("__WS__", ss.live_cdp_ws).replace("__HOST__", ss.host)
        src = "data:text/html;base64," + base64.b64encode(html.encode()).decode()
        st.iframe(src, width=_LIVE_W, height=_LIVE_H)
    elif ss.live_shot:
        st.markdown(
            f"<div style='border:1px solid {theme.BORDER}; border-radius:10px;"
            f" background:#000; width:{_LIVE_W}px; height:{_LIVE_H}px; max-width:100%;"
            f" margin:0 auto; overflow:hidden; display:flex; align-items:center;"
            f" justify-content:center;'>"
            f"<img src='{ss.live_shot}' style='width:100%; height:100%;"
            f" object-fit:contain;'/></div>", unsafe_allow_html=True)
    else:
        st.markdown(
            f"<div style='border:1px solid {theme.BORDER}; border-radius:10px;"
            f" background:{theme.CREAM}; width:{_LIVE_W}px; height:{_LIVE_H}px;"
            f" max-width:100%; margin:0 auto; overflow:hidden; display:flex;"
            f" flex-direction:column; align-items:center; justify-content:center;"
            f" gap:6px; color:{theme.MUTE};'>"
            f"<div style='font-size:12px;'>브라우저 대기 중</div></div>",
            unsafe_allow_html=True)


# 판정별 아이콘
_VERDICT_ICON = {"취약": "🔴", "양호": "🟢", "추가확인": "🟡"}


def _log_frag():
    """진행 로그(프래그먼트) — theme.step_log 를 탭 안에 바로 표시."""
    if ss.steps:
        st.markdown(theme.step_log(ss.steps), unsafe_allow_html=True)
    else:
        st.caption("아직 진행 로그가 없어요. 진단을 시작하면 단계가 여기에 쌓입니다.")


def _findings_frag():
    """발견 사항(프래그먼트) — 취약·추가확인만 verdict_card 로(취약 먼저)."""
    name_of = {it["code"]: it["name"] for it in ITEMS}
    rows = [(c, r) for c, r in ss.results.items()
            if r.get("verdict") in ("취약", "추가확인")]
    if not rows:
        st.caption("아직 발견한 취약점이 없어요.")
        return
    order = {"취약": 0, "추가확인": 1}
    rows.sort(key=lambda cr: order.get(cr[1].get("verdict"), 2))
    for code, r in rows:
        st.markdown(theme.verdict_card(code, name_of.get(code, code), r),
                    unsafe_allow_html=True)
        st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)


def _steps_json() -> bytes:
    """진행 로그(ss.steps)를 JSON 바이트로 직렬화한다(내려받기용)."""
    payload = {"target": f"http://{ss.host}/",
               "exported_at": datetime.now().isoformat(timespec="seconds"),
               "steps": [list(s) for s in ss.steps]}
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


def _latest_gif_path():
    """결과에 녹화 GIF(gif_path)가 있고 파일이 실제로 있으면 경로를 돌려준다(없으면 None).

    agent_runner 가 아직 GIF 를 안 만들므로 지금은 None — 버튼 자리만 비활성으로 둔다.
    """
    for r in ss.results.values():
        p = r.get("gif_path")
        if p and os.path.exists(p):
            return p
    return None


def _render_live_common():
    """브라우저·로그·발견 하위 탭 아래 공통 줄 — 진행 JSON / 녹화 GIF / Burp 요청 수."""
    st.markdown("<div style='height:6px;'></div>", unsafe_allow_html=True)
    _stamp = datetime.now().strftime("%Y%m%d_%H%M")
    c1, c2, c3 = st.columns([1.3, 1.3, 1])
    c1.download_button("⬇ 진행 기록 JSON", data=_steps_json(),
                       file_name=f"wapt_steps_{_stamp}.json", mime="application/json",
                       use_container_width=True, disabled=not ss.steps)
    gif = _latest_gif_path()
    if gif:
        with open(gif, "rb") as f:
            c2.download_button("⬇ 녹화 GIF", data=f.read(),
                               file_name=os.path.basename(gif), mime="image/gif",
                               use_container_width=True)
    else:
        c2.button("⬇ 녹화 GIF", use_container_width=True, disabled=True,
                  help="녹화 GIF 는 아직 생성되지 않습니다(agent_runner 에서 켜면 표시).")
    c3.markdown(
        f"<div style='text-align:right; font-size:11px; color:{theme.MUTE};"
        f" padding-top:9px;'>Burp 요청 "
        f"<span style='font-family:monospace; color:{theme.INK};'>{ss.burp_count}</span>"
        f"</div>", unsafe_allow_html=True)


def _scan_state() -> str:
    """현재 진단 상태 한 단어(대기/진단 중/중지 중/중지됨/오류/완료)."""
    if ss.last_error and not ss.active_scan:
        return "오류"
    if ss.active_scan:
        return "중지 중" if "중지" in (ss.current_action or "") else "진단 중"
    if "중지됨" in (ss.current_action or ""):
        return "중지됨"
    if ss.results:
        return "완료"
    return "대기"


_STATE_COLOR = {"진단 중": "#C8822E", "완료": "#6E7A4F", "오류": "#A8513C",
                "중지 중": "#7A7066", "중지됨": "#7A7066", "대기": "#8C7F6E"}


def _status_fragment():
    """상태 줄(프래그먼트) — 상태·진행·취약 + 설정 요약 + 중지/지우기/진단 시작 버튼.

    설정은 다른 탭에 있어 실행 중 안 보이므로, 대상·항목·강도·Burp 요약을 여기 꼭 둔다.
    """
    state = _scan_state()
    col = _STATE_COLOR.get(state, theme.MUTE)
    done = len(ss.results)
    vuln = sum(1 for r in ss.results.values() if r.get("verdict") == "취약")
    action = ss.current_action or "대기 중"

    tgts = _all_targets()
    cur_t = next((n for n, h in tgts.items() if h == ss.host), "직접 입력")
    cur_t = cur_t.split(" (")[0]
    item = "전체 항목" if ss.selected == _ALL_CODE else ss.selected
    summary = (f"{cur_t} · {item} · {ss.intensity} · "
               f"Burp {'켜짐' if ss.use_burp else '꺼짐'}")

    with st.container(border=True):
        st.markdown(
            f"<div style='display:flex; gap:10px; align-items:center; flex-wrap:wrap;"
            f" font-size:12px;'>"
            f"<span style='background:{col}22; color:{col}; font-weight:700;"
            f" padding:3px 11px; border-radius:20px;'>{state}</span>"
            f"<span style='color:{theme.INK};'>{action}</span>"
            f"<span style='color:{theme.MUTE};'>· 진행 {done}/{len(ITEMS)}</span>"
            f"<span style='color:{theme.VULN}; font-weight:600;'>· 취약 {vuln}</span>"
            f"</div>", unsafe_allow_html=True)
        c = st.columns([5, 1.2, 1.2, 1.5])
        c[0].markdown(
            f"<div style='font-size:12px; color:{theme.MUTE}; padding-top:9px;'>"
            f"{summary}</div>", unsafe_allow_html=True)
        if c[1].button("중지", use_container_width=True, disabled=not ss.active_scan,
                       help="진단 중지(협조적 — 브라우저를 닫아 다음 가능 지점에서 멈춤)"):
            scan_store.request_stop(ss.active_scan)
            ss.scan_queue = []
            ss.current_action = "진단 중지 중…"
            st.rerun(scope="app")
        if c[2].button("지우기", use_container_width=True,
                       help="대화 기록·진행 로그 비우기(진단 결과는 유지)"):
            ss.messages = []
            ss.steps = []
            st.rerun(scope="app")
        if c[3].button("진단 시작", type="primary", use_container_width=True,
                       disabled=bool(ss.active_scan), help="현재 설정으로 진단 시작"):
            _start_scan_from_compose()
            st.rerun(scope="app")


# 첨부 허용 확장자 — 이미지뿐 아니라 pdf·문서·md·json 등 웬만한 것.
_UPLOAD_TYPES = ["png", "jpg", "jpeg", "webp", "gif", "bmp", "svg",
                 "pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "hwp",
                 "md", "txt", "json", "csv", "xml", "html", "log", "har",
                 "py", "js", "ts", "yaml", "yml", "ini", "conf", "zip"]
_IMG_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")


def _chat_history_frag():
    """대화 기록(프래그먼트) — 응답 대기 중에만 run_every 로 갱신(sync 는 poller 담당)."""
    with st.container(height=360, border=False):
        if not ss.messages:
            st.caption("대화가 비어 있어요. 아래 입력창에 지시하거나 결과를 물어보세요 "
                       "(예: SI 진단해줘 / SI 결과 알려줘).")
        for m in ss.messages[-30:]:
            with st.chat_message(m["role"]):
                st.markdown(m["content"])


def _render_chat_input():
    """채팅 입력(main run) — 응답 생성 중엔 입력창 대신 '생성 중…' + 중지 버튼."""
    if ss.get("chat_active"):
        with st.container(border=True):
            cc1, cc2 = st.columns([5, 1])
            cc1.markdown(f"<div style='padding-top:8px; color:{theme.MUTE};'>"
                         f"답변 생성 중…</div>", unsafe_allow_html=True)
            if cc2.button("⏹", use_container_width=True, help="응답 중지"):
                j = _chat_jobs.get(ss.chat_active)
                if j:
                    j["stop"] = True                   # 다음 라운드에 스레드도 중단
                _chat_jobs.pop(ss.chat_active, None)    # 결과 폐기 → UI 즉시 중지
                ss.messages.append({"role": "assistant", "content": "(중지됨)"})
                ss.chat_active = None
                st.rerun()
        return
    ci = st.chat_input("에이전트에게 지시하거나 결과를 물어보세요 "
                       "(예: SI 진단해줘 / SI 결과 알려줘)",
                       accept_file="multiple", file_type=_UPLOAD_TYPES)
    if ci:
        _submit_chat(getattr(ci, "text", "") or "", getattr(ci, "files", None))
        st.rerun()


def _render_run_tab():
    """실행 탭 — 상태 줄 + 좌(채팅) · 우(브라우저/진행 로그/발견 사항) 2:3 배치."""
    st.fragment(_status_fragment,
                run_every=(1.0 if ss.active_scan else None), key="wapt_status")()
    st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)

    left, right = st.columns([2, 3], gap="medium")
    with left:
        st.markdown(theme.panel_label(f"채팅 ({len(ss.messages)})"), unsafe_allow_html=True)
        with st.container(border=True):
            st.fragment(_chat_history_frag,
                        run_every=(0.8 if ss.get("chat_active") else None),
                        key="wapt_chat_hist")()
            _render_chat_input()
            _render_model_footer()      # 입력창 아래 모델 선택(클로드식) + ⚙(키·목록·사용량)
    with right:
        sub = st.tabs(["브라우저", "진행 로그", "발견 사항"])
        with sub[0]:
            _render_browser()                       # ★ main run (영상 깜빡임 방지)
        with sub[1]:
            st.fragment(_log_frag,
                        run_every=(1.0 if ss.active_scan else None), key="wapt_log")()
        with sub[2]:
            st.fragment(_findings_frag,
                        run_every=(1.0 if ss.active_scan else None), key="wapt_find")()
        _render_live_common()


def render_scan_page():
    """진단 페이지 = 탭 4개(모델·API 는 실행 탭 입력창 아래 모델 선택으로 이동)."""
    tabs = st.tabs(["실행", "진단 설정", "브라우저·Burp", "설정 저장·불러오기"])
    with tabs[0]:
        _render_run_tab()
    with tabs[1]:
        _render_settings_tab()
    with tabs[2]:
        _render_browser_burp_tab()
    with tabs[3]:
        _render_presets_tab()


# ── 결과 내보내기(JSON·CSV·Markdown) ───────────────────────
def _result_rows() -> list[dict]:
    """ss.results 를 코드·명칭이 붙은 행 목록으로 만든다(취약→추가확인→양호 순)."""
    name_of = {it["code"]: it["name"] for it in ITEMS}
    order = {"취약": 0, "추가확인": 1, "양호": 2}
    rows = []
    for code, r in ss.results.items():
        rows.append({
            "code": code,
            "name": name_of.get(code, code),
            "verdict": r.get("verdict", ""),
            "confidence": r.get("confidence", ""),
            "endpoint": r.get("endpoint", ""),
            "param": r.get("param", ""),
            "payload": r.get("payload", ""),
            "evidence": r.get("evidence", ""),
            "remediation": r.get("remediation", ""),
            "findings": r.get("findings", []),   # JSON 에 전부 실림(CSV 는 발견별로 펼침)
            "wire_evidence": r.get("wire_evidence", []),  # 결정적 체크가 캡처한 실제 req/resp
        })
    rows.sort(key=lambda x: order.get(x["verdict"], 3))
    return rows


def _results_json() -> bytes:
    """결과 전체를 JSON 바이트로 직렬화한다(메타데이터 + 행 목록)."""
    rows = _result_rows()
    payload = {
        "target": f"http://{ss.host}/",
        "env": ss.env,
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "summary": {
            "total": len(rows),
            "취약": sum(1 for x in rows if x["verdict"] == "취약"),
            "추가확인": sum(1 for x in rows if x["verdict"] == "추가확인"),
            "양호": sum(1 for x in rows if x["verdict"] == "양호"),
        },
        "results": rows,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")


# CSV: '공격포인트(발견)별 한 줄' — 진단 중 찾은 모든 param·payload 가 드러나도록 펼친다.
# 거대 evidence 블록은 제외(스프레드시트 가독성) — 전체 근거 산문은 JSON·Markdown 에 있다.
_CSV_FIELDS = ("code", "name", "verdict", "confidence", "endpoint", "param",
               "type", "payload", "result", "remediation")


def _finding_rows() -> list[dict]:
    """결과를 '공격포인트(발견)별 한 줄'로 펼친다(CSV 용).

    findings 가 있으면 발견마다 한 행(param·type·payload·result)을 내고, 없으면
    항목 요약 한 행을 낸다. finding 에 endpoint 가 없으면 항목 대표 endpoint 로 채운다.
    (result = 그 포인트의 짧은 관측 결과. 전체 근거는 Markdown·JSON 참조.)
    """
    out = []
    for row in _result_rows():                 # 이미 취약→추가확인→양호 로 정렬됨
        base = {"code": row["code"], "name": row["name"],
                "confidence": row["confidence"], "remediation": row["remediation"]}
        findings = row.get("findings") or []
        if findings:
            for f in findings:
                out.append({**base,
                            "verdict": f.get("verdict") or row["verdict"],
                            "endpoint": f.get("endpoint") or row["endpoint"],
                            "param": f.get("param", ""),
                            "type": f.get("type", ""),
                            "payload": f.get("payload", ""),
                            "result": f.get("evidence", "")})
        else:
            out.append({**base,
                        "verdict": row["verdict"],
                        "endpoint": row["endpoint"],
                        "param": row["param"],
                        "type": "",
                        "payload": row["payload"],
                        "result": ""})
    return out


def _results_csv() -> bytes:
    """공격포인트별 행 목록을 CSV 바이트로 만든다(Excel 한글 대비 UTF-8 BOM)."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for row in _finding_rows():
        w.writerow(row)
    return buf.getvalue().encode("utf-8-sig")


def _md_cell(s: str) -> str:
    """Markdown 표 셀용: 파이프·개행을 무력화해 표가 깨지지 않게 한다."""
    return (s or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _md_code(s: str) -> str:
    """요약 줄용 인라인 코드 — 값에 백틱이 있으면 감싸지 않는다(코드스팬 깨짐 방지)."""
    s = (s or "").strip()
    return f"`{s}`" if s and "`" not in s else s


# LLM 근거가 비거나 placeholder 로만 저장된 경우(파싱 실패) — 숨기지 말고 명시한다.
_EVIDENCE_PLACEHOLDERS = {"", "__RESULT__", "-", "(근거 없음)"}
# 원문 증적 코드블록 트림 상한(요청은 짧고, 응답엔 추출 데이터가 앞부분에 실림).
_WIRE_REQ_LIMIT = 1500
_WIRE_RESP_LIMIT = 3000


def _md_block(s: str, limit: int) -> str:
    """코드펜스 안에 넣을 원문(요청/응답)을 안전 길이로 자른다(펜스 깨짐 방지 포함)."""
    s = (s or "").strip()
    if not s:
        return "(캡처 없음)"
    s = s.replace("```", "ˋˋˋ")               # 코드펜스 조기종료 방지
    if len(s) > limit:
        s = s[:limit].rstrip() + f"\n…(생략 {len(s) - limit}자 — 전체는 JSON 참조)"
    return s


def _results_md() -> bytes:
    """결과를 사람이 읽는 Markdown 리포트로 만든다.

    항목마다 판정·대표 요약·'발견한 공격 포인트 전부(표)'·근거 산문·조치를 싣는다.
    (CSV 가 데이터용 평면 표라면, 이쪽은 읽기용 전체 리포트다.)
    """
    rows = _result_rows()
    vuln = sum(1 for x in rows if x["verdict"] == "취약")
    review = sum(1 for x in rows if x["verdict"] == "추가확인")
    good = sum(1 for x in rows if x["verdict"] == "양호")
    L = ["# 웹 애플리케이션 취약점 진단 결과", "",
         f"- **대상**: http://{ss.host}/",
         f"- **환경**: {ss.env}",
         f"- **생성**: {datetime.now().isoformat(timespec='seconds')}",
         f"- **종합 등급**: {compute_grade(ss.results)}",
         f"- **요약**: 취약 {vuln} · 추가확인 {review} · 양호 {good} (총 {len(rows)})",
         ""]
    for row in rows:
        icon = _VERDICT_ICON.get(row["verdict"], "⚪")
        conf = f" · 신뢰도 {row['confidence']}" if row.get("confidence") else ""
        L += [f"## {icon} [{row['code']}] {row['name']} — {row['verdict']}{conf}", ""]
        if row.get("endpoint"):
            L.append(f"- **대표 엔드포인트**: {_md_code(row['endpoint'])}")
        if row.get("param"):
            L.append(f"- **삽입위치**: {_md_code(row['param'])}")
        if row.get("payload"):
            L.append(f"- **페이로드**: {_md_code(row['payload'])}")
        L.append("")
        findings = row.get("findings") or []
        if findings:
            L += [f"**발견한 공격 포인트 ({len(findings)}건)**", "",
                  "| # | 판정 | 엔드포인트 | 파라미터 | 유형 | 페이로드 | 결과 |",
                  "|---|------|-----------|---------|------|---------|------|"]
            for i, f in enumerate(findings, 1):
                L.append("| {i} | {v} | {ep} | {p} | {t} | {pl} | {r} |".format(
                    i=i, v=_md_cell(f.get("verdict") or row["verdict"]),
                    ep=_md_cell(f.get("endpoint") or row.get("endpoint", "")),
                    p=_md_cell(f.get("param", "")), t=_md_cell(f.get("type", "")),
                    pl=_md_cell(f.get("payload", "")), r=_md_cell(f.get("evidence", ""))))
            L.append("")
        ev_text = (row.get("evidence") or "").strip()
        if ev_text and ev_text not in _EVIDENCE_PLACEHOLDERS:
            L += ["**근거**", "", row["evidence"], ""]
        elif ev_text in _EVIDENCE_PLACEHOLDERS and (row.get("wire_evidence") or row.get("findings")):
            # 파싱 실패로 LLM 근거가 비어도 아래 원문 증적/발견에 실제 결과가 있음을 알린다.
            L += ["**근거**", "",
                  "_LLM 근거가 저장되지 않았습니다(파싱 실패). 실제 요청/응답은 아래 '원문 증적' 참조._", ""]
        if row.get("remediation"):
            L += ["**조치**", "", row["remediation"], ""]
        # 원문 증적 — 결정적 체크가 캡처한 '실제 요청/응답'(추출된 데이터가 여기에 남는다)
        wire = row.get("wire_evidence") or []
        if wire:
            L += [f"**원문 증적 — 실제 요청/응답 ({len(wire)}건)**", ""]
            for i, ev in enumerate(wire, 1):
                head = f"#### 증적 {i} — {ev.get('verdict', '')} · {_md_code(ev.get('endpoint', ''))}"
                if ev.get("param"):
                    head += f" · 파라미터 {_md_code(ev['param'])}"
                L += [head, ""]
                if ev.get("payload"):
                    L.append(f"- 페이로드: {_md_code(ev['payload'])}")
                if ev.get("evidence"):
                    L.append(f"- 근거: {_md_cell(ev['evidence'])}")
                L += ["", "요청", "```http", _md_block(ev.get("request", ""), _WIRE_REQ_LIMIT), "```",
                      "응답", "```http", _md_block(ev.get("response", ""), _WIRE_RESP_LIMIT), "```", ""]
        L += ["---", ""]
    return "\n".join(L).encode("utf-8")


_CIRCLED = "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳"


def _md_safe(text: str) -> str:
    """st.markdown 이 '$…$' 를 LaTeX 수식으로 렌더하지 않게 $ 를 이스케이프한다."""
    return (text or "").replace("$", "\\$")


def _disp_param(p: str) -> str:
    """삽입위치 표시 정제 — 옛 기록의 가비지('http:' 같은 스킴 조각/URL 통째)도 깔끔하게.

    빈 값·스킴 조각 → '미상'. URL 이면 쿼리키 → 그래도 없으면 '미상'. 평범한
    파라미터명은 그대로. (새 스캔은 파서·검증이 실제 파라미터명을 채운다.)
    """
    s = (p or "").strip()
    if not s or s == "미상":
        return "미상"
    low = s.lower().rstrip(":")
    if low in ("http", "https"):
        return "미상"
    if s.lower().startswith(("http://", "https://")):
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(s).query)
        if q:
            return next(iter(q))
        seg = [x for x in urlparse(s).path.split("/") if x]
        return seg[-1] if seg else "미상"
    return s


def _clip(text: str, limit: int = 120) -> str:
    """표 셀용 정제: 끝의 JSON 찌꺼기('"}' 등)·공백 제거 후 긴 값은 '…'로 명확히 말줄임.
    (중간 뚝 잘림 방지 — 넘칠 때만 끝에 '…'. 전체 값은 상세/원문 증적에서 확인.)"""
    s = (text or "").strip()
    for closer in ('"}', "'}", '"]', "']", "}", "]"):
        if s.endswith(closer):
            s = s[: -len(closer)].strip()
    if len(s) <= limit:
        return s
    return s[:limit].rstrip() + "…"


# 코드(D2Coding 갈색)로 감쌀 토큰: HTTP 요청(메서드+경로+파라미터) > URL > 페이로드 > 경로.
# 단일 통합 정규식 1회 치환이라 겹쳐서 이중 백틱 되는 일이 없다.
_CODE_RE = re.compile(
    r"(?P<http>\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/[^\s,`]+"
    r"(?:\s*\??[A-Za-z_][A-Za-z0-9_=&/]*)?)"
    r"|(?P<url>https?://[^\s'\"`)]+)"
    r"|(?P<payload><!--#.*?-->|<%.*?%>|<#[^>\n]*>|#(?:set|if|foreach|assign|include)"
    r"\([^)\n]*\)|\$\{[^}\n]*\}|\$!\{[^}\n]*\}|\{\{[^}\n]*\}\}|#\{[^}\n]*\}|"
    r"\$\([^)\n]*\)|\$\w+|'\s*or\s*'?\w+'?\s*=\s*'?\w+'?|'\w+'='\w+)"
    r"|(?P<oscmd>[;|&]{1,2}\s*[a-z][A-Za-z0-9_-]*(?:\s+-{0,2}[A-Za-z0-9_]+)*|"
    r"uname(?:\s+-[A-Za-z]+)?|sleep\s+\d+|cat\s+/[\w/.]+|whoami|/etc/passwd|win\.ini)"
    r"|(?P<path>/[\w\-./]*\.(?:do|jsp|php|html|aspx|json|xml))",
    re.I)


def _esc_dollar_outside_code(s: str) -> str:
    """백틱(코드) 밖의 $ 만 이스케이프한다(코드 안은 백틱이 LaTeX 깨짐을 막아줌)."""
    parts = s.split("`")
    for i in range(0, len(parts), 2):          # 짝수 index = 코드 바깥
        parts[i] = parts[i].replace("$", "\\$")
    return "`".join(parts)


def _readable_evidence(text: str) -> str:
    """LLM 근거(한 덩어리 blob)를 읽기 좋은 마크다운으로 구조화한다(화면 렌더용, 파일 아님).

    - [섹션] 머리표 → 굵게 + 문단 분리, 원문자 번호(①②…) → 줄바꿈
    - 페이로드·HTTP 요청(메서드+경로+파라미터)·URL·경로를 백틱(코드=D2Coding 갈색)으로
    - 코드 밖 $ 만 이스케이프(코드 안 ${7*7} 등은 백틱이 LaTeX 깨짐을 막음)
    """
    s = text or ""
    s = re.sub(r"\s*(\[[^\]\n]{1,40}\])\s*", r"\n\n**\1** ", s)
    for ch in _CIRCLED:
        s = s.replace(ch, f"\n\n{ch} ")
    s = _CODE_RE.sub(lambda m: f"`{m.group(0).rstrip()}`", s)
    # 붙어 있던 코드 토큰들이 만든 이중 백틱(``)을 지워 하나의 코드 스팬으로 합친다
    # (이걸 먼저 해야 아래 $ 이스케이프의 '코드 안/밖' 짝이 어긋나지 않는다)
    s = re.sub(r"`{2,}", "", s)
    # 단순 구분용 콤마 제거 — 줄 끝(다음 ①② 앞)·코드 스팬 뒤의 콤마
    s = re.sub(r",[ \t]*(?=\n|$)", "", s)
    s = re.sub(r"(`)\s*,(\s)", r"\1\2", s)
    s = _esc_dollar_outside_code(s)
    return s.strip()


# 근거 프로즈에서 '코드박스/서식'을 유발하는 마크다운 특수문자(백틱·별표·언더스코어·달러·
# 중괄호·대괄호·꺾쇠·해시·파이프·물결). 이스케이프해 문장 중간 깨진 코드박스를 없앤다.
_MD_ESC = re.compile(r'([\\`*_{}\[\]<>#|~$])')


def _plain_evidence(text: str) -> str:
    """근거(종합)를 '플레인 텍스트'로 렌더하기 위한 정제(화면용).

    - [섹션] 머리표·원문자 번호(①②…)에서만 문단을 나눠 가독성 확보.
    - 그 외 마크다운 특수문자는 전부 이스케이프 → 백틱/별표/${} 등이 코드/수식으로
      해석돼 문장 중간에 깨진 박스가 생기지 않게 한다(랜덤 코드박스 금지).
    - 추출된 실제 값(계정·버전 등)은 그대로 보존(잘리지 않음).
    """
    s = (text or "").strip()
    s = re.sub(r"\s*(\[[^\]\n]{1,40}\])\s*", r"\n\n\1 ", s)
    for ch in _CIRCLED:
        s = s.replace(ch, f"\n\n{ch} ")
    s = _MD_ESC.sub(r"\\\1", s)
    s = re.sub(r"\n{3,}", "\n\n", s)
    return s.strip()


def render_results_page():
    """결과 전용 페이지 — 요약 + 항목별 상세."""
    done = len(ss.results)
    vuln = sum(1 for r in ss.results.values() if r["verdict"] == "취약")
    review = sum(1 for r in ss.results.values() if r["verdict"] == "추가확인")
    good = sum(1 for r in ss.results.values() if r["verdict"] == "양호")

    with st.container(border=True):
        st.markdown(theme.panel_label("진단 요약"), unsafe_allow_html=True)
        st.caption(f"대상: http://{ss.host}/ · 환경: {ss.env}")
        k = st.columns(5)
        k[0].markdown(theme.kpi("종합 등급", compute_grade(ss.results),
                      theme.VULN if vuln else theme.INK), unsafe_allow_html=True)
        k[1].markdown(theme.kpi("취약", f"{vuln}", theme.VULN), unsafe_allow_html=True)
        k[2].markdown(theme.kpi("추가확인", f"{review}", theme.CARAMEL), unsafe_allow_html=True)
        k[3].markdown(theme.kpi("양호", f"{good}", theme.GOOD), unsafe_allow_html=True)
        k[4].markdown(theme.kpi("진행", f"{done} / {len(ITEMS)}"), unsafe_allow_html=True)
        st.markdown("<div style='height:6px;'></div>", unsafe_allow_html=True)

        # 결과 내보내기(JSON·CSV·Markdown) — 토큰 없이 ss.results 직렬화만 수행
        _stamp = datetime.now().strftime("%Y%m%d_%H%M")
        d1, d2, d3, d4, _sp = st.columns([1, 1, 1, 1, 1.4])
        d1.download_button("⬇ JSON 내보내기", data=_results_json(),
                           file_name=f"wapt_results_{_stamp}.json",
                           mime="application/json",
                           use_container_width=True, disabled=(done == 0))
        d2.download_button("⬇ CSV 내보내기", data=_results_csv(),
                           file_name=f"wapt_results_{_stamp}.csv",
                           mime="text/csv",
                           use_container_width=True, disabled=(done == 0))
        d3.download_button("⬇ Markdown 내보내기", data=_results_md(),
                           file_name=f"wapt_results_{_stamp}.md",
                           mime="text/markdown",
                           use_container_width=True, disabled=(done == 0))
        # 전체 기록 삭제 — 되돌릴 수 없어 팝오버에서 한 번 더 확인
        with d4.popover("🗑 기록 전체 삭제", use_container_width=True,
                        disabled=(done == 0)):
            st.caption("저장된 진단 기록을 '전부' 삭제합니다. 되돌릴 수 없습니다.")
            if st.button("전체 삭제 확정", type="primary", use_container_width=True,
                         key="confirm_clear_all"):
                _clear_all_results()
                st.rerun()

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

    with st.container(border=True):
        st.markdown(theme.panel_label("항목별 결과"), unsafe_allow_html=True)
        scanned = [it for it in ITEMS if it["code"] in ss.results]
        if not scanned:
            st.markdown(f"<div style='font-size:13px; color:{theme.MUTE};'>"
                        f"아직 점검된 항목이 없습니다. '진단' 페이지에서 점검을 시작하세요.</div>",
                        unsafe_allow_html=True)
            return
        # 취약 → 추가확인 → 양호 순으로 정렬
        order = {"취약": 0, "추가확인": 1, "양호": 2}
        scanned.sort(key=lambda it: order.get(ss.results[it["code"]]["verdict"], 3))
        for it in scanned:
            code = it["code"]
            r = ss.results[code]
            icon = _VERDICT_ICON.get(r["verdict"], "⚪")
            conf = (r.get("confidence") or "").strip()
            title = f"{icon} {code} · {it['name']} — {r['verdict']}"
            if conf:
                title += f"  (신뢰도 {conf})"
            with st.expander(title, expanded=(r["verdict"] == "취약")):
                if conf:
                    st.markdown(f"**신뢰도** {conf}")
                st.markdown(f"**엔드포인트** `{r['endpoint']}`")
                # 발견 목록: 취약/추가확인으로 찾은 '모든' 포인트를 표로 (신규 스캔부터 존재)
                findings = r.get("findings") or []
                if findings:
                    val = r.get("validation") or {}
                    cap = f"**발견한 취약 포인트 ({len(findings)}건)**"
                    if val:
                        cap += (f" · 재현 ✓{val.get('reproduced',0)} "
                                f"✗{val.get('failed',0)} –{val.get('skipped',0)}")
                    st.markdown(cap)
                    _rep = {True: "✓ 재현됨", False: "✗ 재현 안 됨", None: "– 보류"}
                    st.dataframe(
                        [{"판정": f.get("verdict", ""),
                          "재현": _rep.get(f.get("reproduced"), "–"),
                          "삽입 위치": _disp_param(f.get("param")),
                          "유형": f.get("type", ""),
                          "페이로드": _clip(f.get("payload", ""), 90),
                          "결과": _clip(f.get("evidence", ""), 160),
                          "사유": _clip(f.get("repro_note", ""), 60)} for f in findings],
                        use_container_width=True, hide_index=True)
                    # 범례 + '보류' 뜻(안전 아님) 명확화
                    st.caption("재현 범례 — ✓ 재현됨 · ✗ 재현 안 됨 · – 보류  |  "
                               "보류 = 검증 중 타임아웃 등으로 재현을 확정 못 함(‘안전’ 아님). "
                               "전체 페이로드·근거는 아래 ‘원문 증적’에서 확인.")
                    if val.get("note"):
                        st.caption(f"⚠ {val['note']}")
                else:
                    # 구버전 기록·단일 발견 폴백: 요약의 삽입위치/페이로드만 표시
                    param = _disp_param(r.get("param"))
                    payload = (r.get("payload") or "").strip()
                    if param and param != "미상":
                        st.markdown(f"**삽입 위치** `{param}`")
                    if payload:
                        st.markdown("**사용한 페이로드**")
                        st.code(payload, language="text")
                st.markdown("**근거(종합)**")
                st.markdown(_plain_evidence(r["evidence"]))
                # 조치 표시 폴백 — 옛 기록의 '(조치 권고 없음)'·공란도 주통기 근거로 채운다.
                _rem = scan_parse.remediation_for(code, r.get("remediation", ""))
                st.markdown(f"**조치** {_md_safe(_rem)}")

                # 원문 증적: 결정적 체크가 캡처한 '실제 요청/응답'(모델 자기보고 검증용)
                wire = r.get("wire_evidence") or []
                if wire:
                    st.markdown("<div style='height:6px;'></div>", unsafe_allow_html=True)
                    st.markdown(f"**📄 원문 증적 — 실제 요청/응답 {len(wire)}건** "
                                "(결정적 체크가 Burp 경유로 캡처)")
                    tabs = st.tabs([f"증적 {i + 1}" for i in range(len(wire))])
                    for tab, ev in zip(tabs, wire):
                        with tab:
                            head = f"{ev.get('verdict', '')} · `{ev.get('endpoint', '')}`"
                            if ev.get("param"):
                                head += f" · 파라미터 `{ev['param']}`"
                            st.markdown(head)
                            if ev.get("payload"):
                                st.code(ev["payload"], language="text")
                            if ev.get("evidence"):
                                st.caption(f"근거: {ev['evidence']}")
                            cq, cs = st.columns(2)
                            cq.caption("요청 (Request)")
                            # 긴 원문은 고정 높이 + 스크롤로(아래로 끝없이 늘어나지 않게).
                            cq.code(ev.get("request") or "(캡처 없음)", language="http",
                                    height=320)
                            cs.caption("응답 (Response)")
                            cs.code(ev.get("response") or "(캡처 없음)", language="http",
                                    height=320)

                # 항목별 액션: 재진단 / 삭제
                st.markdown("<div style='height:4px;'></div>", unsafe_allow_html=True)
                a1, a2, _a = st.columns([1, 1, 3])
                if a1.button("🔁 이 항목 재진단", key=f"rescan_{code}",
                             use_container_width=True, disabled=bool(ss.active_scan)):
                    if _begin_item_scan(code, goto_live=True):
                        st.rerun()
                with a2.popover("🗑 이 항목 삭제", use_container_width=True):
                    st.caption(f"[{code}] 결과를 삭제합니다. 다시 점검하면 복구됩니다.")
                    if st.button("삭제 확정", type="primary", use_container_width=True,
                                 key=f"del_{code}"):
                        _delete_result(code)
                        st.rerun()


def render_files_page():
    """파일 관리 — 첨부(uploads)·생성(exports) 파일 목록/미리보기/다운로드/삭제."""
    st.markdown(theme.panel_label("파일"), unsafe_allow_html=True)
    tab_up, tab_ex = st.tabs(["첨부 파일", "생성 파일"])

    def _row(f, kind):
        c1, c2, c3 = st.columns([4, 1, 1])
        c1.markdown(
            f"**{f['name']}**  \n<span style='color:{theme.MUTE}; font-size:11px;'>"
            f"{file_store.human_size(f['size'])}</span>", unsafe_allow_html=True)
        c2.download_button("다운로드", data=file_store.read(f["path"]),
                           file_name=f["name"], use_container_width=True,
                           key=f"dl_{kind}_{f['name']}")
        if c3.button("삭제", key=f"del_{kind}_{f['name']}", use_container_width=True):
            file_store.delete(f["path"])
            st.rerun()
        if kind == "uploads" and file_store.is_image(f["name"]):
            st.image(f["path"], width=320)
        st.divider()

    with tab_up:
        ups = file_store.list_files("uploads")
        if not ups:
            st.caption("첨부한 파일이 없습니다. 입력창에 이미지를 올리면 여기에 보관됩니다.")
        for f in ups:
            _row(f, "uploads")

    with tab_ex:
        done = len(ss.results)
        st.caption("진단 결과를 파일로 생성해 보관합니다.")
        _stamp = datetime.now().strftime("%Y%m%d_%H%M")
        g1, g2, _sp = st.columns([1, 1, 2])
        if g1.button("결과 JSON 생성", use_container_width=True, disabled=(done == 0)):
            file_store.save("exports", f"wapt_results_{_stamp}.json", _results_json())
            st.rerun()
        if g2.button("결과 CSV 생성", use_container_width=True, disabled=(done == 0)):
            file_store.save("exports", f"wapt_results_{_stamp}.csv", _results_csv())
            st.rerun()
        exs = file_store.list_files("exports")
        if not exs:
            st.caption("생성한 파일이 없습니다.")
        for f in exs:
            _row(f, "exports")


# ── 채팅 전송·백그라운드 처리 ─────────────────────────────
def _attach_kind(name: str) -> str:
    low = name.lower()
    if low.endswith((".json", ".csv")):
        return "results"
    if low.endswith(".docx"):
        return "template"
    return "file"


def _run_chat_job(job_id: str, text: str, history: list, images, attachments=None) -> None:
    """백그라운드 스레드에서 채팅을 처리한다(ScriptRunContext 부착으로 ss 접근 가능).

    결과는 _chat_jobs[job_id] 에 담고, 메인 스레드(sync_chat)가 대화에 반영한다.
    """
    def _stop() -> bool:
        j = _chat_jobs.get(job_id)
        return bool(j and j.get("stop"))
    reply = "(응답 없음)"
    try:
        reply = handle_chat(text, history, images=images, stop_check=_stop,
                            attachments=attachments)
    except Exception as e:
        reply = f"오류: {type(e).__name__} — {e}"
    finally:
        # 성공이든 예외든 '반드시' 완료 표시 → 답 말풍선이 뜨게(조용한 실패 금지)
        j = _chat_jobs.get(job_id)
        if j is not None:
            j["reply"] = reply or "(빈 응답)"
            j["status"] = "done"


def _submit_chat(text: str, files) -> None:
    """채팅 전송 — 첨부는 전부 디스크 보관(이미지만 비전). 응답은 '백그라운드'로 처리해 중지 가능."""
    if ss.get("chat_active"):
        return                                        # 이미 처리 중이면 무시
    text = text or ""
    images, saved, attachments, paths = [], [], [], []
    for f in files or []:
        name = getattr(f, "name", "file")
        data = f.getvalue()
        try:
            paths.append(file_store.save("uploads", name, data))   # 저장 경로 보관(도구가 읽음)
        except Exception:
            pass
        saved.append(name)
        attachments.append({"name": name, "kind": _attach_kind(name)})
        if name.lower().endswith(_IMG_EXT):
            mime = getattr(f, "type", "") or "image/png"
            images.append(f"data:{mime};base64,{base64.b64encode(data).decode()}")
    if not (text.strip() or saved):
        return
    ss.last_upload_paths = paths          # 이번 턴 첨부 경로 → fill_report 등 도구가 사용
    history = list(ss.messages)
    note = f"  _[첨부 {len(saved)}개: {', '.join(saved)}]_" if saved else ""
    ss.messages.append({"role": "user", "content": (text or "(첨부만)") + note})
    # 백그라운드 스레드로 처리(ctx 부착 → 스레드에서도 ss/도구 정상). 중지 버튼으로 멈춤.
    job_id = uuid.uuid4().hex
    _chat_jobs[job_id] = {"status": "running", "reply": None, "stop": False}
    ss.chat_active = job_id
    t = threading.Thread(target=_run_chat_job,
                         args=(job_id, text, history, images or None,
                               attachments or None), daemon=True)
    add_script_run_ctx(t, get_script_run_ctx())
    t.start()


# ── 페이지 라우팅 ────────────────────────────────────────
# 프로그램적 페이지 전환(재진단·채팅 시작 등)은 네비 위젯 생성 '전'에 적용해야 예외가 없다.
if ss.get("_pending_page"):
    ss.page = ss._pending_page
    ss.page_nav = ss._pending_page
    del ss["_pending_page"]

render_sidebar()
render_poller()   # 숨은 백그라운드 폴링(페이지 무관 — 결과·파일 페이지에서도 진단 진행/연쇄)

if ss.last_error and not ss.active_scan:
    with st.container():
        st.error(f"진단 오류: {ss.last_error}")
        if st.button("오류 닫기"):
            ss.last_error = None
            st.rerun()

if ss.page == "결과":
    render_results_page()
elif ss.page == "파일":
    render_files_page()
else:
    render_scan_page()
