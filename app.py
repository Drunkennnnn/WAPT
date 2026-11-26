"""
JM컬렉션 웹 취약점 AI 자율진단 — 운영 콘솔 (스켈레톤).

실행:  streamlit run app.py

지금은 더미 데이터로 UI 가 돈다. DeepSeek + browser-use + Burp 실제 연결은
agent_runner.py 한 곳에만 넣으면 된다 (DEMO=False). 이 대시보드는 '조작·관측
패널'일 뿐, 진단 자체는 수행하지 않는다.
"""
import streamlit as st

import theme
import agent_runner
from jutonggi import load_items

st.set_page_config(page_title="JM컬렉션 AI 자율진단 콘솔", layout="wide")
st.markdown(theme.css(), unsafe_allow_html=True)

ITEMS = load_items()
CODES = {it["code"].upper(): it for it in ITEMS}
GO_WORDS = ("ㄱ", "ㄱㄱ", "go", "GO", "시작", "점검", "ㅅㅈ")


# ── 세션 상태 ────────────────────────────────────────────
def init_state():
    ss = st.session_state
    ss.setdefault("env", "조치 전")
    ss.setdefault("host", "54.116.236.139")
    ss.setdefault("selected", ITEMS[0]["code"])
    ss.setdefault("max_rounds", 25)
    ss.setdefault("safe_destructive", True)
    ss.setdefault("safe_scope", True)
    ss.setdefault("running", False)
    ss.setdefault("messages", [])          # 채팅
    ss.setdefault("steps", [])             # 라이브 스텝 로그
    ss.setdefault("burp_count", 0)
    ss.setdefault("results", {})           # {code: {verdict, endpoint, evidence, remediation}}
    ss.setdefault("current_action", "대기 중")


init_state()
ss = st.session_state


# ── 진단 실행(스텁 호출) ──────────────────────────────────
def run_scan(code: str):
    """agent_runner 를 호출해 결과를 상태에 반영. 실제 진단은 agent_runner 책임."""
    ss.running = True
    outcome = agent_runner.start_scan(
        target=ss.host,
        item_code=code,
        max_rounds=ss.max_rounds,
        options={"block_destructive": ss.safe_destructive,
                 "block_out_of_scope": ss.safe_scope},
    )
    ss.steps = outcome["steps"]
    ss.burp_count += outcome["burp_requests"]
    ss.current_action = outcome["action"]
    ss.results[code] = outcome["result"]
    ss.running = False


def handle_command(text: str) -> str:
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


# ── 상단 바 ──────────────────────────────────────────────
top = st.columns([3, 1])
with top[0]:
    st.markdown(
        f"<div style='display:flex; align-items:center; gap:10px;'>"
        f"<span style='font-size:19px; font-weight:600; color:{theme.INK};'>"
        f"JM컬렉션 웹 취약점 AI 자율진단 콘솔</span></div>",
        unsafe_allow_html=True)
with top[1]:
    st.markdown(
        f"<div style='text-align:right; padding-top:6px;'>"
        f"<span class='pill'>Burp 경유</span>&nbsp;"
        f"<span class='pill-off'>DeepSeek V4.1</span></div>",
        unsafe_allow_html=True)
st.markdown(f"<hr style='border:none; border-top:1px solid {theme.BORDER}; margin:10px 0 16px;'>",
            unsafe_allow_html=True)


# ── 3분할 ────────────────────────────────────────────────
ctrl, live, result = st.columns([0.9, 1.2, 1.0], gap="medium")

# 제어 · 명령
with ctrl:
    with st.container(border=True):
        st.markdown(theme.panel_label("제어 · 명령"), unsafe_allow_html=True)
        ss.env = st.radio("대상 환경", ["조치 전", "조치 후"],
                          index=0 if ss.env == "조치 전" else 1, horizontal=True)
        ss.host = st.text_input("대상 호스트", ss.host)
        st.markdown(f"<div style='font-size:12px; color:{theme.GOOD}; margin:2px 0 10px;'>"
                    f"● 취약점 계정 로그인됨</div>", unsafe_allow_html=True)

        labels = [f"{it['code']} · {it['name']}" for it in ITEMS]
        sel_idx = next((i for i, it in enumerate(ITEMS)
                        if it["code"] == ss.selected), 0)
        choice = st.selectbox("진단 항목 (주통기)", labels, index=sel_idx)
        ss.selected = ITEMS[labels.index(choice)]["code"]

        ss.max_rounds = st.slider("max rounds", 5, 60, ss.max_rounds)
        ss.safe_destructive = st.checkbox("파괴적 행위 차단 (DROP/DELETE)", ss.safe_destructive)
        ss.safe_scope = st.checkbox("범위 밖 호스트 차단", ss.safe_scope)

        b1, b2 = st.columns([3, 1])
        if b1.button("▶ 진단 시작", use_container_width=True):
            run_scan(ss.selected)
            st.rerun()
        b2.button("■", use_container_width=True)

# 라이브 뷰
with live:
    with st.container(border=True):
        st.markdown(theme.panel_label("라이브 뷰"), unsafe_allow_html=True)
        st.markdown(
            f"<div style='border:1px solid {theme.BORDER}; border-radius:10px;"
            f" background:{theme.CREAM}; height:150px; display:flex; flex-direction:column;"
            f" align-items:center; justify-content:center; gap:6px; color:{theme.MUTE};'>"
            f"<div style='font-size:12px;'>에이전트가 모는 크롬 화면</div>"
            f"<div style='font-size:11px; color:{theme.INK};'>{ss.current_action}</div>"
            f"</div>", unsafe_allow_html=True)
        st.markdown("<div style='height:8px;'></div>", unsafe_allow_html=True)
        st.markdown(theme.step_log(ss.steps), unsafe_allow_html=True)
        st.markdown(
            f"<div style='display:flex; justify-content:space-between; font-size:11px;"
            f" color:{theme.MUTE}; margin-top:8px;'>"
            f"<span>Burp 트래픽</span><span style='font-family:monospace;'>"
            f"요청 {ss.burp_count}</span></div>", unsafe_allow_html=True)

# 결과
with result:
    with st.container(border=True):
        st.markdown(theme.panel_label("결과"), unsafe_allow_html=True)
        if ss.selected in ss.results:
            st.markdown(theme.verdict_card(ss.selected, CODES[ss.selected]["name"],
                                           ss.results[ss.selected]),
                        unsafe_allow_html=True)
        else:
            st.markdown(f"<div style='font-size:12px; color:{theme.MUTE};'>"
                        f"선택 항목 점검 전 — 결과 없음</div>", unsafe_allow_html=True)

        st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)
        st.markdown(f"<div style='font-size:11px; color:{theme.MUTE}; margin-bottom:6px;'>"
                    f"{len(ITEMS)}개 항목 진행</div>", unsafe_allow_html=True)
        st.markdown(theme.progress_grid(ITEMS, ss.results, ss.selected, ss.running),
                    unsafe_allow_html=True)

        st.markdown("<div style='height:10px;'></div>", unsafe_allow_html=True)
        done = len(ss.results)
        vuln = sum(1 for r in ss.results.values() if r["verdict"] == "취약")
        # TODO: 실제 등급은 팀 등급표(A/B/C) + 항목 중요도(상/중/하) 가중치로 산출.
        grade = "C" if vuln else ("A" if done else "–")
        g = st.columns(2)
        g[0].markdown(theme.kpi("종합 등급", grade,
                      theme.VULN if vuln else theme.INK), unsafe_allow_html=True)
        g[1].markdown(theme.kpi("취약 항목", f"{vuln} / {done}"), unsafe_allow_html=True)


# ── 채팅창 ───────────────────────────────────────────────
st.markdown("<div style='height:18px;'></div>", unsafe_allow_html=True)
with st.container(border=True):
    st.markdown(theme.panel_label("명령 채팅"), unsafe_allow_html=True)
    for m in ss.messages[-8:]:
        with st.chat_message(m["role"]):
            st.markdown(m["content"])

prompt = st.chat_input("명령 입력 — 예: SI ㄱ / FD 점검 / 상태")
if prompt:
    ss.messages.append({"role": "user", "content": prompt})
    reply = handle_command(prompt)
    ss.messages.append({"role": "assistant", "content": reply})
    st.rerun()
