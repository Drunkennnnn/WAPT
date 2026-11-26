"""
발표자료(33기 4조 중간발표) 스타일을 대시보드에 입히는 팔레트·렌더 헬퍼.

색값은 발표자료 슬라이드에서 직접 추출했다:
  크림 바탕 #FCFAF5 / 베이지 패널 #F4EEE4 / 에스프레소 본문 #3D2B1F
  토프 #7A7066 (버튼·활성 알약·CTA) / 캐러멜 #8F6741 (번호 뱃지·라벨)
상태색(취약/양호)은 발표자료가 흙톤 단색이라 밝은 UI 빨강·초록 대신
테라코타·세이지로 눌러 톤을 맞췄다.
"""

# ── 팔레트 ────────────────────────────────────────────────
CREAM = "#FCFAF5"     # 페이지 바탕
BEIGE = "#F4EEE4"     # 패널 / 보조 서피스
CARD = "#FFFFFF"      # 안쪽 카드
BORDER = "#E7DFD2"    # 헤어라인
INK = "#3D2B1F"       # 본문(에스프레소)
MUTE = "#8C7F6E"      # 보조 텍스트
TAUPE = "#7A7066"     # 주 채움(알약)
TAUPE_D = "#655C52"   # hover/진한
CARAMEL = "#8F6741"   # 포인트(뱃지·라벨)
BTN = "#C8822E"       # 버튼 — 밝고 따뜻한 캐러멜(활성 느낌)
BTN_D = "#AE6E22"     # 버튼 hover

VULN = "#A8513C"      # 취약 - 테라코타
VULN_BG = "#F3E3DC"
GOOD = "#6E7A4F"      # 양호 - 세이지
GOOD_BG = "#EAEBDD"
WAIT = "#E7DFD2"      # 대기 - 연베이지

_STATUS = {
    "취약": (VULN, VULN_BG),
    "양호": (GOOD, GOOD_BG),
    "추가확인": (CARAMEL, "#F3E9DF"),
}


def css() -> str:
    """st.markdown(theme.css(), unsafe_allow_html=True) 로 한 번 주입."""
    return f"""
<style>
  .block-container {{ padding-top: 2rem; padding-bottom: 5rem; max-width: 1400px; }}
  .stApp {{ background: {CREAM}; }}
  h1, h2, h3, h4, p, span, div, label {{ color: {INK}; }}
  /* 패널 라벨 (제어·라이브·결과 등) */
  .panel-label {{ font-size: 12px; letter-spacing: .08em; color: {MUTE};
    text-transform: uppercase; margin-bottom: 10px; font-weight: 600; }}
  .field-label {{ font-size: 12px; color: {MUTE}; margin: 2px 0 4px; }}
  /* 번호 뱃지 */
  .badge {{ display:inline-flex; width:22px; height:22px; border-radius:50%;
    background:{CARAMEL}; color:#fff; align-items:center; justify-content:center;
    font-size:12px; font-weight:600; }}
  /* 활성 알약 (발표자료 하단 네비 느낌) */
  .pill {{ background:{TAUPE}; color:{CREAM}; font-size:12px; padding:3px 10px;
    border-radius:20px; }}
  .pill-off {{ background:{BEIGE}; color:{MUTE}; font-size:12px; padding:3px 10px;
    border-radius:20px; }}
  /* Streamlit 기본 버튼을 토프로 */
  .stButton button {{ background:{BTN} !important; color:#fff !important;
    border:none !important; border-radius:8px !important; font-weight:600 !important;
    box-shadow:0 1px 3px rgba(61,43,31,.25); transition:filter .12s; }}
  .stButton button * {{ color:#fff !important; }}
  .stButton button:hover:enabled {{ background:{BTN_D} !important; filter:none; }}
  /* 비활성은 확실히 연하게 — 활성과 구분 */
  .stButton button:disabled {{ background:{BEIGE} !important; box-shadow:none;
    cursor:not-allowed; }}
  .stButton button:disabled * {{ color:{MUTE} !important; }}
  /* 테두리 컨테이너를 베이지 패널로 */
  div[data-testid="stVerticalBlockBorderWrapper"] {{
    background:{BEIGE}; border:1px solid {BORDER}; border-radius:14px; }}
  code {{ color:{INK}; }}
</style>
"""


def panel_label(text: str) -> str:
    return f"<div class='panel-label'>{text}</div>"


def status_pill(verdict: str) -> str:
    fg, bg = _STATUS.get(verdict, (MUTE, BEIGE))
    return (f"<span style='background:{bg}; color:{fg}; font-size:12px;"
            f" padding:3px 10px; border-radius:20px; font-weight:600;'>{verdict}</span>")


def verdict_card(code: str, name: str, result: dict) -> str:
    v = result.get("verdict", "추가확인")
    fg, bg = _STATUS.get(v, (MUTE, BEIGE))
    return f"""
<div style="background:{bg}; border:1px solid {fg}33; border-radius:12px; padding:12px 14px;">
  <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
    <span style="font-weight:600; font-size:14px; color:{INK};">
      <span style="font-family:monospace; color:{CARAMEL};">{code}</span>&nbsp;{name}</span>
    {status_pill(v)}
  </div>
  <div style="font-size:12px; color:{INK}; line-height:1.7;">
    <b>엔드포인트</b> {result.get('endpoint','-')}<br>
    <b>근거</b> {result.get('evidence','-')}<br>
    <b>조치</b> {result.get('remediation','-')}
  </div>
</div>
"""


def progress_grid(items, results: dict, selected: str, running: bool) -> str:
    """21칸 진행 그리드. 취약/양호/진행중/대기를 색으로."""
    cells = []
    for it in items:
        code = it["code"]
        if code in results:
            v = results[code]["verdict"]
            color = {"취약": VULN, "양호": GOOD}.get(v, CARAMEL)
        elif running and code == selected:
            color = CARAMEL
        elif code == selected:
            color = TAUPE
        else:
            color = WAIT
        cells.append(
            f"<div title='{code} {it['name']}' style='aspect-ratio:1; border-radius:4px;"
            f" background:{color}; display:flex; align-items:center; justify-content:center;"
            f" font-size:9px; color:#ffffffcc;'>{code}</div>")
    return ("<div style='display:grid; grid-template-columns:repeat(7,1fr);"
            " gap:4px;'>" + "".join(cells) + "</div>")


def kpi(label: str, value: str, color: str = INK) -> str:
    return f"""
<div style="background:{BEIGE}; border-radius:10px; padding:10px 12px;">
  <div style="font-size:11px; color:{MUTE};">{label}</div>
  <div style="font-size:22px; font-weight:600; color:{color};">{value}</div>
</div>
"""


def step_log(steps) -> str:
    tag_color = {"think": CARAMEL, "act": TAUPE, "obs": VULN, "verdict": GOOD}
    rows = []
    for tag, text in steps:
        c = tag_color.get(tag, MUTE)
        rows.append(
            f"<div><span style='color:{c}; font-weight:600;'>{tag}</span>"
            f" <span style='color:{INK};'>{text}</span></div>")
    body = "".join(rows) or f"<span style='color:{MUTE};'>대기 중 — 아직 로그 없음</span>"
    return (f"<div style='background:{CREAM}; border:1px solid {BORDER}; border-radius:10px;"
            f" padding:10px 12px; font-family:monospace; font-size:11px; line-height:1.9;'>"
            f"{body}</div>")
