"""
발표자료(33기 4조 중간발표) 스타일을 대시보드에 입히는 팔레트·렌더 헬퍼.

색값은 발표자료 슬라이드에서 직접 추출했다:
  크림 바탕 #FCFAF5 / 베이지 패널 #F4EEE4 / 에스프레소 본문 #3D2B1F
  토프 #7A7066 (버튼·활성 알약·CTA) / 캐러멜 #8F6741 (번호 뱃지·라벨)
상태색(취약/양호)은 발표자료가 흙톤 단색이라 밝은 UI 빨강·초록 대신
테라코타·세이지로 눌러 톤을 맞췄다.
"""

import math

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
  /* 코드 폰트 D2Coding (CDN; 실패 시 Consolas/monospace 로 폴백) */
  @import url('https://cdn.jsdelivr.net/gh/wan2land/d2coding/d2coding.css');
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
  /* 기본 버튼: 담백한 아웃라인(주황 남발 제거) */
  .stButton button, .stDownloadButton button, .stFormSubmitButton button {{
    background:{CARD} !important; color:{INK} !important;
    border:1px solid {BORDER} !important; border-radius:8px !important;
    font-weight:600 !important; box-shadow:none !important; transition:background .12s; }}
  .stButton button *, .stDownloadButton button *, .stFormSubmitButton button * {{
    color:{INK} !important; }}
  .stButton button:hover:enabled, .stDownloadButton button:hover:enabled,
  .stFormSubmitButton button:hover:enabled {{ background:{BEIGE} !important; }}
  /* 강조 버튼(type="primary")만 캐러멜 — 진단 시작·전송 등 핵심 액션 */
  .stButton button[kind="primary"], .stFormSubmitButton button[kind="primary"] {{
    background:{BTN} !important; color:#fff !important; border:none !important; }}
  .stButton button[kind="primary"] *, .stFormSubmitButton button[kind="primary"] * {{
    color:#fff !important; }}
  .stButton button[kind="primary"]:hover:enabled,
  .stFormSubmitButton button[kind="primary"]:hover:enabled {{ background:{BTN_D} !important; }}
  /* 비활성은 확실히 연하게 */
  .stButton button:disabled, .stFormSubmitButton button:disabled {{
    background:{BEIGE} !important; cursor:not-allowed; }}
  .stButton button:disabled * {{ color:{MUTE} !important; }}
  /* 테두리 컨테이너를 베이지 패널로 */
  div[data-testid="stVerticalBlockBorderWrapper"] {{
    background:{BEIGE}; border:1px solid {BORDER}; border-radius:14px; }}
  /* ── 작성 바(.wapt-bar) = 칩 한 줄 + 입력줄을 '하나의 둥근 바'로 ──
     Streamlit 1.59.1 엔 stVerticalBlockBorderWrapper 가 없고, 테두리는
     [data-testid=stVerticalBlock] 가 그린다(border 1px). 자식 결합자
     ':has(> stElementContainer .wapt-bar)' 로 '마커를 직접 품은 그 컨테이너'만 집고
     바깥 메인 블록(직접 자식이 stLayoutWrapper)은 제외한다. */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar){{
    border-radius:22px !important; background:{CARD} !important;
    padding:8px 14px !important; box-shadow:0 1px 4px rgba(61,43,31,.08); }}
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    div[data-testid="stTextInput"] input{{
    border:none !important; background:transparent !important; box-shadow:none !important;
    font-size:14px !important; }}
  /* ── popover 트리거 = '아이콘+라벨 pill'(전역; 앱 내 popover 는 컨트롤 칩뿐) ──
     통일된 높이(32px)·radius, 큰 ▾ 캐럿 제거, 라벨 절대 잘림 금지(nowrap).
     Streamlit 1.59.1 DOM: 트리거=stPopoverButton, 캐럿=stIconMaterial,
     라벨=stMarkdownContainer p. */
  [data-testid="stPopoverButton"]{{
    background:{BEIGE} !important; border:1px solid {BORDER} !important; box-shadow:none !important;
    height:30px !important; min-height:30px !important; padding:0 11px !important;
    border-radius:15px !important; white-space:nowrap !important;
    width:auto !important; max-width:none !important;
    display:inline-flex !important; align-items:center !important; justify-content:center !important; }}
  [data-testid="stPopoverButton"]:hover{{
    background:{WAIT} !important; border-color:{CARAMEL} !important; }}
  /* ▾ 캐럿 — 숨기지 말고 '아주 작고 흐리게' 1개만: "누르면 옵션이 열린다" 신호 */
  [data-testid="stPopoverButton"] [data-testid="stIconMaterial"]{{
    display:inline-flex !important; font-size:13px !important; color:{MUTE} !important;
    opacity:.5 !important; margin-left:3px !important; }}
  /* 라벨 2톤 — 필드명은 흐리게(MUTE), 값(**볼드**)은 진하게(INK): '항목: 값' 컨트롤처럼.
     작은 포인트·한 줄·ellipsis 잘림 금지. */
  [data-testid="stPopoverButton"] [data-testid="stMarkdownContainer"]{{
    overflow:visible !important; max-width:none !important; }}
  [data-testid="stPopoverButton"] [data-testid="stMarkdownContainer"] p{{
    font-size:11px !important; line-height:1 !important; margin:0 !important;
    color:{MUTE} !important; font-weight:600 !important; white-space:nowrap !important;
    overflow:visible !important; text-overflow:clip !important; }}
  [data-testid="stPopoverButton"] [data-testid="stMarkdownContainer"] p strong{{
    color:{INK} !important; font-weight:800 !important; }}
  /* 칩 줄 간격 축소 */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    [data-testid="stHorizontalBlock"]{{ gap:6px !important; align-items:center !important; }}
  /* ── 칩 컬럼을 '내용 폭'(flex:0 0 auto)으로 ──────────────────────────────
     Streamlit 기본 컬럼은 flex 1 1 <%> 라 폭이 고정돼 라벨이 길면 ellipsis 로
     잘린다(폰트 폭은 OS 마다 달라 헤드리스에선 안 잘려도 실브라우저에선 잘림).
     컬럼을 내용 폭으로 만들면 컬럼=칩폭 → 어떤 폰트에서도 잘리지 않는다. */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    [data-testid="stColumn"]{{ flex:0 0 auto !important; width:auto !important;
    min-width:0 !important; }}
  /* 단, 입력칸(폼 첫 컬럼)은 넓게 늘어나게 유지 */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    [data-testid="stForm"] [data-testid="stColumn"]:first-child{{
    flex:1 1 auto !important; width:auto !important; }}
  /* 전송 ↑ — 원형 강조 */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    .stFormSubmitButton button{{ border-radius:50% !important; width:40px; min-width:40px;
    height:40px; padding:0 !important; }}
  /* 진단 시작/중지(▶/⏸) — 칩 줄의 강조 아이콘 버튼, pill 높이에 맞춤 */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    .stButton button[kind="primary"]{{ height:32px !important; min-height:32px !important;
    border-radius:16px !important; padding:0 14px !important; }}
  /* 'Press Enter to submit form' 등 입력 힌트 숨김 */
  [data-testid="InputInstructions"]{{ display:none !important; }}
  /* Burp 토글 — 라벨 'Burp' pill 높이선 세로 가운데 + 'Bur/p' 세로 줄바꿈 금지(nowrap) */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    [data-testid="stToggle"]{{ min-height:30px; display:flex; align-items:center; }}
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-bar)
    [data-testid="stToggle"] label{{ white-space:nowrap !important; flex-wrap:nowrap !important; }}
  [data-testid="stToggle"] label [data-testid="stMarkdownContainer"]{{
    overflow:visible !important; max-width:none !important; }}
  [data-testid="stToggle"] label [data-testid="stMarkdownContainer"] p{{
    font-size:11px !important; margin:0 !important; color:{INK} !important;
    font-weight:700 !important; white-space:nowrap !important; }}
  /* 라이브 영상 iframe — st.iframe 에 넘긴 16:9 고정 치수(818x460)를 '그대로' 쓴다.
     aspect-ratio 로 높이를 재계산하지 않으므로 st.iframe height 와 어긋나지 않음
     → 박스 밖으로 넘치거나 아래 토글/Burp 줄과 겹치지 않는다. 좁으면 max-width 로만 축소. */
  [data-testid="stIFrame"]{{ display:block; width:100% !important; text-align:center;
    background:transparent; overflow:hidden; margin:0; }}
  [data-testid="stIFrame"] iframe{{ display:block; margin:0 auto; max-width:100% !important;
    border:1px solid {BORDER} !important; border-radius:10px; background:#000; }}
  /* 페이로드·URL 등 코드/기술 용어 — D2Coding + 라운딩 배경 */
  code, kbd, pre, tt, div[data-testid="stCode"], div[data-testid="stCode"] * {{
    font-family:'D2Coding','D2Coding ligature',Consolas,'Courier New',monospace !important; }}
  code {{ color:#5C3A21; background:{BEIGE}; padding:1px 6px; border-radius:6px;
    border:1px solid {BORDER}; font-size:.92em; font-weight:600; }}
  div[data-testid="stCode"] {{ border-radius:8px; }}
</style>
"""


def panel_label(text: str) -> str:
    return f"<div class='panel-label'>{text}</div>"


def usage_donut(used, limit, *, empty: bool = False, size: int = 116) -> str:
    """API 사용량 도넛(인라인 SVG, 차트 라이브러리 X).

    - 한도 있는 키: used/limit 비율을 전경 링 각도로. 임계 70%/90% 색 전환
      (초록→캐러멜→테라코타). 홀 가운데에 사용률 % + '$used/$limit'.
    - 무제한/무료등급: 비율 불가 → 중립색 링 + '$used' + '무제한'(억지 100% 금지).
    - empty(조회 전): 배경 링만 + '—/미조회'.
    """
    r = size / 2 - 11
    c = size / 2
    circ = 2 * math.pi * r
    has_ratio = (not empty and isinstance(limit, (int, float)) and limit > 0
                 and isinstance(used, (int, float)))
    if empty:
        col, dash, big, small = BORDER, 0.0, "—", "미조회"
    elif has_ratio:
        pct = max(0.0, min(1.0, used / limit))
        col = VULN if pct >= 0.9 else (BTN if pct >= 0.7 else GOOD)
        dash = circ * pct
        big = f"{pct * 100:.0f}%"
        small = f"${used:.2f}/${limit:.0f}"
    else:  # 무제한·무료등급: 사용액만
        col = TAUPE
        dash = 0.0
        big = f"${used:.2f}" if isinstance(used, (int, float)) else "—"
        small = "무제한"
    fg = ("" if dash <= 0 else
          f"<circle cx='{c}' cy='{c}' r='{r}' fill='none' stroke='{col}'"
          f" stroke-width='11' stroke-linecap='round'"
          f" stroke-dasharray='{dash:.2f} {circ:.2f}'"
          f" transform='rotate(-90 {c} {c})'/>")
    return (
        f"<div style='display:flex; justify-content:center; margin:6px 0 2px;'>"
        f"<svg width='{size}' height='{size}' viewBox='0 0 {size} {size}'>"
        f"<circle cx='{c}' cy='{c}' r='{r}' fill='none' stroke='{BEIGE}'"
        f" stroke-width='11'/>{fg}"
        f"<text x='{c}' y='{c - 2}' text-anchor='middle' dominant-baseline='middle'"
        f" font-size='22' font-weight='700' fill='{INK}'>{big}</text>"
        f"<text x='{c}' y='{c + 18}' text-anchor='middle' dominant-baseline='middle'"
        f" font-size='10' fill='{MUTE}'>{small}</text>"
        f"</svg></div>")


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
    # 진단 중 나오는 문구는 맑은 고딕(가독성). 코드/URL 은 개별 code 태그가 D2Coding 처리.
    return (f"<div style='background:{CREAM}; border:1px solid {BORDER}; border-radius:10px;"
            f" padding:10px 12px; font-family:\"Malgun Gothic\",\"맑은 고딕\",sans-serif;"
            f" font-size:12px; line-height:1.9;'>{body}</div>")
