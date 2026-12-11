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
BORDER = "#E7DFD2"    # 헤어라인(가는 선)
PANEL_BORDER = "#A6916A"  # 패널 테두리 — 진한 톤(배경과 확실히 대비)
PANEL_BG = "#F3ECDD"  # 패널 '안' 배경 — 연한 베이지(페이지 크림보다 살짝 진해 구분되되 은은)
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
  .panel-label {{ font-size: 13px; letter-spacing: .06em; color: {CARAMEL};
    text-transform: uppercase; margin-bottom: 10px; font-weight: 700; }}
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
  /* 모든 버튼 '투명' + 아이콘 위주(배경·테두리 없음, hover 때만 옅은 베이지).
     팝오버 트리거(stPopoverButton)도 같은 버튼이라 함께 투명 처리 — 결과 '진단 요약'의
     내보내기/삭제가 흰 상자로 남지 않게. */
  .stButton button, .stDownloadButton button, .stFormSubmitButton button,
  [data-testid="stPopoverButton"] {{
    background:transparent !important; color:{INK} !important;
    border:1px solid transparent !important; border-radius:8px !important;
    font-weight:600 !important; box-shadow:none !important; transition:background .12s; }}
  .stButton button *, .stDownloadButton button *, .stFormSubmitButton button *,
  [data-testid="stPopoverButton"] * {{ color:{INK} !important; }}
  .stButton button:hover:enabled, .stDownloadButton button:hover:enabled,
  .stFormSubmitButton button:hover:enabled,
  [data-testid="stPopoverButton"]:hover:enabled {{ background:{BEIGE} !important; }}
  /* 팝오버 트리거의 ▾ 캐러멜만 숨김. 팝오버 안 아이콘(stIconMaterial)은 ▾ 캐러멜뿐이고
     (라벨 아이콘은 아래 role=img 글리프라 다른 요소), 목록의 접이식은 stExpander 라
     여기 영향 없음 → 항목별 결과의 › 는 그대로 유지된다. */
  [data-testid="stPopoverButton"] [data-testid="stIconMaterial"] {{ display:none !important; }}
  /* 라벨에 넣은 :material/…: 는 role=img 글리프(Material Symbols, 기본 14px)로 렌더된다.
     '기능 버튼'이라 눈에 확 띄도록 크게 키운다(상태 줄·결과 요약·파일 행 등 공통). */
  .stButton button span[role="img"],
  .stDownloadButton button span[role="img"],
  .stFormSubmitButton button span[role="img"],
  [data-testid="stPopoverButton"] span[role="img"] {{ font-size:38px !important; line-height:1; }}
  /* icon= 파라미터 아이콘(사이드바 네비 등)은 stIconMaterial — 글씨(16px)와 어울리게 */
  [data-testid="stSidebar"] .stButton button [data-testid="stIconMaterial"] {{ font-size:22px !important; }}
  /* 팝오버 본문 안 형식 선택(아이콘+글자)의 아이콘은 글자와 어울리게 작게 */
  [data-testid="stPopoverBody"] .stDownloadButton button span[role="img"] {{ font-size:20px !important; }}
  /* 접이식(expander) 라벨에 아이콘만 넣은 경우(진행 로그=터미널) — 글리프를 키운다.
     결과 항목 expander 는 라벨이 '텍스트'(유니코드 점 포함)라 role=img 글리프가 없어
     영향 없음(아이콘만 넣은 로그 expander 에만 적용). */
  [data-testid="stExpander"] summary span[role="img"] {{ font-size:22px !important; }}
  /* 강조 버튼(type="primary", 예: 시작) — 투명 배경 + 캐러멜 아이콘 */
  .stButton button[kind="primary"], .stFormSubmitButton button[kind="primary"] {{
    background:transparent !important; color:{BTN} !important; border:1px solid transparent !important; }}
  .stButton button[kind="primary"] *, .stFormSubmitButton button[kind="primary"] * {{
    color:{BTN} !important; }}
  .stButton button[kind="primary"]:hover:enabled,
  .stFormSubmitButton button[kind="primary"]:hover:enabled {{ background:{BEIGE} !important; }}
  /* 비활성 — 투명 배경 + 흐린 아이콘 */
  .stButton button:disabled, .stDownloadButton button:disabled,
  .stFormSubmitButton button:disabled {{ background:transparent !important; cursor:not-allowed; }}
  .stButton button:disabled *, .stDownloadButton button:disabled * {{ color:{MUTE} !important; }}
  /* 사이드바 활성 네비(진단/결과/파일 중 현재)는 예외로 캐러멜 채움 유지 */
  [data-testid="stSidebar"] .stButton button[kind="primary"] {{
    background:{BTN} !important; color:#fff !important; }}
  [data-testid="stSidebar"] .stButton button[kind="primary"] * {{ color:#fff !important; }}
  /* 패널(st.container(border=True)) — 안 배경을 페이지보다 진하게({PANEL_BG}) + 굵은(4px)
     진한 테두리로 '안(패널)과 밖(페이지)' 색을 확실히 구분. 모든 페이지 공통.
     ※ Streamlit 1.67 은 테두리를 stVerticalBlock 이 그리는데 '테두리 있는 컨테이너'만
       집을 안정적 선택자가 없다(emotion 해시는 버전마다 바뀜). 그래서 app.py 가 패널마다
       넣는 마커(.wapt-panel)를 stable testid 와 함께 :has 로 집어 '그 컨테이너'만 꾸민다. */
  [data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .wapt-panel){{
    background:{PANEL_BG} !important; border:1px solid {PANEL_BORDER} !important;
    border-radius:12px !important; }}
  /* 마커 자체는 자리를 차지하지 않게 숨긴다(:has 는 display:none 이어도 매칭됨) */
  [data-testid="stElementContainer"]:has(> [data-testid="stMarkdown"] .wapt-panel){{
    display:none !important; }}
  /* 'Press Enter to submit form' 등 입력 힌트 숨김 */
  [data-testid="InputInstructions"]{{ display:none !important; }}
  /* 사이드바 네비 버튼(진단/결과/파일) — 단색 아이콘+볼드, 글씨 키우고 왼쪽 정렬.
     투명 2px 테두리로 활성·비활성 크기 통일. */
  [data-testid="stSidebar"] .stButton button{{
    font-size:16px !important; font-weight:700 !important;
    justify-content:flex-start !important; padding:8px 12px !important;
    border:2px solid transparent !important; }}
  [data-testid="stSidebar"] .stButton button *{{
    font-size:16px !important; font-weight:700 !important; }}
  /* 비활성(secondary) 항목 — 배경·테두리 모두 투명(텍스트+아이콘만). 활성(진단)은 캐러멜 유지 */
  [data-testid="stSidebar"] .stButton button[kind="secondary"]{{
    background:transparent !important; border-color:transparent !important; box-shadow:none !important; }}
  [data-testid="stSidebar"] .stButton button[kind="secondary"]:hover:enabled{{
    background:{BEIGE} !important; }}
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
    # ※ 테두리 없음 — 이 로그는 테두리 있는 expander 안에 들어가므로, 자체 테두리를 두면
    #   expander 밑변과 선이 겹쳐(이중선) 보인다. 프레임은 expander 가 그린다.
    return (f"<div style='font-family:\"Malgun Gothic\",\"맑은 고딕\",sans-serif;"
            f" font-size:12px; line-height:1.9;'>{body}</div>")
