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
  /* 채팅 입력 — 아이콘 + 입력줄 + 전송을 '하나의 둥근 바'로 보이게.
     (입력 바는 제어 박스와 '분리된 별도 컨테이너'라 :has 가 이것만 잡는다) */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar){{
    border-radius:26px !important; background:{CARD} !important;
    padding:2px 10px !important; box-shadow:0 1px 4px rgba(61,43,31,.08); }}
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    div[data-testid="stTextInput"] input{{
    border:none !important; background:transparent !important; box-shadow:none !important; }}
  /* 아래 칩: 흰 알약 아님 — 투명·아이콘만(흰 박스·▾ 캐럿 제거) */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    [data-testid="stPopover"] button{{
    background:transparent !important; border:none !important; box-shadow:none !important;
    border-radius:9px !important; padding:2px 6px !important;
    justify-content:center !important; text-align:center !important;
    min-width:36px !important; min-height:32px !important; }}
  /* 아이콘 글리프 크게·또렷(INK) */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    [data-testid="stPopover"] button [data-testid="stMarkdownContainer"] p{{
    font-size:18px !important; line-height:1 !important; margin:0 !important;
    color:{INK} !important; font-weight:600 !important; }}
  /* popover 기본 ▾ 캐럿(material/svg) 숨김 — 아이콘만 남긴다 */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    [data-testid="stPopover"] button [data-testid="stIconMaterial"],
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    [data-testid="stPopover"] button svg{{ display:none !important; }}
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    [data-testid="stPopover"] button:hover{{ background:{BEIGE} !important; }}
  /* 칩 줄 위아래 여백 축소(바 안쪽 테두리처럼 붙게) */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    [data-testid="stHorizontalBlock"]{{ gap:4px !important; }}
  /* 전송 ↑ — 원형 강조 */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-inputbar)
    .stFormSubmitButton button{{ border-radius:50% !important; width:40px; min-width:40px;
    height:40px; padding:0 !important; }}
  /* 'Press Enter to submit form' 등 입력 힌트 숨김 */
  [data-testid="InputInstructions"]{{ display:none !important; }}
  /* 설정 줄 컨트롤 — 바 트리거를 '아이콘만'으로: 흰 박스·테두리·그림자·▾ 캐럿 제거,
     아이콘 글리프 확대. 팝오버 '내부'(stPopoverBody)는 별도 서피스라 영향 없음. */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stPopover"] button,
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    .stButton button:not([kind="primary"]){{
    background:transparent !important; border:none !important; box-shadow:none !important;
    width:100% !important; min-width:40px; height:40px !important; padding:0 !important;
    border-radius:10px !important;
    display:flex; align-items:center; justify-content:center; }}
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stPopover"] button:hover,
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    .stButton button:not([kind="primary"]):hover:enabled{{ background:{BEIGE} !important; }}
  /* 강조(진단 시작 ▶) 버튼: 캐러멜 유지·아이콘만·정사각 */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    .stButton button[kind="primary"]{{
    width:100% !important; min-width:40px; height:40px !important; padding:0 !important;
    border-radius:10px !important;
    display:flex; align-items:center; justify-content:center; }}
  /* 아이콘 글리프 크게 (비강조=INK, 강조=흰색) */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stPopover"] button [data-testid="stMarkdownContainer"] p,
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    .stButton button:not([kind="primary"]) [data-testid="stMarkdownContainer"] p{{
    font-size:19px !important; line-height:1 !important; margin:0 !important;
    color:{INK} !important; }}
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    .stButton button[kind="primary"] [data-testid="stMarkdownContainer"] p{{
    font-size:18px !important; line-height:1 !important; margin:0 !important;
    color:#fff !important; }}
  /* popover 기본 ▾ 캐럿(material/svg) 숨김 */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stPopover"] button [data-testid="stIconMaterial"],
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stPopover"] button svg{{ display:none !important; }}
  /* Burp 토글(🛡) — 세로 가운데 + 라벨 이모지 확대, 캐럿 없음 */
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stToggle"]{{ display:flex; align-items:center; min-height:40px; }}
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stToggle"] label{{ gap:4px !important; }}
  div[data-testid="stVerticalBlockBorderWrapper"]:has(.wapt-ctrlbar)
    [data-testid="stToggle"] label [data-testid="stMarkdownContainer"] p{{
    font-size:17px !important; margin:0 !important; }}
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
