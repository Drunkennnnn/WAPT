"""주통기 결과(JSON/CSV)로 '빈 워드 보고서 양식'을 채운다.

채팅 에이전트의 fill_report 도구와, 사람이 직접 돌리는 용도 양쪽에서 쓰는 공용 모듈.

채우는 곳:
  ① '대상 별 취약점 요약' 표 — 실제 '취약/추가확인' 항목만 (코드·명칭·개수·취약여부)
  ② '취약점진단 상세결과' 4.1 섹션 — 실제 취약 항목 기준으로 블록을 '재구성'한다.
     (템플릿에 고정돼 있던 16개 상세 블록을 지우고, 실제 결과 항목으로 다시 만든다.
      첫 블록을 '원형(prototype)'으로 복제하므로 서식·스타일이 그대로 유지된다.)

의존성: python-docx. (requirements 에 docx 로 추가)
"""
from __future__ import annotations

import csv
import io
import json
import os
from copy import deepcopy

from docx import Document
from docx.oxml.ns import qn

# ── 스타일 이름(템플릿에서 확인) ───────────────────────────
STYLE_L3 = "본문 Level 3 Title [Ctl+3]"      # 항목 제목 (예: "SI SQL 인젝션 ... (중요도: 상)")
STYLE_L4 = "본문 Level 4 Title [Ctl+4]"      # 소제목 (문제점/관련 URL/해결방안)
STYLE_L1 = "본문 Level 1 Title [Ctl+1]"
STYLE_L2 = "본문 Level 2 Title [Ctl+2]"
SUMMARY_HEADER = ("항목 코드", "취약점 명칭", "개수", "취약 여부")

# 상세결과에 넣을 판정(양호는 제외)
DETAIL_VERDICTS = ("취약", "추가확인")


# ── 데이터 로드 ────────────────────────────────────────────
def load_results(path: str) -> dict:
    """결과 파일(.json 또는 .csv)을 {target, env, summary, results[...]} 로 읽는다."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return {"results": data}
        return data
    if ext == ".csv":
        with open(path, encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        return {"results": rows}
    raise ValueError(f"지원하지 않는 결과 형식: {ext}")


def results_from_bytes(name: str, data: bytes) -> dict:
    """업로드 바이트에서 결과를 읽는다(에이전트 도구용)."""
    ext = os.path.splitext(name)[1].lower()
    if ext == ".json":
        d = json.loads(data.decode("utf-8"))
        return d if isinstance(d, dict) else {"results": d}
    if ext == ".csv":
        rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
        return {"results": rows}
    raise ValueError(f"지원하지 않는 결과 형식: {ext}")


# ── 저수준 docx 헬퍼 ───────────────────────────────────────
def _p_style_name(p_el, doc) -> str:
    from docx.text.paragraph import Paragraph
    return Paragraph(p_el, doc).style.name


def _set_para_text(p_el, text: str) -> None:
    """<w:p> 안의 모든 run 을 지우고, 줄바꿈(\\n)을 <w:br/> 로 살려 한 run 으로 다시 쓴다.

    문단 스타일(pPr)은 보존되므로 서식은 유지된다.
    """
    for r in p_el.findall(qn("w:r")):
        p_el.remove(r)
    run = p_el.makeelement(qn("w:r"), {})
    lines = (text or "").split("\n")
    for i, line in enumerate(lines):
        if i:
            run.append(run.makeelement(qn("w:br"), {}))
        t = run.makeelement(qn("w:t"), {qn("xml:space"): "preserve"})
        t.text = line
        run.append(t)
    # pPr 뒤에 run 배치(문단 속성 다음)
    ppr = p_el.find(qn("w:pPr"))
    if ppr is not None:
        ppr.addnext(run)
    else:
        p_el.insert(0, run)


def _set_cell_text(tc_el, text: str) -> None:
    """표 셀(<w:tc>)의 첫 문단에 텍스트를 쓴다(나머지 문단은 비움)."""
    ps = tc_el.findall(qn("w:p"))
    if not ps:
        return
    _set_para_text(ps[0], text)
    for extra in ps[1:]:
        _set_para_text(extra, "")


# ── 요약 표 채우기 ────────────────────────────────────────
def _find_summary_table(doc):
    for t in doc.tables:
        hdr = tuple(c.text.strip() for c in t.rows[0].cells)
        if hdr == SUMMARY_HEADER:
            return t
    return None


def _fill_summary(doc, items: list[dict]) -> bool:
    t = _find_summary_table(doc)
    if t is None:
        return False
    tbl = t._tbl
    header_tr = t.rows[0]._tr
    proto_tr = t.rows[1]._tr if len(t.rows) > 1 else deepcopy(header_tr)
    # 헤더만 남기고 데이터 행 전부 제거
    for tr in list(tbl.findall(qn("w:tr")))[1:]:
        tbl.remove(tr)
    for it in items:
        tr = deepcopy(proto_tr)
        tcs = tr.findall(qn("w:tc"))
        n = len(it.get("findings") or [])
        vals = [it.get("code", ""), it.get("name", ""),
                str(n if n else (1 if it.get("verdict") == "취약" else 0)),
                it.get("verdict", "")]
        for tc, v in zip(tcs, vals):
            _set_cell_text(tc, v)
        tbl.append(tr)
    return True


# ── 상세결과 섹션 재구성 ──────────────────────────────────
def _detail_blocks(doc):
    """본문의 상세결과 블록들을 [(start_idx, elements[...]), ...] 로 끊어 돌려준다.

    블록 = Level3 제목부터 다음 Level3 제목(또는 Level1/2 제목) 직전까지의 연속 요소.
    돌려주는 건 body child element 리스트.
    """
    body = doc.element.body
    children = list(body.iterchildren())
    blocks = []
    cur = None
    for ch in children:
        if ch.tag == qn("w:p"):
            style = _p_style_name(ch, doc)
            if style == STYLE_L3:
                if cur is not None:
                    blocks.append(cur)
                cur = [ch]
                continue
            if style in (STYLE_L1, STYLE_L2) and cur is not None:
                blocks.append(cur)
                cur = None
                continue
        if cur is not None:
            cur.append(ch)
    if cur is not None:
        blocks.append(cur)
    return blocks


def _fill_one_block(elems, doc, item: dict) -> None:
    """원형에서 복제된 블록 요소들(elems)을 item 내용으로 채운다."""
    # 1) Level3 제목
    title = f"{item.get('code','')} {item.get('name','')} (중요도: 상)"
    _set_para_text(elems[0], title)

    # 2) '문제점' 다음의 본문 문단 / '해결방안' 다음의 본문 문단 / '관련 URL' 표
    section = None  # '문제점' | '관련 URL' | '해결방안'
    problem_done = remediation_done = False
    for el in elems[1:]:
        if el.tag == qn("w:p"):
            style = _p_style_name(el, doc)
            from docx.text.paragraph import Paragraph
            txt = Paragraph(el, doc).text.strip()
            if style == STYLE_L4:
                section = txt
                continue
            # 소제목 바로 뒤의 본문 문단에만 내용 주입
            if section == "문제점" and not problem_done:
                _set_para_text(el, _problem_text(item))
                problem_done = True
            elif section == "해결방안" and not remediation_done:
                _set_para_text(el, (item.get("remediation") or "").strip())
                remediation_done = True
        elif el.tag == qn("w:tbl"):
            _fill_url_table(el, doc, item)


def _problem_text(item: dict) -> str:
    ev = (item.get("evidence") or "").strip()
    head = []
    if item.get("endpoint"):
        head.append(f"대상 엔드포인트: {item['endpoint']}")
    if item.get("param"):
        head.append(f"입력 지점: {item['param']}")
    if item.get("payload"):
        head.append(f"페이로드: {item['payload']}")
    pre = "\n".join(head)
    return (pre + "\n\n" + ev).strip() if pre else ev


def _fill_url_table(tbl_el, doc, item: dict) -> None:
    """관련 URL 표(번호/경로/URL)를 findings 로 채운다."""
    trs = tbl_el.findall(qn("w:tr"))
    if not trs:
        return
    header_tr = trs[0]
    proto_tr = trs[1] if len(trs) > 1 else deepcopy(header_tr)
    for tr in trs[1:]:
        tbl_el.remove(tr)
    findings = item.get("findings") or []
    rows = []
    if findings:
        for f in findings:
            url = f.get("endpoint") or item.get("endpoint", "")
            path = f.get("param") or f.get("type") or ""
            rows.append((url, path))
    else:
        rows.append((item.get("endpoint", ""), item.get("param", "")))
    for i, (url, path) in enumerate(rows, 1):
        tr = deepcopy(proto_tr)
        tcs = tr.findall(qn("w:tc"))
        for tc, v in zip(tcs, (str(i), path, url)):
            _set_cell_text(tc, v)
        tbl_el.append(tr)


def _fill_details(doc, items: list[dict]) -> int:
    blocks = _detail_blocks(doc)
    if not blocks:
        return 0
    body = doc.element.body
    proto = [deepcopy(el) for el in blocks[0]]       # 첫 블록을 원형으로
    anchor = blocks[0][0]                            # 삽입 기준점(첫 블록의 시작)

    # 새 블록들을 anchor 앞에 순서대로 삽입
    prev = anchor
    inserted_first = False
    for item in items:
        new_block = [deepcopy(el) for el in proto]
        _fill_one_block(new_block, doc, item)
        for el in new_block:
            prev.addprevious(el)
    # 원래 블록(고정 16개) 전부 제거
    for blk in blocks:
        for el in blk:
            if el.getparent() is not None:
                body.remove(el)
    return len(items)


# ── 공개 API ───────────────────────────────────────────────
def detail_items(data: dict) -> list[dict]:
    """상세/요약에 넣을 항목(취약·추가확인) 목록을 결과 순서대로."""
    return [r for r in data.get("results", [])
            if (r.get("verdict") or "").strip() in DETAIL_VERDICTS]


def build_report(template_path: str, data: dict, out_path: str) -> dict:
    """빈 템플릿을 결과로 채워 out_path 로 저장하고 요약 정보를 돌려준다."""
    doc = Document(template_path)
    items = detail_items(data)
    summary_ok = _fill_summary(doc, items)
    n_detail = _fill_details(doc, items)
    doc.save(out_path)
    return {
        "out_path": out_path,
        "target": data.get("target"),
        "env": data.get("env"),
        "items": [it.get("code") for it in items],
        "summary_filled": summary_ok,
        "detail_filled": n_detail,
    }
