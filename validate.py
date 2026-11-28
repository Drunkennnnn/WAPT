"""검증(재현) 파이프라인 — LLM 발견을 '결정적으로 재전송'해 실제 req/resp 로 뒷받침한다.

왜: 브라우저 LLM 경로의 발견(findings: endpoint/param/payload)은 '모델 자기보고'라
환각 여지가 있다. 이 모듈은 그 payload 를 '그 입력 지점에' Burp 경유로 '그대로 다시 보내'
  - 실제 요청/응답 원문을 캡처하고(checks.base.dump_http),
  - 취약 시그니처(또는 payload 반사)가 재현되는지 확인한다.
프롬프트의 소프트 '검증 지시'를 코드 파이프라인으로 대체한다(재현성 100%, 추가 LLM 비용 0).

결과: 각 finding 에 reproduced(True/False/None)·request·response·repro_evidence 를 붙여 돌려준다.
  - True  : 재전송에서 취약 시그니처 재현됨(강한 근거)
  - False : 재전송했으나 시그니처 없음(오탐 의심 → 신뢰도 하향 판단 근거)
  - None  : 매칭되는 입력 지점을 못 찾아 재현을 '시도하지 못함'(판단 보류)
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from checks import base


def _param_name(raw: str) -> str:
    """'joinAction.do?MEMBER_ID' / 'q=keyword' / 'MEMBER_ID' → 파라미터명만 추출."""
    s = (raw or "").strip()
    if not s:
        return ""
    # 마지막 구분자 뒤 토큰(파라미터명) — ?,&,=,/,공백 기준
    return re.split(r"[?&=/\s]+", s)[-1].strip()


def _match_point(ctx, f: dict):
    """발견(endpoint/param)에 대응하는 입력 지점(InputPoint)을 찾는다(없으면 None)."""
    pname = _param_name(f.get("param") or "")
    epath = urlparse(f.get("endpoint") or "").path
    # 1) 파라미터명 + 엔드포인트 경로가 맞는 지점
    for pt in ctx.points:
        if pname and pname.lower() != (pt.inject or "").lower():
            continue
        if epath and epath not in (urlparse(pt.url).path or ""):
            continue
        return pt
    # 2) 파라미터명만 일치
    if pname:
        for pt in ctx.points:
            if pname.lower() == (pt.inject or "").lower():
                return pt
    # 3) 엔드포인트 경로만 일치(파라미터 불명확)
    if epath:
        for pt in ctx.points:
            if epath in (urlparse(pt.url).path or ""):
                return pt
    return None


def _signature(code: str, body: str) -> str | None:
    """항목 유형에 맞는 '취약 시그니처'가 응답 본문에 있으면 그 문자열을 돌려준다."""
    code = (code or "").upper()
    if code == "SI":
        return base.has_sql_error(body)
    if code in ("EP", "CI"):
        return base.has_stack_trace(body)   # CI 의 평가/오류 흔적은 payload 반사로 별도 확인
    if code == "FD":
        for rx, label in ((base._PASSWD, "/etc/passwd"),
                          (base._WININI, "win.ini"),
                          (base._WEBINF, "WEB-INF/web.xml")):
            if rx.search(body or ""):
                return f"민감 파일 노출({label})"
    return None


def validate(code: str, findings: list[dict], target: str, options: dict,
             add_step=None) -> list[dict]:
    """각 발견을 재전송해 재현 여부 + 실제 req/resp 를 붙인다(findings 를 제자리 갱신)."""
    if not findings:
        return findings
    try:
        ctx = base.build_context(target, options, add_step=add_step)
    except Exception:
        return findings

    for f in findings:
        payload = (f.get("payload") or "").strip()
        if not payload:
            f.setdefault("reproduced", None)
            continue
        pt = _match_point(ctx, f)
        if pt is None:
            f["reproduced"] = None          # 입력 지점 못 찾음 → 재현 시도 불가
            continue
        resp = pt.send(ctx, payload)
        req_t, resp_t = base.dump_http(resp)
        f["request"] = req_t
        f["response"] = resp_t
        body = (resp.text if resp is not None else "") or ""
        sig = _signature(code, body)
        if not sig and payload and payload in body:
            sig = "payload 가 응답에 그대로 반사됨"
        f["reproduced"] = bool(sig)
        f["repro_evidence"] = sig or ""
    return findings


def summarize(findings: list[dict]) -> dict:
    """재현 집계 — 대시보드 표시용."""
    rep = sum(1 for f in findings if f.get("reproduced") is True)
    failed = sum(1 for f in findings if f.get("reproduced") is False)
    skipped = sum(1 for f in findings if f.get("reproduced") is None)
    return {"reproduced": rep, "failed": failed, "skipped": skipped,
            "total": len(findings)}
