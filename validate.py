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
import time
from urllib.parse import urlparse, parse_qs

from checks import base

# 검증은 점검용보다 '조금 더 여유 있는' 타임아웃을 쓴다(DB 부하로 느린 응답 대비).
_VALIDATE_TIMEOUT = 15.0
_RETRIES = 2            # 응답 없음(타임아웃/일시 오류) 시 재시도 횟수(backoff)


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


def _infer_param(f: dict, pt) -> str:
    """삽입위치(param)를 공란으로 두지 않는다. ①매칭된 입력지점의 실제 파라미터명(pt.inject)
    → ②엔드포인트 쿼리키 → ③'미상'. (빈칸 금지)"""
    if pt is not None and (pt.inject or "").strip():
        return pt.inject.strip()
    cur = _param_name(f.get("param") or "")
    if cur:
        return cur
    qs = parse_qs(urlparse(f.get("endpoint") or "").query)
    if qs:
        return next(iter(qs.keys()))
    return "미상"


def _send_retry(pt, ctx, payload):
    """응답 없음(타임아웃/일시 오류) 시 backoff 재시도. (resp, timed_out) 반환."""
    for attempt in range(_RETRIES + 1):
        resp = pt.send(ctx, payload)
        if resp is not None:
            return resp, False
        if attempt < _RETRIES:
            time.sleep(0.6 * (attempt + 1))     # 0.6s, 1.2s backoff
    return None, True


def validate(code: str, findings: list[dict], target: str, options: dict,
             add_step=None) -> list[dict]:
    """각 발견을 재전송해 재현 여부 + 실제 req/resp 를 붙인다(findings 를 제자리 갱신).

    - 삽입위치/엔드포인트는 '결정적 입력지점'(pt.inject/pt.url)으로 백필해 공란을 없앤다.
    - 검증 전용 여유 타임아웃 + backoff 재시도로 DB 부하·일시 지연을 완화한다.
    - 타임아웃이면 reproduced=None 과 함께 사유(repro_note)를 남긴다(보류 뜻 명확화).
    """
    if not findings:
        return findings
    try:
        ctx = base.build_context(target, options, add_step=add_step)
        ctx.timeout = max(getattr(ctx, "timeout", 8.0), _VALIDATE_TIMEOUT)
    except Exception:
        # 컨텍스트 구성 실패여도 최소한 삽입위치 공란은 '미상'으로 채운다
        for f in findings:
            f.setdefault("reproduced", None)
            f["param"] = _infer_param(f, None)
        return findings

    for f in findings:
        orig = _param_name(f.get("param") or "")
        epath = urlparse(f.get("endpoint") or "").path
        # 원래 삽입위치/엔드포인트 단서가 있을 때만 매칭(공란이면 임의 '첫 지점'에 엉뚱히
        # 붙지 않게 한다). 단서 없으면 쿼리키 유추 → '미상'.
        pt = _match_point(ctx, f) if (orig or epath) else None
        f["param"] = _infer_param(f, pt)
        if pt is not None and (pt.url or "").strip():
            f["endpoint"] = f.get("endpoint") or pt.url
        payload = (f.get("payload") or "").strip()
        if not payload:
            f.setdefault("reproduced", None)
            f["repro_note"] = "페이로드 없음 — 재전송 불가"
            continue
        if pt is None:
            f["reproduced"] = None          # 입력 지점 못 찾음 → 재현 시도 불가
            f["repro_note"] = ("삽입위치 불명 — 재현 시도 불가(삽입위치 미상)"
                               if not orig else "대응 입력지점 미발견 — 재현 시도 불가")
            continue
        resp, timed_out = _send_retry(pt, ctx, payload)
        if timed_out:
            f["reproduced"] = None          # 타임아웃 → 보류(안전 아님)
            f["repro_note"] = "검증 타임아웃(응답 없음) — 재현 보류"
            continue
        req_t, resp_t = base.dump_http(resp)
        f["request"] = req_t
        f["response"] = resp_t
        body = (resp.text if resp is not None else "") or ""
        sig = _signature(code, body)
        if not sig and payload and payload in body:
            sig = "payload 가 응답에 그대로 반사됨"
        f["reproduced"] = bool(sig)
        f["repro_evidence"] = sig or ""
        if sig:
            f["repro_note"] = f"재현됨 — {sig}"[:120]
        else:
            f["repro_note"] = "재전송했으나 취약 시그니처 미재현(오탐 의심)"
    return findings


def summarize(findings: list[dict]) -> dict:
    """재현 집계 — 대시보드 표시용."""
    rep = sum(1 for f in findings if f.get("reproduced") is True)
    failed = sum(1 for f in findings if f.get("reproduced") is False)
    skipped = sum(1 for f in findings if f.get("reproduced") is None)
    timeouts = sum(1 for f in findings
                   if f.get("reproduced") is None and "타임아웃" in (f.get("repro_note") or ""))
    return {"reproduced": rep, "failed": failed, "skipped": skipped,
            "timeouts": timeouts, "total": len(findings)}
