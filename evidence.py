"""증적(Evidence) 수집 — 결정적 체크가 남긴 요청/응답에서 '취약' 근거 원문을 뽑는다.

흐름:
  1) checks 의 결정적 체크를 돌린다(요청/응답이 ctx.txns 에 보관됨).
  2) 발견(Finding)마다, 그 payload 가 들어간 실제 요청/응답 트랜잭션을 찾아 원문으로 첨부.
  3) 항목별 증적 묶음(dict)을 돌려준다 — 대시보드 표시·보고서 생성 공용.

브라우저 라이브 진단과 별개다(그건 '보여주기', 이건 '재현 가능한 증적 원문').
"""
from __future__ import annotations

import time
from urllib.parse import unquote, urlparse

from checks import base
from checks.items import REGISTRY


def _match_txn(ctx, finding):
    """발견의 payload/엔드포인트에 해당하는 요청/응답 트랜잭션을 찾는다(가장 최근 일치).

    요청 URL/바디의 payload 는 URL 인코딩되어 있으므로 디코딩해 비교한다.
    엔드포인트 경로가 같은 트랜잭션 중, (payload 가 있으면) payload 를 포함한 것을 고른다.
    """
    pay = (finding.payload or "").strip()
    path = urlparse(finding.endpoint or "").path
    best = None
    for resp in ctx.txns:
        req = getattr(resp, "request", None)
        if req is None:
            continue
        if path and path not in (urlparse(req.url).path or ""):
            continue                          # 같은 엔드포인트만
        body = req.body
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        blob = unquote((req.url or "") + " " + (body or ""))
        if pay:
            if pay in blob:
                best = resp                    # payload 포함 → 확정 후보(최근 우선)
        else:
            best = resp                        # payload 없는 항목(쿠키·헤더 등)은 경로 일치로
    return best


def collect(code: str, target: str, options: dict, add_step=None) -> dict:
    """한 항목을 점검하고 증적 묶음을 돌려준다.

    반환:
      {
        "code", "name", "verdict",          # 종합 판정(최악)
        "evidences": [                       # 취약/추가확인 발견별 증적
            {"verdict","endpoint","param","payload","evidence",
             "request","response"},
        ],
        "remediation", "criteria",           # 주통기 근거
        "req_count", "elapsed",
      }
    """
    code = (code or "").upper()
    fn = REGISTRY.get(code)
    if fn is None:
        raise ValueError(f"결정적 점검이 없는 항목: {code}")

    t0 = time.time()
    ctx = base.build_context(target, options, add_step=add_step)
    ctx.item = base.load_item_meta(code)
    findings = fn(ctx) or []

    rank = {"취약": 2, "추가확인": 1, "양호": 0}
    worst = max(findings, key=lambda f: rank.get(f.verdict, 0), default=None)
    item = ctx.item or {}

    evidences = []
    for f in findings:
        if f.verdict == "양호":
            continue
        req_t, resp_t = base.dump_http(_match_txn(ctx, f))
        evidences.append({
            "verdict": f.verdict, "endpoint": f.endpoint, "param": f.param,
            "payload": f.payload, "evidence": f.evidence,
            "request": req_t, "response": resp_t,
        })

    return {
        "code": code,
        "name": (item.get("name") if item else code) or code,
        "verdict": worst.verdict if worst else "양호",
        "evidences": evidences,
        "remediation": (item.get("remediation_summary")
                        or base._default_remediation(code) or ""),
        "criteria": item.get("criteria") if item else None,
        "req_count": ctx.req_count,
        "elapsed": round(time.time() - t0, 1),
    }


def collect_many(codes, target: str, options: dict, add_step=None) -> list[dict]:
    """여러 항목 증적을 모은다(결정적 항목만)."""
    out = []
    for c in codes:
        c = (c or "").upper()
        if c not in REGISTRY:
            continue
        try:
            out.append(collect(c, target, options, add_step=add_step))
        except Exception as e:
            out.append({"code": c, "name": c, "verdict": "오류",
                        "evidences": [], "error": str(e)})
    return out
