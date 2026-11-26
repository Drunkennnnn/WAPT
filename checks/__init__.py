"""결정적 점검(스크립트) 패키지.

대시보드/agent_runner 는 checks.run(code, target, options) 만 호출한다.
결정적으로 스크립트화된 항목(SCRIPT_CODES)이면 LLM 없이 즉시 점검하고, 같은
outcome dict 계약으로 돌려준다(=LLM 경로와 동일한 모양).
"""
from __future__ import annotations

from . import base
from .items import REGISTRY

SCRIPT_CODES = set(REGISTRY.keys())


def is_scriptable(code: str) -> bool:
    return (code or "").upper() in SCRIPT_CODES


def run(code: str, target: str, options: dict, add_step=None) -> dict:
    """결정적 항목 하나를 점검하고 outcome dict 를 돌려준다.

    add_step(tag, text): 진행 로그 콜백(없어도 됨). run_scan_live 가 scan_store 로
    흘리는 데 쓴다.
    """
    code = (code or "").upper()
    fn = REGISTRY.get(code)
    if fn is None:
        raise ValueError(f"스크립트 점검이 없는 항목: {code}")

    ctx = base.build_context(target, options, add_step=add_step)
    ctx.item = base.load_item_meta(code)
    tested = f"{code} 결정적 점검 — 페이지 {len(ctx.pages)} · 입력점 {len(ctx.points)}"
    try:
        findings = fn(ctx) or []
    except Exception as e:
        ctx.log("obs", f"점검 중 오류: {type(e).__name__}: {e}")
        findings = [base.Finding("추가확인", ctx.base_url, "", "",
                                 f"점검 스크립트 오류로 일부만 수행됨: {e}")]
    return base.aggregate(code, ctx, findings, tested)
