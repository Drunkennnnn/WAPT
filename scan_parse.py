"""
스캔 에이전트 출력 파서.

browser-use 실행 history(에이전트가 마지막에 뱉은 결론 텍스트)를 app.py 가 기대하는
결과 dict 로 변환한다. agent_runner._run_agent 는 history_to_outcome() 만 호출하며,
_validate_findings 는 표시용 정제(clean_dash/strip_tail/strip_json_closer)를 재사용한다.

여기엔 프롬프트 조립(scan_prompt)이나 에이전트 구동(agent_runner)은 없다 —
'LLM 이 만든 텍스트를 결정적으로 읽어 구조화'하는 일만 한다.

의존성: checks.base(조치 폴백)만.
"""
import re


# ── history → 대시보드 계약 변환 ─────────────────────────
_VERDICTS = ("취약", "양호", "추가확인")


def history_to_outcome(history, target: str, code: str, max_rounds: int = 0) -> dict:
    """browser-use 의 실행 history 를 app.py 가 기대하는 dict 로 변환한다.

    history API 도 버전마다 다르다(final_result / model_actions / urls 등).
    없는 속성은 getattr 로 안전하게 건너뛴다.
    """
    final_text = str(_safe_call(history, "final_result") or "")
    n_steps = _safe_call(history, "number_of_steps") or 0
    errors = [e for e in (_safe_call(history, "errors") or []) if e]

    steps = []
    if n_steps:
        steps.append(("act", f"에이전트 {n_steps}스텝 수행 (행동·관찰은 Burp/브라우저에서 확인)"))
    # 종료 사유: max_steps 에 도달했으면 한도 소진(점검이 중간에 잘렸을 수 있음),
    #           아니면 에이전트가 스스로 완료(판단을 내리고 종료)한 것.
    if max_rounds and n_steps:
        if n_steps >= max_rounds:
            steps.append(("obs", f"종료 사유: max_steps({max_rounds}) 소진 — 스텝 한도에 걸려 중단됨. "
                                   "점검이 끝까지 안 됐으면 max rounds 를 올려라."))
        else:
            steps.append(("obs", f"종료 사유: 에이전트 자체 완료 ({n_steps}/{max_rounds} 스텝 사용, "
                                   "한도 여유 있음)."))
    for e in errors:
        steps.append(("obs", f"오류: {str(e)[:200]}"))
    if final_text:
        steps.append(("verdict", final_text[:300]))
    if not steps:
        steps = [("obs", "에이전트 실행 완료 — history 에서 상세를 추출하지 못함")]

    return {
        "steps": steps,
        "burp_requests": int(n_steps),   # 실제 Burp 요청 수는 Burp 에서 확인(스텝 수로 근사)
        "action": f"{code} 점검 완료" + (" (오류 있음)" if errors else ""),
        "result": {
            "verdict": _parse_verdict(final_text),
            "confidence": _parse_confidence(final_text),
            "endpoint": strip_tail(_parse_field(final_text, "엔드포인트")) or f"http://{target}/",
            "param": clean_dash(strip_tail(_parse_field(final_text, "삽입위치"))),
            "payload": clean_dash(strip_json_closer(_parse_field(final_text, "페이로드"))),
            "evidence": strip_tail(_parse_field(final_text, "근거")) or final_text or "(근거 없음)",
            "remediation": remediation_for(code, strip_tail(_parse_field(final_text, "조치"))),
            "findings": _parse_findings(final_text),
        },
    }


def _safe_call(obj, attr):
    fn = getattr(obj, attr, None)
    if fn is None:
        return None
    try:
        return fn() if callable(fn) else fn
    except Exception:
        return None


def _parse_verdict(text: str) -> str:
    m = re.search(r"판단\s*[:：]\s*(취약|양호|추가확인)", text or "")
    if m:
        return m.group(1)
    for v in _VERDICTS:          # 형식을 안 지켰으면 본문에서 찾아본다
        if v in (text or ""):
            return v
    return "추가확인"


def _parse_confidence(text: str) -> str:
    """결론에서 신뢰도(높음/중간/낮음)를 뽑는다. 없으면 빈 문자열."""
    m = re.search(r"신뢰도\s*[:：]\s*(높음|중간|낮음)", text or "")
    return m.group(1) if m else ""


# 발견목록 한 줄의 라벨 → 결과 dict 키 매핑
_FIND_KEYS = {"판정": "verdict", "삽입위치": "param", "유형": "type",
              "페이로드": "payload", "결과": "evidence", "엔드포인트": "endpoint"}


def _parse_findings(text: str) -> list[dict]:
    """'[발견목록]' 이후의 '- ...' 줄들을 포인트별 발견 dict 리스트로 파싱한다.

    각 줄: '- 판정: 취약 / 삽입위치: ... / 유형: ... / 페이로드: ... / 결과: ...'
    형식을 못 지켜도 깨지지 않게 최대한 느슨하게 뽑는다.
    """
    m = re.search(r"\[?발견\s*목록\]?\s*[:：]?\s*(.*)$", text or "", re.S)
    if not m:
        return []
    out = []
    for raw in m.group(1).splitlines():
        line = raw.strip()
        if not line.startswith(("-", "•", "·", "*")):
            continue
        line = line.lstrip("-•·* \t").strip()
        if not line or ":" not in line and "：" not in line:
            continue
        d = {}
        # 필드 구분자는 ' / '(양옆 공백) 뿐 — 공백 없는 '/'(URL·경로 안 슬래시)는
        # 구분자로 먹지 않게 공백을 필수로 둔다(삽입위치가 "http:" 로 잘리던 버그 수정).
        for chunk in re.split(r"\s+/\s+", line):
            chunk = chunk.replace("：", ":")
            if ":" not in chunk:
                continue
            k, v = chunk.split(":", 1)
            key = _FIND_KEYS.get(k.strip())
            if key:
                d[key] = v.strip()
        if not d:
            continue
        # 정규화
        d["verdict"] = d.get("verdict") or "추가확인"
        d["param"] = clean_dash(strip_tail(d.get("param", "")))
        d["payload"] = clean_dash(strip_json_closer(d.get("payload", "")))
        d["type"] = strip_tail(d.get("type", ""))
        d["evidence"] = strip_tail(d.get("evidence", ""))
        # 전부 빈 값이면 버림
        if any(d.get(k) for k in ("param", "payload", "evidence")):
            out.append({"verdict": d["verdict"], "param": d["param"],
                        "type": d["type"], "payload": d["payload"],
                        "evidence": d["evidence"]})
    return out


def _parse_field(text: str, label: str) -> str:
    # 다음 필드 경계도 ' / 라벨:' (양옆 공백) 로만 인식 — 값 안의 URL/경로 '/' 보존.
    m = re.search(rf"{label}\s*[:：]\s*(.+?)(?:\s+/\s+\w+\s*[:：]|$)", text or "")
    return m.group(1).strip() if m else ""


# 모델이 '조치 없음'류로 적는 값 — 폴백(주통기 근거)으로 대체할 신호
_NO_REMED = {"", "-", "--", "없음", "n/a", "N/A", "해당없음", "해당 없음",
             "(조치 권고 없음)", "조치 권고 없음"}


def remediation_for(code: str, parsed: str) -> str:
    """조치를 '항상' 채운다: ①모델이 의미있게 적었으면 그대로 → ②주통기 remediation_summary
    → ③_default_remediation → ④일반 문구(checks.base.remediation_for). 공란 금지."""
    parsed = (parsed or "").strip()
    if parsed and parsed not in _NO_REMED:
        return parsed
    try:
        from checks.base import remediation_for
        return remediation_for(code)
    except Exception:
        return "보안 설정·입력 검증·최소 권한 원칙을 적용해 해당 취약점을 제거한다."


def clean_dash(v: str) -> str:
    """모델이 '해당 없음'으로 적은 '-' / '없음' 등을 빈 문자열로 정규화한다."""
    s = (v or "").strip()
    return "" if s in ("-", "--", "없음", "n/a", "N/A", "해당없음", "해당 없음") else s


def strip_tail(s: str) -> str:
    """프로즈 필드 끝에 붙은 JSON 찌꺼기(닫는 따옴표/중괄호 등)를 제거한다.

    모델이 결론 한 줄을 통째로 JSON 문자열로 감싸 뱉으면, 마지막 필드(조치)에
    '...적용"}' 처럼 닫는 기호가 섞여 들어온다. 프로즈용 필드에만 쓴다(payload 제외).
    """
    return (s or "").strip().rstrip(" \t\r\n\"'}]")


def strip_json_closer(s: str) -> str:
    """payload 용: 끝의 '"}' 같은 JSON 종결부만 떼고 payload 원문은 보존한다.

    ({{7*7}} 같은 payload 를 상하게 하는 일반 rstrip 은 쓰지 않는다.)
    """
    s = (s or "").strip()
    for closer in ('"}', "'}", '"]', "']"):
        if s.endswith(closer):
            s = s[: -len(closer)].strip()
    # 양끝이 같은 따옴표로 감싸졌으면 한 겹만 벗긴다
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1]
    return s.strip()
