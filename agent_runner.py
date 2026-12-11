"""
에이전트 연결 지점 (STUB / 연결 전 데모).

여기가 DeepSeek + browser-use + Burp 가 실제로 붙는 유일한 자리다.
대시보드(app.py)는 이 모듈의 start_scan() 만 호출하고, 진단 자체는 하지 않는다.
이 파일을 실제로 구현해 돌리는 주체는 사용자(팀)이며, 대시보드/이 스캐폴드는
그 조작·관측 틀만 제공한다.

────────────────────────────────────────────────────────────
DEMO = True  → 더미 데이터로 UI 가 돌아간다 (지금 상태).
DEMO = False → _real_scan() 을 호출한다 (아직 미구현, 설계 메모만 있음).
────────────────────────────────────────────────────────────
"""

import asyncio
import os
import re

from config import get_settings, require_api_key
from scan_prompt import build_task, build_free_task
from scan_parse import history_to_outcome, clean_dash, strip_tail, strip_json_closer

# 기본은 데모(더미 데이터). 실제 진단을 켜려면 .env 에 DEMO=0 (또는 false/no/off).
DEMO = os.getenv("DEMO", "1").strip().lower() not in ("0", "false", "no", "off")

# 프로세스 시작 시 1회: 이전 실행에서 남은 임시 크롬 프로필을 일괄 청소한다.
# (비정상 종료로 TEMP 에 scan-chrome-* 가 쌓여 디스크를 채우는 걸 막는다)
try:
    import live_browser as _lb
    _swept = _lb.sweep_profiles()
    if _swept:
        print(f"[cleanup] 남은 임시 크롬 프로필 {_swept}개 정리")
except Exception:
    pass


def start_scan(target: str, item_code: str, max_rounds: int, options: dict) -> dict:
    """한 항목을 점검하고 결과(dict)를 돌려준다.

    반환 형식(대시보드가 기대하는 계약):
      {
        "steps": [(tag, text), ...],     # 라이브 스텝 로그 (tag: think/act/obs/verdict)
        "burp_requests": int,            # 이번 점검에서 늘어난 Burp 요청 수
        "action": str,                   # 현재 상태 한 줄
        "result": {                      # 결과 패널에 들어갈 항목 판단
            "verdict": "양호|취약|추가확인",
            "endpoint": str,
            "evidence": str,             # criteria 근거
            "remediation": str,         # remediation_methods 근거
        },
      }
    """
    if DEMO:
        return _demo_outcome(target, item_code)
    return _real_scan(target, item_code, max_rounds, options)


# ── 라이브 스텝 스트리밍 (백그라운드 스레드에서 호출) ─────────
import logging  # noqa: E402  (라이브 러너에서만 쓰는 지역적 의존)


# 공격 페이로드 흔적 — 이게 코드에 보이면 '공격 시도'로 표시(우선순위 최상).
_ATTACK_MARKS = (
    "' or ", "'or", "\" or ", " or 1=1", "1=1", "union select", "' and ",
    "<script", "onerror=", "onload=", "javascript:", "alert(", "../", "..%2f",
    "..\\", "%00", "; ls", "| ls", "&&", "sleep(", "waitfor delay", "benchmark(",
    "etc/passwd", "cmd.exe", "{{", "${",
)


def _short_url(u: str) -> str:
    """http://host/a/b.do?x=1 → /a/b.do (사람이 보기 쉽게 경로만)."""
    try:
        from urllib.parse import urlparse
        p = urlparse(u)
        path = p.path or "/"
        return path + ("?…" if p.query else "")
    except Exception:
        return u[:60]


def _describe_code(code: str) -> str | None:
    """에이전트의 한 스텝 코드를 '사람이 읽는 한 줄(~하는 중)'로 바꾼다.

    - 코드 원문은 절대 그대로 내보내지 않는다.
    - import 만 있는 줄·단순 디버그 출력처럼 '의미 없는 준비 코드'는 None 을 돌려
      로그에서 걸러낸다(호출부가 None 이면 스텝을 추가하지 않음).
    """
    stripped = code.strip()
    low = stripped.lower()

    # 0) 의미 없는 준비/디버그 줄 → 숨김(None)
    if re.match(r"^(import|from)\s", low):            # import json, time ...
        return None
    if re.fullmatch(r"print\([^\n]*\)", stripped) and not any(
            k in low for k in ("payload", "select", "union", "script", "http",
                               "post", "cookie", "uid=", "error")):
        return None                                   # 단순 디버그 출력

    # 1) 공격 — 페이로드가 섞였거나, 공격성 HTTP 요청
    if any(mk in low for mk in _ATTACK_MARKS):
        return "🔺 공격 페이로드 넣는 중"
    if any(k in low for k in ("post_raw(", "send_http", "requests.post",
                              "requests.request", ".post(")):
        m = re.search(r"['\"](/[^'\"]*)['\"]", code)
        return "🔺 공격 요청 보내는 중" + (f" → {m.group(1)}" if m else "")

    # 2) 브라우저로 직접 하는 행동(눈에 보이는 것)
    m = re.search(r"goto_url\(\s*['\"]([^'\"]+)['\"]", code)
    if m:
        return f"페이지 여는 중 → {_short_url(m.group(1))}"
    if "new_tab(" in low:
        return "새 탭 여는 중"
    m = re.search(r"(?:click_sel|click)\(\s*['\"]([^'\"]+)['\"]", code)
    if m:
        return f"버튼·링크 누르는 중 → {m.group(1)}"
    m = re.search(r"type_text\(\s*['\"][^'\"]*['\"]\s*,\s*['\"]([^'\"]*)['\"]", code)
    if m:
        v = m.group(1)
        return f"입력칸에 값 넣는 중: '{v[:30]}'" if v else "입력칸에 값 넣는 중"
    if "type_text(" in low:
        return "입력칸에 값 넣는 중"
    if re.search(r"\.submit\(|requestsubmit|form\.submit", low):
        return "입력 양식 제출하는 중"

    # 3) 요청 보내 응답 확인(비공격성 GET 등)
    if any(k in low for k in ("get_raw(", "requests.get")) or (
            ".get(" in low and "page_info" not in low):
        m = re.search(r"['\"](/[^'\"]*)['\"]", code)
        return "요청 보내 응답 보는 중" + (f" → {m.group(1)}" if m else "")

    # 4) 정보 조회·수집
    if "getallcookies" in low or "cookie" in low:
        return "쿠키 확인하는 중"
    if "cdp('network" in low or 'cdp("network' in low:
        return "네트워크 정보 보는 중"
    if "localstorage" in low or "sessionstorage" in low or "cdp('storage" in low:
        return "브라우저 저장소 보는 중"
    if "cdp(" in low:
        return "브라우저 제어하는 중"
    if "queryselectorall('form'" in low or "'form')" in low \
            or 'queryselectorall("form"' in low:
        return "입력 양식(폼) 찾는 중"
    if "queryselectorall('a'" in low or 'queryselectorall("a"' in low:
        return "페이지 링크 모으는 중"
    if "queryselectorall('input'" in low or 'queryselectorall("input"' in low:
        return "입력칸 찾는 중"
    if "innertext" in low or "body.innertext" in low or "textcontent" in low:
        return "페이지 내용 읽는 중"
    if "page_info()" in low and "url" in low:
        return "현재 주소 확인하는 중"
    if "page_info()" in low:
        return "페이지 상태 보는 중"
    if "js(" in low or "jse(" in low:
        return "페이지에서 정보 뽑는 중"

    # 5) 반복·목록 정리
    if re.match(r"^for\s+\w+\s+in\b", low):
        return "여러 지점 하나씩 점검하는 중"
    if re.match(r"^\w+\s*=\s*\[", stripped):
        return "점검 대상 목록 정리하는 중"

    # 6) 그 외 — 코드 노출 없이 일반 문구
    return "점검 진행하는 중"


def _humanize_step(msg: str) -> str | None:
    """'step N: <코드>' 로그를 '스텝 N · <~하는 중>' 으로 바꾼다.

    의미 없는 준비 코드(import 등)면 None 을 돌려 로그에서 걸러낸다.
    """
    m = re.match(r"step\s+(\d+)\s*:\s*(.*)", msg, re.I | re.S)
    if not m:
        return None
    desc = _describe_code(m.group(2).strip())
    if not desc:
        return None
    return f"스텝 {m.group(1)} · {desc}"


class _StoreLogHandler(logging.Handler):
    """browser-use 가 매 스텝 찍는 INFO 로그를 공유 store 로 흘린다.

    browser-use 1.x 의 라이브 방식: 'browser_use' 로거에 핸들러를 달면
    각 스텝이 한 줄씩 들어온다(소스 _LIVE 설명). 그걸 파싱해 scan_store 에 넣는다.
    모델이 쓴 코드 원문 대신 '무엇을 하는지'를 한국어로 번역해 넣는다(_humanize_step).
    """

    def __init__(self, scan_id: str):
        super().__init__(logging.INFO)
        self.scan_id = scan_id
        self._last = None      # 직전에 넣은 설명(연속 중복 접기용)

    def emit(self, record):
        try:
            import scan_store
            name = record.name or ""
            if not name.startswith("browser_use"):
                return
            msg = record.getMessage().strip()
            if not msg:
                return
            low = msg.lower()
            if low.startswith("step "):
                text = _humanize_step(msg)
                if not text:
                    return                      # 의미 없는 준비 줄은 로그에 안 넣음
                # 스텝 번호를 뺀 '설명'이 직전과 같으면 접는다(같은 행동 반복 시 깔끔)
                body = text.split("·", 1)[-1].strip()
                if body == self._last:
                    return
                self._last = body
                scan_store.add_step(self.scan_id, "act", text)
            elif "completed in" in low and "step" in low:
                scan_store.add_step(self.scan_id, "obs", msg[:200])
        except Exception:
            pass   # 로깅 핸들러는 어떤 경우에도 예외를 올려선 안 됨


def run_scan_live(scan_id: str, target: str, item_code: str,
                  max_rounds: int, options: dict) -> None:
    """start_scan 을 돌리며 진행 스텝을 scan_store 로 스트리밍한다.

    백그라운드(데몬) 스레드에서 호출한다. st.* 는 절대 건드리지 않는다.
    """
    import scan_store
    options = dict(options)
    handler = _StoreLogHandler(scan_id)
    bu_logger = logging.getLogger("browser_use")
    # browser-use 가 이 로거 레벨을 WARNING 으로 올려도 스텝(INFO)을 받도록 보장
    if bu_logger.level > logging.INFO or bu_logger.level == logging.NOTSET:
        bu_logger.setLevel(logging.INFO)
    bu_logger.addHandler(handler)

    # 크롬 연결: launch(콘솔이 새 창) | attach(기존 창에 붙음) | off(browser-use 기본)
    chrome_proc = live = None
    mode = options.get("chrome_mode", "launch")
    if not DEMO and mode in ("launch", "attach"):
        try:
            import live_browser
            import threading as _t
            if mode == "attach":
                cdp_url = (options.get("attach_cdp") or "http://127.0.0.1:9222").rstrip("/")
                ws = live_browser.ws_from_cdp(cdp_url)
                if ws:
                    options["_cdp_url"] = cdp_url   # browser-use 가 기존 창에 붙음
                    scan_store.set_cdp_ws(scan_id, ws)   # 실시간 영상용
                    live = live_browser.CDPLive(ws, scan_id, prefer_host=target,
                        block_host=(target if options.get("block_out_of_scope", True) else ""))
                    _t.Thread(target=live.run_forever, daemon=True).start()
                    scan_store.add_step(scan_id, "obs", f"기존 크롬에 연결 ({cdp_url})")
                else:
                    scan_store.add_step(scan_id, "obs",
                        f"기존 크롬 연결 실패 — {cdp_url} 에 --remote-debugging-port 로 크롬이 떠 있나 확인")
            else:  # launch
                port = live_browser.free_port()
                proxy = options.get("burp_proxy") if options.get("use_burp") else None
                chrome_proc = live_browser.launch_chrome(port, proxy=proxy)
                scan_store.set_proc(scan_id, chrome_proc)   # 중지 버튼이 종료할 수 있게 등록
                ws = live_browser.wait_ws(port)
                if ws:
                    options["_cdp_url"] = f"http://127.0.0.1:{port}"
                    scan_store.set_cdp_ws(scan_id, ws)   # 실시간 영상용
                    live = live_browser.CDPLive(ws, scan_id, prefer_host=target,
                        block_host=(target if options.get("block_out_of_scope", True) else ""))
                    _t.Thread(target=live.run_forever, daemon=True).start()
                    scan_store.add_step(scan_id, "obs", f"라이브 크롬 띄움 (CDP :{port})")
                else:
                    scan_store.add_step(scan_id, "obs", "라이브 크롬 CDP 연결 실패 — 기본 모드로 진행")
        except Exception as e:
            scan_store.add_step(scan_id, "obs", f"라이브 크롬 준비 실패: {e}")

    try:
        outcome = start_scan(target, item_code, max_rounds, options)
        # 검증 파이프라인 — LLM 발견을 '결정적으로 재전송'해 재현여부·실제 req/resp 를 붙인다
        _validate_findings(scan_id, outcome, target, item_code, options)
        # 원문 증적 수집 — 결정적 체크로 '실제 요청/응답'을 캡처해 발견에 붙인다
        # (브라우저 스캔은 그대로 두고 그 위에 재현 가능한 와이어 증거를 얹는다)
        _attach_wire_evidence(scan_id, outcome, target, item_code, options)
        scan_store.set_done(scan_id, outcome)
    except Exception as e:
        scan_store.set_error(scan_id, f"{type(e).__name__}: {e}")
    finally:
        bu_logger.removeHandler(handler)
        if live:
            live.stop()
        if chrome_proc:
            try:
                chrome_proc.terminate()
            except Exception:
                pass
            # 임시 크롬 프로필 삭제(안 지우면 TEMP 에 쌓여 디스크를 채움)
            try:
                live_browser.cleanup_profile(chrome_proc)
            except Exception:
                pass


def _validate_findings(scan_id: str, outcome: dict, target: str,
                       code: str, options: dict) -> None:
    """[검증 파이프라인] LLM 발견을 '결정적으로 재전송'해 재현여부·실제 req/resp 를 붙인다.

    프롬프트의 소프트 검증 지시를 대체한다(재현성 100%, 추가 LLM 비용 0). 각 finding 에
    reproduced(True/False/None)·request·response 가 붙고, 재현된 발견이 있으면 신뢰도를
    '높음'으로 보강한다. 실패해도 스캔 결과엔 영향 없음.
    """
    import scan_store
    if DEMO:
        return
    result = (outcome or {}).get("result") or {}
    findings = result.get("findings") or []
    if not findings:
        return

    def _add(tag, text):
        scan_store.add_step(scan_id, "act" if tag == "act" else "obs", text)

    try:
        import validate as _v
        scan_store.add_step(scan_id, "act",
                            "검증 — 발견을 결정적으로 재전송해 재현 확인하는 중")
        _v.validate(code, findings, target, options, add_step=_add)
        # 검증이 삽입위치(param)·엔드포인트를 결정적으로 백필했으니 표시용 정제도 일관 적용
        for f in findings:
            f["param"] = clean_dash(strip_tail(f.get("param", ""))) or "미상"
            f["payload"] = clean_dash(strip_json_closer(f.get("payload", "")))
            f["evidence"] = strip_tail(f.get("evidence", ""))
        s = _v.summarize(findings)
        result["validation"] = s
        # 판정(취약/추가확인)은 검증으로 '내리지 않는다'(안전쪽 유지). 신뢰도만 조정한다.
        if s["reproduced"] > 0:
            result["confidence"] = "높음"           # 재현된 발견이 있으면 보강
        elif s["skipped"] > 0 and s["failed"] == 0:
            # 전부 보류(재현 확정 못 함) — 증거가 있어도 '안전'으로 보이지 않게 판정은 유지,
            # 신뢰도만 '낮음'으로 낮추고 보류 사유를 명시한다.
            result["confidence"] = result.get("confidence") or "낮음"
            s["note"] = (f"검증 타임아웃/보류 {s['skipped']}/총 {s['total']} — "
                         f"재현 확정 못 함(판정 유지, 신뢰도 하향). 보류는 '안전' 아님.")
        scan_store.add_step(scan_id, "obs",
            f"검증 완료 — 재현 {s['reproduced']} · 실패 {s['failed']} · "
            f"보류 {s['skipped']}(타임아웃 {s.get('timeouts', 0)})")
    except Exception as e:
        scan_store.add_step(scan_id, "obs",
            f"검증 실패(결과엔 영향 없음): {type(e).__name__}: {e}")


def _attach_wire_evidence(scan_id: str, outcome: dict, target: str,
                          code: str, options: dict) -> None:
    """결정적 체크(evidence.collect)로 '실제 요청/응답 원문'을 캡처해 결과에 붙인다.

    브라우저 LLM 스캔의 '자기보고' 발견과 별개로, Burp 경유 실제 트래픽에서 payload 가
    들어간 요청/응답을 매칭해 재현 가능한 증거를 만든다(환각 검증용).
    outcome["result"]["wire_evidence"] = [{verdict,endpoint,param,payload,
                                           evidence,request,response}, ...]
    실패해도 스캔 결과엔 영향 없음(증적은 '추가' 정보).
    """
    import scan_store
    if DEMO:
        return
    c = (code or "").upper()
    try:
        import evidence
        from checks.items import REGISTRY
    except Exception:
        return
    if c not in REGISTRY:   # 결정적 체크가 없는 항목은 건너뜀
        return

    def _add(tag, text):
        scan_store.add_step(scan_id, "act" if tag == "act" else "obs", text)

    try:
        scan_store.add_step(scan_id, "act",
                            "원문 증적 수집 — 결정적 체크로 실제 요청/응답 캡처…")
        collected = evidence.collect(c, target, options, add_step=_add)
        evs = collected.get("evidences", []) or []
        outcome.setdefault("result", {})["wire_evidence"] = evs
        scan_store.add_step(scan_id, "obs",
            f"원문 증적 {len(evs)}건 확보 (결정적 체크 요청 {collected.get('req_count', 0)}건)")
    except Exception as e:
        scan_store.add_step(scan_id, "obs",
            f"원문 증적 수집 실패(스캔 결과엔 영향 없음): {type(e).__name__}: {e}")


def _demo_outcome(target: str, code: str) -> dict:
    # UI 시연용 더미. 실제 진단 결과가 아니다.
    steps = [
        ("think", f"{code} 점검 대상 엔드포인트·파라미터 식별"),
        ("act", "입력 지점에 점검 요청 전송 (Burp 경유)"),
        ("obs", "응답 수신 · 상태코드/본문 분석"),
        ("verdict", f"{code} 판단 산출 — criteria 대조"),
    ]
    vulnerable = code.upper() == "SI"
    result = {
        "verdict": "취약" if vulnerable else "양호",
        "confidence": "높음" if vulnerable else "중간",
        "endpoint": f"http://{target}/ (데모)",
        "param": "MEMBER_ID (로그인 폼)" if vulnerable else "",
        "payload": "admin' OR '1'='1" if vulnerable else "",
        "evidence": "데모 데이터 — 실제로는 주통기 JSON 의 criteria 원문 인용으로 대체",
        "remediation": "데모 데이터 — 실제로는 해당 항목 remediation_methods 근거로 제시",
        "findings": ([
            {"verdict": "취약", "param": "joinAction.do?MEMBER_ID", "type": "에러기반",
             "payload": "admin' OR '1'='1", "evidence": "ORA-01400 오류 노출(데모)"},
            {"verdict": "취약", "param": "openMainSearch.do?keyword", "type": "UNION",
             "payload": "' UNION SELECT banner,2 FROM v$version-- -",
             "evidence": "Oracle 버전 문자열 추출(데모)"},
        ] if vulnerable else []),
    }
    return {
        "steps": steps,
        "burp_requests": 12,
        "action": f"{code} 점검 완료 (데모)",
        "result": result,
    }


def _real_scan(target: str, item_code: str, max_rounds: int, options: dict) -> dict:
    """browser-use(DeepSeek) 에이전트로 한 항목을 실제 점검한다.

    주의 — browser-use 는 버전마다 API 가 달라진다. 아래는 최신 계열(ChatOpenAI +
    BrowserProfile + Agent.run) 기준이며, 설치된 버전에 맞게 조정이 필요할 수 있다.
    또한 이 함수는 동기(app.py 가 동기 호출)라서 async 에이전트를 asyncio.run 으로 감싼다.
    실행 중 라이브 화면 갱신은 안 되고(블로킹), 끝난 뒤 history 에서 스텝을 뽑아 돌려준다.
    별도 프로세스 + 공유 store 폴링으로 실시간 관측하는 건 다음 단계 작업이다(README).

    대상에 실제 요청을 보내는 주체는 이 에이전트다. 반드시 팀이 '진단 허가를 받은'
    대상에만 돌릴 것 — options 의 안전수칙이 프롬프트로 주입된다.
    """
    require_api_key()  # 키 없으면 여기서 바로 명확한 에러
    _preflight_llm()   # 모델/키가 실제로 호출 가능한지 먼저 검증(틀리면 명확한 에러)
    return asyncio.run(_run_agent(target, item_code, max_rounds, options))


def _preflight_llm() -> None:
    """스캔 시작 전에 LLM 을 1토큰으로 찔러 모델명·키가 유효한지 검증한다.

    왜: 잘못된 모델명(예: 존재하지 않는 슬러그)이면 browser-use 가 LLM 오류를 안으로
    삼켜, 크롬만 잠깐 떴다가 '스텝 0'으로 조용히 끝난다(에러 배너도 안 뜸). 여기서 미리
    HTTP 오류를 잡아 RuntimeError 로 올리면 대시보드가 그 사유를 빨간 배너로 보여준다.
    """
    import json
    import urllib.error
    import urllib.request

    s = get_settings()
    url = s.openrouter_base_url.rstrip("/") + "/chat/completions"
    body = json.dumps({"model": s.llm_model,
                       "messages": [{"role": "user", "content": "ping"}],
                       "max_tokens": 1}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Authorization": f"Bearer {s.openrouter_api_key}",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read() or b"{}")
        if isinstance(data, dict) and data.get("error"):
            msg = data["error"].get("message") if isinstance(data["error"], dict) else data["error"]
            raise RuntimeError(f"모델 '{s.llm_model}' 응답 오류: {msg}")
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = json.loads(e.read() or b"{}").get("error", {}).get("message", "")
        except Exception:
            pass
        raise RuntimeError(
            f"모델 '{s.llm_model}' 호출 실패 (HTTP {e.code}): {detail or e.reason}. "
            "모델 토글에서 올바른 OpenRouter 슬러그를 고르세요 "
            "(예: google/gemini-2.5-flash)."
        ) from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"OpenRouter 연결 실패: {e.reason}") from None


async def _run_agent(target: str, item_code: str, max_rounds: int, options: dict) -> dict:
    """browser-use 1.x(cdp-use 기반) API 로 한 항목을 점검한다.

    1.x 로컬 브라우저는 프록시 옵션이 없다(소스: "local browsers use your network").
    Burp 경유가 필요하면 크롬을 직접 Burp 프록시로 띄우고 CDP 로 붙는다:
      chrome --proxy-server=127.0.0.1:8080 --ignore-certificate-errors \
             --remote-debugging-port=9222 --user-data-dir=%TEMP%\\scan-chrome
    그리고 .env 에 BROWSER_CDP_URL=http://127.0.0.1:9222 설정.
    CDP 주소가 없으면 로컬 크롬을 직접 띄우되 프록시를 안 거친다(Burp 관측 불가).
    """
    s = get_settings()
    try:
        from browser_use import Agent, Browser, ChatOpenAI
    except ImportError as e:
        raise RuntimeError(
            "browser-use 가 설치되지 않았습니다. `pip install browser-use` 를 실행하세요. "
            "(1.x 는 playwright 가 아니라 설치된 Chrome 을 CDP 로 사용합니다.)"
        ) from e

    # 1) LLM — OpenRouter 의 DeepSeek (OpenAI 호환)
    llm = ChatOpenAI(
        model=s.llm_model,
        base_url=s.openrouter_base_url,
        api_key=s.openrouter_api_key,
    )

    # 2) 브라우저 — 우선순위: 라이브 뷰가 띄운 크롬(_cdp_url) > Burp 경유(.env) > 로컬 직접
    cdp = options.get("_cdp_url") or (s.browser_cdp_url if s.has_cdp else None)
    if cdp:
        browser = Browser(cdp_url=cdp)
    else:
        browser = Browser("chromium", headless=False)

    # 3) 태스크 — 주통기 하네스 프롬프트 + 대상 + 항목 (한 번에 한 항목)
    if options.get("free_task"):
        task = build_free_task(target, options["free_task"], options)
    else:
        task = build_task(target, item_code, options)

    # 프록시 레벨 도구: 에이전트가 스캔 중 스스로 raw HTTP 요청을 Burp 경유로 보냄
    #   (헤더·메소드·바디 변조, 재전송 등 브라우저로 어려운 조작의 자율 수행)
    try:
        import burp_tools
        proxy = options.get("burp_proxy") if options.get("use_burp") else None
        tools = burp_tools.build(proxy, target, options.get("block_out_of_scope", True))
    except Exception:
        tools = None

    # highlight_actions: 에이전트가 클릭·입력하는 요소에 박스를 쳐서 관측을 쉽게 한다.
    # judge=False: 실행 후 스크린샷을 비전 모델로 재판단하는 기능을 끈다.
    #   (DeepSeek 은 OpenRouter 로 비전 요청 시 404 → 로그만 더러워지고 비치명적이라 끔)
    base = dict(task=task, llm=llm, browser=browser,
                highlight_actions=True, judge=False)
    try:
        agent = Agent(**base, tools=tools) if tools is not None else Agent(**base)
    except Exception:
        agent = Agent(**base)   # 도구 등록이 거부되면 도구 없이 진행
    history = await agent.run(max_steps=max_rounds)

    return history_to_outcome(history, target, item_code, max_rounds)

