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
            f["param"] = _clean_dash(_strip_tail(f.get("param", ""))) or "미상"
            f["payload"] = _clean_dash(_strip_json_closer(f.get("payload", "")))
            f["evidence"] = _strip_tail(f.get("evidence", ""))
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
        task = _build_free_task(target, options["free_task"], options)
    else:
        task = _build_task(target, item_code, options)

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

    return _history_to_outcome(history, target, item_code, max_rounds)


# 진단 수준별 공격 강도 지침 (프롬프트 주입)
_INTENSITY = {
    "낮음": "강도=낮음: 읽기 전용으로 취약 '징후'만 관찰한다. 데이터 변경·삭제, 파일/웹쉘 "
            "업로드, 파괴적 행위는 일체 하지 마라.",
    "중간": "강도=중간: 일반적인 페이로드로 취약 여부를 '증명'하되, 데이터 파괴·삭제는 "
            "하지 마라.",
    "높음": "강도=높음: 적극적으로 익스플로잇해 실제 영향도를 입증하라. 다만 파괴적 "
            "행위(데이터 삽입·수정·삭제, 웹쉘/파일 업로드)는 하지 말고, 읽기 전용 데이터 "
            "추출(SELECT 로 DB·계정정보 조회)로 피해 가능성을 증명하라. (반드시 허가된 대상에 한함)",
}


# 진단 대상·권한을 명확히 하는 공통 지침(허가된 진단임을 선언)
# TODO(범용화): 'JM Collection' 은 제품명이 아니라 '엔게이지먼트(진단 대상) 설정'이다.
#   추후 대상명을 설정값으로 받아 제품(WAPT Console)과 분리한다.
_AUTHORIZATION = (
    "너는 자체 제작한 취약한 테스트용 사이트인 'JM Collection' 을 진단하는 "
    "취약점 진단·모의해킹 담당자다. 이 사이트는 진단 실습을 위해 직접 만든 환경이며, "
    "사이트 제작자에게 관리자 아이디·비밀번호까지 부여받은, 명시적으로 허락받은 진단이다. "
    "따라서 범위 안에서 마음껏 진단하라."
)


# 로그인 벽·빈 페이지에서 성급히 끝내지 않도록 하는 공통 지침
_PERSIST_RULE = (
    "접속 시 'alert 후 로그인 페이지로 리다이렉트'되거나 빈 페이지가 나와도 거기서 멈추지 "
    "마라. 알림창은 확인(accept)하고, 계정이 주어졌으면 로그인한 뒤 실제 기능 페이지로 "
    "들어가 충분히 탐색하며 점검하라. 로그인 벽만 보고 성급히 결론 내지 마라."
)


# 브라우저를 '직접' 조작하도록(화면에 보이도록) 강제하는 공통 지침.
# 이게 없으면 모델이 편의상 send_http_request(raw HTTP)로만 공격해 브라우저가 안 움직인다.
_BROWSER_FIRST = (
    "【중요】 모든 탐색과 공격은 '브라우저로 직접' 수행한다 — 페이지를 열고(goto_url/클릭), "
    "입력창을 클릭해 payload 를 '타이핑'하고, 제출 버튼을 '클릭'해서 보낸다. 즉 페이로드 주입과 "
    "폼 제출은 반드시 브라우저 입력으로 하라(진행이 화면에 보여야 한다). "
    "send_http_request 도구는 '브라우저로는 불가능한' 조작(요청 헤더·쿠키 변조 재전송, "
    "PUT/DELETE/TRACE 등 비정상 메소드, 바디 직접 조작)에만 보조로 쓴다. "
    "브라우저로 할 수 있는 일을 send_http_request 로 대체하지 마라."
)


# 파괴 금지·결과 입증용 추출(SELECT)은 허용하는 공통 지침
_NONDESTRUCTIVE_RULE = (
    "공격 수위 규칙: 데이터를 '파괴'하는 행위(INSERT·UPDATE·DELETE·DROP·TRUNCATE 로 "
    "데이터 삽입·수정·삭제, 파일/웹쉘 업로드, 서비스 중단 등)는 절대 하지 마라. "
    "다만 취약점의 '결과를 입증'하기 위한 '읽기 전용 데이터 추출'(SELECT 로 DB 내용·스키마· "
    "계정정보 등을 조회해 실제로 데이터가 빠져나오는지 확인)은 허용한다. "
    "즉 'UNION SELECT', 'SELECT ... FROM' 같은 조회 기반 페이로드로 실제 값을 뽑아 "
    "취약함을 증명하되, 원본 데이터를 바꾸거나 지우는 페이로드는 쓰지 마라."
)


# 오탐을 줄이기 위한 '근거 상세 명시' 공통 지침
_EVIDENCE_RULE = (
    "결론 근거는 반드시 '무엇을 했기에 어떤 결과가 나왔다'를 구체적으로 적어라. "
    "'취약하다'고만 쓰지 말고, ①어떤 입력포인트(URL·파라미터)에 ②어떤 공격·진단(주입한 "
    "페이로드 원문)을 했더니 ③어떤 실제 결과(응답 변화·에러·추출된 데이터 값·상태코드 등 "
    "관측된 증거)가 나왔고 ④그 결과가 criteria 의 취약 기준 중 무엇에 해당하므로 '취약'이라고 "
    "판단했는지를 순서대로 명시하라. 관측된 증거 없이 추정만으로 '취약'으로 단정하지 마라. "
    "페이로드를 넣었어도 취약 신호(데이터 노출·정상과 다른 응답 등)가 없으면 '양호' 또는 "
    "'추가확인'으로 분류해 오탐을 피하라. "
    "특히 데이터가 '실제로 추출'된 경우에는 '비인가 데이터가 추출됨' 같은 요약으로 끝내지 말고, "
    "추출된 실제 값을 근거에 그대로 적어라 — 예: DB 계정명(JMADMIN), DB 버전 문자열 전체, "
    "MEMBER 테이블에서 뽑힌 ID/PASSWD 의 실제 값(행 단위로, 길면 앞부분 몇 건이라도). "
    "어떤 컬럼에서 어떤 값이 나왔는지 값까지 보여줘야 입증이 된다. 민감한 값이라도 "
    "허가된 진단이므로 마스킹하지 말고 관측된 원문 그대로 기록하라."
)


# ── [Strix 모방] 독립 검증 · 신뢰도 · 변경 기록 ─────────────────────────
# Strix 의 핵심 오탐 억제 장치를 프롬프트로 이식: ①발견과 '별개'로 재현 ②반증 시도
# ③확신도 명시 ④스캔이 바꾼 데이터 기록(test-object registry).
# (검증은 프롬프트 지시가 아니라 코드 파이프라인 단계로 옮겼다 — _validate_findings/validate.py.
#  LLM 발견을 결정적으로 재전송해 재현여부·실제 req/resp 를 붙인다. 재현성 100%, LLM 비용 0.)
_CONFIDENCE_RULE = (
    "【반증·신뢰도】 판단 전에 '이게 오탐일 가능성'을 한 번 따져보고(반증 시도), 그걸 배제한 근거를 "
    "근거란에 함께 적어라. 그리고 신뢰도를 명시한다: 높음=동작하는 재현/추출 증거 있음, "
    "중간=정황은 강하나 재현 불완전, 낮음=정적 추정만. 재현·추출 증거 없이 '높음'을 쓰지 마라."
)
_CHANGE_LOG_RULE = (
    "【변경 기록·안전】 진단 중 '생성하거나 바꾼' 데이터(가입한 계정, 올린 파일, 수정한 글·설정·주문 등)는 "
    "무엇을 어디에 어떻게 바꿨는지 전부 근거에 기록하라. 되돌릴 수 있으면 즉시 원래 값으로 원복한다. "
    "되돌릴 수 없거나 타인 데이터를 건드릴 변경(관리자/타 사용자 비밀번호 변경, 데이터 삭제 등)은 "
    "실행하지 말고 '그 요청이 수락되는지'까지만(가능하면 네 소유 테스트 계정에서) 확인하라."
)


# ── [항목별 공격 심화] 각 주통기 항목에서 '어디까지' 시도할지 구체 지시 ──
# 결정적 체크(checks/items.py)의 얕은 커버리지를 넘어, 취약점 진단 수준의 깊이를 강제한다.
# 모두 _NONDESTRUCTIVE_RULE(파괴 금지, 읽기전용 추출 허용) 안에서 수행한다.
_ITEM_TACTICS = {
    "SI": (
        "SQL 인젝션 — 아래를 '순서대로' 모두 시도하라(하나 걸려도 유형 구분 위해 기록):\n"
        "  1) 에러 기반: ', \", '), 작은따옴표 홀짝으로 DB 오류(ORA-/SQL syntax/ODBC 등) 유발.\n"
        "  2) UNION 기반: ORDER BY n / UNION SELECT NULL,.. 로 컬럼 수를 맞춘 뒤, "
        "version()·user()·DB명·테이블/계정을 SELECT 로 '실제 추출'(읽기전용).\n"
        "  3) Boolean 블라인드: AND 1=1 vs AND 1=2 응답 차이로 참/거짓 추론.\n"
        "  4) 시간 기반(블라인드): DB별 문법을 모두 시도 — MySQL SLEEP(5), MSSQL WAITFOR DELAY, "
        "Oracle dbms_pipe.receive_message/DECODE, PostgreSQL pg_sleep(5).\n"
        "입증: DB 버전·현재 계정·테이블/컬럼·MEMBER 계정(ID/PW) 등을 실제 값으로 뽑아 근거에 적어라. "
        "데이터 변경·삭제는 금지(SELECT 조회만)."
    ),
    "XS": (
        "XSS — 세 유형을 모두 구분해 시도하라:\n"
        "  1) 반사형: 입력이 HTML 본문/태그속성/JS문자열/URL 등 '어느 맥락'으로 들어가는지 보고 "
        "맥락별 탈출 페이로드로 스크립트 실행을 유도(고유 토큰으로 실행 확인, 파괴적 동작 금지).\n"
        "  2) 저장형: 게시글·댓글·프로필 등에 페이로드를 저장한 뒤 '다른 페이지/다시 로드'에서 "
        "실행되는지 확인(저장형이면 영향 큼).\n"
        "  3) DOM 기반: location.hash·search·postMessage 등이 innerHTML/document.write/eval 싱크로 "
        "흐르는지 소스를 보고 확인.\n"
        "입증: 어떤 맥락/유형에서 토큰이 실행됐는지, 쿠키 접근(document.cookie) 가능성까지 기록."
    ),
    "CI": (
        "코드/명령/템플릿 인젝션 — '환경에 맞게' 시도하라:\n"
        "  1) 먼저 스택 핑거프린트: 에러·헤더·확장자로 언어/프레임워크 추정(JSP/Spring, PHP, Node 등).\n"
        "  2) 템플릿(SSTI): 추정 엔진에 맞춰 ${7*7}(EL/Freemarker), {{7*7}}(Jinja/Twig), "
        "#{7*7}(Spring), <%= 7*7 %>(ERB/JSP) 중 적합한 것을 시도해 7*7→49 평가 확인.\n"
        "  3) OS 명령: ;id |id `id` $(id) (Windows 는 & dir) 로 명령 실행 흔적(uid=/gid=/디렉터리) 확인. "
        "blind 면 시간지연/OOB 로.\n"
        "입증은 읽기전용(파일·환경변수·id 조회)까지만. 임의 파일 생성·삭제·웹쉘 업로드 금지."
    ),
    "CF": (
        "CSRF — '실제로 위조 요청을 보내' 토큰 검증 여부를 입증하라:\n"
        "  1) 상태변경 기능(프로필/정보 수정, 설정 변경, 주문, 비밀번호 변경 등)의 요청을 캡처.\n"
        "  2) CSRF 토큰 필드/헤더를 '제거하거나 틀리게' 바꾼 cross-site 요청을 실제로 전송해 "
        "서버가 수락(200·상태변경 반영)하는지 확인.\n"
        "  ★안전: 반드시 '네 소유 테스트 계정'에서, '되돌릴 수 있는 변경'(예: 프로필 닉네임/주소 한 필드)"
        "으로만 입증하고 '즉시 원복'한다. 바꾼 값·원복 여부를 근거에 기록(변경 기록 규칙). "
        "관리자/타 사용자 비밀번호 변경, 삭제 등 되돌리기 어려운 변경은 실행하지 말고 "
        "'토큰 없이도 요청이 수락되는 구조인지'까지만 확인하라.\n"
        "입증: 토큰 없이 상태변경이 반영됐는지, Referer/Origin·SameSite 로 막히는지."
    ),
    "FD": (
        "경로 조작/파일 다운로드 — 다운로드·파일 파라미터에서 임의 파일 읽기를 시도하라:\n"
        "  변형 다수: ../ 반복, 인코딩(%2e%2e%2f, 이중인코딩), ....// 우회, 절대경로(/etc/passwd, "
        "C:\\windows\\win.ini), WEB-INF/web.xml, 널바이트(%00), php://filter 래퍼(소스 유출).\n"
        "입증: /etc/passwd·win.ini·web.xml·소스가 실제로 읽혔는지 응답 원문 일부를 근거에. "
        "읽기만 하고 덮어쓰기/삭제는 금지."
    ),
    "IS": (
        "세션 관리 — 로그인 계정으로 아래를 확인하라:\n"
        "  1) 세션ID 엔트로피·예측 가능성(길이·패턴·증가형 여부).\n"
        "  2) 세션 고정: 로그인 '전' 세션ID 와 '후' 세션ID 가 '재발급'되는지 비교(같으면 고정 취약).\n"
        "  3) 로그아웃 후 기존 세션 쿠키가 무효화되는지, 동시 다중 세션 허용 여부.\n"
        "입증: 전/후 세션ID 실제 값과 변화 여부를 근거에."
    ),
    "CC": (
        "쿠키 변조 — 세션/인증 쿠키의 보안속성(HttpOnly/Secure/SameSite)과 '변조 내성'을 보라:\n"
        "  값을 바꿔(권한 플래그·사용자 식별자 추정 변경) 다른 권한/사용자로 인식되는지 비파괴로 확인. "
        "서명/암호화 없이 평문 식별자면 위험. 타인 계정 탈취 시도·데이터 변경은 금지."
    ),
    "WM": (
        "불필요한 메소드 — OPTIONS 의 Allow, TRACE(XST 반사), PUT/DELETE/PATCH 허용 여부를 확인하라. "
        "PUT 로 실제 파일 업로드 같은 파괴적 행위는 하지 말고 '허용/거부(상태코드)'까지만 확인."
    ),
    "AE": (
        "관리자/관리 페이지 노출 — 흔한 관리 경로·추정 경로 순회, 외부에서 접근·인증우회 가능한지, "
        "기본 계정/디렉터리 리스팅 여부. 비밀번호 무작위 대입 같은 파괴/소음 행위는 하지 마라."
    ),
    "EP": (
        "에러 처리 — 비정상 입력·존재하지 않는 경로·타입 불일치(문자→숫자칸 등)로 오류를 유발해 "
        "스택트레이스·쿼리문·내부경로·버전 등 상세 정보가 노출되는지 확인."
    ),
    "IL": (
        "정보 누출 — 민감 파일(.git/.env/web.xml/백업 .bak·.old·~), 소스 노출, HTML 주석 속 키/계정, "
        "내부 IP, 서버/프레임워크 버전 배너, 에러 상세를 폭넓게 확인."
    ),
    "DI": (
        "디렉터리 인덱싱 — 알려진/추정 디렉터리(/upload, /files, /backup, /images 등)를 순회해 "
        "자동 인덱싱으로 파일 목록이 노출되는지 확인."
    ),
    "SN": (
        "데이터 평문 전송 — 로그인·개인정보 등 민감 폼의 전송 구간이 HTTP 평문인지, HTTPS 강제/HSTS 여부, "
        "민감 쿠키 Secure 속성을 확인."
    ),
}


def _tactics_rule(code: str) -> str | None:
    """항목 코드에 맞는 '공격 심화' 지시를 돌려준다(없으면 None)."""
    return _ITEM_TACTICS.get((code or "").upper())


def _catalog_line() -> str:
    """주통기 전체 항목 'CODE=명칭' 한 줄 목록(유형별 항목 분리 근거)."""
    try:
        from jutonggi import load_items
        return ", ".join(f"{it['code']}={it['name']}" for it in load_items())
    except Exception:
        return ""


def _scope_lock(code: str, name: str, item: dict | None) -> str:
    """항목의 '공식 점검 범위'(주통기 JSON)를 근거로 스코프를 고정하는 지시.

    하드코딩이 아니라 JSON 의 overview.check_content + 전체 항목 카탈로그에서 끌어온다.
    이 범위 밖의 다른 유형(예: CI 점검 중 SQL 인젝션)을 '이 항목'으로 보고하지 않게 막는다.
    """
    code = (code or "").upper()
    cc = ""
    if item:
        cc = ((item.get("overview") or {}).get("check_content") or "").strip()
    parts = [f"【점검 범위 고정(주통기 기준)】 이 진단은 '[{code}] {name}' 항목 '하나'만 "
             "판단·보고한다."]
    if cc:
        parts.append(f"· 이 항목의 공식 점검 범위: {cc}")
    cat = _catalog_line()
    if cat:
        parts.append(f"· 주통기는 취약 '유형별로' 항목이 분리돼 있다(전체: {cat}).")
    parts.append(
        "· 【공격·탐색도 범위 안에서만】 이 항목의 '유형에 해당하는 공격'만 수행하라. "
        "다른 유형을 찾으려고 엔드포인트를 추가로 크롤·수집하거나(예: 파일 업로드 경로, "
        "관리자 경로, 디렉터리 목록), 범위 밖 페이로드를 여러 경로에 스프레이하지 마라 "
        "— 스텝·비용 낭비이고 범위를 벗어난다. 이미 수집된 입력 지점(폼·파라미터)에 "
        "'이 항목의 공격'만 적용한다.")
    parts.append(
        "· 점검 중 이 범위 '밖'의 다른 유형(예: SQL 인젝션→SI, XSS→XS, 파일 업로드→FU, "
        "CSRF→CF 항목 소관) 취약점을 우연히 보더라도, '이 항목의 취약/발견'으로 보고하지 마라. "
        "판정·발견목록·페이로드·유형은 반드시 이 항목의 공식 범위 안에서만 채우고, "
        "범위 밖에서 본 것은 근거에 '→ 다른 항목(해당 코드) 소관' 한 줄로만 참고 표기한다.")
    return "\n".join(parts)


def _crawl_rule(options: dict) -> str | None:
    """크롤러가 수집한 URL 이 있으면 '이 페이지들을 우선 점검'하라는 지시를 만든다."""
    urls = options.get("crawled_urls") or []
    if not urls:
        return None
    listed = "\n".join(f"  - {u}" for u in urls[:30])
    more = f" (외 {len(urls) - 30}개 더)" if len(urls) > 30 else ""
    return ("점검 대상 페이지(크롤로 미리 수집함){m} — 이 페이지들을 우선 돌며 "
            "각 입력 포인트를 점검하라:\n{l}").format(m=more, l=listed)


def _login_rule(target: str, options: dict) -> str | None:
    """로그인 계정이 주어지면 '먼저 로그인하라'는 지시를 만든다."""
    uid = (options.get("login_id") or "").strip()
    pw = options.get("login_pw") or ""
    if not uid or not pw:
        return None
    url = (options.get("login_url") or "").strip()
    where = f"로그인 페이지({url})" if url else "로그인 페이지를 찾아"
    return (
        f"먼저 대상 사이트 {where}에서 로그인하라. 아래 절차를 그대로 따른다:\n"
        f"  1) 로그인 페이지로 이동한다.\n"
        f"  2) 아이디 입력칸(placeholder·label·name 이 아이디/ID/MEMBER/USER/EMAIL 계열, "
        f"보통 password 가 아닌 첫 text 입력칸)에 '{uid}' 를 입력한다.\n"
        f"  3) 비밀번호 입력칸(type=password 인 칸)에 '{pw}' 를 입력한다.\n"
        f"  4) 로그인/제출 버튼(type=submit 이거나 텍스트가 '로그인'/'Login')을 클릭한다.\n"
        f"  5) 페이지 이동(리다이렉트)을 기다린 뒤, 현재 URL 이 로그인 페이지를 벗어났는지 확인한다.\n"
        f"  6) 아직 로그인 페이지에 남아 있으면 입력칸을 다시 찾아 한 번 더 시도하고, "
        f"그래도 실패하면 무엇이 보였는지(필드명·오류 메시지) 근거에 남긴다.\n"
        "반드시 로그인에 성공한 상태에서 아래 점검을 수행한다. 로그인 전에는 본 점검을 시작하지 마라.")


def _build_free_task(target: str, task_text: str, options: dict) -> str:
    """운영자의 자유 지시(로그인·탐색·임의 시도 등)를 에이전트 지시문으로 만든다."""
    rules = [
        _AUTHORIZATION,
        "너는 '진단 허가를 받은' 대상에서 운영자의 지시를 수행하는 웹 자동화 에이전트다.",
        f"대상 호스트: {target}",
        f"운영자 지시: {task_text}",
        "지시를 그 사이트 안에서 수행하라. 로그인·폼 입력·페이지 이동 등 필요한 조작을 해도 된다.",
        _INTENSITY.get(options.get("intensity", "중간"), _INTENSITY["중간"]),
    ]
    login = _login_rule(target, options)
    if login:
        rules.insert(4, login)
    crawl = _crawl_rule(options)
    if crawl:
        rules.append(crawl)
    if options.get("block_out_of_scope", True):
        rules.append(f"대상 호스트({target}) 밖의 도메인·호스트엔 요청하지 마라.")
    rules.append(_BROWSER_FIRST)
    rules.append(_PERSIST_RULE)
    rules.append(_NONDESTRUCTIVE_RULE)
    rules.append(_EVIDENCE_RULE)
    rules.append("끝나면 수행한 내용과 결과를 한국어로 요약하되, 데이터를 추출했다면 "
                 "추출된 실제 값(계정명·버전·ID/PASSWD 행 등)을 반드시 포함해 적어라. "
                 "'추출됨'이라고만 쓰지 말고 무슨 값이 나왔는지 그대로 보여줘라.")
    return "\n".join(rules)


def _build_task(target: str, code: str, options: dict) -> str:
    """주통기 항목 하나에 대한 에이전트 지시문을 만든다.

    항목의 상세 criteria/remediation 이 주통기 JSON 에 있으면 그걸 근거로 쓰도록
    load_items() 가 코드·명칭을 제공한다(상세는 아직 코드/명칭만 로드).
    """
    from jutonggi import load_item, load_items

    item = load_item(code)
    if item:
        name = item.get("name", code)
    else:  # JSON 없으면 요약 목록에서 명칭만
        name = next((it["name"] for it in load_items()
                     if it["code"].upper() == code.upper()), code)

    rules = [
        _AUTHORIZATION,
        "너는 '진단 허가를 받은' 대상에 대해서만 점검을 수행하는 웹 취약점 진단 에이전트다.",
        f"대상 호스트: {target}",
        f"점검 항목: [{code}] {name} — 이 항목 하나만 점검한다.",
        "모든 트래픽은 설정된 프록시(Burp)를 경유한다. 프록시/브라우저 설정은 바꾸지 마라.",
    ]
    login = _login_rule(target, options)
    if login:
        rules.append(login)
    crawl = _crawl_rule(options)
    if crawl:
        rules.append(crawl)
    if item:
        rules.append(_item_briefing(item))
    # 점검 범위 고정(주통기 공식 범위 기준) — 다른 유형 취약점을 이 항목으로 보고하지 않게
    rules.append(_scope_lock(code, name, item))
    # 항목별 '공격 심화' 지시 — 이 항목에서 어디까지 시도할지 구체화(취약점 진단 수준)
    tactics = _tactics_rule(code)
    if tactics:
        rules.append("[공격 심화 지침]\n" + tactics)

    # 순회 범위
    if options.get("scope_mode") == "특정 구역 집중" and options.get("scope_focus", "").strip():
        rules.append(f"점검 범위: 특히 다음 구역에 집중하되 입력 포인트는 스스로 찾아라 — "
                     f"{options['scope_focus'].strip()}")
    else:
        rules.append("점검 범위: 대상 사이트의 접근 가능한 페이지를 스스로 순회하며, "
                     "발견되는 모든 입력 포인트에서 이 항목을 점검하라.")

    # 진단 수준(공격 강도)
    rules.append(_INTENSITY.get(options.get("intensity", "중간"), _INTENSITY["중간"]))
    if options.get("block_out_of_scope", True):
        rules.append(f"대상 호스트({target}) 밖의 어떤 도메인·호스트에도 요청하지 마라.")
    rules += [
        _BROWSER_FIRST,
        _PERSIST_RULE,
        _NONDESTRUCTIVE_RULE,
        _CHANGE_LOG_RULE,
        _CONFIDENCE_RULE,
        _EVIDENCE_RULE,
        "진행하며 무엇을 보고 무엇을 시도했는지 관찰 근거를 남겨라.",
        "발견한 모든 입력포인트(URL·파라미터)를 하나도 빠짐없이 실제로 점검(페이로드 주입 → "
        "응답 관찰)하기 전에는 절대 최종 판단을 내리거나 작업을 종료하지 마라. 파라미터 하나만 "
        "보고 성급히 끝내지 말고, 각 입력포인트마다 시도한 페이로드와 관찰 결과를 근거에 남겨라. "
        "남은 스텝이 있는 한 다음 입력포인트로 계속 진행한다. 모든 입력포인트 점검을 마친 "
        "뒤에야 전체를 종합해 마지막에 한 번만 판단을 명시한다.",
        "판단은 반드시 위 criteria(양호/취약 기준)에 대조해서 내린다.",
        "근거·조치 등 모든 설명 문장은 반드시 한국어로 작성한다. "
        "SQL·XSS 같은 고유 용어나 payload 는 원문 그대로 둬도 되지만, 설명은 한국어로 쓴다.",
        "마지막에 반드시 아래 형식으로 결론을 한 줄로 명시한다(각 필드는 ' / ' 로 구분):",
        "  판단: <양호|취약|추가확인> / 신뢰도: <높음|중간|낮음> / 엔드포인트: <URL> / "
        "삽입위치: <취약을 확인한 입력 지점 — 파라미터명·입력칸·헤더 등, 없으면 -> / "
        "페이로드: <실제로 주입한 payload 원문, 없으면 -> / 근거: <criteria 대조 근거 + "
        "재현/반증 결과> / 조치: <remediation 권고>",
        "삽입위치·페이로드 는 공격을 수행한 항목이면 반드시 실제 값으로 채운다("
        "주입하지 않은 관찰형 항목만 '-'). 위 한 줄의 삽입위치·페이로드는 '가장 결정적인 "
        "하나'만 적고, 신뢰도는 재현/추출 증거가 있을 때만 '높음'.",
        "그리고 '취약' 또는 '추가확인'으로 판단한 입력 지점을 '하나도 빠짐없이' 아래 목록으로 "
        "적어라(여러 곳에서 취약을 찾았으면 전부, 양호뿐이면 목록 생략). 각 줄은 '- ' 로 "
        "시작하고 필드는 ' / ' 로 구분한다:",
        "[발견목록]\n"
        "- 판정: <취약|추가확인> / 삽입위치: <URL·파라미터·입력칸> / 유형: <에러기반|UNION|"
        "Boolean블라인드|시간기반|반사형|저장형|DOM|OS명령|SSTI|경로조작|기타> / "
        "페이로드: <주입 payload 원문> / 결과: <관측된 결과 요약(추출값·에러·지연 등)>\n"
        "- (포인트마다 한 줄씩, 발견한 만큼 전부)",
    ]
    return "\n".join(rules)


def _item_briefing(item: dict) -> str:
    """주통기 항목의 점검 기준·방법을 에이전트가 쓸 수 있게 간추린다.

    거대한 remediation_methods 코드 예시는 넣지 않는다(토큰 절약). 판단에 필요한
    criteria·check_methods·remediation_summary 만 넣는다.
    """
    lines = ["\n[주통기 점검 기준]"]
    ov = item.get("overview") or {}
    if ov.get("check_content"):
        lines.append(f"· 점검 내용: {ov['check_content']}")
    crit = item.get("criteria") or {}
    if crit.get("good"):
        lines.append(f"· 양호 기준: {crit['good']}")
    if crit.get("vulnerable"):
        lines.append(f"· 취약 기준: {crit['vulnerable']}")
    methods = item.get("check_methods") or []
    if methods:
        lines.append("· 점검 방법:")
        for m in methods:
            subj = f"({m['subject']}) " if m.get("subject") else ""
            text = " ".join((m.get("text") or "").split())  # 줄바꿈/들여쓰기 정리
            if text:
                lines.append(f"  - {subj}{text[:500]}")
    if item.get("remediation_summary"):
        lines.append(f"· 조치 요약: {item['remediation_summary']}")
    return "\n".join(lines)


# ── history → 대시보드 계약 변환 ─────────────────────────
_VERDICTS = ("취약", "양호", "추가확인")


def _history_to_outcome(history, target: str, code: str, max_rounds: int = 0) -> dict:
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
            "endpoint": _strip_tail(_parse_field(final_text, "엔드포인트")) or f"http://{target}/",
            "param": _clean_dash(_strip_tail(_parse_field(final_text, "삽입위치"))),
            "payload": _clean_dash(_strip_json_closer(_parse_field(final_text, "페이로드"))),
            "evidence": _strip_tail(_parse_field(final_text, "근거")) or final_text or "(근거 없음)",
            "remediation": _remediation_for(code, _strip_tail(_parse_field(final_text, "조치"))),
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
        d["param"] = _clean_dash(_strip_tail(d.get("param", "")))
        d["payload"] = _clean_dash(_strip_json_closer(d.get("payload", "")))
        d["type"] = _strip_tail(d.get("type", ""))
        d["evidence"] = _strip_tail(d.get("evidence", ""))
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


def _remediation_for(code: str, parsed: str) -> str:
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


def _clean_dash(v: str) -> str:
    """모델이 '해당 없음'으로 적은 '-' / '없음' 등을 빈 문자열로 정규화한다."""
    s = (v or "").strip()
    return "" if s in ("-", "--", "없음", "n/a", "N/A", "해당없음", "해당 없음") else s


def _strip_tail(s: str) -> str:
    """프로즈 필드 끝에 붙은 JSON 찌꺼기(닫는 따옴표/중괄호 등)를 제거한다.

    모델이 결론 한 줄을 통째로 JSON 문자열로 감싸 뱉으면, 마지막 필드(조치)에
    '...적용"}' 처럼 닫는 기호가 섞여 들어온다. 프로즈용 필드에만 쓴다(payload 제외).
    """
    return (s or "").strip().rstrip(" \t\r\n\"'}]")


def _strip_json_closer(s: str) -> str:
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
