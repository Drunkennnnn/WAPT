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

from config import get_settings, require_api_key

DEMO = True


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
        "endpoint": f"http://{target}/ (데모)",
        "evidence": "데모 데이터 — 실제로는 주통기 JSON 의 criteria 원문 인용으로 대체",
        "remediation": "데모 데이터 — 실제로는 해당 항목 remediation_methods 근거로 제시",
    }
    return {
        "steps": steps,
        "burp_requests": 12,
        "action": f"{code} 점검 완료 (데모)",
        "result": result,
    }


def _real_scan(target: str, item_code: str, max_rounds: int, options: dict) -> dict:
    """실제 진단 연결 지점 — 아직 미구현.

    구현 시 이 안에서 할 일(설계):
      1) browser-use 의 Agent 를 만든다.
         - llm     : OpenRouter 의 DeepSeek (환경변수 OPENROUTER_API_KEY,
                     base_url=https://openrouter.ai/api/v1, OpenAI 호환)
         - browser : 헤드풀 크롬, proxy = 127.0.0.1:8080 (Burp), Burp CA 신뢰 설정
         - task    : 주통기 하네스 프롬프트 + target + item_code (한 번에 한 항목)
         - options : block_destructive / block_out_of_scope 를 프롬프트 안전수칙으로 주입
      2) 매 스텝 스크린샷·행동 로그를 공유 store(sqlite/json/queue)에 기록한다.
         (대시보드는 session_state 가 아니라 그 store 를 짧은 주기로 폴링해야
          별도 프로세스에서 돈 결과를 볼 수 있다 — README 참고)
      3) 끝나면 위 '계약' 형식의 dict 로 항목별 verdict 를 반환한다.

    실제 공격 트래픽을 대상에 보내는 것은 이 에이전트(사용자 실행)가 하는 일이다.
    """
    settings = get_settings()
    require_api_key()  # 키 없으면 여기서 바로 에러
    # TODO: settings.openrouter_api_key / openrouter_base_url / llm_model / burp_proxy 로
    #       browser-use Agent 구성
    raise NotImplementedError(
        "실제 진단 미구현. agent_runner._real_scan 에 browser-use + DeepSeek + Burp "
        "연결을 넣고 DEMO=False 로 바꿔라. (설계 메모는 이 함수 docstring 참고)"
    )
