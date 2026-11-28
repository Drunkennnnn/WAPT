"""
진행 중인 진단의 공유 저장소 (프로세스 전역, 스레드 안전).

Streamlit 은 위→아래 재실행 구조라, 별도 스레드에서 도는 에이전트의 진행 상황을
session_state 로는 못 본다(스레드 간 공유 불가). 그래서 모듈 전역 dict 에 스텝을
쌓고, 대시보드(메인 스레드)가 짧은 주기로 폴링해 읽는다.

규칙:
- 백그라운드 워커 스레드: new_run → add_step...* → set_done/set_error 만 호출.
  (st.* 는 절대 건드리지 않는다 — Streamlit 스레드가 아니므로)
- 메인(Streamlit) 스레드: snapshot 으로 읽고, 끝나면 clear.
"""
import threading

_lock = threading.Lock()
_runs: dict[str, dict] = {}   # scan_id -> run 상태


def new_run(scan_id: str, code: str, target: str) -> None:
    with _lock:
        _runs[scan_id] = {
            "status": "running",   # running | done | error | stopped
            "steps": [],           # [(tag, text), ...]
            "outcome": None,       # 완료 시 agent_runner 결과 dict
            "error": None,
            "code": code,
            "target": target,
            "shot": None,          # 최신 크롬 스크린샷 (data URL)
            "cdp_ws": None,        # 브라우저 CDP websocket URL (실시간 영상용)
            "proc": None,          # 이 스캔이 띄운 크롬 프로세스(중지 시 종료용)
            "stopped": False,      # 사용자 중지 요청 여부
        }


def set_cdp_ws(scan_id: str, ws_url: str) -> None:
    with _lock:
        r = _runs.get(scan_id)
        if r is not None:
            r["cdp_ws"] = ws_url


def set_proc(scan_id: str, proc) -> None:
    """이 스캔이 띄운 크롬 프로세스를 등록한다(중지 버튼이 종료할 수 있게)."""
    with _lock:
        r = _runs.get(scan_id)
        if r is not None:
            r["proc"] = proc


def request_stop(scan_id: str) -> None:
    """사용자 중지: 상태를 stopped 로 바꾸고 등록된 크롬을 종료한다.

    크롬이 죽으면 에이전트의 CDP 호출이 실패해 run_scan_live 가 곧 끝난다.
    (상태를 즉시 stopped 로 두므로 UI 는 바로 폴링을 멈춘다.)
    """
    with _lock:
        r = _runs.get(scan_id)
        if r is None:
            return
        r["stopped"] = True
        r["status"] = "stopped"
        proc = r.get("proc")
    if proc is not None:
        try:
            proc.terminate()
        except Exception:
            pass


def add_step(scan_id: str, tag: str, text: str) -> None:
    with _lock:
        r = _runs.get(scan_id)
        if r is not None and r["status"] == "running":
            r["steps"].append((tag, text))


def set_shot(scan_id: str, data_url: str) -> None:
    """최신 크롬 스크린샷(data URL)을 저장한다."""
    with _lock:
        r = _runs.get(scan_id)
        if r is not None:
            r["shot"] = data_url


def set_done(scan_id: str, outcome: dict) -> None:
    with _lock:
        r = _runs.get(scan_id)
        if r is not None:
            r["status"] = "done"
            r["outcome"] = outcome


def set_error(scan_id: str, err: str) -> None:
    with _lock:
        r = _runs.get(scan_id)
        if r is not None:
            r["status"] = "error"
            r["error"] = err


def snapshot(scan_id: str) -> dict | None:
    """현재 상태의 복사본을 돌려준다(없으면 None)."""
    with _lock:
        r = _runs.get(scan_id)
        if r is None:
            return None
        return {
            "status": r["status"],
            "steps": list(r["steps"]),
            "outcome": r["outcome"],
            "error": r["error"],
            "code": r["code"],
            "target": r["target"],
            "shot": r["shot"],
            "cdp_ws": r["cdp_ws"],
            "stopped": r["stopped"],
        }


def clear(scan_id: str) -> None:
    with _lock:
        _runs.pop(scan_id, None)
