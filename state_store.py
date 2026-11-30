"""진단 기록 영속화 — 새로고침(F5)해도 결과가 유지되게 파일로 저장/복원한다.

왜: Streamlit 의 session_state 는 '브라우저 세션' 단위라, 새로고침하면 새 세션이 되어
결과(ss.results 등)가 날아간다. 그래서 결과를 프로젝트 폴더의 JSON 에 저장해 두고,
앱이 뜰 때(init_state) 다시 읽어 복원한다.

저장 대상은 '진단 기록'에 해당하는 키만(아래 _KEYS). API 키 같은 민감정보는 저장하지
않는다. 파일(scan_history.json)은 대상 사이트의 점검 결과를 담으므로 .gitignore 로 제외.
"""
import json
import os
import threading

_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_history.json")
_lock = threading.Lock()

# 유지할 키 — 진단 결과·누계·표시용 상태만
# active_scan: 진행 중 스캔 id. 저장해 두면 새로고침(새 세션)해도 '도는 스캔'에 다시
# 붙어(scan_store 는 같은 프로세스 메모리라 F5 로는 안 날아감) 완료 결과가 유실되지 않는다.
# 서버를 완전히 재시작하면 scan_store 가 비어 snapshot=None → sync 가 안전하게 정리한다.
_KEYS = ("results", "burp_count", "host", "env", "steps", "current_action",
         "active_scan", "recent_hosts")


def load() -> dict:
    """저장된 진단 기록을 읽는다(없거나 깨졌으면 빈 dict)."""
    try:
        with open(_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save(ss) -> None:
    """현재 session_state 에서 기록 키만 뽑아 저장한다(실패해도 앱은 안 멈춤)."""
    try:
        data = {k: ss[k] for k in _KEYS if k in ss}
    except Exception:
        return
    try:
        with _lock:
            with open(_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2, default=str)
    except Exception:
        pass


def clear() -> None:
    """저장 파일을 지운다(기록 초기화)."""
    try:
        os.remove(_FILE)
    except Exception:
        pass
