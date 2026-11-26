"""
주통기(주요정보통신기반시설) 웹 애플리케이션 진단 항목 카탈로그.

실제 항목 코드·명칭·판단기준(criteria)·점검방법(check_methods)·조치방법
(remediation_methods)의 정답(source of truth)은 팀이 쓰는
'주통기_2026_웹애플리케이션.json' 이다. 이 파일을 같은 폴더에 두면
load_items()/load_item() 이 거기서 읽는다. 없으면 아래 데모용 목록
(_DEMO_ITEMS)으로 대체한다 — 명칭은 참고용 플레이스홀더다.

주의: 실제 JSON 의 코드 체계는 데모와 다르다(예: 실제 SF=SSRF, CF=CSRF,
CC=쿠키변조). 따라서 실제 진단은 반드시 JSON 이 있는 상태로 돌려야 한다.
"""
import json
import os
from functools import lru_cache

_JSON = os.path.join(os.path.dirname(__file__), "주통기_2026_웹애플리케이션.json")

# 데모용 — UI 시연용 플레이스홀더. 실제 코드·명칭은 JSON에서 로드된다.
_DEMO_ITEMS = [
    {"code": "CI", "name": "코드 인젝션"},
    {"code": "SI", "name": "SQL 인젝션"},
    {"code": "XS", "name": "크로스사이트 스크립트"},
    {"code": "FD", "name": "파일 다운로드"},
    {"code": "FU", "name": "악성 파일 업로드"},
]


@lru_cache(maxsize=1)
def _load_raw() -> list:
    """JSON 의 items 전체를 읽어 그대로 돌려준다(상세 포함). 없으면 빈 리스트."""
    if not os.path.exists(_JSON):
        return []
    try:
        with open(_JSON, encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return []
    raw = data if isinstance(data, list) else data.get("items", [])
    return [it for it in raw if isinstance(it, dict) and (it.get("code") or it.get("id"))]


def load_items(path: str | None = None) -> list:
    """항목 요약 목록 [{'code','name','severity'}, ...] 을 돌려준다.

    기존 호출부 호환: code/name 키는 항상 존재한다.
    JSON 이 없으면 데모 목록으로 대체한다.
    """
    raw = _load_raw()
    if not raw:
        return [dict(it) for it in _DEMO_ITEMS]
    items = []
    for it in raw:
        code = it.get("code") or it.get("id")
        name = it.get("name") or it.get("title") or ""
        items.append({"code": str(code), "name": str(name),
                      "severity": it.get("severity", "")})
    return items


def load_item(code: str) -> dict | None:
    """코드 하나의 전체 상세(overview/criteria/check_methods/remediation 등)를 돌려준다.

    JSON 이 없거나 코드가 없으면 None.
    """
    code = str(code).strip().upper()
    for it in _load_raw():
        if str(it.get("code") or it.get("id")).upper() == code:
            return it
    return None


def has_catalog() -> bool:
    """실제 주통기 JSON 이 로드됐는지 여부."""
    return bool(_load_raw())
