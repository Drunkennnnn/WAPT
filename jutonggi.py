"""
주통기(주요정보통신기반시설) 웹 애플리케이션 진단 항목 카탈로그.

실제 항목 코드·명칭·판단기준(criteria)·점검방법(check_methods)·조치방법
(remediation_methods)의 정답(source of truth)은 팀이 쓰는
'주통기_2026_웹애플리케이션.json' 이다.
이 파일을 같은 폴더에 두면 load_items() 가 거기서 코드·명칭을 읽는다.
없으면 아래 데모용 목록(_DEMO_ITEMS)으로 대체한다 — 명칭은 참고용 플레이스홀더라
실제 JSON 으로 교체해야 한다. (criteria 등 상세 내용은 여기 담지 않는다)
"""
import json
import os

_JSON = "주통기_2026_웹애플리케이션.json"

# 데모용 21개 — UI 시연용 플레이스홀더. 실제 코드·명칭은 JSON에서 로드된다.
_DEMO_ITEMS = [
    {"code": "CI", "name": "운영체제 명령 실행"},
    {"code": "SI", "name": "SQL 인젝션"},
    {"code": "XS", "name": "크로스사이트 스크립팅"},
    {"code": "CS", "name": "크로스사이트 리퀘스트 변조"},
    {"code": "DI", "name": "디렉터리 인덱싱"},
    {"code": "IL", "name": "정보 누출"},
    {"code": "FD", "name": "파일 다운로드"},
    {"code": "FU", "name": "파일 업로드"},
    {"code": "AD", "name": "관리자 페이지 노출"},
    {"code": "PT", "name": "경로 추적(경로 조작)"},
    {"code": "CT", "name": "쿠키 변조"},
    {"code": "DT", "name": "데이터 평문 전송"},
    {"code": "WM", "name": "웹서비스 메소드 설정"},
    {"code": "EP", "name": "에러 페이지"},
    {"code": "AC", "name": "자동화 공격"},
    {"code": "IN", "name": "불충분한 인가"},
    {"code": "IA", "name": "불충분한 인증"},
    {"code": "SE", "name": "불충분한 세션 만료"},
    {"code": "SF", "name": "세션 고정"},
    {"code": "WP", "name": "약한 문자열 강도"},
    {"code": "PV", "name": "프로세스 검증 누락"},
]


def load_items(path: str = _JSON):
    """항목 목록 [{'code', 'name'}, ...] 을 돌려준다.

    JSON 이 있으면 거기서, 없으면 데모 목록에서.
    팀 JSON 구조가 달라도 code / name(또는 id / title) 키를 유연하게 집는다.
    """
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return list(_DEMO_ITEMS)

        # 최상위가 list 이거나 {"items": [...]} 형태 둘 다 지원
        raw = data if isinstance(data, list) else data.get("items", [])
        items = []
        for it in raw:
            if not isinstance(it, dict):
                continue
            code = it.get("code") or it.get("id")
            name = it.get("name") or it.get("title") or ""
            if code:
                items.append({"code": str(code), "name": str(name)})
        if items:
            return items

    return list(_DEMO_ITEMS)
