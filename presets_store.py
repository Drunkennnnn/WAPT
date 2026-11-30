"""
진단 설정 묶음(프리셋) 저장소 — 자주 쓰는 '진단 설정' 한 벌을 이름 붙여 저장/불러오기.

왜: 지금 대상 목록(TARGETS)·강도·범위 같은 설정이 코드에 고정돼 있어 매번 손으로
바꿔야 한다. 설정 한 벌을 JSON 으로 저장해 두면 골라서 불러오기만 하면 된다.

저장 위치: 프로젝트 폴더의 presets/ (각 묶음이 파일 하나). 계정 아이디 등 식별정보가
들어갈 수 있어 .gitignore 로 저장소에서 제외한다.

보안: **비밀번호(login_pw)는 저장하지 않는다.** 아이디·로그인 URL 까지만 담는다.
"""
import json
import os
import re
import threading

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "presets")
_lock = threading.Lock()

# 묶음에 담는 '진단 설정' 키 — session_state 키 이름과 그대로 맞춘다.
# login_pw(비밀번호)는 의도적으로 제외한다.
FIELDS = ("host", "env", "intensity", "scope_mode", "scope_focus",
          "selected", "max_rounds", "safe_scope", "use_burp",
          "login_url", "login_id")


def _ensure_dir() -> None:
    os.makedirs(_DIR, exist_ok=True)


def _safe_name(name: str) -> str:
    """사람이 붙인 이름을 파일명으로 안전하게 바꾼다(한글 유지, 경로문자·제어문자 제거)."""
    s = (name or "").strip()
    s = re.sub(r"[\\/:*?\"<>|\x00-\x1f]", "_", s)
    return s[:60] or "무제목"


def collect(ss) -> dict:
    """현재 session_state 에서 묶음에 담을 설정만 추려 dict 로 만든다(비밀번호 제외)."""
    data = {}
    for k in FIELDS:
        try:
            data[k] = ss[k]
        except Exception:
            pass
    return data


def save(name: str, data: dict) -> str:
    """설정 묶음을 이름으로 저장한다(비밀번호 키가 섞여 있어도 제거). 저장 경로를 돌려준다."""
    _ensure_dir()
    clean = {k: data.get(k) for k in FIELDS if k in data}
    clean["name"] = (name or "").strip() or "무제목"
    path = os.path.join(_DIR, _safe_name(name) + ".json")
    with _lock:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(clean, f, ensure_ascii=False, indent=2, default=str)
    return path


def list_presets() -> list[dict]:
    """저장된 묶음을 [{'name', 'host', ...}, ...] 로 돌려준다(이름순). 없으면 빈 목록."""
    if not os.path.isdir(_DIR):
        return []
    out = []
    for fn in sorted(os.listdir(_DIR)):
        if not fn.endswith(".json"):
            continue
        try:
            with open(os.path.join(_DIR, fn), encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                d.setdefault("name", fn[:-5])
                out.append(d)
        except Exception:
            continue
    out.sort(key=lambda d: d.get("name", ""))
    return out


def load(name: str) -> dict | None:
    """이름으로 묶음 하나를 읽는다(없으면 None). 비밀번호는 애초에 저장되지 않는다."""
    path = os.path.join(_DIR, _safe_name(name) + ".json")
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        # 이름 그대로 못 찾으면 목록에서 name 일치로 한 번 더 찾는다(옛 파일명 대비)
        for d in list_presets():
            if d.get("name") == name:
                return d
        return None


def delete(name: str) -> None:
    """이름으로 묶음을 지운다(없어도 조용히 통과)."""
    path = os.path.join(_DIR, _safe_name(name) + ".json")
    try:
        os.remove(path)
        return
    except Exception:
        pass
    # 파일명이 어긋나면 내용의 name 으로 찾아 지운다
    if not os.path.isdir(_DIR):
        return
    for fn in os.listdir(_DIR):
        if not fn.endswith(".json"):
            continue
        fp = os.path.join(_DIR, fn)
        try:
            with open(fp, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and d.get("name") == name:
                os.remove(fp)
                return
        except Exception:
            continue


def apply_to(ss, data: dict) -> None:
    """묶음 값을 session_state 에 반영한다(저장된 키만, 비밀번호는 건드리지 않음)."""
    for k in FIELDS:
        if k in data and data[k] is not None:
            ss[k] = data[k]


def to_bytes(data: dict) -> bytes:
    """묶음을 내려받기용 JSON 바이트로 직렬화한다."""
    clean = {k: data.get(k) for k in FIELDS if k in data}
    clean["name"] = data.get("name", "무제목")
    return json.dumps(clean, ensure_ascii=False, indent=2, default=str).encode("utf-8")


def from_bytes(raw: bytes) -> dict | None:
    """올린 JSON 바이트에서 묶음 dict 를 복원한다(FIELDS 외 키는 버림). 실패 시 None."""
    try:
        d = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(d, dict):
        return None
    out = {k: d[k] for k in FIELDS if k in d}
    out["name"] = str(d.get("name") or "가져온 설정")
    return out
