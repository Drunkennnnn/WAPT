"""첨부·생성 파일을 디스크(files/)에 보관하고 목록/저장/삭제를 제공한다.

- uploads/ : 채팅으로 올린 이미지 등 첨부 파일
- exports/ : 결과 내보내기(JSON/CSV) 등 생성 파일

디스크 기반이라 목록이 새로고침(F5)해도 유지된다(state_store 와 같은 취지).
삭제/읽기는 files/ 하위 경로에서만 허용(경로 조작 방지).
"""
from __future__ import annotations

import os
import re
import threading
import time

_BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")
_DIRS = {"uploads": os.path.join(_BASE, "uploads"),
         "exports": os.path.join(_BASE, "exports")}
_lock = threading.Lock()


def _ensure(kind: str) -> str:
    d = _DIRS.get(kind)
    if d is None:
        raise ValueError(f"알 수 없는 파일 종류: {kind}")
    os.makedirs(d, exist_ok=True)
    return d


def _safe_name(name: str) -> str:
    """파일명에서 경로·위험 문자를 제거한다(한글·영문·숫자·._- 와 공백만 허용)."""
    name = os.path.basename(name or "file")
    name = re.sub(r"[^\w.\-가-힣 ]", "_", name).strip()
    return (name or "file")[:120]


def _within_base(path: str) -> bool:
    ap = os.path.abspath(path)
    return ap == os.path.abspath(_BASE) or ap.startswith(os.path.abspath(_BASE) + os.sep)


def save(kind: str, name: str, data: bytes) -> str:
    """바이트를 files/<kind>/ 에 '시각_이름'으로 저장하고 경로를 돌려준다(덮어쓰기 안 함)."""
    d = _ensure(kind)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    path = os.path.join(d, f"{stamp}_{_safe_name(name)}")
    with _lock:
        root, ext = os.path.splitext(path)
        i = 1
        while os.path.exists(path):
            path = f"{root}_{i}{ext}"
            i += 1
        with open(path, "wb") as f:
            f.write(data)
    return path


def list_files(kind: str) -> list[dict]:
    """files/<kind>/ 의 파일 목록을 최신순으로 돌려준다 [{name,path,size,mtime}]."""
    d = _ensure(kind)
    out = []
    for n in os.listdir(d):
        p = os.path.join(d, n)
        if os.path.isfile(p):
            s = os.stat(p)
            out.append({"name": n, "path": p, "size": s.st_size, "mtime": s.st_mtime})
    out.sort(key=lambda x: x["mtime"], reverse=True)
    return out


def delete(path: str) -> bool:
    """files/ 하위 파일만 삭제한다."""
    if not _within_base(path):
        return False
    try:
        os.remove(os.path.abspath(path))
        return True
    except Exception:
        return False


def read(path: str) -> bytes:
    """files/ 하위 파일을 읽는다(없거나 범위 밖이면 빈 바이트)."""
    if not _within_base(path):
        return b""
    try:
        with open(os.path.abspath(path), "rb") as f:
            return f.read()
    except Exception:
        return b""


def is_image(name: str) -> bool:
    return name.lower().endswith((".png", ".jpg", ".jpeg", ".webp", ".gif"))


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def export_path(name: str) -> str:
    """exports/ 에 '시각_이름'으로 충돌 없는 저장 경로를 만들어 돌려준다(쓰기 전용 예약)."""
    d = _ensure("exports")
    stamp = time.strftime("%Y%m%d_%H%M%S")
    path = os.path.join(d, f"{stamp}_{_safe_name(name)}")
    root, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(path):
        path = f"{root}_{i}{ext}"
        i += 1
    return path


def uploads_paths() -> list[str]:
    """uploads/ 파일 경로를 최신순으로 돌려준다(첨부 자동 탐색용)."""
    return [f["path"] for f in list_files("uploads")]
