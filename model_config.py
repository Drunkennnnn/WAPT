"""
런타임 API 키·모델 설정 (UI에서 조절).

config.get_settings() 는 os.environ 을 읽으므로, 여기서 os.environ 을 바꾸면
스캔 에이전트(agent_runner)와 채팅(chat_agent) 양쪽에 즉시 반영된다.
.env 저장은 선택 — 다음 실행에도 유지하고 싶을 때만.
"""
import os
from pathlib import Path

_ENV = Path(__file__).parent / ".env"

# 모델 목록을 못 불러왔을 때 쓰는 기본 후보 (OpenRouter 모델 id)
CURATED = [
    "deepseek/deepseek-v4.1-flash", # 기본값: 브라우저 구동 OK(실측), 저렴. 스텝당은 다소 느림.
    "google/gemini-2.5-flash",     # 가장 빠름(최단 실측)+vision, 폼 탐색 정확.
    "openai/gpt-4.1-mini",         # 빠르고 준수.
    "openai/gpt-4o-mini",          # 더 저렴하나 탐색이 얕음.
    "anthropic/claude-sonnet-4.5", # 공격 추론 깊이 우선(느리고 비쌈).
    "openai/gpt-4.1",              # 최대 깊이(가장 느리고 비쌈).
    "deepseek/deepseek-chat",      # 구(v3): browser-use 코드모드를 못 몰아 2스텝에 멈춤(비권장).
]


def apply_runtime(api_key: str | None = None, model: str | None = None) -> None:
    """현재 프로세스의 환경변수를 갱신한다(이번 세션 즉시 반영)."""
    if api_key is not None:
        os.environ["OPENROUTER_API_KEY"] = api_key
    if model is not None:
        os.environ["LLM_MODEL"] = model


def save_to_env(**kv: str) -> None:
    """.env 에 key=value 를 upsert 한다(없으면 추가, 있으면 교체). 주석은 보존."""
    lines = _ENV.read_text(encoding="utf-8").splitlines() if _ENV.exists() else []
    seen = set()
    out = []
    for ln in lines:
        stripped = ln.lstrip()
        if "=" in ln and not stripped.startswith("#"):
            k = ln.split("=", 1)[0].strip()
            if k in kv:
                out.append(f"{k}={kv[k]}")
                seen.add(k)
                continue
        out.append(ln)
    for k, v in kv.items():
        if k not in seen:
            out.append(f"{k}={v}")
    _ENV.write_text("\n".join(out) + "\n", encoding="utf-8")


def fetch_models(api_key: str, base_url: str) -> list[str]:
    """OpenRouter(OpenAI 호환)에서 사용 가능한 모델 id 목록을 가져온다."""
    from openai import OpenAI

    client = OpenAI(api_key=api_key, base_url=base_url)
    return sorted({m.id for m in client.models.list().data})


def fetch_usage(api_key: str, base_url: str) -> dict:
    """OpenRouter 키의 사용량·한도를 조회한다.

    GET {base_url}/key 는 아래 형태를 돌려준다(필드는 계정에 따라 일부 없음):
      {"data": {"usage": 1.23, "limit": 10, "limit_remaining": 8.77,
                "is_free_tier": false, "label": "..."}}
    - usage: 지금까지 쓴 금액(USD)
    - limit: 키에 걸린 한도(없으면 None = 무제한/계정 잔액까지)
    - limit_remaining: 남은 금액(한도가 있을 때)
    반환: {usage, limit, limit_remaining, is_free_tier, label} (숫자는 float 또는 None)
    """
    import requests

    url = base_url.rstrip("/") + "/key"
    r = requests.get(url, headers={"Authorization": f"Bearer {api_key}"}, timeout=10)
    r.raise_for_status()
    data = (r.json() or {}).get("data", {}) or {}
    return {
        "usage": data.get("usage"),
        "limit": data.get("limit"),
        "limit_remaining": data.get("limit_remaining"),
        "is_free_tier": data.get("is_free_tier"),
        "label": data.get("label"),
    }
