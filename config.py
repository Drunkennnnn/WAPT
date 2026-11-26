"""
환경설정 로더.

.env(또는 OS 환경변수)에서 API 키와 연결 설정을 읽는다.
키는 절대 코드/깃에 넣지 말 것 — .env 는 .gitignore 에 들어가 있다.
처음 세팅: `.env.example` 을 `.env` 로 복사하고 값 채우기.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# 프로젝트 폴더의 .env 를 읽는다. 이미 설정된 OS 환경변수가 우선한다.
load_dotenv(Path(__file__).parent / ".env", override=False)


@dataclass(frozen=True)
class Settings:
    openrouter_api_key: str
    openrouter_base_url: str
    llm_model: str
    burp_proxy: str
    browser_cdp_url: str

    @property
    def has_api_key(self) -> bool:
        return bool(self.openrouter_api_key)

    @property
    def has_cdp(self) -> bool:
        return bool(self.browser_cdp_url)


def get_settings() -> Settings:
    return Settings(
        openrouter_api_key=os.getenv("OPENROUTER_API_KEY", "").strip(),
        openrouter_base_url=os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").strip(),
        llm_model=os.getenv("LLM_MODEL", "deepseek/deepseek-chat").strip(),
        burp_proxy=os.getenv("BURP_PROXY", "http://127.0.0.1:8080").strip(),
        # Burp 경유로 미리 띄운 크롬에 붙을 CDP 주소. 비우면 로컬 크롬을 직접 띄운다(프록시 미경유).
        browser_cdp_url=os.getenv("BROWSER_CDP_URL", "").strip(),
    )


def require_api_key() -> str:
    """키가 없으면 바로 알 수 있게 명확한 에러를 낸다."""
    key = get_settings().openrouter_api_key
    if not key:
        raise RuntimeError(
            "OPENROUTER_API_KEY 가 없습니다. 프로젝트 폴더에 .env 를 만들고 "
            "OPENROUTER_API_KEY=... 를 넣으세요 (.env.example 참고)."
        )
    return key
