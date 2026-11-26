"""
간단 사이트 크롤러.

대상 사이트를 BFS 로 훑어 '같은 호스트'의 URL 목록을 모은다. 그 목록을 에이전트
태스크에 넘기면, 에이전트가 전 사이트를 스스로 헤매지 않고 그 페이지들을 우선
점검한다(라운드 낭비 ↓, 커버리지 ↑).

한계: 로그인 세션 없이 도는 단순 크롤러라, 로그인 필요한 페이지는 못 들어간다
(로그인 벽까지만 수집). Burp 프록시를 주면 수집 트래픽도 Burp 에 잡힌다.
"""
import re
from urllib.parse import urljoin, urlparse

import requests

try:
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except Exception:
    pass

_HREF = re.compile(r"""(?:href|src)\s*=\s*["']([^"'>\s]+)""", re.I)
# 자산·비페이지 확장자는 제외
_SKIP_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
             ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".webp")


def _extract_links(html: str, base_url: str, host: str) -> list[str]:
    out = []
    for raw in _HREF.findall(html or ""):
        if raw.startswith(("mailto:", "tel:", "javascript:", "data:")):
            continue
        u = urljoin(base_url, raw)
        p = urlparse(u)
        if p.scheme not in ("http", "https") or p.hostname != host:
            continue
        if p.path.lower().endswith(_SKIP_EXT):
            continue
        out.append(p._replace(fragment="").geturl())
    return out


def crawl(base_url: str, max_pages: int = 40, max_depth: int = 2,
          proxy: str | None = None, timeout: float = 6) -> list[str]:
    """base_url 에서 시작해 같은 호스트 페이지 URL 을 최대 max_pages 개 모은다."""
    if "://" not in base_url:
        base_url = "http://" + base_url
    host = urlparse(base_url).hostname
    proxies = {"http": proxy, "https": proxy} if proxy else None
    sess = requests.Session()
    seen: set[str] = set()
    found: list[str] = []
    queue: list[tuple[str, int]] = [(base_url, 0)]

    while queue and len(found) < max_pages:
        url, depth = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            r = sess.get(url, proxies=proxies, verify=False, timeout=timeout,
                         allow_redirects=True)
        except Exception:
            continue
        found.append(r.url)   # 리다이렉트 후 최종 URL
        if depth < max_depth and "html" in r.headers.get("Content-Type", ""):
            for link in _extract_links(r.text, r.url, host):
                if link not in seen:
                    queue.append((link, depth + 1))
    return found
