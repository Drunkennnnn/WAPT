"""
스캔 에이전트(browser-use)가 자율적으로 쓸 수 있는 프록시 레벨 도구.

send_http_request: 대상에 raw HTTP 요청을 (설정 시 Burp 프록시 경유로) 보낸다.
브라우저로 하기 어려운 조작 — 헤더·쿠키 변조 후 재전송, 비정상 메소드(PUT/DELETE/
TRACE), 요청 바디 조작 — 을 에이전트가 스스로 수행하게 한다. Burp 를 거치면 그
요청이 Burp 히스토리에 잡히고 사람이 가로채거나 Match&Replace 로 추가 변조할 수 있다.

허가 대상 전제. block_out_of_scope 면 대상 호스트 밖으로는 못 보낸다.
"""
from urllib.parse import urlparse

import requests

try:  # verify=False 경고 억제
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except Exception:
    pass


def _send(method: str, url: str, headers: str, body: str,
          proxy: str | None, allowed_host: str | None) -> str:
    host = urlparse(url if "://" in url else "http://" + url).hostname or ""
    if allowed_host and host and allowed_host not in host and host not in allowed_host:
        return f"범위 밖 호스트 차단: {host} (허용: {allowed_host})"
    hdrs = {}
    for line in (headers or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip()] = v.strip()
    proxies = {"http": proxy, "https": proxy} if proxy else None
    try:
        r = requests.request(method.upper(), url, headers=hdrs or None,
                             data=body or None, proxies=proxies, verify=False,
                             timeout=20, allow_redirects=False)
        shown = dict(list(r.headers.items())[:12])
        return (f"HTTP {r.status_code}\n응답 헤더(일부): {shown}\n\n"
                f"응답 본문(앞부분):\n{r.text[:1500]}")
    except Exception as e:
        return f"요청 실패: {type(e).__name__}: {e}"


def build(proxy: str | None, target_host: str, block_out_of_scope: bool):
    """browser-use Tools 객체를 만들어 send_http_request 액션을 등록해 돌려준다."""
    from browser_use import Tools

    tools = Tools()
    allowed = target_host if block_out_of_scope else None
    via = "설정된 Burp 프록시를 경유해 " if proxy else ""

    @tools.action(
        f"대상에 raw HTTP 요청을 {via}보내고 응답(상태/헤더/본문)을 받는다. "
        "브라우저로 하기 어려운 작업에 써라: 헤더·쿠키를 바꿔 재전송, 비정상 메소드"
        "(PUT/DELETE/TRACE/OPTIONS) 시도, 요청 바디 변조. "
        "headers 는 'Key: Value' 를 줄바꿈으로 여러 개."
    )
    def send_http_request(method: str, url: str,
                          headers: str = "", body: str = "") -> str:
        return _send(method, url, headers, body, proxy, allowed)

    return tools
