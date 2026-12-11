"""
간단 사이트 크롤러.

대상 사이트를 BFS 로 훑어 '같은 호스트'의 URL 목록을 모은다. 그 목록을 에이전트
태스크에 넘기면, 에이전트가 전 사이트를 스스로 헤매지 않고 그 페이지들을 우선
점검한다(라운드 낭비 ↓, 커버리지 ↑).

한계: 로그인 세션 없이 도는 단순 크롤러라, 로그인 필요한 페이지는 못 들어간다
(로그인 벽까지만 수집). Burp 프록시를 주면 수집 트래픽도 Burp 에 잡힌다.
"""
import re
from html.parser import HTMLParser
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


# onclick / JS 문자열 속 엔드포인트(location.href='/xxx.do' 등)도 잡는다
_ENDPOINT_RE = re.compile(
    r"""["'(](/?[A-Za-z0-9_][A-Za-z0-9_\-./]*?\.(?:do|jsp|php|action|nhn)"""
    r"""(?:\?[^"'<>)\s]*)?)["')]""", re.I)


def _extract_links(html: str, base_url: str, host: str) -> list[str]:
    out, seen = [], set()
    raws = _HREF.findall(html or "") + _ENDPOINT_RE.findall(html or "")
    for raw in raws:
        if not raw or raw.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
            continue
        u = urljoin(base_url, raw)
        p = urlparse(u)
        if p.scheme not in ("http", "https") or p.hostname != host:
            continue
        if p.path.lower().endswith(_SKIP_EXT):
            continue
        clean = p._replace(fragment="").geturl()
        if clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


class _FormParser(HTMLParser):
    """HTML 에서 <form> 과 입력 필드들을 수집(표준 라이브러리만 사용)."""

    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action", ""),
                         "method": (a.get("method") or "get").lower(), "inputs": []}
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            self._cur["inputs"].append({"name": a.get("name"),
                                        "type": (a.get("type") or "text").lower(),
                                        "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


# JS/메타 리다이렉트(window.location.replace('/adminLoginForm.do') 등) 탐지
_REDIR_RE = re.compile(
    r"""location\s*(?:\.\s*(?:replace|assign|href)\s*)?(?:=|\()\s*["']([^"']+)["']""",
    re.I)
_META_RE = re.compile(r"""<meta[^>]+http-equiv=["']?refresh[^>]*url=([^"'>\s]+)""", re.I)


def _find_login_form(sess, url, proxies, timeout, hops=3):
    """url 에서 시작해, 리다이렉트를 따라가며 비밀번호 필드가 있는 폼을 찾는다."""
    try:
        r = sess.get(url, proxies=proxies, verify=False, timeout=timeout)
    except Exception as e:
        return None, None, f"로그인 페이지 요청 실패: {e}"
    host = urlparse(url).hostname
    for _ in range(hops):
        p = _FormParser()
        p.feed(r.text)
        form = next((f for f in p.forms
                     if any(i["type"] == "password" for i in f["inputs"])), None)
        if form:
            return r, form, None
        m = _REDIR_RE.search(r.text) or _META_RE.search(r.text)
        if not m:
            break
        nxt = urljoin(r.url, m.group(1).split(";")[0])
        if urlparse(nxt).hostname != host:
            break
        try:
            r = sess.get(nxt, proxies=proxies, verify=False, timeout=timeout)
        except Exception:
            break
    return r, None, "로그인 폼(비밀번호 필드)을 못 찾음"


def _auto_login(sess, login_url, uid, pw, proxies, timeout):
    """로그인 폼을 파싱해 계정을 POST 하고, 로그인 후 랜딩 URL 을 돌려준다.

    반환: (성공여부, 메모, 랜딩URL)
    """
    r, form, err = _find_login_form(sess, login_url, proxies, timeout)
    if form is None:
        return False, err, (r.url if r is not None else None)

    data, passf = {}, None
    for i in form["inputs"]:
        if not i["name"]:
            continue
        if i["type"] == "password":
            passf = i["name"]; data[i["name"]] = pw
        elif i["type"] in ("submit", "button", "image"):
            if i["value"]:
                data[i["name"]] = i["value"]
        else:
            data[i["name"]] = i["value"]        # hidden/CSRF 토큰 등 보존
    # 아이디 필드 추정: name 에 id/user/email/login 등 포함 우선, 아니면 첫 텍스트 필드
    cands = [i for i in form["inputs"]
             if i["name"] and i["type"] in ("text", "email", "tel", "")]
    userf = next((i["name"] for i in cands
                  if any(k in i["name"].lower()
                         for k in ("id", "user", "email", "login", "account", "mem"))),
                 cands[0]["name"] if cands else None)
    if not userf or not passf:
        return False, f"아이디/비번 필드 식별 실패 (user={userf}, pass={passf})", None
    data[userf] = uid

    action = urljoin(r.url, form["action"] or r.url)
    try:
        if form["method"] == "post":
            r2 = sess.post(action, data=data, proxies=proxies, verify=False,
                           timeout=timeout, allow_redirects=True)
        else:
            r2 = sess.get(action, params=data, proxies=proxies, verify=False,
                          timeout=timeout, allow_redirects=True)
    except Exception as e:
        return False, f"로그인 전송 실패: {e}", None
    return True, f"로그인 시도 완료 (아이디필드={userf})", r2.url


def crawl(base_url: str, max_pages: int = 40, max_depth: int = 2,
          proxy: str | None = None, timeout: float = 6,
          login: dict | None = None, report: dict | None = None) -> list[str]:
    """base_url 에서 시작해 같은 호스트 페이지 URL 을 최대 max_pages 개 모은다.

    login={'id','pw','url'} 을 주면 먼저 로그인한 뒤, 로그인 후 랜딩 페이지부터도
    크롤한다(로그인 뒤 페이지까지 수집). report dict 를 주면 로그인 결과를 채운다.
    """
    if "://" not in base_url:
        base_url = "http://" + base_url
    host = urlparse(base_url).hostname
    proxies = {"http": proxy, "https": proxy} if proxy else None
    sess = requests.Session()
    seen: set[str] = set()
    found: list[str] = []
    queue: list[tuple[str, int]] = [(base_url, 0)]

    # 로그인 후 랜딩 페이지도 시드로 추가 (로그인 뒤 영역 진입)
    if login and login.get("id") and login.get("pw"):
        lu = (login.get("url") or "").strip() or base_url
        if not lu.startswith("http"):
            lu = urljoin(base_url, lu)
        ok, note, landing = _auto_login(sess, lu, login["id"], login["pw"],
                                        proxies, timeout)
        # 랜딩이 다시 로그인 폼이면 로그인 실패로 본다
        looks_login = bool(landing and re.search(r"login", landing, re.I))
        if report is not None:
            report.update({"attempted": True, "sent": ok, "landing": landing,
                           "note": note, "likely_success": ok and not looks_login})
        if ok and landing and urlparse(landing).hostname == host:
            queue.insert(0, (landing, 0))
        max_depth = max(max_depth, 3)   # 로그인 뒤엔 메뉴가 깊어서 깊이 ↑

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
