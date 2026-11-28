"""결정적 점검(스크립트)용 공통 인프라.

왜: LLM 이 브라우저를 한 스텝씩 모는 방식은 느리고(스텝마다 API 왕복) 흔들린다.
요청/응답·DOM 레벨에서 판정이 끝나는 항목(SQLi, XSS, 디렉터리 인덱싱 등)은 결정적
스크립트로 돌리면 초 단위로 끝나고 재현성이 100% 다. 이 모듈은 그 공통 틀을 준다:
  - 대상 세션(필요하면 Burp 프록시 경유 → 트래픽이 Burp 에 그대로 잡힘)
  - 입력점(폼 필드·쿼리 파라미터) 탐색 (crawler 재사용)
  - 응답 시그니처 헬퍼(SQL 오류·반사·스택트레이스 등)
  - 결과(Finding) 집계 → 대시보드 계약(dict) 변환

대상에 실제 요청을 보낸다. 반드시 '진단 허가를 받은' 대상에만 쓸 것.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

import requests

try:
    requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
except Exception:
    pass


# ── 결과 모델 ────────────────────────────────────────────
_RANK = {"취약": 2, "추가확인": 1, "양호": 0}


@dataclass
class Finding:
    verdict: str = "양호"           # 취약 | 추가확인 | 양호
    endpoint: str = ""
    param: str = ""
    payload: str = ""
    evidence: str = ""             # 근거(관찰된 시그니처 발췌)

    def line(self) -> str:
        p = f" (파라미터 {self.param})" if self.param else ""
        pl = f" / payload: {self.payload}" if self.payload else ""
        return f"[{self.verdict}] {self.endpoint}{p}{pl} — {self.evidence}"


@dataclass
class Context:
    """한 항목 점검에 필요한 상태 묶음."""
    target: str                                  # 호스트 또는 base url
    base_url: str                                # http://host/
    session: requests.Session
    proxies: dict | None
    timeout: float = 8.0
    pages: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)   # {page, action, method, inputs}
    points: list["InputPoint"] = field(default_factory=list)
    item: dict | None = None                     # 주통기 항목 상세
    req_count: int = 0
    txns: list = field(default_factory=list)     # 증적용 요청/응답 보관(requests.Response)
    _log = None                                  # add_step 콜백

    def log(self, tag: str, text: str) -> None:
        if callable(self._log):
            try:
                self._log(tag, text)
            except Exception:
                pass

    def get(self, url, **kw):
        return self._req("GET", url, **kw)

    def request(self, method, url, **kw):
        return self._req(method, url, **kw)

    def _req(self, method, url, **kw):
        kw.setdefault("proxies", self.proxies)
        kw.setdefault("verify", False)
        kw.setdefault("timeout", self.timeout)
        kw.setdefault("allow_redirects", True)
        self.req_count += 1
        try:
            resp = self.session.request(method, url, **kw)
        except Exception:
            return None
        # 증적용: 보낸 요청/받은 응답을 보관(최대 400건). 보고서 req/resp 원문에 쓴다.
        try:
            if len(self.txns) < 400:
                self.txns.append(resp)
        except Exception:
            pass
        return resp


@dataclass
class InputPoint:
    url: str                     # 요청 URL(GET) 또는 폼 action
    method: str                  # get | post
    params: dict                 # 기본값이 채워진 전체 파라미터
    inject: str                  # 이 점검에서 변조할 파라미터 이름
    where: str = "query"         # query | form

    def send(self, ctx: Context, value: str):
        data = dict(self.params)
        data[self.inject] = value
        if self.method == "post":
            return ctx.request("POST", self.url, data=data)
        return ctx.request("GET", self.url, params=data)


# ── 입력점 탐색 ──────────────────────────────────────────
class _FormParser(HTMLParser):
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


def build_context(target: str, options: dict, add_step=None) -> Context:
    """대상을 크롤해 페이지·폼·입력점을 모은 Context 를 만든다."""
    import crawler

    base = target if "://" in target else "http://" + target
    host = urlparse(base).hostname
    proxy = options.get("burp_proxy") if options.get("use_burp") else None
    proxies = {"http": proxy, "https": proxy} if proxy else None

    sess = requests.Session()
    sess.headers.update({"User-Agent": "jm-scan/1.0"})

    ctx = Context(target=host or target, base_url=base.rstrip("/") + "/",
                  session=sess, proxies=proxies,
                  timeout=float(options.get("timeout", 8)))
    ctx._log = add_step

    # 로그인 계정이 있으면 크롤이 로그인 뒤 페이지까지 수집
    login = None
    if (options.get("login_id") or "").strip() and options.get("login_pw"):
        login = {"id": options["login_id"], "pw": options["login_pw"],
                 "url": options.get("login_url") or ""}

    ctx.log("act", f"{host} 크롤링(입력점 수집)…")
    try:
        pages = crawler.crawl(base, max_pages=int(options.get("max_pages", 30)),
                              max_depth=2, proxy=proxy, timeout=ctx.timeout,
                              login=login)
    except Exception as e:
        pages = [base]
        ctx.log("obs", f"크롤 일부 실패: {e}")
    ctx.pages = pages or [base]
    ctx.log("obs", f"페이지 {len(ctx.pages)}개 수집")

    # 각 페이지에서 폼 파싱 + 쿼리 파라미터 수집 → 입력점
    forms, points, seen_pt = [], [], set()
    for url in ctx.pages:
        # GET 쿼리 파라미터
        q = urlparse(url).query
        if q:
            params = dict(parse_qsl(q, keep_blank_values=True))
            clean = urlunparse(urlparse(url)._replace(query=""))
            for name in params:
                key = ("q", clean, name)
                if key in seen_pt:
                    continue
                seen_pt.add(key)
                points.append(InputPoint(url=clean, method="get",
                                         params=dict(params), inject=name, where="query"))
        # 폼
        r = ctx.get(url)
        if r is None or "html" not in r.headers.get("Content-Type", ""):
            continue
        fp = _FormParser()
        try:
            fp.feed(r.text)
        except Exception:
            continue
        for f in fp.forms:
            action = urljoin(r.url, f["action"] or r.url)
            if urlparse(action).hostname != host:
                continue
            fields = {}
            for i in f["inputs"]:
                if i["name"] and i["type"] not in ("submit", "button", "image"):
                    fields[i["name"]] = i.get("value") or ""
            forms.append({"page": r.url, "action": action,
                          "method": f["method"], "inputs": f["inputs"], "fields": fields})
            for i in f["inputs"]:
                n, t = i["name"], i["type"]
                if not n or t in ("submit", "button", "image", "hidden", "password",
                                  "file", "checkbox", "radio"):
                    continue
                key = ("f", action, n)
                if key in seen_pt:
                    continue
                seen_pt.add(key)
                base_fields = dict(fields)
                base_fields.setdefault(n, "test")
                points.append(InputPoint(url=action, method=f["method"],
                                         params=base_fields, inject=n, where="form"))
    ctx.forms = forms
    ctx.points = points
    ctx.log("obs", f"폼 {len(forms)}개 · 주입 가능한 입력점 {len(points)}개 식별")
    return ctx


# ── 응답 시그니처 헬퍼 ───────────────────────────────────
_SQL_ERRORS = re.compile(
    r"(SQL syntax|mysql_fetch|mysqli?|ORA-\d{5}|PLS-\d|PostgreSQL.*ERROR|"
    r"SQLServer|Unclosed quotation|ODBC SQL|SQLite/JDBC|SQLiteException|"
    r"Syntax error.*query|Warning.*mysql|valid MySQL result|"
    r"com\.microsoft\.sqlserver|System\.Data\.SqlClient|"
    r"JDBC|SQLException|near \"|quoted string not properly)", re.I)

_STACK = re.compile(
    r"(Exception in thread|at java\.|at org\.apache|at com\.|\.java:\d+|"
    r"Traceback \(most recent call last\)|File \".*\", line \d+|"
    r"Fatal error:|Warning:.*on line \d+|Whitelabel Error Page|"
    r"javax\.servlet|org\.springframework|System\.NullReference|"
    r"ASP\.NET|Microsoft OLE DB|\.jsp:\d+|Undefined index|Stack trace:)", re.I)

_PASSWD = re.compile(r"root:.*:0:0:", re.I)
_WININI = re.compile(r"\[(fonts|extensions|mci extensions)\]", re.I)
_WEBINF = re.compile(r"<web-app|<servlet|</web-app>", re.I)

_EMAIL = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_PRIVIP = re.compile(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
                     r"172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b")
_SECRET = re.compile(r"(BEGIN (?:RSA|EC|OPENSSH|PRIVATE) KEY|AKIA[0-9A-Z]{16}|"
                     r"xox[baprs]-[0-9A-Za-z\-]+|password\s*[:=]\s*[\"'][^\"']+)", re.I)
_DEVCOMMENT = re.compile(r"<!--[^>]*?(TODO|FIXME|password|passwd|debug|test\s*account|"
                         r"비밀번호|관리자|내부)[^>]*?-->", re.I)
_AUTOINDEX = re.compile(r"(Index of /|Directory Listing For|\[To Parent Directory\]|"
                        r"<title>Index of)", re.I)


def has_sql_error(text: str) -> str | None:
    m = _SQL_ERRORS.search(text or "")
    return m.group(0)[:80] if m else None


def has_stack_trace(text: str) -> str | None:
    m = _STACK.search(text or "")
    return m.group(0)[:80] if m else None


def reflected(text: str, marker: str) -> bool:
    return bool(text) and marker in text


def snippet(text: str, around: str, span: int = 70) -> str:
    """text 에서 around 주변을 잘라 근거로 보여준다."""
    if not text:
        return ""
    i = text.find(around)
    if i < 0:
        return text[:span].replace("\n", " ")
    s = max(0, i - span // 2)
    return text[s:i + len(around) + span // 2].replace("\n", " ").strip()


_SKIP_HDR = {"cookie", "authorization"}   # 민감 헤더는 증적에서 마스킹


def dump_http(resp, body_limit: int = 1500) -> tuple[str, str]:
    """requests.Response → (요청 원문, 응답 원문) 읽기 좋은 텍스트로 덤프한다.

    증적(Evidence)으로 보고서에 그대로 넣을 수 있게 HTTP 메시지 형식으로 만든다.
    쿠키·인증 헤더는 값 마스킹한다.
    """
    if resp is None:
        return "", ""
    req = getattr(resp, "request", None)
    # ── 요청 ──
    lines = []
    if req is not None:
        from urllib.parse import urlparse
        pu = urlparse(req.url)
        path = pu.path + (("?" + pu.query) if pu.query else "")
        lines.append(f"{req.method} {path or '/'} HTTP/1.1")
        lines.append(f"Host: {pu.netloc}")
        for k, v in (req.headers or {}).items():
            if k.lower() == "host":
                continue
            if k.lower() in _SKIP_HDR:
                v = "<마스킹>"
            lines.append(f"{k}: {v}")
        body = req.body
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        if body:
            lines.append("")
            lines.append(str(body)[:body_limit])
    req_text = "\n".join(lines)
    # ── 응답 ──
    rlines = [f"HTTP/1.1 {resp.status_code} {getattr(resp, 'reason', '') or ''}".rstrip()]
    for k, v in (resp.headers or {}).items():
        if k.lower() == "set-cookie":
            v = v.split("=", 1)[0] + "=<마스킹>"
        rlines.append(f"{k}: {v}")
    rlines.append("")
    rlines.append((resp.text or "")[:body_limit])
    return req_text, "\n".join(rlines)


# ── 결과 집계 → 대시보드 계약 ────────────────────────────
def aggregate(code: str, ctx: Context, findings: list[Finding],
              tested: str) -> dict:
    """Finding 들을 대시보드가 기대하는 outcome dict 로 합친다."""
    item = ctx.item or {}
    remediation = remediation_for(code, item)

    worst = max(findings, key=lambda f: _RANK.get(f.verdict, 0), default=None)
    verdict = worst.verdict if worst else "양호"
    vulns = [f for f in findings if f.verdict == "취약"]
    reviews = [f for f in findings if f.verdict == "추가확인"]

    steps = [("act", tested)]
    for f in (vulns or reviews)[:8]:
        steps.append(("obs", f.line()[:240]))
    if verdict == "양호":
        steps.append(("obs", "취약 시그니처 미발견"))
    steps.append(("verdict", f"판단: {verdict}"))

    if vulns:
        ev = " / ".join(f"{f.endpoint}{(' ['+f.param+']') if f.param else ''}: {f.evidence}"
                        for f in vulns[:5])
        endpoint = vulns[0].endpoint
    elif reviews:
        ev = " / ".join(f"{f.endpoint}: {f.evidence}" for f in reviews[:5])
        endpoint = reviews[0].endpoint
    else:
        good = (item.get("criteria") or {}).get("good", "")
        ev = f"점검 결과 해당 취약점 시그니처가 관찰되지 않음. {good}".strip()
        endpoint = ctx.base_url

    return {
        "steps": steps,
        "burp_requests": ctx.req_count,
        "action": f"{code} 점검 완료 (스크립트, 요청 {ctx.req_count}건)",
        "result": {
            "verdict": verdict,
            "endpoint": endpoint,
            "evidence": ev[:1200],
            "remediation": remediation,
        },
    }


def load_item_meta(code: str) -> dict | None:
    try:
        from jutonggi import load_item
        return load_item(code)
    except Exception:
        return None


def _default_remediation(code: str) -> str:
    return {
        "SI": "모든 입력값을 매개변수화 쿼리(Prepared Statement)로 처리하고 입력 검증·에스케이프를 적용한다.",
        "XS": "출력 시 HTML 엔티티 인코딩, 입력 검증, CSP 적용으로 스크립트 삽입을 차단한다.",
        "CI": "사용자 입력을 코드/명령으로 평가하지 않도록 하고 화이트리스트 검증·샌드박싱을 적용한다.",
        "DI": "웹서버 디렉터리 자동 인덱싱을 비활성화(Options -Indexes)한다.",
        "EP": "상세 오류/스택트레이스를 노출하지 않도록 사용자용 커스텀 에러페이지를 적용한다.",
        "IL": "응답·주석·백업파일에서 민감정보(계정·키·내부경로·버전)를 제거하고 접근을 차단한다.",
        "WM": "불필요한 HTTP 메소드(PUT/DELETE/TRACE 등)를 비활성화한다.",
        "CC": "세션 쿠키에 HttpOnly·Secure·SameSite 속성을 설정하고 민감 쿠키를 암호화·서명한다.",
        "SN": "로그인 등 민감 정보 전송 구간에 HTTPS(TLS)를 강제한다.",
        "AE": "관리자 페이지 접근을 허가된 IP로 제한하고 인증을 강화한다.",
        "FD": "다운로드 경로를 화이트리스트/인덱스로 제한하고 경로 조작(../) 입력을 차단한다.",
        "CF": "상태변경 요청에 CSRF 토큰을 적용하고 쿠키에 SameSite 를 설정한다.",
        "IS": "로그인 후 세션 ID 재발급, 충분한 엔트로피, 적절한 만료·무효화를 적용한다.",
    }.get(code.upper(), "")


def remediation_for(code: str, item: dict | None = None) -> str:
    """조치 문구를 '항상' 주통기 근거로 채운다(공란·"(조치 권고 없음)" 금지).

    우선순위: ①주통기 항목 remediation_summary → ②_default_remediation(code)
    → ③일반 문구. 어디서 왔는지 '근거'를 앞에 붙여 사용자가 출처를 알 수 있게 한다.
    """
    code = (code or "").upper()
    item = item if item is not None else (load_item_meta(code) or {})
    summary = (item.get("remediation_summary") or "").strip()
    if summary:
        return f"[{code}] 주통기 조치방법 근거 — {summary}"
    d = (_default_remediation(code) or "").strip()
    if d:
        return f"[{code}] 기본 조치 기준 — {d}"
    return "보안 설정·입력 검증·최소 권한 원칙을 적용해 해당 취약점을 제거한다."
