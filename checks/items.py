"""주통기 결정적 항목 13개 체크 함수.

각 함수: check_XX(ctx: Context) -> list[Finding]
ctx 에는 이미 크롤로 수집한 pages/forms/points 가 들어있다(base.build_context).
요청은 ctx.get/ctx.request 로 보낸다(Burp 경유·카운트·예외안전).
"""
from __future__ import annotations

import time
from urllib.parse import urljoin, urlparse

from .base import (Context, Finding, has_sql_error, has_stack_trace, reflected,
                   snippet, _AUTOINDEX, _PASSWD, _WININI, _WEBINF,
                   _EMAIL, _PRIVIP, _SECRET, _DEVCOMMENT)

MAX_POINTS = 25
SESSION_NAMES = {"jsessionid", "phpsessid", "asp.net_sessionid", "aspsessionid",
                 "session", "sessionid", "sid", "connect.sid", "ci_session",
                 "laravel_session", "sessid", "jsession"}


def _points(ctx, where=None):
    pts = ctx.points if where is None else [p for p in ctx.points if p.where == where]
    return pts[:MAX_POINTS]


def _dirs(ctx):
    out, seen = [], set()
    for u in ctx.pages:
        p = urlparse(u)
        path = p.path
        # 파일명 제거 → 상위 디렉터리들
        parts = [x for x in path.split("/") if x]
        acc = ""
        for seg in parts[:-1] if "." in (parts[-1] if parts else "") else parts:
            acc += "/" + seg
            d = f"{p.scheme}://{p.netloc}{acc}/"
            if d not in seen:
                seen.add(d); out.append(d)
    return out[:20]


def _cookies(ctx, urls):
    """주어진 URL 들에서 Set-Cookie 쿠키(플래그 포함)를 모은다."""
    found = {}
    for u in urls:
        r = ctx.get(u)
        if r is None:
            continue
        for c in r.cookies:
            rest = getattr(c, "_rest", {}) or {}
            found[c.name] = {
                "value": c.value or "",
                "secure": bool(c.secure),
                "httponly": any(k.lower() == "httponly" for k in rest),
                "samesite": next((rest[k] for k in rest if k.lower() == "samesite"), None),
            }
    return found


# ── 인젝션 계열 ──────────────────────────────────────────
def check_SI(ctx: Context):
    findings, pts = [], _points(ctx)
    ctx.log("act", f"SQL 인젝션 — 입력점 {len(pts)}개 점검")
    PAYLOADS = ["'", "')", "' OR '1'='1", '" OR "1"="1', "' OR 1=1-- -"]
    for pt in pts:
        base = pt.send(ctx, pt.params.get(pt.inject) or "1")
        bt = (time.time(), base.elapsed.total_seconds() if base is not None else 0)
        hit = False
        for pl in PAYLOADS:
            r = pt.send(ctx, pl)
            if r is None:
                continue
            err = has_sql_error(r.text)
            if err:
                findings.append(Finding("취약", pt.url, pt.inject, pl,
                                        f"DB 오류 메시지 노출: {err}"))
                hit = True
                break
        if hit:
            continue
        t0 = time.time()
        r = pt.send(ctx, "' OR SLEEP(5)-- -")
        dt = time.time() - t0
        if r is not None and dt > 4.5 and bt[1] < 2.0:
            findings.append(Finding("추가확인", pt.url, pt.inject, "' OR SLEEP(5)-- -",
                                    f"시간기반 주입 시 {dt:.1f}s 지연(기준 {bt[1]:.1f}s) — 시간기반 SQLi 의심"))
    return findings


def check_XS(ctx: Context):
    findings, pts = [], _points(ctx)
    ctx.log("act", f"XSS — 입력점 {len(pts)}개 점검")
    tok = "zq9x7k"
    PAYLOADS = [f"<script>{tok}</script>", f'"><svg onload={tok}>',
                f"'><img src=x onerror={tok}>"]
    for pt in pts:
        for pl in PAYLOADS:
            r = pt.send(ctx, pl)
            if r is None:
                continue
            ct = r.headers.get("Content-Type", "")
            if "html" in ct and pl in r.text:
                findings.append(Finding("취약", pt.url, pt.inject, pl,
                    f"입력이 이스케이프 없이 그대로 반사됨: {snippet(r.text, pl)}"))
                break
            if "html" in ct and tok in r.text and ("<" + tok) not in r.text:
                findings.append(Finding("추가확인", pt.url, pt.inject, pl,
                    "입력 일부가 반사됨(부분 인코딩) — 맥락별 XSS 추가확인 필요"))
                break
    return findings


def check_CI(ctx: Context):
    findings, pts = [], _points(ctx)
    ctx.log("act", f"코드/명령/템플릿 인젝션 — 입력점 {len(pts)}개 점검")
    MARK = "zq7a7q"      # '49'를 포함하지 않는 고유 마커 — 입력 반사 여부 확인용
    for pt in pts:
        benign = pt.send(ctx, MARK)
        bbody = benign.text if benign is not None else ""
        # 입력이 반사되는 점만 대상(반사 없으면 평가 결과 '49'의 출처를 신뢰 못함 → 스킵)
        if MARK not in bbody or "49" in bbody:
            continue
        # 템플릿/표현식 인젝션: 7*7 -> 49 (스택트레이스 응답은 제외 → 오탐 방지)
        for pl in ["${7*7}", "#{7*7}", "{{7*7}}", "<%= 7*7 %>"]:
            r = pt.send(ctx, pl)
            if r is None:
                continue
            body = r.text or ""
            if "49" in body and not has_stack_trace(body):
                findings.append(Finding("취약", pt.url, pt.inject, pl,
                    f"표현식이 서버에서 평가됨(7*7→49): {snippet(body, '49')}"))
                break
        else:
            # OS 명령 주입: id -> uid=...gid=
            for pl in [";id", "|id", "`id`", "$(id)", "& dir"]:
                r = pt.send(ctx, pl)
                if r is not None and "uid=" in r.text and "gid=" in r.text \
                        and not has_stack_trace(r.text):
                    findings.append(Finding("취약", pt.url, pt.inject, pl,
                        f"OS 명령 실행 흔적(uid=/gid=): {snippet(r.text, 'uid=')}"))
                    break
    return findings


# ── 노출/누출 계열 ───────────────────────────────────────
def check_DI(ctx: Context):
    findings = []
    dirs = _dirs(ctx)
    ctx.log("act", f"디렉터리 인덱싱 — 디렉터리 {len(dirs)}개 점검")
    for d in dirs:
        r = ctx.get(d)
        if r is not None and r.status_code == 200 and _AUTOINDEX.search(r.text or ""):
            findings.append(Finding("취약", d, "", "",
                "디렉터리 자동 인덱싱 활성(파일 목록 노출)"))
    return findings


def check_EP(ctx: Context):
    findings = []
    ctx.log("act", "에러 페이지 — 비정상 입력/경로로 오류 유발")
    targets = []
    for pt in _points(ctx)[:8]:
        targets.append(("point", pt))
    probes = [urljoin(ctx.base_url, "nonexistent_zq9x7k.jsp"),
              urljoin(ctx.base_url, "%ff%fe'"),
              urljoin(ctx.base_url, "'")]
    for u in probes:
        r = ctx.get(u)
        st = has_stack_trace(r.text) if r is not None else None
        if st:
            findings.append(Finding("취약", u, "", "", f"오류 응답에 내부 스택/상세 노출: {st}"))
    for _, pt in targets:
        r = pt.send(ctx, "'[]{}\\\"")
        st = has_stack_trace(r.text) if r is not None else None
        if st:
            findings.append(Finding("취약", pt.url, pt.inject, "'[]{}", f"스택트레이스 노출: {st}"))
    return findings


_LEAK_FILES = {
    "/.git/config": r"\[core\]",
    "/.svn/entries": r"\d+\s+dir",
    "/WEB-INF/web.xml": r"<web-app|<servlet",
    "/phpinfo.php": r"PHP Version",
    "/server-status": r"Apache Server Status",
    "/.env": r"(?m)^[A-Z0-9_]+=",
    "/web.config": r"<configuration",
    "/.DS_Store": r"Bud1",
}


def check_IL(ctx: Context):
    import re
    findings = []
    ctx.log("act", "정보 누출 — 민감 파일·응답·주석 점검")
    for path, sig in _LEAK_FILES.items():
        u = urljoin(ctx.base_url, path.lstrip("/"))
        r = ctx.get(u)
        if r is not None and r.status_code == 200 and re.search(sig, r.text or ""):
            findings.append(Finding("취약", u, "", "", f"민감 파일 노출({path})"))
    # 페이지 본문·헤더 스캔
    for u in ctx.pages[:15]:
        r = ctx.get(u)
        if r is None:
            continue
        body = r.text or ""
        for rx, label in ((_SECRET, "비밀/키"), (_DEVCOMMENT, "개발주석"),
                          (_PRIVIP, "내부 IP")):
            m = rx.search(body)
            if m:
                findings.append(Finding("추가확인", u, "", "",
                    f"{label} 추정 노출: {m.group(0)[:60]}"))
                break
        banner = r.headers.get("Server", "") + " " + r.headers.get("X-Powered-By", "")
        if any(ch.isdigit() for ch in banner) and banner.strip():
            findings.append(Finding("추가확인", u, "", "",
                f"서버/프레임워크 버전 배너 노출: {banner.strip()[:60]}"))
    # 중복 억제
    uniq, seen = [], set()
    for f in findings:
        k = (f.verdict, f.endpoint, f.evidence[:30])
        if k not in seen:
            seen.add(k); uniq.append(f)
    return uniq


# ── 전송/세션/쿠키 계열 ──────────────────────────────────
def check_SN(ctx: Context):
    findings = []
    ctx.log("act", "데이터 평문 전송 — HTTPS 강제·민감폼 점검")
    scheme = urlparse(ctx.base_url).scheme
    host = urlparse(ctx.base_url).hostname
    # 비밀번호 폼의 전송 구간
    pw_forms = [f for f in ctx.forms
                if any((i["type"] == "password") for i in f["inputs"])]
    for f in pw_forms:
        if urlparse(f["action"]).scheme == "http":
            findings.append(Finding("취약", f["action"], "", "",
                "로그인(비밀번호) 폼이 HTTP 평문으로 전송됨"))
    # HTTPS 가용/강제 여부
    try:
        rs = ctx.get(f"https://{host}/")
    except Exception:
        rs = None
    if scheme == "http" and not pw_forms:
        if rs is None:
            findings.append(Finding("추가확인", ctx.base_url, "", "",
                "사이트가 HTTP 로 제공되며 HTTPS 응답을 확인 못함 — 평문 전송 위험"))
        else:
            findings.append(Finding("추가확인", ctx.base_url, "", "",
                "HTTP 접근이 허용됨 — HTTPS 강제 리다이렉트 여부 확인 필요"))
    return findings


def check_CC(ctx: Context):
    findings = []
    ctx.log("act", "쿠키 변조 — 세션 쿠키 보안 속성 점검")
    cookies = _cookies(ctx, [ctx.base_url] + ctx.pages[:3])
    https = urlparse(ctx.base_url).scheme == "https"
    for name, info in cookies.items():
        sess = name.lower() in SESSION_NAMES or "sess" in name.lower()
        issues = []
        if not info["httponly"]:
            issues.append("HttpOnly 없음")
        if https and not info["secure"]:
            issues.append("Secure 없음")
        if not info["samesite"]:
            issues.append("SameSite 없음")
        if issues and sess:
            findings.append(Finding("취약", ctx.base_url, name, "",
                f"세션 쿠키 보안 속성 미흡: {', '.join(issues)}"))
        elif issues:
            findings.append(Finding("추가확인", ctx.base_url, name, "",
                f"쿠키 '{name}' 속성 미흡: {', '.join(issues)}"))
    return findings


def check_IS(ctx: Context):
    findings = []
    ctx.log("act", "세션 관리 — 세션 쿠키 엔트로피·재발급 점검")
    cookies = _cookies(ctx, [ctx.base_url])
    sess = {n: i for n, i in cookies.items()
            if n.lower() in SESSION_NAMES or "sess" in n.lower()}
    if not sess:
        findings.append(Finding("추가확인", ctx.base_url, "", "",
            "세션 쿠키를 식별하지 못함(비로그인 상태) — 로그인 후 세션 재발급 수동 확인 필요"))
        return findings
    for name, info in sess.items():
        v = info["value"]
        if len(v) < 16:
            findings.append(Finding("취약", ctx.base_url, name, "",
                f"세션 ID 길이 {len(v)} — 엔트로피 부족(추측 위험)"))
        elif not info["httponly"]:
            findings.append(Finding("추가확인", ctx.base_url, name, "",
                "세션 쿠키 HttpOnly 미설정 — 스크립트 탈취 위험"))
        else:
            findings.append(Finding("추가확인", ctx.base_url, name, "",
                "세션 로그인 전후 재발급(고정 공격) 여부는 계정으로 수동 확인 필요"))
    return findings


# ── 접근/메소드 계열 ─────────────────────────────────────
def check_WM(ctx: Context):
    findings = []
    ctx.log("act", "불필요한 Method — OPTIONS/TRACE/PUT 점검")
    r = ctx.request("OPTIONS", ctx.base_url)
    allow = (r.headers.get("Allow", "") if r is not None else "")
    danger = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")
              if m in allow.upper()]
    if danger:
        findings.append(Finding("취약", ctx.base_url, "", "OPTIONS",
            f"위험 메소드 허용(Allow): {', '.join(danger)}"))
    rt = ctx.request("TRACE", ctx.base_url, headers={"X-Probe": "zq9x7k"})
    if rt is not None and rt.status_code == 200 and "zq9x7k" in (rt.text or ""):
        findings.append(Finding("취약", ctx.base_url, "", "TRACE",
            "TRACE 메소드가 요청 헤더를 반사함(XST 가능)"))
    if not findings and allow:
        findings.append(Finding("양호", ctx.base_url, "", "", f"허용 메소드: {allow}"))
    return findings


_ADMIN_PATHS = ["/admin", "/admin/", "/administrator", "/manage", "/management",
                "/adminLoginForm.do", "/admin/login", "/adminpage", "/master",
                "/manager/html", "/console", "/sysadmin"]


def check_AE(ctx: Context):
    findings = []
    ctx.log("act", f"관리자 페이지 노출 — 경로 {len(_ADMIN_PATHS)}개 점검")
    for path in _ADMIN_PATHS:
        u = urljoin(ctx.base_url, path.lstrip("/"))
        r = ctx.get(u)
        if r is None:
            continue
        body = (r.text or "").lower()
        looks_admin = any(k in body for k in ("admin", "관리자", "password", "login",
                                              "비밀번호", "로그인"))
        if r.status_code == 200 and looks_admin:
            findings.append(Finding("취약", r.url, "", "",
                "관리자 인터페이스가 외부에서 접근 가능(IP 제한 없이 노출)"))
    return findings


_FD_NAMES = ("file", "filename", "filepath", "path", "down", "download", "doc",
             "attach", "filename", "savepath", "fname", "name")
_FD_PAYLOADS = ["../../../../../../etc/passwd", "....//....//....//etc/passwd",
                "/etc/passwd", "..\\..\\..\\..\\windows\\win.ini",
                "../../../../WEB-INF/web.xml"]


def check_FD(ctx: Context):
    findings = []
    pts = [p for p in ctx.points
           if any(k in p.inject.lower() for k in _FD_NAMES)][:MAX_POINTS]
    ctx.log("act", f"파일 다운로드(경로조작) — 후보 파라미터 {len(pts)}개 점검")
    for pt in pts:
        for pl in _FD_PAYLOADS:
            r = pt.send(ctx, pl)
            if r is None:
                continue
            if _PASSWD.search(r.text or ""):
                findings.append(Finding("취약", pt.url, pt.inject, pl,
                    "경로 조작으로 /etc/passwd 노출")); break
            if _WININI.search(r.text or ""):
                findings.append(Finding("취약", pt.url, pt.inject, pl,
                    "경로 조작으로 win.ini 노출")); break
            if _WEBINF.search(r.text or ""):
                findings.append(Finding("취약", pt.url, pt.inject, pl,
                    "경로 조작으로 WEB-INF/web.xml 노출")); break
    if not pts:
        findings.append(Finding("양호", ctx.base_url, "", "",
            "다운로드 파라미터로 보이는 입력점을 찾지 못함"))
    return findings


_CSRF_FIELDS = ("csrf", "token", "_token", "authenticity", "nonce", "_csrf")


def check_CF(ctx: Context):
    findings = []
    post_forms = [f for f in ctx.forms if f["method"] == "post"]
    ctx.log("act", f"CSRF — 상태변경(POST) 폼 {len(post_forms)}개 점검")
    cookies = _cookies(ctx, [ctx.base_url])
    samesite_ok = any(i["samesite"] for i in cookies.values())
    for f in post_forms:
        names = " ".join((i["name"] or "").lower() for i in f["inputs"])
        has_token = any(k in names for k in _CSRF_FIELDS)
        if not has_token and not samesite_ok:
            findings.append(Finding("취약", f["action"], "", "",
                "상태변경 POST 폼에 CSRF 토큰 없음 + 쿠키 SameSite 미설정"))
        elif not has_token:
            findings.append(Finding("추가확인", f["action"], "", "",
                "CSRF 토큰 미발견(쿠키 SameSite 로 일부 완화) — 확인 필요"))
    if not post_forms:
        findings.append(Finding("양호", ctx.base_url, "", "",
            "상태변경 POST 폼을 찾지 못함"))
    return findings


REGISTRY = {
    "SI": check_SI, "XS": check_XS, "CI": check_CI,
    "DI": check_DI, "EP": check_EP, "IL": check_IL,
    "SN": check_SN, "CC": check_CC, "IS": check_IS,
    "WM": check_WM, "AE": check_AE, "FD": check_FD, "CF": check_CF,
}
