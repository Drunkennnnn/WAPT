"""
콘솔이 직접 띄우는 크롬 + CDP 제어.

왜: browser-use 로컬 모드는 랜덤 포트로 자기 크롬을 띄워서, 우리가 화면을
가져오거나 알림창을 다룰 수 없다. 대신 우리가 '알려진 포트'로 크롬을 띄우고
browser-use 를 cdp_url 로 붙이면:
  - 실시간 스크린샷을 라이브 뷰에 뿌릴 수 있고(1초 주기)
  - JS 알림창(alert/confirm)을 자동 확인(accept)하고
  - 신선한 프로필이라 'HTTPS 안전연결' 경고도 안 뜬다.

대상에 요청을 보내는 주체는 여전히 browser-use 에이전트다. 이 모듈은 화면·대화상자만 다룬다.
"""
import asyncio
import json
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from browser_use.browser.local import find_binary

# 신선한 프로필 + http 대상 바로 접속(안전연결 경고 억제) + 팝업 허용
_EXTRA_FLAGS = [
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-popup-blocking",
    # 브라우저(클라이언트)가 CDP ws 에 직접 붙어 실시간 영상(screencast)을 받게 허용.
    # 로컬 전용 throwaway 크롬이라 * 허용(원격 공개 배포 시엔 조이거나 끌 것).
    "--remote-allow-origins=*",
    "--disable-features=HttpsUpgrades,HttpsFirstModeV2,HttpsFirstBalancedModeAutoEnable",
    # 디스크에 거의 안 쓰게 — 캐시를 최소화(throwaway 프로필이라 캐시 보존 불필요).
    # 도는 동안의 프로필 크기를 수십 MB → 몇 MB 수준으로 낮춘다.
    "--disk-cache-size=1",
    "--media-cache-size=1",
    "--disable-gpu-shader-disk-cache",
    "--disable-application-cache",
    "--disable-back-forward-cache",
    # '지원되지 않는 명령줄 플래그(--ignore-certificate-errors)' 경고 바를 숨긴다.
    # (Burp HTTPS 가로채기용 플래그라 무해 — 버리는 스캔 프로필 전용)
    "--test-type",
]

# 모달 대화상자(alert/confirm/prompt)를 문서 시작 시점에 무력화한다.
# 사이트가 로드 즉시 alert 를 띄우면(예: "이 페이지를 사용할 수 없습니다") 에이전트가
# 거기 걸려 멈춘다. CDP 의 javascriptDialogOpening 자동확인은 '이벤트 수신 vs alert 발생'
# 레이스라 간헐적으로 놓친다. addScriptToEvaluateOnNewDocument 로 페이지 스크립트보다
# 먼저 이 override 를 심으면 alert 자체가 뜨지 않아 레이스가 사라진다.
#  - alert: 무시, confirm: 확인(true), prompt: 취소(null) 로 처리
#  - onbeforeunload 도 제거해 이탈 확인창을 막는다
_DIALOG_JS = r"""
(function(){
  try{
    window.alert = function(){};
    window.confirm = function(){ return true; };
    window.prompt = function(){ return null; };
    window.onbeforeunload = null;
    window.addEventListener('beforeunload', function(e){
      e.stopImmediatePropagation(); delete e.returnValue;
    }, true);
  }catch(e){}
})();
"""

# 에이전트의 클릭·포커스·입력 지점을 가짜 커서 + 하이라이트로 보여주는 오버레이.
# 모든 페이지에 주입한다(실제 크롬 창과 라이브 스크린샷 둘 다에 보임).
_CURSOR_JS = r"""
(function(){
  if (window.__scanCursor) return; window.__scanCursor = 1;
  var c = document.createElement('div');
  c.style.cssText = 'position:fixed;z-index:2147483647;width:22px;height:22px;'
    + 'border:3px solid #C8822E;border-radius:50%;background:rgba(200,130,46,.25);'
    + 'pointer-events:none;transition:left .12s,top .12s;transform:translate(-50%,-50%);'
    + 'left:-100px;top:-100px;box-shadow:0 0 0 2px #fff';
  (function add(){ document.body ? document.body.appendChild(c) : requestAnimationFrame(add); })();
  function moveTo(x,y){ c.style.left=x+'px'; c.style.top=y+'px'; }
  function flash(el){ try{ var r=el.getBoundingClientRect();
    moveTo(r.left+r.width/2, r.top+r.height/2);
    var o=el.style.outline, f=el.style.outlineOffset;
    el.style.outline='2px solid #C8822E'; el.style.outlineOffset='1px';
    setTimeout(function(){ el.style.outline=o; el.style.outlineOffset=f; }, 650);
  }catch(e){} }
  function ripple(x,y){ var r=document.createElement('div');
    r.style.cssText='position:fixed;z-index:2147483646;left:'+x+'px;top:'+y+'px;width:12px;'
      +'height:12px;border:2px solid #C8822E;border-radius:50%;pointer-events:none;'
      +'transform:translate(-50%,-50%);transition:all .5s;opacity:1';
    if(document.body){ document.body.appendChild(r);
      requestAnimationFrame(function(){ r.style.width='46px'; r.style.height='46px'; r.style.opacity='0'; });
      setTimeout(function(){ r.remove(); }, 520); } }
  document.addEventListener('mousedown', function(e){ moveTo(e.clientX,e.clientY); ripple(e.clientX,e.clientY); }, true);
  document.addEventListener('click',   function(e){ e.target&&e.target.getBoundingClientRect&&flash(e.target); }, true);
  document.addEventListener('focusin', function(e){ e.target&&e.target.getBoundingClientRect&&flash(e.target); }, true);
  document.addEventListener('input',   function(e){ e.target&&e.target.getBoundingClientRect&&flash(e.target); }, true);
})();
"""


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# 모든 스캔이 공유하는 '고정' 임시 프로필. 매 스캔 새로 만들지 않고 이 하나를
# 재사용한다 → TEMP 에 프로필이 쌓이지 않는다(폴더는 항상 딱 하나).
# 이름에 포트/숫자 접미사가 없으므로 sweep_profiles 의 'scan-chrome-*' 청소 대상이 아니다.
_SHARED_UDD = Path(tempfile.gettempdir()) / "scan-chrome"


def _clear_singleton_locks(udd: Path) -> None:
    """이전 크롬이 비정상 종료되며 남긴 잠금 파일을 지운다(재사용 프로필 재기동용).

    이게 남아 있으면 같은 프로필로 새 크롬을 띄울 때 '사용 중'으로 막힐 수 있다.
    """
    for name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        try:
            (udd / name).unlink()
        except Exception:
            pass


def launch_chrome(port: int, proxy: str | None = None) -> subprocess.Popen:
    """원격 디버깅 포트를 연 크롬을 띄운다(공유 프로필 '재사용', 헤드풀).

    매 스캔마다 새 프로필을 만들지 않고 고정된 _SHARED_UDD 하나를 재사용한다.
    → 폴더가 쌓이지 않아 디스크를 채우지 않는다. 스캔은 동시 1개만 돌므로 충돌 없음.
    proxy 를 주면 그 프록시(Burp)로 트래픽을 보내고 인증서 오류를 무시한다.
    """
    exe = find_binary()
    udd = _SHARED_UDD
    udd.mkdir(parents=True, exist_ok=True)
    _clear_singleton_locks(udd)        # 이전 비정상 종료 대비 — 바로 재기동 가능하게
    args = [exe, f"--remote-debugging-port={port}", f"--user-data-dir={udd}",
            "--window-size=1280,720", "--window-position=0,0",  # 16:9 고정(레터박스 최소화)
            *_EXTRA_FLAGS]
    if proxy:
        host = proxy.split("://", 1)[-1]   # http://127.0.0.1:8080 → 127.0.0.1:8080
        args += [f"--proxy-server={host}", "--ignore-certificate-errors"]
    args.append("about:blank")
    # 크롬을 Streamlit 콘솔에서 떼어낸다(Windows):
    #   - DETACHED_PROCESS: 부모 콘솔을 상속/점유하지 않음 → 새 콘솔도 안 뜨고,
    #     크롬 기동/종료 때 포커스가 콘솔로 튕겨 올라오지 않는다(창이 위로 뜨는 현상 방지).
    #   - CREATE_NEW_PROCESS_GROUP: 콘솔 Ctrl 신호가 크롬으로 전파되지 않게.
    kw = {}
    if hasattr(subprocess, "DETACHED_PROCESS"):   # win32
        kw["creationflags"] = (subprocess.DETACHED_PROCESS
                               | subprocess.CREATE_NEW_PROCESS_GROUP)
    proc = subprocess.Popen(args, **kw)
    proc._scan_udd = str(udd)          # (참고용) 재사용 프로필이라 삭제하지 않음
    return proc


def cleanup_profile(proc) -> None:
    """스캔 종료 후처리: 크롬을 확실히 종료시키고 잠금을 푼다.

    공유 프로필을 '재사용'하므로 폴더는 지우지 않는다(그게 이 방식의 핵심).
    다만 다음 스캔이 같은 프로필로 바로 뜰 수 있게, 크롬이 완전히 끝나길 기다리고
    남은 잠금 파일을 치운다.
    """
    try:
        proc.wait(timeout=8)          # 크롬이 완전히 종료돼 잠금을 풀 때까지
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    udd = getattr(proc, "_scan_udd", None)
    if udd:
        _clear_singleton_locks(Path(udd))


def sweep_profiles(keep_live: bool = True) -> int:
    """TEMP 에 남은 scan-chrome-* 임시 프로필을 일괄 청소한다(앱 시작 시 호출).

    이전 실행에서 비정상 종료돼 남은 프로필을 치운다. 삭제된 개수를 돌려준다.
    현재 떠 있는 크롬이 물고 있는 폴더는 잠겨서 안 지워지는데, 그건 그냥 건너뛴다.
    """
    base = Path(tempfile.gettempdir())
    import shutil
    n = 0
    for d in base.glob("scan-chrome-*"):
        try:
            before = d.exists()
            shutil.rmtree(d, ignore_errors=True)
            if before and not d.exists():
                n += 1
        except Exception:
            pass
    return n


def wait_ws(port: int, timeout: float = 25) -> str | None:
    """CDP 가 열릴 때까지 기다렸다가 브라우저 websocket URL 을 돌려준다."""
    return ws_from_cdp(f"http://127.0.0.1:{port}", timeout)


def ws_from_cdp(cdp_url: str, timeout: float = 10) -> str | None:
    """이미 떠 있는 크롬의 CDP http 주소에서 브라우저 websocket URL 을 얻는다."""
    end = time.time() + timeout
    url = cdp_url.rstrip("/") + "/json/version"
    while time.time() < end:
        try:
            data = json.loads(urllib.request.urlopen(url, timeout=1).read())
            return data["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(0.3)
    return None


class CDPLive:
    """CDP 로 붙어 스크린샷을 찍고 알림창을 자동 확인한다. 자체 스레드/루프에서 돈다."""

    def __init__(self, ws_url: str, scan_id: str, interval: float = 1.0,
                 prefer_host: str = "", block_host: str = ""):
        self.ws_url = ws_url
        self.scan_id = scan_id
        self.interval = interval
        self.prefer_host = prefer_host
        # 범위 밖 호스트 하드 차단용 '허용 호스트'. 비우면 차단 안 함.
        # (raw HTTP 의 block_out_of_scope 와 동일한 정책을 브라우저에도 코드로 적용)
        self.block_host = (block_host or "").strip()
        self._blocked_hosts: set[str] = set()   # 로그 1회용
        self._id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._sessions: list[str] = []
        self._urls: dict[str, str] = {}   # sessionId -> 현재 URL
        self._stop = False
        self.ws = None

    def _in_scope(self, url: str) -> bool:
        """요청 URL 이 허용 호스트 범위 안인가(차단 비활성 시 항상 True)."""
        if not self.block_host:
            return True
        host = urlparse(url).hostname or ""
        if not host:               # about:blank, data:, blob: 등은 통과
            return True
        return self.block_host in host or host in self.block_host

    def _pick_session(self) -> str | None:
        """스크린샷 찍을 세션 선택 — 대상 호스트 > http 페이지 > 최근 세션."""
        if not self._sessions:
            return None
        http = [s for s in self._sessions
                if (self._urls.get(s, "")).startswith(("http://", "https://"))]
        if self.prefer_host:
            for s in http:
                if self.prefer_host in self._urls.get(s, ""):
                    return s
        if http:
            return http[-1]
        return self._sessions[-1]

    # ── public ──
    def run_forever(self):
        try:
            asyncio.run(self._run())
        except Exception:
            pass   # 라이브 화면 실패가 진단을 막아선 안 됨

    def stop(self):
        self._stop = True

    # ── internal ──
    async def _run(self):
        import websockets
        async with websockets.connect(self.ws_url, max_size=None) as ws:
            self.ws = ws
            recv = asyncio.create_task(self._recv_loop())
            # 모든 탭(target)에 자동 attach → page 세션마다 Page.enable
            await self._send_nowait(None, "Target.setAutoAttach",
                                    {"autoAttach": True, "waitForDebuggerOnStart": False,
                                     "flatten": True})
            try:
                # 스크린샷 폴링은 하지 않는다 — 미러링은 브라우저(iframe)가 screencast 로
                # 직접 받는다(컴포지터 프레임 그대로 → 강제 리페인트 없음 → 깜빡임 없음).
                # 이 루프는 연결 유지·이벤트 수신(알림창 확인·커서 주입)만 담당한다.
                while not self._stop:
                    await asyncio.sleep(0.5)
            finally:
                recv.cancel()

    async def _send_nowait(self, session, method, params=None):
        self._id += 1
        msg = {"id": self._id, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        await self.ws.send(json.dumps(msg))

    async def _request(self, session, method, params=None, timeout=5):
        self._id += 1
        mid = self._id
        msg = {"id": mid, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        fut = asyncio.get_event_loop().create_future()
        self._pending[mid] = fut
        await self.ws.send(json.dumps(msg))
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(mid, None)

    async def _recv_loop(self):
        import scan_store
        async for raw in self.ws:
            try:
                m = json.loads(raw)
            except Exception:
                continue
            mid = m.get("id")
            if mid in self._pending:
                self._pending[mid].set_result(m.get("result", {}))
                continue
            method = m.get("method")
            sess = m.get("sessionId")
            if method == "Target.attachedToTarget":
                ti = m["params"]["targetInfo"]
                sid = m["params"]["sessionId"]
                if ti.get("type") == "page":
                    self._sessions.append(sid)
                    self._urls[sid] = ti.get("url", "")
                    await self._send_nowait(sid, "Page.enable")
                    # 범위 밖 호스트 하드 차단: Fetch 로 모든 요청을 가로채 호스트 검사.
                    # (enable 하면 모든 요청이 멈추므로 requestPaused 에서 반드시
                    #  continue/fail 로 풀어줘야 한다 — 아래 _recv_loop 에서 처리)
                    if self.block_host:
                        await self._send_nowait(sid, "Fetch.enable", {})
                    # 모달 대화상자 무력화 먼저 주입(새 문서 + 현재 문서) — alert 레이스 제거
                    await self._send_nowait(sid, "Page.addScriptToEvaluateOnNewDocument",
                                            {"source": _DIALOG_JS})
                    await self._send_nowait(sid, "Runtime.evaluate",
                                            {"expression": _DIALOG_JS})
                    # 커서·하이라이트 오버레이 주입 (새 문서 + 현재 문서)
                    await self._send_nowait(sid, "Page.addScriptToEvaluateOnNewDocument",
                                            {"source": _CURSOR_JS})
                    await self._send_nowait(sid, "Runtime.evaluate",
                                            {"expression": _CURSOR_JS})
                    # 뷰포트는 건드리지 않는다(헤드풀 실제 창을 자연 크기로 둠 →
                    # setDeviceMetricsOverride 로 인한 창 리사이즈 깜빡임 없음).
                    # 미러의 좌우 여백은 iframe 쪽 object-fit:contain 이 처리한다.
            elif method == "Target.detachedFromTarget":
                sid = m["params"].get("sessionId")
                if sid in self._sessions:
                    self._sessions.remove(sid)
                self._urls.pop(sid, None)
            elif method == "Page.frameNavigated":
                # 메인 프레임 이동 → 그 세션의 현재 URL 갱신
                frame = m.get("params", {}).get("frame", {})
                if sess and not frame.get("parentId"):
                    self._urls[sess] = frame.get("url", self._urls.get(sess, ""))
            elif method == "Page.javascriptDialogOpening":
                # 알림창 자동 확인
                await self._send_nowait(sess, "Page.handleJavaScriptDialog",
                                        {"accept": True})
                scan_store.add_step(self.scan_id, "obs", "JS 대화상자 자동 확인(accept)")
            elif method == "Fetch.requestPaused":
                # 모든 요청이 여기서 멈춘다 → 범위 안이면 통과, 밖이면 차단.
                p = m.get("params", {})
                rid = p.get("requestId")
                url = (p.get("request") or {}).get("url", "")
                try:
                    if self._in_scope(url):
                        await self._send_nowait(sess, "Fetch.continueRequest",
                                                {"requestId": rid})
                    else:
                        await self._send_nowait(sess, "Fetch.failRequest",
                            {"requestId": rid, "errorReason": "BlockedByClient"})
                        host = urlparse(url).hostname or url[:40]
                        if host not in self._blocked_hosts:
                            self._blocked_hosts.add(host)
                            scan_store.add_step(self.scan_id, "obs",
                                f"범위 밖 호스트 차단(브라우저): {host}")
                except Exception:
                    # 어떤 경우에도 요청을 매달아두지 않도록 best-effort 로 풀어준다
                    try:
                        await self._send_nowait(sess, "Fetch.continueRequest",
                                                {"requestId": rid})
                    except Exception:
                        pass
