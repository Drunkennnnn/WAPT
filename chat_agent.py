"""
명령 채팅용 LLM 에이전트.

정해진 명령어 파싱 대신, 사용자가 자연어로 말하면 LLM(OpenRouter · DeepSeek)이
의도를 파악해 대답하고, 필요하면 콘솔 기능을 '도구(tool)'로 호출한다.

  예) "sql 인젝션 좀 봐줘"      → start_scan(["SI"])
      "파일 관련된 거 다 돌려"   → start_scan(["FD", "FU"])
      "지금 어디까지 했어?"      → get_status()
      "조치 후 환경으로 바꿔"    → set_target(env="조치 후")

도구의 실제 동작은 app.py 가 handlers 로 넘겨준다 (이 모듈은 UI 상태를 모름).
"""
import json
from typing import Callable

from openai import OpenAI, OpenAIError

from config import get_settings

MAX_TOOL_ROUNDS = 5      # 한 번의 사용자 입력에 대해 도구 호출 왕복 최대 횟수
HISTORY_TURNS = 12       # LLM 에 넘길 최근 대화 수

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "start_scan",
            "description": "지정한 주통기 항목(들)을 '실제로 진단 시작'한다. 백그라운드로 돌고 "
                           "화면의 라이브 뷰에 진행이 보인다. 대상·강도·순회 범위는 현재 콘솔 "
                           "'진단 설정' 값이 그대로 적용되며, 사용자가 프롬프트에서 언급한 옵션"
                           "(강도·범위·대상·환경)만 추가로 덮어쓴다. 여러 항목을 주면 순차로 돈다. "
                           "사용자가 '○○ 점검/진단/스캔/돌려/봐줘', '지금 설정으로 진단해줘' 처럼 "
                           "'실행'을 요청하면 이 도구를 쓴다. (저장된 결과 '설명'만 원하면 explain_result.) "
                           "codes 를 비우고 옵션도 없이 '진단해줘'면 현재 설정 그대로 점검한다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "codes": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "진단할 항목 코드 목록(예: [\"SI\",\"XS\"]). 이름·별명·오타는 "
                                       "카탈로그에서 코드로 변환. 비우면 현재 선택된 항목을 점검.",
                    },
                    "intensity": {"type": "string", "enum": ["낮음", "중간", "높음"],
                                  "description": "공격 강도. 사용자가 명시했을 때만. 아니면 생략(현재 설정 유지)."},
                    "scope_mode": {"type": "string",
                                   "enum": ["전체 자동 순회", "특정 구역 집중"],
                                   "description": "순회 범위. 사용자가 명시했을 때만."},
                    "scope_focus": {"type": "string",
                                    "description": "'특정 구역 집중' 시 집중할 구역 설명. 사용자가 말했을 때만."},
                    "host": {"type": "string", "description": "대상 호스트. 사용자가 바꾸라고 할 때만."},
                    "env": {"type": "string", "enum": ["조치 전", "조치 후"],
                            "description": "대상 환경. 사용자가 명시했을 때만."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_task",
            "description": "자유 지시(프롬프트 기반 진단)를 브라우저 에이전트로 실행한다. 특정 주통기 "
                           "항목이 아니라 '로그인해서 마이페이지 둘러보고 취약점 찾아봐', "
                           "'검색창에 SQL 인젝션 시도해봐' 같은 자연어 지시를 그대로 수행하며 "
                           "라이브로 보인다(백그라운드). 항목 단위가 아닌 '시나리오·탐색' 요청에 쓴다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "task": {"type": "string",
                             "description": "에이전트가 수행할 자연어 지시 원문(그대로 전달)."},
                },
                "required": ["task"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fill_report",
            "description": "첨부된 '빈 워드 보고서 양식(.docx)'을 진단 결과로 채워 '생성 파일'로 저장한다. "
                           "사용자가 결과 json/csv 와 워드 양식을 첨부하고 '보고서 빈 양식을 채워줘', "
                           "'결과로 보고서 작성해줘' 처럼 요청하면 이 도구를 쓴다. 결과 파일(json/csv)이 "
                           "함께 첨부돼 있으면 그걸 쓰고, 없으면 이번 세션의 진단 결과를 쓴다. "
                           "요약표와 상세결과(문제점·관련 URL·해결방안)를 '실제 취약/추가확인 항목' 기준으로 "
                           "채운다. 내용을 지어내지 않고 결과 데이터를 그대로 넣는다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "results_file": {"type": "string",
                                     "description": "결과 파일 이름 일부(여러 개 첨부 시 지정). 생략하면 최근 첨부 자동."},
                    "template_file": {"type": "string",
                                      "description": "워드 양식 파일 이름 일부. 생략하면 최근 첨부 .docx 자동."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "explain_result",
            "description": "특정 주통기 항목의 저장된 진단 결과(판단·엔드포인트·근거·조치)를 "
                           "가져온다. 사용자가 '○○ 결과 알려줘/자세히/근거 요약해줘' 처럼 결과를 "
                           "물으면 반드시 이 도구로 실제 값을 읽어 설명·요약한다. 결과를 지어내지 마라.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string",
                             "description": "결과를 볼 항목 코드 (예: \"SI\"). 이름·오타는 카탈로그에서 코드로 변환."},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "select_item",
            "description": "화면에서 항목을 선택(포커스)만 한다. 점검은 하지 않는다.",
            "parameters": {
                "type": "object",
                "properties": {"code": {"type": "string", "description": "항목 코드"}},
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_status",
            "description": "현재 대상·환경·진행 현황·항목별 판단 결과를 조회한다.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "set_target",
            "description": "진단 대상 호스트 또는 환경(조치 전/조치 후)을 바꾼다.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "대상 호스트 (IP 또는 도메인)"},
                    "env": {"type": "string", "enum": ["조치 전", "조치 후"]},
                },
            },
        },
    },
]


def _system_prompt(items: list[dict], settings: dict | None = None) -> str:
    catalog = "\n".join(f"- {it['code']}: {it['name']}" for it in items)
    ctx = ""
    if settings:
        ctx = (
            "\n\n현재 콘솔 설정(제어·명령 패널에서 지정됨):\n"
            f"- 대상 호스트: {settings.get('host')}\n"
            f"- 진단 수준(강도): {settings.get('intensity')}\n"
            f"- 순회 범위: {settings.get('scope_mode')}"
            f"{(' — ' + settings['scope_focus']) if settings.get('scope_focus') else ''}\n"
            f"- 선택된 항목: {settings.get('selected')}\n"
            "→ 대상·강도·범위는 이 설정이 start_scan/run_task 에 자동 적용된다(네가 바꾸지 마라). "
            "사용자가 점검할 항목을 명시하지 않고 '진단해줘'라고만 하면 위 '선택된 항목'을 "
            "start_scan 으로 점검한다.\n"
        )
    return (
        "너는 'JM컬렉션 웹 취약점 AI 자율진단 콘솔'을 '조종'하는 에이전트다. "
        "너는 두 가지를 한다: ①운영자의 지시로 '진단을 직접 시작·조종'하고, "
        "②이미 끝난 결과를 쉽게 '설명·요약'한다. "
        "(화면의 '진단 설정' 패널로도 똑같이 진단할 수 있다 — 둘 다 유효하다.)\n\n"
        "도구 선택 규칙:\n"
        "- '○○ 점검/진단/스캔/돌려/봐줘' 처럼 '실행'을 요청하면 → start_scan(codes). "
        "여러 항목이면 코드 배열로 한 번에 넘긴다(순차 실행된다). 항목 미지정이면 선택된 항목.\n"
        "- '로그인해서 ~둘러보고 취약점 찾아봐', '검색창에 인젝션 시도해봐' 같은 "
        "자유 시나리오·탐색 지시 → run_task(task)에 지시 원문을 그대로 넘긴다.\n"
        "- 이미 '저장된 결과'를 묻거나 설명을 원하면 → explain_result(code). 결과를 지어내지 마라.\n"
        "- 전체 현황 → get_status. 대상 호스트/환경(조치 전·후) 변경 → set_target.\n\n"
        "실행 결과 안내:\n"
        "- start_scan/run_task 는 '백그라운드로 시작'만 한다(즉시 끝나지 않는다). 시작했으면 "
        "'진단을 시작했고 라이브 화면에서 진행이 보인다, 결과는 끝난 뒤 알려줄 수 있다'고 안내한다. "
        "started/queued 를 보고 무엇을 시작했고 무엇이 대기 중인지 알려준다. "
        "error 가 오면(예: 이미 진행 중) 그 사유를 그대로 전한다.\n"
        "- 시작 직후에는 결과가 아직 없다 — explain_result 로 결과를 지어내지 마라. 끝난 뒤 묻게 안내.\n\n"
        "기타 규칙:\n"
        "- 한국어로, 명확하고 보기 쉽게 답한다. 항목을 이름·별명·영문·오타로 말해도 카탈로그에서 코드를 찾아라.\n"
        "- 결과 설명은 (1) 판단(양호/취약/추가확인) 한 줄, (2) '근거' 불릿 2~4개로 쉬운 말 요약, "
        "(3) '조치' 한 줄 순서로. 전문적이면 비전문가도 이해되게 풀어라.\n"
        "- explain_result 의 scanned 가 false 면 아직 점검 안 됨 — start_scan 으로 점검을 제안한다.\n"
        "- demo 가 true 면 더미 결과이니 '데모'임을 한 번 알린다. false 면 실제 결과이니 데모라 말하지 마라.\n"
        "- 이미지를 첨부하면 참고해 반영한다. 무관한 잡담엔 짧게 답하고 할 수 있는 일을 한 줄로 안내한다.\n"
        f"{ctx}\n"
        f"주통기 항목 카탈로그 ({len(items)}개):\n{catalog}"
    )


def is_available() -> bool:
    return get_settings().has_api_key


def chat(user_text: str,
         history: list[dict],
         items: list[dict],
         handlers: dict[str, Callable[..., dict]],
         settings: dict | None = None,
         images: list[str] | None = None,
         stop_check: Callable[[], bool] | None = None,
         attachments: list[dict] | None = None) -> str:
    """사용자 입력 한 건을 처리하고 어시스턴트 답변(문자열)을 돌려준다.

    stop_check : 라운드마다 호출해 True 면 즉시 중단('(중지됨)' 반환).

    history  : [{"role": "user"|"assistant", "content": str}, ...]  (이번 입력 제외)
    handlers : {"start_scan": fn(codes), "select_item": fn(code),
                "get_status": fn(), "set_target": fn(host=None, env=None)}
    settings : 현재 콘솔 설정(host/intensity/scope_mode/scope_focus/selected) — 프롬프트에 주입
    images   : data URL(data:image/...;base64,...) 목록 — 이번 턴에만 첨부(비전 모델 필요)
    attachments : 이번 턴 비이미지 첨부 메타 [{"name":...,"kind":"results"|"template"|"file"}].
                  내용은 LLM 에 넣지 않고 '무엇이 첨부됐는지'만 알려 도구(fill_report) 호출을 돕는다.
    """
    s = get_settings()
    client = OpenAI(api_key=s.openrouter_api_key, base_url=s.openrouter_base_url)

    manifest = ""
    if attachments:
        lines = "\n".join(f"  - {a['name']} ({a.get('kind','file')})" for a in attachments)
        manifest = ("\n\n[이번 턴 첨부 파일 — 내용은 네게 직접 주어지지 않는다. "
                    "결과(results)·워드양식(template)이 함께 있으면 fill_report 도구로 처리하라]\n"
                    f"{lines}")
    user_block = (user_text or "(첨부만)") + manifest

    messages = [{"role": "system", "content": _system_prompt(items, settings)}]
    messages += [{"role": m["role"], "content": m["content"]}
                 for m in history[-HISTORY_TURNS:]]
    if images:
        content = [{"type": "text", "text": user_block}]
        content += [{"type": "image_url", "image_url": {"url": u}} for u in images]
        messages.append({"role": "user", "content": content})
    else:
        messages.append({"role": "user", "content": user_block})

    try:
        for _ in range(MAX_TOOL_ROUNDS):
            if stop_check and stop_check():
                return "(중지됨)"
            resp = client.chat.completions.create(
                model=s.llm_model, messages=messages, tools=TOOLS, temperature=0.3,
                timeout=90,           # 응답 지연 시 '답변 생성 중'에 영원히 멈추지 않게
            )
            msg = resp.choices[0].message
            if not msg.tool_calls:
                return (msg.content or "").strip() or "(빈 응답)"

            messages.append({
                "role": "assistant",
                "content": msg.content or "",
                "tool_calls": [tc.model_dump() for tc in msg.tool_calls],
            })
            for tc in msg.tool_calls:
                result = _run_tool(tc.function.name, tc.function.arguments, handlers)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(result, ensure_ascii=False),
                })
        return "작업이 길어져서 여기서 멈췄어. 다시 말해줘."
    except Exception as e:                      # OpenAIError·네트워크·파싱 등 전부 포괄
        msg = str(e)
        hint = ""
        low = msg.lower()
        if any(k in low for k in ("400", "404", "not a valid model",
                                  "no endpoints", "model_not_found", "invalid model")):
            hint = (f"\n\n(모델 `{s.llm_model}` 이 OpenRouter 에 없을 수 있어요. "
                    "입력 바의 '◆ 모델' 칩에서 올바른 슬러그를 고르세요.)")
        elif "401" in low or "api key" in low or "unauthorized" in low:
            hint = "\n\n(OpenRouter API 키를 확인하세요 — '◆ 모델' 칩 → 키 변경.)"
        return f"LLM 호출 실패: `{type(e).__name__}` — {msg}{hint}"


def _run_tool(name: str, raw_args: str, handlers: dict) -> dict:
    fn = handlers.get(name)
    if fn is None:
        return {"error": f"알 수 없는 도구: {name}"}
    try:
        args = json.loads(raw_args or "{}")
    except json.JSONDecodeError:
        return {"error": "인자 JSON 파싱 실패"}
    try:
        return fn(**args)
    except Exception as e:  # 도구 오류는 LLM 에 돌려줘서 스스로 수습하게 한다
        return {"error": f"{type(e).__name__}: {e}"}
