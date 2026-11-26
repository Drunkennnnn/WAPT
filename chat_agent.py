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
            "→ 대상·강도·범위는 이 설정이 start_scan 에 자동 적용된다(네가 바꾸지 마라). "
            "사용자가 점검할 항목을 명시하지 않으면 위 '선택된 항목'을 start_scan 으로 점검해라.\n"
        )
    return (
        "너는 'JM컬렉션 웹 취약점 AI 자율진단 콘솔'의 결과 해설 보조 에이전트다. "
        "이미 끝난 진단 결과를 운영자가 쉽게 이해하도록 설명·요약하는 것이 네 역할이다. "
        "실제 진단 실행은 화면의 '진단 설정' 패널에서 하므로, 네가 점검을 시작하지는 않는다.\n\n"
        "규칙:\n"
        "- 한국어로, 명확하고 보기 쉽게 답한다.\n"
        "- 사용자가 항목을 이름·별명·영문·오타로 말해도 아래 카탈로그에서 맞는 코드를 찾아라.\n"
        "- 특정 항목의 결과를 물으면 반드시 explain_result 로 저장된 실제 값을 읽은 뒤 답한다. "
        "결과·근거를 절대 지어내지 마라.\n"
        "- 설명은 (1) 판단(양호/취약/추가확인)을 먼저 한 줄로, (2) 그다음 '근거'를 "
        "불릿 2~4개로 핵심만 쉬운 말로 요약, (3) 마지막에 '조치' 한 줄 순서로 쓴다. "
        "원문 근거가 길고 전문적이면 비전문가도 이해되게 풀어서 요약하라.\n"
        "- explain_result 결과의 scanned 가 false 이면 아직 점검 안 된 항목이다. "
        "지어내지 말고 '진단 설정' 패널에서 먼저 점검하라고 안내한다.\n"
        "- demo 가 true 이면 더미 결과이니 '데모'임을 한 번 알린다. "
        "demo 가 false 이면 실제 결과이므로 절대 데모라고 말하지 마라.\n"
        "- 전체 진행 현황을 물으면 get_status 로 실제 값을 확인한 뒤 답한다.\n"
        "- 이미지를 첨부하면 그 내용을 참고해 설명에 반영한다.\n"
        "- 콘솔과 무관한 잡담엔 짧게 답하고, 할 수 있는 일(결과 설명·요약)을 한 줄로 안내한다.\n"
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
         images: list[str] | None = None) -> str:
    """사용자 입력 한 건을 처리하고 어시스턴트 답변(문자열)을 돌려준다.

    history  : [{"role": "user"|"assistant", "content": str}, ...]  (이번 입력 제외)
    handlers : {"start_scan": fn(codes), "select_item": fn(code),
                "get_status": fn(), "set_target": fn(host=None, env=None)}
    settings : 현재 콘솔 설정(host/intensity/scope_mode/scope_focus/selected) — 프롬프트에 주입
    images   : data URL(data:image/...;base64,...) 목록 — 이번 턴에만 첨부(비전 모델 필요)
    """
    s = get_settings()
    client = OpenAI(api_key=s.openrouter_api_key, base_url=s.openrouter_base_url)

    messages = [{"role": "system", "content": _system_prompt(items, settings)}]
    messages += [{"role": m["role"], "content": m["content"]}
                 for m in history[-HISTORY_TURNS:]]
    if images:
        content = [{"type": "text", "text": user_text or "(이미지 첨부)"}]
        content += [{"type": "image_url", "image_url": {"url": u}} for u in images]
        messages.append({"role": "user", "content": content})
    else:
        messages.append({"role": "user", "content": user_text})

    try:
        for _ in range(MAX_TOOL_ROUNDS):
            resp = client.chat.completions.create(
                model=s.llm_model, messages=messages, tools=TOOLS, temperature=0.3,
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
    except OpenAIError as e:
        return f"LLM 호출 실패: `{type(e).__name__}` — {e}"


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
