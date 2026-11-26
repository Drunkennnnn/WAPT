# JM컬렉션 웹 취약점 AI 자율진단 — 운영 콘솔

딥시크 에이전트가 크롬·버프를 몰며 진단하는 걸 **보고, 명령하고, 결과를 쌓는**
조작 패널. 스캐너를 새로 만드는 게 아니라, 기성 부품(browser-use + Burp + DeepSeek)
위에 얹는 얇은 콘솔이다. 디자인은 33기 4조 중간발표 자료 스타일에 맞췄다.

## 실행

```
pip install -r requirements.txt
copy .env.example .env      # 그리고 .env 에 OPENROUTER_API_KEY 채우기
streamlit run app.py
```

설정값은 `config.py` 가 `.env`(또는 OS 환경변수)에서 읽는다:
`OPENROUTER_API_KEY`, `OPENROUTER_BASE_URL`, `LLM_MODEL`, `BURP_PROXY`.

지금은 **더미 데이터**로 UI 가 돈다. 좌측에서 항목 고르고 `▶ 진단 시작`,
또는 하단 채팅창에 자연어로 말하면(예: "sql 인젝션이랑 파일 업로드 봐줘",
"지금 어디까지 했어?") LLM(`chat_agent.py`)이 의도를 파악해 점검·조회를 실행한다.
`OPENROUTER_API_KEY` 가 없으면 예전 규칙 기반 명령(`SI ㄱ`, `상태`)으로 대체된다.

## 구조

| 파일 | 역할 |
|------|------|
| `app.py` | 대시보드 본체 — 제어 / 라이브 / 결과 3분할 + 명령 채팅창 |
| `theme.py` | 발표자료 팔레트(크림·베이지·토프·캐러멜) + 카드·뱃지·그리드 렌더 |
| `jutonggi.py` | 주통기 웹 21개 항목 카탈로그 (실제값은 JSON 에서 로드) |
| `agent_runner.py` | **에이전트 연결 지점(스텁).** 여기 한 곳만 구현하면 됨 |
| `.streamlit/config.toml` | 기본 테마색 |

## 실제 진단 연결 (지금은 스텁)

`agent_runner.py` 의 `_real_scan()` 한 곳에만 넣으면 된다. 바꿀 것:

1. `DEMO = False`
2. `_real_scan()` 안에서 browser-use `Agent` 생성
   - **llm** : OpenRouter 의 DeepSeek
     (`OPENROUTER_API_KEY`, `base_url=https://openrouter.ai/api/v1`)
   - **browser** : 헤드풀 크롬, 프록시 `127.0.0.1:8080` (Burp), Burp CA 신뢰
   - **task** : 주통기 하네스 프롬프트 + 대상 호스트 + 항목 코드 (한 번에 한 항목)
3. 주통기 항목 JSON(`주통기_2026_웹애플리케이션.json`)을 같은 폴더에 두면
   `jutonggi.load_items()` 가 실제 코드·명칭을 읽는다.

> ⚠️ **키는 커밋 금지.** `OPENROUTER_API_KEY` 는 `.env`/환경변수로 두고
> `.gitignore` 에 넣어라. 선결제 크레딧이 깃에 노출되면 그대로 샌다.

## 알아둘 제약

- **라이브 화면 갱신**: Streamlit 은 위→아래 재실행 구조라, 별도 프로세스로 도는
  에이전트의 스크린샷·로그를 보려면 `session_state` 가 아니라 **공유 store**
  (sqlite / json / queue)에 기록하고 대시보드가 짧은 주기로 폴링해야 한다.
  지금 스켈레톤은 단일 프로세스·`session_state` 기준 더미다.
- **등급 산출**: `app.py` 의 `grade` 는 임시값. 실제로는 팀 등급표(A/B/C)에
  항목 중요도(상/중/하) 가중치를 얹어 산출하도록 교체.
- 이 콘솔은 **조작·관측 틀**이다. 대상에 실제 요청을 보내는 진단 수행 주체는
  네(팀)가 돌리는 에이전트다.
