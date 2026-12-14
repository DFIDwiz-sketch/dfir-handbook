# 부록 A · LLM 선택과 설정

이 페이지는 첨부 원고의 내용을 보존하면서 중복을 제거하고 학습 순서에 맞게 나눈 강좌입니다. ARTEX는 반드시 본인이 소유하거나 명시적으로 허가받은 격리 실습 환경에서만 사용하세요.



## 부록 A-0: LLM 선택 가이드 — 비용과 효율 비교

ARTEX 자체에는 내장 모델이 없기 때문에, **어떤 LLM을 선택하느냐가 비용과 효율을 결정하는 가장 중요한 요소**다.

### A-0.1. 클라우드 API vs 로컬 구동

| 구분 | 클라우드 API | 로컬 구동 |
|---|---|---|
| 초기 비용 | 없음 (토큰당 과금) | GPU/하드웨어 투자 |
| 운영 비용 | 사용량에 비례 | 전기료 외 없음 |
| 설정 난이도 | 쉬움 (API 키만) | 중간 (서빙 필요) |
| 데이터 보안 | 외부 전송 | 로컬에만 머묾 |
| 성능 | 최신 대형 모델 | 하드웨어에 좌우 |
| 추천 상황 | 빠른 시작, 가성비 | 폐쇄망, 데이터 민감 |

### A-0.2. 모델별 장단점

| 모델 | 유형 | 비용 | 장점 | 단점 | 추천 시나리오 |
|---|---|---|---|---|---|
| **DeepSeek Flash** | 클라우드 | 매우 저렴 (랩당 ~$8) | 가성비 최고, 보안 테스트에 너그러움, 관찰 가능한 가드레일이 적음 | 외부 API 의존 | **비용 효율 최우선** 실전 테스트 |
| **GLM-4.7-Flash** | 클라우드 | **무료** | 200K 컨텍스트, 스트리밍·함수 호출 지원 | 복잡한 취약점 체이닝에는 약할 수 있음 | 예산 없이 **기본 스캔/정보 수집** |
| **AREX-Turbo** | 로컬 (4B, Qwen3.5 기반) | 0원 (하드웨어만) | 256K 컨텍스트, **도구 사용·다단계 연구 최적화**, 양자화 시 2~4GB로 구동 | 소형 모델이라 복잡한 추론 한계 | **폐쇄망**에서 가볍게 운영 |
| **Qwen2.5 7B** | 로컬 (7B) | 0원 | CPU 구동 가능, 설정 간편 | 속도 느리고 추론 얕음, 복잡한 공격 마무리 어려움 | **입문용** 모의 테스트, 개념 학습 |
| **Qwen3.8 27B** | 로컬 (27B) | 0원 (GPU 투자) | 높은 성능, 262K 컨텍스트, 24시간 실전 운용 사례(13개 취약점 발견) | GPU 필요, vLLM 서빙 복잡, 도구 호출 파서 설정 필요 | **데이터 외부 유출 없이** 깊이 있는 테스트 |
| **GPT-4o-mini** | 클라우드 | 저렴 | 설정 간편, 안정적 | 보안 테스트 관련 거부감 있을 수 있음 | 예산 빠듯할 때 **대안** |
| **Claude/GPT 프론티어** | 클라우드 | 고가 (랩당 ~$42) | 최고 성능, 복잡한 체이닝 가능 | 비용 부담 큼 | **최고 성능**이 필요하고 예산이 있을 때 |

> **참고 수치**: 한 보안 연구에 따르면, DeepSeek V4.1 Flash는 100개 실습 랩 중 10개를 **랩당 8달러 미만**으로 해결했고, 최고 성능 모델은 22개를 해결했지만 **랩당 약 42달러**가 들었다. 즉 **절반 수준의 성능을 훨씬 낮은 비용**으로 얻는 셈이다.

### A-0.3. 선택 플로차트

1. **예산이 0원인가?** → GLM-4.7-Flash(클라우드) 또는 Qwen2.5 7B(로컬)
2. **데이터를 외부로 보내면 안 되는가?** → AREX-Turbo 또는 Qwen3.8 27B(로컬)
3. **가성비 최우선인가?** → **DeepSeek Flash**
4. **최고 성능이 필요한가?** → Claude/GPT 프론티어 모델 (비용 감수)

### A-0.4. 초보자 추천 경로

1. **1단계 (입문)**: GLM-4.7-Flash(무료) 또는 Qwen2.5 7B(로컬)로 **ARTEX의 흐름 자체**를 익힌다.
2. **2단계 (실전)**: **DeepSeek Flash**로 바꿔 **증명된 발견**까지 도달해 본다.
3. **3단계 (보안 강화)**: 데이터 민감도가 높다면 **AREX-Turbo** 또는 **Qwen3.8 27B**로 로컬 전환한다.

---

## 부록 A: 모델별 LLM 설정 방법

ARTEX는 **특정 모델에 종속되지 않는(model-agnostic)** 구조이므로, 모든 모델은 결국 **"Anthropic Messages 형식"**, **"OpenAI Chat Completions 형식"**, **"Ollama(keyless)"** 중 하나로 설정된다. 설정 경로는 **웹 콘솔의 `System → LLM`** 에서 Profile을 만드는 방법(권장)과, `.env` 파일에 환경 변수를 넣는 방법이 있다.

> **가장 흔한 실수**: Base URL 끝에 `/v1`을 붙일지 말지. **Anthropic 형식은 `/v1`을 붙이지 않고**, **OpenAI 형식은 `/v1`(또는 제공자가 지정한 버전 경로)로 끝낸다.**

### A.1. DeepSeek Flash: Anthropic 형식으로 설정

DeepSeek은 ARTEX에서 **Anthropic 프로토콜**을 통해 연결하는 것이 표준이다.

#### 웹 콘솔 설정

`System → LLM` → **`+ 新建`** 을 클릭한 뒤:

| 필드 | 입력값 |
|---|---|
| **이름(Name)** | `DeepSeek Flash` (임의 지정 가능) |
| **형식(Format)** | **`Anthropic`** |
| **모델(Model)** | `deepseek-v4-flash` (또는 `deepseek-v4-pro`) |
| **Base URL** | `https://api.deepseek.com/anthropic` |
| **API Key** | DeepSeek 플랫폼에서 발급받은 키 |

> **Base URL 주의**: Anthropic 형식에서는 **호스트까지만** 입력하고 **`/v1`을 붙이지 않는다.** ARTEX가 자동으로 `/v1/messages`를 붙이기 때문이다.

저장 후 반드시 **`设为激活`(Set Active)** 을 눌러야 전역 기본 모델로 적용된다.

#### `.env` 환경 변수 방식

```text
ARTEX_LLM_PROVIDER=anthropic
ARTEX_LLM_MODEL=deepseek-v4-flash
ARTEX_LLM_BASE_URL=https://api.deepseek.com/anthropic
ANTHROPIC_API_KEY=sk-...   # DeepSeek 키를 여기에 넣는다
```

DeepSeek 키를 `ANTHROPIC_API_KEY` 변수에 넣는 것이 어색해 보일 수 있지만, ARTEX는 **프로토콜 형식**을 기준으로 키를 사용하므로 이 방식이 정상이다.

### A.2. GLM-4.7-Flash: BigModel의 OpenAI 호환 엔드포인트

GLM-4.7-Flash는 지푸(Zhipu)의 **BigModel 플랫폼**에서 무료로 제공되며, **OpenAI Chat Completions 호환** 엔드포인트를 사용한다.

#### 웹 콘솔 설정

| 필드 | 입력값 |
|---|---|
| **이름(Name)** | `GLM-4.7-Flash` |
| **형식(Format)** | **`OpenAI`** (Chat Completions) |
| **모델(Model)** | `glm-4.7-flash` |
| **Base URL** | `https://open.bigmodel.cn/api/paas/v4` |
| **API Key** | BigModel 플랫폼에서 발급받은 키 |

> **Base URL 주의**: BigModel의 경우 공식 문서상 Base URL이 `.../v4`로 끝난다. ARTEX의 OpenAI 형식 Profile에 이 URL을 입력하면 ARTEX가 뒤에 `/chat/completions`를 붙여 호출한다. 즉 **BigModel이 제시하는 Base URL을 그대로** 넣으면 된다.

#### `.env` 환경 변수 방식

```text
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_MODEL=glm-4.7-flash
ARTEX_LLM_BASE_URL=https://open.bigmodel.cn/api/paas/v4
OPENAI_API_KEY=<BigModel API 키>
```

### A.3. AREX-Turbo: Ollama로 로컬 실행 (Keyless)

AREX-Turbo는 ARTEX가 **Ollama를 통해 "키 없는 제공자(keyless provider)"** 로 직접 연결할 수 있는 대표적인 경량 모델이다.

#### 1단계: Ollama로 모델 실행

```bash
ollama run hf.co/bartowski/BAAI_AREX-Turbo-GGUF:Q4_K_M
```

Ollama 서버가 기본적으로 **`http://127.0.0.1:11434`** 에서 실행 중인지 확인한다.

#### 2단계: ARTEX 웹 콘솔 설정

| 필드 | 입력값 |
|---|---|
| **이름(Name)** | `AREX-Turbo (Ollama)` |
| **형식(Format)** | **`Ollama`** |
| **모델(Model)** | `hf.co/bartowski/BAAI_AREX-Turbo-GGUF:Q4_K_M` |
| **Base URL** | `http://127.0.0.1:11434/v1` (기본값) |

#### Docker 환경에서의 특수 케이스

ARTEX를 **Docker 컨테이너**로 실행 중이라면, 컨테이너 안에서 `127.0.0.1`은 **컨테이너 자신**을 가리키므로 호스트의 Ollama에 접근할 수 없다. 이 경우:

- Base URL을 **`http://host.docker.internal:11434/v1`** 로 변경한다(Docker Desktop).
- Linux에서는 `.env`에 **`ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434`** 를 추가해야 모델 목록 조회와 연결 테스트가 로컬 서버에 도달할 수 있다.

### A.4. Qwen 시리즈 (Qwen2.5 7B / Qwen3.8 27B): vLLM 등 OpenAI 호환 서버

Qwen 모델은 **vLLM**이나 **SGLang** 같은 **OpenAI 호환 추론 서버**로 서빙한 뒤, ARTEX에 **OpenAI 형식**으로 연결하는 것이 표준이다.

#### 1단계: vLLM으로 Qwen 서빙

```bash
vllm serve <모델 경로 또는 HuggingFace ID> \
  --served-model-name Qwen3.8-27B \
  --port 8000
```

서버가 실행되면 **`http://<서버 IP>:8000/v1`** 이 OpenAI 호환 엔드포인트가 된다.

#### 2단계: ARTEX 웹 콘솔 설정

| 필드 | 입력값 |
|---|---|
| **이름(Name)** | `Qwen3.8-27B (vLLM)` |
| **형식(Format)** | **`OpenAI`** (Chat Completions) |
| **모델(Model)** | `Qwen3.8-27B` (vLLM의 `--served-model-name`과 일치) |
| **Base URL** | `http://<vLLM 서버 IP>:8000/v1` |
| **API Key** | vLLM을 인증 없이 실행했다면 **비워 두거나 임의 값** 입력 |

> **Base URL 주의**: OpenAI 형식이므로 **반드시 `/v1`로 끝나야 한다.**

> **중요**: ARTEX의 에이전트는 **도구 호출(tool calling)** 에 강하게 의존하므로, 서빙하는 Qwen 모델이 **함수 호출을 지원**하는지 반드시 확인해야 한다. vLLM에서 `--enable-auto-tool-choice`와 적절한 `--tool-call-parser` 옵션이 필요할 수 있다.

### A.5. 모델별 설정값 요약

| 모델 | ARTEX 형식 | 모델 ID 예시 | Base URL | API Key |
|:---|:---|:---|:---|:---|
| **DeepSeek Flash** | `Anthropic` | `deepseek-v4-flash` | `https://api.deepseek.com/anthropic` | DeepSeek 키 |
| **GLM-4.7-Flash** | `OpenAI` | `glm-4.7-flash` | `https://open.bigmodel.cn/api/paas/v4` | BigModel 키 |
| **AREX-Turbo (Ollama)** | `Ollama` | `hf.co/bartowski/BAAI_AREX-Turbo-GGUF:Q4_K_M` | `http://127.0.0.1:11434/v1` | **불필요** |
| **Qwen (vLLM)** | `OpenAI` | `Qwen3.8-27B` (서빙명) | `http://<서버IP>:8000/v1` | vLLM 설정에 따름 |

**공통 원칙**: Anthropic 형식은 Base URL에 **`/v1`을 붙이지 않고**, OpenAI 형식은 **`/v1`(또는 제공자가 지정한 버전 경로)로 끝낸다.** 설정 후에는 반드시 **`设为激活`** 으로 해당 Profile을 활성화해야 에이전트가 사용하기 시작한다.

---

### A.6. 고급 LLM 및 데이터베이스 설정

부록 A의 기본 설정을 넘어, **AWS Bedrock 게이트웨이**, **커스텀 헤더**, **LLM 프로필 로테이션**, **외부 PostgreSQL**, **프라이빗 엔드포인트**를 다룬다. 이 설정들은 대부분 **환경 변수**로 제어되므로, `.env` 파일이나 `docker-compose.yml`의 `environment` 섹션에서 지정한다.

---

#### A.6.1. AWS Bedrock 게이트웨이

ARTEX는 **AWS Bedrock과 직접 통합(SigV4)** 을 지원하지 **않는다**. 대신 **Bedrock `InvokeModel` / `InvokeModelWithResponseStream` 경로를 노출하는 게이트웨이**를 통해 연결한다.

##### 웹 콘솔 설정

`System → LLM`에서 **형식(Format)** 을 **`Bedrock gateway`** 로 선택한 뒤:

| 필드 | 입력값 |
|---|---|
| **Base URL** | `https://gateway.example.com/bedrock` (게이트웨이 주소) |
| **Model** | **전체 Bedrock 모델 ID** (예: `anthropic.claude-3-5-sonnet-20241022-v2:0`) |
| **Bearer token** | 게이트웨이가 요구하는 토큰 |
| **Static headers** (선택) | `Name: Value` 형식의 정적 헤더 (줄바꿈으로 구분) |

##### 환경 변수 설정

```text
ARTEX_LLM_PROVIDER=bedrock-gateway
ARTEX_LLM_BASE_URL=https://gateway.example.com/bedrock
ARTEX_LLM_MODEL=anthropic.claude-3-5-sonnet-20241022-v2:0
ARTEX_LLM_API_KEY=<Bearer 토큰>
ARTEX_LLM_CUSTOM_HEADERS=X-Custom-Header: Value
```

> **주의**: `ARTEX_LLM_API_KEY`는 Bedrock 게이트웨이의 **Bearer 토큰**으로 사용된다. AWS 자격 증명(Access Key / Secret Key)을 직접 넣는 것이 아니다.

---

#### A.6.2. 커스텀 헤더 (`ARTEX_LLM_CUSTOM_HEADERS`)

게이트웨이나 프록시가 **추가 헤더**를 요구하는 경우, `ARTEX_LLM_CUSTOM_HEADERS` 환경 변수로 지정한다. 형식은 **줄바꿈으로 구분된 `Name: Value`** 다.

```text
ARTEX_LLM_CUSTOM_HEADERS=X-API-Version: 2026-01-01
X-Tenant-ID: my-tenant
X-Request-Source: artex
```

- 웹 콘솔의 LLM Profile 편집 화면에서도 **동일한 형식**으로 입력할 수 있다.
- 여러 헤더를 넣을 때는 **줄바꿈(`\n`)** 으로 구분한다. `.env` 파일에서는 여러 줄로 작성하거나, `\n`을 이스케이프해 한 줄로 넣는다.

> **보안 주의**: 커스텀 헤더에 **비밀 값**을 넣었다면, **데이터베이스 백업에 해당 키가 포함**된다. 백업 파일을 안전하게 보관해야 한다.

---

#### A.6.3. LLM 프로필 로테이션(폴백)

ARTEX는 **여러 LLM Profile을 체인으로 묶어** 첫 모델이 실패하면 다음 모델로 자동 전환(failover)한다. 이는 **레이트 리밋, 과금 오류, 일시적 장애**에 대응하기 위한 장치다.

##### 프로필 우선순위

데이터베이스의 `llm_profiles` 테이블에는 **로테이션 파라미터**가 저장된다:

- **우선순위(priority)**: **값이 클수록 먼저 선택**된다. 단, **활성 프로필(`is_default`)** 은 이 값과 무관하게 **항상 체인의 선두**에 온다.
- **`pool_exclude`**: `true`이면 **폴백 대상에서 제외**된다. 에이전트나 작업이 **명시적으로 바인딩**할 수는 있다.
- **`streaming`**: 기본값 `true`이면 **SSE 스트리밍**을 사용한다.

##### 작업에서의 체인 구성

작업을 생성할 때 **LLM config chain**에 여러 프로필을 넣고 **순서를 정렬**한 뒤, **Enable multi-LLM worker rotation**을 켠다. 기존 작업은 **LLM config 제어**에서 스위치나 프로필 순서를 바꿔 저장할 수 있다.

> **주의**: **워커 모델을 고정**하면 로테이션보다 **고정 모델이 우선**한다. `System → Agents → Worker`에서 모델을 "follow the task"로 두어야 작업의 체인을 따른다.

##### 폴백이 발생하는 조건

ARTEX는 **모든 오류에서 폴백하지 않는다**. 주로 **쿼터(quota) 또는 과금(billing) 오류**에서 다음 프로필로 전환한다. 따라서 **인증 오류나 잘못된 Base URL**은 폴백으로 해결되지 않는다.

---

#### A.6.4. 외부 PostgreSQL

ARTEX는 **PostgreSQL 16+ 외부 인스턴스**를 지원한다. `docker-compose.yml`의 `postgres` 서비스는 **번들 기본값**일 뿐이며, 외부 DB를 쓰려면 해당 서비스를 제거하고 연결 정보를 지정한다.

##### 연결 방법 1: 전체 DSN (`ARTEX_PG_DSN`)

```text
ARTEX_PG_DSN=postgres://artex:pass@db.example.internal:5432/artex?sslmode=require
```

- **`ARTEX_PG_DSN`이 설정되면** 개별 `ARTEX_PG_*` 변수보다 **우선**한다.
- **비밀번호에 특수 문자**(`/`, `?`, `%`, `@`, `:`, 공백)가 있으면 **퍼센트 인코딩**해야 한다. 예: `p@ss` → `p%40ss`.

##### 연결 방법 2: 개별 변수 (`ARTEX_PG_*`)

```text
ARTEX_PG_HOST=db.example.internal
ARTEX_PG_PORT=5432
ARTEX_PG_USER=artex
ARTEX_PG_PASSWORD=yourpass
ARTEX_PG_DBNAME=artex
ARTEX_PG_SSLMODE=require
```

- **`ARTEX_PG_PASSWORD`** 는 **원시(raw) 비밀번호**를 넣는다. URL 인코딩하지 않는다.
- **`ARTEX_PG_SSLMODE`**: `disable`, `require`, `verify-ca`, `verify-full` 중 하나. 외부 DB에는 **`require` 이상**을 권장한다.

> **중요**: 데이터베이스는 **시작 시 설정**이며 시스템의 **단일 진실 공급원**이므로, **UI에 런타임 DB 전환기는 없다**. DB를 바꾸려면 **스택을 재시작**해야 한다.

##### Docker Compose 예시 (번들 postgres 제거)

```yaml
services:
  artex:
    environment:
      ARTEX_PG_DSN: postgres://artex:${DB_PASSWORD}@db.example.internal:5432/artex?sslmode=require
    # depends_on에서 postgres 제거
    # volumes에서 pgdata 제거
```

---

#### A.6.5. 프라이빗 엔드포인트 (`ARTEX_LLM_PRIVATE_ENDPOINTS`)

기본적으로 ARTEX는 **공용 인터넷 주소로만** 모델 목록 조회와 연결 테스트를 허용한다. **사설 IP, 루프백, Docker 브리지**의 Ollama나 게이트웨이를 쓰려면 **`ARTEX_LLM_PRIVATE_ENDPOINTS`** 에 **정확한 `host:port`** 를 **쉼표로 구분**해 지정한다.

```text
ARTEX_LLM_PRIVATE_ENDPOINTS=ollama:11434,192.168.1.50:8000
```

- **와일드카드는 지원되지 않는다**. 정확한 `host:port`만 허용된다.
- 설정하지 않거나 비워 두면 **엄격한 공용 전용 정책**이 유지된다.
- 이 변수는 **CVE-2026-145662**(LLM 모델 목록 API의 SSRF) 완화와도 관련된다. **사설 엔드포인트를 허용하려면 명시적으로 화이트리스트에 추가**해야 한다.

> **Docker + Ollama**: 컨테이너에서 호스트 Ollama에 접근하려면 **`host.docker.internal:11434`** 를 추가하거나, **`ollama:11434`**(같은 Compose 네트워크의 서비스 이름)를 사용한다. Linux에서는 `host.docker.internal`이 기본적으로 없으므로 **`extra_hosts`** 설정이 필요할 수 있다.

---

#### A.6.6. 러너 토큰과 API 키 환경 변수

| 변수 | 용도 | 필수 여부 |
|---|---|---|
| **`ARTEX_RUNNER_TOKEN`** | BaaRai 포크에서 **Compose 시작 시 필수**. 비어 있으면 시작 거부 | BaaRai 필수 |
| **`ANTHROPIC_API_KEY`** | Anthropic 형식 제공자의 키 | 선택 |
| **`OPENAI_API_KEY`** | OpenAI 형식 제공자의 키 | 선택 |
| **`ARTEX_LLM_API_KEY`** | Bedrock 게이트웨이 등 **특정 제공자**의 Bearer 토큰 | 선택 |
| **`ARTEX_LLM_PROXY`** | LLM 호출용 HTTP 프록시 (예: `http://127.0.0.1:8080`) | 선택 |

> **Ollama는 키가 필요 없다**: `NeedsAPIKey()`가 `false`이므로, Ollama 프로필은 **API 키 없이** 동작한다.

---

#### A.6.7. 고급 설정 체크리스트

- [ ] Bedrock 게이트웨이 사용 시 **`bedrock-gateway` 형식**과 **Bearer 토큰**을 설정했는가
- [ ] 커스텀 헤더가 **줄바꿈 구분 `Name: Value`** 형식인가
- [ ] LLM 체인에서 **`is_default` 프로필이 선두**에 오는지 확인했는가
- [ ] **워커 모델을 "follow the task"** 로 두어 로테이션을 막지 않았는가
- [ ] 외부 PostgreSQL 사용 시 **`ARTEX_PG_DSN` 또는 `ARTEX_PG_*`** 를 설정했는가
- [ ] **`sslmode=require` 이상**으로 TLS를 강제했는가
- [ ] 사설 Ollama/게이트웨이를 **`ARTEX_LLM_PRIVATE_ENDPOINTS`** 에 추가했는가
- [ ] **`ARTEX_RUNNER_TOKEN`**(BaaRai)이 설정되었는가
- [ ] 데이터베이스 백업에 **커스텀 헤더의 비밀 값**이 포함됨을 인지하고 있는가
