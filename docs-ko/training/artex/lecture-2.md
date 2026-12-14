# 강좌 2 · 설치와 초기 설정

이 페이지는 첨부 원고의 내용을 보존하면서 중복을 제거하고 학습 순서에 맞게 나눈 강좌입니다. ARTEX는 반드시 본인이 소유하거나 명시적으로 허가받은 격리 실습 환경에서만 사용하세요.

```mermaid
flowchart LR
    B[사용자 브라우저] -->|127.0.0.1:8787| A[ARTEX 컨테이너]
    A --> D[(PostgreSQL)]
    A --> L[LLM API 또는 로컬 모델]
    A --> T[허가된 실습 대상]
```

## 강좌 2: 설치와 초기 설정 완전 가이드

### 2.0. 가장 먼저: 어떤 포크를 설치할 것인가

ARTEX 원본은 2026년 10월 8일부터 **소스가 비공개**로 전환되어 공식 설치 파일이 더 이상 제공되지 않는다. 따라서 반드시 **유지보수 중인 포크(fork)** 를 설치해야 한다.

| 항목 | **RuoJi6/ARTEX** | **BaaRai/ARTEX** |
|---|---|---|
| 성격 | 주요 유지보수 포크, 원 개발자 계보 | 영어 중심 유지보수 라인 |
| Docker 이미지 | **미리 빌드된 이미지 제공** (`ruoji6/artex`) | **직접 빌드** (`docker compose up --build`) |
| README 언어 | 중국어 (v0.3.28부터 영어 UI 지원) | 영어 |
| 초기 설정 | `/setup`에서 관리자 비밀번호 설정 | **일회용 설정 토큰** 필요 |
| 콘솔 바인딩 | 기본적으로 로컬호스트 | 기본적으로 `127.0.0.1` (로컬 전용) |
| 추천 대상 | **빠르게 실행해 보고 싶은 초보자** | 최신 영어 문서와 직접 빌드를 선호하는 사용자 |

> **초보자 추천**: 첫 설치라면 **RuoJi6/ARTEX**가 낫다. 이미지가 미리 빌드되어 있어 빌드 도구를 따로 준비할 필요가 없고, 단계가 단순하다. 보안에 민감하다면 소스에서 직접 빌드하는 **failsafe-security/artex** 같은 감사(audit) 포크도 고려할 수 있다.

### 2.0-1. 대안 포크: 보안 민감 사용자를 위한 선택지

RuoJi6와 BaaRai 외에도, **보안 감사(audit)**, **운영 편의**, **모바일 실행** 등 특정 목적에 특화된 포크가 존재한다. 아래 표는 2026년 12월 기준으로 확인된 주요 대안 포크와 그 특징을 정리한 것이다.

#### 대안 포크 비교

| 포크 | 기반 | 핵심 특징 | 추천 대상 |
|---|---|---|---|
| **failsafe-security/artex** | v0.3.32 (감사된 업스트림) | **소스에서 재현 가능하게 빌드**. OAST, **Burp 스타일 Repeater**, 브라우저 도구 포함. **SQLite FTS5 trigram 검색** 기반 트래픽 캡처. **기본적으로 작업별 자산 격리**(`share_global_assets = false`). | **보안 감사가 필요하거나, 백도어 걱정 없이 소스 빌드를 원하는 사용자** |
| **Ariember/ARTEX** | v0.3.15 계열 → BaaRai 포크 (자체 릴리스 라인) | **삭제 경로 차단 규칙**, **판사 토큰 계량**, **모델 판사 실패 시 수동 승인으로 기본 전환**. v0.5.18m부터 **에이전트 도구를 별도 비특권 사용자로 실행**. | **가드레일을 강화하고, 판사 실패 시 안전하게 멈추고 싶은 사용자** |
| **Srysfu/artex-android** | RuoJi6/ARTEX 기반 | **단일 APK**로 Go 백엔드 + PostgreSQL + Python + bash를 패키징. **Android 8.0 이상**에서 외부 서버 없이 실행. 보안 도구는 **별도 저장소에서 온디맨드 다운로드**. 같은 Wi-Fi의 다른 기기에서 콘솔 접속 가능. | **모바일에서 가볍게 테스트하거나, 이동 중 실습하고 싶은 사용자** |
| **mateocabanal/ARTEX** | BaaRai/ARTEX (5개 커밋 추가) | **범위 지정 장애 조치(scoped failover)** 가 가능한 **관리형 프록시 풀** 추가. | **프록시 로테이션이 필요하거나, 대규모 스캔을 분산하고 싶은 사용자** |

> **참고**: 위 포크들은 모두 **ARTEX의 공격 기능을 유지**하면서 특정 영역을 확장하거나 강화한 것이다. 어떤 포크를 선택하든 **LLM Judge ON**, **Human Approval ON**, **Deny Rules** 설정 원칙은 동일하게 적용된다.

#### failsafe-security/artex: 감사된 소스 빌드

failsafe-security/artex는 **감사된 업스트림 소스(v0.3.32)** 에서 직접 컴파일되며, **해당 빌드에 대한 감사 문서**를 함께 제공한다. 주요 특징은 다음과 같다:

- **재현 가능성(Reproducibility)**: arm64 빌드의 **바이너리와 이미지 해시**를 기록하고, `make verify`로 **임플란트 지표를 확인**하고 아티팩트 해시를 출력한다.
- **공격 기능 유지**: Node 22, Playwright MCP/CLI, 번들 Chromium, `nmap` raw SYN 스캔, **MITM 기록 프록시**, 커스텀 Python 도구, 스킬을 모두 포함한다.
- **트래픽 캡처 강화**: 내장 MITM 기록 프록시에 **SQLite FTS5 trigram 검색**을 추가해, 캡처된 트래픽을 **전문 검색**할 수 있다.
- **Repeater**: **Burp 스타일의 Repeater**로 캡처된 요청을 수정·재전송할 수 있다.
- **자산 격리**: 기본적으로 **작업별 자산 격리**(`share_global_assets = false`)를 적용해, 한 작업의 자산이 다른 작업으로 새지 않도록 한다.

> **감사 문서**: `audit/artex-v0.3.32-audit.md`와 `UPSTREAM.md`에서 전체 감사 내용과 출처(provenance)를 확인할 수 있다.

#### Ariember/ARTEX: 가드레일 강화 포크

Ariember/ARTEX는 **AGPL 이력을 유지**하는 독립 유지보수 포크로, BaaRai/ARTEX를 기반으로 **자체 릴리스 라인**을 운영한다. 주요 변경 사항은 다음과 같다:

- **삭제 경로 차단 규칙(Delete-path intercept rule)**: 삭제로 이어질 수 있는 경로를 **사전에 차단**한다.
- **판사 토큰 계량(Judge token metering)**: LLM 판사가 사용하는 토큰을 **계량**해 비용을 추적한다.
- **판사 실패 시 수동 승인**: 모델 판사가 실패하면 **기본적으로 수동 승인으로 전환**한다. 이는 "판사 오류 시 허용" 기본값이었던 원본의 문제를 **반대 방향으로 뒤집은** 것이다.
- **비특권 사용자 실행**: v0.5.18m부터 **에이전트 도구를 별도 비특권 사용자**로 실행해, 권한 상승 위험을 줄인다.

> **추천**: "가드레일이 느슨할까 걱정된다"면 Ariember/ARTEX가 **원본보다 보수적인 기본값**을 제공한다.

#### Srysfu/artex-android: 모바일 단일 APK

Srysfu/artex-android는 **ARTEX의 Go 백엔드, PostgreSQL, Python, bash를 하나의 APK**로 패키징했다. **Android 8.0 이상**에서 외부 서버 없이 실행되며, **같은 Wi-Fi의 다른 기기**에서 콘솔에 접속할 수 있다. 보안 도구는 **별도 저장소에서 온디맨드로 다운로드**한다.

> **주의**: 모바일 환경은 **성능과 배터리**에 제약이 있고, **APK 자체의 출처 검증**이 중요하다. 공식 저장소에서 빌드된 APK인지 확인한 뒤 사용한다.

#### mateocabanal/ARTEX: 프록시 풀 추가

mateocabanal/ARTEX는 **BaaRai/ARTEX에 5개의 커밋**을 추가해, **범위 지정 장애 조치(scoped failover)** 가 가능한 **관리형 프록시 풀**을 제공한다. 여러 프록시를 통해 트래픽을 분산하면서도, **각 프록시의 사용 범위를 제한**할 수 있다.

> **주의**: 프록시 풀은 **익명성**을 높이지만, **대상 시스템의 로그에는 프록시 IP가 남는다**. 법적·윤리적 경계는 프록시 사용 여부와 무관하게 동일하다.

#### 포크 선택 가이드

1. **보안 감사가 최우선** → **failsafe-security/artex**
2. **가드레일을 더 보수적으로** → **Ariember/ARTEX**
3. **모바일에서 실행** → **Srysfu/artex-android**
4. **프록시 로테이션 필요** → **mateocabanal/ARTEX**
5. **가장 빠른 시작** → **RuoJi6/ARTEX** (강좌 2.2)
6. **영어 문서와 직접 빌드** → **BaaRai/ARTEX** (강좌 2.3)

### 2.1. 사전 준비물 (설치 전 체크리스트)

- **본인이 직접 통제하는 컴퓨터**: 노트북이나 **실습용 가상 머신**이면 충분하다. **공용 서버나 인터넷에 노출된 서버는 절대 사용하지 않는다.**
- **Docker와 Docker Compose**: Docker Desktop(Windows/macOS) 또는 Docker Engine + Compose v2(Linux). `docker compose version`으로 Compose v2가 있는지 확인한다. (구버전 `docker-compose` 명령이 아니라 **`docker compose`** 여야 한다.)
- **디스크 공간**: 이미지와 데이터를 포함해 **약 5GB 이상**을 권장한다.
- **LLM API 키** (필수는 아님): Anthropic Claude 키 또는 OpenAI 호환 키. **콘솔은 키 없이도 실행되며**, 나중에 웹 UI에서 추가할 수 있다. 로컬 **Ollama**를 쓰면 API 키 없이도 된다.
- **빈 포트**: 기본적으로 **8787**(웹 콘솔/API)과 **8788**(트래픽 기록 프록시)이 비어 있어야 한다.

### 2.2. RuoJi6/ARTEX 설치: Docker Compose 4단계

#### 1단계: 저장소 복제

```bash
git clone https://github.com/RuoJi6/ARTEX.git
cd ARTEX
```

#### 2단계: `.env` 파일 생성 및 필수 값 설정

```bash
cp .env.example .env
```

`.env` 파일을 텍스트 편집기로 연다. **반드시 설정해야 하는 것은 `POSTGRES_PASSWORD`** 다.

```text
# .env (예시)
POSTGRES_PASSWORD=여기에_강력한_비밀번호를_입력
```

추가로 선택할 수 있는 항목:

- **`ANTHROPIC_API_KEY`**: 여기서 설정하거나, 나중에 웹 콘솔의 **System → LLM**에서 입력해도 된다.
- **`ARTEX_TAG`**: 기본값은 `latest`(최신 릴리스)다. 초보자는 기본값을 그대로 두는 것이 좋다.

> **주의**: `.env` 파일에는 데이터베이스 비밀번호와 API 키가 들어가므로 **Git에 커밋하거나 다른 사람과 공유하지 않는다.**

#### 3단계: 스택 실행

```bash
docker compose up -d
```

이 명령은 다음을 자동으로 수행한다:

- `ruoji6/artex` **애플리케이션 이미지**를 당겨온다.
- **PostgreSQL 컨테이너**를 함께 띄운다.
- (최신 버전 기준) **Docker socket 프록시**와 **artex-gateway**(샌드박스 트래픽을 관리하는 투명 게이트웨이) 이미지도 함께 준비한다.
- `./skills`와 `./data` 디렉터리를 **바인드 마운트**하여, 컨테이너를 재시작해도 데이터가 유지되게 한다.

#### 4단계: 콘솔 접속 및 관리자 비밀번호 설정

브라우저에서 **`http://localhost:8787`** 을 연다. 첫 방문 시 자동으로 **`/setup`** 페이지로 이동하며, 여기서 **관리자 비밀번호**를 설정한다.

### 2.3. BaaRai/ARTEX 설치: 설정 토큰 방식 (대안)

BaaRai 포크는 **미리 빌드된 이미지가 없어서** 로컬에서 빌드해야 한다. 또 **일회용 설정 토큰(setup token)** 이라는 추가 보안 절차가 있다.

#### 수동 Docker Compose 설치

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env
```

`.env`에서 다음을 설정한다:

- **`POSTGRES_PASSWORD`**: 데이터베이스 비밀번호.
- **`ARTEX_RUNNER_TOKEN`**: **비워 두면 Compose가 시작을 거부**한다. 다음 명령으로 생성한다:
  ```bash
  openssl rand -hex 32
  ```
  출력된 64자리 16진수 문자열을 `ARTEX_RUNNER_TOKEN=` 뒤에 붙여넣는다.
- (선택) **LLM API 키**.

이제 빌드와 실행을 함께 수행한다:

```bash
docker compose up -d --build
```

#### 설정 토큰 확인 및 초기 설정

BaaRai 포크는 관리자 비밀번호가 설정되기 전까지 **무작위 128비트 일회용 토큰**을 요구한다. 토큰은 서버 로그에 출력된다:

```bash
docker compose logs artex | grep "Setup token"
```

로그에 `[auth] ... Setup token for the /setup page: <토큰>` 형식으로 표시된다. 이 토큰을 복사하여 `http://localhost:8787/setup` 페이지의 **"Setup token"** 필드에 붙여넣고, 이어서 콘솔 비밀번호를 설정한다.

> **토큰을 잃어버린 경우**: `docker compose logs artex | grep -i "setup token"`으로 다시 찾을 수 있다. 단, **이미 비밀번호가 설정된 후에는 토큰이 무효화**되며, 스택을 재시작해도 기존 비밀번호가 초기화되지는 않는다.

### 2.4. 설치 직후 반드시 확인할 보안 설정

#### (1) 콘솔이 로컬호스트에만 바인딩되었는지 확인

```bash
docker compose port artex 8787
```

출력이 **`127.0.0.1:8787`** 이면 정상이다. `0.0.0.0:8787`이 보이면 **모든 네트워크 인터페이스에 노출**된 것이므로, `docker-compose.yml`의 포트 매핑을 `127.0.0.1:8787:8787`로 수정해야 한다.

#### (2) LLM 판사(Judge)와 인간 승인(Human Approval) 켜기

콘솔의 **System → Settings** (또는 Guardrails)에서:

- **LLM Judge**: **ON** — 위험한 행동을 LLM이 한 번 더 심사한다.
- **Human Approval**: **ON** — 파괴적이거나 범위를 벗어날 수 있는 작업 전에 사람의 승인을 요구한다.
- **Deny Rules**: 파괴적인 명령(예: `rm -rf`, `DROP TABLE`)과 **범위 외 호스트**를 명시적으로 차단한다.

> ARTEX의 특정 버전에서 **LLM 판사가 기본적으로 꺼져 있었고**, 판사가 오류를 내면 **행동을 허용하는 기본값**이 있었다. 따라서 "기본값을 신뢰하지 말고 직접 켰는지 확인"하는 것이 중요하다.

#### (3) 관리자 비밀번호와 설정 토큰 관리

- `/setup`에서 설정한 **관리자 비밀번호**는 강력하게 만들고, 비밀번호 관리자에 저장한다.
- BaaRai 포크의 **설정 토큰**은 비밀번호 설정 후 **자동으로 무효화**되므로 별도로 보관할 필요는 없지만, 로그에 남아 있을 수 있으니 **로그를 외부에 공유하지 않는다.**

### 2.5. 설치 확인과 문제 해결 (Troubleshooting)

#### 정상 동작 확인 3종 세트

```bash
# 1) 컨테이너가 실행 중인가?
docker compose ps

# 2) 포트 매핑이 로컬호스트로 되어 있는가?
docker compose port artex 8787

# 3) API가 응답하는가? (세션 없이도 응답해야 정상)
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health`가 **`{"ok":true}`** 를 반환하면 ARTEX 애플리케이션 자체는 정상이다.

#### 자주 겪는 문제와 해결

| 증상 | 원인 | 해결 |
|---|---|---|
| `docker compose up`이 "port is already allocated"로 실패 | 8787 또는 8788 포트를 다른 프로그램이 사용 중 | `lsof -i :8787`로 확인 후 해당 프로세스 종료, 또는 포트 변경 |
| BaaRai 포크에서 "ARTEX_RUNNER_TOKEN is empty" 오류 | `.env`에 러너 토큰 미설정 | `openssl rand -hex 32`로 생성해 `.env`에 추가 |
| `/setup`에서 설정 토큰을 요구하는데 모름 | BaaRai 포크의 일회용 토큰 미확인 | `docker compose logs artex \| grep "Setup token"`으로 확인 |
| Windows/macOS Docker Desktop에서 컨테이너 **재시작 반복** | Docker Desktop의 바인드 마운트 방식이 에이전트 격리 자체 테스트를 방해 | `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build`로 **named-volume 오버레이** 적용 |
| WSL2에서 `/mnt/c` 아래에 저장소를 두고 실행할 때 같은 문제 | Windows 파일시스템 경유 마운트 | 저장소를 **WSL2 네이티브 파일시스템**(예: `~/artex`)으로 이동하거나 오버레이 사용 |
| Ollama를 선택했는데 모델 목록이 비어 있음 | 컨테이너에서 `127.0.0.1`이 Ollama 호스트를 가리키지 않음 | Base URL을 `http://host.docker.internal:11434/v1`로 변경 (Linux는 호스트 IP 사용) |
| LLM을 설정했는데도 작업이 시작되지 않음 | LLM 구성이 유효하지 않아 탐색 엔진이 **유휴 상태**로 남음 | `System → LLM`에서 키/Base URL을 다시 확인. ARTEX는 **유효한 LLM 구성이 없으면 탐색을 시작하지 않는다** |

### 2.6. (선택) 데이터 백업과 업데이트

- **백업**: 최소한 **PostgreSQL 데이터 볼륨**과 `./data` 디렉터리를 정기적으로 백업한다. `docker compose down -v`는 **볼륨까지 삭제**하므로 주의한다.
- **업데이트**: `.env`의 `ARTEX_TAG`를 고정하지 않았다면 `docker compose pull && docker compose up -d`로 최신 이미지를 받을 수 있다. 업데이트 전에 반드시 백업한다.

### 2.6. 버전 관리와 CVE 패치 확인

ARTEX는 **스스로 공격 도구를 실행하는 플랫폼**이므로, **버전 관리가 곧 보안 관리**다. 이 섹션에서는 현재 버전을 확인하고, CVE 패치가 적용된 버전으로 안전하게 업그레이드하는 절차를 다룬다.

#### 2.6.1. 현재 버전 확인

```bash
# 1) 실행 중인 이미지 태그 확인
docker compose images

# 2) Compose가 해석한 이미지/태그 확인
docker compose config | grep -E "image:|ARTEX_TAG"

# 3) .env에 고정된 태그 확인
grep ARTEX_TAG .env
```

- **`ARTEX_TAG`를 고정하지 않았다면** 기본값은 `latest`다. `latest`는 **재현성이 없으므로**, 실습·운영 환경에서는 **반드시 특정 버전으로 고정**하는 것이 좋다.
- **`latest`가 가리키는 버전**은 포크마다 다르다. RuoJi6/ARTEX의 안정 버전은 **v0.3.33**(2026-12-04), BaaRai/ARTEX의 최신 버전은 **v0.7.1**(2026-12-01)이다.

> **주의**: `.env`의 `ARTEX_TAG`를 바꿔도 **기존 컨테이너에는 반영되지 않는다**. 반드시 `docker compose up -d`로 재생성해야 한다.

#### 2.6.2. 포크별 릴리스 노트 추적

| 포크 | 릴리스 노트 위치 | 확인频率 |
|---|---|---|
| **RuoJi6/ARTEX** | GitHub `Releases` 페이지 | 주 1회 |
| **BaaRai/ARTEX** | GitHub `Releases` 페이지 | 주 1회 |
| **failsafe-security/artex** | GitHub `Releases` + `audit/` 디렉터리 | 월 1회 |
| **Ariember/ARTEX** | GitHub `Releases` | 월 1회 |

릴리스 노트에서 **`Security`**, **`CVE`**, **`guard`**, **`sandbox`**, **`interception`** 키워드를 우선적으로 확인한다. BaaRai v0.7.1은 **DNS 강화, 자격 증명 원점 고정, 채팅 브리지, 공유 브라우저, GHCR 이미지** 등을 포함하며, **보안 배치(security batch)** 가 함께 릴리스되었다. RuoJi6 v0.3.33은 **작업·대화별 비root Docker 샌드박스**, **투명 게이트웨이**, **프록시 라우팅**을 도입했다.

#### 2.6.3. CVE 패치 버전 매핑

| CVE/취약점 | 영향 버전 | 수정/완화 버전 | 확인 명령 |
|---|---|---|---|
| **CVE-2026-145659** (프록시 IP 고정 우회) | 0.6.0 ~ 0.7.0 미만 | **0.7.0 이상** | `docker compose images` |
| **간접 프롬프트 인젝션** | 0.7.0 이하 | **0.7.1** | `docker compose images` |
| **사전 빌드 이미지 백도어** (`tomicdd/artex`, `congdonglinux/artex`) | 해당 이미지 전체 | **소스 빌드 포크 사용** | `docker compose config \| grep image:` |

> **백도어 이미지 확인**: `docker compose config | grep -nE 'image: *(tomicdd|congdonglinux)/artex'` 로 **의심 이미지를 사용 중인지** 확인할 수 있다. 발견되면 **즉시 해당 이미지를 제거**하고, **failsafe-security/artex** 같은 감사된 소스 빌드 포크로 교체한다.

#### 2.6.4. 업그레이드 절차 (백업 → 풀 → 재시작 → 검증)

ARTEX의 업그레이드는 **"프로그램만 교체하고 데이터는 건드리지 않는"** 방식이다. Postgres 볼륨 `pgdata`, `./data`(트래픽 인덱스, 작업 파일, 트랜스크립트), `./keys`(`jwt.key`, `secret.key`), `./skills`는 **보존되며, 수동 데이터베이스 단계는 필요 없다**.

##### 1단계: 백업

```bash
# Postgres 덤프 + 데이터 디렉터리 + 키 + 스킬 백업
./scripts/backup.sh

# 또는 수동으로
docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" \
  | gzip > "backups/artex-db-$(date +%Y%m%d-%H%M%S).sql.gz"
tar czf "backups/artex-data-$(date +%Y%m%d-%H%M%S).tar.gz" ./data ./keys ./skills
```

> **백업 대상**: `pgdata` 볼륨, `./data`, `./keys`, `./skills` **네 가지를 모두** 백업해야 한다. `./keys`가 없으면 재시작 후 **JWT와 세션이 무효화**된다.

##### 2단계: 이미지 풀 및 버전 고정

```bash
# .env에서 ARTEX_TAG를 패치 버전으로 변경 (예: v0.7.1)
sed -i 's/^ARTEX_TAG=.*/ARTEX_TAG=v0.7.1/' .env

# 새 이미지 풀
docker compose pull

# 풀된 이미지의 태그 확인
docker compose images
```

##### 3단계: 재시작

```bash
docker compose up -d
```

- **데이터 마이그레이션은 자동**이다. ARTEX는 시작할 때마다 **내장 `schema.sql` 기준선**을 멱등하게 적용한다.
- **다운타임을 최소화**하려면 `docker compose up -d --no-deps artex`로 **애플리케이션 컨테이너만** 재생성할 수 있다. 단, **DB 스키마 변경이 포함된 릴리스**에서는 전체 재시작이 안전하다.

##### 4단계: 검증

```bash
# 헬스 체크
curl -sS http://127.0.0.1:8787/api/health

# 포트 바인딩 확인 (로컬호스트만)
docker compose port artex 8787

# 기존 작업의 발견 사항 증거가 온전한지 콘솔에서 확인
# Findings 탭 → 각 발견 클릭 → Evidence(요청/응답) 존재 여부
```

#### 2.6.5. 롤백 절차

업그레이드 후 **치명적인 문제**가 발견되면:

```bash
# 1) 이전 태그로 되돌리기
sed -i 's/^ARTEX_TAG=.*/ARTEX_TAG=v0.7.0/' .env
docker compose pull
docker compose up -d

# 2) 데이터 복원 (스키마가 호환되지 않는 경우)
gunzip -c backups/artex-db-<timestamp>.sql.gz \
  | docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"
tar xzf backups/artex-data-<timestamp>.tar.gz
```

> **주의**: **데이터 스키마가 변경된 업그레이드**에서는 이전 버전으로 롤백하면 **DB가 호환되지 않을 수 있다**. 따라서 **업그레이드 전 백업**이 유일한 안전장치다.

#### 2.6.6. 업그레이드 후 체크리스트

- [ ] `curl -sS http://127.0.0.1:8787/api/health` → `{"ok":true}`
- [ ] `docker compose port artex 8787` → `127.0.0.1:8787`
- [ ] **LLM Judge ON**, **Human Approval ON** 재확인
- [ ] **Deny Rules**가 그대로 유지되었는지 확인
- [ ] 기존 작업의 **Findings 증거**가 온전한지 확인
- [ ] `./keys`가 보존되어 **기존 세션이 유지**되는지 확인
- [ ] **감사 기록**에 업그레이드 이후 예상치 못한 승인이 없는지 확인
- [ ] 사용 중인 버전이 **CVE-2026-145659**(0.7.0 이상)와 **프롬프트 인젝션**(0.7.1 이상)을 충족하는지 확인

> **정기 점검 권장**: **월 1회** 릴리스 노트를 확인하고, **보안 관련 릴리스**는 **1주일 이내**에 적용한다. 업그레이드 전에는 **반드시 백업**하고, 업그레이드 후에는 **체크리스트**를 통과해야 한다.

### 2.7. 강좌 2 요약

| 단계 | 핵심 |
|---|---|
| **포크 선택** | 빠른 실행은 **RuoJi6**, 영어·직접 빌드는 **BaaRai** |
| **사전 준비** | 로컬/실습 VM, Docker Compose v2, 5GB 디스크, 8787·8788 포트 확보 |
| **설치** | `git clone` → `cp .env.example .env` → **`POSTGRES_PASSWORD` 필수 설정** → `docker compose up -d` |
| **BaaRai 추가** | `ARTEX_RUNNER_TOKEN` 필수, `docker compose up -d --build`, **설정 토큰**을 로그에서 확인 |
| **보안 확인** | `docker compose port`로 **로컬 바인딩** 확인, **LLM Judge ON**, **Human Approval ON**, 거부 규칙 설정 |
| **문제 해결** | `/api/health`로 상태 확인, Docker Desktop은 **desktop 오버레이** 적용, 설정 토큰은 로그에서 검색 |

---
