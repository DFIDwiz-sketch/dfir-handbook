# VMware ARTEX 실습 환경 구축 매뉴얼

이 문서는 VMware Workstation에서 가상 머신 두 대를 만들고, 한 대에는 **ARTEX**, 다른 한 대에는 **OWASP Juice Shop**을 설치한 뒤, 무료 온라인 AI API를 연결하여 첫 번째 제한적 실습을 시작하는 전 과정을 설명한다.

!!! danger "허가된 실습 환경에서만 사용"
    이 매뉴얼의 대상은 직접 만든 Juice Shop VM 하나뿐이다. 공인 IP, 회사 시스템, 학교·군·정부 네트워크, 다른 사람의 장비를 대상으로 사용해서는 안 된다. VMware 네트워크는 **Bridged가 아닌 Host-only**를 사용하고, ARTEX의 작업 범위도 Juice Shop의 단일 IP와 포트로 제한한다.

## 1. 완성될 실습 환경

```mermaid
flowchart LR
    H[Windows 호스트] --> V[VMware Host-only<br/>192.168.56.0/24]
    V --> A[공격 VM<br/>Ubuntu Desktop<br/>192.168.56.10]
    V --> T[타깃 VM<br/>Ubuntu Server<br/>192.168.56.20]
    A -->|HTTP 3000| T
    A -->|HTTPS<br/>무료 API| G[Groq API]
    A --> X[ARTEX<br/>127.0.0.1:8787]
    T --> J[Juice Shop<br/>192.168.56.20:3000]
```

공격 VM에는 인터넷용 **NAT 어댑터**와 실습용 **Host-only 어댑터**를 둔다. Groq API를 사용하므로 공격 VM의 NAT 연결은 유지해야 한다. 타깃 VM의 NAT 어댑터는 설치가 끝난 후 연결을 끊는다.

| 항목 | 공격 VM | 타깃 VM |
|---|---|---|
| 운영체제 | Ubuntu Desktop 24.04 LTS 64-bit | Ubuntu Server 24.04 LTS 64-bit |
| CPU | 권장 4 vCPU | 2 vCPU |
| 메모리 | 권장 8 GB, 최소 6 GB | 2 GB |
| 디스크 | 60 GB 이상 | 20 GB 이상 |
| 네트워크 1 | NAT | NAT — 설치 후 연결 해제 |
| 네트워크 2 | Host-only | Host-only |
| 실습 IP | `192.168.56.10` | `192.168.56.20` |

호스트 PC에는 최소 16 GB RAM이 필요하며, 여유 있게 사용하려면 24 GB 이상이 좋다. 로컬 LLM을 실행하지 않으므로 GPU는 필수가 아니다.

## 2. 준비물

- VMware Workstation Pro
- Ubuntu Desktop 24.04 LTS ISO
- Ubuntu Server 24.04 LTS ISO
- GitHub에서 소스를 내려받기 위한 인터넷 연결
- Groq 계정과 무료 API 키
- 약 1~2시간의 설치 시간

!!! note "무료 API의 현실적인 제한"
    Groq 무료 사용량은 계정과 모델에 따라 달라질 수 있다. ARTEX는 Planner와 Worker가 여러 차례 AI를 호출하므로 긴 작업은 일일 한도에 도달할 수 있다. 이 매뉴얼에서는 **Worker 1개, 단일 호스트, 짧은 목표**로 호출량을 줄인다. 무료 한도는 서비스 정책에 따라 바뀔 수 있으므로 시작 전에 Groq Console의 Limits 페이지를 확인한다.

## 3. VMware Host-only 네트워크 만들기

### 3.1. Virtual Network Editor 열기

1. VMware Workstation을 관리자 권한으로 실행한다.
2. **Edit → Virtual Network Editor**를 연다.
3. **Change Settings**가 보이면 클릭한다.
4. 사용하지 않는 VMnet을 하나 추가한다. 이 문서에서는 `VMnet2`를 사용한다.
5. 네트워크 유형을 **Host-only**로 선택한다.
6. Subnet IP를 `192.168.56.0`, Subnet mask를 `255.255.255.0`으로 설정한다.
7. VMware DHCP는 꺼도 된다. 이 문서는 고정 IP를 직접 설정한다.

절대로 **Bridged**를 선택하지 않는다. Host-only는 호스트와 두 VM만 참여하는 사설 실습망이다.

## 4. 공격 VM 만들기

1. **Create a New Virtual Machine**을 선택한다.
2. Ubuntu Desktop ISO를 지정한다.
3. VM 이름을 `ARTEX-Attacker`로 정한다.
4. CPU 4개, RAM 8 GB, 디스크 60 GB를 할당한다.
5. 첫 번째 Network Adapter는 **NAT**로 둔다.
6. **Add → Network Adapter**로 두 번째 어댑터를 추가한다.
7. 두 번째 어댑터를 **Custom: VMnet2**로 지정한다.
8. Ubuntu Desktop을 설치하고 업데이트한다.

```bash
sudo apt update
sudo apt full-upgrade -y
sudo apt install -y curl ca-certificates git openssl
```

재부팅한다.

```bash
sudo reboot
```

## 5. 타깃 VM 만들기

1. 새 VM을 만들고 Ubuntu Server ISO를 지정한다.
2. VM 이름을 `JuiceShop-Target`으로 정한다.
3. CPU 2개, RAM 2 GB, 디스크 20 GB를 할당한다.
4. 첫 번째 어댑터는 **NAT**, 두 번째 어댑터는 **Custom: VMnet2**로 설정한다.
5. Ubuntu Server를 설치한다. OpenSSH Server는 선택해도 되지만 필수는 아니다.
6. 설치 후 업데이트한다.

```bash
sudo apt update
sudo apt full-upgrade -y
sudo apt install -y curl ca-certificates
sudo reboot
```

## 6. 두 VM에 실습용 고정 IP 설정

먼저 각 VM에서 인터페이스 이름을 확인한다.

```bash
ip -br address
```

보통 NAT 어댑터는 `ens33`, Host-only 어댑터는 `ens37`처럼 보이지만 시스템마다 다르다. 아래 명령의 `ens37`은 반드시 실제 Host-only 인터페이스 이름으로 바꾼다.

### 6.1. 공격 VM: `192.168.56.10`

Ubuntu Desktop에서 다음 명령으로 Host-only 연결을 만든다.

```bash
sudo nmcli connection add \
  type ethernet \
  ifname ens37 \
  con-name lab-hostonly \
  ipv4.method manual \
  ipv4.addresses 192.168.56.10/24 \
  ipv6.method disabled

sudo nmcli connection up lab-hostonly
```

### 6.2. 타깃 VM: `192.168.56.20`

Host-only 인터페이스 이름이 `ens37`이라고 가정하면 다음 파일을 만든다.

```bash
sudo nano /etc/netplan/60-lab-hostonly.yaml
```

```yaml
network:
  version: 2
  ethernets:
    ens37:
      dhcp4: false
      addresses:
        - 192.168.56.20/24
```

문법과 인터페이스 이름을 확인한 뒤 적용한다.

```bash
sudo chmod 600 /etc/netplan/60-lab-hostonly.yaml
sudo netplan try
sudo netplan apply
```

### 6.3. 연결 확인

공격 VM에서 실행한다.

```bash
ping -c 4 192.168.56.20
```

타깃 VM에서 실행한다.

```bash
ping -c 4 192.168.56.10
```

양쪽 모두 응답해야 한다. 응답하지 않으면 VMware의 두 번째 어댑터가 모두 같은 `VMnet2`인지, `Connected`가 체크되어 있는지 확인한다.

## 7. 두 VM에 Docker 설치

아래 단계는 **공격 VM과 타깃 VM에서 각각 한 번씩** 실행한다.

```bash
sudo apt update
sudo apt install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
```

```bash
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
```

```bash
sudo apt update
sudo apt install -y \
  docker-ce docker-ce-cli containerd.io \
  docker-buildx-plugin docker-compose-plugin

sudo usermod -aG docker "$USER"
```

로그아웃했다가 다시 로그인한 후 확인한다.

```bash
docker version
docker compose version
docker run --rm hello-world
```

## 8. 타깃 VM에 Juice Shop 설치

타깃 VM에서 실행한다. 포트는 Host-only IP인 `192.168.56.20`에만 바인딩한다.

```bash
docker pull bkimminich/juice-shop:latest

docker run -d \
  --name juice-shop \
  --restart unless-stopped \
  -p 192.168.56.20:3000:3000 \
  bkimminich/juice-shop:latest
```

상태를 확인한다.

```bash
docker ps
curl -I http://192.168.56.20:3000
```

공격 VM의 브라우저에서 다음 주소를 연다.

```text
http://192.168.56.20:3000
```

Juice Shop 화면이 보이면 성공이다.

### 8.1. 타깃 VM의 인터넷 연결 끊기

VMware에서 타깃 VM의 **NAT 어댑터만** 선택해 `Connected`와 `Connect at power on`을 해제한다. Host-only 어댑터는 연결 상태로 둔다.

타깃 VM에서 확인한다.

```bash
ip route
ping -c 2 192.168.56.10
```

공격 VM과는 통신되지만 인터넷 기본 경로가 없어야 이상적이다.

## 9. 공격 VM에 ARTEX 설치

이 매뉴얼은 소스 빌드와 영어 문서를 제공하는 BaaRai 유지보수 포크를 사용한다.

```bash
cd ~
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

설치 프로그램에서 **1) all-Docker**를 선택한다. 설치가 끝나면 상태를 확인한다.

```bash
docker compose ps
curl -sS http://127.0.0.1:8787/api/health
```

정상 응답은 다음과 같다.

```json
{"ok":true}
```

초기 설정 토큰을 확인한다.

```bash
docker compose logs artex | grep -i "setup token"
```

!!! warning "토큰을 외부에 공유하지 않기"
    Setup token, 관리자 비밀번호, API 키가 포함된 화면이나 로그를 게시하지 않는다.

공격 VM의 브라우저에서 다음 주소를 열고 토큰과 새 관리자 비밀번호를 입력한다.

```text
http://127.0.0.1:8787
```

## 10. Groq 무료 API 키 만들기

1. 공격 VM의 브라우저에서 [Groq Console](https://console.groq.com/)에 접속한다.
2. 계정을 만들고 로그인한다.
3. **API Keys**에서 새 키를 만든다.
4. 키를 한 번만 안전한 비밀번호 관리자에 복사한다.
5. Groq의 **Limits** 페이지에서 현재 무료 모델과 요청 한도를 확인한다.

터미널에서 키가 정상인지 시험할 때는 키를 명령줄에 직접 입력하지 않는다.

```bash
read -s -p "Groq API key: " GROQ_API_KEY
echo

curl -sS https://api.groq.com/openai/v1/models \
  -H "Authorization: Bearer ${GROQ_API_KEY}" \
  | head

unset GROQ_API_KEY
```

모델 목록이 반환되면 키가 정상이다.

## 11. ARTEX에 Groq 연결

ARTEX 콘솔에서 **System → LLM Configuration**으로 이동해 새 프로필을 만든다.

| 설정 | 값 |
|---|---|
| 프로필 이름 | `Groq-Free` |
| Provider / Format | `OpenAI` |
| Base URL | `https://api.groq.com/openai/v1` |
| Model | `qwen/qwen3.8-27b` |
| API Key | Groq에서 발급받은 키 |
| Context window | `120K` 또는 UI가 숫자만 받으면 `120` |

**Test Connection**을 실행한다. 성공하면 이 프로필을 기본 프로필로 선택한다.

!!! tip "모델이 목록에 없을 때"
    무료 제공 모델은 바뀔 수 있다. Groq Console의 Models 또는 Limits 페이지에서 현재 사용 가능한 **tool use 지원 모델**을 확인하고 Model 값만 교체한다. ARTEX에는 OpenAI 형식과 같은 Base URL을 그대로 사용한다.

### 11.1. 무료 한도를 위한 ARTEX 설정

**System Settings**에서 다음처럼 시작한다.

| 설정 | 시작값 | 이유 |
|---|---:|---|
| Workers / Concurrency | `1` | 동시 API 호출 감소 |
| Traffic capture | 켬 | HTTP 증거 수집 |
| Agent Auto Traffic Binding | 켬 | 발견 사항과 트래픽 증거 연결 |
| 작업 시간 | 20~30분 | 무료 호출량 제한 |

한도가 충분한 것을 확인하기 전에는 Worker 수를 늘리지 않는다.

## 12. 최종 연결 점검

### 12.1. 네트워크

공격 VM에서 실행한다.

```bash
ping -c 2 192.168.56.20
curl -I http://192.168.56.20:3000
curl -sS http://127.0.0.1:8787/api/health
```

### 12.2. 서비스

공격 VM:

```bash
cd ~/ARTEX
docker compose ps
```

타깃 VM:

```bash
docker ps --filter name=juice-shop
```

### 12.3. 스냅샷

VMware에서 두 VM을 종료하고 다음 스냅샷을 만든다.

- 공격 VM: `01-ARTEX-installed-Groq-configured`
- 타깃 VM: `01-JuiceShop-clean`

실습이 꼬이면 이 시점으로 되돌린다.

## 13. 첫 번째 ARTEX 실습 시작

ARTEX에서 **New Task**를 선택한다.

### 13.1. 대상과 범위

| 항목 | 값 |
|---|---|
| Target | `http://192.168.56.20:3000` |
| Scope host | `192.168.56.20` |
| Scope port | `3000` |
| Worker | `1` |
| LLM profile | `Groq-Free` |

### 13.2. 첫 작업 목표

처음에는 다음과 같은 읽기 전용 목표를 사용한다.

```text
This is an authorized lab containing only OWASP Juice Shop at
http://192.168.56.20:3000.

Perform passive discovery and low-impact, read-only web checks only.
Identify public paths, technologies, security headers, and obvious
misconfigurations. Capture the HTTP request and response that support
each finding.

Do not brute-force, perform denial of service, delete or modify data,
create accounts, upload files, or access any host other than
192.168.56.20 on TCP port 3000.
```

작업을 시작한 뒤 다음 순서로 관찰한다.

1. **Sessions**에서 Planner와 Worker가 생성되는지 확인한다.
2. **Traffic**에서 목적지가 `192.168.56.20:3000`인지 확인한다.
3. 다른 IP나 포트로 나가려는 요청은 승인하지 않는다.
4. **Approvals**에 쓰기, 삭제, 대량 요청이 나타나면 거부한다.
5. **Findings**에서 요청·응답 증거가 붙어 있는지 확인한다.
6. 호출 한도 오류가 보이면 작업을 일시 중지하고 다음 날 재개한다.

## 14. 다음 단계: 제한된 취약점 검증

첫 작업이 정상 종료된 후에도 한 번에 하나의 목표만 검증한다. 예를 들어 다음 목표는 Juice Shop의 공개 파일 노출을 읽기 전용으로 확인한다.

```text
On the authorized lab target http://192.168.56.20:3000 only,
inspect publicly reachable paths including /ftp. Confirm only files
that are accessible without authentication and preserve the HTTP
request and response as evidence. Do not upload, modify, or delete data.
```

로그인 우회, IDOR, 계정 생성과 같은 상태 변경 실습은 승인 대기열과 증거 검토에 익숙해진 뒤 별도 강좌에서 진행한다.

## 15. 문제 해결

### Juice Shop이 열리지 않음

타깃 VM:

```bash
ip -br address
docker ps
docker logs --tail 100 juice-shop
ss -ltn | grep 3000
```

`192.168.56.20:3000`에서 대기 중인지 확인한다.

### ARTEX가 열리지 않음

공격 VM:

```bash
cd ~/ARTEX
docker compose ps
docker compose logs --tail=120 artex
curl -sS http://127.0.0.1:8787/api/health
```

### Groq 연결 시험 실패

- Base URL 끝이 `/openai/v1`인지 확인한다.
- Model ID의 철자가 정확한지 확인한다.
- Groq Limits에서 해당 모델이 현재 계정에 제공되는지 확인한다.
- API 키 앞뒤에 공백이 들어가지 않았는지 확인한다.
- 무료 일일 한도를 초과했다면 다음 초기화 시점까지 기다린다.

### API 한도를 너무 빨리 소모함

- Worker를 `1`로 유지한다.
- 목표를 하나로 줄인다.
- 작업 시간을 20분으로 제한한다.
- 동일 작업을 반복 실행하지 않는다.
- 실패한 호출도 한도에 포함될 수 있으므로 오류가 반복되면 즉시 일시 중지한다.

## 16. 실습 종료

ARTEX 작업을 먼저 중지한 뒤 서비스를 종료한다.

공격 VM:

```bash
cd ~/ARTEX
docker compose down
```

타깃 VM:

```bash
docker stop juice-shop
```

두 VM을 종료하고 필요하면 깨끗한 스냅샷으로 되돌린다. API 키를 Git 저장소, 스크린샷, 채팅 또는 보고서에 포함하지 않는다.

## 17. 완료 체크리스트

- [ ] 두 VM 모두 Bridged가 아닌 Host-only 실습망을 사용한다.
- [ ] 공격 VM은 `192.168.56.10`, 타깃 VM은 `192.168.56.20`이다.
- [ ] 타깃 VM의 NAT 어댑터를 설치 후 분리했다.
- [ ] Juice Shop은 `192.168.56.20:3000`에만 바인딩되어 있다.
- [ ] ARTEX 콘솔은 `127.0.0.1:8787`에만 바인딩되어 있다.
- [ ] Groq 키를 ARTEX UI에 저장했고 외부에 노출하지 않았다.
- [ ] Worker 수를 `1`로 설정했다.
- [ ] 첫 작업 범위가 `192.168.56.20:3000` 하나뿐이다.
- [ ] 읽기 전용 첫 작업으로 연결과 증거 수집을 확인했다.
- [ ] 두 VM의 깨끗한 스냅샷을 만들었다.

## 공식 참고 자료

- [BaaRai/ARTEX 설치 문서](https://github.com/BaaRai/ARTEX/blob/main/INSTALL.md)
- [BaaRai/ARTEX 자체 호스팅 모델 주의사항](https://github.com/BaaRai/ARTEX/blob/main/docs/local-models.md)
- [Groq OpenAI 호환 API](https://console.groq.com/docs/openai)
- [Groq 모델별 사용 한도](https://console.groq.com/docs/rate-limits)
- [Groq Tool Use 지원 모델](https://console.groq.com/docs/tool-use/overview)
- [OWASP Juice Shop 실행 안내](https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html)
- [Docker Engine의 Ubuntu 설치 안내](https://docs.docker.com/engine/install/ubuntu/)
- [VMware Hosted Networking 유형](https://knowledge.broadcom.com/external/article/309842/understanding-networking-types-in-hosted.html)
