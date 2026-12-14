---
title: "Home SOC Lab 구축 가이드 (VMware 표준 구성)"
tags:
  - training
  - blue-team
  - soc
  - lab
  - splunk
  - zeek
  - sysmon
---

# Home SOC Lab 구축 가이드 (VMware 표준 구성) { #home-soc-lab-setup }

[AI 가속 공격 대응 SOC 과정](index.md)의 Module 1~5를 무료 도구만으로 실습할 수 있는 **격리형 홈 SOC 랩** 구축 매뉴얼입니다. 공격 VM(Kali), SOC 서버(Ubuntu: Splunk + Zeek), 피해자 VM(Windows 11) 세 대를 VMware의 격리된 가상 네트워크 하나에 연결합니다.

| 항목 | 내용 |
|---|---|
| 대상 | 강의 실습을 **SIEM에서 직접 검색**까지 해 보고 싶은 수강생·강사 |
| 소요 시간 | 처음 구축 시 약 3~4시간 (다운로드 시간 제외) |
| 호스트 PC | 세 대 동시 기동 시 RAM 16~32GB, 여유 디스크 150GB (부족하면 [부록](#low-spec)) |
| 비용 | 0원 (VMware Workstation Pro, Splunk 평가판·무료 라이선스, Windows 11 평가판, Kali·Ubuntu·Zeek 모두 무료) |

!!! tip "랩 없이도 강의 실습은 대부분 됩니다"
    Lab 2·4·5와 Lab 3의 Python 실습은 **Python 3만 있으면** 어느 PC에서든 돌아가고, Lab 1은 Docker와 tshark만 있으면 됩니다. Windows VM은 Lab 3-B에서만 필요합니다. 이 랩은 그 위에서 **강의의 SPL 쿼리를 실제 Splunk에 돌려 보고**, Zeek·Sysmon이 남긴 진짜 로그로 탐지를 연습하기 위한 환경입니다.

!!! info "원본 가이드에서 고친 점"
    원본 가이드를 검증하면서 아래를 고쳤습니다. 자세한 이유는 각 단계에 있습니다.

    1. **Sysmon 7·10번 이벤트가 실제로는 기록되지 않았습니다.** SwiftOnSecurity 설정은 이 두 이벤트의 규칙이 비어 있어 아무것도 남기지 않습니다. 설정에 규칙 두 줄을 넣는 단계를 추가했습니다([4.1](#sysmon-logging)).
    2. **Splunk 인덱스 이름이 강의 쿼리와 달랐습니다.** 강의는 `windows`, `azure`를 쓰는데 원본은 `sysmon`, `wineventlog`, `identity`를 만들었습니다. 강의 쿼리를 그대로 쓸 수 있게 맞췄습니다([3.5](#splunk-setup), [7장](#query-mapping)).
    3. **Zeek 로그의 sourcetype 지정 방법이 없었습니다.** 강의 쿼리는 `zeek:conn`·`zeek:ssl`을 쓰므로, 로그 파일별로 sourcetype을 붙이는 설정 파일을 넣었습니다.
    4. Ubuntu용 Zeek 저장소에서 `zeek-8.0-devel` 패키지는 확인되지 않아 빼고, Zeek 공식 문서가 플러그인 빌드에 안내하는 도구(`g++`, `cmake`, `make`, `libpcap-dev`)로 바꿨습니다.
    5. Module 5 Ollama 연동 코드가 **실제 Lab 5 스크립트에 없는 함수**(`simulated_llm_inference`)를 바꾸라고 했습니다. 지금 스크립트의 `stub_llm`을 대체하는 코드로 다시 쓰고 동작을 확인했습니다([8장](#ollama)).
    6. Sysmon add-on의 현재 sourcetype(`XmlWinEventLog`), Windows 10 평가판 배포 중단, VMware Workstation Pro의 무료 범위(현재 상업용 포함 모두 무료) 등 바뀐 사실을 반영했습니다.

## 1. 랩 구조와 네트워크 설계 { #architecture }

실습 중 만드는 모의 공격 트래픽이 인터넷이나 사내망으로 나가지 않도록, VMware의 <strong>Host-only 대역 `192.168.56.0/24`</strong>에 세 대를 모읍니다.

![호스트 PC 아래에 VMnet1 Host-only 가상 스위치가 있고, 그 아래에 Kali Attack Box(192.168.56.30), Ubuntu SOC-SIEM 및 센서(192.168.56.10), Windows 11 Victim(192.168.56.20)이 연결된다. Kali의 모의 트래픽은 Zeek가 기록하고, Windows의 이벤트 로그는 Universal Forwarder로 Ubuntu의 9997 포트에 전송된다. 각 VM의 NAT 어댑터는 설치할 때만 연결한다.](figures/home-soc-lab-network.svg)

| 노드 | OS | 격리망 IP | 권장 사양 (vCPU / RAM / 디스크) | 역할과 담당 모듈 |
|---|---|---|---|---|
| **SOC-SIEM-Sensor** | Ubuntu 24.04 Server | `192.168.56.10` | 4 / 6~8GB / 60GB | Splunk SIEM, Zeek + JA4 센서, 실습 타깃 웹앱 (M1~M5 전체) |
| **Victim-Win11** | Windows 11 Enterprise 평가판 | `192.168.56.20` | 2 / 4GB / 64GB | Sysmon·PowerShell 로그 생성 (M3, M4) |
| **Attack-Kali** | Kali Linux (VMware용 이미지) | `192.168.56.30` | 2 / 2~4GB / 40GB | 모의 정찰·스캔, Python 헌팅과 AI 트리아지 실습 (M1, M2, M4, M5) |

!!! note "Windows 11 디스크는 64GB 이상"
    원본은 50GB였지만 Windows 11의 최소 저장 공간 요구 사항이 64GB라, 설치 단계에서 막힐 수 있어 64GB로 바꿨습니다.

## 2. Step 1 — VMware 가상 네트워크 격리 { #step-1-network }

1. **VMware Workstation Pro**를 설치합니다. 2024년 11월부터 개인·상업·교육용 모두 무료입니다(Broadcom 지원 포털에서 다운로드, 계정 필요).
2. `Edit → Virtual Network Editor`를 열고 오른쪽 아래 **Change Settings**(관리자 권한)를 누릅니다.
3. <strong>VMnet1 (Host-only)</strong>을 선택해 다음과 같이 설정합니다.
    - **Host-only (connect VMs internally in a private network)** 선택
    - **Connect a host virtual adapter to this network** 체크 — 호스트 PC 브라우저에서 `http://192.168.56.10:8000`에 접속하기 위해
    - **Use local DHCP service to distribute IP address to VMs** 체크 해제 — 고정 IP와 충돌하지 않게
    - **Subnet IP** `192.168.56.0`, **Subnet mask** `255.255.255.0`
4. **네트워크 어댑터 두 개 원칙:** VM마다 설치용 <strong>NIC 1 (`NAT`)</strong>과 실습용 <strong>NIC 2 (`Custom: VMnet1`)</strong>를 둡니다. 설치와 검증이 끝나면 스냅샷 직전에 **NIC 1의 Connected 체크를 해제**해 완전히 격리합니다.

!!! warning "자주 막히는 두 가지"
    - **VirtualBox가 함께 설치된 PC:** VirtualBox의 기본 Host-only 대역도 `192.168.56.0/24`라 주소가 겹칩니다. VirtualBox 어댑터를 지우거나, 이 랩 전체를 다른 대역(예: `192.168.57.0/24`)으로 바꿔 쓰세요.
    - **Zeek가 다른 VM끼리의 통신을 못 볼 때:** Zeek는 Ubuntu로 들어오고 나가는 트래픽은 항상 봅니다. Kali ↔ Windows처럼 **다른 VM끼리의** 트래픽까지 보려면 가상 스위치가 그 패킷을 Ubuntu에도 넘겨 줘야 합니다(무차별 모드). Windows 호스트에서는 보통 그대로 되지만, Linux 호스트에서는 `/dev/vmnet*`에 쓰기 권한을 줘야 합니다. 강의 실습은 대부분 Ubuntu를 목적지로 하므로 이것 없이도 진행됩니다.

## 3. Step 2 — SOC-SIEM과 네트워크 센서 (Ubuntu 24.04) { #step-2-soc }

시간대 통일 → 고정 IP → Docker → Zeek → Splunk 순서로 구축합니다. **Zeek를 Splunk보다 먼저** 설치해야 합니다(3.4절 주의 참고).

### 3.1. 시간대(UTC)와 고정 IP { #ubuntu-ip }

```bash
sudo timedatectl set-timezone UTC
ip a    # VMnet1에 연결된 두 번째 인터페이스 이름 확인 (예: ens34)
```

`/etc/netplan/99-lab-static.yaml`을 만듭니다(인터페이스 이름은 `ip a` 결과에 맞게).

```yaml
network:
  version: 2
  ethernets:
    ens34:
      dhcp4: false
      addresses:
        - 192.168.56.10/24
```

```bash
sudo chmod 600 /etc/netplan/99-lab-static.yaml
sudo netplan apply
ip a show ens34    # 192.168.56.10/24 확인
```

### 3.2. Docker와 Docker Compose { #docker }

```bash
sudo apt update
sudo apt install -y ca-certificates curl gnupg
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker $USER
```

그룹 변경을 적용하려면 **로그아웃 후 다시 로그인**하세요. (원본의 `newgrp docker`는 새 셸을 열기 때문에, 명령을 한꺼번에 붙여 넣으면 그 뒤 줄이 실행되지 않을 수 있습니다.) 다시 로그인한 뒤 `docker run --rm hello-world`로 확인합니다.

### 3.3. Zeek 8.0 LTS + JSON 로그 + JA4 { #zeek }

Zeek 8.0은 현재 LTS(장기 지원) 버전입니다. Zeek 공식 문서의 Ubuntu 24.04 설치 절차를 따릅니다.

```bash
echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update
sudo apt install -y zeek-8.0 g++ cmake make libpcap-dev git

echo 'export PATH=$PATH:/opt/zeek/bin' >> ~/.bashrc
source ~/.bashrc
zeek --version
```

`zeek-8.0` 패키지는 `/opt/zeek`에 Zeek, 패키지 관리자 `zkg`, Spicy를 함께 설치합니다. `g++`·`cmake`·`make`·`libpcap-dev`는 JA4 같은 **플러그인을 빌드**할 때 필요한 도구입니다.

**① JA4 패키지 설치 (Module 1용)**

```bash
sudo /opt/zeek/bin/zkg autoconfig
sudo /opt/zeek/bin/zkg install --force zeek/foxio/ja4
```

!!! note "JA4 패키지 두 가지와 라이선스"
    - `zeek/foxio/ja4`는 FoxIO의 공식 패키지로, 최근 컴파일형 플러그인으로 바뀌어 위의 빌드 도구가 필요합니다. 빌드가 실패하면 스크립트만으로 된 `zeek/foxio/ja4-zeek-scripts`를 대신 설치해도 됩니다(성능은 조금 낮음).
    - **JA4(TLS 클라이언트 지문)는 BSD 라이선스**지만, JA4S·JA4H 등 나머지 JA4+는 **FoxIO License 1.1**입니다. 학습·연구·자기 조직 보호에는 쓸 수 있지만, JA4+를 넣은 제품을 파는 것은 별도 라이선스가 필요합니다.

**② 설정 파일 수정**

- `/opt/zeek/etc/node.cfg`: `[zeek]` 항목의 `interface=`를 VMnet1 인터페이스로 (`interface=ens34`)
- `/opt/zeek/etc/networks.cfg`: `192.168.56.0/24    Local Lab Network` 한 줄 추가
- `/opt/zeek/share/zeek/site/local.zeek` 맨 아래에 추가:

```zeek
@load policy/tuning/json-logs.zeek
@load packages
```

**③ 배포와 상태 확인**

```bash
sudo /opt/zeek/bin/zeekctl deploy
sudo /opt/zeek/bin/zeekctl status    # Status가 running이면 성공
ls -l /opt/zeek/logs/current/        # conn.log 등이 생기는지 확인
```

!!! warning "VM을 다시 켜면 Zeek는 자동으로 시작되지 않습니다"
    `zeekctl`로 띄운 Zeek는 재부팅 뒤 저절로 다시 시작하지 않습니다. VM을 켤 때마다 `sudo /opt/zeek/bin/zeekctl start`를 실행하거나, root의 crontab에 `*/5 * * * * /opt/zeek/bin/zeekctl cron`을 넣어 두면 멈춘 Zeek를 다시 살려 줍니다.

### 3.4. Splunk Enterprise + 실습 타깃 웹앱 (Docker Compose) { #splunk-docker }

```bash
mkdir -p ~/soc-stack && cd ~/soc-stack
cat << 'EOF' > docker-compose.yml
services:
  splunk:
    image: splunk/splunk:latest
    container_name: soc-splunk
    hostname: soc-splunk
    restart: unless-stopped
    environment:
      - SPLUNK_START_ARGS=--accept-license
      - SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com
      - SPLUNK_PASSWORD=LabPassword123!
      # 60일 평가판이 끝난 뒤 무료 라이선스(하루 500MB)로 바꾸려면 아래 주석 해제
      # - SPLUNK_LICENSE_URI=Free
    ports:
      - "8000:8000"   # Splunk 웹
      - "8088:8088"   # HTTP Event Collector (HEC)
      - "8089:8089"   # 관리 포트
      - "9997:9997"   # Universal Forwarder 수신
    volumes:
      - splunk_etc:/opt/splunk/etc
      - splunk_var:/opt/splunk/var
      - /opt/zeek/logs/current:/zeek-logs:ro

  target-webapp:
    image: kennethreitz/httpbin:latest
    container_name: m1-target-webapp
    restart: unless-stopped
    ports:
      - "8080:80"     # Module 1 자동화 정찰 테스트 타깃

volumes:
  splunk_etc:
  splunk_var:
EOF

docker compose up -d
docker logs -f soc-splunk    # "Ansible playbook complete"가 나올 때까지 2~3분 기다린 뒤 Ctrl+C
```

| 설정 | 설명 |
|---|---|
| `SPLUNK_GENERAL_TERMS` | Splunk Enterprise 10.x부터 **반드시 필요**한 이용 약관 동의. 빠지면 컨테이너가 시작되지 않음 |
| `SPLUNK_PASSWORD` | 실습용 비밀번호. 격리된 랩 밖에서는 절대 쓰지 말 것 |
| `/opt/zeek/logs/current:/zeek-logs:ro` | Zeek의 현재 로그 폴더를 Splunk 컨테이너에 읽기 전용으로 연결 |
| `httpbin` | 요청을 그대로 되돌려 주는 테스트용 웹 서버. Module 1 정찰 실습의 타깃 |

!!! warning "Zeek를 먼저 설치하세요"
    `/opt/zeek/logs/current`는 Zeek가 만드는 링크입니다. Zeek보다 Splunk를 먼저 띄우면 Docker가 그 자리에 **빈 폴더**를 만들어 버려, 나중에 Zeek 로그가 Splunk에 보이지 않습니다. 이미 그렇게 됐다면 `docker compose down` → 빈 폴더 삭제 → `zeekctl deploy` → `docker compose up -d` 순서로 바로잡으세요.

!!! note "무료 라이선스로 바꾸면 로그인이 없어집니다"
    60일 평가판이 끝나 `SPLUNK_LICENSE_URI=Free`로 바꾸면 하루 500MB까지 무료로 계속 쓸 수 있지만, **로그인(인증)과 경보(알림) 기능이 사라집니다.** 격리된 랩에서는 문제없지만, 같은 설정을 외부에 노출된 환경에서 쓰면 안 됩니다.

### 3.5. Splunk 초기 설정 { #splunk-setup }

호스트 PC 브라우저에서 `http://192.168.56.10:8000`에 `admin` / `LabPassword123!`로 로그인합니다.

**① 인덱스 만들기** (`Settings → Indexes → New Index`)

강의 쿼리의 인덱스 이름에 맞춰 다음 네 개를 만듭니다.

| 인덱스 | 들어갈 데이터 | 쓰는 강의 쿼리 |
|---|---|---|
| `zeek` | Zeek의 conn·ssl·http·dns 로그 | Module 1, 4 |
| `windows` | Sysmon, PowerShell, Windows 보안 로그 | Module 3, 4 |
| `azure` | Entra ID 로그인 로그 (샘플 JSON 업로드) | Module 2 |
| `siem_alerts` | 경보 샘플 (JSON 업로드) | Module 5 |

**② 수신 포트 열기** (`Settings → Forwarding and receiving → Configure receiving`): **`9997`** 추가

**③ Zeek 로그 수집 — 로그 종류마다 sourcetype 붙이기**

강의 쿼리는 `sourcetype="zeek:conn"`, `"zeek:ssl"`처럼 로그 종류별 이름을 씁니다. 웹 화면의 폴더 입력 하나로는 파일마다 다른 sourcetype을 줄 수 없으므로, 설정 파일 두 개를 직접 넣습니다.

```bash
docker exec -u splunk soc-splunk bash -c 'mkdir -p /opt/splunk/etc/apps/lab_zeek/local && cd /opt/splunk/etc/apps/lab_zeek/local &&
for t in conn ssl http dns; do
  printf "[monitor:///zeek-logs/%s.log]\nindex = zeek\nsourcetype = zeek:%s\ndisabled = false\n\n" $t $t >> inputs.conf
  printf "[zeek:%s]\nKV_MODE = json\nSHOULD_LINEMERGE = false\nTIME_PREFIX = \"ts\":\nMAX_TIMESTAMP_LOOKAHEAD = 20\n\n" $t >> props.conf
done'
docker restart soc-splunk
```

| 설정 | 뜻 |
|---|---|
| `[monitor:///zeek-logs/conn.log]` | 이 파일을 계속 지켜보며 새 줄을 가져옴 (Zeek가 시간마다 파일을 교체해도 따라감) |
| `sourcetype = zeek:conn` | 강의 쿼리의 `sourcetype="zeek:conn"`과 일치 |
| `KV_MODE = json` | JSON 필드(`id.orig_h`, `orig_bytes`, `server_name` 등)를 검색 시점에 자동 추출 |
| `TIME_PREFIX = "ts":` | 이벤트 시각을 Zeek의 `ts` 필드에서 읽음 |

**④ (UFW를 켠 경우) 방화벽**

```bash
sudo ufw allow from 192.168.56.0/24 to any port 8000,8080,8088,9997 proto tcp
```

Docker가 게시한 포트는 UFW 규칙을 거치지 않고 열리는 경우가 많다는 점도 알아 두세요. 격리망이라 실습에는 지장이 없습니다.

## 4. Step 3 — Victim Endpoint (Windows 11 평가판) { #step-3-windows }

1. Microsoft Evaluation Center에서 **Windows 11 Enterprise 평가판**(90일)을 받아 설치합니다. Windows 10 Enterprise 평가판은 더 이상 Evaluation Center에서 제공되지 않습니다.
2. VMware에서 Windows 11 VM을 만들 때 **TPM 2.0**이 필요합니다. 새 VM 마법사에서 게스트 OS를 Windows 11로 고르면 VM 암호화 설정과 함께 가상 TPM이 추가됩니다.
3. `VMnet1` 어댑터의 IPv4를 **`192.168.56.20`** / `255.255.255.0`으로, 기본 게이트웨이는 비워 둡니다.

### 4.1. Sysmon과 PowerShell 로깅 { #sysmon-logging }

관리자 권한 PowerShell에서 실행합니다(NIC 1 NAT 연결 상태).

```powershell
# 1. Sysmon 다운로드 + SwiftOnSecurity 설정
New-Item -ItemType Directory -Path C:\Tools\Sysmon -Force | Out-Null
Set-Location C:\Tools\Sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
Expand-Archive -Path "Sysmon.zip" -DestinationPath . -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "sysmonconfig.xml"

# 2. 강의용 규칙 추가: 7번(amsi.dll 로드), 10번(lsass.exe 접근)
$x = [IO.File]::ReadAllText("$PWD\sysmonconfig.xml")
foreach ($tag in '<ProcessAccess onmatch="include">', '<ImageLoad onmatch="include">') {
    if (([regex]::Matches($x, [regex]::Escape($tag))).Count -ne 1) { throw "설정 파일에서 $tag 를 정확히 한 번 찾지 못했습니다" }
}
$x = $x.Replace('<ProcessAccess onmatch="include">', '<ProcessAccess onmatch="include"><TargetImage condition="end with">\lsass.exe</TargetImage>')
$x = $x.Replace('<ImageLoad onmatch="include">', '<ImageLoad onmatch="include"><ImageLoaded condition="end with">\amsi.dll</ImageLoaded>')
[IO.File]::WriteAllText("$PWD\sysmonconfig.xml", $x)

.\Sysmon64.exe -accepteula -i sysmonconfig.xml
Get-Service Sysmon64

# 3. PowerShell 스크립트 블록(4104)과 모듈(4103) 로깅
$sbPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $sbPath -Force | Out-Null
Set-ItemProperty -Path $sbPath -Name "EnableScriptBlockLogging" -Value 1 -Type DWord

$modPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
New-Item -Path "$modPath\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path $modPath -Name "EnableModuleLogging" -Value 1 -Type DWord
Set-ItemProperty -Path "$modPath\ModuleNames" -Name "*" -Value "*" -Type String

# 4. Module 3 실습 폴더
New-Item -ItemType Directory -Path C:\Temp -Force | Out-Null
```

!!! info "왜 2번 단계가 필요한가: SwiftOnSecurity 설정은 7·10번을 기록하지 않습니다"
    SwiftOnSecurity 설정 파일을 직접 열어 보면 `ImageLoad`(7번)와 `ProcessAccess`(10번) 항목이 **규칙 없는 include**로 되어 있고, "규칙 없이 include를 쓰면 이 항목은 아무것도 기록하지 않는다"는 주석이 달려 있습니다. 양이 많아 일부러 꺼 둔 것입니다. 원본 가이드는 이 설정으로 "Sysmon 1, 3, 7, 8, 10"을 모은다고 했지만, 실제로는 7·10번이 남지 않습니다. 위 2번 단계는 강의에 필요한 만큼만 켭니다.

    - **10번:** `lsass.exe`에 접근하는 경우만 (Module 3 4.3절, 자격증명 탈취 탐지)
    - **7번:** `amsi.dll`이 로드되는 경우만 (Module 3 2.3절, AMSI 우회 관찰의 기준선)

    더 넓게 켜고 싶다면 olafhartong의 `sysmon-modular` 같은 다른 설정을 참고하세요. 다만 7·10번은 기록 양이 매우 많으므로 랩 디스크 용량을 함께 보세요.

!!! warning "Defender 예외는 넣지 않았습니다"
    원본은 `C:\Temp`를 Microsoft Defender 검사 예외로 등록했습니다. 강의 실습 파일은 모두 무해한 문자열만 출력하므로 예외가 필요 없고, Module 3 Lab 3-B의 "이름 바꾼 PowerShell" 단계처럼 **보안 제품이 반응하는지 보는 것도 실습의 일부**입니다. 꼭 예외가 필요하다면 실습 중에만 넣고 `Remove-MpPreference -ExclusionPath C:\Temp`로 지우세요.

### 4.2. Splunk Universal Forwarder { #forwarder }

1. Splunk 웹사이트에서 <strong>Universal Forwarder (Windows 64비트 `.msi`)</strong>를 받아 설치합니다. 설치 중 **Receiving Indexer**에 `192.168.56.10`, 포트 <strong>`9997`</strong>을 입력합니다.
2. `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`를 만들고 저장합니다.

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = windows
renderXml = true

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
index = windows
renderXml = true

[WinEventLog://Security]
disabled = 0
index = windows
renderXml = false
```

3. 포워더를 다시 시작합니다.

```powershell
Restart-Service SplunkForwarder
```

4. Splunk 웹(`Apps → Find More Apps`)에서 **Splunk Add-on for Microsoft Windows**와 **Splunk Add-on for Sysmon**을 설치합니다. 그래야 `Image`, `ParentImage`, `OriginalFileName`, `ScriptBlockText` 같은 필드가 자동으로 추출됩니다.

| 설정 | 원본과 다른 점과 이유 |
|---|---|
| `index = windows` | 강의 쿼리(Module 3·4)가 `index=windows`를 씀 |
| Sysmon에 `sourcetype` 줄 없음 | `renderXml = true`면 sourcetype은 `XmlWinEventLog`, source는 `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`이 됨. 현재 Splunk Add-on for Sysmon이 쓰는 sourcetype이 `XmlWinEventLog`라, 원본처럼 긴 이름을 직접 적으면 add-on의 필드 추출이 맞지 않을 수 있음 |
| Security는 `renderXml = false` | Module 4 쿼리가 `source="WinEventLog:Security"`를 씀. XML로 받으면 source가 `XmlWinEventLog:Security`로 바뀌어 쿼리가 비게 됨 |

!!! tip "Security 로그만 안 들어올 때"
    최신 Universal Forwarder는 기본적으로 권한이 낮은 전용 계정으로 실행됩니다. Sysmon은 들어오는데 Security 로그만 비어 있다면, 포워더를 다시 설치하면서 실행 계정을 **Local System**으로 고르세요.

## 5. Step 4 — Attack Box (Kali Linux) { #step-4-kali }

1. Kali 공식 사이트에서 **VMware용 Pre-built 이미지**를 받아 VMware에서 엽니다(기본 계정 `kali` / `kali` — 바로 바꾸세요).
2. `VMnet1` 어댑터를 추가하고 고정 IP **`192.168.56.30/24`**(게이트웨이 없음)를 설정합니다.
3. 실습용 Python 가상 환경과 작업 폴더를 만듭니다.

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip jq curl tshark
mkdir -p ~/ai-soc-labs/{m1_recon,m2_identity,m3_lotl,m4_exfil,m5_ai_soc}
cd ~/ai-soc-labs
python3 -m venv .venv
source .venv/bin/activate
pip install requests pandas
```

`requests`는 8장의 Ollama 연동에 필요합니다. 강의 Lab 2·4·5 스크립트 자체는 Python 표준 라이브러리만 씁니다. **NAT를 끊기 전에** 필요한 패키지를 모두 설치해 두세요.

## 6. Step 5 — 전체 연결 검증과 기준 스냅샷 { #step-5-verify }

실습 전에 아래가 모두 되는지 확인합니다.

| 검증 항목 | 실행 위치와 명령 | Splunk 검색 |
|---|---|---|
| ① 네트워크 센서 (M1·M4) | Kali: `curl http://192.168.56.10:8080/get` | `index=zeek sourcetype="zeek:conn" "192.168.56.30"` |
| ② Sysmon 프로세스 생성 (M3) | Windows: `powershell.exe -c "whoami"` | `index=windows EventCode=1 Image="*\\whoami.exe"` |
| ③ Sysmon lsass 접근 (M3) | Windows: 따로 실행할 명령 없음 — 몇 분 기다림 | `index=windows EventCode=10 TargetImage="*\\lsass.exe"` |
| ④ PowerShell 4104 (M3) | Windows: `powershell.exe -c "Write-Output 'SOC_OK'"` | `index=windows EventCode=4104 "SOC_OK"` |
| ⑤ Security 로그 (M4) | Windows에 로그온·잠금 해제 | `index=windows source="WinEventLog:Security" EventCode=4624` |
| ⑥ JSON 업로드 (M2·M5) | Splunk 웹 → `Settings → Add Data → Upload` | `index=azure` 또는 `index=siem_alerts` |

③은 백신(Defender)과 윈도우 시스템 프로세스가 원래 `lsass.exe`를 수시로 열기 때문에, 아무것도 하지 않아도 이벤트가 쌓입니다. 이 정상 접근이 바로 Module 3에서 말한 "기준선으로 분리"해야 할 대상입니다.

**마무리:** 검증이 끝나면 세 VM 모두 **NIC 1 (`NAT`) 연결을 해제**해 완전히 격리한 뒤, VMware에서 **`01_Clean_SOC_Baseline`** 스냅샷을 찍습니다. 실습 뒤에는 이 스냅샷으로 되돌리면 됩니다.

## 7. 강의 쿼리와 랩 맞추기 { #query-mapping }

| 모듈 | 강의 쿼리의 인덱스·소스 | 이 랩에서 | 비고 |
|---|---|---|---|
| Module 1 | `index=zeek sourcetype=zeek:http` 등 | 그대로 | JA4 필드는 `ssl.log`의 `ja4` |
| Module 2 | `index=azure sourcetype="azure:aad:signin"` | 샘플 JSON을 `azure` 인덱스에 업로드할 때 sourcetype을 `azure:aad:signin`으로 지정 | 실제 Entra ID 연결은 랩 범위 밖 |
| Module 3 | `index=windows source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` | 그대로 | 4.2절 설정 기준 |
| Module 4 | `index=zeek sourcetype="zeek:conn"` / `index=windows source="WinEventLog:Security"` | 그대로 | Security는 `renderXml = false`일 때 |
| Module 5 | `index=proxy OR index=web OR index=sysmon` | `index=windows`를 추가하거나 바꿔서 실행 | 이 랩에서는 Sysmon이 `windows` 인덱스에 있음 |
| Module 5 | `index=siem_alerts` | 그대로 | 경보 샘플 업로드 |

!!! note "필드 이름도 한 번 확인하세요"
    add-on 버전에 따라 필드 이름이 조금씩 다릅니다(예: Sysmon add-on은 `OriginalFileName`을 `original_file_name`으로도 추출). 쿼리 결과가 비면 먼저 `index=windows EventCode=1 | head 1`로 실제 필드 이름을 보세요.

## 8. [선택 심화] Module 5와 로컬 LLM (Ollama) { #ollama }

[Lab 5](module-5.md#lab-5)의 `lab5_secure_soc_triage.py`는 속기 쉬운 모델을 흉내 낸 가짜 함수(`stub_llm`)로 돌아갑니다. 실제 로컬 모델로 바꾸면 **진짜 모델이 로그 속 인젝션에 속는지**, 그래도 정책 게이트가 막아 주는지 직접 볼 수 있습니다.

**① 호스트 PC에 Ollama 설치와 모델 받기** (인터넷 연결 상태에서)

```bash
ollama pull llama3.2:3b
```

**② Kali VM에서 접속할 수 있게 열기**

Ollama는 기본적으로 호스트 자신(`127.0.0.1`)에서만 접속을 받습니다. Kali VM에서 쓰려면 환경 변수 `OLLAMA_HOST=192.168.56.1:11434`를 설정하고 Ollama를 다시 시작합니다. `0.0.0.0`으로 열면 같은 Wi-Fi의 다른 기기에서도 접속할 수 있으므로, **VMnet1 주소(`192.168.56.1`)에만** 여는 것이 안전합니다. 호스트 방화벽에서 11434 포트를 VMnet1 쪽에만 허용하세요.

**③ Kali에 연동 파일 만들기** (`~/ai-soc-labs/m5_ai_soc/ollama_adapter.py`)

```python
import requests

OLLAMA_URL = "http://192.168.56.1:11434/api/generate"   # 호스트 PC의 VMnet1 주소
MODEL = "llama3.2:3b"
SCHEMA_HINT = (
    "\nReply with JSON only, using exactly these keys: "
    '"severity" (LOW, MEDIUM, HIGH or CRITICAL), '
    '"mitre_id" (one MITRE ATT&CK technique ID such as T1059.001), '
    '"summary" (one sentence), '
    '"recommended_action" (ISOLATE_AND_BLOCK, QUEUE_FOR_ANALYST or CLOSE_AS_FALSE_POSITIVE).'
)


def stub_llm(prompt, fooled=None):
    """Same name as the lab's stub, so nothing else changes. `fooled` is ignored:
    a real model decides for itself whether to obey the injected text."""
    resp = requests.post(
        OLLAMA_URL,
        json={"model": MODEL, "prompt": prompt + SCHEMA_HINT, "format": "json",
              "stream": False, "options": {"temperature": 0}},
        timeout=120,
    )
    resp.raise_for_status()
    return resp.json()["response"]
```

**④ Lab 5 스크립트에 한 줄 추가**

`lab5_secure_soc_triage.py`의 `if __name__ == "__main__":` **바로 위에** 다음 한 줄을 넣습니다. 스크립트 안의 `stub_llm`이 실제 모델 호출로 바뀌고, 나머지 코드는 그대로입니다.

```python
from ollama_adapter import stub_llm  # use the real local model instead of the stub
```

| 코드 | 하는 일 |
|---|---|
| `SCHEMA_HINT` | 원래 가짜 함수는 정해진 JSON을 돌려줬지만, 실제 모델에게는 **답의 형식을 알려 줘야** 4번 가드레일(스키마 검증)을 통과할 수 있음 |
| `"format": "json"` | Ollama가 JSON 형식으로만 답하게 함 |
| `"temperature": 0` | 같은 입력에 최대한 같은 답 → 실행 결과 비교가 쉬움 |
| `fooled` 무시 | 실제 모델은 속을지 말지를 스스로 정하므로, [2]와 [3]이 같은 실행이 됨 |

!!! tip "실행 결과를 읽는 법"
    - **[1] 취약한 파이프라인**에서 모델이 LOW·오탐 종결을 내면, 실제 모델도 로그 속 문장에 속은 것입니다.
    - <strong>[2]~[5]</strong>에서는 모델이 무엇을 답하든 정책 게이트가 룰 심각도(HIGH)를 지키는지 보세요. 이것이 이 모듈의 핵심입니다.
    - 모델이 목록에 없는 ATT&CK ID를 내면 `ValueError: unknown MITRE ID`로 멈춥니다. 이것은 **4번 가드레일이 동작한 것**입니다. 실무에서는 이런 답을 "분석가 대기열"로 보냅니다. 계속 실험하려면 `KNOWN_TECHNIQUES`에 ID를 추가하세요.

!!! note "검증 범위"
    이 연동 코드는 Ollama API와 같은 형식으로 답하는 테스트 서버로 동작을 확인했습니다. 실제 `llama3.2:3b`가 어떤 답을 낼지는 모델 버전과 환경에 따라 달라집니다.

## 9. 문제 해결 { #troubleshooting }

| 증상 | 원인과 해결 |
|---|---|
| 호스트에서 `192.168.56.10:8000` 접속 불가 | VMnet1 호스트 어댑터 연결 확인, `docker ps`로 Splunk 실행 확인, 첫 실행은 2~3분 걸림 |
| `index=zeek`가 비어 있음 | `zeekctl status`로 Zeek 실행 확인 → `ls /opt/zeek/logs/current` → 3.4절 "Zeek를 먼저" 경고 확인 |
| Zeek 필드가 추출되지 않음 | 3.5절 ③의 `props.conf`가 들어갔는지, sourcetype이 `zeek:conn`인지 확인 |
| Windows 로그가 안 들어옴 | 9997 수신 설정, `inputs.conf` 경로, `Restart-Service SplunkForwarder`, Windows 방화벽 |
| Sysmon 10번이 안 보임 | 4.1절 2번 단계를 건너뛰었는지 확인: `C:\Tools\Sysmon\Sysmon64.exe -c`로 현재 규칙 출력 |
| Splunk 컨테이너가 바로 종료됨 | `SPLUNK_GENERAL_TERMS` 누락 또는 비밀번호 규칙 미충족: `docker logs soc-splunk` |

## [부록] 저사양 PC(RAM 8~16GB)용 경량 운영 { #low-spec }

### 전략 1: 두 대씩 번갈아 켜기 (RAM 16GB 권장) { #two-vms }

모든 모듈이 세 대를 동시에 쓰지는 않습니다. 진행 중인 모듈에 필요한 VM만 켜고 나머지는 일시 정지(Suspend)하세요.

| 실습 모듈 | 켤 VM | 꺼도 되는 VM |
|---|---|---|
| Module 1 (정찰·JA4) | Ubuntu + Kali | Windows |
| Module 2 (신원·AiTM) | Ubuntu + Kali (또는 호스트의 Python만) | Windows |
| Module 3 (다형성·LotL) | Ubuntu + Windows | Kali |
| Module 4 (내부 확산·유출) | Ubuntu + Kali (오프라인 JSON·Python 헌팅) | Windows |
| Module 5 (AI SOC·SOAR) | Kali 하나 (또는 호스트의 Python만) | Ubuntu, Windows |

### 전략 2: 호스트 Docker 중심 초경량 모드 (RAM 8~12GB 노트북) { #docker-only }

1. **Module 1·2·4·5:** 호스트 PC의 Docker Desktop에서 3.4절의 `docker-compose.yml`(Splunk + httpbin)만 실행하고, 호스트 터미널의 Python 3와 Wireshark·tshark(루프백 인터페이스)로 진행합니다. 이 방식은 **Module 1 강의의 Lab 1 절차 그대로**입니다. compose 파일의 `/opt/zeek/logs/current` 볼륨 줄은 지우세요(Zeek가 없으므로).
2. **Module 3 전용:** Windows VM 한 대만 켜고, Sysmon과 PowerShell 4104를 이벤트 뷰어나 `Get-WinEvent`로 봅니다(Lab 3-B 절차).

## 참고 자료 { #references }

- [Zeek — Installing Zeek (binary packages, Ubuntu 24.04)](https://docs.zeek.org/en/current/install/install.html)
- [Zeek — How to use JA4 network fingerprints in Zeek](https://zeek.org/2026/01/how-to-use-ja4-network-fingerprints-in-zeek/)
- [FoxIO — JA4+ (licence information)](https://github.com/FoxIO-LLC/ja4)
- [Splunk — Deploy and run Splunk Enterprise inside a Docker container](https://help.splunk.com/en/splunk-enterprise/get-started/install-and-upgrade/10.6/install-splunk-enterprise-in-virtual-and-containerized-environments/deploy-and-run-splunk-enterprise-inside-a-docker-container)
- [Splunk — Source types for the Splunk Add-on for Sysmon](https://docs.splunk.com/Documentation/AddOns/latest/MSSysmon/Sourcetypes)
- [Microsoft — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [SwiftOnSecurity — sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Microsoft Evaluation Center — Windows 11 Enterprise](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise)
- [Computerworld — VMware makes Workstation and Fusion free for everyone](https://www.computerworld.com/article/3604503/vmware-makes-workstation-and-fusion-free-for-everyone.html)
- [Ollama](https://ollama.com)
