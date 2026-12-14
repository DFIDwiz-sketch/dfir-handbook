---
title: ARTEX
---

# ARTEX와 AI 에이전트 보안 관제 { #artex }

ARTEX는 LLM을 사용하는 자율 침투 테스트 프레임워크입니다. 이 강좌에서는 SOC 분석가의 입장에서 **작업의 범위를 확인하고, 승인 이벤트와 실제 트래픽을 연결하고, 남은 증거로 사고 보고서를 작성**합니다. 웹 요청과 로그의 기본 구조를 알면 따라갈 수 있습니다. 실습 데이터는 각 레슨 안에 있으며, 별도 설치 없이 읽고 분석할 수 있습니다.

| 레슨 | 학습 내용 | 실습 결과물 |
| --- | --- | --- |
| [1. 구조와 가드레일](architecture.md) | 에이전트, 실행 기록, 승인과 네트워크 경계 | 관제 지점 지도 |
| [2. 배포 보안과 버전 검증](deployment.md) | 포크, 이미지, CVE, 모델과 데이터 경계 | 배포 검토 기록 |
| [3. 작업과 발견 사항 검토](findings.md) | 범위, 승인, 증거와 판정 | 발견 검토 메모 |
| [4. 웹 실습 로그 조사](web-lab.md) | Juice Shop을 배경으로 한 합성 로그 분석 | UTC 타임라인 |
| [5. 자산 그래프와 외부 연동](integrations.md) | MCP·스킬·모델 변경과 운영자 통제 | 연동 감사 메모 |
| [6. 감사 데이터와 보고서 자동화](automation.md) | 저장된 감사 로그 집계와 검증 | 조사 요약표 |

첨부 가이드의 구조와 용어를 바탕으로 작성했습니다. 실습의 로그, 화면 설명, 식별자는 교육용 예시입니다. 설치 상태, API 동작, 제품 화면은 사용 중인 포크와 버전의 문서로 확인하세요.

## 위협 인텔리전스 { #threat-intelligence }

FBI는 2026년 11월 공개 경보에서 여러 산업을 겨냥한 ARTEX 악용을 보고했습니다. CERT-EU는 관할 조직에서 관찰한 유사 활동에 ARTEX가 쓰였을 가능성이 높다고 평가했습니다. 조사에서는 제품 이름을 찾는 것과 함께, 짧은 시간 안에 연결된 웹 요청, 새 자격 증명 사용, 권한 변경, 네트워크 목적지를 확인합니다. 귀속 판단에는 독립된 증거가 더 필요합니다. [FBI FLASH](https://www.ic3.gov/CSA/2026/261113.pdf) · [CERT-EU 분석](https://www.cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex) · [Cloud Security Alliance 연구](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-frameworks-in-the-wi/)
