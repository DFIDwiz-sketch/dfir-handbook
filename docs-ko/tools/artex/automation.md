# 6. 감사 데이터와 보고서 자동화 { #automation }

기존 감사 자료에서 작업 ID, 요청 ID, UTC 시각, 결정, 기록 출처를 정규화하면 여러 파일을 한꺼번에 비교할 수 있습니다. 원본 이벤트는 수정하지 않고 보존하고, 보고서에는 원본을 찾을 수 있는 식별자와 가림 처리한 요약을 남깁니다.

## 수집 범위 { #collection-scope }

| 데이터 | 조사에 쓰는 방법 |
| --- | --- |
| 작업·자산·커버리지 | 관찰한 자산과 확인하지 못한 항목을 기록 |
| 승인 큐·실시간 이벤트(SSE) | 사람의 판단과 상태 변화 시각을 기록 |
| HTTP 기록·본문 검색 | 증거의 위치 확인, 자격 증명과 민감 로그의 가림 처리 |
| egress·프록시 기록 | 허용 정책과 실제 네트워크 동작을 비교 |
| 보고서·재검증 기록 | 결론, 근거, 수정 후 새 증거를 연결 |

## 오프라인 실습 { #offline-exercise }

아래를 `audit.jsonl`로 저장합니다. 4강의 합성 사례를 집계용으로 정규화한 데이터입니다.

```json
{"task_id":"T-17","request_id":"r-01","event":"approved"}
{"task_id":"T-17","request_id":"r-01","event":"http_response"}
{"task_id":"T-17","request_id":"r-02","event":"denied"}
{"task_id":"T-17","request_id":"r-02","event":"firewall_blocked"}
```

```bash
jq -s '
  group_by([.task_id, .request_id])
  | map({
      task_id: .[0].task_id,
      request_id: .[0].request_id,
      events: (map(.event) | unique)
    })
' audit.jsonl
```

**예상 결과.** 두 묶음이 나옵니다. `r-01`에는 `approved`, `http_response`가 있고, `r-02`에는 `denied`, `firewall_blocked`가 있습니다. 이 집계는 이벤트 유형의 존재 여부를 보여 줍니다. 반복 횟수와 순서를 판단할 때는 개별 이벤트와 타임스탬프를 사용합니다.

## 보고서 작성 { #report }

조사 결론에 관찰 시간, 사용한 자료와 수집 범위, 관찰된 행동, 판단 근거, 후속 조치 담당자를 적습니다. 예시 결론은 ‘`T-17/r-02`의 범위 밖 목적지 연결 시도는 방화벽에서 차단됐다. 기록된 시간대에 해당 목적지의 연결 성공을 확인할 독립 증거는 없다’입니다.
