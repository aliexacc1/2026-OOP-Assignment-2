# PII Lifecycle & Masking System

이 프로젝트는 객체지향 프로그래밍 원칙을 활용하여 개인정보 보호법 등 데이터 보호 규정을 준수할 수 있도록 설계된 개인식별정보 생명주기 및 마스킹 시스템입니다. 단순한 정책을 넘어 시스템 구조 자체가 데이터 보호를 강제하는 아키텍처를 구현하는 것을 목표로 합니다.

## 주요 기능

- **기본적 마스킹 적용**: 원본 데이터에 접근 시 등록된 마스킹 규칙에 따라 자동으로 마스킹된 값만 반환됩니다. 명시적인 권한 승인 없이는 평문이 노출되지 않습니다.
- **데이터 생명주기 관리**: 데이터는 지정된 보존 기간을 가집니다. 보존 기간이 만료된 데이터는 예외를 발생시키며 접근이 전면 차단됩니다.
- **감사 가능한 원본 접근**: 감사 목적 등으로 불가피하게 원본 데이터에 접근해야 할 경우, 통제된 세션을 통해서만 접근할 수 있으며 접근자의 신원과 사유가 시스템 로그에 기록됩니다.
- **마스킹 전략 확장성**: 전략 패턴을 적용하여 핵심 코드 수정 없이 새로운 마스킹 알고리즘을 손쉽게 추가할 수 있습니다.

## 시스템 아키텍처

시스템은 5개의 독립적인 역할을 수행하는 모듈로 구성되어 있습니다.

- **Common**: 공통 열거형, 사용자 정의 예외, 시스템 전반의 감사 로깅 믹스인을 제공합니다.
- **Data Container**: 데이터 구조화 및 접근 제어를 담당하는 핵심 저장소입니다.
- **Masking Policy**: 이름, 전화번호, 이메일 등 다양한 마스킹 전략을 캡슐화한 모듈입니다.
- **Lifecycle**: 데이터의 수집일과 보존 기간을 바탕으로 만료 여부를 검증합니다.
- **Context Access**: 컨텍스트 매니저를 통해 원본 데이터에 대한 안전하고 기록이 남는 접근을 보장합니다.

### 아키텍처 다이어그램

```mermaid
flowchart BT
 subgraph ContextAccess["Context Access"]
        UnmaskedSession["UnmaskedSession"]
  end
 subgraph DataContainer["Data Container"]
        SecureUserProfile["SecureUserProfile"]
        PIIField["PIIField"]
  end
 subgraph Lifecycle["Lifecycle"]
        DataLifecycle["DataLifecycle"]
  end
 subgraph MaskingPolicy["Masking Policy"]
        MaskingRule{{"MaskingRule (ABC)"}}
        NameMasking["NameMasking"]
        PhoneMasking["PhoneMasking"]
        EmailMasking["EmailMasking"]
        SSNMasking["SSNMasking"]
        NoMasking["NoMasking"]
  end
 subgraph Common["Common"]
        PIIType[["PIIType"]]
        SensitivityLevel[["SensitivityLevel"]]
        PIIError>"PIIError"]
        AuditMixin{{"AuditMixin"}}
  end
 subgraph pii_guard["📦 pii_guard Package"]
        ContextAccess
        DataContainer
        Lifecycle
        MaskingPolicy
        Common
  end
    UnmaskedSession -- accesses --> SecureUserProfile
    UnmaskedSession -. inherits .-> AuditMixin
    SecureUserProfile -- contains --> PIIField
    SecureUserProfile -- applies --> MaskingRule
    SecureUserProfile -. inherits .-> AuditMixin
    SecureUserProfile -- validates via --> DataLifecycle
    PIIField -. uses .-> PIIType & SensitivityLevel
    MaskingRule -. implemented by .-> NameMasking & PhoneMasking & EmailMasking & SSNMasking & NoMasking
    PIIField ~~~ MaskingRule
    DataLifecycle ~~~ MaskingRule
    NameMasking ~~~ PIIType
    PhoneMasking ~~~ SensitivityLevel
    EmailMasking ~~~ PIIError
    SSNMasking ~~~ AuditMixin
    NoMasking ~~~ AuditMixin

     UnmaskedSession:::core
     SecureUserProfile:::core
     PIIField:::core
     DataLifecycle:::core
     MaskingRule:::abstract
     NameMasking:::core
     PhoneMasking:::core
     EmailMasking:::core
     SSNMasking:::core
     NoMasking:::core
     PIIType:::enum
     SensitivityLevel:::enum
     PIIError:::exc
     AuditMixin:::mixin
    classDef core fill:#e7f5ff,stroke:#339af0,stroke-width:2px,color:#1864ab,rx:8px,ry:8px
    classDef enum fill:#fff4e6,stroke:#ff922b,stroke-width:2px,color:#d9480f,rx:8px,ry:8px
    classDef exc fill:#fff0f6,stroke:#f06595,stroke-width:2px,color:#a61e4d,rx:8px,ry:8px
    classDef abstract fill:#f3f0ff,stroke:#845ef7,stroke-width:2px,color:#5f3dc4,rx:8px,ry:8px
    classDef mixin fill:#f4fce3,stroke:#82c91e,stroke-width:2px,color:#2b8a3e,rx:8px,ry:8px
    style pii_guard fill:#f8f9fa,stroke:#adb5bd,stroke-width:2px,rx:15px,stroke-dasharray: 5 5
    style ContextAccess fill:#ffffff,stroke:#ced4da,stroke-width:2px,rx:10px
    style DataContainer fill:#ffffff,stroke:#ced4da,stroke-width:2px,rx:10px
    style Lifecycle fill:#ffffff,stroke:#ced4da,stroke-width:2px,rx:10px
    style MaskingPolicy fill:#ffffff,stroke:#ced4da,stroke-width:2px,rx:10px
    style Common fill:#ffffff,stroke:#ced4da,stroke-width:2px,rx:10px
```

### 클래스 다이어그램

```mermaid
---
config:
  theme: default
  look: classic
---
flowchart TB
    %% Hierarchy (Inheritance)
    PIIError["&lt;&lt;Exception&gt;&gt;<br>PIIError"] --> ExpiredDataError
    PIIError --> AccessDeniedError
    PIIError --> InvalidPIITypeError

    MaskingRule["&lt;&lt;ABC&gt;&gt;<br>MaskingRule"] --> NameMasking
    MaskingRule --> PhoneMasking
    MaskingRule --> EmailMasking
    MaskingRule --> SSNMasking
    MaskingRule --> NoMasking

    AuditMixin["&lt;&lt;Mixin&gt;&gt;<br>AuditMixin"] --> UnmaskedSession["&lt;&lt;ContextMgr&gt;&gt;<br>UnmaskedSession"]
    AuditMixin --> SecureUserProfile["&lt;&lt;Mapping&gt;&gt;<br>SecureUserProfile"]

    %% Dependencies (Composition / Aggregation)
    UnmaskedSession -.-> SecureUserProfile
    SecureUserProfile -.-> PIIField["&lt;&lt;dataclass&gt;&gt;<br>PIIField"]
    SecureUserProfile -.-> DataLifecycle
    SecureUserProfile -.-> MaskingRule

    PIIField -.-> PIIType["&lt;&lt;Enum&gt;&gt;<br>PIIType"]
    PIIField -.-> SensitivityLevel["&lt;&lt;Enum&gt;&gt;<br>SensitivityLevel"]
```

## 핵심 클래스 및 객체지향 원칙 적용

- **SecureUserProfile**: 데이터 컨테이너 역할을 하며 파이썬의 매핑 프로토콜을 구현합니다. 외부에서 데이터에 접근하려고 할 때 데이터의 만료 여부를 먼저 확인하고, 설정된 마스킹 규칙을 적용한 뒤 값을 반환합니다. 연산자 오버로딩을 통해 프로필 간의 데이터 병합도 직관적으로 처리할 수 있습니다.
- **MaskingRule**: 다양한 마스킹 방식을 구현하기 위한 추상 베이스 클래스입니다. 전략 패턴과 콜러블 객체 형태를 차용해 함수처럼 쉽게 호출하고 교체할 수 있습니다.
- **UnmaskedSession**: 원본 데이터 조회 시 사용되는 클래스로, 컨텍스트 매니저 인터페이스를 구현합니다. 블록 진입 시 권한을 확인하고, 작업이 끝나거나 에러가 발생해도 세션 종료 로그를 확실하게 남깁니다.
- **AuditMixin**: 다중 상속을 위한 믹스인 클래스로, 데이터 저장소와 세션 관리자 등 여러 곳에서 필요한 공통 감사 로깅 기능을 제공합니다.

## 실행 방법

`example_usage.py` 스크립트를 통해 시스템의 전반적인 동작 과정을 확인할 수 있습니다.

```bash
python example_usage.py
```

스크립트를 실행하면 다음 과정들이 출력됩니다.
1. 시스템 초기화 및 데이터 로드
2. 프로필 간의 데이터 병합
3. 일반적인 데이터 접근 시 마스킹 동작 확인
4. 권한을 통한 원본 데이터 열람 및 감사 로그 기록 확인
5. 잘못된 권한이나 만료된 데이터 접근 시 예외 발생 테스트

### 패키지 사용법

코드 내에서 패키지를 활용하여 주요 기능들을 구현하는 방법입니다.

#### 1. 시스템 초기화 및 데이터 로드

사용자의 PII 데이터를 설정하고, 마스킹 정책과 생명주기를 적용합니다. 데이터를 직접 주입하거나 딕셔너리 형태의 원시 데이터를 활용할 수 있습니다.

```python
from datetime import datetime
from pii_guard import (
    PIIType, SensitivityLevel, DataLifecycle, PIIField, SecureUserProfile,
    NameMasking, PhoneMasking, EmailMasking, NoMasking
)

# 마스킹 규칙 및 생명주기 설정 (수집일로부터 365일 보존)
masking_rules = {
    PIIType.NAME: NameMasking(keep_first=1),
    PIIType.PHONE: PhoneMasking(keep_last=4),
    PIIType.EMAIL: EmailMasking()
}
lifecycle = DataLifecycle(collected_at=datetime.now(), retention_days=365)

# PII 필드 직접 생성
fields = [
    PIIField("name", PIIType.NAME, "김태수", SensitivityLevel.HIGH),
    PIIField("phone", PIIType.PHONE, "010-1234-5678", SensitivityLevel.HIGH)
]
profile = SecureUserProfile(fields, lifecycle, masking_rules)

# 팩토리 메서드를 활용한 딕셔너리 기반 생성
hr_profile = SecureUserProfile.from_dict(
    data={"department": "Security", "employee_id": "SEC-001"},
    type_map={"department": PIIType.PUBLIC, "employee_id": PIIType.PUBLIC},
    lifecycle=lifecycle,
    masking_rules={PIIType.PUBLIC: NoMasking()}
)
```

#### 2. 프로필 간 데이터 병합

여러 소스에서 생성된 사용자 프로필을 연산자 오버로딩(`+`)을 통해 손쉽게 하나로 통합할 수 있습니다.

```python
merged_profile = profile + hr_profile
```

#### 3. 일반적인 데이터 접근 (기본적 마스킹 적용)

딕셔너리와 같은 방식으로 프로필에 접근하면 설정된 규칙에 따라 데이터가 자동으로 마스킹되어 반환됩니다.

```python
print(merged_profile['name'])        # 출력: 김**
print(merged_profile['phone'])       # 출력: ***-****-5678
print(merged_profile['department'])  # 출력: Security (NoMasking 적용 시)
```

#### 4. 원본 데이터 열람 및 세션 로깅

감사나 운영 상의 이유로 원본 데이터가 필요할 경우 반드시 `UnmaskedSession` 컨텍스트 매니저를 활용해야 합니다. 지정된 권한 식별자가 없으면 예외가 발생하며 모든 조회 이력은 기록됩니다.

```python
from pii_guard import UnmaskedSession, AccessDeniedError

try:
    with UnmaskedSession(merged_profile, accessor="Auditor_Kim", reason="정기 감사") as session:
        raw_name = session.get_raw("name")
        print(f"원본 이름: {raw_name}")
except AccessDeniedError:
    print("권한이 부족합니다.")

# 감사 로그 확인
for log in merged_profile.get_audit_trail():
    print(log) # 접속 시간, 접근자 식별자, 사유, 조회 필드 출력
```

#### 5. 데이터 생명주기 검증

생명주기에서 지정한 보존 기한이 만료된 객체에 접근하려 할 경우 구조적으로 접근을 차단합니다.

```python
from pii_guard import ExpiredDataError

# 만료된 데이터 프로필 접근 시도
old_lifecycle = DataLifecycle(collected_at=datetime(2020, 1, 1), retention_days=30)
expired_profile = SecureUserProfile(fields, old_lifecycle, masking_rules)

try:
    print(expired_profile['name'])
except ExpiredDataError as e:
    print(e) # 출력: Data expired on 2020-01-31 ...
```
