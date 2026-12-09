"""normalized.json 스키마 (01 문서 Phase 3, 12장 상태)."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator

STATUSES = ("특이사항 없음", "보안 설정 개선 권장", "확인 필요", "의심 흔적 발견",
            "침해 지표 일치", "수동 확인 필요", "검사 미지원", "검사 실패")
Status = Literal["특이사항 없음", "보안 설정 개선 권장", "확인 필요", "의심 흔적 발견",
                 "침해 지표 일치", "수동 확인 필요", "검사 미지원", "검사 실패"]
Category = Literal["시스템", "앱", "권한", "포렌식", "계정", "보안", "검사"]

# 근거 값에 섞일 수 있는 식별 정보 가림(01 문서 13.5): 순서 중요(긴 패턴 먼저)
_REDACT = [
    (re.compile(r"(?i)(serial(?:no|number)?\s*[=:]\s*)\S+"), r"\1<serial>"),
    (re.compile(r"\b(?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2}\b"), "<fingerprint>"),
    (re.compile(r"\b[0-9A-Fa-f]{16,}\b"), "<hex>"),
    (re.compile(r"[A-Za-z0-9+/]{32,}={0,2}"), "<key>"),
    (re.compile(r"[\w.+-]+@[\w.-]+"), "<account>"),
    (re.compile(r"\+?\d[\d -]{8,}\d"), "<number>"),
]


def redact(s: str) -> str:
    """전화번호·IMEI·이메일·계정@호스트·키 지문·긴 키·시리얼을 가린다."""
    for rx, rep in _REDACT:
        s = rx.sub(rep, s)
    return s[:500]


class Evidence(BaseModel):
    """원본 근거 위치. path는 케이스 디렉터리 기준 상대 경로."""
    source: Literal["adb", "androidqf", "mvt", "mvt-test-ioc", "hacknyang", "rules"]
    path: str
    locator: str | None = None  # 줄 번호, 키, 배열 인덱스
    value: str | None = Field(default=None, max_length=500)

    @field_validator("value", mode="before")
    @classmethod
    def _mask(cls, v):  # 모든 근거 값은 화면·보고서에 나가기 전에 여기서 한 번 가린다
        return None if v is None else redact(str(v))


class Finding(BaseModel):
    id: str
    category: Category
    title: str
    status: Status
    detail: str
    remediation: str | None = None
    evidence: list[Evidence] = []
    test_ioc: bool = False  # 교육용 테스트 IOC 결과. 실제 탐지와 분리 표시
    context_only: bool = False  # 에뮬레이터·개발 빌드 때문일 가능성이 큰 경고: 요약 판정에서 제외, 상세에만 표시


class Action(BaseModel):
    """요약 화면의 '지금 할 일' 한 줄 + 방법 단계. findings는 근거가 된 상세 항목 id."""
    text: str
    steps: list[str]
    findings: list[str]


class Verdict(BaseModel):
    level: Literal["green", "orange", "red"]
    label: str
    sentence: str
    actions: list[Action]


class Device(BaseModel):
    manufacturer: str | None = None
    model: str | None = None
    android: str | None = None
    sdk: str | None = None
    security_patch: str | None = None
    build_type: str | None = None
    emulator: bool = False  # AndroidQF getprop의 qemu/ranchu 표지로 판정


class Normalized(BaseModel):
    schema_version: str = "1"
    case_id: str
    generated: str
    mode: str
    overall: str
    device: Device
    engines: dict
    stages: dict
    findings: list[Finding]
    counts: dict[str, int]
    verdict: Verdict | None = None
    limitations: list[str]
    engine_check: dict | None = None  # engines.lock 대조·IOC 신선도(검사 시점). 이전 버전 케이스는 None
