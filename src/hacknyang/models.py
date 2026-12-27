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
    (re.compile(r"(?<![\w.+-])[\w.+-]++@[\w.-]+"), "<account>"),
    (re.compile(r"(\b(?:19|20)\d\d-[01]\d-[0-3]\d\b(?![\d-]))|\+?\d[\d -]{8,}\d"), lambda m: m[1] or "<number>"),  # 날짜는 전화번호가 아니다
]


# 글 속의 앱 이름(점으로 이은 세 조각부터). 계정(@)과 경로 조각은 아니다. "eyJ"로 시작하는 것은 토큰이다
_APP_IN_TEXT = re.compile(r"(?<![\w.@+-])(?!eyJ)[a-z][A-Za-z0-9_]{0,40}(?:\.[A-Za-z][A-Za-z0-9_]*+){2,}+(?![\w@+-]|\.[\w.+-]*+@)")
# 앱 이름 하나(와 설치 주체)뿐인 값. 무작위로 지은 이름이 키나 전화번호처럼 보여도 가리면 어느 앱인지 알 수 없게 된다
_APP_ONLY = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+(?: installer=[A-Za-z][A-Za-z0-9_.]*)?")
_ODD = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]")
MAX_REDACT = 4000


def clean(s: str) -> str:
    """화면의 글 순서를 뒤집거나 터미널을 바꾸는 보이지 않는 글자를 눈에 보이는 표시로 바꾼다."""
    return _ODD.sub("\ufffd", s)


def redact(s: str) -> str:
    """전화번호·IMEI·이메일·계정@호스트·키 지문·긴 키·시리얼을 가린다."""
    s = clean(s)
    if len(s) <= 300 and _APP_ONLY.fullmatch(s):
        return s
    if len(s) > MAX_REDACT:  # 아주 긴 글은 앞만 본다(정규식 시간). 잘린 자리의 반쪽 낱말은 가려지지 않을 수 있어 버린다
        s = s[:MAX_REDACT]
        s = s[:-len(m[0])] if (m := re.search(r"(?<!\S)\S+$", s)) else s
    s = _REDACT[0][0].sub(_REDACT[0][1], s)
    out, at = [], 0
    for m in _APP_IN_TEXT.finditer(s):
        out += [_hide(s[at:m.start()]), m[0]]
        at = m.end()
    return "".join([*out, _hide(s[at:])])[:500]


def _hide(s: str) -> str:
    for rx, rep in _REDACT[1:]:
        s = rx.sub(rep, s)
    return s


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

    @field_validator("id", mode="before")
    @classmethod
    def _id(cls, v):
        return clean(v) if isinstance(v, str) else v

    @field_validator("title", "detail", mode="before")
    @classmethod
    def _plain(cls, v):  # 기기에서 온 이름이 섞일 수 있다
        return clean(v)[:3000] if isinstance(v, str) else v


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

    @field_validator("manufacturer", "model", "android", "sdk", "security_patch", "build_type", mode="before")
    @classmethod
    def _mask(cls, v):  # 휴대폰이 보낸 글이다. 짧은 이름만 남긴다
        return redact(v)[:64] if isinstance(v, str) else v


class Normalized(BaseModel):
    schema_version: str = "1"
    app_version: str | None = None  # 이 결과를 만든 MFC 버전. v0.2.4까지는 적지 않았다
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
