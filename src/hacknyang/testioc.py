"""교육용 테스트 IOC(STIX2) — TC-DET-04와 engines verify 회귀 시험 공용. 실제 악성 지표가 아니다."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .engines import PACKAGE_RE

PREFIX = "hacknyang-test-"  # rules/analysis.yaml test_ioc_file_prefix와 같아야 함
NEGATIVE = "com.hacknyang.test.notinstalled"


def bundle(package: str) -> dict:
    if not PACKAGE_RE.fullmatch(package):
        raise ValueError("invalid package name")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ind, mal = f"indicator--{uuid.uuid4()}", f"malware--{uuid.uuid4()}"
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": [
        {"type": "malware", "spec_version": "2.1", "id": mal, "created": now, "modified": now,
         "name": "HackNyang TEST IOC", "description": "교육용 테스트 지표. 실제 악성 아님.", "is_family": False},
        {"type": "indicator", "spec_version": "2.1", "id": ind, "created": now, "modified": now,
         "pattern_type": "stix", "valid_from": now, "pattern": f"[app:id='{package}']"},
        {"type": "relationship", "spec_version": "2.1", "id": f"relationship--{uuid.uuid4()}",
         "created": now, "modified": now, "relationship_type": "indicates", "source_ref": ind, "target_ref": mal},
    ]}
