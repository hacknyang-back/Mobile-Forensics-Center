#!/usr/bin/env python3
"""TC-DET-01~04 비교: 두 케이스(변경 전 → 변경 후)의 ADB 원본과 HackNyang 결과가 같은 변화를 보이는지.

사용: compare_cases.py <변경 전 케이스> <변경 후 케이스>
출력은 변화한 패키지 이름과 개수·참거짓만이다(전체 앱 목록·시리얼·기기 값은 출력하지 않음).
공기계에서는 사용자가 세션 밖에서 실행하고 출력만 전달한다. 로직은 hacknyang.compare(대시보드와 공용).
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hacknyang.compare import compare  # noqa: E402


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    report = compare(Path(sys.argv[1]), Path(sys.argv[2]))
    print(json.dumps(report, indent=1, ensure_ascii=False))
    return 0 if report["all_agree"] else 1


if __name__ == "__main__":
    sys.exit(main())
