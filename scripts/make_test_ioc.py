#!/usr/bin/env python3
"""TC-DET-04 교육용 테스트 IOC(STIX2) 생성. 실제 악성 지표가 아니다.

사용: make_test_ioc.py <package> <out.stix2>
파일 이름은 hacknyang-test- 로 시작해야 분석에서 [테스트 IOC]로 분리된다(rules: test_ioc_file_prefix).
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hacknyang.engines import PACKAGE_RE  # noqa: E402
from hacknyang.testioc import bundle  # noqa: E402


def main() -> int:
    if len(sys.argv) != 3 or not PACKAGE_RE.fullmatch(sys.argv[1]):
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(sys.argv[2])
    if not out.name.startswith("hacknyang-test-"):
        print("파일 이름은 hacknyang-test- 로 시작해야 합니다", file=sys.stderr)
        return 2
    out.write_text(json.dumps(bundle(sys.argv[1]), indent=1, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
