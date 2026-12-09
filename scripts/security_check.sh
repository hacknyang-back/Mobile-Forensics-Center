#!/usr/bin/env bash
# 02 문서 11.3. bandit·pip-audit는 uv dev 의존성, gitleaks는 ~/HackNyangLab/tools/gitleaks(공식 릴리스).
# 없는 도구는 SKIP(NOT TESTED)으로 표시하고 성공으로 숨기지 않는다.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
GITLEAKS="${GITLEAKS:-$HOME/HackNyangLab/tools/gitleaks}"

uv run pytest -q
uv run bandit -q -r src -ll
req="$(mktemp)"; trap 'rm -f "$req"' EXIT
uv export --frozen --format requirements-txt --no-hashes --no-emit-project -o "$req" >/dev/null
uv run pip-audit -r "$req"
if [ -x "$GITLEAKS" ]; then
  "$GITLEAKS" git --redact
  "$GITLEAKS" dir --redact .
else
  echo "SKIP: gitleaks 미설치 ($GITLEAKS) (NOT TESTED)"
fi
if git ls-files | grep -E '\.(zip|age|ab|pcapng?)$' | grep -v '^tests/fixtures/'; then
  echo "원본으로 보이는 파일이 추적되고 있음"; exit 1
fi
echo "security_check: done (SKIP 항목은 검사하지 않은 것)"
