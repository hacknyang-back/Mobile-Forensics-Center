"""사용자 실행용(세션 밖): 케이스의 normalized.json과 대시보드 결과 화면·HTML 보고서의 상태별 개수·항목 수가
일치하는지 확인한다. 숫자와 참/거짓만 출력한다(기기 값 출력 없음).
사용: .venv/bin/python scripts/check_report_consistency.py ~/HackNyangLab/cases/<case_id>
"""
import json
import re
import sys
from pathlib import Path

from hacknyang.web import env, load_normalized, render_report

case = Path(sys.argv[1]).expanduser()
n = load_normalized(case)
if n is None:
    sys.exit("normalized.json 없음 또는 손상")
page = env.get_template("case.html").render(n=n)
rep = render_report(n)
saved = case / "report" / "report.html"


def counts(html):
    return {m[1]: int(m[0]) for m in re.findall(r'<div class="n">(\d+)</div>([^<]+)</div>', html)}


ok = {
    "mode": n.mode, "overall": n.overall,
    "counts": {k: v for k, v in n.counts.items() if v},
    "screen_counts_match": counts(page) == n.counts,
    "report_counts_match": counts(rep) == n.counts,
    "findings_normalized_screen_report": [len(n.findings), page.count('<div class="finding'),
                                          rep.count('<div class="finding')],
    "report_no_external_refs": not re.search(r'(src|href)="(https?:)?//', rep),
    "report_no_script": "<script" not in rep.lower(),
    "saved_report_counts_match": counts(saved.read_text("utf-8")) == n.counts if saved.is_file() else None,
}
print(json.dumps(ok, ensure_ascii=False, indent=1))
