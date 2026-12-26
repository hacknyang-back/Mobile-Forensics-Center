// 진행 상태 폴링. 엔진 출력은 신뢰하지 않으므로 textContent·classList만 사용(innerHTML 금지, 01 문서 13.5).
"use strict";
const ID_RE = /^\d{8}-\d{6}-[0-9a-f]{6}$/;
const steps = Array.from(document.querySelectorAll("#steps li"));

// 단계의 상태는 서버가 모든 기록을 보고 정한다(web.step_states)
function markSteps(states) {
  steps.forEach((li) => {
    ["done", "now", "fail", "notrun"].forEach((c) => li.classList.toggle(c, states[li.dataset.key] === c));
  });
}

async function poll() {
  try {
    const r = await fetch("/api/status", { credentials: "same-origin" });
    const s = await r.json();
    document.getElementById("log").textContent = s.lines.join("\n");
    markSteps(s.steps);
    const state = document.getElementById("state");
    if (s.running) {
      state.textContent = s.lines.some((ln) => ln.startsWith("[엔진] 예제:")) ? "예제 검사를 만드는 중입니다. 휴대폰은 필요 없습니다."
        : "검사 중입니다. 기기 연결을 끊지 마세요.";
      setTimeout(poll, 2000);
    } else {
      state.textContent = s.exit === 0 ? "검사 완료" : s.exit === 1 ? "검사 완료(일부 실패)" :
        s.exit === null ? "진행 중인 검사가 없습니다" : "검사 실패 — 아래 기록과 결과의 '검사 실패' 항목을 확인하세요";
      if (s.case_id && ID_RE.test(s.case_id)) {
        document.getElementById("result").href = "/cases/" + s.case_id;
        document.getElementById("done").hidden = false;
      }
    }
  } catch (e) {
    document.getElementById("state").textContent = "상태를 가져오지 못했습니다. 다시 시도합니다.";
    setTimeout(poll, 4000);
  }
}
poll();
