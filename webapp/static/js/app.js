/* Lightweight UI scripts — no framework. */

(function initTabs() {
  document.addEventListener("click", function (e) {
    const tab = e.target.closest(".tab");
    if (!tab) return;
    const root = tab.closest(".tabbed");
    if (!root) return;
    root.querySelectorAll(".tab").forEach(t => t.classList.toggle("active", t === tab));
    const target = tab.dataset.tab;
    root.querySelectorAll(".tab-panel").forEach(p => {
      p.classList.toggle("active", p.dataset.panel === target);
    });
  });
})();

(function initFileChip() {
  const input = document.getElementById("plan_file");
  const chip = document.getElementById("file_chip");
  const drop = document.querySelector(".drop");
  if (!input || !chip || !drop) return;

  function show(name) {
    chip.textContent = name;
    chip.hidden = !name;
  }
  input.addEventListener("change", () => {
    show(input.files[0] ? input.files[0].name : "");
  });

  ["dragenter", "dragover"].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("is-drag"); })
  );
  ["dragleave", "drop"].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("is-drag"); })
  );
  drop.addEventListener("drop", e => {
    if (e.dataTransfer.files.length) {
      input.files = e.dataTransfer.files;
      show(e.dataTransfer.files[0].name);
    }
  });
})();

(function initSampleButtons() {
  document.querySelectorAll("[data-sample]").forEach(btn => {
    btn.addEventListener("click", () => {
      const ta = document.getElementById("plan_json");
      if (!ta) return;
      ta.value = btn.getAttribute("data-sample");
      // Switch to the paste tab.
      const tab = document.querySelector(".tab[data-tab='paste']");
      if (tab) tab.click();
    });
  });
})();

function initFindingsTable() {
  const table = document.querySelector(".findings");
  if (!table) return;

  // Expand / collapse rows.
  table.addEventListener("click", e => {
    const btn = e.target.closest(".toggle");
    if (!btn) return;
    const row = btn.closest("tr");
    const detail = row.nextElementSibling;
    const open = btn.classList.toggle("open");
    if (detail && detail.classList.contains("row-detail")) {
      detail.hidden = !open;
    }
  });

  // Filters.
  const text = document.getElementById("filter-text");
  const resultSel = document.getElementById("filter-result");
  const sevSel = document.getElementById("filter-severity");

  function apply() {
    const t = (text?.value || "").toLowerCase().trim();
    const r = resultSel?.value || "";
    const s = sevSel?.value || "";
    table.querySelectorAll("tr.row-summary").forEach(row => {
      const hayText = row.innerText.toLowerCase();
      const matchText = !t || hayText.includes(t);
      const matchResult = !r || row.dataset.result === r;
      const matchSev = !s || row.dataset.severity === s;
      const visible = matchText && matchResult && matchSev;
      row.style.display = visible ? "" : "none";
      const detail = row.nextElementSibling;
      if (detail && detail.classList.contains("row-detail")) {
        if (!visible) { detail.hidden = true; detail.style.display = "none"; }
        else { detail.style.display = ""; }
      }
    });
  }
  [text, resultSel, sevSel].forEach(el => el && el.addEventListener("input", apply));
}

function renderResultCharts(data) {
  if (typeof Chart === "undefined") return;

  Chart.defaults.font.family = '"Inter", system-ui, sans-serif';
  Chart.defaults.color = "#3c4a63";

  const overall = document.getElementById("chart-overall");
  if (overall && data.overall) {
    new Chart(overall, {
      type: "doughnut",
      data: {
        labels: ["Passed", "Failed"],
        datasets: [{
          data: [data.overall.passed, data.overall.failed],
          backgroundColor: ["#10b981", "#ef4444"],
          borderWidth: 0,
        }]
      },
      options: {
        cutout: "65%",
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 12, padding: 14 } },
          tooltip: { padding: 10 }
        }
      }
    });
  }

  const sev = document.getElementById("chart-severity");
  if (sev && data.severity) {
    const labels = ["Critical", "High", "Medium", "Low"];
    const passed = labels.map(l => data.severity[l]?.passed || 0);
    const failed = labels.map(l => data.severity[l]?.failed || 0);
    new Chart(sev, {
      type: "bar",
      data: {
        labels,
        datasets: [
          { label: "Passed", data: passed, backgroundColor: "#10b981", borderRadius: 6 },
          { label: "Failed", data: failed, backgroundColor: "#ef4444", borderRadius: 6 },
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 12, padding: 14 } }
        },
        scales: {
          x: { grid: { display: false } },
          y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: "#eef1f7" } }
        }
      }
    });
  }
}

window.initFindingsTable = initFindingsTable;
window.renderResultCharts = renderResultCharts;
