// Shared Chart.js helpers (fixed categorical order; text stays in neutral ink).
const PALETTE = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"];
const CLASS_COLORS = { BENIGN: "#1baf7a", Bot: "#eb6834", BruteForce: "#6250d6", DDoS: "#e34948",
                       DoS: "#eda100", Infiltration: "#e87ba4", PortScan: "#2a78d6", WebAttack: "#008300" };
if (window.Chart) {
  Chart.defaults.color = "#52514e";
  Chart.defaults.font.family = "system-ui, -apple-system, Segoe UI, Roboto, sans-serif";
  Chart.defaults.borderColor = "#ececea";
}
function hbar(id, labels, values, opts = {}) {
  const el = document.getElementById(id); if (!el) return;
  return new Chart(el, {
    type: "bar",
    data: { labels, datasets: [{ data: values, borderRadius: 4, barPercentage: 0.75,
      backgroundColor: opts.colors || labels.map(l => CLASS_COLORS[l] || PALETTE[0]) }] },
    options: { indexAxis: opts.vertical ? "x" : "y", maintainAspectRatio: false,
      plugins: { legend: { display: false },
        tooltip: { callbacks: { label: c => (opts.fmt ? opts.fmt(c.raw) : c.raw.toLocaleString()) } } },
      scales: { x: { beginAtZero: true, max: opts.max, type: opts.log ? "logarithmic" : "linear",
                     grid: { display: !opts.vertical } },
                y: { grid: { display: !!opts.vertical }, beginAtZero: true } } }
  });
}
function timeline(id, labels, values) {
  const el = document.getElementById(id); if (!el) return;
  return new Chart(el, {
    type: "bar",
    data: { labels, datasets: [{ data: values, backgroundColor: PALETTE[0], borderRadius: 4, maxBarThickness: 36 }] },
    options: { maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } } }
  });
}
// Category-count chart: hides empty categories; log axis when counts span > 50x so small attack classes stay visible.
function countChart(id, counts, order) {
  const labels = (order || Object.keys(counts)).filter(c => (counts[c] || 0) > 0);
  const values = labels.map(c => counts[c]);
  const log = values.length > 1 && Math.max(...values) / Math.min(...values) > 50;
  const chart = hbar(id, labels, values, { log });
  if (chart && log) {
    chart.options.scales.x.title = { display: true, text: "flows (log scale)" };
    chart.options.scales.x.ticks = { maxRotation: 0, callback: v => (Math.log10(v) % 1 === 0 ? Number(v).toLocaleString() : "") };
    chart.update();
  }
  return chart;
}
