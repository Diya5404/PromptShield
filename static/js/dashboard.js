document.addEventListener("DOMContentLoaded", function () {
  var dataEl = document.getElementById("psDashboardData");
  if (!dataEl || typeof Chart === "undefined") return;

  var stats = {};
  try {
    stats = JSON.parse(dataEl.textContent);
  } catch (e) {
    return;
  }

  Chart.defaults.color = "#94a3b8";
  Chart.defaults.borderColor = "rgba(148, 163, 184, 0.14)";

  // 1. Risk Score Distribution Histogram
  var histCtx = document.getElementById("riskHistChart");
  if (histCtx && stats.risk_histogram) {
    new Chart(histCtx, {
      type: "bar",
      data: {
        labels: stats.risk_histogram.labels,
        datasets: [{
          label: "Analyzed Prompts",
          data: stats.risk_histogram.counts,
          backgroundColor: ["#10b981", "#38bdf8", "#f59e0b", "#f97316", "#ef4444"],
          borderRadius: 6
        }]
      },
      options: {
        responsive: true,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
      }
    });
  }

  // 2. Attack Category Breakdown
  var catCtx = document.getElementById("categoryChart");
  if (catCtx && stats.categories) {
    var labels = stats.categories.map(function (c) { return c.category; });
    var counts = stats.categories.map(function (c) { return c.count; });
    new Chart(catCtx, {
      type: "doughnut",
      data: {
        labels: labels.length ? labels : ["No data yet"],
        datasets: [{
          data: counts.length ? counts : [1],
          backgroundColor: counts.length
            ? ["#38bdf8", "#ef4444", "#f59e0b", "#6366f1", "#10b981", "#ec4899", "#14b8a6", "#8b5cf6"]
            : ["#1e293b"],
          borderWidth: 0
        }]
      },
      options: {
        responsive: true,
        plugins: { legend: { position: "bottom", labels: { boxWidth: 12 } } }
      }
    });
  }

  // 3. Detection Trends Over Time
  var trendCtx = document.getElementById("trendsChart");
  if (trendCtx && stats.trends) {
    new Chart(trendCtx, {
      type: "line",
      data: {
        labels: stats.trends.map(function (t) { return t.date.slice(5); }),
        datasets: [
          {
            label: "SAFE",
            data: stats.trends.map(function (t) { return t.SAFE; }),
            borderColor: "#10b981",
            backgroundColor: "rgba(16, 185, 129, 0.12)",
            tension: 0.3,
            fill: true
          },
          {
            label: "SUSPICIOUS",
            data: stats.trends.map(function (t) { return t.SUSPICIOUS; }),
            borderColor: "#f59e0b",
            backgroundColor: "rgba(245, 158, 11, 0.12)",
            tension: 0.3,
            fill: true
          },
          {
            label: "MALICIOUS",
            data: stats.trends.map(function (t) { return t.MALICIOUS; }),
            borderColor: "#ef4444",
            backgroundColor: "rgba(239, 68, 68, 0.12)",
            tension: 0.3,
            fill: true
          }
        ]
      },
      options: {
        responsive: true,
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
      }
    });
  }
});
