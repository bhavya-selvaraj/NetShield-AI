// charts.js - Pixel-accurate chart visualizer for ABCD Platform

let trafficOverviewChart = null;
let attackTypesChart = null;
let protocolBreakdownChart = null;
let protocolBytesChart = null;
let intrusionForecastChart = null;
let attackProbabilityChart = null;
let analyticsAttackTrendChart = null;
let analyticsDirectionChart = null;
let analyticsAttackCategoryChart = null;
let aiAttackClassChart = null;
let aiFeatureImportanceChart = null;

function initTrafficOverviewChart(labels, normalData, suspiciousData, maliciousData) {
  if (typeof Chart === "undefined") return;
  const ctx = document.getElementById("trafficOverviewChart");
  if (!ctx) return;

  if (trafficOverviewChart) {
    trafficOverviewChart.destroy();
  }

  // Exact dates from user screenshot
  const defaultLabels = ["May 15", "May 16", "May 17", "May 18", "May 19", "May 20", "May 21"];
  const defaultNormal = [41000, 48000, 45000, 52000, 49000, 54000, 43000];
  const defaultSuspicious = [21000, 24000, 22000, 26000, 23000, 25000, 19000];
  const defaultMalicious = [8000, 11000, 9500, 14000, 12000, 16000, 10000];

  trafficOverviewChart = new Chart(ctx, {
    type: "line",
    data: {
      labels: labels || defaultLabels,
      datasets: [
        {
          label: "Normal Traffic",
          data: normalData || defaultNormal,
          borderColor: "#3b82f6",
          backgroundColor: "rgba(59, 130, 246, 0.05)",
          tension: 0.4,
          fill: true,
          pointBackgroundColor: "#3b82f6",
          pointRadius: 4,
          pointHoverRadius: 6,
          borderWidth: 2
        },
        {
          label: "Suspicious Traffic",
          data: suspiciousData || defaultSuspicious,
          borderColor: "#f59e0b",
          backgroundColor: "rgba(245, 158, 11, 0.05)",
          tension: 0.4,
          fill: true,
          pointBackgroundColor: "#f59e0b",
          pointRadius: 4,
          pointHoverRadius: 6,
          borderWidth: 2
        },
        {
          label: "Malicious Traffic",
          data: maliciousData || defaultMalicious,
          borderColor: "#ef4444",
          backgroundColor: "rgba(239, 68, 68, 0.05)",
          tension: 0.4,
          fill: true,
          pointBackgroundColor: "#ef4444",
          pointRadius: 4,
          pointHoverRadius: 6,
          borderWidth: 2
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "top",
          align: "start",
          labels: {
            color: "#94a3b8",
            usePointStyle: true,
            boxWidth: 8,
            font: { size: 12, family: "-apple-system, sans-serif" }
          }
        },
        tooltip: {
          backgroundColor: "#0f172a",
          titleColor: "#f8fafc",
          bodyColor: "#cbd5e1",
          borderColor: "#334155",
          borderWidth: 1
        }
      },
      scales: {
        x: {
          grid: { color: "rgba(30, 41, 59, 0.4)" },
          ticks: { color: "#64748b", font: { size: 11 } }
        },
        y: {
          grid: { color: "rgba(30, 41, 59, 0.4)" },
          ticks: {
            color: "#64748b",
            font: { size: 11 },
            callback: function(value) {
              return (value >= 1000 ? (value / 1000) + "k" : value);
            }
          }
        }
      }
    }
  });
}

function initAttackTypesChart(dataMap) {
  if (typeof Chart === "undefined") return;
  const ctx = document.getElementById("attackTypesChart");
  if (!ctx) return;

  if (attackTypesChart) {
    attackTypesChart.destroy();
  }

  // Exact data distribution from ABCD screenshot:
  // DDoS Attack: 32.4% (796)
  // Port Scan: 23.8% (585)
  // SQL Injection: 18.1% (445)
  // XSS Attack: 12.7% (312)
  // Brute Force: 7.8% (192)
  // Others: 5.2% (128)
  const labels = [
    "DDoS Attack   32.4% (796)",
    "Port Scan     23.8% (585)",
    "SQL Injection 18.1% (445)",
    "XSS Attack    12.7% (312)",
    "Brute Force    7.8% (192)",
    "Others         5.2% (128)"
  ];
  const dataValues = [796, 585, 445, 312, 192, 128];
  const colors = ["#3b82f6", "#ef4444", "#f59e0b", "#10b981", "#8b5cf6", "#06b6d4"];

  attackTypesChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: labels,
      datasets: [{
        data: dataValues,
        backgroundColor: colors,
        borderColor: "#13192b",
        borderWidth: 3
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "right",
          labels: {
            color: "#94a3b8",
            usePointStyle: true,
            boxWidth: 7,
            font: { size: 11.5, family: "monospace" }
          }
        }
      },
      cutout: "70%"
    }
  });
}

function initProtocolCharts(protocols) {
  if (typeof Chart === "undefined") return;
  const pCtx = document.getElementById("protocolBreakdownChart");
  const bCtx = document.getElementById("protocolBytesChart");
  if (!pCtx || !bCtx) return;

  if (protocolBreakdownChart) protocolBreakdownChart.destroy();
  if (protocolBytesChart) protocolBytesChart.destroy();

  const labels = protocols.map(p => p.protocol);
  const counts = protocols.map(p => p.packet_count);
  const bytes = protocols.map(p => p.total_bytes);

  const colors = ["#3b82f6", "#8b5cf6", "#ec4899", "#10b981", "#f59e0b", "#ef4444", "#06b6d4", "#64748b"];

  protocolBreakdownChart = new Chart(pCtx, {
    type: "bar",
    data: {
      labels: labels,
      datasets: [{
        label: "Packets Count",
        data: counts,
        backgroundColor: colors.slice(0, labels.length),
        borderRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: "#1e293b" }, ticks: { color: "#94a3b8" } },
        y: { grid: { color: "#1e293b" }, ticks: { color: "#94a3b8" } }
      }
    }
  });

  protocolBytesChart = new Chart(bCtx, {
    type: "pie",
    data: {
      labels: labels,
      datasets: [{
        data: bytes,
        backgroundColor: colors.slice(0, labels.length),
        borderColor: "#13192b"
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: "right", labels: { color: "#94a3b8", font: { size: 11 } } }
      }
    }
  });
}

function initPredictionCharts(timeline, probabilityBreakdown) {
  if (typeof Chart === "undefined") return;

  const fCtx = document.getElementById("intrusionForecastChart");
  if (fCtx) {
    if (intrusionForecastChart) intrusionForecastChart.destroy();

    const points = Array.isArray(timeline) ? timeline : [];
    const labels = points.map(p => p.label);
    const observed = points.map(p => (p.observed_events !== null && p.observed_events !== undefined) ? p.observed_events : null);

    // Bridge last observed point to the forecast series so the dashed line connects seamlessly
    let lastObservedIdx = -1;
    for (let i = 0; i < points.length; i++) {
      if (!points[i].is_forecast) lastObservedIdx = i;
    }
    const forecasted = points.map((p, idx) => {
      if (p.is_forecast) return p.forecasted_events;
      if (idx === lastObservedIdx) return p.observed_events;
      return null;
    });

    intrusionForecastChart = new Chart(fCtx, {
      type: "line",
      data: {
        labels: labels,
        datasets: [
          {
            label: "Observed Threat Events",
            data: observed,
            borderColor: "#3b82f6",
            backgroundColor: "rgba(59, 130, 246, 0.12)",
            tension: 0.35,
            fill: true,
            pointRadius: 4,
            borderWidth: 2,
            spanGaps: false
          },
          {
            label: "Forecasted Intrusion Trajectory",
            data: forecasted,
            borderColor: "#ef4444",
            backgroundColor: "rgba(239, 68, 68, 0.10)",
            borderDash: [6, 5],
            tension: 0.35,
            fill: true,
            pointRadius: 4,
            borderWidth: 2,
            spanGaps: false
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: "top",
            align: "start",
            labels: { color: "#94a3b8", usePointStyle: true, boxWidth: 8, font: { size: 11 } }
          }
        },
        scales: {
          x: { grid: { color: "rgba(30, 41, 59, 0.4)" }, ticks: { color: "#94a3b8", font: { size: 11 } } },
          y: { beginAtZero: true, grid: { color: "rgba(30, 41, 59, 0.4)" }, ticks: { color: "#94a3b8", font: { size: 11 } } }
        }
      }
    });
  }

  const pCtx = document.getElementById("attackProbabilityChart");
  if (pCtx) {
    if (attackProbabilityChart) attackProbabilityChart.destroy();

    const items = Array.isArray(probabilityBreakdown) ? probabilityBreakdown : [];
    const labels = items.length ? items.map(i => i.threat_type) : ["No Elevated Threats"];
    const probs = items.length ? items.map(i => i.probability) : [0];
    const barColors = ["#ef4444", "#f59e0b", "#8b5cf6", "#3b82f6", "#10b981", "#06b6d4"];

    attackProbabilityChart = new Chart(pCtx, {
      type: "bar",
      data: {
        labels: labels,
        datasets: [{
          label: "Attack Probability (%)",
          data: probs,
          backgroundColor: barColors.slice(0, labels.length),
          borderRadius: 5
        }]
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false }
        },
        scales: {
          x: {
            min: 0,
            max: 100,
            grid: { color: "rgba(30, 41, 59, 0.4)" },
            ticks: {
              color: "#94a3b8",
              font: { size: 11 },
              callback: val => val + "%"
            }
          },
          y: { grid: { display: false }, ticks: { color: "#cbd5e1", font: { size: 11 } } }
        }
      }
    });
  }
}

function initAnalyticsCharts(attackTrends, trafficAnalytics) {
  if (typeof Chart === "undefined") return;

  const tCtx = document.getElementById("analyticsAttackTrendChart");
  if (tCtx) {
    if (analyticsAttackTrendChart) analyticsAttackTrendChart.destroy();
    const timeline = attackTrends?.timeline || [];
    analyticsAttackTrendChart = new Chart(tCtx, {
      type: "line",
      data: {
        labels: timeline.map(t => t.time_slot),
        datasets: [
          {
            label: "Malicious",
            data: timeline.map(t => t.malicious),
            borderColor: "#ef4444",
            backgroundColor: "rgba(239, 68, 68, 0.14)",
            tension: 0.35,
            fill: true,
            borderWidth: 2
          },
          {
            label: "Suspicious",
            data: timeline.map(t => t.suspicious),
            borderColor: "#f59e0b",
            backgroundColor: "rgba(245, 158, 11, 0.10)",
            tension: 0.35,
            fill: true,
            borderWidth: 2
          },
          {
            label: "Normal",
            data: timeline.map(t => t.normal),
            borderColor: "#3b82f6",
            backgroundColor: "rgba(59, 130, 246, 0.05)",
            tension: 0.35,
            fill: false,
            borderWidth: 2
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "top", align: "start", labels: { color: "#94a3b8", usePointStyle: true, boxWidth: 8, font: { size: 11 } } }
        },
        scales: {
          x: { grid: { color: "rgba(30, 41, 59, 0.4)" }, ticks: { color: "#94a3b8", font: { size: 11 } } },
          y: { beginAtZero: true, grid: { color: "rgba(30, 41, 59, 0.4)" }, ticks: { color: "#94a3b8", font: { size: 11 } } }
        }
      }
    });
  }

  const dCtx = document.getElementById("analyticsDirectionChart");
  if (dCtx) {
    if (analyticsDirectionChart) analyticsDirectionChart.destroy();
    const dirs = trafficAnalytics?.direction_breakdown || [];
    analyticsDirectionChart = new Chart(dCtx, {
      type: "doughnut",
      data: {
        labels: dirs.map(d => `${d.direction} (${d.packet_share}%)`),
        datasets: [{
          data: dirs.map(d => d.packet_count),
          backgroundColor: ["#3b82f6", "#10b981", "#8b5cf6", "#f59e0b"],
          borderColor: "#13192b",
          borderWidth: 3
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "65%",
        plugins: {
          legend: { position: "right", labels: { color: "#94a3b8", font: { size: 11 } } }
        }
      }
    });
  }

  const cCtx = document.getElementById("analyticsAttackCategoryChart");
  if (cCtx) {
    if (analyticsAttackCategoryChart) analyticsAttackCategoryChart.destroy();
    const cats = attackTrends?.attack_categories || [];
    analyticsAttackCategoryChart = new Chart(cCtx, {
      type: "bar",
      data: {
        labels: cats.length ? cats.map(c => c.attack_type) : ["No Attacks"],
        datasets: [{
          label: "Alert Count",
          data: cats.length ? cats.map(c => c.count) : [0],
          backgroundColor: ["#ef4444", "#f59e0b", "#3b82f6", "#8b5cf6", "#10b981", "#06b6d4"],
          borderRadius: 5
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { color: "#94a3b8", font: { size: 11 } } },
          y: { beginAtZero: true, grid: { color: "rgba(30, 41, 59, 0.4)" }, ticks: { color: "#94a3b8", font: { size: 11 } } }
        }
      }
    });
  }
}

function initAIDetectionCharts(familyDist, featureImportance) {
  if (typeof Chart === "undefined") return;

  const cCtx = document.getElementById("aiAttackClassChart");
  if (cCtx) {
    if (aiAttackClassChart) aiAttackClassChart.destroy();
    const entries = Object.entries(familyDist || {});
    const labels = entries.length ? entries.map(e => e[0]) : ["No Data"];
    const values = entries.length ? entries.map(e => e[1]) : [0];
    aiAttackClassChart = new Chart(cCtx, {
      type: "doughnut",
      data: {
        labels: labels,
        datasets: [{
          data: values,
          backgroundColor: ["#10b981", "#ef4444", "#f59e0b", "#8b5cf6", "#3b82f6", "#06b6d4"],
          borderColor: "#13192b",
          borderWidth: 3
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "65%",
        plugins: {
          legend: { position: "right", labels: { color: "#94a3b8", font: { size: 11 } } }
        }
      }
    });
  }

  const fCtx = document.getElementById("aiFeatureImportanceChart");
  if (fCtx) {
    if (aiFeatureImportanceChart) aiFeatureImportanceChart.destroy();
    const top = (featureImportance || []).slice(0, 7);
    aiFeatureImportanceChart = new Chart(fCtx, {
      type: "bar",
      data: {
        labels: top.map(i => i.feature),
        datasets: [{
          label: "Importance (%)",
          data: top.map(i => i.importance_pct),
          backgroundColor: "#6366f1",
          borderRadius: 5
        }]
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: {
            beginAtZero: true,
            grid: { color: "rgba(30, 41, 59, 0.4)" },
            ticks: { color: "#94a3b8", font: { size: 11 }, callback: v => v + "%" }
          },
          y: { grid: { display: false }, ticks: { color: "#cbd5e1", font: { size: 11 } } }
        }
      }
    });
  }
}
