const numberFormat = new Intl.NumberFormat();
const sourceColors = [
  "#2874d0", "#12a89a", "#7359c7", "#e79a36",
  "#d45d71", "#55a765", "#48a9c2", "#98a2b3"
];
const seenEventIds = new Set();
const seenAlertIds = new Set();
const eventList = document.getElementById("events");
const alertRulesBody = document.getElementById("alert-rules");
const connectionLabel = document.getElementById("connection");
const eventSourceField = document.getElementById("feed-count");
let summaryData = null;
let timelineChart = null;
let sourceChart = null;
let eventSource = null;
let snapshotMaxId = 0;
let geoMap = null;
let geoLayer = null;

function numberText(value) {
  return numberFormat.format(value || 0);
}

function setKpis() {
  document.getElementById("kpi-events").textContent = numberText(summaryData.event_count);
  document.getElementById("kpi-alerts").textContent = numberText(summaryData.alert_count);
  document.getElementById("kpi-high").textContent = numberText(summaryData.high_alert_count);
  document.getElementById("kpi-hosts").textContent = numberText(summaryData.host_count);
}

function hourLabel(bucket) {
  return new Date(bucket).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    timeZone: "UTC"
  });
}

function renderTimeline() {
  const labels = summaryData.timeline.map((point) => hourLabel(point.bucket));
  const counts = summaryData.timeline.map((point) => point.count);
  if (!timelineChart) {
    timelineChart = new Chart(document.getElementById("timeline-chart"), {
      type: "line",
      data: {
        labels,
        datasets: [{
          label: "Events",
          data: counts,
          borderColor: "#10a99a",
          backgroundColor: "rgba(16, 169, 154, 0.12)",
          fill: true,
          tension: 0.25,
          pointRadius: 2,
          pointHoverRadius: 5,
          borderWidth: 2
        }]
      },
      options: {
        maintainAspectRatio: false,
        animation: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { maxTicksLimit: 8, maxRotation: 0 } },
          y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: "#edf0f5" } }
        }
      }
    });
    return;
  }
  timelineChart.data.labels = labels;
  timelineChart.data.datasets[0].data = counts;
  timelineChart.update('none');
}

function renderSources() {
  const sources = summaryData.sources;
  document.getElementById("source-empty").hidden = sources.length > 0;
  if (!sourceChart) {
    sourceChart = new Chart(document.getElementById("source-chart"), {
      type: "doughnut",
      data: {
        labels: sources.map((item) => item.source),
        datasets: [{
          data: sources.map((item) => item.count),
          backgroundColor: sources.map((_, index) => sourceColors[index % sourceColors.length]),
          borderColor: "#fff",
          borderWidth: 3,
          hoverOffset: 4
        }]
      },
      options: {
        maintainAspectRatio: false,
        cutout: "62%",
        animation: false,
        plugins: {
          legend: {
            position: "right",
            labels: { boxWidth: 10, boxHeight: 10, padding: 12, usePointStyle: true }
          }
        }
      }
    });
    return;
  }
  sourceChart.data.labels = sources.map((item) => item.source);
  sourceChart.data.datasets[0].data = sources.map((item) => item.count);
  sourceChart.data.datasets[0].backgroundColor = sources.map(
    (_, index) => sourceColors[index % sourceColors.length]
  );
  sourceChart.update('none');
}

function renderAlertRules() {
  alertRulesBody.replaceChildren();
  if (!summaryData.alert_rules.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 4;
    cell.className = "empty-row";
    cell.textContent = "No alerts in this period.";
    row.appendChild(cell);
    alertRulesBody.appendChild(row);
    return;
  }

  for (const alert of summaryData.alert_rules) {
    const row = document.createElement("tr");
    const ruleCell = document.createElement("td");
    const title = document.createElement("div");
    title.className = "rule-title";
    title.textContent = alert.title;
    const ruleId = document.createElement("div");
    ruleId.className = "event-meta";
    ruleId.textContent = alert.rule_id;
    ruleCell.append(title, ruleId);

    const severityCell = document.createElement("td");
    const badge = document.createElement("span");
    const severity = String(alert.severity || "info").toLowerCase();
    badge.className = `severity ${["critical", "high", "medium", "low"].includes(severity) ? severity : ""}`;
    badge.textContent = severity;
    severityCell.appendChild(badge);

    const countCell = document.createElement("td");
    countCell.textContent = numberText(alert.count);
    const timeCell = document.createElement("td");
    timeCell.className = "event-meta";
    timeCell.textContent = new Date(alert.last_seen).toLocaleTimeString();
    row.append(ruleCell, severityCell, countCell, timeCell);
    alertRulesBody.appendChild(row);
  }
}

function popupContent(point) {
  const content = document.createElement("div");
  const location = document.createElement("strong");
  location.textContent = [point.city, point.country].filter(Boolean).join(", ");
  const address = document.createElement("div");
  address.textContent = `${point.src_ip || "Unknown IP"} · ${numberText(point.count)} events`;
  content.append(location, address);
  return content;
}

function renderGeoPoints(points) {
  document.getElementById("geo-count").textContent = `${numberText(points.length)} locations`;
  document.getElementById("geo-empty").hidden = points.length > 0;
  if (!geoMap || !geoLayer) return;
  geoLayer.clearLayers();
  for (const point of points) {
    const marker = L.circleMarker(
      [point.latitude, point.longitude],
      {
        radius: Math.min(14, 5 + Math.sqrt(point.count)),
        color: "#b45309",
        weight: 1,
        fillColor: "#f6b84a",
        fillOpacity: 0.72
      }
    );
    marker.bindPopup(popupContent(point));
    geoLayer.addLayer(marker);
  }
  if (points.length) {
    const bounds = geoLayer.getBounds();
    geoMap.fitBounds(bounds, { padding: [18, 18], maxZoom: 5 });
  }
}

function initializeMap() {
  if (!window.L) {
    document.getElementById("geo-empty").textContent = "Map library unavailable.";
    return;
  }
  geoMap = L.map("geo-map", { scrollWheelZoom: false }).setView([22, 8], 2);
  L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
    maxZoom: 18,
    attribution: "&copy; OpenStreetMap contributors"
  }).addTo(geoMap);
  geoLayer = L.featureGroup().addTo(geoMap);
}

function renderSummary(data) {
  summaryData = data;
  setKpis();
  renderTimeline();
  renderSources();
  renderAlertRules();
  renderGeoPoints(summaryData.geo_points);
  document.getElementById("updated-at").textContent = new Date().toLocaleTimeString();
}

function updateTimelineForEvent(event) {
  const date = new Date(event.received_at);
  const key = `${date.toISOString().slice(0, 13)}:00:00Z`;
  const point = summaryData.timeline.find((entry) => entry.bucket === key);
  if (point) point.count += 1;
  renderTimeline();
}

function updateSourceForEvent(source) {
  const name = source || "unknown";
  const entry = summaryData.sources.find((item) => item.source === name);
  if (entry) {
    entry.count += 1;
  } else {
    summaryData.sources.push({ source: name, count: 1 });
    summaryData.sources.sort((a, b) => b.count - a.count);
    summaryData.sources = summaryData.sources.slice(0, 8);
  }
  renderSources();
}

function updateAlertForEvent(alert) {
  if (seenAlertIds.has(alert.id)) return;
  seenAlertIds.add(alert.id);
  summaryData.alert_count += 1;
  if (["high", "critical"].includes(String(alert.severity).toLowerCase())) {
    summaryData.high_alert_count += 1;
  }
  const rule = summaryData.alert_rules.find((item) => item.rule_id === alert.rule_id);
  if (rule) {
    rule.count += 1;
    rule.last_seen = alert.triggered_at;
  } else {
    summaryData.alert_rules.push({
      rule_id: alert.rule_id,
      title: alert.title,
      severity: alert.severity,
      count: 1,
      last_seen: alert.triggered_at
    });
  }
  summaryData.alert_rules.sort((a, b) => b.count - a.count);
  summaryData.alert_rules = summaryData.alert_rules.slice(0, 10);
  renderAlertRules();
}

function updateGeoForEvent(event) {
  const payload = event.payload || {};
  const latitude = payload.geo_lat;
  const longitude = payload.geo_lon;
  const sourceIp = payload.src_ip;
  if (
    !sourceIp ||
    !(event.alerts || []).some((alert) => alert.src_ip === sourceIp) ||
    typeof latitude !== "number" || !Number.isFinite(latitude) ||
    typeof longitude !== "number" || !Number.isFinite(longitude) ||
    latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180
  ) return;

  let point = summaryData.geo_points.find((item) => item.src_ip === sourceIp);
  if (point) {
    point.count += 1;
  } else if (summaryData.geo_points.length < 200) {
    point = {
      src_ip: sourceIp,
      country: payload.geo_country || "unknown",
      city: payload.geo_city || null,
      latitude,
      longitude,
      count: 1
    };
    summaryData.geo_points.push(point);
  }
  renderGeoPoints(summaryData.geo_points);
}

function renderEventRow(event) {
  const emptyRow = eventList.querySelector(".empty-row");
  if (emptyRow) emptyRow.closest("tr").remove();

  const payload = event.payload || {};
  const row = document.createElement("tr");
  const timeCell = document.createElement("td");
  timeCell.className = "event-meta";
  timeCell.textContent = new Date(event.received_at).toLocaleString();
  const sourceCell = document.createElement("td");
  sourceCell.textContent = `${event.host || "unknown"} / ${event.source || "unknown"}`;
  const severityCell = document.createElement("td");
  const badge = document.createElement("span");
  const severity = String(event.severity || "info").toLowerCase();
  badge.className = `severity ${["critical", "high", "medium", "low"].includes(severity) ? severity : ""}`;
  badge.textContent = severity;
  severityCell.appendChild(badge);
  const messageCell = document.createElement("td");
  messageCell.className = "event-message";
  messageCell.textContent = payload.raw_msg || JSON.stringify(payload);
  row.append(timeCell, sourceCell, severityCell, messageCell);
  eventList.prepend(row);
  while (eventList.rows.length > 100) eventList.deleteRow(-1);
  eventSourceField.textContent = `${numberText(eventList.rows.length)} shown`;
}

function processEvent(event, isLive) {
  if (seenEventIds.has(event.id)) return;
  seenEventIds.add(event.id);
  renderEventRow(event);
  if (!isLive || !summaryData) return;

  summaryData.event_count += 1;
  setKpis();
  updateTimelineForEvent(event);
  updateSourceForEvent(event.source);
  updateGeoForEvent(event);
  for (const alert of event.alerts || []) updateAlertForEvent(alert);
  setKpis();
}

async function getJson(url) {
  const response = await fetch(url);
  if (response.status === 401) {
    if (eventSource) eventSource.close();
    window.location.assign("/login");
    throw new Error("Dashboard login expired.");
  }
  if (!response.ok) throw new Error(`Request failed (${response.status})`);
  return response.json();
}

async function refreshSummary() {
  const data = await getJson("/api/summary");
  renderSummary(data);
}

async function startDashboard() {
  initializeMap();
  const params = new URLSearchParams(window.location.search);
  const hasExplicitCursor = params.has("after_id");
  const savedCursorText = localStorage.getItem("siem-dashboard-after-id");
  const savedCursor = savedCursorText === null ? null : Number(savedCursorText);

  const [summary, recent] = await Promise.all([
    getJson("/api/summary"),
    getJson("/api/events?limit=100")
  ]);
  renderSummary(summary);
  for (const event of recent.events) processEvent(event, false);
  snapshotMaxId = recent.events.length ? recent.events[recent.events.length - 1].id : 0;

  let cursor;
  if (hasExplicitCursor) {
    cursor = Number(params.get("after_id"));
  } else if (Number.isSafeInteger(savedCursor) && savedCursor >= 0) {
    cursor = Math.min(savedCursor, snapshotMaxId);
  } else {
    cursor = recent.events.length ? recent.events[recent.events.length - 1].id : 0;
  }
  if (!Number.isSafeInteger(cursor) || cursor < 0) cursor = 0;

  eventSource = new EventSource(`/api/stream?after_id=${cursor}`);
  eventSource.addEventListener("open", () => { connectionLabel.textContent = "Live"; });
  eventSource.addEventListener("error", () => {
    connectionLabel.textContent = "Reconnecting";
    fetch("/api/summary").then((response) => {
      if (response.status === 401) {
        eventSource.close();
        window.location.assign("/login");
      }
    }).catch(() => {});
  });
  eventSource.addEventListener("event", (message) => {
    const event = JSON.parse(message.data);
    processEvent(event, event.id > snapshotMaxId);
    snapshotMaxId = Math.max(snapshotMaxId, event.id);
    localStorage.setItem("siem-dashboard-after-id", String(event.id));
  });

  window.setInterval(() => {
    refreshSummary().catch((error) => console.error(error));
  }, 30000);
}

function signOut() {
  if (eventSource) eventSource.close();
  fetch("/api/logout", { method: "POST" })
    .finally(() => {
      localStorage.removeItem("siem-dashboard-after-id");
      window.location.assign("/login");
    });
}

document.getElementById("logout").addEventListener("click", signOut);
startDashboard().catch((error) => {
  connectionLabel.textContent = "Unavailable";
  console.error(error);
});
