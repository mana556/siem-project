const severityOrder = ["critical", "high", "medium", "low", "info"];
const severityCounts = Object.fromEntries(severityOrder.map((severity) => [severity, 0]));
const seenEventIds = new Set();
const seenAlertIds = new Set();
const eventList = document.getElementById("events");
const alertList = document.getElementById("alerts");
const connectionLabel = document.getElementById("connection");

const chart = new Chart(document.getElementById("chart"), {
  type: "bar",
  data: {
    labels: severityOrder,
    datasets: [{
      label: "Alerts",
      data: severityOrder.map((severity) => severityCounts[severity]),
      backgroundColor: ["#dc2626", "#f97316", "#eab308", "#3b82f6", "#6b7280"]
    }]
  },
  options: { animation: false, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
});

function prependItem(list, text, detail, className = "") {
  const item = document.createElement("li");
  if (className) item.className = className;
  const heading = document.createElement("div");
  heading.textContent = text;
  const metadata = document.createElement("div");
  metadata.className = "meta";
  metadata.textContent = detail;
  item.append(heading, metadata);
  list.prepend(item);
  while (list.children.length > 100) list.lastElementChild.remove();
}

function addAlert(alert) {
  if (seenAlertIds.has(alert.id)) return;
  seenAlertIds.add(alert.id);
  const severity = String(alert.severity || "info").toLowerCase();
  if (Object.hasOwn(severityCounts, severity)) severityCounts[severity] += 1;
  prependItem(
    alertList,
    `${severity.toUpperCase()} — ${alert.title}`,
    `${alert.triggered_at} · ${alert.src_ip} · ${alert.rule_id}`,
    "alert"
  );
  chart.data.datasets[0].data = severityOrder.map((name) => severityCounts[name]);
  chart.update('none');
}

function addEvent(event) {
  if (seenEventIds.has(event.id)) return;
  seenEventIds.add(event.id);
  const payload = event.payload || {};
  prependItem(
    eventList,
    payload.raw_msg || JSON.stringify(payload),
    `${event.received_at} · ${event.host || "unknown"} · ${event.source || "unknown"} · ${event.severity || "info"}`
  );
  for (const alert of event.alerts || []) addAlert(alert);
}

async function loadRecentEvents() {
  const response = await fetch("/api/events");
  if (response.status === 401) {
    window.location.assign("/login");
    return null;
  }
  if (!response.ok) throw new Error(`Could not load events (${response.status})`);
  const body = await response.json();
  for (const event of body.events) addEvent(event);
  return body.events;
}

async function startStream() {
  let initialCursor = Number(new URLSearchParams(window.location.search).get("after_id"));
  const hasExplicitCursor = new URLSearchParams(window.location.search).has("after_id");
  const savedCursor = Number(localStorage.getItem("siem-dashboard-after-id"));
  const hasSavedCursor = Number.isSafeInteger(savedCursor) && savedCursor >= 0;

  if (!hasExplicitCursor && !hasSavedCursor) {
    const events = await loadRecentEvents();
    if (events === null) return;
    initialCursor = events.length ? events[events.length - 1].id : 0;
  } else {
    initialCursor = hasExplicitCursor ? initialCursor : savedCursor;
  }
  if (!Number.isSafeInteger(initialCursor) || initialCursor < 0) initialCursor = 0;

  const source = new EventSource(`/api/stream?after_id=${initialCursor}`);
  source.addEventListener("open", () => { connectionLabel.textContent = "Live"; });
  source.addEventListener("error", async () => {
    connectionLabel.textContent = "Reconnecting…";
    const response = await fetch("/api/events?limit=1");
    if (response.status === 401) {
      source.close();
      window.location.assign("/login");
    }
  });
  source.addEventListener("event", (message) => {
    const event = JSON.parse(message.data);
    addEvent(event);
    localStorage.setItem("siem-dashboard-after-id", String(event.id));
  });
}

document.getElementById("logout").addEventListener("click", async () => {
  await fetch("/api/logout", { method: "POST" });
  localStorage.removeItem("siem-dashboard-after-id");
  window.location.assign("/login");
});

startStream().catch((error) => {
  connectionLabel.textContent = "Connection error";
  console.error(error);
});
