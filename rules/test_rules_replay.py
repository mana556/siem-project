import glob
import ipaddress
import os
import time
import uuid
from collections import defaultdict
from urllib.parse import urlsplit

import httpx
import yaml

INGEST_URL = os.getenv("SIEM_INGEST_URL", "http://127.0.0.1:8000/ingest")
ALERTS_URL = f"{INGEST_URL.rsplit('/', 1)[0]}/alerts"
INGEST_TOKEN = os.getenv("SIEM_INGEST_TOKEN")


def require_secure_ingest_url(url):
    parsed_url = urlsplit(url)
    if parsed_url.scheme == "https" and parsed_url.hostname:
        return
    if parsed_url.scheme == "http" and parsed_url.hostname:
        try:
            is_loopback = ipaddress.ip_address(parsed_url.hostname).is_loopback
        except ValueError:
            is_loopback = parsed_url.hostname.lower() == "localhost"
        if is_loopback:
            return
    raise ValueError("Remote rule-replay URLs must use HTTPS.")


def load_rules(path="rules/*.yml"):
    rules = []
    for file in sorted(glob.glob(path)):
        with open(file, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        if not isinstance(data, dict) or "condition" not in data:
            print(f"Skipping invalid/empty rule file: {file}")
            continue
        rules.append(data)
    return rules


def build_lab_events(ssh_ip, nikto_ip, scanner_ip):
    events = []

    # Hydra SSH brute-force (10+ auth_failure on ssh -> RULE-001)
    for i in range(12):
        events.append({
            "source_ip": ssh_ip,
            "event_type": "auth_failure",
            "service": "ssh",
            "message": f"Failed password for root from {ssh_ip} port {40000 + i} ssh2",
        })

    # Hydra HTTP login brute-force (15+ POST 401/403 -> RULE-002)
    for _ in range(16):
        events.append({
            "source_ip": ssh_ip,
            "event_type": "http_request",
            "method": "POST",
            "status_code": 401,
            "path": "/login",
            "user_agent": "Mozilla/5.0 (Hydra)",
        })

    # Nikto User-Agent + sensitive path probe -> RULE-003 & RULE-005
    for path in ["/.env", "/.git/HEAD", "/admin", "/phpmyadmin"]:
        events.append({
            "source_ip": nikto_ip,
            "event_type": "http_request",
            "method": "GET",
            "status_code": 403,
            "path": path,
            "user_agent": "Mozilla/5.00 (Nikto/2.5.0)",
        })

    # Nikto 404 burst (25+ 404s -> RULE-004)
    for i in range(26):
        events.append({
            "source_ip": nikto_ip,
            "event_type": "http_request",
            "method": "GET",
            "status_code": 404,
            "path": f"/nonexistent_{i}",
            "user_agent": "Mozilla/5.00 (Nikto/2.5.0)",
        })

    # Hydra FTP brute-force (10+ auth_failure on ftp -> RULE-006)
    for i in range(12):
        events.append({
            "source_ip": ssh_ip,
            "event_type": "auth_failure",
            "service": "ftp",
            "message": f"FTP login failed for anonymous from {ssh_ip}:{50000 + i}",
        })

    # HTTP method enumeration (5+ OPTIONS/TRACE/PUT/DELETE -> RULE-007)
    methods = ["OPTIONS", "TRACE", "PUT", "DELETE", "OPTIONS", "TRACE"]
    for method in methods:
        events.append({
            "source_ip": nikto_ip,
            "event_type": "http_request",
            "method": method,
            "status_code": 405,
            "path": "/",
            "user_agent": "Mozilla/5.00 (Nikto/2.5.0)",
        })

    # Multi-port service discovery (15+ distinct ports -> RULE-008)
    for port in range(1, 21):
        events.append({
            "source_ip": scanner_ip,
            "event_type": "connection_attempt",
            "dst_port": port,
            "message": f"Connection attempt from {scanner_ip} to port {port}",
        })

    return events


def evaluate_rules(rules, events):
    alerts = []
    for rule in rules:
        cond = rule["condition"]
        matches = 0
        ports_by_ip = defaultdict(set)

        for ev in events:
            if ev.get("event_type") != cond.get("event_type"):
                continue
            if "service" in cond and ev.get("service") != cond["service"]:
                continue
            if "method" in cond:
                allowed = cond["method"] if isinstance(cond["method"], list) else [cond["method"]]
                if ev.get("method") not in allowed:
                    continue
            if "status_code" in cond and ev.get("status_code") not in cond["status_code"]:
                continue
            if (
                "user_agent_contains" in cond
                and cond["user_agent_contains"].lower() not in ev.get("user_agent", "").lower()
            ):
                continue
            if "path_contains" in cond and not any(p in ev.get("path", "") for p in cond["path_contains"]):
                continue

            matches += 1
            if "dst_port" in ev and "source_ip" in ev:
                ports_by_ip[ev["source_ip"]].add(ev["dst_port"])

        triggered = False
        detail = f"matched {matches} events"

        if "distinct_ports_threshold" in cond:
            max_ports = max((len(ports) for ports in ports_by_ip.values()), default=0)
            if max_ports >= cond["distinct_ports_threshold"]:
                triggered = True
                detail = f"matched {matches} events across {max_ports} distinct ports"
        else:
            threshold = cond.get("threshold", 1)
            if matches >= threshold:
                triggered = True

        if triggered:
            alerts.append({
                "rule_id": rule["id"],
                "title": rule["title"],
                "mitre_tactic": rule["mitre_tactic"],
                "severity": rule["severity"],
                "detail": detail,
            })
    return alerts


def main():
    if not INGEST_TOKEN:
        raise RuntimeError("Set SIEM_INGEST_TOKEN before running the rule replay.")
    require_secure_ingest_url(INGEST_URL)

    rules = load_rules()
    print(f"Loaded {len(rules)} rules from rules/")

    network = uuid.uuid4().int
    network_prefix = f"10.{(network >> 16) & 255}.{(network >> 8) & 255}"
    ssh_ip = f"{network_prefix}.50"
    nikto_ip = f"{network_prefix}.60"
    scanner_ip = f"{network_prefix}.70"
    events = build_lab_events(ssh_ip, nikto_ip, scanner_ip)
    agent_id = f"rule-replay-{network & 0xFFFFFFFF:x}"
    sent = 0
    with httpx.Client(
        timeout=5.0,
        headers={"Authorization": f"Bearer {INGEST_TOKEN}"},
    ) as client:
        previous = client.get(
            ALERTS_URL, params={"limit": 1}
        ).json()["alerts"]
        after_id = previous[0]["id"] if previous else 0

        for seq, ev in enumerate(events, start=1):
            payload = dict(ev)
            payload.update(
                agent_id=agent_id,
                seq=seq,
                ts_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                source="app",
                raw_msg=ev.get("message") or f"Synthetic rule replay event {seq}",
                src_ip=ev["source_ip"],
            )
            r = client.post(
                INGEST_URL,
                json={
                    "host": agent_id,
                    "source": "app",
                    "severity": "info",
                    "payload": payload,
                },
            )
            if r.status_code in (200, 202):
                sent += 1
        live_alerts = client.get(
            ALERTS_URL,
            params={"after_id": after_id, "limit": 500},
        ).json()["alerts"]
    print(f"Replayed {sent}/{len(events)} events to {INGEST_URL}\n")

    expected_alerts = evaluate_rules(rules, events)
    print(f"Triggered Live Alerts ({len(live_alerts)}):")
    for a in live_alerts:
        print(
            f"  [{a['severity'].upper()}] {a['rule_id']} "
            f"({a['mitre_tactic']}) - {a['title']} ({a['detail']})"
        )
    expected_ids = {alert["rule_id"] for alert in expected_alerts}
    live_ids = {alert["rule_id"] for alert in live_alerts}
    missing = expected_ids - live_ids
    if sent != len(events) or missing:
        raise SystemExit(
            f"Replay failed: sent={sent}/{len(events)}, missing live rules={sorted(missing)}"
        )


if __name__ == "__main__":
    main()