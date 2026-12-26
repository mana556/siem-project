import ipaddress
import re
from pathlib import Path

import yaml


RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
GROUP_BY_FIELDS = {"source_ip", "agent_id"}
HTTP_SOURCES = {"web", "apache2", "apache_access", "nginx"}
ACCESS_REQUEST_RE = re.compile(
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[^"]+)?'
    r'"\s+(?P<status>\d{3})(?:\s|$)',
    re.IGNORECASE,
)
ACCESS_USER_AGENT_RE = re.compile(r'"[^"]*"\s+"(?P<user_agent>[^"]*)"\s*$')
SSH_FAILURE_RE = re.compile(
    r"\bsshd(?:-\w+)?(?:\[\d+\])?:.*\bFailed (?:password|publickey)\b",
    re.IGNORECASE,
)
FTP_FAILURE_RE = re.compile(
    r"\b(?:ftp|vsftpd|proftpd)\b.*\b(?:fail(?:ed|ure)?|invalid|authentication failure)\b",
    re.IGNORECASE,
)
SUDO_FAILURE_RE = re.compile(
    r"(?:\bsudo(?:\[\d+\])?:.*\b(?:authentication failure|incorrect password"
    r"|not in (?:the )?sudoers)\b|\bpam_unix\(sudo:auth\):.*"
    r"\bauthentication failure\b)",
    re.IGNORECASE,
)
WINDOWS_LOGON_FAILURE_RE = re.compile(
    r"\b(?:event_id\s*=\s*4625|event\s+id\s*:\s*4625)\b",
    re.IGNORECASE,
)
WINDOWS_SOURCE_ADDRESS_RE = re.compile(
    r"\bSource Network Address\s*:\s*(?P<address>[0-9a-f:.]+)",
    re.IGNORECASE,
)


def load_rules(directory=RULES_DIR):
    rules = []
    for path in sorted(Path(directory).glob("*.yml")):
        with path.open(encoding="utf-8") as rule_file:
            rule = yaml.safe_load(rule_file)
        if not isinstance(rule, dict):
            raise ValueError(f"Rule file must contain a YAML mapping: {path}")
        if not all(key in rule for key in ("id", "title", "severity", "condition")):
            raise ValueError(f"Rule is missing required metadata: {path}")
        condition = rule["condition"]
        if not isinstance(condition, dict) or not isinstance(
            condition.get("event_type"), str
        ):
            raise ValueError(f"Rule has an invalid condition: {path}")
        group_by = rule.get("group_by", ["source_ip"])
        if isinstance(group_by, str):
            group_by = [group_by]
        if (
            not isinstance(group_by, list)
            or not group_by
            or any(
                not isinstance(field, str) or field not in GROUP_BY_FIELDS
                for field in group_by
            )
        ):
            raise ValueError(f"Rule has an invalid group_by: {path}")
        window = condition.get("window_seconds", 60)
        threshold = condition.get(
            "distinct_ports_threshold", condition.get("threshold", 1)
        )
        if not isinstance(window, int) or window < 1:
            raise ValueError(f"Rule has an invalid window_seconds: {path}")
        if not isinstance(threshold, int) or threshold < 1:
            raise ValueError(f"Rule has an invalid threshold: {path}")
        rules.append(rule)
    if not rules:
        raise FileNotFoundError(f"No YAML detection rules found in {directory}")
    return rules


def normalize_event(payload, outer_source=None):
    raw_msg = str(payload.get("raw_msg") or "")
    source = payload.get("source") or outer_source or ""
    source_ip = payload.get("source_ip") or payload.get("src_ip")
    event = dict(payload)
    event["source_ip"] = source_ip

    if event.get("event_type"):
        return event

    if SSH_FAILURE_RE.search(raw_msg):
        event.update(event_type="auth_failure", service="ssh")
        return event

    if FTP_FAILURE_RE.search(raw_msg):
        event.update(event_type="auth_failure", service="ftp")
        return event

    if SUDO_FAILURE_RE.search(raw_msg):
        event.update(event_type="auth_failure", service="sudo")
        return event

    if source == "windows" and WINDOWS_LOGON_FAILURE_RE.search(raw_msg):
        event.update(event_type="auth_failure", service="windows")
        address = WINDOWS_SOURCE_ADDRESS_RE.search(raw_msg)
        if address:
            try:
                event["source_ip"] = str(
                    ipaddress.ip_address(address.group("address"))
                )
            except ValueError:
                pass
        return event

    if source in HTTP_SOURCES or ACCESS_REQUEST_RE.search(raw_msg):
        request = ACCESS_REQUEST_RE.search(raw_msg)
        if request:
            user_agent = ACCESS_USER_AGENT_RE.search(raw_msg)
            event.update(
                event_type="http_request",
                method=request.group("method").upper(),
                path=request.group("path"),
                status_code=int(request.group("status")),
                user_agent=user_agent.group("user_agent") if user_agent else "",
            )
            return event

    return None


def event_matches_rule(event, condition):
    if event.get("event_type") != condition["event_type"]:
        return False
    if "service" in condition and event.get("service") != condition["service"]:
        return False
    if "method" in condition:
        methods = condition["method"]
        if not isinstance(methods, list):
            methods = [methods]
        if event.get("method") not in methods:
            return False
    if "status_code" in condition:
        statuses = condition["status_code"]
        if not isinstance(statuses, list):
            statuses = [statuses]
        if event.get("status_code") not in statuses:
            return False
    if "user_agent_contains" in condition:
        user_agent = str(event.get("user_agent") or "")
        if condition["user_agent_contains"].lower() not in user_agent.lower():
            return False
    if "path_contains" in condition:
        paths = condition["path_contains"]
        if not isinstance(paths, list):
            paths = [paths]
        if not any(path in str(event.get("path") or "") for path in paths):
            return False
    return True


def max_rule_window(rules):
    return max(
        (rule["condition"].get("window_seconds", 60) for rule in rules),
        default=0,
    )
