import json
import sqlite3
import subprocess
import threading


SUPPORTED_CHANNELS = frozenset({"Application", "Security", "System"})
MAX_EVENTS_PER_POLL = 100
POLL_INTERVAL_SEC = 2
CHECKPOINT_PREFIX = "windows-eventlog:"


class WindowsEventLogError(RuntimeError):
    pass


def _powershell_query(channel, last_record_id):
    if channel not in SUPPORTED_CHANNELS:
        raise ValueError(f"Unsupported Windows Event Log channel: {channel}")
    after_id = -1 if last_record_id is None else int(last_record_id)
    if after_id < -1:
        raise ValueError("last_record_id must be non-negative")

    return f"""
$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
$channel = '{channel}'
$lastRecordId = {after_id}
$latestRecordId = 0
try {{
    $latest = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop
    if ($latest) {{ $latestRecordId = [long]$latest.RecordId }}
}} catch {{
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {{ throw }}
}}
$reset = $lastRecordId -gt $latestRecordId
if ($lastRecordId -lt 0) {{
    $afterRecordId = $latestRecordId
}} elseif ($reset) {{
    $afterRecordId = 0
}} else {{
    $afterRecordId = $lastRecordId
}}
$events = @()
if ($afterRecordId -lt $latestRecordId) {{
    $xpath = "*[System[EventRecordID > $afterRecordId]]"
    try {{
        $events = @(Get-WinEvent -LogName $channel -FilterXPath $xpath `
            -MaxEvents {MAX_EVENTS_PER_POLL} -Oldest -ErrorAction Stop)
    }} catch {{
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {{ throw }}
    }}
}}
$items = @($events | ForEach-Object {{
    [ordered]@{{
        record_id = [long]$_.RecordId
        event_id = [int]$_.Id
        time_created_utc = $_.TimeCreated.ToUniversalTime().ToString('o')
        provider = [string]$_.ProviderName
        message = [string]$_.Message
    }}
}})
$result = [ordered]@{{
    latest_record_id = $latestRecordId
    reset = $reset
    events = $items
}}
ConvertTo-Json -InputObject $result -Depth 4 -Compress
"""


def _query_events(channel, last_record_id):
    result = subprocess.run(
        [
            "powershell.exe",
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _powershell_query(channel, last_record_id),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or "PowerShell returned an error."
        raise WindowsEventLogError(
            f"Could not read Windows Event Log channel {channel}: {detail}"
        )

    try:
        data = json.loads(result.stdout)
        latest_record_id = int(data["latest_record_id"])
        events = data.get("events") or []
        parsed_events = [
            {
                "record_id": int(event["record_id"]),
                "event_id": int(event["event_id"]),
                "time_created_utc": str(event["time_created_utc"]),
                "provider": str(event["provider"]),
                "message": str(event["message"]),
            }
            for event in events
        ]
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise WindowsEventLogError(
            f"Invalid response reading Windows Event Log channel {channel}."
        ) from exc

    return {
        "latest_record_id": latest_record_id,
        "reset": bool(data.get("reset", False)),
        "events": parsed_events,
    }


class WindowsEventCollector(threading.Thread):
    """Polls one Windows Event Log channel and checkpoints it with the spool."""

    def __init__(
        self,
        channel,
        spool,
        poll=POLL_INTERVAL_SEC,
    ):
        if channel not in SUPPORTED_CHANNELS:
            raise ValueError(f"Unsupported Windows Event Log channel: {channel}")
        super().__init__(daemon=True)
        self.channel = channel
        self.checkpoint_name = f"{CHECKPOINT_PREFIX}{channel}"
        self.spool = spool
        self.poll = poll
        self.stop_event = threading.Event()
        self.last_error = None

    def stop(self):
        self.stop_event.set()

    def _poll_once(self):
        checkpoint = self.spool.get_checkpoint(self.checkpoint_name)
        result = _query_events(self.channel, checkpoint)

        if checkpoint is None:
            self.spool.set_checkpoint(
                self.checkpoint_name, result["latest_record_id"]
            )
            return

        if result["reset"] and not result["events"]:
            self.spool.set_checkpoint(
                self.checkpoint_name, result["latest_record_id"]
            )

        for event in result["events"]:
            message = (
                f"Windows Event Log channel={self.channel} "
                f"event_id={event['event_id']} record_id={event['record_id']} "
                f"provider={event['provider']} time={event['time_created_utc']} "
                f"{event['message']}"
            ).rstrip()
            self.spool.add_with_checkpoint(
                "windows",
                message,
                self.checkpoint_name,
                event["record_id"],
                ts_utc=event["time_created_utc"],
            )

    def run(self):
        error_delay = self.poll
        while not self.stop_event.is_set():
            try:
                self._poll_once()
            except (
                OSError,
                sqlite3.Error,
                subprocess.TimeoutExpired,
                WindowsEventLogError,
            ) as exc:
                message = str(exc)
                if message != self.last_error:
                    print(f"[eventlog] {self.channel}: {message}", flush=True)
                    self.last_error = message
                self.stop_event.wait(error_delay)
                error_delay = min(error_delay * 2, 60)
            else:
                self.last_error = None
                error_delay = self.poll
                self.stop_event.wait(self.poll)
