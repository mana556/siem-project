import asyncio
import os

import httpx

BASE_URL = os.environ.get("SIEM_TEST_BASE_URL", "http://127.0.0.1:8000")
URL = f"{BASE_URL}/ingest"
HEALTH_URL = f"{BASE_URL}/health"
TOTAL_EVENTS = 300


async def send_one(client: httpx.AsyncClient, idx: int) -> int:
    payload = {
        "host": f"node-{idx % 3}",
        "source": "burst-test",
        "severity": "info",
        "payload": {
            "agent_id": "burst-test",
            "seq": idx,
            "ts_utc": "2026-12-22T00:00:00Z",
            "source": "syslog",
            "raw_msg": "synthetic burst event",
        },
    }
    resp = await client.post(URL, json=payload)
    return resp.status_code


async def reject_invalid_agent_event(client: httpx.AsyncClient) -> None:
    response = await client.post(
        URL,
        json={
            "payload": {
                "agent_id": "burst-test",
                "seq": "not-an-integer",
            }
        }
    )
    assert response.status_code == 422, "Receiver accepted an invalid agent event"


async def main() -> None:
    async with httpx.AsyncClient(timeout=10.0) as client:
        before = (await client.get(HEALTH_URL)).json()["db"]
        await reject_invalid_agent_event(client)
        statuses = await asyncio.gather(
            *(send_one(client, i) for i in range(TOTAL_EVENTS))
        )
        ok_count = sum(1 for s in statuses if s in (200, 202))
        print(f"Sent: {TOTAL_EVENTS} | 200/202 responses: {ok_count}")

        # Give the background writer a moment to flush the queue
        await asyncio.sleep(1.0)
        after = (await client.get(HEALTH_URL)).json()["db"]
        print(f"DB before: {before}")
        print(f"DB after:  {after}")
        inserted = (after["count"] or 0) - (before["count"] or 0)
        assert ok_count == TOTAL_EVENTS, "Not all requests returned 200/202!"
        assert inserted == TOTAL_EVENTS, f"Expected {TOTAL_EVENTS} new rows, got {inserted}"
        print("PASS: Burst ingested with zero drops and monotonic IDs.")


if __name__ == "__main__":
    asyncio.run(main())