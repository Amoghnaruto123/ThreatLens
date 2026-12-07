"""Manual end-to-end check of the ThreatLens WebSocket: run while the API is up on port 8001."""
import getpass
import json
import time

import httpx
from websockets.sync.client import connect

BASE = "http://127.0.0.1:8001/api/v1"
WS = "ws://127.0.0.1:8001/api/v1/ws"


def show(raw: str) -> None:
 print("<-", json.dumps(json.loads(raw)))


def main() -> None:
    password = getpass.getpass("Admin password: ")
    token = httpx.post(f"{BASE}/auth/login", data={"username": "admin", "password": password}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    with connect(WS) as ws:
        ws.send(json.dumps({"token": token}))
        show(ws.recv(timeout=5))
        ws.send(json.dumps({"subscribe": ["incidents.1", "system.health", "nonsense"]}))
        show(ws.recv(timeout=5))

        linked_ip = httpx.get(f"{BASE}/incidents/1", headers=headers).json()["indicators"][0]["value"]
        feodo = httpx.get(f"{BASE}/search?source=Feodo%20Tracker&limit=5", headers=headers).json()["items"]
        fresh_ip = next(i["value"] for i in feodo if i["value"] != linked_ip)
        events = {"events": [
            {"source": "firewall", "host": "WS-031", "observable": linked_ip, "observable_type": "ip", "action": "blocked"},
            {"source": "firewall", "host": "WS-031", "observable": fresh_ip, "observable_type": "ip", "action": "allowed"},
        ]}
        print("POST /events ->", httpx.post(f"{BASE}/events", headers=headers, json=events).json())

        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                show(ws.recv(timeout=max(0.1, deadline - time.time())))
            except TimeoutError:
                break

    with connect(WS) as ws:
        ws.send(json.dumps({"token": "not-a-real-token"}))
        show(ws.recv(timeout=5))


if __name__ == "__main__":
    main()
