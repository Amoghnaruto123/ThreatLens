from app.feeds.base import FeedAdapter, build, parse_time
from app.models import IndicatorType


class FeodoAdapter(FeedAdapter):
    name = "Feodo Tracker"
    default_url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

    def fetch(self, client, url):
        response = client.get(url)
        response.raise_for_status()
        data = response.json()
        if isinstance(data, dict):
            data = data.get("data", [])
        results = []
        for row in data:
            online = str(row.get("status", "")).lower() == "online"
            item = build(
                IndicatorType.ip,
                row.get("ip_address", ""),
                85 if online else 65,
                parse_time(row.get("first_seen")),
                parse_time(row.get("last_online")),
                {
                    "category": "botnet_c2",
                    "port": row.get("port"),
                    "status": row.get("status"),
                    "malware": row.get("malware"),
                    "country": row.get("country"),
                    "as_number": row.get("as_number"),
                    "as_name": row.get("as_name"),
                },
            )
            if item:
                results.append(item)
        return results
