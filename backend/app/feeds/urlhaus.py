from app.feeds.base import FeedAdapter, FeedError, build, parse_time, require_abusech_key
from app.models import IndicatorType


class URLhausAdapter(FeedAdapter):
    name = "URLhaus"
    default_url = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
    credentials_ref = "ABUSECH_AUTH_KEY"

    def fetch(self, client, url):
        key = require_abusech_key()
        response = client.get(url, headers={"Auth-Key": key})
        response.raise_for_status()
        data = response.json()
        status = data.get("query_status")
        if status == "no_results":
            return []
        if status != "ok":
            raise FeedError(f"URLhaus returned query_status={status}")
        results = []
        for row in data.get("urls", []):
            online = str(row.get("url_status", "")).lower() == "online"
            added = parse_time(row.get("date_added"))
            item = build(
                IndicatorType.url,
                row.get("url", ""),
                80 if online else 55,
                added,
                added,
                {
                    "category": "malware_distribution",
                    "url_status": row.get("url_status"),
                    "threat": row.get("threat"),
                    "tags": row.get("tags"),
                },
            )
            if item:
                results.append(item)
        return results
