from datetime import datetime, timezone

from app.feeds.base import FeedAdapter, build
from app.models import IndicatorType


class OpenPhishAdapter(FeedAdapter):
    name = "OpenPhish"
    default_url = "https://openphish.com/feed.txt"
    default_schedule_minutes = 720

    def fetch(self, client, url):
        response = client.get(url)
        response.raise_for_status()
        now = datetime.now(timezone.utc)
        results = []
        for line in response.text.splitlines():
            line = line.strip()
            if not line.lower().startswith(("http://", "https://")):
                continue
            item = build(IndicatorType.url, line, 70, now, now, {"category": "phishing"})
            if item:
                results.append(item)
        return results
