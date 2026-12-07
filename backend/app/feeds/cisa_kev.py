from app.feeds.base import FeedAdapter, build, parse_time
from app.models import IndicatorType


class CisaKevAdapter(FeedAdapter):
    name = "CISA KEV"
    default_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    default_schedule_minutes = 1440

    def fetch(self, client, url):
        response = client.get(url)
        response.raise_for_status()
        results = []
        for row in response.json().get("vulnerabilities") or []:
            ransomware = str(row.get("knownRansomwareCampaignUse", "")).lower() == "known"
            added = parse_time(row.get("dateAdded"))
            item = build(
                IndicatorType.cve,
                row.get("cveID") or "",
                100 if ransomware else 95,
                added,
                added,
                {
                    "category": "exploited_vulnerability",
                    "vendor": row.get("vendorProject"),
                    "product": row.get("product"),
                    "name": row.get("vulnerabilityName"),
                    "ransomware_use": row.get("knownRansomwareCampaignUse"),
                    "due_date": row.get("dueDate"),
                },
            )
            if item:
                results.append(item)
        return results
