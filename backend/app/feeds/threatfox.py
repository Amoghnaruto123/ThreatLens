from app.feeds.base import FeedAdapter, FeedError, build, parse_time, require_abusech_key
from app.models import IndicatorType

TYPE_MAP = {
    "ip:port": IndicatorType.ip,
    "domain": IndicatorType.domain,
    "url": IndicatorType.url,
    "md5_hash": IndicatorType.hash_md5,
    "sha1_hash": IndicatorType.hash_sha1,
    "sha256_hash": IndicatorType.hash_sha256,
}


class ThreatFoxAdapter(FeedAdapter):
    name = "ThreatFox"
    default_url = "https://threatfox-api.abuse.ch/api/v1/"
    credentials_ref = "ABUSECH_AUTH_KEY"

    def fetch(self, client, url):
        key = require_abusech_key()
        response = client.post(
            url, headers={"Auth-Key": key}, json={"query": "get_iocs", "days": 3}
        )
        response.raise_for_status()
        data = response.json()
        status = data.get("query_status")
        if status == "no_result":
            return []
        if status != "ok":
            raise FeedError(f"ThreatFox returned query_status={status}")
        results = []
        for row in data.get("data", []):
            kind = TYPE_MAP.get(row.get("ioc_type"))
            if kind is None:
                continue
            value = row.get("ioc", "")
            if kind == IndicatorType.ip:
                value = value.rsplit(":", 1)[0]
            confidence = row.get("confidence_level")
            item = build(
                kind,
                value,
                50 if confidence is None else confidence,
                parse_time(row.get("first_seen")),
                parse_time(row.get("last_seen")),
                {
                    "category": row.get("threat_type"),
                    "malware": row.get("malware_printable"),
                    "tags": row.get("tags"),
                    "ioc_type": row.get("ioc_type"),
                },
            )
            if item:
                results.append(item)
        return results
