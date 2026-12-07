import re
from datetime import datetime, timezone

from elasticsearch import ApiError, Elasticsearch, TransportError, helpers
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import SessionLocal
from app.models import Enrichment, Feed, Indicator, IndicatorSource
from app.scoring import severity_label

INDEX = "threatlens-indicators"

MAPPINGS = {
    "properties": {
        "value": {"type": "wildcard"},
        "type": {"type": "keyword"},
        "severity_score": {"type": "integer"},
        "severity_label": {"type": "keyword"},
        "confidence": {"type": "integer"},
        "tlp": {"type": "keyword"},
        "status": {"type": "keyword"},
        "first_seen": {"type": "date"},
        "last_seen": {"type": "date"},
        "sources": {"type": "keyword"},
        "malware": {"type": "keyword"},
        "country": {"type": "keyword"},
        "asn": {"type": "keyword"},
        "hosting": {"type": "boolean"},
        "abuse_confidence": {"type": "integer"},
    }
}

FACETS = {
    "type": {"terms": {"field": "type", "size": 10}},
    "source": {"terms": {"field": "sources", "size": 10}},
    "band": {"terms": {"field": "severity_label", "size": 4}},
    "country": {"terms": {"field": "country", "size": 10}},
    "malware": {"terms": {"field": "malware", "size": 10}},
    "status": {"terms": {"field": "status", "size": 4}},
}

SORT_FIELDS = {"severity_score", "confidence", "last_seen", "first_seen"}


def get_client() -> Elasticsearch:
    return Elasticsearch(Settings().es_url, request_timeout=30)


def escape_wildcard(text: str) -> str:
    return re.sub(r"([\\*?])", r"\\\1", text)


def build_query(
    *, q=None, type=None, source=None, band=None, country=None, status=None,
    malware=None, min_severity=0,
) -> dict:
    filters = []
    if type:
        filters.append({"term": {"type": type}})
    if source:
        filters.append({"term": {"sources": source}})
    if band:
        filters.append({"term": {"severity_label": band}})
    if country:
        filters.append({"term": {"country": country}})
    if status:
        filters.append({"term": {"status": status}})
    if malware:
        filters.append({"term": {"malware": malware}})
    if min_severity:
        filters.append({"range": {"severity_score": {"gte": min_severity}}})
    must = [{"match_all": {}}]
    if q:
        pattern = f"*{escape_wildcard(q)}*"
        must = [
            {
                "bool": {
                    "should": [
                        {"wildcard": {"value": {"value": pattern, "case_insensitive": True}}},
                        {"wildcard": {"malware": {"value": pattern, "case_insensitive": True}}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
    return {"bool": {"must": must, "filter": filters}}


def make_document(r) -> dict:
    return {
        "value": r.value,
        "type": r.type.value,
        "severity_score": r.severity_score,
        "severity_label": severity_label(r.severity_score),
        "confidence": r.confidence,
        "tlp": r.tlp.value,
        "status": r.status.value,
        "first_seen": r.first_seen.isoformat(),
        "last_seen": r.last_seen.isoformat(),
        "sources": sorted(set(r.feeds or [])),
        "malware": sorted({m for m in (r.malware or []) if m}),
        "country": r.country,
        "asn": r.asn,
        "hosting": r.hosting,
        "abuse_confidence": r.abuse,
    }


def ensure_index(es: Elasticsearch) -> None:
    if not es.indices.exists(index=INDEX):
        es.indices.create(
            index=INDEX,
            mappings=MAPPINGS,
            settings={"number_of_shards": 1, "number_of_replicas": 0},
        )


def _rows(db: Session):
    sources = (
        select(
            IndicatorSource.indicator_id.label("iid"),
            func.array_agg(distinct(Feed.name)).label("feeds"),
            func.array_agg(distinct(IndicatorSource.raw["malware"].as_string())).label("malware"),
        )
        .join(Feed, Feed.id == IndicatorSource.feed_id)
        .group_by(IndicatorSource.indicator_id)
        .subquery()
    )
    geo = (
        select(
            Enrichment.indicator_id.label("gid"),
            Enrichment.data["country_code"].as_string().label("country"),
            Enrichment.data["asn"].as_string().label("asn"),
            Enrichment.data["hosting"].as_boolean().label("hosting"),
        )
        .where(Enrichment.provider == "ip-api")
        .subquery()
    )
    abuse = (
        select(
            Enrichment.indicator_id.label("aid"),
            Enrichment.data["abuse_confidence"].as_integer().label("abuse"),
        )
        .where(Enrichment.provider == "abuseipdb")
        .subquery()
    )
    stmt = (
        select(
            Indicator.id, Indicator.value, Indicator.type, Indicator.severity_score,
            Indicator.confidence, Indicator.tlp, Indicator.status,
            Indicator.first_seen, Indicator.last_seen,
            sources.c.feeds, sources.c.malware,
            geo.c.country, geo.c.asn, geo.c.hosting, abuse.c.abuse,
        )
        .outerjoin(sources, sources.c.iid == Indicator.id)
        .outerjoin(geo, geo.c.gid == Indicator.id)
        .outerjoin(abuse, abuse.c.aid == Indicator.id)
    )
    return db.execute(stmt).all()


def reindex_all(db: Session) -> dict:
    try:
        es = get_client()
        ensure_index(es)
        rows = _rows(db)
        actions = (
            {"_op_type": "index", "_index": INDEX, "_id": str(r.id), "_source": make_document(r)}
            for r in rows
        )
        ok, failed = helpers.bulk(es, actions, chunk_size=1000, stats_only=True, raise_on_error=False)
        es.indices.refresh(index=INDEX)
        return {"indexed": ok, "failed": failed}
    except (ApiError, TransportError) as e:
        return {"error": f"{type(e).__name__}: {e}"}


def run_search(
    es: Elasticsearch, *, query: dict, sort: str, order: str, limit: int, offset: int
) -> dict:
    return es.search(
        index=INDEX,
        query=query,
        aggs=FACETS,
        sort=[{sort: {"order": order}}, {"last_seen": {"order": "desc"}}],
        from_=offset,
        size=limit,
        track_total_hits=True,
    )


def main() -> None:
    with SessionLocal() as db:
        print(reindex_all(db))


if __name__ == "__main__":
    main()
