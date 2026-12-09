import re
from collections import Counter
from datetime import datetime, timezone

from elasticsearch import ApiError, Elasticsearch, TransportError, helpers
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import SessionLocal
from app.models import (
    Enrichment, Feed, Indicator, IndicatorSource, IndicatorTag, IndicatorTechnique, SecurityEvent, Tag,
)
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
        "tags": {"type": "keyword"},
        "techniques": {"type": "keyword"},
    }
}

FACETS = {
    "type": {"terms": {"field": "type", "size": 10}},
    "source": {"terms": {"field": "sources", "size": 10}},
    "band": {"terms": {"field": "severity_label", "size": 4}},
    "country": {"terms": {"field": "country", "size": 10}},
    "malware": {"terms": {"field": "malware", "size": 10}},
    "status": {"terms": {"field": "status", "size": 4}},
    "tag": {"terms": {"field": "tags", "size": 10}},
    "technique": {"terms": {"field": "techniques", "size": 10}},
}

SORT_FIELDS = {"severity_score", "confidence", "last_seen", "first_seen"}


def get_client() -> Elasticsearch:
    return Elasticsearch(Settings().es_url, request_timeout=30)


def escape_wildcard(text: str) -> str:
    return re.sub(r"([\\*?])", r"\\\1", text)


def build_query(
    *, q=None, type=None, source=None, band=None, country=None, status=None,
    malware=None, min_severity=0, tag=None, technique=None,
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
    if tag:
        filters.append({"term": {"tags": tag}})
    if technique:
        filters.append({"term": {"techniques": technique}})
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


def malware_canonical_map(rows) -> dict:
    """Pick one spelling per malware family (feeds disagree on case), using the most common one."""
    counts: dict = {}
    for r in rows:
        for name in r.malware or []:
            if name:
                counts.setdefault(name.casefold(), Counter())[name] += 1
    return {key: c.most_common(1)[0][0] for key, c in counts.items()}


def canonical_malware(names, canonical=None) -> list:
    out: dict = {}
    for name in names or []:
        if name:
            key = name.casefold()
            out.setdefault(key, (canonical or {}).get(key, name))
    return sorted(out.values())


def make_document(r, canonical=None) -> dict:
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
        "malware": canonical_malware(r.malware, canonical),
        "country": r.country,
        "asn": r.asn,
        "hosting": r.hosting,
        "abuse_confidence": r.abuse,
    }


def load_labels(db: Session):
    tags: dict = {}
    techniques: dict = {}
    for iid, name in db.execute(
        select(IndicatorTag.indicator_id, Tag.name).join(Tag, Tag.id == IndicatorTag.tag_id)
    ):
        tags.setdefault(iid, []).append(name)
    for iid, tid in db.execute(
        select(IndicatorTechnique.indicator_id, IndicatorTechnique.technique_id)
    ):
        techniques.setdefault(iid, []).append(tid)
    return tags, techniques


def with_labels(doc: dict, iid, tags: dict, techniques: dict) -> dict:
    doc["tags"] = sorted(tags.get(iid, []))
    doc["techniques"] = sorted(techniques.get(iid, []))
    return doc


def patch_document(indicator_id, fields: dict) -> None:
    """Best-effort immediate update of one indexed document; the periodic reindex is the safety net."""
    try:
        get_client().update(index=INDEX, id=str(indicator_id), doc=fields)
    except (ApiError, TransportError):
        pass


EVENTS_INDEX = "threatlens-events"
EVENT_MAPPINGS = {
    "properties": {
        "occurred_at": {"type": "date"},
        "source": {"type": "keyword"},
        "host": {"type": "keyword"},
        "observable": {"type": "wildcard"},
        "observable_type": {"type": "keyword"},
        "action": {"type": "keyword"},
        "matched": {"type": "boolean"},
        "matched_indicator_id": {"type": "keyword"},
        "severity_score": {"type": "integer"},
        "severity_label": {"type": "keyword"},
    }
}
EVENT_FACETS = {
    "matched": {"terms": {"field": "matched", "size": 2}},
    "source": {"terms": {"field": "source", "size": 10}},
    "action": {"terms": {"field": "action", "size": 5}},
    "observable_type": {"terms": {"field": "observable_type", "size": 10}},
    "host": {"terms": {"field": "host", "size": 10}},
}


def build_event_query(*, q=None, source=None, host=None, action=None, observable_type=None, matched=None) -> dict:
    filters = []
    for field, value in (("source", source), ("host", host), ("action", action), ("observable_type", observable_type)):
        if value:
            filters.append({"term": {field: value}})
    if matched is not None:
        filters.append({"term": {"matched": matched}})
    must = [{"match_all": {}}]
    if q:
        pattern = f"*{escape_wildcard(q)}*"
        must = [
            {
                "bool": {
                    "should": [
                        {"wildcard": {"observable": {"value": pattern, "case_insensitive": True}}},
                        {"wildcard": {"host": {"value": pattern, "case_insensitive": True}}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        ]
    return {"bool": {"must": must, "filter": filters}}


def make_event_document(e, score) -> dict:
    return {
        "occurred_at": e.occurred_at.isoformat(),
        "source": e.source,
        "host": e.host,
        "observable": e.observable,
        "observable_type": e.observable_type,
        "action": e.action,
        "matched": e.matched_indicator_id is not None,
        "matched_indicator_id": str(e.matched_indicator_id) if e.matched_indicator_id else None,
        "severity_score": score,
        "severity_label": severity_label(score) if score is not None else None,
    }


def _event_rows(db: Session, since_id: int = 0):
    return db.execute(
        select(SecurityEvent, Indicator.severity_score)
        .outerjoin(Indicator, Indicator.id == SecurityEvent.matched_indicator_id)
        .where(SecurityEvent.id >= since_id)
    ).all()


def _index_events(es: Elasticsearch, rows) -> tuple[int, int]:
    if not es.indices.exists(index=EVENTS_INDEX):
        es.indices.create(
            index=EVENTS_INDEX,
            mappings=EVENT_MAPPINGS,
            settings={"number_of_shards": 1, "number_of_replicas": 0},
        )
    actions = (
        {"_op_type": "index", "_index": EVENTS_INDEX, "_id": str(e.id), "_source": make_event_document(e, score)}
        for e, score in rows
    )
    ok, failed = helpers.bulk(es, actions, chunk_size=1000, stats_only=True, raise_on_error=False)
    es.indices.refresh(index=EVENTS_INDEX)
    return ok, failed


def index_events_since(db: Session, since_id: int) -> None:
    """Best-effort: make freshly ingested events searchable straight away. The periodic reindex is the safety net."""
    try:
        rows = _event_rows(db, since_id)
        if rows:
            _index_events(get_client(), rows)
    except (ApiError, TransportError):
        pass


def ensure_index(es: Elasticsearch) -> None:
    if es.indices.exists(index=INDEX):
        es.indices.put_mapping(index=INDEX, properties=MAPPINGS["properties"])
    else:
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
        canonical = malware_canonical_map(rows)
        tags, techniques = load_labels(db)
        actions = (
            {"_op_type": "index", "_index": INDEX, "_id": str(r.id), "_source": with_labels(make_document(r, canonical), r.id, tags, techniques)}
            for r in rows
        )
        ok, failed = helpers.bulk(es, actions, chunk_size=1000, stats_only=True, raise_on_error=False)
        es.indices.refresh(index=INDEX)
        ev_ok, ev_failed = _index_events(es, _event_rows(db))
        return {"indexed": ok, "failed": failed, "events_indexed": ev_ok, "events_failed": ev_failed}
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
