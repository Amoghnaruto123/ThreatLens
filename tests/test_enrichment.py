from app.enrichment.geo import chunked, is_public_ip, normalize_geo


def test_public_and_private_ips():
    assert is_public_ip("8.8.8.8")
    assert not is_public_ip("10.0.0.1")
    assert not is_public_ip("192.168.1.5")
    assert not is_public_ip("127.0.0.1")
    assert not is_public_ip("::1")
    assert not is_public_ip("not-an-ip")


def test_chunked_splits_evenly_and_keeps_remainder():
    parts = list(chunked(range(250), 100))
    assert [len(p) for p in parts] == [100, 100, 50]
    assert list(chunked([], 100)) == []


def test_normalize_geo_success():
    item = {
        "status": "success", "country": "Germany", "countryCode": "DE", "regionName": "Hesse",
        "city": "Frankfurt", "lat": 50.1, "lon": 8.7, "isp": "Example", "org": "Example Org",
        "as": "AS64500 Example", "asname": "EXAMPLE", "hosting": True, "proxy": False,
        "query": "203.0.113.9",
    }
    out = normalize_geo(item)
    assert out["status"] == "success"
    assert out["country_code"] == "DE"
    assert out["asn"] == "AS64500 Example"
    assert out["hosting"] is True


def test_normalize_geo_failure_keeps_message():
    assert normalize_geo({"status": "fail", "message": "reserved range"}) == {
        "status": "fail",
        "message": "reserved range",
    }
