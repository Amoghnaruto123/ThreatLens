from app.realtime import channel_allowed, valid_channel


def test_valid_channels():
    for good in ("alerts.stream", "indicators.high_severity", "system.health", "incidents.12"):
        assert valid_channel(good)
    for bad in ("incidents.", "incidents.abc", "incidents.-1", "random", "alerts"):
        assert not valid_channel(bad)


def test_channel_permissions_follow_roles():
    assert channel_allowed("soc_analyst", "alerts.stream")
    assert channel_allowed("soc_analyst", "incidents.5")
    assert not channel_allowed("soc_analyst", "system.health")
    assert channel_allowed("security_engineer", "system.health")
    assert channel_allowed("threat_hunter", "indicators.high_severity")
    assert not channel_allowed("executive", "alerts.stream")
    assert not channel_allowed("executive", "incidents.5")
    assert not channel_allowed("administrator", "not.a.channel")
