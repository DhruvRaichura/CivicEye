from tests.conftest import auth_headers_for


def test_soc_unmatched_event_creates_no_alert(client, owner_user):
    headers = auth_headers_for(owner_user)
    resp = client.post(
        "/api/v1/soc/events",
        json={
            "source": "firewall",
            "event_type": "connection_allowed",
            "src_ip": "198.51.100.10",
            "severity": "low",
        },
        headers=headers,
    )
    assert resp.status_code == 201
    assert resp.json()["ioc_matches"] == []

    alerts = client.get("/api/v1/soc/alerts", headers=headers).json()
    assert alerts == []


def test_soc_ioc_match_and_repeated_escalation(client, owner_user, other_user):
    owner_headers = auth_headers_for(owner_user)
    other_headers = auth_headers_for(other_user)

    # Add local IOC
    ioc_resp = client.post(
        "/api/v1/soc/iocs",
        json={
            "indicator_type": "ip",
            "value": "198.51.100.20",
            "confidence": 90,
            "source": "local_seed",
        },
        headers=owner_headers,
    )
    assert ioc_resp.status_code == 201

    # Ingest 3 events from that IOC IP -> triggers high IOC alert + critical repeated alert
    for _ in range(3):
        ev = client.post(
            "/api/v1/soc/events",
            json={
                "source": "identity",
                "event_type": "failed_login",
                "src_ip": "198.51.100.20",
                "severity": "low",
            },
            headers=owner_headers,
        )
        assert ev.status_code == 201
        assert "ip:198.51.100.20" in ev.json()["ioc_matches"]

    alerts = client.get("/api/v1/soc/alerts", headers=owner_headers).json()
    titles = {a["title"]: a for a in alerts}
    assert titles["Threat-intelligence indicator match"]["severity"] == "high"
    assert titles["Repeated activity from source IP"]["severity"] == "critical"

    # Dashboard metrics reflect events, IOCs, and open alerts
    dash = client.get("/api/v1/soc/dashboard", headers=owner_headers).json()
    assert dash["total_events"] == 3
    assert dash["open_alerts"] == 2
    assert dash["ioc_count"] == 1

    # Time-bounded summary report
    report = client.get(
        "/api/v1/soc/reports/summary?hours=24", headers=owner_headers
    ).json()
    assert report["event_count"] == 3
    assert report["alert_count"] == 2

    # Other user cannot see owner's alerts or dashboard data
    assert client.get("/api/v1/soc/alerts", headers=other_headers).json() == []
    assert client.get("/api/v1/soc/dashboard", headers=other_headers).json()["total_events"] == 0

    # Owner can transition alert status to closed
    alert_id = alerts[0]["id"]
    upd = client.patch(
        f"/api/v1/soc/alerts/{alert_id}",
        json={"status": "closed"},
        headers=owner_headers,
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "closed"
