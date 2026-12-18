from sqlalchemy import select
from app.models.audit_log import AuditLog
from app.models.enums import AuditAction
from tests.conftest import auth_headers_for


def test_unauthenticated_targets_request_returns_401(client):
    resp = client.get("/api/v1/targets")
    assert resp.status_code == 401


def test_create_list_detail_and_archive_target(client, db_session, owner_user):
    headers = auth_headers_for(owner_user)

    create_resp = client.post(
        "/api/v1/targets",
        json={"domain": "App.Example.ORG.", "display_name": "Example App"},
        headers=headers,
    )
    assert create_resp.status_code == 201
    target = create_resp.json()
    assert target["canonical_domain"] == "app.example.org"
    assert target["status"] == "registered"
    assert target["authorization_status"] is None

    list_resp = client.get("/api/v1/targets", headers=headers)
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1

    detail_resp = client.get(f"/api/v1/targets/{target['id']}", headers=headers)
    assert detail_resp.status_code == 200
    assert detail_resp.json()["id"] == target["id"]

    archive_resp = client.post(
        f"/api/v1/targets/{target['id']}/archive", headers=headers
    )
    assert archive_resp.status_code == 200
    assert archive_resp.json()["status"] == "archived"

    actions = [
        row.action
        for row in db_session.scalars(select(AuditLog)).all()
    ]
    assert AuditAction.target_created.value in actions
    assert AuditAction.target_archived.value in actions


def test_invalid_target_domains_are_rejected(client, owner_user):
    headers = auth_headers_for(owner_user)
    for bad_domain in (
        "https://app.example.org",
        "app.example.org/login",
        "*.example.org",
        "user@app.example.org",
        "not_a_domain",
    ):
        resp = client.post(
            "/api/v1/targets",
            json={"domain": bad_domain},
            headers=headers,
        )
        assert resp.status_code == 422


def test_non_owner_cannot_view_target_and_gets_404(
    client, db_session, owner_user, other_user
):
    owner_headers = auth_headers_for(owner_user)
    other_headers = auth_headers_for(other_user)

    create_resp = client.post(
        "/api/v1/targets",
        json={"domain": "private.example.org"},
        headers=owner_headers,
    )
    target_id = create_resp.json()["id"]

    # Other user cannot list it
    other_list = client.get("/api/v1/targets", headers=other_headers)
    assert other_list.status_code == 200
    assert other_list.json()["total"] == 0

    # Other user gets non-disclosing 404
    other_detail = client.get(f"/api/v1/targets/{target_id}", headers=other_headers)
    assert other_detail.status_code == 404

    denied_logs = db_session.scalars(
        select(AuditLog).where(AuditLog.action == AuditAction.access_denied.value)
    ).all()
    assert len(denied_logs) == 1
