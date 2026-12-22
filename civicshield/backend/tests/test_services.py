"""Services: operators can register essential services from the inventory map."""
from fastapi.testclient import TestClient

from app.main import app
from app.seed import seed

client = TestClient(app)


def test_operator_can_add_service_and_viewer_cannot():
    seed()
    before = {s["name"] for s in client.get("/api/services").json()}
    created = client.post("/api/services", json={
        "name": "North Clinic Feeder", "zone": "north",
        "population_served": 3200, "rto_minutes": 120,
        "recovery_procedure": "backup",
    }, headers={"X-Role": "admin"})
    assert created.status_code == 201, created.text
    names = {s["name"] for s in client.get("/api/services").json()}
    assert "North Clinic Feeder" in names - before

    denied = client.post("/api/services", json={"name": "viewer-service"},
                         headers={"X-Role": "viewer"})
    assert denied.status_code == 403

    missing = client.post("/api/services", json={"zone": "north"},
                          headers={"X-Role": "admin"})
    assert missing.status_code == 422
